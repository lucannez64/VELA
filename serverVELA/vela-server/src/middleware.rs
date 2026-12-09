//! Axum middleware and extractors.
//!
//! ## `AuthSession` extractor
//!
//! Parses and validates the `Authorization: Bearer <paseto-token>` header on
//! every authenticated route.  It:
//!   1. Validates the PASETO v4 public token signature.
//!   2. Checks the `exp` / `nbf` / `hcap` claims.
//!   3. Verifies the JTI is not in the sled revocation set.
//!   4. Runs the 300 req/min per-JTI rate limit.
//!   5. Requires the account and, for device scope, its active matching device row.
//!   6. Optionally renews the token (issued when <5 min remain on current token)
//!      via the `X-New-Token` response header.

use axum::{
    extract::FromRequestParts,
    http::{request::Parts, HeaderMap, HeaderValue},
};
use chrono::Utc;
use vela_rekey_policy::{
    MutationAuthority, MutationDecision, MutationKind, MutationPermit, MutationRequest,
};
use vela_session_policy::{
    revocation_driver::{
        plan_admission, AdmissionDecision, AdmissionObservation, AdmissionRefusal,
    },
    RenewalDecision, RouteClass, RouteDecision, TokenClaims,
};

use crate::{
    auth::token::TokenScope,
    error::AppError,
    rate_limit,
    sqldb::{Db as _, TursoValue},
    state::AppState,
};

/// Map a pure admission refusal to the historical status/message.
fn admission_error(refusal: AdmissionRefusal) -> AppError {
    match refusal {
        AdmissionRefusal::JtiRevoked => AppError::Unauthorized("token has been revoked".into()),
        AdmissionRefusal::DeviceRevoked | AdmissionRefusal::DeviceRowRevoked => {
            AppError::Unauthorized("device has been revoked".into())
        }
        AdmissionRefusal::AccountAbsent => {
            AppError::Unauthorized("account no longer exists".into())
        }
    }
}

/// Apply the pure admission decision. Every revocation-based refusal in this
/// extractor goes through this function.
fn enforce_admission(observation: AdmissionObservation) -> Result<(), AppError> {
    match plan_admission(observation) {
        AdmissionDecision::Admit => Ok(()),
        AdmissionDecision::Reject(refusal) => Err(admission_error(refusal)),
    }
}

/// Authenticated session extracted from the `Authorization: Bearer` header.
#[derive(Clone, Debug)]
pub struct AuthSession {
    pub user_id: uuid::Uuid,
    pub device_id: uuid::Uuid,
    pub jti: String,
    /// Epoch at which this authority was granted. Permanent device tokens may
    /// omit it; web-session tokens are pinned to it so rotation retires their
    /// ability to mutate the vault even when commit races request extraction.
    pub key_epoch: Option<i64>,
    /// Set when the token is close to expiry and has been refreshed.
    pub new_token: Option<String>,
    /// What kind of caller this is (red-team RT-4). Routes whose effects
    /// outlive a web session must extract [`DeviceSession`] instead of this,
    /// which refuses anything but [`TokenScope::Device`].
    pub scope: TokenScope,
}

#[axum::async_trait]
impl FromRequestParts<AppState> for AuthSession {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // ── 1. Extract bearer token ──────────────────────────────────────────
        let auth_header = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| AppError::Unauthorized("missing Authorization header".into()))?;

        let token_str = auth_header
            .strip_prefix("Bearer ")
            .ok_or_else(|| AppError::Unauthorized("Authorization must be Bearer scheme".into()))?;

        // ── 2. Verify signature & standard claims ────────────────────────────
        let ts = &state.token_service;
        let claims = ts.verify(token_str)?;

        // ── 3. Check hard-cap (8-hour max session) ───────────────────────────
        let now = Utc::now();
        if now > claims.hard_cap {
            return Err(AppError::Unauthorized("session hard cap exceeded".into()));
        }

        // ── 4. JTI and device revocation check ──────────────────────────────
        // The pure admission planner owns the precedence: JTI marker, then
        // device sentinel, then account existence, then the durable device
        // row. The marker observations are complete and may be decided before
        // the account query, exactly as the historical request path did.
        let store = &state.store;

        let jti_revoked = store.exists_ttl(&format!("jti:revoked:{}", claims.jti))?;
        let device_revoked = store.exists_ttl(&format!("device:revoked:{}", claims.device_id))?;
        enforce_admission(AdmissionObservation {
            jti_revoked,
            device_revoked,
            // These two fields cannot influence the outcome when either
            // marker is set, and the tail is re-evaluated below when they are
            // clear.
            account_present: true,
            device_row_active: true,
            device_scoped: claims.scope == TokenScope::Device,
        })?;

        // ── 5. Per-JTI rate limit (300 req/min) ──────────────────────────────
        rate_limit::authenticated_by_jti(store, &claims.jti)?;

        // ── 5b. User existence & active device check ─────────────────────────
        // For device-scoped tokens, check account existence and the durable
        // unrevoked device row in a single LEFT JOIN query. Web-session tokens
        // use their session id as device_id and carry no devices row, so they
        // only check the users row.
        if claims.scope == TokenScope::Device {
            let rows = state
                .sqldb
                .query(
                    "SELECT u.key_epoch, d.id FROM users u LEFT JOIN devices d ON d.id = ? AND d.user_id = u.id AND d.revoked = 0 WHERE u.id = ?",
                    vec![
                        TursoValue::Text(claims.device_id.to_string()),
                        TursoValue::Text(claims.user_id.to_string()),
                    ],
                )
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let Some(row) = rows.first() else {
                enforce_admission(AdmissionObservation {
                    jti_revoked: false,
                    device_revoked: false,
                    account_present: false,
                    device_row_active: true,
                    device_scoped: true,
                })?;
                return Err(AppError::Internal(
                    "admission admitted an absent account".into(),
                ));
            };
            let device_row_active = row.text(1).is_some();
            enforce_admission(AdmissionObservation {
                jti_revoked: false,
                device_revoked: false,
                account_present: true,
                device_row_active,
                device_scoped: true,
            })?;
        } else {
            let user_rows = state
                .sqldb
                .query(
                    "SELECT key_epoch FROM users WHERE id = ?",
                    vec![TursoValue::Text(claims.user_id.to_string())],
                )
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let Some(user_row) = user_rows.first() else {
                enforce_admission(AdmissionObservation {
                    jti_revoked: false,
                    device_revoked: false,
                    account_present: false,
                    device_row_active: true,
                    device_scoped: false,
                })?;
                return Err(AppError::Internal(
                    "admission admitted an absent account".into(),
                ));
            };
            let current_key_epoch = user_row.i64(0).unwrap_or(1).max(1);
            if claims.key_epoch.unwrap_or(1) != current_key_epoch {
                return Err(AppError::Unauthorized(
                    "web session expired after vault key rotation".into(),
                ));
            }
        }

        // ── 6. Verified token renewal ────────────────────────────────────────
        let renewal = vela_session_policy::plan_renewal(
            TokenClaims {
                scope: claims.scope,
                key_epoch: claims.key_epoch,
                expires_at: claims.exp.timestamp(),
                hard_cap: claims.hard_cap.timestamp(),
            },
            now.timestamp(),
        );
        // These endpoints terminate the token or do not consistently deliver
        // and consume renewal headers across their handlers/clients. Keep the old token usable until its
        // normal expiry rather than retiring it without delivering a successor.
        // Other handlers' error-path delivery remains a separate limitation.
        let suppress_renewal = matches!(
            parts.uri.path(),
            "/auth/logout" | "/vault/schema" | "/device/revoke"
        );
        let new_token = match renewal {
            RenewalDecision::Renew(_) if suppress_renewal => None,
            RenewalDecision::Renew(plan) => {
                let old_ttl_secs = (claims.exp - now).num_seconds().max(0) as u64;

                // Sign the verified replacement before revoking the current
                // JTI. The plan preserves scope, epoch, and hard cap exactly.
                let (refreshed, new_jti) =
                    ts.issue_from_plan(claims.user_id, claims.device_id, plan)?;
                let _ =
                    rate_limit::track_device_jti(store, &claims.device_id.to_string(), &new_jti);
                if old_ttl_secs > 0 {
                    let _ =
                        store.set_ex(&format!("jti:revoked:{}", claims.jti), &[1u8], old_ttl_secs);
                }
                Some(refreshed)
            }
            RenewalDecision::Keep => None,
            RenewalDecision::Reject => {
                return Err(AppError::Unauthorized(
                    "token capability claims cannot be renewed".into(),
                ));
            }
        };

        Ok(AuthSession {
            user_id: claims.user_id,
            device_id: claims.device_id,
            jti: claims.jti,
            key_epoch: claims.key_epoch,
            new_token,
            scope: claims.scope,
        })
    }
}

impl AuthSession {
    /// Return the verified permit whose epoch must still be current at an
    /// ACTIVE vault mutation's atomic SQL boundary. A legacy web token is
    /// epoch 1; device tokens follow the request's already-resolved epoch.
    pub fn write_mutation_permit(&self, resolved_epoch: i64) -> Result<MutationPermit, AppError> {
        let (authority_epoch, authority) = if self.scope == TokenScope::WebSession {
            (self.key_epoch.unwrap_or(1), MutationAuthority::WebSession)
        } else {
            (resolved_epoch, MutationAuthority::Device)
        };
        let request = MutationRequest {
            declared_epoch: resolved_epoch,
            authority_epoch,
            kind: MutationKind::Vault,
            authority,
        };
        match vela_rekey_policy::plan_active_mutation(request) {
            MutationDecision::Permit(permit) => Ok(permit),
            MutationDecision::Reject => Err(AppError::Rekeyed(format!(
                "caller authority is at vault epoch {authority_epoch}, not write epoch {resolved_epoch}"
            ))),
        }
    }
}

/// Append the `X-New-Token` header to a response when the session was renewed.
pub fn maybe_append_new_token(headers: &mut HeaderMap, session: &AuthSession) {
    if let Some(ref tok) = session.new_token {
        if let Ok(v) = HeaderValue::from_str(tok) {
            headers.insert("X-New-Token", v);
        }
    }
}

/// An [`AuthSession`] that is definitely a real enrolled device (red-team RT-4).
///
/// Extract this instead of `AuthSession` on any route whose effect outlives the
/// caller — anything touching recovery material, device revocation, permanent
/// enrollment, or the account itself. An ephemeral web session is granted access
/// to a *vault*, not authority over the *account*, and
/// `EPHEMERAL_WEB_ACCESS_DESIGN.md` §2 says so in as many words: "temporary",
/// "revocable at any time", "no permanent device enrollment". Those are
/// authorization claims, and until this existed nothing enforced them — the
/// browser's token was byte-for-byte as powerful as a laptop's.
///
/// It derefs to `AuthSession`, so handlers use it exactly as before.
#[derive(Clone, Debug)]
pub struct DeviceSession(pub AuthSession);

impl std::ops::Deref for DeviceSession {
    type Target = AuthSession;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[axum::async_trait]
impl FromRequestParts<AppState> for DeviceSession {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = AuthSession::from_request_parts(parts, state).await?;
        let route_permit =
            vela_session_policy::authorize_route(session.scope, RouteClass::PermanentAccount);
        if !matches!(route_permit, RouteDecision::Allow(_)) {
            tracing::warn!(
                user_id = %session.user_id,
                session_id = %session.device_id,
                "web-session token refused on a device-only route"
            );
            return Err(AppError::Forbidden(
                "this action requires one of your own devices; a temporary web session cannot perform it"
                    .into(),
            ));
        }
        Ok(DeviceSession(session))
    }
}
