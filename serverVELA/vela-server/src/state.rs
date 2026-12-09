use std::sync::Arc;

use pasetors::{
    keys::{AsymmetricPublicKey, AsymmetricSecretKey},
    version4::V4,
};
use webauthn_rs::prelude::{Url, Webauthn, WebauthnBuilder};

use crate::config::Config;
use crate::store::Store;

pub struct AppStateInner {
    pub sqldb: std::sync::Arc<crate::sqldb::TursoDb>,
    pub store: Store,
    pub webauthn: Webauthn,
    pub paseto_sk: AsymmetricSecretKey<V4>,
    pub paseto_pk: AsymmetricPublicKey<V4>,
    pub token_service: crate::auth::token::TokenService,
    pub config: Config,
    /// Per-process vault change fan-out for `GET /vault/events`. Not durable:
    /// a missed event only delays a client's next sync, never loses data.
    pub vault_events: crate::vault::events::VaultEventBus,
}

pub type AppState = Arc<AppStateInner>;

impl AppStateInner {
    pub async fn new(
        sqldb: std::sync::Arc<crate::sqldb::TursoDb>,
        store: Store,
        config: Config,
    ) -> anyhow::Result<Self> {
        let paseto_sk = AsymmetricSecretKey::<V4>::from(&config.paseto_secret_key)
            .map_err(|e| anyhow::anyhow!("invalid PASETO secret key: {e:?}"))?;
        let paseto_pk = AsymmetricPublicKey::<V4>::from(&config.paseto_public_key)
            .map_err(|e| anyhow::anyhow!("invalid PASETO public key: {e:?}"))?;
        let rp_origin = Url::parse(&config.webauthn_rp_origin)
            .map_err(|e| anyhow::anyhow!("invalid WEBAUTHN_RP_ORIGIN: {e}"))?;
        let builder = WebauthnBuilder::new(&config.webauthn_rp_id, &rp_origin)
            .map_err(|e| anyhow::anyhow!("invalid WebAuthn configuration: {e:?}"))?
            .rp_name(&config.webauthn_rp_name);
        // Only relax RP origin port binding outside production (e.g. local dev
        // on a non-443 port). In production the origin port must match exactly,
        // since WebAuthn is the sole factor for account recovery.
        let builder = if config.production {
            builder
        } else {
            builder.allow_any_port(true)
        };
        let webauthn = builder
            .build()
            .map_err(|e| anyhow::anyhow!("failed to build WebAuthn verifier: {e:?}"))?;

        if let Err(e) = crate::recovery::webauthn::backfill_webauthn_cred_ids(&sqldb).await {
            tracing::warn!(error = %e, "WebAuthn cred_id backfill failed; continuing startup");
        }

        let token_service =
            crate::auth::token::TokenService::new(paseto_sk.clone(), paseto_pk.clone());

        Ok(Self {
            sqldb,
            store,
            webauthn,
            paseto_sk,
            paseto_pk,
            token_service,
            config,
            vault_events: crate::vault::events::VaultEventBus::new(),
        })
    }
}
