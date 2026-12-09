use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    Json,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use futures_util::stream::{self, StreamExt as _};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::{AppError, Result},
    middleware::{maybe_append_new_token, AuthSession},
    state::AppState,
};

const MAX_ORAM_HEIGHT: u32 = 32;

#[derive(Deserialize)]
pub struct PathQuery {
    pub height: u32,
}

#[derive(Serialize)]
pub struct OramBucket {
    pub bucket_index: u64,
    pub version: i64,
    pub lamport_clock: i64,
    pub last_writer: Option<Uuid>,
    pub ciphertext: Option<String>,
}

#[derive(Serialize)]
pub struct OramPathResponse {
    pub tree_id: String,
    pub leaf: u64,
    pub height: u32,
    pub buckets: Vec<OramBucket>,
}

#[derive(Deserialize)]
pub struct PutOramPathRequest {
    pub height: u32,
    /// Epoch under whose RMS-derived key these buckets were sealed. Optional
    /// only for legacy epoch-1 clients.
    #[serde(default)]
    pub epoch: Option<i64>,
    pub buckets: Vec<PutOramBucket>,
}

#[derive(Deserialize)]
pub struct PutOramBucket {
    pub bucket_index: u64,
    pub if_match: i64,
    pub lamport_clock: i64,
    pub ciphertext: String,
}

#[derive(Serialize)]
pub struct PutOramPathResponse {
    pub buckets: Vec<PutOramBucketResponse>,
}

#[derive(Serialize)]
pub struct PutOramBucketResponse {
    pub bucket_index: u64,
    pub version: i64,
}

pub async fn get_path(
    State(state): State<AppState>,
    Path((tree_id, leaf)): Path<(String, u64)>,
    Query(query): Query<PathQuery>,
    session: AuthSession,
) -> Result<(HeaderMap, Json<OramPathResponse>)> {
    let tree_id = crate::ids::validate_id("tree_id", &tree_id)?.to_string();
    let indices = path_bucket_indices(query.height, leaf)?;
    let mut buckets = Vec::with_capacity(indices.len());

    // Serve only the account's current-epoch rows (re-keying design §5).
    let user_id_str = session.user_id.to_string();
    let read_epoch = crate::vault::rekey::read_epoch(&state, &user_id_str).await?;

    // Run per-bucket verified reads concurrently across the Turso connection pool
    // while preserving exact path bucket order.
    let results: Vec<Result<OramBucket>> = stream::iter(indices)
        .map(|bucket_index| {
            let state = &state;
            let user_id_str = &user_id_str;
            let tree_id = &tree_id;
            async move {
                use vela_rekey_policy::executor::{
                    classify_oram_read, plan_read_oram_bucket, OramReadObservation, ReadOutcome,
                };
                let plan = plan_read_oram_bucket(
                    user_id_str.clone(),
                    tree_id.clone(),
                    bucket_index as i64,
                    read_epoch,
                );
                let mut sql = crate::vault::sql::PoolSql(state);
                let mut read_error: Option<anyhow::Error> = None;
                let outcome = match crate::vault::sql::run_read(&mut sql, &plan).await {
                    Ok(mut rows) => ReadOutcome::Rows(crate::vault::sql::oram_row_view(&mut rows)),
                    Err(error) => {
                        read_error = Some(error);
                        ReadOutcome::Failed
                    }
                };

                match classify_oram_read(outcome) {
                    OramReadObservation::Found(view) => {
                        let version = view
                            .version
                            .ok_or_else(|| AppError::Internal("expected integer".into()))?;
                        let lamport_clock = view
                            .lamport_clock
                            .ok_or_else(|| AppError::Internal("expected integer".into()))?;
                        let last_writer = view
                            .last_writer
                            .as_deref()
                            .and_then(|text| Uuid::parse_str(text).ok());
                        let ciphertext = view
                            .ciphertext
                            .ok_or_else(|| AppError::Internal("expected ciphertext".into()))?;
                        Ok(OramBucket {
                            bucket_index,
                            version,
                            lamport_clock,
                            last_writer,
                            ciphertext: Some(ciphertext),
                        })
                    }
                    OramReadObservation::Missing => Ok(OramBucket {
                        bucket_index,
                        version: 0,
                        lamport_clock: 0,
                        last_writer: None,
                        ciphertext: None,
                    }),
                    OramReadObservation::Storage => Err(AppError::Internal(match read_error {
                        Some(error) => error.to_string(),
                        None => "ORAM bucket lookup failed".into(),
                    })),
                }
            }
        })
        .buffered(8)
        .collect()
        .await;

    for bucket in results {
        buckets.push(bucket?);
    }

    let mut headers = HeaderMap::new();
    maybe_append_new_token(&mut headers, &session);
    Ok((
        headers,
        Json(OramPathResponse {
            tree_id,
            leaf,
            height: query.height,
            buckets,
        }),
    ))
}

/// The I/O behind `PUT /vault/oram/:tree_id/path/:leaf`.
struct PutOramIo<'a> {
    state: &'a AppState,
    session: &'a AuthSession,
    tree_id: String,
    user_id: String,
    buckets: Vec<PutOramBucket>,
    now: String,
    declared: Option<i64>,
    epoch: i64,
    read_epoch: i64,
    current_index: i64,
    responses: Vec<PutOramBucketResponse>,
    error: Option<AppError>,
}

impl PutOramIo<'_> {
    async fn resolve_path_epoch(
        &mut self,
    ) -> vela_rekey_policy::vault_mutation_driver::RouteObservation {
        use vela_rekey_policy::vault_mutation_driver::RouteObservation as O;
        match crate::vault::rekey::resolve_write_epoch(self.state, &self.user_id, self.declared)
            .await
        {
            Ok((write_epoch, read_epoch)) if write_epoch == read_epoch => {
                self.epoch = write_epoch;
                self.read_epoch = read_epoch;
                O::Active { epoch: write_epoch }
            }
            Ok(_) => O::Freezing,
            Err(error @ AppError::Rekeyed(_)) => {
                self.error = Some(error);
                O::Rejected
            }
            Err(error) => {
                self.error = Some(error);
                O::Storage
            }
        }
    }

    async fn enforce_quota(
        &mut self,
    ) -> vela_rekey_policy::vault_mutation_driver::QuotaObservation {
        use vela_rekey_policy::vault_mutation_driver::QuotaObservation as O;
        let incoming: u64 = self
            .buckets
            .iter()
            .map(|b| b.ciphertext.len() as u64)
            .sum();
        match crate::vault::enforce_storage_quota(self.state, &self.user_id, incoming).await {
            Ok(()) => O::Allowed,
            Err(error) => {
                let observation = if matches!(error, AppError::PayloadTooLarge(_)) {
                    O::Exceeded
                } else {
                    O::Storage
                };
                self.error = Some(error);
                observation
            }
        }
    }

    async fn write_bucket(
        &mut self,
        index: i64,
    ) -> vela_rekey_policy::vault_mutation_driver::BucketObservation {
        use vela_rekey_policy::vault_mutation_driver::BucketObservation as O;
        self.current_index = index;
        let bucket = match self.buckets.get(index as usize) {
            Some(bucket) => bucket,
            None => {
                self.error = Some(AppError::Internal("missing ORAM bucket".into()));
                return O::Storage;
            }
        };
        let ciphertext = match B64.decode(&bucket.ciphertext) {
            Ok(ciphertext) => ciphertext,
            Err(_) => {
                self.error = Some(AppError::BadRequest(
                    "bucket ciphertext is not valid base64".into(),
                ));
                return O::Invalid;
            }
        };
        if ciphertext.len() > self.state.config.max_chunk_bytes {
            self.error = Some(AppError::BadRequest(format!(
                "bucket exceeds maximum size of {} bytes",
                self.state.config.max_chunk_bytes
            )));
            return O::Invalid;
        }
        let bucket_index_i64 = match i64::try_from(bucket.bucket_index) {
            Ok(index) => index,
            Err(_) => {
                self.error = Some(AppError::BadRequest("bucket index too large".into()));
                return O::Invalid;
            }
        };
        let if_match = bucket.if_match;
        let lamport_clock = bucket.lamport_clock;
        let bucket_index = bucket.bucket_index;

        use vela_rekey_policy::executor::{
            classify_oram_create, classify_oram_update, plan_oram_exists, plan_oram_insert,
            plan_oram_update, ReadOutcome,
        };
        let mut sql = crate::vault::sql::PoolSql(self.state);
        if if_match == 0 {
            let probe_stmt = plan_oram_exists(
                self.user_id.clone(),
                self.tree_id.clone(),
                bucket_index_i64,
                self.epoch,
            );
            let probe = match crate::vault::sql::run_read(&mut sql, &probe_stmt).await {
                Err(error) => {
                    self.error = Some(AppError::Internal(error.to_string()));
                    ReadOutcome::Failed
                }
                Ok(rows) => ReadOutcome::Rows(crate::vault::sql::exists_view(&rows)),
            };
            if !matches!(probe, ReadOutcome::Rows(false)) {
                return classify_oram_create(&probe, &[]);
            }
            let plan = plan_oram_insert(
                self.user_id.clone(),
                self.tree_id.clone(),
                bucket_index_i64,
                lamport_clock,
                self.session.device_id.to_string(),
                bucket.ciphertext.clone(),
                self.epoch,
                self.now.clone(),
            );
            let (outcomes, error) = crate::vault::sql::run_writes(&mut sql, &plan).await;
            if let Some(error) = error {
                self.error = Some(error.into_internal());
            }
            let observation = classify_oram_create(&probe, &outcomes);
            if matches!(
                observation,
                vela_rekey_policy::vault_mutation_driver::BucketObservation::Written
            ) {
                self.responses.push(PutOramBucketResponse {
                    bucket_index,
                    version: 1,
                });
            }
            observation
        } else {
            let plan = plan_oram_update(
                self.user_id.clone(),
                self.tree_id.clone(),
                bucket_index_i64,
                if_match,
                lamport_clock,
                self.session.device_id.to_string(),
                bucket.ciphertext.clone(),
                self.epoch,
                self.now.clone(),
            );
            let (outcomes, error) = crate::vault::sql::run_writes(&mut sql, &plan).await;
            if let Some(error) = error {
                self.error = Some(error.into_internal());
            }
            let observation = classify_oram_update(&outcomes);
            if matches!(
                observation,
                vela_rekey_policy::vault_mutation_driver::BucketObservation::Written
            ) {
                self.responses.push(PutOramBucketResponse {
                    bucket_index,
                    version: if_match + 1,
                });
            }
            observation
        }
    }

    async fn recheck_bucket(
        &mut self,
        _index: i64,
    ) -> vela_rekey_policy::vault_mutation_driver::BucketRecheckObservation {
        use vela_rekey_policy::vault_mutation_driver::BucketRecheckObservation as O;
        match crate::vault::rekey::resolve_write_epoch(self.state, &self.user_id, self.declared)
            .await
        {
            Ok(current) if current == (self.epoch, self.read_epoch) => O::Unchanged,
            Ok(_) => O::Changed,
            Err(error @ AppError::Rekeyed(_)) => {
                self.error = Some(error);
                O::Changed
            }
            Err(error) => {
                self.error = Some(AppError::Internal(error.to_string()));
                O::Failed
            }
        }
    }

    async fn publish_path(&mut self) {
        self.state.vault_events.publish(
            self.session.user_id,
            self.session.device_id,
            self.epoch,
            crate::vault::events::VaultChangeKind::Oram,
        );
    }
}

pub async fn put_path(
    State(state): State<AppState>,
    Path((tree_id, leaf)): Path<(String, u64)>,
    session: AuthSession,
    Json(body): Json<PutOramPathRequest>,
) -> Result<(HeaderMap, Json<PutOramPathResponse>)> {
    use vela_rekey_policy::vault_mutation_driver::{
        OramEffect, OramFailure, OramRequest,
    };
    let tree_id = crate::ids::validate_id("tree_id", &tree_id)?.to_string();
    let expected_indices = path_bucket_indices(body.height, leaf)?;

    if body.buckets.len() != expected_indices.len() {
        return Err(AppError::BadRequest(format!(
            "expected {} buckets for ORAM path, got {}",
            expected_indices.len(),
            body.buckets.len()
        )));
    }

    for bucket in &body.buckets {
        if !expected_indices.contains(&bucket.bucket_index) {
            return Err(AppError::BadRequest(format!(
                "bucket {} is not on path leaf {} height {}",
                bucket.bucket_index, leaf, body.height
            )));
        }
    }

    let now = Utc::now().to_rfc3339();
    let mut create_mask = 0u64;
    for (index, bucket) in body.buckets.iter().enumerate() {
        if bucket.if_match == 0 && index < 64 {
            create_mask |= 1u64 << index;
        }
    }
    let bucket_count = body.buckets.len() as i64;
    let mut io = PutOramIo {
        state: &state,
        session: &session,
        tree_id,
        user_id: session.user_id.to_string(),
        buckets: body.buckets,
        now,
        declared: body.epoch,
        epoch: 0,
        read_epoch: 0,
        current_index: 0,
        responses: Vec::new(),
        error: None,
    };
    let transition = vela_rekey_policy::oram_interpreter!(
        io,
        OramRequest {
            authenticated: true,
            web: session.scope == crate::auth::token::TokenScope::WebSession,
            web_epoch: session.key_epoch,
            bucket_count,
            create_mask,
        },
        await
    );
    match transition.effect {
        OramEffect::Complete => {
            let mut headers = HeaderMap::new();
            maybe_append_new_token(&mut headers, &session);
            Ok((
                headers,
                Json(PutOramPathResponse {
                    buckets: io.responses,
                }),
            ))
        }
        OramEffect::Fail(failure) => {
            let recorded = io.error.take();
            Err(recorded.unwrap_or_else(|| match failure {
                OramFailure::Unauthenticated => {
                    AppError::Unauthorized("not authenticated".into())
                }
                OramFailure::EpochMismatch => {
                    AppError::Rekeyed("vault epoch changed before the ORAM write completed".into())
                }
                OramFailure::RekeyInProgress => AppError::Rekeyed(
                    "ORAM writes are unavailable while a re-key is in progress".into(),
                ),
                OramFailure::EpochStorage => {
                    AppError::Internal("vault epoch lookup failed".into())
                }
                OramFailure::AuthorityEpochMismatch => {
                    let authority_epoch = if session.scope == crate::auth::token::TokenScope::WebSession
                    {
                        session.key_epoch.unwrap_or(1)
                    } else {
                        transition.driver.epoch
                    };
                    AppError::Rekeyed(format!(
                        "caller authority is at vault epoch {authority_epoch}, not write epoch {}",
                        transition.driver.epoch
                    ))
                }
                OramFailure::QuotaExceeded => {
                    AppError::PayloadTooLarge("storage quota exceeded".into())
                }
                OramFailure::QuotaStorage => {
                    AppError::Internal("storage quota query failed".into())
                }
                OramFailure::BucketInvalid => {
                    AppError::BadRequest("invalid ORAM bucket".into())
                }
                OramFailure::BucketExists => AppError::Conflict(format!(
                    "ORAM bucket {} already exists",
                    transition.driver.written
                )),
                OramFailure::Rekeyed => {
                    AppError::Rekeyed("vault epoch changed before the ORAM write completed".into())
                }
                OramFailure::BucketStorage => {
                    AppError::Internal("ORAM bucket write failed".into())
                }
                OramFailure::VersionMismatch => AppError::Conflict(format!(
                    "ORAM bucket {} version mismatch",
                    transition.driver.recheck_index
                )),
                OramFailure::RecheckStorage => {
                    AppError::Internal("ORAM write state recheck failed".into())
                }
            }))
        }
        _ => Err(AppError::Internal(
            "ORAM path write did not reach a terminal decision".into(),
        )),
    }
}

fn path_bucket_indices(height: u32, leaf: u64) -> Result<Vec<u64>> {
    if height > MAX_ORAM_HEIGHT {
        return Err(AppError::BadRequest(format!(
            "ORAM height exceeds maximum of {MAX_ORAM_HEIGHT}"
        )));
    }

    let leaves = 1u64
        .checked_shl(height)
        .ok_or_else(|| AppError::BadRequest("invalid ORAM height".into()))?;
    if leaf >= leaves {
        return Err(AppError::BadRequest(format!(
            "leaf {leaf} is outside tree with {leaves} leaves"
        )));
    }

    let mut indices = Vec::with_capacity(height as usize + 1);
    for level in 0..=height {
        let bucket = (1u64 << level) + (leaf >> (height - level));
        indices.push(bucket);
    }
    Ok(indices)
}
