//! Verus proofs for the session executors (`store.rs`): F-1 and O4.
//!
//! Replaces the F* `vela-session-policy-session` CI shard
//! (`proofs/fstar/store-lemmas`):
//!
//! 1. Views and spec plans. Every `plan_*` in `store.rs` is verified to build
//!    exactly the statements its `*_s` spec names here, and every `classify_*`
//!    to compute exactly its `*_s` spec. The honesty theorems below depend on
//!    those specs, so a changed plan or classifier fails either its own
//!    `ensures` or a theorem (`verify-verus-store-mutations.sh` checks this).
//! 2. The store model: the eight tables and the store keys these statements
//!    touch, statement and transaction semantics, and a failure at any
//!    statement (`f = Some(k)` fails the k-th statement, from 0). It mirrors
//!    `store_model.rs`, which the server's conformance test runs against a
//!    real database and a real store.
//! 3. Honesty: for every starting database and store and every fault point,
//!    each executor's observation reports exactly what its statements did,
//!    and the facts the session drivers rely on.
//! 4. Keys (O4): the 18 key builders are injective and pairwise disjoint,
//!    given that the last identifier of every key is colon-free.

use vstd::prelude::*;

use super::*;

verus! {

/// Text as the model sees it: the characters of a `String`.
pub type Txt = Seq<char>;

// ════════════════════════════════════════════════════════════════════════════
// 1. Views of the typed statements
// ════════════════════════════════════════════════════════════════════════════

/// A store statement with its keys as text.
#[allow(inconsistent_fields)]
pub ghost enum SStmt {
    SetEx { key: Txt, value: u8, ttl: u64 },
    RevokeJtis { device: Txt },
    Take { key: Txt },
    Incr { key: Txt, limit: u64, ttl: u64 },
    BackoffFailure { streak: Txt, backoff: Txt },
    ResetBackoff { streak: Txt, backoff: Txt },
    AddMember { key: Txt, member: Txt, ttl: u64 },
    SetExNx { key: Txt, value: Txt, ttl: u64 },
    SetExNxByte { key: Txt, value: u8, ttl: u64 },
    Delete { key: Txt },
    Exists { key: Txt },
    Ttl { key: Txt },
}

pub open spec fn sv(st: StoreStmt) -> SStmt {
    match st {
        StoreStmt::SetEx { key, value, ttl } => SStmt::SetEx { key: key@, value, ttl },
        StoreStmt::RevokeJtis { device } => SStmt::RevokeJtis { device: device@ },
        StoreStmt::Take { key } => SStmt::Take { key: key@ },
        StoreStmt::Incr { key, limit, ttl } => SStmt::Incr { key: key@, limit, ttl },
        StoreStmt::BackoffFailure { streak, backoff } =>
            SStmt::BackoffFailure { streak: streak@, backoff: backoff@ },
        StoreStmt::ResetBackoff { streak, backoff } =>
            SStmt::ResetBackoff { streak: streak@, backoff: backoff@ },
        StoreStmt::AddMember { key, member, ttl } =>
            SStmt::AddMember { key: key@, member: member@, ttl },
        StoreStmt::SetExNx { key, value, ttl } =>
            SStmt::SetExNx { key: key@, value: value@, ttl },
        StoreStmt::SetExNxByte { key, value, ttl } => SStmt::SetExNxByte { key: key@, value, ttl },
        StoreStmt::Delete { key } => SStmt::Delete { key: key@ },
        StoreStmt::Exists { key } => SStmt::Exists { key: key@ },
        StoreStmt::Ttl { key } => SStmt::Ttl { key: key@ },
    }
}

/// A store plan as text statements.
pub open spec fn plan_v(p: Seq<StoreStmt>) -> Seq<SStmt> {
    p.map_values(|st: StoreStmt| sv(st))
}

/// A SQL statement with its parameters as text.
pub ghost enum SSql {
    SelectDeviceIdsByUser { user: Txt },
    SelectWebSessionIdsByUser { user: Txt },
    SelectDeviceById { device_id: Txt },
    SelectWebSessionIdsApprovedBy { device_id: Txt, user: Txt },
    DeleteWebSessionsByUser { user: Txt },
    DeleteShareInboxByUser { user: Txt },
    DeleteSharedItemsByUser { user: Txt },
    DeleteSendsByOwner { owner: Txt },
    DeleteVaultChunksByUser { user: Txt },
    DeleteOramBucketsByUser { user: Txt },
    DeleteDevicesByUser { user: Txt },
    DeleteUserById { user: Txt },
    RevokeDeviceRecord { now: Txt, revoked_by: Txt, device_id: Txt },
    RevokeWebSessionsApprovedBy { device_id: Txt, user: Txt },
    SelectUnrevokedDeviceById { device_id: Txt },
    UpdateDeviceLastActive { now: Txt, device_id: Txt },
    UpdateDeviceLastActiveNamed { now: Txt, name: Txt, kind: Txt, device_id: Txt },
    InsertUser { user: Txt, now: Txt, share_ek: Txt, share_ek_since: Txt },
    InsertDevice { device: Txt, user: Txt, name: Txt, kind: Txt, now: Txt, ek: Txt, vk: Txt },
    CountUsers,
    InsertPendingSession {
        session: Txt,
        approver: Txt,
        poll_secret_hash: Txt,
        ephemeral_pk: Txt,
        web_vk: Txt,
        link_nonce: Txt,
        now: Txt,
        now_secs: u64,
    },
    GrantWebSession {
        session: Txt,
        user: Txt,
        device: Txt,
        mode: Txt,
        capsule: Txt,
        expires_at: Txt,
        epoch: i64,
        expires_secs: u64,
    },
    RevokeSessionById { session: Txt },
    SelectWebSessionById { session: Txt },
    SelectGrantedSessionsByUser { user: Txt },
    DeleteRevokedWebSessions,
    DeleteExpiredWebSessions { now: Txt, now_secs: u64 },
    DeleteStalePendingWebSessions { cutoff: Txt, cutoff_secs: u64 },
    ClearSessionCapsule { session: Txt },
    SelectSessionKeys { session: Txt, user: Txt },
    Commit,
}

pub open spec fn qv(st: SqlStmt) -> SSql {
    match st {
        SqlStmt::SelectDeviceIdsByUser { user } => SSql::SelectDeviceIdsByUser { user: user@ },
        SqlStmt::SelectWebSessionIdsByUser { user } =>
            SSql::SelectWebSessionIdsByUser { user: user@ },
        SqlStmt::SelectDeviceById { device_id } => SSql::SelectDeviceById { device_id: device_id@ },
        SqlStmt::SelectWebSessionIdsApprovedBy { device_id, user } =>
            SSql::SelectWebSessionIdsApprovedBy { device_id: device_id@, user: user@ },
        SqlStmt::DeleteWebSessionsByUser { user } => SSql::DeleteWebSessionsByUser { user: user@ },
        SqlStmt::DeleteShareInboxByUser { user } => SSql::DeleteShareInboxByUser { user: user@ },
        SqlStmt::DeleteSharedItemsByUser { user } => SSql::DeleteSharedItemsByUser { user: user@ },
        SqlStmt::DeleteSendsByOwner { owner } => SSql::DeleteSendsByOwner { owner: owner@ },
        SqlStmt::DeleteVaultChunksByUser { user } => SSql::DeleteVaultChunksByUser { user: user@ },
        SqlStmt::DeleteOramBucketsByUser { user } => SSql::DeleteOramBucketsByUser { user: user@ },
        SqlStmt::DeleteDevicesByUser { user } => SSql::DeleteDevicesByUser { user: user@ },
        SqlStmt::DeleteUserById { user } => SSql::DeleteUserById { user: user@ },
        SqlStmt::RevokeDeviceRecord { now, revoked_by, device_id } =>
            SSql::RevokeDeviceRecord { now: now@, revoked_by: revoked_by@, device_id: device_id@ },
        SqlStmt::RevokeWebSessionsApprovedBy { device_id, user } =>
            SSql::RevokeWebSessionsApprovedBy { device_id: device_id@, user: user@ },
        SqlStmt::SelectUnrevokedDeviceById { device_id } =>
            SSql::SelectUnrevokedDeviceById { device_id: device_id@ },
        SqlStmt::UpdateDeviceLastActive { now, device_id } =>
            SSql::UpdateDeviceLastActive { now: now@, device_id: device_id@ },
        SqlStmt::UpdateDeviceLastActiveNamed { now, name, kind, device_id } =>
            SSql::UpdateDeviceLastActiveNamed {
                now: now@,
                name: name@,
                kind: kind@,
                device_id: device_id@,
            },
        SqlStmt::InsertUser { user, now, share_ek, share_ek_since } =>
            SSql::InsertUser {
                user: user@,
                now: now@,
                share_ek: share_ek@,
                share_ek_since: share_ek_since@,
            },
        SqlStmt::InsertDevice { device, user, name, kind, now, ek, vk } =>
            SSql::InsertDevice {
                device: device@,
                user: user@,
                name: name@,
                kind: kind@,
                now: now@,
                ek: ek@,
                vk: vk@,
            },
        SqlStmt::CountUsers => SSql::CountUsers,
        SqlStmt::InsertPendingSession {
            session,
            approver,
            poll_secret_hash,
            ephemeral_pk,
            web_vk,
            link_nonce,
            now,
            now_secs,
        } => SSql::InsertPendingSession {
            session: session@,
            approver: approver@,
            poll_secret_hash: poll_secret_hash@,
            ephemeral_pk: ephemeral_pk@,
            web_vk: web_vk@,
            link_nonce: link_nonce@,
            now: now@,
            now_secs,
        },
        SqlStmt::GrantWebSession {
            session,
            user,
            device,
            mode,
            capsule,
            expires_at,
            epoch,
            expires_secs,
        } => SSql::GrantWebSession {
            session: session@,
            user: user@,
            device: device@,
            mode: mode@,
            capsule: capsule@,
            expires_at: expires_at@,
            epoch,
            expires_secs,
        },
        SqlStmt::RevokeSessionById { session } => SSql::RevokeSessionById { session: session@ },
        SqlStmt::SelectWebSessionById { session } =>
            SSql::SelectWebSessionById { session: session@ },
        SqlStmt::SelectGrantedSessionsByUser { user } =>
            SSql::SelectGrantedSessionsByUser { user: user@ },
        SqlStmt::DeleteRevokedWebSessions => SSql::DeleteRevokedWebSessions,
        SqlStmt::DeleteExpiredWebSessions { now, now_secs } =>
            SSql::DeleteExpiredWebSessions { now: now@, now_secs },
        SqlStmt::DeleteStalePendingWebSessions { cutoff, cutoff_secs } =>
            SSql::DeleteStalePendingWebSessions { cutoff: cutoff@, cutoff_secs },
        SqlStmt::ClearSessionCapsule { session } => SSql::ClearSessionCapsule { session: session@ },
        SqlStmt::SelectSessionKeys { session, user } =>
            SSql::SelectSessionKeys { session: session@, user: user@ },
        SqlStmt::Commit => SSql::Commit,
    }
}

pub open spec fn opt_v(o: Option<String>) -> Option<Txt> {
    match o {
        Some(s) => Some(s@),
        None => None,
    }
}

// ════════════════════════════════════════════════════════════════════════════
// 2. Keys and spec plans
// ════════════════════════════════════════════════════════════════════════════

/// `store_key`: `prefix + id`.
pub open spec fn key1(prefix: Txt, id: Txt) -> Txt {
    prefix + id
}

/// `store_key_scoped`: `prefix + scope + ":" + id`.
pub open spec fn key2(prefix: Txt, scope: Txt, id: Txt) -> Txt {
    prefix + scope + seq![':'] + id
}

pub open spec fn set_ex(key: Txt, ttl: u64) -> SStmt {
    SStmt::SetEx { key, value: 1, ttl }
}

pub open spec fn plan_logout_s(jti: Txt) -> Seq<SStmt> {
    seq![set_ex(key1("jti:revoked:"@, jti), TOKEN_MAX_LIFETIME_SECS)]
}

pub open spec fn plan_sentinel_s(device: Txt, ttl: u64) -> Seq<SStmt> {
    seq![set_ex(key1("device:revoked:"@, device), ttl)]
}

pub open spec fn plan_lockout_device_s(device: Txt) -> Seq<SStmt> {
    seq![
        SStmt::RevokeJtis { device },
        set_ex(key1("device:revoked:"@, device), TOKEN_MAX_LIFETIME_SECS),
    ]
}

pub open spec fn plan_lockout_web_session_s(session: Txt) -> Seq<SStmt> {
    seq![
        set_ex(key1("device:revoked:"@, session), WEB_SESSION_MAX_TTL_SECS),
        SStmt::RevokeJtis { device: session },
    ]
}

pub open spec fn plan_delete_table_s(user: Txt, table: DeletionTable) -> SSql {
    match table {
        DeletionTable::WebSessions => SSql::DeleteWebSessionsByUser { user },
        DeletionTable::ShareInbox => SSql::DeleteShareInboxByUser { user },
        DeletionTable::SharedItems => SSql::DeleteSharedItemsByUser { user },
        DeletionTable::Sends => SSql::DeleteSendsByOwner { owner: user },
        DeletionTable::VaultChunks => SSql::DeleteVaultChunksByUser { user },
        DeletionTable::OramBuckets => SSql::DeleteOramBucketsByUser { user },
        DeletionTable::Devices => SSql::DeleteDevicesByUser { user },
    }
}

pub open spec fn plan_login_last_active_s(
    device_id: Txt,
    now: Txt,
    name: Option<Txt>,
    kind: Option<Txt>,
) -> SSql {
    match (name, kind) {
        (Some(name), Some(kind)) => SSql::UpdateDeviceLastActiveNamed { now, name, kind, device_id },
        _ => SSql::UpdateDeviceLastActive { now, device_id },
    }
}

pub open spec fn plan_take_challenge_s(challenge: Txt) -> Seq<SStmt> {
    seq![SStmt::Take { key: key1("challenge:"@, challenge) }]
}

pub open spec fn plan_backoff_record_s(ip: Txt, device: Txt) -> Seq<SStmt> {
    seq![
        SStmt::BackoffFailure {
            streak: key2("rl:streak:verify:"@, ip, device),
            backoff: key2("rl:backoff:verify:"@, ip, device),
        },
    ]
}

pub open spec fn plan_failure_counter_s(ip: Txt, device: Txt) -> Seq<SStmt> {
    seq![
        SStmt::Incr {
            key: key2("rl:verify:fail:dev:"@, ip, device),
            limit: VERIFY_FAIL_LIMIT,
            ttl: VERIFY_FAIL_WINDOW_SECS,
        },
    ]
}

pub open spec fn plan_reset_login_streak_s(ip: Txt, device: Txt) -> Seq<SStmt> {
    seq![
        SStmt::ResetBackoff {
            streak: key2("rl:streak:verify:"@, ip, device),
            backoff: key2("rl:backoff:verify:"@, ip, device),
        },
    ]
}

pub open spec fn plan_track_jti_s(device: Txt, jti: Txt) -> Seq<SStmt> {
    seq![SStmt::AddMember { key: key1("device:jtis:"@, device), member: jti, ttl: JTI_SET_TTL_SECS }]
}

pub open spec fn plan_challenge_rate_limit_s(ip: Txt) -> Seq<SStmt> {
    seq![
        SStmt::Incr {
            key: key1("rl:challenge:ip:"@, ip),
            limit: CHALLENGE_RATE_LIMIT,
            ttl: CHALLENGE_RATE_WINDOW_SECS,
        },
    ]
}

pub open spec fn plan_store_nonce_s(challenge: Txt, tag: Txt) -> Seq<SStmt> {
    seq![SStmt::SetExNx { key: key1("challenge:"@, challenge), value: tag, ttl: CHALLENGE_TTL_SECS }]
}

pub open spec fn plan_registration_rate_limit_s(ip: Txt) -> Seq<SStmt> {
    seq![
        SStmt::Incr {
            key: key1("rl:register:ip:"@, ip),
            limit: REGISTER_RATE_LIMIT,
            ttl: REGISTER_RATE_WINDOW_SECS,
        },
    ]
}

pub open spec fn plan_login_limits_s(ip: Txt, device: Txt) -> Seq<SStmt> {
    seq![
        SStmt::Incr { key: key1("rl:verify:ip:"@, ip), limit: 10, ttl: 60 },
        SStmt::Ttl { key: key2("rl:backoff:verify:"@, ip, device) },
    ]
}

pub open spec fn plan_start_limit_s(ip: Txt) -> Seq<SStmt> {
    seq![SStmt::Incr { key: key1("rl:websession:start:ip:"@, ip), limit: 30, ttl: 3600 }]
}

pub open spec fn plan_token_limits_s(ip: Txt, session: Txt) -> Seq<SStmt> {
    seq![
        SStmt::Incr { key: key2("rl:websession:token:ip:"@, ip, session), limit: 10, ttl: 60 },
        SStmt::Incr { key: key1("rl:websession:token:"@, session), limit: 30, ttl: 60 },
        SStmt::Ttl { key: key2("rl:backoff:websession:token:"@, ip, session) },
    ]
}

pub open spec fn plan_token_backoff_record_s(ip: Txt, session: Txt) -> Seq<SStmt> {
    seq![
        SStmt::BackoffFailure {
            streak: key2("rl:streak:websession:token:"@, ip, session),
            backoff: key2("rl:backoff:websession:token:"@, ip, session),
        },
    ]
}

pub open spec fn plan_token_backoff_reset_s(ip: Txt, session: Txt) -> Seq<SStmt> {
    seq![
        SStmt::ResetBackoff {
            streak: key2("rl:streak:websession:token:"@, ip, session),
            backoff: key2("rl:backoff:websession:token:"@, ip, session),
        },
    ]
}

pub open spec fn plan_poll_limit_s(ip: Txt) -> Seq<SStmt> {
    seq![SStmt::Incr { key: key1("rl:websession:poll:ip:"@, ip), limit: 120, ttl: 60 }]
}

pub open spec fn plan_keys_limit_s(user: Txt) -> Seq<SStmt> {
    seq![SStmt::Incr { key: key1("rl:websession:keys:user:"@, user), limit: 60, ttl: 60 }]
}

pub open spec fn plan_token_claim_s(session: Txt) -> Seq<SStmt> {
    seq![
        SStmt::SetExNxByte {
            key: key1("web_session:token_issued:"@, session),
            value: 1,
            ttl: WEB_SESSION_MAX_TTL_SECS,
        },
    ]
}

pub open spec fn plan_token_sentinel_s(session: Txt) -> Seq<SStmt> {
    seq![SStmt::Exists { key: key1("device:revoked:"@, session) }]
}

pub open spec fn plan_token_release_s(session: Txt) -> Seq<SStmt> {
    seq![SStmt::Delete { key: key1("web_session:token_issued:"@, session) }]
}

// ════════════════════════════════════════════════════════════════════════════
// 3. Spec classifiers
// ════════════════════════════════════════════════════════════════════════════

pub open spec fn classify_logout_s(o: Seq<StoreOutcome>) -> LogoutObservation {
    if o.len() == 1 {
        match o[0] {
            StoreOutcome::Applied => LogoutObservation::Applied,
            StoreOutcome::Failed => LogoutObservation::StorageFailed,
        }
    } else {
        LogoutObservation::StorageFailed
    }
}

pub open spec fn classify_lockout_device_s(
    o: Seq<StoreOutcome>,
) -> crate::revocation_driver::LockoutObservation {
    if o.len() == 2 && o[0] == StoreOutcome::Applied && o[1] == StoreOutcome::Applied {
        crate::revocation_driver::LockoutObservation::Applied
    } else {
        crate::revocation_driver::LockoutObservation::StorageFailed
    }
}

pub open spec fn classify_scan_s(o: IdsOutcome) -> ScanObservation {
    match o {
        IdsOutcome::Ids(_) => ScanObservation::Rows,
        IdsOutcome::Failed => ScanObservation::QueryFailed,
    }
}

pub open spec fn classify_transaction_s(o: WriteOutcome) -> TransactionObservation {
    match o {
        WriteOutcome::Applied(_) => TransactionObservation::Begun,
        WriteOutcome::Failed => TransactionObservation::Failed,
    }
}

pub open spec fn classify_table_delete_s(o: WriteOutcome) -> TableDeleteObservation {
    match o {
        WriteOutcome::Applied(_) => TableDeleteObservation::Deleted,
        WriteOutcome::Failed => TableDeleteObservation::Failed,
    }
}

pub open spec fn classify_users_delete_s(o: WriteOutcome) -> UsersDeleteObservation {
    match o {
        WriteOutcome::Applied(n) => if n == 0 {
            UsersDeleteObservation::Absent
        } else {
            UsersDeleteObservation::Deleted
        },
        WriteOutcome::Failed => UsersDeleteObservation::Failed,
    }
}

pub open spec fn classify_commit_s(o: WriteOutcome) -> CommitObservation {
    match o {
        WriteOutcome::Applied(_) => CommitObservation::Committed,
        WriteOutcome::Failed => CommitObservation::Failed,
    }
}

pub open spec fn classify_target_s(caller: Txt, o: ReadOutcome<TargetRowView>) -> DeviceLookupObservation {
    match o {
        ReadOutcome::Row(Some(row)) => DeviceLookupObservation::Present(TargetObservation {
            same_account: match row.user_id {
                Some(owner) => owner@ == caller,
                None => false,
            },
            already_revoked: match row.revoked {
                Some(revoked) => revoked != 0,
                None => false,
            },
        }),
        ReadOutcome::Row(None) => DeviceLookupObservation::Absent,
        ReadOutcome::Failed => DeviceLookupObservation::QueryFailed,
    }
}

pub open spec fn classify_record_s(o: WriteOutcome) -> RecordObservation {
    match o {
        WriteOutcome::Applied(_) => RecordObservation::Updated,
        WriteOutcome::Failed => RecordObservation::Failed,
    }
}

pub open spec fn classify_cascade_s(ok: bool) -> CascadeObservation {
    if ok {
        CascadeObservation::Completed
    } else {
        CascadeObservation::StorageFailed
    }
}

pub open spec fn classify_login_challenge_s(o: TakeOutcome, expected: Txt) -> ChallengeObservation {
    match o {
        TakeOutcome::Taken(Some(value)) => if value@ == expected {
            ChallengeObservation::Observed(ChallengeConsumption::Accepted)
        } else {
            ChallengeObservation::Observed(ChallengeConsumption::WrongPurpose)
        },
        TakeOutcome::Taken(None) => ChallengeObservation::Observed(ChallengeConsumption::Missing),
        TakeOutcome::Failed => ChallengeObservation::StorageFailed,
    }
}

pub open spec fn classify_login_device_s(o: DeviceReadOutcome) -> DeviceObservation {
    match o {
        DeviceReadOutcome::Row => DeviceObservation::Present,
        DeviceReadOutcome::Undecodable => DeviceObservation::ParseFailed,
        DeviceReadOutcome::Missing => DeviceObservation::Absent,
        DeviceReadOutcome::Failed => DeviceObservation::QueryFailed,
    }
}

pub open spec fn classify_failure_counter_s(o: Seq<StoreOutcome>) -> FailureRecordObservation {
    FailureRecordObservation { fallback_counter_ok: o.len() == 1 && o[0] == StoreOutcome::Applied }
}

pub open spec fn classify_backoff_reset_s(o: StoreOutcome) -> BackoffResetObservation {
    match o {
        StoreOutcome::Applied => BackoffResetObservation::Reset,
        StoreOutcome::Failed => BackoffResetObservation::StorageFailed,
    }
}

pub open spec fn classify_track_jti_s(o: StoreOutcome) -> TokenTrackObservation {
    match o {
        StoreOutcome::Applied => TokenTrackObservation::Tracked,
        StoreOutcome::Failed => TokenTrackObservation::Failed,
    }
}

pub open spec fn classify_challenge_rate_limit_s(o: StoreOutcome) -> RateLimitObservation {
    match o {
        StoreOutcome::Applied => RateLimitObservation::Allowed,
        StoreOutcome::Failed => RateLimitObservation::Denied,
    }
}

pub open spec fn classify_store_nonce_s(o: NxOutcome) -> StoreObservation {
    match o {
        NxOutcome::Inserted => StoreObservation::Inserted,
        NxOutcome::KeyExists => StoreObservation::KeyExists,
        NxOutcome::Failed => StoreObservation::Failed,
    }
}

pub open spec fn classify_registration_rate_limit_s(
    o: StoreOutcome,
) -> crate::registration_driver::RateLimitObservation {
    match o {
        StoreOutcome::Applied => crate::registration_driver::RateLimitObservation::Allowed,
        StoreOutcome::Failed => crate::registration_driver::RateLimitObservation::Denied,
    }
}

pub open spec fn classify_registration_transaction_s(
    o: WriteOutcome,
) -> crate::registration_driver::TransactionObservation {
    match o {
        WriteOutcome::Applied(_) => crate::registration_driver::TransactionObservation::Begun,
        WriteOutcome::Failed => crate::registration_driver::TransactionObservation::Failed,
    }
}

pub open spec fn classify_registration_commit_s(
    o: WriteOutcome,
) -> crate::registration_driver::CommitObservation {
    match o {
        WriteOutcome::Applied(_) => crate::registration_driver::CommitObservation::Committed,
        WriteOutcome::Failed => crate::registration_driver::CommitObservation::Failed,
    }
}

pub open spec fn classify_account_count_s(o: CountOutcome) -> BudgetObservation {
    match o {
        CountOutcome::Count(count) => BudgetObservation::Counted { count },
        CountOutcome::Failed => BudgetObservation::QueryFailed,
    }
}

pub open spec fn classify_insert_s(o: WriteOutcome) -> InsertObservation {
    match o {
        WriteOutcome::Applied(_) => InsertObservation::Inserted,
        WriteOutcome::Failed => InsertObservation::Failed,
    }
}

pub open spec fn classify_registration_track_s(o: StoreOutcome) -> TrackObservation {
    match o {
        StoreOutcome::Applied => TrackObservation::Tracked,
        StoreOutcome::Failed => TrackObservation::Failed,
    }
}

pub open spec fn classify_start_insert_s(o: WriteOutcome) -> StartInsertObservation {
    match o {
        WriteOutcome::Applied(_) => StartInsertObservation::Inserted,
        WriteOutcome::Failed => StartInsertObservation::Failed,
    }
}

pub open spec fn classify_grant_update_s(o: WriteOutcome) -> GrantUpdateObservation {
    match o {
        WriteOutcome::Applied(n) => if n == 0 {
            GrantUpdateObservation::Conflict
        } else {
            GrantUpdateObservation::Updated
        },
        WriteOutcome::Failed => GrantUpdateObservation::Failed,
    }
}

pub open spec fn classify_token_claim_s(o: NxOutcome) -> TokenClaimObservation {
    match o {
        NxOutcome::Inserted => TokenClaimObservation::Claimed,
        NxOutcome::KeyExists => TokenClaimObservation::AlreadyClaimed,
        NxOutcome::Failed => TokenClaimObservation::StorageFailed,
    }
}

pub open spec fn classify_token_issue_s(
    issued: bool,
    sentinel: ExistsOutcome,
    tracked_outcome: StoreOutcome,
) -> TokenIssueObservation {
    if issued && sentinel == ExistsOutcome::Absent && tracked_outcome == StoreOutcome::Applied {
        TokenIssueObservation::Issued
    } else if sentinel == ExistsOutcome::Present {
        TokenIssueObservation::Revoked
    } else {
        TokenIssueObservation::Failed
    }
}

pub open spec fn classify_token_release_s(o: StoreOutcome) -> TokenReleaseObservation {
    match o {
        StoreOutcome::Applied => TokenReleaseObservation::Released,
        StoreOutcome::Failed => TokenReleaseObservation::StorageFailed,
    }
}

pub open spec fn classify_lockout_session_s(o: StoreOutcome) -> DeleteSentinelObservation {
    match o {
        StoreOutcome::Applied => DeleteSentinelObservation::Applied,
        StoreOutcome::Failed => DeleteSentinelObservation::StorageFailed,
    }
}

pub open spec fn classify_revoke_session_s(o: WriteOutcome) -> DeleteRecordObservation {
    match o {
        WriteOutcome::Applied(_) => DeleteRecordObservation::Updated,
        WriteOutcome::Failed => DeleteRecordObservation::Failed,
    }
}

pub open spec fn classify_session_lookup_s(o: ReadOutcome<SessionRowView>) -> SessionLookup {
    match o {
        ReadOutcome::Row(Some(row)) => SessionLookup::Row(row),
        ReadOutcome::Row(None) => SessionLookup::Absent,
        ReadOutcome::Failed => SessionLookup::QueryFailed,
    }
}

pub open spec fn cleaned_rows_s(o: WriteOutcome) -> u64 {
    match o {
        WriteOutcome::Applied(rows) => rows,
        WriteOutcome::Failed => 0,
    }
}

pub open spec fn classify_cleanup_s(a: WriteOutcome, b: WriteOutcome, c: WriteOutcome) -> CleanupReport {
    CleanupReport { revoked: cleaned_rows_s(a), expired: cleaned_rows_s(b), pending: cleaned_rows_s(c) }
}

/// `Allowed` exactly when a limiter plan of `n` statements ran all of them.
pub open spec fn classify_limit_s(o: Seq<StoreOutcome>, n: nat) -> LimitObservation {
    if o.len() == n && (forall|i: int| 0 <= i < n ==> o[i] == StoreOutcome::Applied) {
        LimitObservation::Allowed
    } else {
        LimitObservation::Denied
    }
}

pub open spec fn classify_token_failure_record_s(o: StoreOutcome) -> TokenFailureRecordObservation {
    match o {
        StoreOutcome::Applied => TokenFailureRecordObservation::Recorded,
        StoreOutcome::Failed => TokenFailureRecordObservation::StorageFailed,
    }
}

pub open spec fn classify_capsule_clear_s(o: WriteOutcome) -> CapsuleClearObservation {
    match o {
        WriteOutcome::Applied(n) => if n == 0 {
            CapsuleClearObservation::AlreadyCollected
        } else {
            CapsuleClearObservation::Cleared
        },
        WriteOutcome::Failed => CapsuleClearObservation::StorageFailed,
    }
}

pub open spec fn classify_session_keys_s(o: ReadOutcome<SessionKeysView>) -> SessionKeysLookup {
    match o {
        ReadOutcome::Row(Some(view)) => SessionKeysLookup::Row(view),
        ReadOutcome::Row(None) => SessionKeysLookup::Absent,
        ReadOutcome::Failed => SessionKeysLookup::QueryFailed,
    }
}

/// `get_sessions_list`: exactly the rows the query returned, none for no row,
/// or the error.
pub open spec fn classify_sessions_list_ok(
    o: ReadOutcome<Vec<SessionListRowView>>,
    r: SessionsList,
) -> bool {
    match (o, r) {
        (ReadOutcome::Row(Some(rows)), SessionsList::Rows(v)) => v@ == rows@,
        (ReadOutcome::Row(None), SessionsList::Rows(v)) => v@.len() == 0,
        (ReadOutcome::Failed, SessionsList::QueryFailed) => true,
        _ => false,
    }
}

// ════════════════════════════════════════════════════════════════════════════
// 4. The store model
// ════════════════════════════════════════════════════════════════════════════
//
// - Every table is a finite sequence of `(UNIQUE id, row)` pairs, so "every
//   starting database" is every such sequence. A delete by column removes
//   exactly the matching rows; an update by id rewrites the matching row or
//   none; a delete by id reports whether its key was present.
// - The store is a key-value map, a set map, the revoked JTIs and the
//   limiter counters. TTLs are abstracted away (a scheduler choice).
// - What this model trusts, and `vela-server/src/auth/session_conformance.rs`
//   checks against a real database and a real store: these statement
//   meanings, statement atomicity, the rendering of each typed statement to
//   SQL or a store call, and the decoding of result rows into views.

/// A table: unique id/row pairs.
pub type Tbl<A> = Seq<(Txt, A)>;

/// The row with key `k`, if any: `WHERE id = ?`.
pub open spec fn lookup<A>(t: Tbl<A>, k: Txt) -> Option<A>
    decreases t.len(),
{
    if t.len() == 0 {
        None
    } else if t[0].0 == k {
        Some(t[0].1)
    } else {
        lookup(t.drop_first(), k)
    }
}

/// `INSERT` of a fresh key.
pub open spec fn insert_row<A>(t: Tbl<A>, k: Txt, v: A) -> Tbl<A> {
    seq![(k, v)] + t
}

/// `DELETE FROM t WHERE id = ?`.
pub open spec fn erase_row<A>(t: Tbl<A>, k: Txt) -> Tbl<A> {
    t.filter(|kv: (Txt, A)| kv.0 != k)
}

/// `DELETE FROM t WHERE <row predicate>`.
pub open spec fn delete_rows<A>(p: spec_fn(A) -> bool, t: Tbl<A>) -> Tbl<A> {
    t.filter(|kv: (Txt, A)| !p(kv.1))
}

/// How many rows `delete_rows p t` removes: the exact count a `DELETE`
/// returns.
pub open spec fn delete_count<A>(p: spec_fn(A) -> bool, t: Tbl<A>) -> nat {
    t.filter(|kv: (Txt, A)| p(kv.1)).len()
}

/// `SELECT id FROM t WHERE <row predicate>`.
pub open spec fn ids_of<A>(p: spec_fn(A) -> bool, t: Tbl<A>) -> Seq<Txt> {
    t.filter(|kv: (Txt, A)| p(kv.1)).map_values(|kv: (Txt, A)| kv.0)
}

/// `UPDATE t SET <f> WHERE id = ?`.
pub open spec fn update_rows<A>(t: Tbl<A>, k: Txt, f: spec_fn(A) -> A) -> Tbl<A> {
    t.map_values(|kv: (Txt, A)| if kv.0 == k { (kv.0, f(kv.1)) } else { kv })
}

/// `UPDATE t SET <f> WHERE <row predicate>`.
pub open spec fn update_where<A>(t: Tbl<A>, p: spec_fn(A) -> bool, f: spec_fn(A) -> A) -> Tbl<A> {
    t.map_values(|kv: (Txt, A)| if p(kv.1) { (kv.0, f(kv.1)) } else { kv })
}

/// The value every executor writes to a marker key.
pub open spec fn v_one() -> Txt {
    "1"@
}

pub open spec fn v_revoked() -> Txt {
    "revoked"@
}

pub open spec fn v_pending() -> Txt {
    "pending"@
}

pub open spec fn v_granted() -> Txt {
    "granted"@
}

/// The `users` columns the session statements read or write.
pub ghost struct UserRow {
    pub share_ek: Option<Txt>,
    pub share_ek_since: Option<Txt>,
    pub created_at: Txt,
    /// Non-`None` while a rekey is in progress; the grant CAS refuses it.
    pub rekey_state: Option<Txt>,
    /// The account's vault-key epoch; the grant CAS binds the declared one.
    pub key_epoch: i64,
}

/// The `devices` columns the session statements read or write.
pub ghost struct DeviceRow {
    pub user: Txt,
    pub revoked: i64,
    pub hybrid_ek: Txt,
    pub hybrid_vk: Txt,
    pub last_active: Option<Txt>,
    pub name: Txt,
    pub kind: Txt,
    pub revoked_at: Option<Txt>,
    pub revoked_by: Option<Txt>,
}

/// The `web_sessions` columns the session statements read or write.
pub ghost struct SessionRow {
    pub user: Option<Txt>,
    pub approver: Option<Txt>,
    pub status: Txt,
    pub capsule: Option<Txt>,
    pub approved_by: Option<Txt>,
    pub mode: Option<Txt>,
    pub key_epoch: Option<i64>,
    pub expires_at: Option<Txt>,
    pub poll_secret_hash: Option<Txt>,
    pub ephemeral_pk: Txt,
    pub web_vk: Option<Txt>,
    pub link_nonce: Option<Txt>,
    pub created_at: Txt,
    /// The instant `expires_at` denotes, so cleanup's `expires_at < ?` is
    /// decided without text ordering (conformance pins the pairing).
    pub expires_secs: Option<nat>,
    /// The instant `created_at` denotes.
    pub created_secs: nat,
}

/// A `share_inbox` or `shared_items` row.
pub ghost struct MailRow {
    pub sender: Txt,
    pub recipient: Txt,
}

/// A `sends`, `vault_chunks` or `oram_buckets` row.
pub ghost struct OwnedRow {
    pub user: Txt,
}

pub ghost struct Db {
    pub users: Tbl<UserRow>,
    pub devices: Tbl<DeviceRow>,
    pub sessions: Tbl<SessionRow>,
    pub inbox: Tbl<MailRow>,
    pub items: Tbl<MailRow>,
    pub sends: Tbl<OwnedRow>,
    pub chunks: Tbl<OwnedRow>,
    pub buckets: Tbl<OwnedRow>,
}

/// What a write statement's row count means to the handler. `WroteOne` and
/// `WroteAbsent` are a by-id statement's one-or-zero rows; `WroteConflict` is
/// an `INSERT` whose `UNIQUE` id was taken (the handler sees a failure);
/// `WroteRows(n)` is a `DELETE` whose exact count the handler reads.
pub ghost enum WriteResult {
    Wrote,
    WroteOne,
    WroteAbsent,
    WroteConflict,
    WroteRows(nat),
}

/// A web session the cascade may end: approved by `dev`, owned by `usr`, and
/// not already revoked.
pub open spec fn live_approved(dev: Txt, usr: Txt, r: SessionRow) -> bool {
    r.approved_by == Some(dev) && r.user == Some(usr) && r.status != v_revoked()
}

pub open spec fn session_of_account(acct: Txt, r: SessionRow) -> bool {
    r.user == Some(acct) || r.approver == Some(acct)
}

pub open spec fn mail_of_account(acct: Txt, r: MailRow) -> bool {
    r.recipient == acct || r.sender == acct
}

pub open spec fn st_web_sessions(d: Db, acct: Txt) -> Db {
    Db { sessions: delete_rows(|r: SessionRow| session_of_account(acct, r), d.sessions), ..d }
}

pub open spec fn st_share_inbox(d: Db, acct: Txt) -> Db {
    Db { inbox: delete_rows(|r: MailRow| mail_of_account(acct, r), d.inbox), ..d }
}

pub open spec fn st_shared_items(d: Db, acct: Txt) -> Db {
    Db { items: delete_rows(|r: MailRow| mail_of_account(acct, r), d.items), ..d }
}

pub open spec fn st_sends(d: Db, acct: Txt) -> Db {
    Db { sends: delete_rows(|r: OwnedRow| r.user == acct, d.sends), ..d }
}

pub open spec fn st_vault_chunks(d: Db, acct: Txt) -> Db {
    Db { chunks: delete_rows(|r: OwnedRow| r.user == acct, d.chunks), ..d }
}

pub open spec fn st_oram_buckets(d: Db, acct: Txt) -> Db {
    Db { buckets: delete_rows(|r: OwnedRow| r.user == acct, d.buckets), ..d }
}

pub open spec fn st_devices_of_user(d: Db, acct: Txt) -> Db {
    Db { devices: delete_rows(|r: DeviceRow| r.user == acct, d.devices), ..d }
}

pub open spec fn st_delete_user(d: Db, acct: Txt) -> Db {
    Db { users: erase_row(d.users, acct), ..d }
}

/// The `devices` row after `UPDATE ... SET revoked = 1 WHERE id = ?`.
pub open spec fn revoked_device_row(now: Txt, revoker: Txt, r: DeviceRow) -> DeviceRow {
    DeviceRow { revoked: 1, revoked_at: Some(now), revoked_by: Some(revoker), ..r }
}

pub open spec fn st_revoke_device(d: Db, dev: Txt, now: Txt, revoker: Txt) -> Db {
    Db { devices: update_rows(d.devices, dev, |r: DeviceRow| revoked_device_row(now, revoker, r)), ..d }
}

/// The login's best-effort last-active stamp. The named form also rewrites
/// the name and type; the plain form only stamps the time.
pub open spec fn login_stamp(d: Db, dev: Txt, now: Txt, nm: Option<Txt>, kd: Option<Txt>) -> Db {
    match (nm, kd) {
        (Some(n), Some(k)) => Db {
            devices: update_rows(
                d.devices,
                dev,
                |r: DeviceRow| DeviceRow { last_active: Some(now), name: n, kind: k, ..r },
            ),
            ..d
        },
        _ => Db {
            devices: update_rows(d.devices, dev, |r: DeviceRow| DeviceRow { last_active: Some(now), ..r }),
            ..d
        },
    }
}

/// A web session the cascade ends: revoked with its capsule dropped.
pub open spec fn revoked_session(r: SessionRow) -> SessionRow {
    SessionRow { status: v_revoked(), capsule: None, ..r }
}

pub open spec fn st_revoke_approved(d: Db, dev: Txt, usr: Txt) -> Db {
    Db {
        sessions: update_where(d.sessions, |r: SessionRow| live_approved(dev, usr, r), |r: SessionRow| revoked_session(r)),
        ..d
    }
}

/// The `users` row one registration inserts.
pub open spec fn inserted_user(now: Txt, ek: Txt, since: Txt) -> UserRow {
    UserRow { share_ek: Some(ek), share_ek_since: Some(since), created_at: now, rekey_state: None, key_epoch: 1 }
}

/// The `devices` row one registration inserts.
pub open spec fn inserted_device(usr: Txt, now: Txt, nm: Txt, kd: Txt, ek: Txt, vk: Txt) -> DeviceRow {
    DeviceRow {
        user: usr,
        revoked: 0,
        hybrid_ek: ek,
        hybrid_vk: vk,
        last_active: Some(now),
        name: nm,
        kind: kd,
        revoked_at: None,
        revoked_by: None,
    }
}

pub open spec fn st_insert_user(d: Db, usr: Txt, now: Txt, ek: Txt, since: Txt) -> Db {
    Db { users: insert_row(d.users, usr, inserted_user(now, ek, since)), ..d }
}

pub open spec fn st_insert_device(d: Db, dev: Txt, usr: Txt, now: Txt, nm: Txt, kd: Txt, ek: Txt, vk: Txt) -> Db {
    Db { devices: insert_row(d.devices, dev, inserted_device(usr, now, nm, kd, ek, vk)), ..d }
}

/// The row `start` inserts: the committed approver, `user_id` and every grant
/// field still NULL; the browser's key material and the creation instant.
pub open spec fn inserted_pending_session(
    approver: Txt,
    poll_hash: Txt,
    ephemeral_pk: Txt,
    web_vk: Txt,
    link_nonce: Txt,
    created_at: Txt,
    created_secs: u64,
) -> SessionRow {
    SessionRow {
        user: None,
        approver: Some(approver),
        status: v_pending(),
        capsule: None,
        approved_by: None,
        mode: None,
        key_epoch: None,
        expires_at: None,
        poll_secret_hash: Some(poll_hash),
        ephemeral_pk,
        web_vk: Some(web_vk),
        link_nonce: Some(link_nonce),
        created_at,
        expires_secs: None,
        created_secs: created_secs as nat,
    }
}

/// The SQL guard of the grant CAS: the session is pending for this approver,
/// the account exists and is not mid-rekey at the declared epoch, and the
/// approving device is stored, owned by the account and unrevoked.
pub open spec fn grant_guard(d: Db, sess: Txt, usr: Txt, dev: Txt, epoch: i64) -> bool {
    match (lookup(d.sessions, sess), lookup(d.users, usr), lookup(d.devices, dev)) {
        (Some(r), Some(u), Some(dv)) => r.status == v_pending() && r.approver == Some(usr)
            && u.rekey_state is None && u.key_epoch == epoch && dv.user == usr && dv.revoked == 0,
        _ => false,
    }
}

/// The row the CAS publishes: the grant fields set, every other column kept.
pub open spec fn granted_session(
    r: SessionRow,
    usr: Txt,
    dev: Txt,
    mode: Txt,
    capsule: Txt,
    expires: Txt,
    epoch: i64,
    expires_secs: u64,
) -> SessionRow {
    SessionRow {
        user: Some(usr),
        mode: Some(mode),
        status: v_granted(),
        capsule: Some(capsule),
        approved_by: Some(dev),
        key_epoch: Some(epoch),
        expires_at: Some(expires),
        expires_secs: Some(expires_secs as nat),
        ..r
    }
}

pub open spec fn st_grant_session(
    d: Db,
    sess: Txt,
    usr: Txt,
    dev: Txt,
    mode: Txt,
    capsule: Txt,
    expires: Txt,
    epoch: i64,
    expires_secs: u64,
) -> Db {
    Db {
        sessions: update_rows(
            d.sessions,
            sess,
            |r: SessionRow| granted_session(r, usr, dev, mode, capsule, expires, epoch, expires_secs),
        ),
        ..d
    }
}

pub open spec fn st_revoke_session(d: Db, sess: Txt) -> Db {
    Db { sessions: update_rows(d.sessions, sess, |r: SessionRow| revoked_session(r)), ..d }
}

pub open spec fn is_revoked_row(r: SessionRow) -> bool {
    r.status == v_revoked()
}

pub open spec fn is_expired_row(now_secs: u64, r: SessionRow) -> bool {
    match r.expires_secs {
        Some(e) => e < now_secs as nat,
        None => false,
    }
}

pub open spec fn is_stale_pending_row(cutoff_secs: u64, r: SessionRow) -> bool {
    r.status == v_pending() && r.created_secs < cutoff_secs as nat
}

pub open spec fn st_clear_capsule(d: Db, sess: Txt) -> Db {
    Db { sessions: update_rows(d.sessions, sess, |r: SessionRow| SessionRow { capsule: None, ..r }), ..d }
}

/// One write statement on a state, or `None` for a read or `Commit`.
pub open spec fn exec_stmt(d: Db, s: SSql) -> Option<(WriteResult, Db)> {
    match s {
        SSql::DeleteWebSessionsByUser { user } => Some((WriteResult::Wrote, st_web_sessions(d, user))),
        SSql::DeleteShareInboxByUser { user } => Some((WriteResult::Wrote, st_share_inbox(d, user))),
        SSql::DeleteSharedItemsByUser { user } => Some((WriteResult::Wrote, st_shared_items(d, user))),
        SSql::DeleteSendsByOwner { owner } => Some((WriteResult::Wrote, st_sends(d, owner))),
        SSql::DeleteVaultChunksByUser { user } => Some((WriteResult::Wrote, st_vault_chunks(d, user))),
        SSql::DeleteOramBucketsByUser { user } => Some((WriteResult::Wrote, st_oram_buckets(d, user))),
        SSql::DeleteDevicesByUser { user } => Some((WriteResult::Wrote, st_devices_of_user(d, user))),
        SSql::DeleteUserById { user } => match lookup(d.users, user) {
            Some(_) => Some((WriteResult::WroteOne, st_delete_user(d, user))),
            None => Some((WriteResult::WroteAbsent, d)),
        },
        SSql::RevokeDeviceRecord { now, revoked_by, device_id } =>
            Some((WriteResult::Wrote, st_revoke_device(d, device_id, now, revoked_by))),
        SSql::RevokeWebSessionsApprovedBy { device_id, user } =>
            Some((WriteResult::Wrote, st_revoke_approved(d, device_id, user))),
        SSql::UpdateDeviceLastActive { now, device_id } =>
            Some((WriteResult::Wrote, login_stamp(d, device_id, now, None, None))),
        SSql::UpdateDeviceLastActiveNamed { now, name, kind, device_id } =>
            Some((WriteResult::Wrote, login_stamp(d, device_id, now, Some(name), Some(kind)))),
        SSql::InsertUser { user, now, share_ek, share_ek_since } => match lookup(d.users, user) {
            Some(_) => Some((WriteResult::WroteConflict, d)),
            None => Some((WriteResult::Wrote, st_insert_user(d, user, now, share_ek, share_ek_since))),
        },
        SSql::InsertDevice { device, user, name, kind, now, ek, vk } => match lookup(d.devices, device) {
            Some(_) => Some((WriteResult::WroteConflict, d)),
            None => Some((WriteResult::Wrote, st_insert_device(d, device, user, now, name, kind, ek, vk))),
        },
        SSql::InsertPendingSession {
            session,
            approver,
            poll_secret_hash,
            ephemeral_pk,
            web_vk,
            link_nonce,
            now,
            now_secs,
        } => match lookup(d.sessions, session) {
            Some(_) => Some((WriteResult::WroteConflict, d)),
            None => Some((
                WriteResult::Wrote,
                Db {
                    sessions: insert_row(
                        d.sessions,
                        session,
                        inserted_pending_session(approver, poll_secret_hash, ephemeral_pk, web_vk, link_nonce, now, now_secs),
                    ),
                    ..d
                },
            )),
        },
        SSql::GrantWebSession { session, user, device, mode, capsule, expires_at, epoch, expires_secs } =>
            if grant_guard(d, session, user, device, epoch) {
                Some((
                    WriteResult::WroteOne,
                    st_grant_session(d, session, user, device, mode, capsule, expires_at, epoch, expires_secs),
                ))
            } else {
                Some((WriteResult::WroteAbsent, d))
            },
        SSql::RevokeSessionById { session } => match lookup(d.sessions, session) {
            Some(_) => Some((WriteResult::WroteOne, st_revoke_session(d, session))),
            None => Some((WriteResult::WroteAbsent, d)),
        },
        SSql::DeleteRevokedWebSessions => Some((
            WriteResult::WroteRows(delete_count(|r: SessionRow| is_revoked_row(r), d.sessions)),
            Db { sessions: delete_rows(|r: SessionRow| is_revoked_row(r), d.sessions), ..d },
        )),
        SSql::DeleteExpiredWebSessions { now, now_secs } => Some((
            WriteResult::WroteRows(delete_count(|r: SessionRow| is_expired_row(now_secs, r), d.sessions)),
            Db { sessions: delete_rows(|r: SessionRow| is_expired_row(now_secs, r), d.sessions), ..d },
        )),
        SSql::DeleteStalePendingWebSessions { cutoff, cutoff_secs } => Some((
            WriteResult::WroteRows(delete_count(|r: SessionRow| is_stale_pending_row(cutoff_secs, r), d.sessions)),
            Db { sessions: delete_rows(|r: SessionRow| is_stale_pending_row(cutoff_secs, r), d.sessions), ..d },
        )),
        SSql::ClearSessionCapsule { session } => match lookup(d.sessions, session) {
            Some(r) => if r.capsule is Some {
                Some((WriteResult::WroteOne, st_clear_capsule(d, session)))
            } else {
                Some((WriteResult::WroteAbsent, d))
            },
            None => Some((WriteResult::WroteAbsent, d)),
        },
        _ => None,
    }
}

/// The state after one write statement (a rejected statement changes nothing).
pub open spec fn exec_write(d: Db, s: SSql) -> Db {
    match exec_stmt(d, s) {
        Some((_, d2)) => d2,
        None => d,
    }
}

/// A count as the `u64` a real table returns (every real count fits).
pub open spec fn u64_of_nat(n: nat) -> u64 {
    (n % 18446744073709551616) as u64
}

/// The outcome the handler records for a statement it ran.
pub open spec fn outcome_of(w: WriteResult) -> WriteOutcome {
    match w {
        WriteResult::Wrote => WriteOutcome::Applied(1),
        WriteResult::WroteOne => WriteOutcome::Applied(1),
        WriteResult::WroteAbsent => WriteOutcome::Applied(0),
        WriteResult::WroteConflict => WriteOutcome::Failed,
        WriteResult::WroteRows(n) => WriteOutcome::Applied(u64_of_nat(n)),
    }
}

/// The k-th statement is the injected failure.
pub open spec fn faulted(f: Option<nat>, k: nat) -> bool {
    match f {
        Some(j) => j == k,
        None => false,
    }
}

/// No statement among the first `n` is the injected failure.
pub open spec fn no_fault_in(f: Option<nat>, n: nat) -> bool {
    match f {
        Some(k) => k >= n,
        None => true,
    }
}

/// A plan inside an open transaction that stops at the first statement the
/// handler saw fail (an injection, a rejected statement or a duplicate
/// `UNIQUE` id) and leaves the state the transaction began from. `Commit`
/// publishes the working state.
pub open spec fn run_tx_checked(pre: Db, work: Db, stmts: Seq<SSql>, k: nat, f: Option<nat>) -> (Seq<WriteOutcome>, Db)
    decreases stmts.len(),
{
    if stmts.len() == 0 {
        (seq![], work)
    } else if faulted(f, k) {
        (seq![WriteOutcome::Failed], pre)
    } else if stmts[0] == SSql::Commit {
        let r = run_tx_checked(pre, work, stmts.drop_first(), k + 1, f);
        (seq![WriteOutcome::Applied(0)] + r.0, r.1)
    } else {
        match exec_stmt(work, stmts[0]) {
            None => (seq![WriteOutcome::Failed], pre),
            Some((w, w2)) => if outcome_of(w) == WriteOutcome::Failed {
                (seq![WriteOutcome::Failed], pre)
            } else {
                let r = run_tx_checked(pre, w2, stmts.drop_first(), k + 1, f);
                (seq![outcome_of(w)] + r.0, r.1)
            },
        }
    }
}

// ── The store ──────────────────────────────────────────────────────────────

/// A key-value map (`set_ex` targets), a set map (`device:jtis:` targets),
/// every JTI the lockout helper has marked, and the limiter counters.
pub ghost struct Store {
    pub kv: spec_fn(Txt) -> Option<Txt>,
    pub sets: spec_fn(Txt) -> Seq<Txt>,
    pub revoked: Seq<Txt>,
    pub counters: spec_fn(Txt) -> nat,
    pub streaks: spec_fn(Txt) -> nat,
}

pub open spec fn kv_set(m: spec_fn(Txt) -> Option<Txt>, k: Txt, v: Option<Txt>) -> spec_fn(Txt) -> Option<Txt> {
    |k2: Txt| if k2 == k { v } else { m(k2) }
}

pub open spec fn cnt_set(c: spec_fn(Txt) -> nat, k: Txt, n: nat) -> spec_fn(Txt) -> nat {
    |k2: Txt| if k2 == k { n } else { c(k2) }
}

/// One store statement.
pub open spec fn exec_store(s: Store, st: SStmt) -> Store {
    match st {
        SStmt::SetEx { key, .. } => Store { kv: kv_set(s.kv, key, Some(v_one())), ..s },
        SStmt::RevokeJtis { device } => Store {
            sets: |k: Txt| if k == device { Seq::<Txt>::empty() } else { (s.sets)(k) },
            revoked: s.revoked + (s.sets)(device),
            ..s
        },
        SStmt::Take { key } => Store { kv: kv_set(s.kv, key, None), ..s },
        SStmt::Incr { key, .. } => Store { counters: cnt_set(s.counters, key, (s.counters)(key) + 1), ..s },
        SStmt::BackoffFailure { streak, backoff } => Store {
            streaks: cnt_set(s.streaks, streak, (s.streaks)(streak) + 1),
            kv: if (s.streaks)(streak) + 1 >= 3 { kv_set(s.kv, backoff, Some(v_one())) } else { s.kv },
            ..s
        },
        SStmt::ResetBackoff { streak, backoff } => Store {
            streaks: cnt_set(s.streaks, streak, 0),
            kv: kv_set(s.kv, backoff, None),
            ..s
        },
        SStmt::AddMember { key, member, .. } => Store {
            sets: |k: Txt| if k == key { seq![member] + (s.sets)(key) } else { (s.sets)(k) },
            ..s
        },
        SStmt::SetExNx { key, value, .. } => Store {
            kv: if (s.kv)(key) is Some { s.kv } else { kv_set(s.kv, key, Some(value)) },
            ..s
        },
        SStmt::SetExNxByte { key, .. } => Store {
            kv: if (s.kv)(key) is Some { s.kv } else { kv_set(s.kv, key, Some(v_one())) },
            ..s
        },
        SStmt::Delete { key } => Store { kv: kv_set(s.kv, key, None), ..s },
        SStmt::Exists { .. } => s,
        SStmt::Ttl { .. } => s,
    }
}

/// One store statement and the outcome the handler observed. Only a fixed
/// window counter can refuse, and only a live backoff key refuses a `Ttl`
/// read; the counter grows before it reports the refusal.
pub open spec fn exec_store_out(s: Store, st: SStmt) -> (StoreOutcome, Store) {
    match st {
        SStmt::Incr { key, limit, .. } => {
            let n = (s.counters)(key) + 1;
            (
                if n <= limit as nat { StoreOutcome::Applied } else { StoreOutcome::Failed },
                Store { counters: cnt_set(s.counters, key, n), ..s },
            )
        },
        SStmt::Ttl { key } => (if (s.kv)(key) is Some { StoreOutcome::Failed } else { StoreOutcome::Applied }, s),
        _ => (StoreOutcome::Applied, exec_store(s, st)),
    }
}

/// A plan of store statements: stop at the first failure.
pub open spec fn run_store(s: Store, stmts: Seq<SStmt>, k: nat, f: Option<nat>) -> (Seq<StoreOutcome>, Store)
    decreases stmts.len(),
{
    if stmts.len() == 0 {
        (seq![], s)
    } else if faulted(f, k) {
        (seq![StoreOutcome::Failed], s)
    } else {
        let (o, s2) = exec_store_out(s, stmts[0]);
        if o == StoreOutcome::Applied {
            let r = run_store(s2, stmts.drop_first(), k + 1, f);
            (seq![StoreOutcome::Applied] + r.0, r.1)
        } else {
            (seq![StoreOutcome::Failed], s2)
        }
    }
}

/// The store after applying every statement of a plan in order.
pub open spec fn apply_all(s: Store, stmts: Seq<SStmt>) -> Store
    decreases stmts.len(),
{
    if stmts.len() == 0 {
        s
    } else {
        apply_all(exec_store_out(s, stmts[0]).1, stmts.drop_first())
    }
}

/// The first outcome of a run (plans are never empty).
pub open spec fn first_out(l: Seq<StoreOutcome>) -> StoreOutcome {
    if l.len() == 0 { StoreOutcome::Failed } else { l[0] }
}

/// The key a `SetEx` writes, or the device a `RevokeJtis` names.
pub open spec fn stmt_key(st: SStmt) -> Txt {
    match st {
        SStmt::SetEx { key, .. } => key,
        SStmt::RevokeJtis { device } => device,
        SStmt::Take { key } => key,
        SStmt::Incr { key, .. } => key,
        SStmt::AddMember { key, .. } => key,
        SStmt::SetExNx { key, .. } => key,
        SStmt::SetExNxByte { key, .. } => key,
        SStmt::Delete { key } => key,
        SStmt::Exists { key } => key,
        SStmt::Ttl { key } => key,
        SStmt::BackoffFailure { streak, .. } => streak,
        SStmt::ResetBackoff { streak, .. } => streak,
    }
}

/// The `jti:revoked:` marker the logout plan writes.
pub open spec fn logout_key(jti: Txt) -> Txt {
    stmt_key(plan_logout_s(jti)[0])
}

/// The `device:revoked:` sentinel the lockout plan writes.
pub open spec fn sentinel_key(dev: Txt) -> Txt {
    stmt_key(plan_lockout_device_s(dev)[1])
}

// ════════════════════════════════════════════════════════════════════════════
// 5. Executors: plan, run, classify
// ════════════════════════════════════════════════════════════════════════════

/// `LogoutJtiIo::revoke_jti`.
pub open spec fn logout_jti(s: Store, jti: Txt, f: Option<nat>) -> (LogoutObservation, Store) {
    let r = run_store(s, plan_logout_s(jti), 0, f);
    (classify_logout_s(r.0), r.1)
}

/// `RevokeDeviceIo::lockout_device`.
pub open spec fn lockout_device(s: Store, dev: Txt, f: Option<nat>) -> (crate::revocation_driver::LockoutObservation, Store) {
    let r = run_store(s, plan_lockout_device_s(dev), 0, f);
    (classify_lockout_device_s(r.0), r.1)
}

/// The decoding the conformance harness pins: the owner and `revoked` cells
/// are the row's.
pub open spec fn target_view_ok(v: TargetRowView, r: DeviceRow) -> bool {
    &&& v.user_id matches Some(u) && u@ == r.user
    &&& v.revoked == Some(r.revoked)
}

/// What `SELECT <target columns> FROM devices WHERE id = ?` may return: the
/// error when `failed`, else the stored row's cells or no row. The queried
/// device is the one the plan carries.
pub open spec fn read_target_ok(d: Db, st: SSql, failed: bool, out: ReadOutcome<TargetRowView>) -> bool {
    if failed {
        out is Failed
    } else {
        match st {
            SSql::SelectDeviceById { device_id } => match lookup(d.devices, device_id) {
                Some(r) => out matches ReadOutcome::Row(Some(v)) && target_view_ok(v, r),
                None => out == ReadOutcome::<TargetRowView>::Row(None),
            },
            _ => out is Failed,
        }
    }
}

/// `RevokeDeviceIo::lookup_target` on what the query returned.
pub open spec fn revoke_observe(caller: Txt, out: ReadOutcome<TargetRowView>) -> DeviceLookupObservation {
    classify_target_s(caller, out)
}

/// `RevokeDeviceIo::record_revocation`: one statement on the pool.
pub open spec fn revoke_record(d: Db, dev: Txt, now: Txt, revoker: Txt, f: Option<nat>) -> (RecordObservation, Db) {
    if faulted(f, 0) {
        (classify_record_s(WriteOutcome::Failed), d)
    } else {
        match exec_stmt(d, SSql::RevokeDeviceRecord { now, revoked_by: revoker, device_id: dev }) {
            Some((w, d2)) => (classify_record_s(outcome_of(w)), d2),
            None => (classify_record_s(WriteOutcome::Failed), d),
        }
    }
}

/// `DeleteAccountIo::begin_transaction`.
pub open spec fn begin_tx(d: Db, f: Option<nat>) -> (TransactionObservation, Db) {
    if faulted(f, 0) {
        (classify_transaction_s(WriteOutcome::Failed), d)
    } else {
        (classify_transaction_s(WriteOutcome::Applied(0)), d)
    }
}

/// `DeleteAccountIo::delete_table`: one statement on the open transaction.
pub open spec fn delete_table(d: Db, acct: Txt, table: DeletionTable, f: Option<nat>) -> (TableDeleteObservation, Db) {
    if faulted(f, 0) {
        (classify_table_delete_s(WriteOutcome::Failed), d)
    } else {
        match exec_stmt(d, plan_delete_table_s(acct, table)) {
            Some((w, d2)) => (classify_table_delete_s(outcome_of(w)), d2),
            None => (classify_table_delete_s(WriteOutcome::Failed), d),
        }
    }
}

/// `DeleteAccountIo::delete_users`: its row count is the account-existence
/// signal.
pub open spec fn delete_users(d: Db, acct: Txt, f: Option<nat>) -> (UsersDeleteObservation, Db) {
    if faulted(f, 0) {
        (classify_users_delete_s(WriteOutcome::Failed), d)
    } else {
        match exec_stmt(d, SSql::DeleteUserById { user: acct }) {
            Some((w, d2)) => (classify_users_delete_s(outcome_of(w)), d2),
            None => (classify_users_delete_s(WriteOutcome::Failed), d),
        }
    }
}

/// `DeleteAccountIo::commit`.
pub open spec fn commit_tx(d: Db, f: Option<nat>) -> (CommitObservation, Db) {
    if faulted(f, 0) {
        (classify_commit_s(WriteOutcome::Failed), d)
    } else {
        (classify_commit_s(WriteOutcome::Applied(0)), d)
    }
}

/// `DeleteAccountIo::scan_devices`, with the ids the query returns.
pub open spec fn scan_devices(d: Db, acct: Txt, v: IdsOutcome) -> (ScanObservation, Seq<Txt>) {
    (
        classify_scan_s(v),
        if v is Failed { seq![] } else { ids_of(|r: DeviceRow| r.user == acct, d.devices) },
    )
}

/// `DeleteAccountIo::scan_web_sessions`.
pub open spec fn scan_web_sessions(d: Db, acct: Txt, v: IdsOutcome) -> (ScanObservation, Seq<Txt>) {
    (
        classify_scan_s(v),
        if v is Failed { seq![] } else { ids_of(|r: SessionRow| session_of_account(acct, r), d.sessions) },
    )
}

/// A batch of per-id lockouts that continues past a failure (the deletion
/// handler ignores a lockout error); the store call counter is carried across
/// the batch so a fault lands at the one global statement it names.
pub open spec fn lockout_each(s: Store, ids: Seq<Txt>, web: bool, k: nat, f: Option<nat>) -> (Store, nat)
    decreases ids.len(),
{
    if ids.len() == 0 {
        (s, k)
    } else {
        let plan = if web { plan_lockout_web_session_s(ids[0]) } else { plan_lockout_device_s(ids[0]) };
        let r = run_store(s, plan, k, f);
        lockout_each(r.1, ids.drop_first(), web, k + r.0.len(), f)
    }
}

/// `DeleteAccountIo::lockout_devices` / `lockout_web_sessions`.
pub open spec fn lockout_scanned(s: Store, ids: Seq<Txt>, web: bool, f: Option<nat>) -> (LockoutObservation, Store) {
    (LockoutObservation::Applied, lockout_each(s, ids, web, 0, f).0)
}

// ════════════════════════════════════════════════════════════════════════════
// 6. Honesty: logout, device revocation and account deletion
// ════════════════════════════════════════════════════════════════════════════

/// The logout marker: `Applied` exactly when its one statement ran, and then
/// the marker key holds the marker value and nothing else changed; on failure
/// the store is unchanged.
pub proof fn logout_is_honest(s: Store, jti: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = logout_jti(s, jti, f);
            &&& (obs == LogoutObservation::Applied <==> no_fault_in(f, 1))
            &&& obs == LogoutObservation::Applied ==> {
                &&& (post.kv)(logout_key(jti)) == Some(v_one())
                &&& post.sets == s.sets
                &&& post.revoked == s.revoked
                &&& post.counters == s.counters
                &&& post.streaks == s.streaks
                &&& forall|k: Txt| k != logout_key(jti) ==> #[trigger] (post.kv)(k) == (s.kv)(k)
            }
            &&& obs != LogoutObservation::Applied ==> post == s
        }),
{
    reveal_with_fuel(run_store, 3);
}

/// The lockout: `Applied` exactly when both statements ran (the JTI sweep and
/// then the sentinel); on success every tracked JTI is revoked, the tracking
/// set is cleared, the sentinel holds the marker and no other key changed; on
/// failure only the JTI sweep may have run.
pub proof fn lockout_device_is_honest(s: Store, dev: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = lockout_device(s, dev, f);
            let swept = exec_store(s, SStmt::RevokeJtis { device: dev });
            &&& (obs == crate::revocation_driver::LockoutObservation::Applied <==> no_fault_in(f, 2))
            &&& obs == crate::revocation_driver::LockoutObservation::Applied ==> {
                &&& (post.kv)(sentinel_key(dev)) == Some(v_one())
                &&& (post.sets)(dev) == Seq::<Txt>::empty()
                &&& post.revoked == s.revoked + (s.sets)(dev)
                &&& forall|k: Txt| k != sentinel_key(dev) ==> #[trigger] (post.kv)(k) == (s.kv)(k)
                &&& forall|k: Txt| k != dev ==> #[trigger] (post.sets)(k) == (s.sets)(k)
            }
            &&& obs != crate::revocation_driver::LockoutObservation::Applied ==> (post == s || post == swept)
        }),
{
    reveal_with_fuel(run_store, 4);
    let plan = plan_lockout_device_s(dev);
    assert(plan.drop_first().drop_first().len() == 0);
}

/// What the stored device row says about the caller.
pub open spec fn target_truth(d: Db, caller: Txt, dev: Txt) -> DeviceLookupObservation {
    match lookup(d.devices, dev) {
        Some(r) => DeviceLookupObservation::Present(TargetObservation {
            same_account: r.user == caller,
            already_revoked: r.revoked != 0,
        }),
        None => DeviceLookupObservation::Absent,
    }
}

/// `lookup_target`: for every read the database can return, the observation
/// is the stored row's truth; a failed query is the storage failure.
pub proof fn revoke_observe_is_honest(
    d: Db,
    caller: Txt,
    dev: Txt,
    f: Option<nat>,
    out: ReadOutcome<TargetRowView>,
)
    requires
        read_target_ok(d, SSql::SelectDeviceById { device_id: dev }, faulted(f, 0), out),
    ensures
        revoke_observe(caller, out) == if faulted(f, 0) {
            DeviceLookupObservation::QueryFailed
        } else {
            target_truth(d, caller, dev)
        },
{
}

/// The durable revocation record: `Updated` exactly when the one statement
/// ran, and then exactly the target row's revocation columns changed; on
/// failure the database is unchanged.
pub proof fn revoke_record_is_honest(d: Db, dev: Txt, now: Txt, revoker: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = revoke_record(d, dev, now, revoker, f);
            &&& (obs == RecordObservation::Updated <==> no_fault_in(f, 1))
            &&& obs == RecordObservation::Updated ==> post == st_revoke_device(d, dev, now, revoker)
            &&& obs != RecordObservation::Updated ==> post == d
        }),
{
}

/// `scan_devices`: `Rows` exactly when the query ran, and then the ids are
/// exactly the account's device ids.
pub proof fn scan_devices_is_honest(d: Db, acct: Txt, v: IdsOutcome)
    ensures
        ({
            let (obs, ids) = scan_devices(d, acct, v);
            &&& (obs == ScanObservation::Rows <==> !(v is Failed))
            &&& ids == if v is Failed { seq![] } else { ids_of(|r: DeviceRow| r.user == acct, d.devices) }
        }),
{
}

/// `scan_web_sessions`: the same for the sessions the account owns or
/// approved.
pub proof fn scan_web_sessions_is_honest(d: Db, acct: Txt, v: IdsOutcome)
    ensures
        ({
            let (obs, ids) = scan_web_sessions(d, acct, v);
            &&& (obs == ScanObservation::Rows <==> !(v is Failed))
            &&& ids == if v is Failed {
                seq![]
            } else {
                ids_of(|r: SessionRow| session_of_account(acct, r), d.sessions)
            }
        }),
{
}

/// A lockout batch whose failures are ignored reports `Applied`, whatever
/// happened: the observation is the historical constant, not a claim. Each
/// id's own effect is `lockout_device_is_honest`.
pub proof fn ignored_lockout_reports_applied(s: Store, ids: Seq<Txt>, web: bool, f: Option<nat>)
    ensures
        lockout_scanned(s, ids, web, f).0 == LockoutObservation::Applied,
{
}

/// The account rows of one table are gone and nothing else changed.
pub open spec fn account_rows_removed(d: Db, post: Db, acct: Txt, table: DeletionTable) -> bool {
    match table {
        DeletionTable::WebSessions => post == st_web_sessions(d, acct),
        DeletionTable::ShareInbox => post == st_share_inbox(d, acct),
        DeletionTable::SharedItems => post == st_shared_items(d, acct),
        DeletionTable::Sends => post == st_sends(d, acct),
        DeletionTable::VaultChunks => post == st_vault_chunks(d, acct),
        DeletionTable::OramBuckets => post == st_oram_buckets(d, acct),
        DeletionTable::Devices => post == st_devices_of_user(d, acct),
    }
}

/// One account-scoped `DELETE`: `Deleted` exactly when its one statement ran,
/// and then exactly that table's account rows are gone; on failure unchanged.
pub proof fn delete_table_is_honest(d: Db, acct: Txt, table: DeletionTable, f: Option<nat>)
    ensures
        ({
            let (obs, post) = delete_table(d, acct, table, f);
            &&& (obs == TableDeleteObservation::Deleted <==> no_fault_in(f, 1))
            &&& obs == TableDeleteObservation::Deleted ==> account_rows_removed(d, post, acct, table)
            &&& obs != TableDeleteObservation::Deleted ==> post == d
        }),
{
}

/// The transaction begin: `Begun` exactly when it ran; it changes no table.
pub proof fn begin_tx_is_honest(d: Db, f: Option<nat>)
    ensures
        (begin_tx(d, f).0 == TransactionObservation::Begun <==> no_fault_in(f, 1)),
        begin_tx(d, f).1 == d,
{
}

/// The `users` delete's row count is exactly the account's existence.
pub proof fn delete_users_is_honest(d: Db, acct: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = delete_users(d, acct, f);
            &&& (obs == UsersDeleteObservation::Deleted <==> (lookup(d.users, acct) is Some && no_fault_in(f, 1)))
            &&& (obs == UsersDeleteObservation::Absent <==> (lookup(d.users, acct) is None && no_fault_in(f, 1)))
            &&& (obs == UsersDeleteObservation::Failed <==> faulted(f, 0))
            &&& obs == UsersDeleteObservation::Deleted ==> post == st_delete_user(d, acct)
            &&& obs != UsersDeleteObservation::Deleted ==> post == d
        }),
{
}

/// The commit: `Committed` exactly when it ran; it changes no table itself.
pub proof fn commit_is_honest(d: Db, f: Option<nat>)
    ensures
        (commit_tx(d, f).0 == CommitObservation::Committed <==> no_fault_in(f, 1)),
        commit_tx(d, f).1 == d,
{
}

// ── Facts the session drivers rely on ──────────────────────────────────────

/// A logout the driver answered `Complete` for left the marker in the store.
pub proof fn logout_completes_only_with_the_marker(s: Store, jti: Txt, f: Option<nat>)
    ensures
        logout_jti(s, jti, f).0 == LogoutObservation::Applied ==> (logout_jti(s, jti, f).1.kv)(logout_key(jti))
            == Some(v_one()),
{
    logout_is_honest(s, jti, f);
}

/// A revocation the driver answered `Complete` for left the target locked
/// out: the sentinel is stored and every tracked JTI is revoked.
pub proof fn revocation_completes_only_locked_out(s: Store, dev: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = lockout_device(s, dev, f);
            obs == crate::revocation_driver::LockoutObservation::Applied ==> {
                &&& (post.kv)(sentinel_key(dev)) == Some(v_one())
                &&& (post.sets)(dev) == Seq::<Txt>::empty()
                &&& post.revoked == s.revoked + (s.sets)(dev)
            }
        }),
{
    lockout_device_is_honest(s, dev, f);
}

/// The revocation lookup authorizes only a stored row: `Present` means the
/// row exists, and its facts are the row's truth.
pub proof fn lookup_observes_only_stored_rows(
    d: Db,
    caller: Txt,
    dev: Txt,
    f: Option<nat>,
    out: ReadOutcome<TargetRowView>,
)
    requires
        read_target_ok(d, SSql::SelectDeviceById { device_id: dev }, faulted(f, 0), out),
    ensures
        match revoke_observe(caller, out) {
            DeviceLookupObservation::Present(facts) => match lookup(d.devices, dev) {
                Some(r) => facts.same_account == (r.user == caller) && facts.already_revoked == (r.revoked != 0),
                None => false,
            },
            _ => true,
        },
{
    revoke_observe_is_honest(d, caller, dev, f, out);
}

/// Deletion's `users` observation is the account-existence signal the driver
/// commits on.
pub proof fn account_existed_exactly_when_deleted(d: Db, acct: Txt, f: Option<nat>)
    ensures
        delete_users(d, acct, f).0 == UsersDeleteObservation::Deleted ==> lookup(d.users, acct) is Some,
{
    delete_users_is_honest(d, acct, f);
}

/// The revocation record sets exactly the target's `revoked` columns.
pub proof fn record_revokes_exactly_the_target(d: Db, dev: Txt, now: Txt, revoker: Txt, f: Option<nat>)
    ensures
        revoke_record(d, dev, now, revoker, f).0 == RecordObservation::Updated ==> revoke_record(
            d,
            dev,
            now,
            revoker,
            f,
        ).1 == st_revoke_device(d, dev, now, revoker),
{
    revoke_record_is_honest(d, dev, now, revoker, f);
}

// ════════════════════════════════════════════════════════════════════════════
// 7. Honesty: login (`VerifyIo`)
// ════════════════════════════════════════════════════════════════════════════

/// The challenge key the take plan removes.
pub open spec fn take_key(challenge: Txt) -> Txt {
    stmt_key(plan_take_challenge_s(challenge)[0])
}

/// The failed-proof counter key.
pub open spec fn counter_key(ip: Txt, dev: Txt) -> Txt {
    stmt_key(plan_failure_counter_s(ip, dev)[0])
}

/// The outcome the counter statement itself produces on a store.
pub open spec fn counter_out(s: Store, ip: Txt, dev: Txt) -> StoreOutcome {
    exec_store_out(s, plan_failure_counter_s(ip, dev)[0]).0
}

/// The backoff record's two keys.
pub open spec fn streak_key(ip: Txt, dev: Txt) -> Txt {
    plan_backoff_record_s(ip, dev)[0]->BackoffFailure_streak
}

pub open spec fn backoff_key(ip: Txt, dev: Txt) -> Txt {
    plan_backoff_record_s(ip, dev)[0]->BackoffFailure_backoff
}

/// The reset's two keys.
pub open spec fn reset_streak_key(ip: Txt, dev: Txt) -> Txt {
    plan_reset_login_streak_s(ip, dev)[0]->ResetBackoff_streak
}

pub open spec fn reset_backoff_key(ip: Txt, dev: Txt) -> Txt {
    plan_reset_login_streak_s(ip, dev)[0]->ResetBackoff_backoff
}

/// The tracked-JTI set the add plan writes.
pub open spec fn track_key(dev: Txt) -> Txt {
    stmt_key(plan_track_jti_s(dev, seq![])[0])
}

/// What the atomic take may return: the error when `failed`, else the value
/// stored under `key` (which it removes).
pub open spec fn take_ok(s: Store, key: Txt, failed: bool, out: TakeOutcome) -> bool {
    if failed {
        out is Failed
    } else {
        out matches TakeOutcome::Taken(v) && opt_v(v) == (s.kv)(key)
    }
}

/// `VerifyIo::consume_challenge` on what the take returned.
pub open spec fn login_challenge(s: Store, challenge: Txt, tag: Txt, f: Option<nat>, out: TakeOutcome) -> (
    ChallengeObservation,
    Store,
) {
    (
        classify_login_challenge_s(out, tag),
        if faulted(f, 0) { s } else { exec_store(s, plan_take_challenge_s(challenge)[0]) },
    )
}

/// `VerifyIo::observe_device`: what the `revoked = 0` query and the decoder
/// produced. `undecodable` is the decoder's verdict on a present row.
pub open spec fn login_device(d: Db, st: SSql, failed: bool, undecodable: bool) -> DeviceReadOutcome {
    if failed {
        DeviceReadOutcome::Failed
    } else {
        match st {
            SSql::SelectUnrevokedDeviceById { device_id } => match lookup(d.devices, device_id) {
                None => DeviceReadOutcome::Missing,
                Some(r) => if r.revoked != 0 {
                    DeviceReadOutcome::Missing
                } else if undecodable {
                    DeviceReadOutcome::Undecodable
                } else {
                    DeviceReadOutcome::Row
                },
            },
            _ => DeviceReadOutcome::Failed,
        }
    }
}

pub open spec fn observe_device(d: Db, dev: Txt, failed: bool, undecodable: bool) -> DeviceObservation {
    classify_login_device_s(login_device(d, SSql::SelectUnrevokedDeviceById { device_id: dev }, failed, undecodable))
}

/// The fault of one independent call at global position `k`, as the call's
/// own statement 0.
pub open spec fn local_fault(f: Option<nat>, k: nat) -> Option<nat> {
    if faulted(f, k) { Some(0) } else { None }
}

/// `VerifyIo::record_verification_failure`: the log-only backoff record
/// (fault 0) and then the request-level counter (fault 1), two independent
/// calls.
pub open spec fn login_failure_record(s: Store, ip: Txt, dev: Txt, f: Option<nat>) -> (FailureRecordObservation, Store) {
    let a = run_store(s, plan_backoff_record_s(ip, dev), 0, local_fault(f, 0));
    let r = run_store(a.1, plan_failure_counter_s(ip, dev), 0, local_fault(f, 1));
    (classify_failure_counter_s(r.0), r.1)
}

/// `VerifyIo::reset_backoff`: the streak reset (fault 0), then the
/// best-effort stamp (fault 1), whose failure the observation ignores.
pub open spec fn login_reset(
    s: Store,
    d: Db,
    ip: Txt,
    dev: Txt,
    now: Txt,
    nm: Option<Txt>,
    kd: Option<Txt>,
    f: Option<nat>,
) -> (BackoffResetObservation, Store, Db) {
    let r = run_store(s, plan_reset_login_streak_s(ip, dev), 0, f);
    let outcome = first_out(r.0);
    let d2 = if outcome == StoreOutcome::Applied && !faulted(f, 1) {
        exec_write(d, plan_login_last_active_s(dev, now, nm, kd))
    } else {
        d
    };
    (classify_backoff_reset_s(outcome), r.1, d2)
}

/// `VerifyIo::track_token`: one set add.
pub open spec fn login_track(s: Store, dev: Txt, jti: Txt, f: Option<nat>) -> (TokenTrackObservation, Store) {
    let r = run_store(s, plan_track_jti_s(dev, jti), 0, f);
    (classify_track_jti_s(first_out(r.0)), r.1)
}

/// The challenge take reports storage failure exactly when it failed.
pub proof fn login_challenge_storage_failed(s: Store, challenge: Txt, tag: Txt, f: Option<nat>, out: TakeOutcome)
    requires
        take_ok(s, take_key(challenge), faulted(f, 0), out),
    ensures
        (login_challenge(s, challenge, tag, f, out).0 == ChallengeObservation::StorageFailed <==> faulted(f, 0)),
{
}

/// Acceptance is exactly the stored value being this consumer's tag.
pub proof fn login_challenge_accepts(s: Store, challenge: Txt, tag: Txt, f: Option<nat>, out: TakeOutcome)
    requires
        take_ok(s, take_key(challenge), faulted(f, 0), out),
    ensures
        (login_challenge(s, challenge, tag, f, out).0 == ChallengeObservation::Observed(
            ChallengeConsumption::Accepted,
        ) <==> (!faulted(f, 0) && (s.kv)(take_key(challenge)) == Some(tag))),
{
}

/// An absent value is `Missing`.
pub proof fn login_challenge_missing(s: Store, challenge: Txt, tag: Txt, f: Option<nat>, out: TakeOutcome)
    requires
        take_ok(s, take_key(challenge), faulted(f, 0), out),
    ensures
        (login_challenge(s, challenge, tag, f, out).0 == ChallengeObservation::Observed(
            ChallengeConsumption::Missing,
        ) <==> (!faulted(f, 0) && (s.kv)(take_key(challenge)) is None)),
{
}

/// A failed take changes nothing; a successful one removes exactly its key.
pub proof fn login_challenge_store(s: Store, challenge: Txt, tag: Txt, f: Option<nat>, out: TakeOutcome)
    ensures
        ({
            let post = login_challenge(s, challenge, tag, f, out).1;
            &&& faulted(f, 0) ==> post == s
            &&& post.sets == s.sets
            &&& post.revoked == s.revoked
            &&& post.counters == s.counters
            &&& post.streaks == s.streaks
            &&& !faulted(f, 0) ==> forall|k: Txt| #[trigger]
                (post.kv)(k) == if k == take_key(challenge) { None } else { (s.kv)(k) }
        }),
{
}

/// The unrevoked-device lookup is exactly what the query and decoder saw.
pub proof fn login_device_is_honest(d: Db, dev: Txt, failed: bool, undecodable: bool)
    ensures
        observe_device(d, dev, failed, undecodable) == if failed {
            DeviceObservation::QueryFailed
        } else {
            match lookup(d.devices, dev) {
                None => DeviceObservation::Absent,
                Some(r) => if r.revoked != 0 {
                    DeviceObservation::Absent
                } else if undecodable {
                    DeviceObservation::ParseFailed
                } else {
                    DeviceObservation::Present
                },
            }
        },
{
}

/// A `Present` observation is only ever a stored, unrevoked, decoded row.
pub proof fn login_present_observes_the_stored_row(d: Db, dev: Txt, r: DeviceRow, failed: bool, undecodable: bool)
    ensures
        lookup(d.devices, dev) == Some(r) ==> (observe_device(d, dev, failed, undecodable)
            == DeviceObservation::Present <==> (!failed && !undecodable && r.revoked == 0)),
{
}

/// The failed-proof side effects: the counter's own outcome is the only thing
/// the observation reports; the log-only record's failure never changes it.
pub proof fn login_failure_counter_reports_its_run(s: Store, ip: Txt, dev: Txt, f: Option<nat>)
    ensures
        login_failure_record(s, ip, dev, f).0.fallback_counter_ok <==> (!faulted(f, 1) && counter_out(s, ip, dev)
            == StoreOutcome::Applied),
{
    reveal_with_fuel(run_store, 2);
}

/// The two side effects' own state changes: the counter grew unless its call
/// failed, and the log-only record grew the streak unless its call failed.
pub proof fn login_failure_record_state(s: Store, ip: Txt, dev: Txt, f: Option<nat>)
    ensures
        ({
            let post = login_failure_record(s, ip, dev, f).1;
            &&& (post.counters)(counter_key(ip, dev)) == if faulted(f, 1) {
                (s.counters)(counter_key(ip, dev))
            } else {
                (s.counters)(counter_key(ip, dev)) + 1
            }
            &&& !faulted(f, 0) ==> (post.streaks)(streak_key(ip, dev)) == (s.streaks)(streak_key(ip, dev)) + 1
        }),
{
    reveal_with_fuel(run_store, 2);
}

/// The streak reset: `StorageFailed` exactly when its statement failed; on
/// success the streak and backoff marker are gone, and the database is the
/// best-effort stamp, or unchanged when that stamp failed.
pub proof fn login_reset_is_honest(
    s: Store,
    d: Db,
    ip: Txt,
    dev: Txt,
    now: Txt,
    nm: Option<Txt>,
    kd: Option<Txt>,
    f: Option<nat>,
)
    ensures
        ({
            let (obs, st, d2) = login_reset(s, d, ip, dev, now, nm, kd, f);
            &&& (obs == BackoffResetObservation::Reset <==> !faulted(f, 0))
            &&& faulted(f, 0) ==> st == s && d2 == d
            &&& !faulted(f, 0) ==> {
                &&& (st.streaks)(reset_streak_key(ip, dev)) == 0
                &&& (st.kv)(reset_backoff_key(ip, dev)) is None
                &&& st.sets == s.sets
                &&& st.revoked == s.revoked
                &&& st.counters == s.counters
            }
            &&& !faulted(f, 0) ==> d2 == if faulted(f, 1) { d } else { login_stamp(d, dev, now, nm, kd) }
        }),
{
    reveal_with_fuel(run_store, 2);
}

/// JTI tracking: `Tracked` exactly when the add ran, and then the member is in
/// the one set and nothing else changed; on failure the store is unchanged.
pub proof fn login_track_is_honest(s: Store, dev: Txt, jti: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = login_track(s, dev, jti, f);
            &&& (obs == TokenTrackObservation::Tracked <==> no_fault_in(f, 1))
            &&& obs == TokenTrackObservation::Tracked ==> {
                &&& (post.sets)(track_key(dev)).contains(jti)
                &&& forall|k: Txt| k != track_key(dev) ==> #[trigger] (post.sets)(k) == (s.sets)(k)
                &&& post.kv == s.kv
                &&& post.revoked == s.revoked
                &&& post.counters == s.counters
                &&& post.streaks == s.streaks
            }
            &&& obs != TokenTrackObservation::Tracked ==> post == s
        }),
{
    reveal_with_fuel(run_store, 2);
    if no_fault_in(f, 1) {
        let post = login_track(s, dev, jti, f).1;
        assert((post.sets)(track_key(dev))[0] == jti);
    }
}

// ── Login facts the driver relies on ───────────────────────────────────────

/// A login that observed a present device got a stored, unrevoked row.
pub proof fn login_completes_only_with_the_unrevoked_row(d: Db, dev: Txt, failed: bool, undecodable: bool)
    ensures
        observe_device(d, dev, failed, undecodable) == DeviceObservation::Present ==> (!failed && !undecodable
            && exists|r: DeviceRow| lookup(d.devices, dev) == Some(r) && r.revoked == 0),
{
    if observe_device(d, dev, failed, undecodable) == DeviceObservation::Present {
        let r = lookup(d.devices, dev)->Some_0;
        assert(lookup(d.devices, dev) == Some(r) && r.revoked == 0);
    }
}

/// A login whose take was accepted really removed this consumer's tag from
/// the one challenge key.
pub proof fn login_accepts_only_its_stored_tag(s: Store, challenge: Txt, tag: Txt, f: Option<nat>, out: TakeOutcome)
    requires
        take_ok(s, take_key(challenge), faulted(f, 0), out),
    ensures
        login_challenge(s, challenge, tag, f, out).0 == ChallengeObservation::Observed(ChallengeConsumption::Accepted)
            ==> (s.kv)(take_key(challenge)) == Some(tag) && (login_challenge(s, challenge, tag, f, out).1.kv)(
            take_key(challenge),
        ) is None,
{
    login_challenge_accepts(s, challenge, tag, f, out);
    login_challenge_store(s, challenge, tag, f, out);
}

/// A tracked login JTI can be revoked by the device-revocation sweep: the add
/// landed in the device's set.
pub proof fn login_tracks_the_issued_jti(s: Store, dev: Txt, jti: Txt, f: Option<nat>)
    ensures
        login_track(s, dev, jti, f).0 == TokenTrackObservation::Tracked ==> (login_track(s, dev, jti, f).1.sets)(
            track_key(dev),
        ).contains(jti),
{
    login_track_is_honest(s, dev, jti, f);
}

// ════════════════════════════════════════════════════════════════════════════
// 8. Honesty: registration and challenge issue
// ════════════════════════════════════════════════════════════════════════════

pub open spec fn challenge_rate_key(ip: Txt) -> Txt {
    stmt_key(plan_challenge_rate_limit_s(ip)[0])
}

pub open spec fn challenge_rate_out(s: Store, ip: Txt) -> StoreOutcome {
    exec_store_out(s, plan_challenge_rate_limit_s(ip)[0]).0
}

pub open spec fn registration_rate_key(ip: Txt) -> Txt {
    stmt_key(plan_registration_rate_limit_s(ip)[0])
}

pub open spec fn registration_rate_out(s: Store, ip: Txt) -> StoreOutcome {
    exec_store_out(s, plan_registration_rate_limit_s(ip)[0]).0
}

/// The challenge key the issue plan writes.
pub open spec fn nonce_key(challenge: Txt) -> Txt {
    stmt_key(plan_store_nonce_s(challenge, seq![])[0])
}

/// The saturation bound of the `users` count (unreachable for any real table;
/// it only makes the count-to-`i64` conversion total).
pub open spec fn v_count_max() -> int {
    4611686018427387903
}

/// The `users` count the budget reads, as the `i64` the query returns.
pub open spec fn users_count(d: Db) -> i64 {
    (if d.users.len() <= v_count_max() { d.users.len() as int } else { v_count_max() }) as i64
}

/// Below the saturation bound the count is exactly the number of rows.
pub proof fn users_count_is_length(d: Db)
    ensures
        d.users.len() <= v_count_max() ==> users_count(d) as int == d.users.len(),
{
}

/// `RegisterIo::check_account_budget`.
pub open spec fn account_count(d: Db, failed: bool) -> (BudgetObservation, i64) {
    if failed {
        (classify_account_count_s(CountOutcome::Failed), 0)
    } else {
        (classify_account_count_s(CountOutcome::Count(users_count(d))), users_count(d))
    }
}

/// `ChallengeIssueIo::check_rate_limit`.
pub open spec fn challenge_rate_limit(s: Store, ip: Txt, f: Option<nat>) -> (RateLimitObservation, Store) {
    let r = run_store(s, plan_challenge_rate_limit_s(ip), 0, f);
    (classify_challenge_rate_limit_s(first_out(r.0)), r.1)
}

/// `RegisterIo::check_rate_limit`.
pub open spec fn registration_rate_limit(s: Store, ip: Txt, f: Option<nat>) -> (
    crate::registration_driver::RateLimitObservation,
    Store,
) {
    let r = run_store(s, plan_registration_rate_limit_s(ip), 0, f);
    (classify_registration_rate_limit_s(first_out(r.0)), r.1)
}

/// `ChallengeIssueIo::store_nonce`: first writer wins.
pub open spec fn challenge_nonce(s: Store, challenge: Txt, tag: Txt, f: Option<nat>) -> (StoreObservation, Store) {
    let st = plan_store_nonce_s(challenge, tag)[0];
    if faulted(f, 0) {
        (classify_store_nonce_s(NxOutcome::Failed), s)
    } else if (s.kv)(stmt_key(st)) is Some {
        (classify_store_nonce_s(NxOutcome::KeyExists), s)
    } else {
        (classify_store_nonce_s(NxOutcome::Inserted), exec_store(s, st))
    }
}

/// One `INSERT` on the open transaction.
pub open spec fn insert_one(d: Db, st: SSql, f: Option<nat>) -> (InsertObservation, Db) {
    if faulted(f, 0) {
        (classify_insert_s(WriteOutcome::Failed), d)
    } else {
        match exec_stmt(d, st) {
            Some((w, d2)) => (classify_insert_s(outcome_of(w)), d2),
            None => (classify_insert_s(WriteOutcome::Failed), d),
        }
    }
}

pub open spec fn insert_account_stmt(usr: Txt, now: Txt, ek: Txt, since: Txt) -> SSql {
    SSql::InsertUser { user: usr, now, share_ek: ek, share_ek_since: since }
}

pub open spec fn insert_device_stmt(dev: Txt, usr: Txt, now: Txt, nm: Txt, kd: Txt, ek: Txt, vk: Txt) -> SSql {
    SSql::InsertDevice { device: dev, user: usr, name: nm, kind: kd, now, ek, vk }
}

/// `RegisterIo::insert_account`.
pub open spec fn insert_account(d: Db, usr: Txt, now: Txt, ek: Txt, since: Txt, f: Option<nat>) -> (InsertObservation, Db) {
    insert_one(d, insert_account_stmt(usr, now, ek, since), f)
}

/// `RegisterIo::insert_device`.
pub open spec fn insert_device(
    d: Db,
    dev: Txt,
    usr: Txt,
    now: Txt,
    nm: Txt,
    kd: Txt,
    ek: Txt,
    vk: Txt,
    f: Option<nat>,
) -> (InsertObservation, Db) {
    insert_one(d, insert_device_stmt(dev, usr, now, nm, kd, ek, vk), f)
}

/// `RegisterIo::begin_transaction`.
pub open spec fn registration_begin(d: Db, f: Option<nat>) -> (crate::registration_driver::TransactionObservation, Db) {
    if faulted(f, 0) {
        (classify_registration_transaction_s(WriteOutcome::Failed), d)
    } else {
        (classify_registration_transaction_s(WriteOutcome::Applied(0)), d)
    }
}

/// `RegisterIo::commit`.
pub open spec fn registration_commit(d: Db, f: Option<nat>) -> (crate::registration_driver::CommitObservation, Db) {
    if faulted(f, 0) {
        (classify_registration_commit_s(WriteOutcome::Failed), d)
    } else {
        (classify_registration_commit_s(WriteOutcome::Applied(0)), d)
    }
}

/// `RegisterIo::track_token`.
pub open spec fn registration_track(s: Store, dev: Txt, jti: Txt, f: Option<nat>) -> (TrackObservation, Store) {
    let r = run_store(s, plan_track_jti_s(dev, jti), 0, f);
    (classify_registration_track_s(first_out(r.0)), r.1)
}

/// The registration handler's one transaction: the account insert, the
/// device insert, then the commit.
pub open spec fn registration_plan(
    usr: Txt,
    dev: Txt,
    now: Txt,
    sek: Txt,
    since: Txt,
    nm: Txt,
    kd: Txt,
    dek: Txt,
    vk: Txt,
) -> Seq<SSql> {
    seq![insert_account_stmt(usr, now, sek, since), insert_device_stmt(dev, usr, now, nm, kd, dek, vk), SSql::Commit]
}

pub open spec fn registration_transaction(
    d: Db,
    usr: Txt,
    dev: Txt,
    now: Txt,
    sek: Txt,
    since: Txt,
    nm: Txt,
    kd: Txt,
    dek: Txt,
    vk: Txt,
    f: Option<nat>,
) -> (Seq<WriteOutcome>, Db) {
    run_tx_checked(d, d, registration_plan(usr, dev, now, sek, since, nm, kd, dek, vk), 0, f)
}

/// Both rows a registration publishes: the account, then its device.
pub open spec fn registration_published(
    d: Db,
    usr: Txt,
    dev: Txt,
    now: Txt,
    sek: Txt,
    since: Txt,
    nm: Txt,
    kd: Txt,
    dek: Txt,
    vk: Txt,
) -> Db {
    st_insert_device(st_insert_user(d, usr, now, sek, since), dev, usr, now, nm, kd, dek, vk)
}

/// `check_account_budget`: `Counted` exactly when the query ran, carrying the
/// exact number of `users` rows.
pub proof fn account_count_is_honest(d: Db, failed: bool)
    ensures
        account_count(d, failed).0 == if failed {
            BudgetObservation::QueryFailed
        } else {
            BudgetObservation::Counted { count: users_count(d) }
        },
        account_count(d, failed).1 == if failed { 0 } else { users_count(d) },
{
}

/// The registration limiter allows exactly the calls its counter still has
/// room for, and counts every call it made.
pub proof fn registration_rate_limit_is_honest(s: Store, ip: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = registration_rate_limit(s, ip, f);
            &&& (obs == crate::registration_driver::RateLimitObservation::Allowed <==> (!faulted(f, 0)
                && registration_rate_out(s, ip) == StoreOutcome::Applied))
            &&& (post.counters)(registration_rate_key(ip)) == if faulted(f, 0) {
                (s.counters)(registration_rate_key(ip))
            } else {
                (s.counters)(registration_rate_key(ip)) + 1
            }
            &&& post.kv == s.kv
            &&& post.sets == s.sets
        }),
{
    reveal_with_fuel(run_store, 2);
}

/// The challenge limiter, the same way.
pub proof fn challenge_rate_limit_is_honest(s: Store, ip: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = challenge_rate_limit(s, ip, f);
            &&& (obs == RateLimitObservation::Allowed <==> (!faulted(f, 0) && challenge_rate_out(s, ip)
                == StoreOutcome::Applied))
            &&& (post.counters)(challenge_rate_key(ip)) == if faulted(f, 0) {
                (s.counters)(challenge_rate_key(ip))
            } else {
                (s.counters)(challenge_rate_key(ip)) + 1
            }
            &&& post.kv == s.kv
            &&& post.sets == s.sets
        }),
{
    reveal_with_fuel(run_store, 2);
}

/// `insert_account`: `Inserted` exactly when the one statement ran on a fresh
/// id, and then exactly that `users` row is added; a duplicate id or an
/// injected failure changes nothing.
pub proof fn insert_account_is_honest(d: Db, usr: Txt, now: Txt, ek: Txt, since: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = insert_account(d, usr, now, ek, since, f);
            &&& (obs == InsertObservation::Inserted <==> (no_fault_in(f, 1) && lookup(d.users, usr) is None))
            &&& obs == InsertObservation::Inserted ==> post == st_insert_user(d, usr, now, ek, since)
            &&& obs != InsertObservation::Inserted ==> post == d
        }),
{
}

/// `insert_device`: the same for the one `devices` row, carrying the exact
/// owner, name, type and keys the plan named.
pub proof fn insert_device_is_honest(
    d: Db,
    dev: Txt,
    usr: Txt,
    now: Txt,
    nm: Txt,
    kd: Txt,
    ek: Txt,
    vk: Txt,
    f: Option<nat>,
)
    ensures
        ({
            let (obs, post) = insert_device(d, dev, usr, now, nm, kd, ek, vk, f);
            &&& (obs == InsertObservation::Inserted <==> (no_fault_in(f, 1) && lookup(d.devices, dev) is None))
            &&& obs == InsertObservation::Inserted ==> post == st_insert_device(d, dev, usr, now, nm, kd, ek, vk)
            &&& obs != InsertObservation::Inserted ==> post == d
        }),
{
}

/// `begin_transaction`: `Begun` exactly when it ran; no table changes.
pub proof fn registration_begin_is_honest(d: Db, f: Option<nat>)
    ensures
        (registration_begin(d, f).0 == crate::registration_driver::TransactionObservation::Begun <==> no_fault_in(
            f,
            1,
        )),
        registration_begin(d, f).1 == d,
{
}

/// `commit`: `Committed` exactly when it ran.
pub proof fn registration_commit_is_honest(d: Db, f: Option<nat>)
    ensures
        (registration_commit(d, f).0 == crate::registration_driver::CommitObservation::Committed <==> no_fault_in(
            f,
            1,
        )),
        registration_commit(d, f).1 == d,
{
}

/// `track_token`: `Tracked` exactly when the one set add ran, and then the
/// JTI is in the device's set and nothing else changed.
pub proof fn registration_track_is_honest(s: Store, dev: Txt, jti: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = registration_track(s, dev, jti, f);
            &&& (obs == TrackObservation::Tracked <==> no_fault_in(f, 1))
            &&& obs == TrackObservation::Tracked ==> {
                &&& (post.sets)(track_key(dev)).contains(jti)
                &&& forall|k: Txt| k != track_key(dev) ==> #[trigger] (post.sets)(k) == (s.sets)(k)
                &&& post.kv == s.kv
                &&& post.revoked == s.revoked
            }
            &&& obs != TrackObservation::Tracked ==> post == s
        }),
{
    reveal_with_fuel(run_store, 2);
    if no_fault_in(f, 1) {
        let post = registration_track(s, dev, jti, f).1;
        assert((post.sets)(track_key(dev))[0] == jti);
    }
}

/// `store_nonce`: `Inserted` exactly when the key was absent and the write
/// ran; a collision is reported without touching the live challenge, and a
/// failed call changes nothing.
pub proof fn challenge_nonce_is_honest(s: Store, challenge: Txt, tag: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = challenge_nonce(s, challenge, tag, f);
            &&& (obs == StoreObservation::Inserted <==> (no_fault_in(f, 1) && (s.kv)(nonce_key(challenge)) is None))
            &&& (obs == StoreObservation::KeyExists <==> (no_fault_in(f, 1) && (s.kv)(nonce_key(challenge)) is Some))
            &&& (obs == StoreObservation::Failed <==> faulted(f, 0))
            &&& obs == StoreObservation::Inserted ==> {
                &&& (post.kv)(nonce_key(challenge)) == Some(tag)
                &&& forall|k: Txt| k != nonce_key(challenge) ==> #[trigger] (post.kv)(k) == (s.kv)(k)
            }
            &&& obs == StoreObservation::KeyExists ==> post == s
            &&& obs == StoreObservation::Failed ==> post == s
        }),
{
}

/// The whole registration transaction: when the commit ran and both ids were
/// fresh, exactly the two intended rows are published; otherwise the state is
/// exactly the one the transaction began from (the handler drops it).
pub proof fn registration_tx_is_honest(
    d: Db,
    usr: Txt,
    dev: Txt,
    now: Txt,
    sek: Txt,
    since: Txt,
    nm: Txt,
    kd: Txt,
    dek: Txt,
    vk: Txt,
    f: Option<nat>,
)
    ensures
        ({
            let (outs, post) = registration_transaction(d, usr, dev, now, sek, since, nm, kd, dek, vk, f);
            let ok = no_fault_in(f, 3) && lookup(d.users, usr) is None && lookup(d.devices, dev) is None;
            &&& ok ==> post == registration_published(d, usr, dev, now, sek, since, nm, kd, dek, vk) && outs.len() == 3
            &&& !ok ==> post == d
        }),
{
    reveal_with_fuel(run_tx_checked, 4);
    let plan = registration_plan(usr, dev, now, sek, since, nm, kd, dek, vk);
    assert(plan.drop_first()[0] == plan[1]);
    assert(plan.drop_first().drop_first()[0] == plan[2]);
    assert(plan.drop_first().drop_first().drop_first().len() == 0);
    let d1 = st_insert_user(d, usr, now, sek, since);
    // The device lookup does not see the account insert.
    assert(d1.devices == d.devices);
}

// ── Facts the registration and challenge drivers rely on ───────────────────

/// Insert at the front: the new key is found.
pub proof fn lookup_insert_row<A>(t: Tbl<A>, k: Txt, v: A)
    ensures
        lookup(insert_row(t, k, v), k) == Some(v),
{
}

/// An `Inserted` account is a stored row.
pub proof fn inserted_account_is_stored(d: Db, usr: Txt, now: Txt, ek: Txt, since: Txt, f: Option<nat>)
    ensures
        insert_account(d, usr, now, ek, since, f).0 == InsertObservation::Inserted ==> lookup(
            insert_account(d, usr, now, ek, since, f).1.users,
            usr,
        ) is Some,
{
    insert_account_is_honest(d, usr, now, ek, since, f);
    lookup_insert_row(d.users, usr, inserted_user(now, ek, since));
}

/// An `Inserted` device is a stored row.
pub proof fn inserted_device_is_stored(
    d: Db,
    dev: Txt,
    usr: Txt,
    now: Txt,
    nm: Txt,
    kd: Txt,
    ek: Txt,
    vk: Txt,
    f: Option<nat>,
)
    ensures
        insert_device(d, dev, usr, now, nm, kd, ek, vk, f).0 == InsertObservation::Inserted ==> lookup(
            insert_device(d, dev, usr, now, nm, kd, ek, vk, f).1.devices,
            dev,
        ) is Some,
{
    insert_device_is_honest(d, dev, usr, now, nm, kd, ek, vk, f);
    lookup_insert_row(d.devices, dev, inserted_device(usr, now, nm, kd, ek, vk));
}

/// A published registration holds the account row and the device row that
/// names it.
pub proof fn registration_publishes_both_rows(
    d: Db,
    usr: Txt,
    dev: Txt,
    now: Txt,
    sek: Txt,
    since: Txt,
    nm: Txt,
    kd: Txt,
    dek: Txt,
    vk: Txt,
    f: Option<nat>,
)
    ensures
        (no_fault_in(f, 3) && lookup(d.users, usr) is None && lookup(d.devices, dev) is None) ==> {
            let post = registration_transaction(d, usr, dev, now, sek, since, nm, kd, dek, vk, f).1;
            &&& lookup(post.users, usr) is Some
            &&& lookup(post.devices, dev) matches Some(r) && r.user == usr
        },
{
    registration_tx_is_honest(d, usr, dev, now, sek, since, nm, kd, dek, vk, f);
    lookup_insert_row(d.users, usr, inserted_user(now, sek, since));
    lookup_insert_row(d.devices, dev, inserted_device(usr, now, nm, kd, dek, vk));
}

/// The account budget counts exactly the stored accounts.
pub proof fn budget_counts_the_stored_accounts(d: Db, failed: bool)
    ensures
        account_count(d, failed).0 == BudgetObservation::QueryFailed || account_count(d, failed).0
            == (BudgetObservation::Counted { count: users_count(d) }),
{
}

/// An issued challenge is stored under its nonce key with the purpose tag.
pub proof fn challenge_issued_nonce_is_stored(s: Store, challenge: Txt, tag: Txt, f: Option<nat>)
    ensures
        challenge_nonce(s, challenge, tag, f).0 == StoreObservation::Inserted ==> (challenge_nonce(
            s,
            challenge,
            tag,
            f,
        ).1.kv)(nonce_key(challenge)) == Some(tag),
{
    challenge_nonce_is_honest(s, challenge, tag, f);
}

/// A collision never overwrites the live challenge.
pub proof fn challenge_collision_keeps_the_live_nonce(s: Store, challenge: Txt, tag: Txt, f: Option<nat>)
    ensures
        challenge_nonce(s, challenge, tag, f).0 == StoreObservation::KeyExists ==> challenge_nonce(
            s,
            challenge,
            tag,
            f,
        ).1 == s,
{
    challenge_nonce_is_honest(s, challenge, tag, f);
}

/// A tracked registration JTI can be revoked by the device-revocation sweep.
pub proof fn registration_tracks_the_issued_jti(s: Store, dev: Txt, jti: Txt, f: Option<nat>)
    ensures
        registration_track(s, dev, jti, f).0 == TrackObservation::Tracked ==> (registration_track(
            s,
            dev,
            jti,
            f,
        ).1.sets)(track_key(dev)).contains(jti),
{
    registration_track_is_honest(s, dev, jti, f);
}

// ════════════════════════════════════════════════════════════════════════════
// 9. Honesty: web sessions (start, grant, token and delete)
// ════════════════════════════════════════════════════════════════════════════

/// The `web_session:token_issued:` marker the claim writes.
pub open spec fn claim_marker_key(sess: Txt) -> Txt {
    stmt_key(plan_token_claim_s(sess)[0])
}

/// The sentinel the delete handler writes.
pub open spec fn lockout_key(sess: Txt) -> Txt {
    stmt_key(plan_sentinel_s(sess, WEB_SESSION_MAX_TTL_SECS)[0])
}

/// The sentinel the issue-time check reads.
pub open spec fn token_sentinel_key(sess: Txt) -> Txt {
    stmt_key(plan_token_sentinel_s(sess)[0])
}

pub open spec fn insert_pending_stmt(
    sess: Txt,
    approver: Txt,
    hash: Txt,
    epk: Txt,
    vk: Txt,
    nonce: Txt,
    now: Txt,
    now_secs: u64,
) -> SSql {
    SSql::InsertPendingSession {
        session: sess,
        approver,
        poll_secret_hash: hash,
        ephemeral_pk: epk,
        web_vk: vk,
        link_nonce: nonce,
        now,
        now_secs,
    }
}

pub open spec fn st_insert_pending(
    d: Db,
    sess: Txt,
    approver: Txt,
    hash: Txt,
    epk: Txt,
    vk: Txt,
    nonce: Txt,
    now: Txt,
    now_secs: u64,
) -> Db {
    Db {
        sessions: insert_row(d.sessions, sess, inserted_pending_session(approver, hash, epk, vk, nonce, now, now_secs)),
        ..d
    }
}

/// `StartIo::insert_pending`: one `INSERT` on the pool.
pub open spec fn insert_pending(
    d: Db,
    sess: Txt,
    approver: Txt,
    hash: Txt,
    epk: Txt,
    vk: Txt,
    nonce: Txt,
    now: Txt,
    now_secs: u64,
    f: Option<nat>,
) -> (StartInsertObservation, Db) {
    if faulted(f, 0) {
        (classify_start_insert_s(WriteOutcome::Failed), d)
    } else {
        match exec_stmt(d, insert_pending_stmt(sess, approver, hash, epk, vk, nonce, now, now_secs)) {
            Some((w, d2)) => (classify_start_insert_s(outcome_of(w)), d2),
            None => (classify_start_insert_s(WriteOutcome::Failed), d),
        }
    }
}

pub open spec fn grant_stmt(
    sess: Txt,
    usr: Txt,
    dev: Txt,
    mode: Txt,
    capsule: Txt,
    expires: Txt,
    epoch: i64,
    expires_secs: u64,
) -> SSql {
    SSql::GrantWebSession {
        session: sess,
        user: usr,
        device: dev,
        mode,
        capsule,
        expires_at: expires,
        epoch,
        expires_secs,
    }
}

/// `GrantIo::update_grant`: the one guarded compare-and-swap on the pool.
pub open spec fn grant_update(
    d: Db,
    sess: Txt,
    usr: Txt,
    dev: Txt,
    mode: Txt,
    capsule: Txt,
    expires: Txt,
    epoch: i64,
    expires_secs: u64,
    f: Option<nat>,
) -> (GrantUpdateObservation, Db) {
    if faulted(f, 0) {
        (classify_grant_update_s(WriteOutcome::Failed), d)
    } else {
        match exec_stmt(d, grant_stmt(sess, usr, dev, mode, capsule, expires, epoch, expires_secs)) {
            Some((w, d2)) => (classify_grant_update_s(outcome_of(w)), d2),
            None => (classify_grant_update_s(WriteOutcome::Failed), d),
        }
    }
}

/// `DeleteSessionIo::record_revocation`: the one audit update on the pool.
pub open spec fn revoke_session(d: Db, sess: Txt, f: Option<nat>) -> (DeleteRecordObservation, Db) {
    if faulted(f, 0) {
        (classify_revoke_session_s(WriteOutcome::Failed), d)
    } else {
        match exec_stmt(d, SSql::RevokeSessionById { session: sess }) {
            Some((w, d2)) => (classify_revoke_session_s(outcome_of(w)), d2),
            None => (classify_revoke_session_s(WriteOutcome::Failed), d),
        }
    }
}

/// `DeleteSessionIo::lockout_session`: the one sentinel write, with the web
/// session ceiling.
pub open spec fn lockout_session(s: Store, sess: Txt, f: Option<nat>) -> (DeleteSentinelObservation, Store) {
    let r = run_store(s, plan_sentinel_s(sess, WEB_SESSION_MAX_TTL_SECS), 0, f);
    (classify_lockout_session_s(first_out(r.0)), r.1)
}

/// `TokenIo::claim_token`: first writer wins.
pub open spec fn token_claim(s: Store, sess: Txt, f: Option<nat>) -> (TokenClaimObservation, Store) {
    let st = plan_token_claim_s(sess)[0];
    if faulted(f, 0) {
        (classify_token_claim_s(NxOutcome::Failed), s)
    } else if (s.kv)(stmt_key(st)) is Some {
        (classify_token_claim_s(NxOutcome::KeyExists), s)
    } else {
        (classify_token_claim_s(NxOutcome::Inserted), exec_store(s, st))
    }
}

/// What `Store::exists` sees.
pub open spec fn sentinel_truth(s: Store, sess: Txt) -> ExistsOutcome {
    if (s.kv)(token_sentinel_key(sess)) is Some {
        ExistsOutcome::Present
    } else {
        ExistsOutcome::Absent
    }
}

/// `TokenIo::issue_token`'s lockout re-check: a read, so it changes nothing.
pub open spec fn token_sentinel(s: Store, sess: Txt, f: Option<nat>) -> (ExistsOutcome, Store) {
    if faulted(f, 0) {
        (ExistsOutcome::Failed, s)
    } else {
        (sentinel_truth(s, sess), s)
    }
}

/// `TokenIo::release_token`: one delete of exactly the claim key.
pub open spec fn token_release(s: Store, sess: Txt, f: Option<nat>) -> (TokenReleaseObservation, Store) {
    let r = run_store(s, plan_token_release_s(sess), 0, f);
    (classify_token_release_s(first_out(r.0)), r.1)
}

/// `TokenIo::issue_token`: issuance is an input; the executor's own claim is
/// that `Issued` means the sentinel was absent and the JTI was tracked.
pub open spec fn token_issue(s: Store, sess: Txt, jti: Txt, paseto_ok: bool, f: Option<nat>) -> (TokenIssueObservation, Store) {
    if !paseto_ok {
        (classify_token_issue_s(false, ExistsOutcome::Failed, StoreOutcome::Failed), s)
    } else {
        let sent = token_sentinel(s, sess, f).0;
        if sent == ExistsOutcome::Absent {
            let r = run_store(s, plan_track_jti_s(sess, jti), 0, local_fault(f, 1));
            (classify_token_issue_s(true, sent, first_out(r.0)), r.1)
        } else {
            (classify_token_issue_s(true, sent, StoreOutcome::Failed), s)
        }
    }
}

/// `StartIo::insert_pending`: `Inserted` exactly when the id was fresh and the
/// one statement ran; then exactly that pending row is added; otherwise the
/// database is unchanged.
pub proof fn insert_pending_is_honest(
    d: Db,
    sess: Txt,
    approver: Txt,
    hash: Txt,
    epk: Txt,
    vk: Txt,
    nonce: Txt,
    now: Txt,
    now_secs: u64,
    f: Option<nat>,
)
    ensures
        ({
            let (obs, post) = insert_pending(d, sess, approver, hash, epk, vk, nonce, now, now_secs, f);
            &&& (obs == StartInsertObservation::Inserted <==> (no_fault_in(f, 1) && lookup(d.sessions, sess) is None))
            &&& obs == StartInsertObservation::Inserted ==> post == st_insert_pending(
                d,
                sess,
                approver,
                hash,
                epk,
                vk,
                nonce,
                now,
                now_secs,
            )
            &&& obs != StartInsertObservation::Inserted ==> post == d
        }),
{
}

/// `GrantIo::update_grant`: `Updated` exactly when the guard held and the one
/// statement ran; zero rows is the conflict and changes nothing; a failure is
/// the storage error and changes nothing.
pub proof fn grant_update_is_honest(
    d: Db,
    sess: Txt,
    usr: Txt,
    dev: Txt,
    mode: Txt,
    capsule: Txt,
    expires: Txt,
    epoch: i64,
    expires_secs: u64,
    f: Option<nat>,
)
    ensures
        ({
            let (obs, post) = grant_update(d, sess, usr, dev, mode, capsule, expires, epoch, expires_secs, f);
            &&& (obs == GrantUpdateObservation::Updated <==> (no_fault_in(f, 1) && grant_guard(d, sess, usr, dev, epoch)))
            &&& (obs == GrantUpdateObservation::Conflict <==> (no_fault_in(f, 1) && !grant_guard(
                d,
                sess,
                usr,
                dev,
                epoch,
            )))
            &&& (obs == GrantUpdateObservation::Failed <==> faulted(f, 0))
            &&& obs == GrantUpdateObservation::Updated ==> post == st_grant_session(
                d,
                sess,
                usr,
                dev,
                mode,
                capsule,
                expires,
                epoch,
                expires_secs,
            )
            &&& obs != GrantUpdateObservation::Updated ==> post == d
        }),
{
}

/// `DeleteSessionIo::record_revocation`: `Updated` exactly when the one audit
/// statement ran (its row count is not observed); then exactly the revoke
/// rewrite (an absent target stays absent); on failure unchanged.
pub proof fn revoke_session_is_honest(d: Db, sess: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = revoke_session(d, sess, f);
            &&& (obs == DeleteRecordObservation::Updated <==> no_fault_in(f, 1))
            &&& (obs == DeleteRecordObservation::Failed <==> faulted(f, 0))
            &&& obs == DeleteRecordObservation::Updated ==> post == if lookup(d.sessions, sess) is Some {
                st_revoke_session(d, sess)
            } else {
                d
            }
            &&& obs != DeleteRecordObservation::Updated ==> post == d
        }),
{
}

/// `DeleteSessionIo::lockout_session`: `Applied` exactly when the sentinel
/// write ran; then the sentinel holds the marker and nothing else changed; on
/// failure the store is unchanged.
pub proof fn lockout_session_is_honest(s: Store, sess: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = lockout_session(s, sess, f);
            &&& (obs == DeleteSentinelObservation::Applied <==> no_fault_in(f, 1))
            &&& obs == DeleteSentinelObservation::Applied ==> {
                &&& (post.kv)(lockout_key(sess)) == Some(v_one())
                &&& forall|k: Txt| k != lockout_key(sess) ==> #[trigger] (post.kv)(k) == (s.kv)(k)
                &&& post.sets == s.sets
                &&& post.revoked == s.revoked
                &&& post.counters == s.counters
                &&& post.streaks == s.streaks
            }
            &&& obs != DeleteSentinelObservation::Applied ==> post == s
        }),
{
    reveal_with_fuel(run_store, 2);
}

/// `TokenIo::claim_token`: `Claimed` exactly when the marker was absent and
/// the write ran; `AlreadyClaimed` exactly when it was present; on success
/// only that one key changed; a collision and a failure change nothing.
pub proof fn token_claim_is_honest(s: Store, sess: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = token_claim(s, sess, f);
            &&& (obs == TokenClaimObservation::Claimed <==> (no_fault_in(f, 1) && (s.kv)(claim_marker_key(sess)) is None))
            &&& (obs == TokenClaimObservation::AlreadyClaimed <==> (no_fault_in(f, 1) && (s.kv)(
                claim_marker_key(sess),
            ) is Some))
            &&& (obs == TokenClaimObservation::StorageFailed <==> faulted(f, 0))
            &&& obs == TokenClaimObservation::Claimed ==> {
                &&& (post.kv)(claim_marker_key(sess)) == Some(v_one())
                &&& forall|k: Txt| k != claim_marker_key(sess) ==> #[trigger] (post.kv)(k) == (s.kv)(k)
                &&& post.sets == s.sets
                &&& post.revoked == s.revoked
                &&& post.counters == s.counters
            }
            &&& obs != TokenClaimObservation::Claimed ==> post == s
        }),
{
}

/// The issue-time lockout re-check: present, absent and failed are each the
/// store's truth, and the read changes nothing.
pub proof fn token_sentinel_is_honest(s: Store, sess: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = token_sentinel(s, sess, f);
            &&& (obs == ExistsOutcome::Absent <==> (no_fault_in(f, 1) && (s.kv)(token_sentinel_key(sess)) is None))
            &&& (obs == ExistsOutcome::Present <==> (no_fault_in(f, 1) && (s.kv)(token_sentinel_key(sess)) is Some))
            &&& (obs == ExistsOutcome::Failed <==> faulted(f, 0))
            &&& post == s
        }),
{
}

/// `TokenIo::release_token`: `Released` exactly when the one delete ran; on
/// success exactly the claim key is removed; a failed delete changes nothing,
/// so the claim stays and the exchange fails closed.
pub proof fn token_release_is_honest(s: Store, sess: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = token_release(s, sess, f);
            &&& (obs == TokenReleaseObservation::Released <==> no_fault_in(f, 1))
            &&& (obs == TokenReleaseObservation::StorageFailed <==> faulted(f, 0))
            &&& obs == TokenReleaseObservation::Released ==> {
                &&& (post.kv)(claim_marker_key(sess)) is None
                &&& forall|k: Txt| k != claim_marker_key(sess) ==> #[trigger] (post.kv)(k) == (s.kv)(k)
                &&& post.sets == s.sets
                &&& post.revoked == s.revoked
                &&& post.counters == s.counters
            }
            &&& obs != TokenReleaseObservation::Released ==> post == s
        }),
{
    reveal_with_fuel(run_store, 2);
}

/// `TokenIo::issue_token`: `Issued` exactly when the issuer produced a token,
/// the issue-time sentinel was absent and the JTI track ran; then the JTI is
/// in the session's set and no key, JTI revocation or counter changed. Any
/// other outcome leaves the store exactly as it was.
pub proof fn token_issue_is_honest(s: Store, sess: Txt, jti: Txt, paseto_ok: bool, f: Option<nat>)
    ensures
        ({
            let (obs, post) = token_issue(s, sess, jti, paseto_ok, f);
            &&& (obs == TokenIssueObservation::Issued <==> (paseto_ok && no_fault_in(f, 2) && (s.kv)(
                token_sentinel_key(sess),
            ) is None))
            &&& obs == TokenIssueObservation::Issued ==> {
                &&& (post.sets)(track_key(sess)).contains(jti)
                &&& post.kv == s.kv
                &&& post.revoked == s.revoked
                &&& post.counters == s.counters
            }
            &&& obs != TokenIssueObservation::Issued ==> post == s
        }),
{
    reveal_with_fuel(run_store, 2);
    let (obs, post) = token_issue(s, sess, jti, paseto_ok, f);
    if obs == TokenIssueObservation::Issued {
        assert((post.sets)(track_key(sess))[0] == jti);
    }
}

// ── Web-session facts the driver relies on ─────────────────────────────────

/// An `Inserted` pending row is exactly what `start` reports: pending, bound
/// to the committed approver, with no user or grant fields.
pub proof fn inserted_pending_is_stored(
    d: Db,
    sess: Txt,
    approver: Txt,
    hash: Txt,
    epk: Txt,
    vk: Txt,
    nonce: Txt,
    now: Txt,
    now_secs: u64,
    f: Option<nat>,
)
    ensures
        insert_pending(d, sess, approver, hash, epk, vk, nonce, now, now_secs, f).0 == StartInsertObservation::Inserted
            ==> (lookup(insert_pending(d, sess, approver, hash, epk, vk, nonce, now, now_secs, f).1.sessions, sess) matches Some(r)
            && r.status == v_pending() && r.user is None && r.approver == Some(approver) && r.capsule is None),
{
    insert_pending_is_honest(d, sess, approver, hash, epk, vk, nonce, now, now_secs, f);
    lookup_insert_row(d.sessions, sess, inserted_pending_session(approver, hash, epk, vk, nonce, now, now_secs));
}

/// An `Updated` grant held every guard the CAS checks.
pub proof fn grant_updated_only_pending_guarded(
    d: Db,
    sess: Txt,
    usr: Txt,
    dev: Txt,
    mode: Txt,
    capsule: Txt,
    expires: Txt,
    epoch: i64,
    expires_secs: u64,
    f: Option<nat>,
)
    ensures
        grant_update(d, sess, usr, dev, mode, capsule, expires, epoch, expires_secs, f).0
            == GrantUpdateObservation::Updated ==> grant_guard(d, sess, usr, dev, epoch),
{
    grant_update_is_honest(d, sess, usr, dev, mode, capsule, expires, epoch, expires_secs, f);
}

/// An `Updated` grant changed only the `web_sessions` table.
pub proof fn grant_updated_changes_only_sessions(
    d: Db,
    sess: Txt,
    usr: Txt,
    dev: Txt,
    mode: Txt,
    capsule: Txt,
    expires: Txt,
    epoch: i64,
    expires_secs: u64,
    f: Option<nat>,
)
    ensures
        ({
            let (obs, post) = grant_update(d, sess, usr, dev, mode, capsule, expires, epoch, expires_secs, f);
            obs == GrantUpdateObservation::Updated ==> post == Db { sessions: post.sessions, ..d }
        }),
{
    grant_update_is_honest(d, sess, usr, dev, mode, capsule, expires, epoch, expires_secs, f);
}

/// A `Claimed` token means the marker was absent before the write and present
/// after it: the one-shot claim.
pub proof fn token_claim_is_first_writer_wins(s: Store, sess: Txt, f: Option<nat>)
    ensures
        token_claim(s, sess, f).0 == TokenClaimObservation::Claimed ==> (s.kv)(claim_marker_key(sess)) is None && (
        token_claim(s, sess, f).1.kv)(claim_marker_key(sess)) == Some(v_one()),
{
    token_claim_is_honest(s, sess, f);
}

/// A successful release removes exactly the one claim key, so the next claim
/// succeeds.
pub proof fn token_release_frees_the_claim(s: Store, sess: Txt, f: Option<nat>)
    ensures
        token_release(s, sess, f).0 == TokenReleaseObservation::Released ==> (token_release(s, sess, f).1.kv)(
            claim_marker_key(sess),
        ) is None && token_claim(token_release(s, sess, f).1, sess, None).0 == TokenClaimObservation::Claimed,
{
    token_release_is_honest(s, sess, f);
    token_claim_is_honest(token_release(s, sess, f).1, sess, None);
}

/// A failed release leaves the claim in place: retries keep seeing
/// `AlreadyClaimed`.
pub proof fn token_release_failure_keeps_the_claim(s: Store, sess: Txt, f: Option<nat>)
    ensures
        token_release(s, sess, f).0 == TokenReleaseObservation::StorageFailed ==> token_release(s, sess, f).1 == s
            && ((s.kv)(claim_marker_key(sess)) is Some ==> token_claim(s, sess, None).0
            == TokenClaimObservation::AlreadyClaimed),
{
    token_release_is_honest(s, sess, f);
    token_claim_is_honest(s, sess, None);
}

/// An issued token is only released while no lockout sentinel is stored.
pub proof fn issued_token_is_not_locked_out(s: Store, sess: Txt, jti: Txt, paseto_ok: bool, f: Option<nat>)
    ensures
        token_issue(s, sess, jti, paseto_ok, f).0 == TokenIssueObservation::Issued ==> (s.kv)(token_sentinel_key(sess)) is None,
{
    token_issue_is_honest(s, sess, jti, paseto_ok, f);
}

/// An issued token's JTI is tracked, so the revocation sweep can retire it.
pub proof fn issued_token_is_tracked(s: Store, sess: Txt, jti: Txt, paseto_ok: bool, f: Option<nat>)
    ensures
        token_issue(s, sess, jti, paseto_ok, f).0 == TokenIssueObservation::Issued ==> (token_issue(
            s,
            sess,
            jti,
            paseto_ok,
            f,
        ).1.sets)(track_key(sess)).contains(jti),
{
    token_issue_is_honest(s, sess, jti, paseto_ok, f);
}

/// An `Applied` delete lockout left the sentinel in the store.
pub proof fn lockout_applied_means_sentinel_stored(s: Store, sess: Txt, f: Option<nat>)
    ensures
        lockout_session(s, sess, f).0 == DeleteSentinelObservation::Applied ==> (lockout_session(s, sess, f).1.kv)(
            lockout_key(sess),
        ) == Some(v_one()),
{
    lockout_session_is_honest(s, sess, f);
}

/// The sentinel the delete writes is the one the issue-time check reads, and
/// the one device revocation writes: one `device:revoked:` key per id.
pub proof fn sentinel_keys_agree(sess: Txt)
    ensures
        lockout_key(sess) == token_sentinel_key(sess),
        lockout_key(sess) == sentinel_key(sess),
{
}

/// An `Updated` audit record left exactly the revoked row.
pub proof fn revoke_record_marks_the_session(d: Db, sess: Txt, f: Option<nat>)
    ensures
        revoke_session(d, sess, f).0 == DeleteRecordObservation::Updated ==> revoke_session(d, sess, f).1 == if lookup(
            d.sessions,
            sess,
        ) is Some {
            st_revoke_session(d, sess)
        } else {
            d
        },
{
    revoke_session_is_honest(d, sess, f);
}

// ════════════════════════════════════════════════════════════════════════════
// 10. Honesty: shared web-session reads, cleanup and pre-driver limiters
// ════════════════════════════════════════════════════════════════════════════

/// The key an `Incr` (limiter) statement touches.
pub open spec fn incr_key(st: SStmt) -> Txt {
    match st {
        SStmt::Incr { key, .. } => key,
        _ => seq![],
    }
}

/// The key a `Ttl` (backoff precheck) statement reads.
pub open spec fn ttl_key(st: SStmt) -> Txt {
    match st {
        SStmt::Ttl { key } => key,
        _ => seq![],
    }
}

/// The decoding conformance pins for the shared lookup: every column is the
/// stored one, text exactly as stored.
pub open spec fn session_view_ok(v: SessionRowView, r: SessionRow) -> bool {
    &&& opt_v(v.user_id) == r.user
    &&& opt_v(v.approver_user_id) == r.approver
    &&& opt_v(v.poll_secret_hash) == r.poll_secret_hash
    &&& opt_v(v.web_vk) == r.web_vk
    &&& opt_v(v.link_nonce) == r.link_nonce
    &&& opt_v(v.mode) == r.mode
    &&& opt_v(v.status) == Some(r.status)
    &&& opt_v(v.capsule) == r.capsule
    &&& opt_v(v.expires_at) == r.expires_at
    &&& v.key_epoch == r.key_epoch
}

/// What `load_session` may return. The queried session is the one the plan
/// carries.
pub open spec fn read_session_ok(d: Db, st: SSql, failed: bool, out: ReadOutcome<SessionRowView>) -> bool {
    if failed {
        out is Failed
    } else {
        match st {
            SSql::SelectWebSessionById { session } => match lookup(d.sessions, session) {
                Some(r) => out matches ReadOutcome::Row(Some(v)) && session_view_ok(v, r),
                None => out == ReadOutcome::<SessionRowView>::Row(None),
            },
            _ => out is Failed,
        }
    }
}

/// `load_session`: the observation is exactly the stored row (every column),
/// `Absent` when no row matched, and a failed read is `QueryFailed`.
pub proof fn session_lookup_is_honest(d: Db, sess: Txt, failed: bool, out: ReadOutcome<SessionRowView>)
    requires
        read_session_ok(d, SSql::SelectWebSessionById { session: sess }, failed, out),
    ensures
        failed ==> classify_session_lookup_s(out) == SessionLookup::QueryFailed,
        !failed ==> match lookup(d.sessions, sess) {
            Some(r) => classify_session_lookup_s(out) matches SessionLookup::Row(v) && session_view_ok(v, r),
            None => classify_session_lookup_s(out) == SessionLookup::Absent,
        },
{
}

/// `get_sessions_list`: the classifier carries exactly the query's rows, and
/// a failed query is `QueryFailed`.
pub proof fn session_list_is_honest(v: Vec<SessionListRowView>, r: SessionsList, failed: bool)
    ensures
        classify_sessions_list_ok(if failed { ReadOutcome::Failed } else { ReadOutcome::Row(Some(v)) }, r) ==> if failed {
            r == SessionsList::QueryFailed
        } else {
            r matches SessionsList::Rows(w) && w@ == v@
        },
{
}

/// One cleanup delete, faultable at its own call: a failure changes nothing.
pub open spec fn cleanup_one(d: Db, st: SSql, f: Option<nat>, k: nat) -> (WriteOutcome, Db) {
    if faulted(f, k) {
        (WriteOutcome::Failed, d)
    } else {
        match exec_stmt(d, st) {
            Some((w, d2)) => (outcome_of(w), d2),
            None => (WriteOutcome::Failed, d),
        }
    }
}

pub open spec fn st_delete_revoked(d: Db) -> Db {
    Db { sessions: delete_rows(|r: SessionRow| is_revoked_row(r), d.sessions), ..d }
}

pub open spec fn st_delete_expired(d: Db, now_secs: u64) -> Db {
    Db { sessions: delete_rows(|r: SessionRow| is_expired_row(now_secs, r), d.sessions), ..d }
}

pub open spec fn st_delete_stale_pending(d: Db, cutoff_secs: u64) -> Db {
    Db { sessions: delete_rows(|r: SessionRow| is_stale_pending_row(cutoff_secs, r), d.sessions), ..d }
}

/// `cleanup_task`: each delete runs independently (a failure does not stop
/// the next), and the report carries each statement's exact row count.
pub open spec fn cleanup(d: Db, now: Txt, now_secs: u64, cut: Txt, cut_secs: u64, f: Option<nat>) -> (CleanupReport, Db) {
    let (o0, d1) = cleanup_one(d, SSql::DeleteRevokedWebSessions, f, 0);
    let (o1, d2) = cleanup_one(d1, SSql::DeleteExpiredWebSessions { now, now_secs }, f, 1);
    let (o2, d3) = cleanup_one(d2, SSql::DeleteStalePendingWebSessions { cutoff: cut, cutoff_secs: cut_secs }, f, 2);
    (classify_cleanup_s(o0, o1, o2), d3)
}

/// With no fault the three deletes run in order on the state each one leaves.
pub proof fn cleanup_runs_every_delete(d: Db, now: Txt, now_secs: u64, cut: Txt, cut_secs: u64)
    ensures
        cleanup(d, now, now_secs, cut, cut_secs, None).1 == st_delete_stale_pending(
            st_delete_expired(st_delete_revoked(d), now_secs),
            cut_secs,
        ),
{
}

/// A fault in the revoked-session delete purges nothing for it and the other
/// two still run.
pub proof fn cleanup_revoked_fault(d: Db, now: Txt, now_secs: u64, cut: Txt, cut_secs: u64)
    ensures
        cleanup(d, now, now_secs, cut, cut_secs, Some(0)).0.revoked == 0,
        cleanup(d, now, now_secs, cut, cut_secs, Some(0)).1 == st_delete_stale_pending(
            st_delete_expired(d, now_secs),
            cut_secs,
        ),
{
}

/// A fault in the expired-session delete purges nothing for it.
pub proof fn cleanup_expired_fault(d: Db, now: Txt, now_secs: u64, cut: Txt, cut_secs: u64)
    ensures
        cleanup(d, now, now_secs, cut, cut_secs, Some(1)).0.expired == 0,
        cleanup(d, now, now_secs, cut, cut_secs, Some(1)).1 == st_delete_stale_pending(st_delete_revoked(d), cut_secs),
{
}

/// A fault in the stale-pending delete purges nothing for it.
pub proof fn cleanup_pending_fault(d: Db, now: Txt, now_secs: u64, cut: Txt, cut_secs: u64)
    ensures
        cleanup(d, now, now_secs, cut, cut_secs, Some(2)).0.pending == 0,
        cleanup(d, now, now_secs, cut, cut_secs, Some(2)).1 == st_delete_expired(st_delete_revoked(d), now_secs),
{
}

/// With no fault each count is exactly the rows its delete removed.
pub proof fn cleanup_counts_are_exact(d: Db, now: Txt, now_secs: u64, cut: Txt, cut_secs: u64)
    ensures
        ({
            let d1 = st_delete_revoked(d);
            let d2 = st_delete_expired(d1, now_secs);
            let rep = cleanup(d, now, now_secs, cut, cut_secs, None).0;
            &&& rep.revoked == u64_of_nat(delete_count(|r: SessionRow| is_revoked_row(r), d.sessions))
            &&& rep.expired == u64_of_nat(delete_count(|r: SessionRow| is_expired_row(now_secs, r), d1.sessions))
            &&& rep.pending == u64_of_nat(delete_count(|r: SessionRow| is_stale_pending_row(cut_secs, r), d2.sessions))
        }),
{
}

/// The cleanup report maps each statement's applied row count straight
/// through, and reports zero for a failed statement.
pub proof fn cleanup_report_is_honest(a: WriteOutcome, b: WriteOutcome, c: WriteOutcome)
    ensures
        classify_cleanup_s(a, b, c).revoked == match a {
            WriteOutcome::Applied(n) => n,
            WriteOutcome::Failed => 0,
        },
        classify_cleanup_s(a, b, c).expired == match b {
            WriteOutcome::Applied(n) => n,
            WriteOutcome::Failed => 0,
        },
        classify_cleanup_s(a, b, c).pending == match c {
            WriteOutcome::Applied(n) => n,
            WriteOutcome::Failed => 0,
        },
{
}

/// A limiter: run the plan, classify all `n` outcomes.
pub open spec fn limit_run(s: Store, plan: Seq<SStmt>, f: Option<nat>) -> (LimitObservation, Store) {
    let r = run_store(s, plan, 0, f);
    (classify_limit_s(r.0, plan.len()), r.1)
}

/// `post_verify`: the request proceeds exactly when neither the per-IP
/// counter nor the backoff read refused; then the counter grew and nothing
/// else changed.
pub proof fn login_limits_is_honest(s: Store, ip: Txt, dev: Txt, f: Option<nat>)
    ensures
        ({
            let plan = plan_login_limits_s(ip, dev);
            let (obs, post) = limit_run(s, plan, f);
            &&& (obs == LimitObservation::Allowed <==> (no_fault_in(f, 2) && (s.counters)(incr_key(plan[0])) + 1 <= 10
                && (s.kv)(ttl_key(plan[1])) is None))
            &&& obs == LimitObservation::Allowed ==> post == apply_all(s, plan)
        }),
{
    reveal_with_fuel(run_store, 3);
    reveal_with_fuel(apply_all, 3);
    let plan = plan_login_limits_s(ip, dev);
    assert(plan.drop_first()[0] == plan[1]);
    assert(plan.drop_first().drop_first().len() == 0);
    let r = run_store(s, plan, 0, f);
    if r.0.len() == 2 && r.0[0] == StoreOutcome::Applied && r.0[1] == StoreOutcome::Applied {
        assert(forall|i: int| 0 <= i < 2 ==> r.0[i] == StoreOutcome::Applied);
    }
}

/// `StartIo::check_rate_limit`.
pub proof fn start_limit_is_honest(s: Store, ip: Txt, f: Option<nat>)
    ensures
        ({
            let plan = plan_start_limit_s(ip);
            let (obs, post) = limit_run(s, plan, f);
            &&& (obs == LimitObservation::Allowed <==> (no_fault_in(f, 1) && (s.counters)(incr_key(plan[0])) + 1 <= 30))
            &&& obs == LimitObservation::Allowed ==> post == apply_all(s, plan)
        }),
{
    reveal_with_fuel(run_store, 2);
    reveal_with_fuel(apply_all, 2);
    let r = run_store(s, plan_start_limit_s(ip), 0, f);
    if r.0.len() == 1 && r.0[0] == StoreOutcome::Applied {
        assert(forall|i: int| 0 <= i < 1 ==> r.0[i] == StoreOutcome::Applied);
    }
}

/// `TokenIo::check_token_limits`: the request proceeds exactly when both
/// budgets admitted it and no backoff window is live.
pub proof fn token_limits_is_honest(s: Store, ip: Txt, sess: Txt, f: Option<nat>)
    ensures
        ({
            let plan = plan_token_limits_s(ip, sess);
            let (obs, post) = limit_run(s, plan, f);
            &&& (obs == LimitObservation::Allowed <==> (no_fault_in(f, 3) && (s.counters)(incr_key(plan[0])) + 1 <= 10
                && (s.counters)(incr_key(plan[1])) + 1 <= 30 && (s.kv)(ttl_key(plan[2])) is None))
            &&& obs == LimitObservation::Allowed ==> post == apply_all(s, plan)
        }),
{
    reveal_with_fuel(run_store, 4);
    reveal_with_fuel(apply_all, 4);
    let plan = plan_token_limits_s(ip, sess);
    assert(plan.drop_first()[0] == plan[1]);
    assert(plan.drop_first().drop_first()[0] == plan[2]);
    assert(plan.drop_first().drop_first().drop_first().len() == 0);
    let r = run_store(s, plan, 0, f);
    if r.0.len() == 3 && r.0[0] == StoreOutcome::Applied && r.0[1] == StoreOutcome::Applied && r.0[2]
        == StoreOutcome::Applied {
        assert(forall|i: int| 0 <= i < 3 ==> r.0[i] == StoreOutcome::Applied);
    }
}

/// `get_session`'s poll limiter.
pub proof fn poll_limit_is_honest(s: Store, ip: Txt, f: Option<nat>)
    ensures
        ({
            let plan = plan_poll_limit_s(ip);
            let (obs, post) = limit_run(s, plan, f);
            &&& (obs == LimitObservation::Allowed <==> (no_fault_in(f, 1) && (s.counters)(incr_key(plan[0])) + 1 <= 120))
            &&& obs == LimitObservation::Allowed ==> post == apply_all(s, plan)
        }),
{
    reveal_with_fuel(run_store, 2);
    reveal_with_fuel(apply_all, 2);
    let r = run_store(s, plan_poll_limit_s(ip), 0, f);
    if r.0.len() == 1 && r.0[0] == StoreOutcome::Applied {
        assert(forall|i: int| 0 <= i < 1 ==> r.0[i] == StoreOutcome::Applied);
    }
}

/// `get_keys`'s per-user limiter.
pub proof fn keys_limit_is_honest(s: Store, usr: Txt, f: Option<nat>)
    ensures
        ({
            let plan = plan_keys_limit_s(usr);
            let (obs, post) = limit_run(s, plan, f);
            &&& (obs == LimitObservation::Allowed <==> (no_fault_in(f, 1) && (s.counters)(incr_key(plan[0])) + 1 <= 60))
            &&& obs == LimitObservation::Allowed ==> post == apply_all(s, plan)
        }),
{
    reveal_with_fuel(run_store, 2);
    reveal_with_fuel(apply_all, 2);
    let r = run_store(s, plan_keys_limit_s(usr), 0, f);
    if r.0.len() == 1 && r.0[0] == StoreOutcome::Applied {
        assert(forall|i: int| 0 <= i < 1 ==> r.0[i] == StoreOutcome::Applied);
    }
}

/// `get_session`'s one-shot capsule clear.
pub open spec fn capsule_clear(d: Db, sess: Txt, f: Option<nat>) -> (CapsuleClearObservation, Db) {
    if faulted(f, 0) {
        (classify_capsule_clear_s(WriteOutcome::Failed), d)
    } else {
        match exec_stmt(d, SSql::ClearSessionCapsule { session: sess }) {
            Some((w, d2)) => (classify_capsule_clear_s(outcome_of(w)), d2),
            None => (classify_capsule_clear_s(WriteOutcome::Failed), d),
        }
    }
}

/// Exactly the first caller retracts a live capsule; a fault retracts
/// nothing and changes nothing.
pub proof fn capsule_clear_is_honest(d: Db, sess: Txt, f: Option<nat>)
    ensures
        ({
            let (obs, post) = capsule_clear(d, sess, f);
            &&& !faulted(f, 0) ==> (obs == CapsuleClearObservation::Cleared <==> (lookup(d.sessions, sess) matches Some(
                r,
            ) && r.capsule is Some))
            &&& obs == CapsuleClearObservation::Cleared ==> post == st_clear_capsule(d, sess)
            &&& obs == CapsuleClearObservation::AlreadyCollected ==> post == d
            &&& faulted(f, 0) ==> obs == CapsuleClearObservation::StorageFailed && post == d
        }),
{
}

/// The cells the approver's key fetch decodes, as stored.
pub open spec fn keys_view_ok(v: SessionKeysView, r: SessionRow) -> bool {
    &&& opt_v(v.ephemeral_pk) == Some(r.ephemeral_pk)
    &&& opt_v(v.web_vk) == r.web_vk
    &&& opt_v(v.status) == Some(r.status)
}

/// What `get_keys`'s approver-scoped query may return.
pub open spec fn read_session_keys_ok(d: Db, st: SSql, failed: bool, out: ReadOutcome<SessionKeysView>) -> bool {
    if failed {
        out is Failed
    } else {
        match st {
            SSql::SelectSessionKeys { session, user } => match lookup(d.sessions, session) {
                Some(r) => if r.approver == Some(user) {
                    out matches ReadOutcome::Row(Some(v)) && keys_view_ok(v, r)
                } else {
                    out == ReadOutcome::<SessionKeysView>::Row(None)
                },
                None => out == ReadOutcome::<SessionKeysView>::Row(None),
            },
            _ => out is Failed,
        }
    }
}

/// `get_keys`: exactly the stored row when the caller is the committed
/// approver, `Absent` otherwise or when there is no row, and a failed read is
/// `QueryFailed`.
pub proof fn session_keys_is_honest(d: Db, sess: Txt, usr: Txt, failed: bool, out: ReadOutcome<SessionKeysView>)
    requires
        read_session_keys_ok(d, SSql::SelectSessionKeys { session: sess, user: usr }, failed, out),
    ensures
        failed ==> classify_session_keys_s(out) == SessionKeysLookup::QueryFailed,
        !failed ==> match lookup(d.sessions, sess) {
            Some(r) => if r.approver == Some(usr) {
                classify_session_keys_s(out) matches SessionKeysLookup::Row(v) && keys_view_ok(v, r)
            } else {
                classify_session_keys_s(out) == SessionKeysLookup::Absent
            },
            None => classify_session_keys_s(out) == SessionKeysLookup::Absent,
        },
{
}

// ════════════════════════════════════════════════════════════════════════════
// 11. Keys (O4): injective builders, disjoint namespaces
// ════════════════════════════════════════════════════════════════════════════
//
// `store.rs` builds every key with `store_key` (`prefix + id`) or
// `store_key_scoped` (`prefix + scope + ":" + id`), verified above to return
// exactly those characters. Hypothesis H: the last identifier of every
// two-argument key, and the sole identifier of the `rl:websession:token:` key,
// contains no `:`. UUIDs, base64 challenges and user ids are colon-free; an IP
// may contain `:` (IPv6) but is never the last argument. H is an explicit
// precondition below; the witnesses show it is inhabited and fails exactly
// where expected.

/// The 18 key formats.
pub ghost enum Builder {
    /// `jti:revoked:{jti}`
    BLogout,
    /// `device:revoked:{id}`
    BSentinel,
    /// `challenge:{nonce}`
    BChallenge,
    /// `rl:streak:verify:{ip}:{device}`
    BStreakVerify,
    /// `rl:backoff:verify:{ip}:{device}`
    BBackoffVerify,
    /// `rl:verify:fail:dev:{ip}:{device}`
    BVerifyFailDev,
    /// `device:jtis:{device}`
    BDeviceJtis,
    /// `rl:challenge:ip:{ip}`
    BChallengeIp,
    /// `rl:register:ip:{ip}`
    BRegisterIp,
    /// `rl:verify:ip:{ip}`
    BVerifyIp,
    /// `rl:websession:start:ip:{ip}`
    BWebStartIp,
    /// `rl:websession:token:ip:{ip}:{session}`
    BWebTokenIp,
    /// `rl:websession:token:{session}`
    BWebToken,
    /// `rl:backoff:websession:token:{ip}:{session}`
    BWebBackoff,
    /// `rl:streak:websession:token:{ip}:{session}`
    BWebStreak,
    /// `rl:websession:poll:ip:{ip}`
    BWebPollIp,
    /// `rl:websession:keys:user:{user}`
    BWebKeysUser,
    /// `web_session:token_issued:{session}`
    BTokenIssued,
}

/// The arguments a format uses. One-argument formats read `id`, except
/// `rl:verify:ip:`, whose plan reads the IP from the shared `(ip, device)`
/// pair (`plan_login_limits`).
pub ghost struct KeyArgs {
    pub scope: Txt,
    pub id: Txt,
}

pub open spec fn prefix_of(b: Builder) -> Txt {
    match b {
        Builder::BLogout => "jti:revoked:"@,
        Builder::BSentinel => "device:revoked:"@,
        Builder::BChallenge => "challenge:"@,
        Builder::BStreakVerify => "rl:streak:verify:"@,
        Builder::BBackoffVerify => "rl:backoff:verify:"@,
        Builder::BVerifyFailDev => "rl:verify:fail:dev:"@,
        Builder::BDeviceJtis => "device:jtis:"@,
        Builder::BChallengeIp => "rl:challenge:ip:"@,
        Builder::BRegisterIp => "rl:register:ip:"@,
        Builder::BVerifyIp => "rl:verify:ip:"@,
        Builder::BWebStartIp => "rl:websession:start:ip:"@,
        Builder::BWebTokenIp => "rl:websession:token:ip:"@,
        Builder::BWebToken => "rl:websession:token:"@,
        Builder::BWebBackoff => "rl:backoff:websession:token:"@,
        Builder::BWebStreak => "rl:streak:websession:token:"@,
        Builder::BWebPollIp => "rl:websession:poll:ip:"@,
        Builder::BWebKeysUser => "rl:websession:keys:user:"@,
        Builder::BTokenIssued => "web_session:token_issued:"@,
    }
}

/// Whether a format is `store_key_scoped`.
pub open spec fn is_scoped(b: Builder) -> bool {
    match b {
        Builder::BStreakVerify | Builder::BBackoffVerify | Builder::BVerifyFailDev | Builder::BWebTokenIp
        | Builder::BWebBackoff | Builder::BWebStreak => true,
        _ => false,
    }
}

/// The text after the literal prefix: `id`, or `scope + ":" + id`.
pub open spec fn suffix_of(b: Builder, a: KeyArgs) -> Txt {
    if is_scoped(b) {
        a.scope + seq![':'] + a.id
    } else if b is BVerifyIp {
        a.scope
    } else {
        a.id
    }
}

pub open spec fn key_of(b: Builder, a: KeyArgs) -> Txt {
    if is_scoped(b) {
        key2(prefix_of(b), a.scope, a.id)
    } else if b is BVerifyIp {
        key1(prefix_of(b), a.scope)
    } else {
        key1(prefix_of(b), a.id)
    }
}

/// No `:` among the characters.
pub open spec fn colon_free(t: Txt) -> bool {
    forall|i: int| 0 <= i < t.len() ==> #[trigger] t[i] != ':'
}

/// Hypothesis H for one key.
pub open spec fn key_hypothesis(b: Builder, a: KeyArgs) -> bool {
    (is_scoped(b) || b is BWebToken) ==> colon_free(a.id)
}

/// Every key is its literal prefix followed by its suffix.
pub proof fn key_of_eq(b: Builder, a: KeyArgs)
    ensures
        key_of(b, a) == prefix_of(b) + suffix_of(b, a),
{
    if is_scoped(b) {
        assert(prefix_of(b) + a.scope + seq![':'] + a.id =~= prefix_of(b) + (a.scope + seq![':'] + a.id));
    }
}

/// Two texts whose prefixes differ at `i` differ.
pub proof fn prefix_differs(p: Txt, q: Txt, i: int, x: Txt, y: Txt)
    requires
        0 <= i < p.len(),
        i < q.len(),
        p[i] != q[i],
    ensures
        p + x != q + y,
{
    assert((p + x)[i] == p[i]);
    assert((q + y)[i] == q[i]);
}

/// The first position where two distinct prefixes differ (neither is a
/// prefix of the other, except the one related pair handled by H).
pub open spec fn diff_index(b1: Builder, b2: Builder) -> int {
    match (b1, b2) {
        (Builder::BLogout, Builder::BSentinel) => 0,
        (Builder::BLogout, Builder::BChallenge) => 0,
        (Builder::BLogout, Builder::BStreakVerify) => 0,
        (Builder::BLogout, Builder::BBackoffVerify) => 0,
        (Builder::BLogout, Builder::BVerifyFailDev) => 0,
        (Builder::BLogout, Builder::BDeviceJtis) => 0,
        (Builder::BLogout, Builder::BChallengeIp) => 0,
        (Builder::BLogout, Builder::BRegisterIp) => 0,
        (Builder::BLogout, Builder::BVerifyIp) => 0,
        (Builder::BLogout, Builder::BWebStartIp) => 0,
        (Builder::BLogout, Builder::BWebTokenIp) => 0,
        (Builder::BLogout, Builder::BWebToken) => 0,
        (Builder::BLogout, Builder::BWebBackoff) => 0,
        (Builder::BLogout, Builder::BWebStreak) => 0,
        (Builder::BLogout, Builder::BWebPollIp) => 0,
        (Builder::BLogout, Builder::BWebKeysUser) => 0,
        (Builder::BLogout, Builder::BTokenIssued) => 0,
        (Builder::BSentinel, Builder::BLogout) => 0,
        (Builder::BSentinel, Builder::BChallenge) => 0,
        (Builder::BSentinel, Builder::BStreakVerify) => 0,
        (Builder::BSentinel, Builder::BBackoffVerify) => 0,
        (Builder::BSentinel, Builder::BVerifyFailDev) => 0,
        (Builder::BSentinel, Builder::BDeviceJtis) => 7,
        (Builder::BSentinel, Builder::BChallengeIp) => 0,
        (Builder::BSentinel, Builder::BRegisterIp) => 0,
        (Builder::BSentinel, Builder::BVerifyIp) => 0,
        (Builder::BSentinel, Builder::BWebStartIp) => 0,
        (Builder::BSentinel, Builder::BWebTokenIp) => 0,
        (Builder::BSentinel, Builder::BWebToken) => 0,
        (Builder::BSentinel, Builder::BWebBackoff) => 0,
        (Builder::BSentinel, Builder::BWebStreak) => 0,
        (Builder::BSentinel, Builder::BWebPollIp) => 0,
        (Builder::BSentinel, Builder::BWebKeysUser) => 0,
        (Builder::BSentinel, Builder::BTokenIssued) => 0,
        (Builder::BChallenge, Builder::BLogout) => 0,
        (Builder::BChallenge, Builder::BSentinel) => 0,
        (Builder::BChallenge, Builder::BStreakVerify) => 0,
        (Builder::BChallenge, Builder::BBackoffVerify) => 0,
        (Builder::BChallenge, Builder::BVerifyFailDev) => 0,
        (Builder::BChallenge, Builder::BDeviceJtis) => 0,
        (Builder::BChallenge, Builder::BChallengeIp) => 0,
        (Builder::BChallenge, Builder::BRegisterIp) => 0,
        (Builder::BChallenge, Builder::BVerifyIp) => 0,
        (Builder::BChallenge, Builder::BWebStartIp) => 0,
        (Builder::BChallenge, Builder::BWebTokenIp) => 0,
        (Builder::BChallenge, Builder::BWebToken) => 0,
        (Builder::BChallenge, Builder::BWebBackoff) => 0,
        (Builder::BChallenge, Builder::BWebStreak) => 0,
        (Builder::BChallenge, Builder::BWebPollIp) => 0,
        (Builder::BChallenge, Builder::BWebKeysUser) => 0,
        (Builder::BChallenge, Builder::BTokenIssued) => 0,
        (Builder::BStreakVerify, Builder::BLogout) => 0,
        (Builder::BStreakVerify, Builder::BSentinel) => 0,
        (Builder::BStreakVerify, Builder::BChallenge) => 0,
        (Builder::BStreakVerify, Builder::BBackoffVerify) => 3,
        (Builder::BStreakVerify, Builder::BVerifyFailDev) => 3,
        (Builder::BStreakVerify, Builder::BDeviceJtis) => 0,
        (Builder::BStreakVerify, Builder::BChallengeIp) => 3,
        (Builder::BStreakVerify, Builder::BRegisterIp) => 3,
        (Builder::BStreakVerify, Builder::BVerifyIp) => 3,
        (Builder::BStreakVerify, Builder::BWebStartIp) => 3,
        (Builder::BStreakVerify, Builder::BWebTokenIp) => 3,
        (Builder::BStreakVerify, Builder::BWebToken) => 3,
        (Builder::BStreakVerify, Builder::BWebBackoff) => 3,
        (Builder::BStreakVerify, Builder::BWebStreak) => 10,
        (Builder::BStreakVerify, Builder::BWebPollIp) => 3,
        (Builder::BStreakVerify, Builder::BWebKeysUser) => 3,
        (Builder::BStreakVerify, Builder::BTokenIssued) => 0,
        (Builder::BBackoffVerify, Builder::BLogout) => 0,
        (Builder::BBackoffVerify, Builder::BSentinel) => 0,
        (Builder::BBackoffVerify, Builder::BChallenge) => 0,
        (Builder::BBackoffVerify, Builder::BStreakVerify) => 3,
        (Builder::BBackoffVerify, Builder::BVerifyFailDev) => 3,
        (Builder::BBackoffVerify, Builder::BDeviceJtis) => 0,
        (Builder::BBackoffVerify, Builder::BChallengeIp) => 3,
        (Builder::BBackoffVerify, Builder::BRegisterIp) => 3,
        (Builder::BBackoffVerify, Builder::BVerifyIp) => 3,
        (Builder::BBackoffVerify, Builder::BWebStartIp) => 3,
        (Builder::BBackoffVerify, Builder::BWebTokenIp) => 3,
        (Builder::BBackoffVerify, Builder::BWebToken) => 3,
        (Builder::BBackoffVerify, Builder::BWebBackoff) => 11,
        (Builder::BBackoffVerify, Builder::BWebStreak) => 3,
        (Builder::BBackoffVerify, Builder::BWebPollIp) => 3,
        (Builder::BBackoffVerify, Builder::BWebKeysUser) => 3,
        (Builder::BBackoffVerify, Builder::BTokenIssued) => 0,
        (Builder::BVerifyFailDev, Builder::BLogout) => 0,
        (Builder::BVerifyFailDev, Builder::BSentinel) => 0,
        (Builder::BVerifyFailDev, Builder::BChallenge) => 0,
        (Builder::BVerifyFailDev, Builder::BStreakVerify) => 3,
        (Builder::BVerifyFailDev, Builder::BBackoffVerify) => 3,
        (Builder::BVerifyFailDev, Builder::BDeviceJtis) => 0,
        (Builder::BVerifyFailDev, Builder::BChallengeIp) => 3,
        (Builder::BVerifyFailDev, Builder::BRegisterIp) => 3,
        (Builder::BVerifyFailDev, Builder::BVerifyIp) => 10,
        (Builder::BVerifyFailDev, Builder::BWebStartIp) => 3,
        (Builder::BVerifyFailDev, Builder::BWebTokenIp) => 3,
        (Builder::BVerifyFailDev, Builder::BWebToken) => 3,
        (Builder::BVerifyFailDev, Builder::BWebBackoff) => 3,
        (Builder::BVerifyFailDev, Builder::BWebStreak) => 3,
        (Builder::BVerifyFailDev, Builder::BWebPollIp) => 3,
        (Builder::BVerifyFailDev, Builder::BWebKeysUser) => 3,
        (Builder::BVerifyFailDev, Builder::BTokenIssued) => 0,
        (Builder::BDeviceJtis, Builder::BLogout) => 0,
        (Builder::BDeviceJtis, Builder::BSentinel) => 7,
        (Builder::BDeviceJtis, Builder::BChallenge) => 0,
        (Builder::BDeviceJtis, Builder::BStreakVerify) => 0,
        (Builder::BDeviceJtis, Builder::BBackoffVerify) => 0,
        (Builder::BDeviceJtis, Builder::BVerifyFailDev) => 0,
        (Builder::BDeviceJtis, Builder::BChallengeIp) => 0,
        (Builder::BDeviceJtis, Builder::BRegisterIp) => 0,
        (Builder::BDeviceJtis, Builder::BVerifyIp) => 0,
        (Builder::BDeviceJtis, Builder::BWebStartIp) => 0,
        (Builder::BDeviceJtis, Builder::BWebTokenIp) => 0,
        (Builder::BDeviceJtis, Builder::BWebToken) => 0,
        (Builder::BDeviceJtis, Builder::BWebBackoff) => 0,
        (Builder::BDeviceJtis, Builder::BWebStreak) => 0,
        (Builder::BDeviceJtis, Builder::BWebPollIp) => 0,
        (Builder::BDeviceJtis, Builder::BWebKeysUser) => 0,
        (Builder::BDeviceJtis, Builder::BTokenIssued) => 0,
        (Builder::BChallengeIp, Builder::BLogout) => 0,
        (Builder::BChallengeIp, Builder::BSentinel) => 0,
        (Builder::BChallengeIp, Builder::BChallenge) => 0,
        (Builder::BChallengeIp, Builder::BStreakVerify) => 3,
        (Builder::BChallengeIp, Builder::BBackoffVerify) => 3,
        (Builder::BChallengeIp, Builder::BVerifyFailDev) => 3,
        (Builder::BChallengeIp, Builder::BDeviceJtis) => 0,
        (Builder::BChallengeIp, Builder::BRegisterIp) => 3,
        (Builder::BChallengeIp, Builder::BVerifyIp) => 3,
        (Builder::BChallengeIp, Builder::BWebStartIp) => 3,
        (Builder::BChallengeIp, Builder::BWebTokenIp) => 3,
        (Builder::BChallengeIp, Builder::BWebToken) => 3,
        (Builder::BChallengeIp, Builder::BWebBackoff) => 3,
        (Builder::BChallengeIp, Builder::BWebStreak) => 3,
        (Builder::BChallengeIp, Builder::BWebPollIp) => 3,
        (Builder::BChallengeIp, Builder::BWebKeysUser) => 3,
        (Builder::BChallengeIp, Builder::BTokenIssued) => 0,
        (Builder::BRegisterIp, Builder::BLogout) => 0,
        (Builder::BRegisterIp, Builder::BSentinel) => 0,
        (Builder::BRegisterIp, Builder::BChallenge) => 0,
        (Builder::BRegisterIp, Builder::BStreakVerify) => 3,
        (Builder::BRegisterIp, Builder::BBackoffVerify) => 3,
        (Builder::BRegisterIp, Builder::BVerifyFailDev) => 3,
        (Builder::BRegisterIp, Builder::BDeviceJtis) => 0,
        (Builder::BRegisterIp, Builder::BChallengeIp) => 3,
        (Builder::BRegisterIp, Builder::BVerifyIp) => 3,
        (Builder::BRegisterIp, Builder::BWebStartIp) => 3,
        (Builder::BRegisterIp, Builder::BWebTokenIp) => 3,
        (Builder::BRegisterIp, Builder::BWebToken) => 3,
        (Builder::BRegisterIp, Builder::BWebBackoff) => 3,
        (Builder::BRegisterIp, Builder::BWebStreak) => 3,
        (Builder::BRegisterIp, Builder::BWebPollIp) => 3,
        (Builder::BRegisterIp, Builder::BWebKeysUser) => 3,
        (Builder::BRegisterIp, Builder::BTokenIssued) => 0,
        (Builder::BVerifyIp, Builder::BLogout) => 0,
        (Builder::BVerifyIp, Builder::BSentinel) => 0,
        (Builder::BVerifyIp, Builder::BChallenge) => 0,
        (Builder::BVerifyIp, Builder::BStreakVerify) => 3,
        (Builder::BVerifyIp, Builder::BBackoffVerify) => 3,
        (Builder::BVerifyIp, Builder::BVerifyFailDev) => 10,
        (Builder::BVerifyIp, Builder::BDeviceJtis) => 0,
        (Builder::BVerifyIp, Builder::BChallengeIp) => 3,
        (Builder::BVerifyIp, Builder::BRegisterIp) => 3,
        (Builder::BVerifyIp, Builder::BWebStartIp) => 3,
        (Builder::BVerifyIp, Builder::BWebTokenIp) => 3,
        (Builder::BVerifyIp, Builder::BWebToken) => 3,
        (Builder::BVerifyIp, Builder::BWebBackoff) => 3,
        (Builder::BVerifyIp, Builder::BWebStreak) => 3,
        (Builder::BVerifyIp, Builder::BWebPollIp) => 3,
        (Builder::BVerifyIp, Builder::BWebKeysUser) => 3,
        (Builder::BVerifyIp, Builder::BTokenIssued) => 0,
        (Builder::BWebStartIp, Builder::BLogout) => 0,
        (Builder::BWebStartIp, Builder::BSentinel) => 0,
        (Builder::BWebStartIp, Builder::BChallenge) => 0,
        (Builder::BWebStartIp, Builder::BStreakVerify) => 3,
        (Builder::BWebStartIp, Builder::BBackoffVerify) => 3,
        (Builder::BWebStartIp, Builder::BVerifyFailDev) => 3,
        (Builder::BWebStartIp, Builder::BDeviceJtis) => 0,
        (Builder::BWebStartIp, Builder::BChallengeIp) => 3,
        (Builder::BWebStartIp, Builder::BRegisterIp) => 3,
        (Builder::BWebStartIp, Builder::BVerifyIp) => 3,
        (Builder::BWebStartIp, Builder::BWebTokenIp) => 14,
        (Builder::BWebStartIp, Builder::BWebToken) => 14,
        (Builder::BWebStartIp, Builder::BWebBackoff) => 3,
        (Builder::BWebStartIp, Builder::BWebStreak) => 3,
        (Builder::BWebStartIp, Builder::BWebPollIp) => 14,
        (Builder::BWebStartIp, Builder::BWebKeysUser) => 14,
        (Builder::BWebStartIp, Builder::BTokenIssued) => 0,
        (Builder::BWebTokenIp, Builder::BLogout) => 0,
        (Builder::BWebTokenIp, Builder::BSentinel) => 0,
        (Builder::BWebTokenIp, Builder::BChallenge) => 0,
        (Builder::BWebTokenIp, Builder::BStreakVerify) => 3,
        (Builder::BWebTokenIp, Builder::BBackoffVerify) => 3,
        (Builder::BWebTokenIp, Builder::BVerifyFailDev) => 3,
        (Builder::BWebTokenIp, Builder::BDeviceJtis) => 0,
        (Builder::BWebTokenIp, Builder::BChallengeIp) => 3,
        (Builder::BWebTokenIp, Builder::BRegisterIp) => 3,
        (Builder::BWebTokenIp, Builder::BVerifyIp) => 3,
        (Builder::BWebTokenIp, Builder::BWebStartIp) => 14,
        (Builder::BWebTokenIp, Builder::BWebBackoff) => 3,
        (Builder::BWebTokenIp, Builder::BWebStreak) => 3,
        (Builder::BWebTokenIp, Builder::BWebPollIp) => 14,
        (Builder::BWebTokenIp, Builder::BWebKeysUser) => 14,
        (Builder::BWebTokenIp, Builder::BTokenIssued) => 0,
        (Builder::BWebToken, Builder::BLogout) => 0,
        (Builder::BWebToken, Builder::BSentinel) => 0,
        (Builder::BWebToken, Builder::BChallenge) => 0,
        (Builder::BWebToken, Builder::BStreakVerify) => 3,
        (Builder::BWebToken, Builder::BBackoffVerify) => 3,
        (Builder::BWebToken, Builder::BVerifyFailDev) => 3,
        (Builder::BWebToken, Builder::BDeviceJtis) => 0,
        (Builder::BWebToken, Builder::BChallengeIp) => 3,
        (Builder::BWebToken, Builder::BRegisterIp) => 3,
        (Builder::BWebToken, Builder::BVerifyIp) => 3,
        (Builder::BWebToken, Builder::BWebStartIp) => 14,
        (Builder::BWebToken, Builder::BWebBackoff) => 3,
        (Builder::BWebToken, Builder::BWebStreak) => 3,
        (Builder::BWebToken, Builder::BWebPollIp) => 14,
        (Builder::BWebToken, Builder::BWebKeysUser) => 14,
        (Builder::BWebToken, Builder::BTokenIssued) => 0,
        (Builder::BWebBackoff, Builder::BLogout) => 0,
        (Builder::BWebBackoff, Builder::BSentinel) => 0,
        (Builder::BWebBackoff, Builder::BChallenge) => 0,
        (Builder::BWebBackoff, Builder::BStreakVerify) => 3,
        (Builder::BWebBackoff, Builder::BBackoffVerify) => 11,
        (Builder::BWebBackoff, Builder::BVerifyFailDev) => 3,
        (Builder::BWebBackoff, Builder::BDeviceJtis) => 0,
        (Builder::BWebBackoff, Builder::BChallengeIp) => 3,
        (Builder::BWebBackoff, Builder::BRegisterIp) => 3,
        (Builder::BWebBackoff, Builder::BVerifyIp) => 3,
        (Builder::BWebBackoff, Builder::BWebStartIp) => 3,
        (Builder::BWebBackoff, Builder::BWebTokenIp) => 3,
        (Builder::BWebBackoff, Builder::BWebToken) => 3,
        (Builder::BWebBackoff, Builder::BWebStreak) => 3,
        (Builder::BWebBackoff, Builder::BWebPollIp) => 3,
        (Builder::BWebBackoff, Builder::BWebKeysUser) => 3,
        (Builder::BWebBackoff, Builder::BTokenIssued) => 0,
        (Builder::BWebStreak, Builder::BLogout) => 0,
        (Builder::BWebStreak, Builder::BSentinel) => 0,
        (Builder::BWebStreak, Builder::BChallenge) => 0,
        (Builder::BWebStreak, Builder::BStreakVerify) => 10,
        (Builder::BWebStreak, Builder::BBackoffVerify) => 3,
        (Builder::BWebStreak, Builder::BVerifyFailDev) => 3,
        (Builder::BWebStreak, Builder::BDeviceJtis) => 0,
        (Builder::BWebStreak, Builder::BChallengeIp) => 3,
        (Builder::BWebStreak, Builder::BRegisterIp) => 3,
        (Builder::BWebStreak, Builder::BVerifyIp) => 3,
        (Builder::BWebStreak, Builder::BWebStartIp) => 3,
        (Builder::BWebStreak, Builder::BWebTokenIp) => 3,
        (Builder::BWebStreak, Builder::BWebToken) => 3,
        (Builder::BWebStreak, Builder::BWebBackoff) => 3,
        (Builder::BWebStreak, Builder::BWebPollIp) => 3,
        (Builder::BWebStreak, Builder::BWebKeysUser) => 3,
        (Builder::BWebStreak, Builder::BTokenIssued) => 0,
        (Builder::BWebPollIp, Builder::BLogout) => 0,
        (Builder::BWebPollIp, Builder::BSentinel) => 0,
        (Builder::BWebPollIp, Builder::BChallenge) => 0,
        (Builder::BWebPollIp, Builder::BStreakVerify) => 3,
        (Builder::BWebPollIp, Builder::BBackoffVerify) => 3,
        (Builder::BWebPollIp, Builder::BVerifyFailDev) => 3,
        (Builder::BWebPollIp, Builder::BDeviceJtis) => 0,
        (Builder::BWebPollIp, Builder::BChallengeIp) => 3,
        (Builder::BWebPollIp, Builder::BRegisterIp) => 3,
        (Builder::BWebPollIp, Builder::BVerifyIp) => 3,
        (Builder::BWebPollIp, Builder::BWebStartIp) => 14,
        (Builder::BWebPollIp, Builder::BWebTokenIp) => 14,
        (Builder::BWebPollIp, Builder::BWebToken) => 14,
        (Builder::BWebPollIp, Builder::BWebBackoff) => 3,
        (Builder::BWebPollIp, Builder::BWebStreak) => 3,
        (Builder::BWebPollIp, Builder::BWebKeysUser) => 14,
        (Builder::BWebPollIp, Builder::BTokenIssued) => 0,
        (Builder::BWebKeysUser, Builder::BLogout) => 0,
        (Builder::BWebKeysUser, Builder::BSentinel) => 0,
        (Builder::BWebKeysUser, Builder::BChallenge) => 0,
        (Builder::BWebKeysUser, Builder::BStreakVerify) => 3,
        (Builder::BWebKeysUser, Builder::BBackoffVerify) => 3,
        (Builder::BWebKeysUser, Builder::BVerifyFailDev) => 3,
        (Builder::BWebKeysUser, Builder::BDeviceJtis) => 0,
        (Builder::BWebKeysUser, Builder::BChallengeIp) => 3,
        (Builder::BWebKeysUser, Builder::BRegisterIp) => 3,
        (Builder::BWebKeysUser, Builder::BVerifyIp) => 3,
        (Builder::BWebKeysUser, Builder::BWebStartIp) => 14,
        (Builder::BWebKeysUser, Builder::BWebTokenIp) => 14,
        (Builder::BWebKeysUser, Builder::BWebToken) => 14,
        (Builder::BWebKeysUser, Builder::BWebBackoff) => 3,
        (Builder::BWebKeysUser, Builder::BWebStreak) => 3,
        (Builder::BWebKeysUser, Builder::BWebPollIp) => 14,
        (Builder::BWebKeysUser, Builder::BTokenIssued) => 0,
        (Builder::BTokenIssued, Builder::BLogout) => 0,
        (Builder::BTokenIssued, Builder::BSentinel) => 0,
        (Builder::BTokenIssued, Builder::BChallenge) => 0,
        (Builder::BTokenIssued, Builder::BStreakVerify) => 0,
        (Builder::BTokenIssued, Builder::BBackoffVerify) => 0,
        (Builder::BTokenIssued, Builder::BVerifyFailDev) => 0,
        (Builder::BTokenIssued, Builder::BDeviceJtis) => 0,
        (Builder::BTokenIssued, Builder::BChallengeIp) => 0,
        (Builder::BTokenIssued, Builder::BRegisterIp) => 0,
        (Builder::BTokenIssued, Builder::BVerifyIp) => 0,
        (Builder::BTokenIssued, Builder::BWebStartIp) => 0,
        (Builder::BTokenIssued, Builder::BWebTokenIp) => 0,
        (Builder::BTokenIssued, Builder::BWebToken) => 0,
        (Builder::BTokenIssued, Builder::BWebBackoff) => 0,
        (Builder::BTokenIssued, Builder::BWebStreak) => 0,
        (Builder::BTokenIssued, Builder::BWebPollIp) => 0,
        (Builder::BTokenIssued, Builder::BWebKeysUser) => 0,
        _ => 0,
    }
}

/// `rl:websession:token:` is a prefix of `rl:websession:token:ip:`.
pub open spec fn related(b1: Builder, b2: Builder) -> bool {
    (b1 is BWebToken && b2 is BWebTokenIp) || (b1 is BWebTokenIp && b2 is BWebToken)
}

pub proof fn prefixes_differ(b1: Builder, b2: Builder)
    requires
        b1 != b2,
        !related(b1, b2),
    ensures
        0 <= diff_index(b1, b2) < prefix_of(b1).len(),
        diff_index(b1, b2) < prefix_of(b2).len(),
        prefix_of(b1)[diff_index(b1, b2)] != prefix_of(b2)[diff_index(b1, b2)],
{
    reveal_strlit("jti:revoked:");
    reveal_strlit("device:revoked:");
    reveal_strlit("challenge:");
    reveal_strlit("rl:streak:verify:");
    reveal_strlit("rl:backoff:verify:");
    reveal_strlit("rl:verify:fail:dev:");
    reveal_strlit("device:jtis:");
    reveal_strlit("rl:challenge:ip:");
    reveal_strlit("rl:register:ip:");
    reveal_strlit("rl:verify:ip:");
    reveal_strlit("rl:websession:start:ip:");
    reveal_strlit("rl:websession:token:ip:");
    reveal_strlit("rl:websession:token:");
    reveal_strlit("rl:backoff:websession:token:");
    reveal_strlit("rl:streak:websession:token:");
    reveal_strlit("rl:websession:poll:ip:");
    reveal_strlit("rl:websession:keys:user:");
    reveal_strlit("web_session:token_issued:");
}

/// The related pair: a session key would have to carry the `ip:` colon.
pub proof fn token_vs_token_ip(a1: KeyArgs, a2: KeyArgs)
    requires
        colon_free(a1.id),
    ensures
        key_of(Builder::BWebToken, a1) != key_of(Builder::BWebTokenIp, a2),
{
    reveal_strlit("rl:websession:token:");
    reveal_strlit("rl:websession:token:ip:");
    let p = "rl:websession:token:"@;
    let k1 = key_of(Builder::BWebToken, a1);
    let k2 = key_of(Builder::BWebTokenIp, a2);
    if k1 == k2 {
        assert(p.len() == 20);
        assert(k1.len() == 20 + a1.id.len());
        assert(k2.len() >= 24);
        assert(a1.id.len() >= 4);
        assert(k1[p.len() as int + 2] == a1.id[2]);
        assert(k2[p.len() as int + 2] == ':');
    }
}

/// Different builders never collide (under H).
pub proof fn key_of_disjoint(b1: Builder, b2: Builder, a1: KeyArgs, a2: KeyArgs)
    requires
        b1 != b2,
        key_hypothesis(b1, a1),
        key_hypothesis(b2, a2),
    ensures
        key_of(b1, a1) != key_of(b2, a2),
{
    if b1 is BWebToken && b2 is BWebTokenIp {
        token_vs_token_ip(a1, a2);
    } else if b1 is BWebTokenIp && b2 is BWebToken {
        token_vs_token_ip(a2, a1);
    } else {
        key_of_eq(b1, a1);
        key_of_eq(b2, a2);
        prefixes_differ(b1, b2);
        prefix_differs(prefix_of(b1), prefix_of(b2), diff_index(b1, b2), suffix_of(b1, a1), suffix_of(b2, a2));
    }
}

/// `store_key` is injective in its id.
pub proof fn key1_injective(p: Txt, a: Txt, b: Txt)
    requires
        key1(p, a) == key1(p, b),
    ensures
        a == b,
{
    assert(a =~= key1(p, a).subrange(p.len() as int, key1(p, a).len() as int));
    assert(b =~= key1(p, b).subrange(p.len() as int, key1(p, b).len() as int));
}

/// `scope + ":" + id` with a colon-free `id` determines both parts: the last
/// `:` is the separator.
pub proof fn scoped_suffix_injective(s1: Txt, id1: Txt, s2: Txt, id2: Txt)
    requires
        colon_free(id1),
        colon_free(id2),
        s1 + seq![':'] + id1 == s2 + seq![':'] + id2,
    ensures
        s1 == s2,
        id1 == id2,
{
    let t1 = s1 + seq![':'] + id1;
    let t2 = s2 + seq![':'] + id2;
    let n = t1.len();
    if id1.len() < id2.len() {
        // In t1 the separator sits where t2 still has an id2 character.
        let j = n - id1.len() - 1;
        assert(t1[j] == ':');
        assert(t2[j] == id2[j - s2.len() - 1]);
    } else if id2.len() < id1.len() {
        let j = n - id2.len() - 1;
        assert(t2[j] == ':');
        assert(t1[j] == id1[j - s1.len() - 1]);
    }
    assert(id1.len() == id2.len());
    assert(s1.len() == s2.len());
    assert forall|i: int| 0 <= i < id1.len() implies id1[i] == id2[i] by {
        assert(t1[s1.len() + 1 + i] == id1[i]);
        assert(t2[s2.len() + 1 + i] == id2[i]);
    }
    assert forall|i: int| 0 <= i < s1.len() implies s1[i] == s2[i] by {
        assert(t1[i] == s1[i]);
        assert(t2[i] == s2[i]);
    }
    assert(id1 =~= id2);
    assert(s1 =~= s2);
}

/// `store_key_scoped` is injective in both arguments (under H).
pub proof fn key2_injective(p: Txt, s1: Txt, id1: Txt, s2: Txt, id2: Txt)
    requires
        colon_free(id1),
        colon_free(id2),
        key2(p, s1, id1) == key2(p, s2, id2),
    ensures
        s1 == s2,
        id1 == id2,
{
    assert(key2(p, s1, id1) =~= key1(p, s1 + seq![':'] + id1));
    assert(key2(p, s2, id2) =~= key1(p, s2 + seq![':'] + id2));
    key1_injective(p, s1 + seq![':'] + id1, s2 + seq![':'] + id2);
    scoped_suffix_injective(s1, id1, s2, id2);
}

/// The arguments a format reads are equal.
pub open spec fn same_key_args(b: Builder, a1: KeyArgs, a2: KeyArgs) -> bool {
    if is_scoped(b) {
        a1.scope == a2.scope && a1.id == a2.id
    } else if b is BVerifyIp {
        a1.scope == a2.scope
    } else {
        a1.id == a2.id
    }
}

/// Every builder is injective in the arguments it reads (under H): the 18
/// `key_*_injective` facts.
pub proof fn key_of_injective(b: Builder, a1: KeyArgs, a2: KeyArgs)
    requires
        key_hypothesis(b, a1),
        key_hypothesis(b, a2),
        key_of(b, a1) == key_of(b, a2),
    ensures
        same_key_args(b, a1, a2),
{
    if is_scoped(b) {
        key2_injective(prefix_of(b), a1.scope, a1.id, a2.scope, a2.id);
    } else if b is BVerifyIp {
        key1_injective(prefix_of(b), a1.scope, a2.scope);
    } else {
        key1_injective(prefix_of(b), a1.id, a2.id);
    }
}

/// The key each plan actually carries, read out of the spec plan the code is
/// verified to build.
pub open spec fn plan_key(b: Builder, a: KeyArgs) -> Txt {
    match b {
        Builder::BLogout => stmt_key(plan_logout_s(a.id)[0]),
        Builder::BSentinel => stmt_key(plan_sentinel_s(a.id, 0)[0]),
        Builder::BChallenge => stmt_key(plan_take_challenge_s(a.id)[0]),
        Builder::BStreakVerify => stmt_key(plan_backoff_record_s(a.scope, a.id)[0]),
        Builder::BBackoffVerify => stmt_key(plan_login_limits_s(a.scope, a.id)[1]),
        Builder::BVerifyFailDev => stmt_key(plan_failure_counter_s(a.scope, a.id)[0]),
        Builder::BDeviceJtis => stmt_key(plan_track_jti_s(a.id, a.id)[0]),
        Builder::BChallengeIp => stmt_key(plan_challenge_rate_limit_s(a.id)[0]),
        Builder::BRegisterIp => stmt_key(plan_registration_rate_limit_s(a.id)[0]),
        Builder::BVerifyIp => stmt_key(plan_login_limits_s(a.scope, a.id)[0]),
        Builder::BWebStartIp => stmt_key(plan_start_limit_s(a.id)[0]),
        Builder::BWebTokenIp => stmt_key(plan_token_limits_s(a.scope, a.id)[0]),
        Builder::BWebToken => stmt_key(plan_token_limits_s(a.scope, a.id)[1]),
        Builder::BWebBackoff => stmt_key(plan_token_limits_s(a.scope, a.id)[2]),
        Builder::BWebStreak => stmt_key(plan_token_backoff_record_s(a.scope, a.id)[0]),
        Builder::BWebPollIp => stmt_key(plan_poll_limit_s(a.id)[0]),
        Builder::BWebKeysUser => stmt_key(plan_keys_limit_s(a.id)[0]),
        Builder::BTokenIssued => stmt_key(plan_token_claim_s(a.id)[0]),
    }
}

/// Each plan's key is exactly the format assigned to it: changing a plan's
/// literal prefix or argument order fails here or in the plan's `ensures`.
pub proof fn plan_key_eq(b: Builder, a: KeyArgs)
    ensures
        plan_key(b, a) == key_of(b, a),
{
}

/// Different plans never produce the same key, under H.
pub proof fn plan_key_disjoint(b1: Builder, b2: Builder, a1: KeyArgs, a2: KeyArgs)
    requires
        b1 != b2,
        key_hypothesis(b1, a1),
        key_hypothesis(b2, a2),
    ensures
        plan_key(b1, a1) != plan_key(b2, a2),
{
    plan_key_eq(b1, a1);
    plan_key_eq(b2, a2);
    key_of_disjoint(b1, b2, a1, a2);
}

// ── Non-vacuity witnesses ──────────────────────────────────────────────────

pub proof fn witness_ids_colon_free()
    ensures
        colon_free("3f2b6c1e-8a4d-4c2b-9e7f-1a2b3c4d5e6f"@),
        colon_free("Q2hhbGxlbmdl+VG9rZW4vPT0="@),
        colon_free("203.0.113.7"@),
{
    reveal_strlit("3f2b6c1e-8a4d-4c2b-9e7f-1a2b3c4d5e6f");
    reveal_strlit("Q2hhbGxlbmdl+VG9rZW4vPT0=");
    reveal_strlit("203.0.113.7");
}

/// An IPv6 address is not colon-free, which is why it is never the last
/// argument; H still holds for a token key scoped by one.
pub proof fn witness_ipv6()
    ensures
        !colon_free("2001:db8::1"@),
        key_hypothesis(
            Builder::BWebTokenIp,
            KeyArgs { scope: "2001:db8::1"@, id: "3f2b6c1e-8a4d-4c2b-9e7f-1a2b3c4d5e6f"@ },
        ),
{
    reveal_strlit("2001:db8::1");
    reveal_strlit("3f2b6c1e-8a4d-4c2b-9e7f-1a2b3c4d5e6f");
    assert("2001:db8::1"@[4] == ':');
}

/// The builders compute the expected characters, and distinct ids give
/// distinct keys.
pub proof fn witness_logout_bytes()
    ensures
        key1("jti:revoked:"@, "abc"@) == "jti:revoked:abc"@,
        key1("jti:revoked:"@, "abc"@) != key1("jti:revoked:"@, "abd"@),
{
    reveal_strlit("jti:revoked:");
    reveal_strlit("abc");
    reveal_strlit("abd");
    reveal_strlit("jti:revoked:abc");
    assert(key1("jti:revoked:"@, "abc"@) =~= "jti:revoked:abc"@);
    assert(key1("jti:revoked:"@, "abc"@)[14] != key1("jti:revoked:"@, "abd"@)[14]);
}

/// Different builders with the same id still differ.
pub proof fn witness_namespaces_distinct()
    ensures
        ({
            let a = KeyArgs { scope: "3f2b6c1e-8a4d-4c2b-9e7f-1a2b3c4d5e6f"@, id: "3f2b6c1e-8a4d-4c2b-9e7f-1a2b3c4d5e6f"@ };
            key_of(Builder::BLogout, a) != key_of(Builder::BSentinel, a)
        }),
{
    let a = KeyArgs { scope: "3f2b6c1e-8a4d-4c2b-9e7f-1a2b3c4d5e6f"@, id: "3f2b6c1e-8a4d-4c2b-9e7f-1a2b3c4d5e6f"@ };
    key_of_disjoint(Builder::BLogout, Builder::BSentinel, a, a);
}

// ════════════════════════════════════════════════════════════════════════════
// 12. Vectors shared with `store_model.rs::tests`
// ════════════════════════════════════════════════════════════════════════════
//
// Concrete runs the Rust mirror checks too, proved here from the general
// theorems: a disagreement between the two models shows up as a failing
// test on one side.

pub open spec fn vector_store() -> Store {
    Store {
        kv: |k: Txt| None::<Txt>,
        sets: |k: Txt| Seq::<Txt>::empty(),
        revoked: seq![],
        counters: |k: Txt| 0nat,
        streaks: |k: Txt| 0nat,
    }
}

pub proof fn vector_logout()
    ensures
        logout_jti(vector_store(), "j"@, None).0 == LogoutObservation::Applied,
        (logout_jti(vector_store(), "j"@, None).1.kv)(logout_key("j"@)) == Some(v_one()),
        logout_jti(vector_store(), "j"@, Some(0)).0 == LogoutObservation::StorageFailed,
        logout_jti(vector_store(), "j"@, Some(0)).1 == vector_store(),
{
    logout_is_honest(vector_store(), "j"@, None);
    logout_is_honest(vector_store(), "j"@, Some(0));
}

pub open spec fn vector_locked_jtis() -> Store {
    Store { sets: |k: Txt| if k == "dev"@ { seq!["j1"@, "j2"@] } else { Seq::<Txt>::empty() }, ..vector_store() }
}

pub proof fn vector_lockout()
    ensures
        ({
            let (obs, post) = lockout_device(vector_locked_jtis(), "dev"@, None);
            &&& obs == crate::revocation_driver::LockoutObservation::Applied
            &&& (post.kv)(sentinel_key("dev"@)) == Some(v_one())
            &&& (post.sets)("dev"@) == Seq::<Txt>::empty()
            &&& post.revoked == seq!["j1"@, "j2"@]
        }),
        lockout_device(vector_locked_jtis(), "dev"@, Some(0)).0 == crate::revocation_driver::LockoutObservation::StorageFailed,
        lockout_device(vector_locked_jtis(), "dev"@, Some(0)).1 == vector_locked_jtis(),
{
    lockout_device_is_honest(vector_locked_jtis(), "dev"@, None);
    lockout_device_is_honest(vector_locked_jtis(), "dev"@, Some(0));
    assert(Seq::<Txt>::empty() + seq!["j1"@, "j2"@] =~= seq!["j1"@, "j2"@]);
}

pub open spec fn vector_challenge_store() -> Store {
    Store { kv: |k: Txt| if k == take_key("c"@) { Some("login"@) } else { None }, ..vector_store() }
}

pub proof fn vector_login_challenge(out: TakeOutcome, missing: TakeOutcome)
    requires
        take_ok(vector_challenge_store(), take_key("c"@), false, out),
        take_ok(vector_store(), take_key("c"@), false, missing),
    ensures
        ({
            let (obs, post) = login_challenge(vector_challenge_store(), "c"@, "login"@, None, out);
            obs == ChallengeObservation::Observed(ChallengeConsumption::Accepted) && (post.kv)(take_key("c"@)) is None
        }),
        login_challenge(vector_store(), "c"@, "login"@, None, missing).0 == ChallengeObservation::Observed(
            ChallengeConsumption::Missing,
        ),
{
    login_challenge_accepts(vector_challenge_store(), "c"@, "login"@, None, out);
    login_challenge_store(vector_challenge_store(), "c"@, "login"@, None, out);
    login_challenge_missing(vector_store(), "c"@, "login"@, None, missing);
}

pub proof fn vector_login_track()
    ensures
        login_track(vector_store(), "dev"@, "jti"@, None).0 == TokenTrackObservation::Tracked,
        (login_track(vector_store(), "dev"@, "jti"@, None).1.sets)(track_key("dev"@)).contains("jti"@),
{
    login_track_is_honest(vector_store(), "dev"@, "jti"@, None);
}

pub open spec fn vector_challenge_collision() -> Store {
    Store { kv: |k: Txt| if k == nonce_key("n"@) { Some("enroll"@) } else { None }, ..vector_store() }
}

pub proof fn vector_challenge_nonce()
    ensures
        challenge_nonce(vector_store(), "n"@, "login"@, None).0 == StoreObservation::Inserted,
        (challenge_nonce(vector_store(), "n"@, "login"@, None).1.kv)(nonce_key("n"@)) == Some("login"@),
        challenge_nonce(vector_challenge_collision(), "n"@, "login"@, None).0 == StoreObservation::KeyExists,
        challenge_nonce(vector_challenge_collision(), "n"@, "login"@, None).1 == vector_challenge_collision(),
{
    challenge_nonce_is_honest(vector_store(), "n"@, "login"@, None);
    challenge_nonce_is_honest(vector_challenge_collision(), "n"@, "login"@, None);
}

pub open spec fn vector_empty_db() -> Db {
    Db {
        users: seq![],
        devices: seq![],
        sessions: seq![],
        inbox: seq![],
        items: seq![],
        sends: seq![],
        chunks: seq![],
        buckets: seq![],
    }
}

pub proof fn vector_insert_account()
    ensures
        insert_account(vector_empty_db(), "u"@, "now"@, "ek"@, "now"@, None).0 == InsertObservation::Inserted,
        lookup(insert_account(vector_empty_db(), "u"@, "now"@, "ek"@, "now"@, None).1.users, "u"@) is Some,
{
    insert_account_is_honest(vector_empty_db(), "u"@, "now"@, "ek"@, "now"@, None);
    inserted_account_is_stored(vector_empty_db(), "u"@, "now"@, "ek"@, "now"@, None);
}

pub proof fn vector_registration_tx()
    ensures
        ({
            let (outs, post) = registration_transaction(
                vector_empty_db(),
                "u"@,
                "d"@,
                "now"@,
                "ek"@,
                "since"@,
                "name"@,
                "desktop"@,
                "ekb64"@,
                "vkb64"@,
                None,
            );
            outs.len() == 3 && lookup(post.users, "u"@) is Some && lookup(post.devices, "d"@) is Some
        }),
{
    registration_tx_is_honest(
        vector_empty_db(),
        "u"@,
        "d"@,
        "now"@,
        "ek"@,
        "since"@,
        "name"@,
        "desktop"@,
        "ekb64"@,
        "vkb64"@,
        None,
    );
    registration_publishes_both_rows(
        vector_empty_db(),
        "u"@,
        "d"@,
        "now"@,
        "ek"@,
        "since"@,
        "name"@,
        "desktop"@,
        "ekb64"@,
        "vkb64"@,
        None,
    );
}

pub open spec fn vector_web_db() -> Db {
    Db {
        users: seq![
            ("u"@, UserRow { share_ek: None, share_ek_since: None, created_at: "t0"@, rekey_state: None, key_epoch: 3 }),
        ],
        devices: seq![
            (
                "d"@,
                DeviceRow {
                    user: "u"@,
                    revoked: 0,
                    hybrid_ek: seq![],
                    hybrid_vk: seq![],
                    last_active: None,
                    name: "n"@,
                    kind: "k"@,
                    revoked_at: None,
                    revoked_by: None,
                },
            ),
        ],
        sessions: seq![
            (
                "s"@,
                SessionRow {
                    user: None,
                    approver: Some("u"@),
                    status: v_pending(),
                    capsule: None,
                    approved_by: None,
                    mode: None,
                    key_epoch: None,
                    expires_at: None,
                    poll_secret_hash: None,
                    ephemeral_pk: "pk"@,
                    web_vk: None,
                    link_nonce: None,
                    created_at: "t"@,
                    expires_secs: None,
                    created_secs: 0,
                },
            ),
        ],
        ..vector_empty_db()
    }
}

pub proof fn vector_insert_pending()
    ensures
        ({
            let (obs, post) = insert_pending(
                vector_empty_db(),
                "fresh"@,
                "u"@,
                "h"@,
                "e"@,
                "v"@,
                "n"@,
                "now"@,
                1,
                None,
            );
            obs == StartInsertObservation::Inserted && lookup(post.sessions, "fresh"@) is Some
        }),
{
    inserted_pending_is_stored(vector_empty_db(), "fresh"@, "u"@, "h"@, "e"@, "v"@, "n"@, "now"@, 1, None);
}

pub proof fn vector_grant()
    ensures
        ({
            let (obs, post) = grant_update(vector_web_db(), "s"@, "u"@, "d"@, "rw"@, "cap"@, "exp"@, 3, 2, None);
            obs == GrantUpdateObservation::Updated && post == st_grant_session(
                vector_web_db(),
                "s"@,
                "u"@,
                "d"@,
                "rw"@,
                "cap"@,
                "exp"@,
                3,
                2,
            )
        }),
        ({
            let (obs, post) = grant_update(vector_web_db(), "s"@, "u"@, "d"@, "rw"@, "cap"@, "exp"@, 4, 2, None);
            obs == GrantUpdateObservation::Conflict && post == vector_web_db()
        }),
{
    let d = vector_web_db();
    assert(lookup(d.sessions, "s"@) == Some(d.sessions[0].1));
    assert(lookup(d.users, "u"@) == Some(d.users[0].1));
    assert(lookup(d.devices, "d"@) == Some(d.devices[0].1));
    grant_update_is_honest(d, "s"@, "u"@, "d"@, "rw"@, "cap"@, "exp"@, 3, 2, None);
    grant_update_is_honest(d, "s"@, "u"@, "d"@, "rw"@, "cap"@, "exp"@, 4, 2, None);
}

pub proof fn vector_revoke_session()
    ensures
        revoke_session(vector_web_db(), "s"@, None).0 == DeleteRecordObservation::Updated,
        revoke_session(vector_web_db(), "s"@, None).1 == st_revoke_session(vector_web_db(), "s"@),
{
    let d = vector_web_db();
    assert(lookup(d.sessions, "s"@) == Some(d.sessions[0].1));
    revoke_session_is_honest(d, "s"@, None);
}

pub open spec fn vector_token_claim_exists() -> Store {
    Store { kv: |k: Txt| if k == claim_marker_key("s"@) { Some(v_one()) } else { None }, ..vector_store() }
}

pub proof fn vector_token_claim()
    ensures
        token_claim(vector_store(), "s"@, None).0 == TokenClaimObservation::Claimed,
        (token_claim(vector_store(), "s"@, None).1.kv)(claim_marker_key("s"@)) == Some(v_one()),
        token_claim(vector_token_claim_exists(), "s"@, None).0 == TokenClaimObservation::AlreadyClaimed,
        token_claim(vector_token_claim_exists(), "s"@, None).1 == vector_token_claim_exists(),
{
    token_claim_is_honest(vector_store(), "s"@, None);
    token_claim_is_honest(vector_token_claim_exists(), "s"@, None);
}

pub open spec fn vector_token_issue_locked() -> Store {
    Store { kv: |k: Txt| if k == token_sentinel_key("s"@) { Some(v_one()) } else { None }, ..vector_store() }
}

pub proof fn vector_token_issue()
    ensures
        token_issue(vector_store(), "s"@, "jti"@, true, None).0 == TokenIssueObservation::Issued,
        (token_issue(vector_store(), "s"@, "jti"@, true, None).1.sets)(track_key("s"@)).contains("jti"@),
        token_issue(vector_token_issue_locked(), "s"@, "jti"@, true, None).0 == TokenIssueObservation::Revoked,
        token_issue(vector_token_issue_locked(), "s"@, "jti"@, true, None).1 == vector_token_issue_locked(),
{
    token_issue_is_honest(vector_store(), "s"@, "jti"@, true, None);
    token_issue_is_honest(vector_token_issue_locked(), "s"@, "jti"@, true, None);
}

} // verus!
