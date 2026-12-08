//! Verus formal proofs for `websession_driver` and `websession_interpreter`.
//!
//! Replaces the F* `vela-session-policy-websession` CI shard:
//! 1. Termination ranks and stage/effect invariants for `StartDriver`,
//!    `GrantDriver`, `TokenDriver`, and `DeleteDriver` (used by `run_start`,
//!    `run_grant`, `run_token`, and `run_delete` in `websession_interpreter`).
//! 2. Per-request trace theorems over arbitrary finite event sequences for all
//!    four drivers: soundness preservation, terminal idempotence, at-most-one
//!    completion / failure / token issuance, and reachability witnesses.
//! 3. Concurrent multi-request composition over a shared world combining
//!    browser start, device grant, token exchange, session delete, and
//!    approver-device revocation cascade (`revocation_driver`):
//!    - at most one token actually released per session (`s.released <= 1`),
//!      including transient-failure claim release + retry and failed-release
//!      fail-closed behavior;
//!    - no token issued after session delete (`token_after_delete == 0`) or
//!      approver-revocation cascade (`token_after_approver == 0`);
//!    - grants only from the owning account's active approver and only for
//!      pending rows (`cross_account_grant == 0`, `inactive_grant == 0`,
//!      `nonpending_grant == 0`);
//!    - start inserts only a pending row (`start_authority == 0`,
//!      `token_from_pending == 0`);
//!    - no cross-account delete (`cross_account_delete == 0`).

use vstd::prelude::*;

use super::*;
use crate::challenge::ChallengeConsumption;
use crate::revocation_driver::{
    begin_revocation, revocation_state_is_sound, step as revocation_step, ActorObservation,
    CascadeObservation, DeviceLookupObservation, LockoutObservation, RecordObservation,
    RevocationDriver, RevocationEvent, RevocationStage, TargetObservation,
};

verus! {

// ════════════════════════════════════════════════════════════════════════════
// 1. Termination ranks & stage/effect/event predicates
// ════════════════════════════════════════════════════════════════════════════

pub open spec fn start_remaining_steps(d: StartDriver) -> nat {
    match d.stage {
        StartStage::Limit => 3,
        StartStage::Validate => 2,
        StartStage::Insert => 1,
        StartStage::Done => 0,
    }
}

pub open spec fn start_effect_matches_stage(stage: StartStage, effect: StartEffect) -> bool {
    match effect {
        StartEffect::CheckRateLimit => matches!(stage, StartStage::Limit),
        StartEffect::ValidateStart => matches!(stage, StartStage::Validate),
        StartEffect::InsertPending => matches!(stage, StartStage::Insert),
        StartEffect::Complete | StartEffect::Fail(_) => matches!(stage, StartStage::Done),
        StartEffect::Idle => true,
    }
}

pub open spec fn start_event_matches_stage(stage: StartStage, event: StartEvent) -> bool {
    match (stage, event) {
        (StartStage::Limit, StartEvent::LimitObserved(_)) => true,
        (StartStage::Validate, StartEvent::Validated(_)) => true,
        (StartStage::Insert, StartEvent::Inserted(_)) => true,
        _ => false,
    }
}

pub open spec fn grant_remaining_steps(d: GrantDriver) -> nat {
    match d.stage {
        GrantStage::Validate => 3,
        GrantStage::ObserveSession => 2,
        GrantStage::Update => 1,
        GrantStage::Done => 0,
    }
}

pub open spec fn grant_effect_matches_stage(stage: GrantStage, effect: GrantEffect) -> bool {
    match effect {
        GrantEffect::ValidateGrant => matches!(stage, GrantStage::Validate),
        GrantEffect::LoadSession => matches!(stage, GrantStage::ObserveSession),
        GrantEffect::UpdateGrant(_) => matches!(stage, GrantStage::Update),
        GrantEffect::Complete | GrantEffect::Fail(_) => matches!(stage, GrantStage::Done),
        GrantEffect::Idle => true,
    }
}

pub open spec fn grant_event_matches_stage(stage: GrantStage, event: GrantEvent) -> bool {
    match (stage, event) {
        (GrantStage::Validate, GrantEvent::Validated(_)) => true,
        (GrantStage::ObserveSession, GrantEvent::SessionObserved(_)) => true,
        (GrantStage::Update, GrantEvent::UpdateObserved(_)) => true,
        _ => false,
    }
}

pub open spec fn token_remaining_steps(d: TokenDriver) -> nat {
    match d.stage {
        TokenStage::Precheck => 8,
        TokenStage::ObserveSession => 7,
        TokenStage::Challenge => 6,
        TokenStage::Verify => 5,
        TokenStage::RecordFailure => 1,
        TokenStage::Reset => 4,
        TokenStage::Claim => 3,
        TokenStage::Issue => 2,
        TokenStage::Release => 1,
        TokenStage::Done => 0,
    }
}

pub open spec fn token_effect_matches_stage(stage: TokenStage, effect: TokenEffect) -> bool {
    match effect {
        TokenEffect::CheckTokenLimits => matches!(stage, TokenStage::Precheck),
        TokenEffect::LoadSession => matches!(stage, TokenStage::ObserveSession),
        TokenEffect::ConsumeWebTokenChallenge => matches!(stage, TokenStage::Challenge),
        TokenEffect::VerifyWebSignature => matches!(stage, TokenStage::Verify),
        TokenEffect::RecordTokenFailure => matches!(stage, TokenStage::RecordFailure),
        TokenEffect::ResetTokenBackoff => matches!(stage, TokenStage::Reset),
        TokenEffect::ClaimToken => matches!(stage, TokenStage::Claim),
        TokenEffect::IssueToken(_) => matches!(stage, TokenStage::Issue),
        TokenEffect::ReleaseToken => matches!(stage, TokenStage::Release),
        TokenEffect::Complete | TokenEffect::Fail(_) => matches!(stage, TokenStage::Done),
        TokenEffect::Idle => true,
    }
}

pub open spec fn token_event_matches_stage(stage: TokenStage, event: TokenEvent) -> bool {
    match (stage, event) {
        (TokenStage::Precheck, TokenEvent::LimitsObserved(_)) => true,
        (TokenStage::ObserveSession, TokenEvent::SessionObserved(_)) => true,
        (TokenStage::Challenge, TokenEvent::ChallengeObserved(_)) => true,
        (TokenStage::Verify, TokenEvent::SignatureObserved(_)) => true,
        (TokenStage::RecordFailure, TokenEvent::FailureRecorded(_)) => true,
        (TokenStage::Reset, TokenEvent::ResetObserved(_)) => true,
        (TokenStage::Claim, TokenEvent::ClaimObserved(_)) => true,
        (TokenStage::Issue, TokenEvent::Issued(_)) => true,
        (TokenStage::Release, TokenEvent::Released(_)) => true,
        _ => false,
    }
}

pub open spec fn delete_remaining_steps(d: DeleteDriver) -> nat {
    match d.stage {
        DeleteStage::Observe => 3,
        DeleteStage::Lockout => 2,
        DeleteStage::Record => 1,
        DeleteStage::Done => 0,
    }
}

pub open spec fn delete_effect_matches_stage(stage: DeleteStage, effect: DeleteEffect) -> bool {
    match effect {
        DeleteEffect::LoadSession => matches!(stage, DeleteStage::Observe),
        DeleteEffect::LockoutSession => matches!(stage, DeleteStage::Lockout),
        DeleteEffect::RecordRevocation => matches!(stage, DeleteStage::Record),
        DeleteEffect::Complete | DeleteEffect::Fail(_) => matches!(stage, DeleteStage::Done),
        DeleteEffect::Idle => true,
    }
}

pub open spec fn delete_event_matches_stage(stage: DeleteStage, event: DeleteEvent) -> bool {
    match (stage, event) {
        (DeleteStage::Observe, DeleteEvent::SessionObserved(_)) => true,
        (DeleteStage::Lockout, DeleteEvent::SentinelWritten(_)) => true,
        (DeleteStage::Record, DeleteEvent::RecordObserved(_)) => true,
        _ => false,
    }
}

// ════════════════════════════════════════════════════════════════════════════
// 2. Per-request trace theorems & witnesses
// ════════════════════════════════════════════════════════════════════════════

// ── StartDriver ────────────────────────────────────────────────────────────

pub open spec fn start_run(d: StartDriver, events: Seq<StartEvent>) -> StartDriver
    decreases events.len(),
{
    if events.len() == 0 {
        d
    } else {
        start_run(start_step(d, events[0]).driver, events.skip(1))
    }
}

pub open spec fn start_count_complete(d: StartDriver, events: Seq<StartEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let t = start_step(d, events[0]);
        let hit: nat = if matches!(t.effect, StartEffect::Complete) { 1 } else { 0 };
        hit + start_count_complete(t.driver, events.skip(1))
    }
}

pub open spec fn start_count_fail(d: StartDriver, events: Seq<StartEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let t = start_step(d, events[0]);
        let hit: nat = if matches!(t.effect, StartEffect::Fail(_)) { 1 } else { 0 };
        hit + start_count_fail(t.driver, events.skip(1))
    }
}

pub proof fn lemma_start_done_suffix_inert(d: StartDriver, events: Seq<StartEvent>)
    requires
        matches!(d.stage, StartStage::Done),
    ensures
        start_run(d, events) == d,
        start_count_complete(d, events) == 0,
        start_count_fail(d, events) == 0,
    decreases events.len(),
{
    if events.len() > 0 {
        let t = start_step(d, events[0]);
        assert(t.driver == d);
        assert(matches!(t.effect, StartEffect::Idle));
        lemma_start_done_suffix_inert(d, events.skip(1));
    }
}

pub proof fn lemma_start_trace_preserves(d: StartDriver, events: Seq<StartEvent>)
    requires
        start_state_is_sound(d),
    ensures
        start_state_is_sound(start_run(d, events)),
        start_count_complete(d, events) + start_count_fail(d, events) <= 1,
    decreases events.len(),
{
    if events.len() > 0 {
        let t = start_step(d, events[0]);
        assert(start_state_is_sound(t.driver));
        if matches!(t.effect, StartEffect::Complete) || matches!(t.effect, StartEffect::Fail(_)) {
            assert(matches!(t.driver.stage, StartStage::Done));
            lemma_start_done_suffix_inert(t.driver, events.skip(1));
        } else {
            lemma_start_trace_preserves(t.driver, events.skip(1));
        }
    }
}

pub proof fn theorem_start_trace(events: Seq<StartEvent>)
    ensures
        start_state_is_sound(start_run(begin_start().driver, events)),
        start_count_complete(begin_start().driver, events)
            + start_count_fail(begin_start().driver, events) <= 1,
{
    lemma_start_trace_preserves(begin_start().driver, events);
}

pub proof fn witness_start_success_reachable() {
    let evs = seq![
        StartEvent::LimitObserved(StartLimitObservation::Allowed),
        StartEvent::Validated(StartValidationObservation::Valid),
        StartEvent::Inserted(StartInsertObservation::Inserted),
    ];
    let d0 = begin_start().driver;
    let t1 = start_step(d0, evs[0]);
    let t2 = start_step(t1.driver, evs[1]);
    let t3 = start_step(t2.driver, evs[2]);
    assert(matches!(t3.effect, StartEffect::Complete));
    assert(t3.driver.responded && t3.driver.inserted && !t3.driver.failed);
}

// ── GrantDriver ────────────────────────────────────────────────────────────

pub open spec fn grant_run(d: GrantDriver, events: Seq<GrantEvent>) -> GrantDriver
    decreases events.len(),
{
    if events.len() == 0 {
        d
    } else {
        grant_run(grant_step(d, events[0]).driver, events.skip(1))
    }
}

pub open spec fn grant_count_complete(d: GrantDriver, events: Seq<GrantEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let t = grant_step(d, events[0]);
        let hit: nat = if matches!(t.effect, GrantEffect::Complete) { 1 } else { 0 };
        hit + grant_count_complete(t.driver, events.skip(1))
    }
}

pub open spec fn grant_count_fail(d: GrantDriver, events: Seq<GrantEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let t = grant_step(d, events[0]);
        let hit: nat = if matches!(t.effect, GrantEffect::Fail(_)) { 1 } else { 0 };
        hit + grant_count_fail(t.driver, events.skip(1))
    }
}

pub open spec fn grant_count_update(d: GrantDriver, events: Seq<GrantEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let t = grant_step(d, events[0]);
        let hit: nat = if matches!(t.effect, GrantEffect::UpdateGrant(_)) { 1 } else { 0 };
        hit + grant_count_update(t.driver, events.skip(1))
    }
}

pub proof fn lemma_grant_done_suffix_inert(d: GrantDriver, events: Seq<GrantEvent>)
    requires
        matches!(d.stage, GrantStage::Done),
    ensures
        grant_run(d, events) == d,
        grant_count_complete(d, events) == 0,
        grant_count_fail(d, events) == 0,
        grant_count_update(d, events) == 0,
    decreases events.len(),
{
    if events.len() > 0 {
        let t = grant_step(d, events[0]);
        assert(t.driver == d);
        assert(matches!(t.effect, GrantEffect::Idle));
        lemma_grant_done_suffix_inert(d, events.skip(1));
    }
}

pub proof fn lemma_grant_trace_preserves(d: GrantDriver, events: Seq<GrantEvent>)
    requires
        grant_state_is_sound(d),
    ensures
        grant_state_is_sound(grant_run(d, events)),
        grant_count_complete(d, events) + grant_count_fail(d, events) <= 1,
        grant_count_update(d, events) <= if matches!(d.stage, GrantStage::Update | GrantStage::Done) { 0nat } else { 1nat },
    decreases events.len(),
{
    if events.len() > 0 {
        let t = grant_step(d, events[0]);
        assert(grant_state_is_sound(t.driver));
        if matches!(t.effect, GrantEffect::Complete) || matches!(t.effect, GrantEffect::Fail(_)) {
            assert(matches!(t.driver.stage, GrantStage::Done));
            lemma_grant_done_suffix_inert(t.driver, events.skip(1));
        } else {
            lemma_grant_trace_preserves(t.driver, events.skip(1));
        }
    }
}

pub proof fn theorem_grant_trace(
    actor: GrantActorObservation,
    requested_ttl: Option<i64>,
    events: Seq<GrantEvent>,
)
    ensures
        grant_state_is_sound(grant_run(begin_grant(actor, requested_ttl).driver, events)),
        grant_count_complete(begin_grant(actor, requested_ttl).driver, events)
            + grant_count_fail(begin_grant(actor, requested_ttl).driver, events) <= 1,
        grant_count_update(begin_grant(actor, requested_ttl).driver, events) <= 1,
        !(actor.authenticated && actor.device_active)
            ==> grant_count_update(begin_grant(actor, requested_ttl).driver, events) == 0
                && !grant_run(begin_grant(actor, requested_ttl).driver, events).updated,
{
    let b = begin_grant(actor, requested_ttl);
    lemma_grant_trace_preserves(b.driver, events);
    if !(actor.authenticated && actor.device_active) {
        assert(matches!(b.driver.stage, GrantStage::Done));
        lemma_grant_done_suffix_inert(b.driver, events);
    }
}

pub proof fn witness_grant_success_reachable() {
    let actor = GrantActorObservation { authenticated: true, device_active: true };
    let obs = GrantObservation {
        phase: SessionPhase::Pending,
        mode: SessionMode::ReadWrite,
        approver_user: Some(7u128),
        authenticated_user: 7u128,
        nonce_length: 32usize,
        nonce_equal: true,
        has_web_vk: true,
        declared_epoch: 3i64,
    };
    let d0 = begin_grant(actor, Some(600i64)).driver;
    let t1 = grant_step(d0, GrantEvent::Validated(GrantValidationObservation::Valid));
    let t2 = grant_step(t1.driver, GrantEvent::SessionObserved(GrantLookupObservation::Present(obs)));
    let t3 = grant_step(t2.driver, GrantEvent::UpdateObserved(GrantUpdateObservation::Updated));
    assert(matches!(t2.effect, GrantEffect::UpdateGrant(_)));
    assert(matches!(t3.effect, GrantEffect::Complete));
    assert(t3.driver.responded && t3.driver.updated && t3.driver.plan_authorized);
}

// ── TokenDriver ────────────────────────────────────────────────────────────

pub open spec fn token_run(d: TokenDriver, events: Seq<TokenEvent>) -> TokenDriver
    decreases events.len(),
{
    if events.len() == 0 {
        d
    } else {
        token_run(token_step(d, events[0]).driver, events.skip(1))
    }
}

pub open spec fn token_count_complete(d: TokenDriver, events: Seq<TokenEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let t = token_step(d, events[0]);
        let hit: nat = if matches!(t.effect, TokenEffect::Complete) { 1 } else { 0 };
        hit + token_count_complete(t.driver, events.skip(1))
    }
}

pub open spec fn token_count_fail(d: TokenDriver, events: Seq<TokenEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let t = token_step(d, events[0]);
        let hit: nat = if matches!(t.effect, TokenEffect::Fail(_)) { 1 } else { 0 };
        hit + token_count_fail(t.driver, events.skip(1))
    }
}

pub open spec fn token_count_issue(d: TokenDriver, events: Seq<TokenEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let t = token_step(d, events[0]);
        let hit: nat = if matches!(t.effect, TokenEffect::IssueToken(_)) { 1 } else { 0 };
        hit + token_count_issue(t.driver, events.skip(1))
    }
}

pub proof fn lemma_token_done_suffix_inert(d: TokenDriver, events: Seq<TokenEvent>)
    requires
        matches!(d.stage, TokenStage::Done),
    ensures
        token_run(d, events) == d,
        token_count_complete(d, events) == 0,
        token_count_fail(d, events) == 0,
        token_count_issue(d, events) == 0,
    decreases events.len(),
{
    if events.len() > 0 {
        let t = token_step(d, events[0]);
        assert(t.driver == d);
        assert(matches!(t.effect, TokenEffect::Idle));
        lemma_token_done_suffix_inert(d, events.skip(1));
    }
}

pub proof fn lemma_token_step_sound(d: TokenDriver, ev: TokenEvent)
    requires
        token_state_is_sound(d),
    ensures
        token_state_is_sound(token_step(d, ev).driver),
        matches!(token_step(d, ev).effect, TokenEffect::Complete | TokenEffect::Fail(_))
            ==> matches!(token_step(d, ev).driver.stage, TokenStage::Done),
        matches!(d.stage, TokenStage::Issue | TokenStage::Release | TokenStage::Done)
            ==> !matches!(token_step(d, ev).effect, TokenEffect::IssueToken(_))
                && matches!(token_step(d, ev).driver.stage, TokenStage::Issue | TokenStage::Release | TokenStage::Done),
        matches!(token_step(d, ev).effect, TokenEffect::IssueToken(_))
            ==> matches!(token_step(d, ev).driver.stage, TokenStage::Issue),
{
    match ev {
        TokenEvent::LimitsObserved(_) => {}
        TokenEvent::SessionObserved(_) => {}
        TokenEvent::ChallengeObserved(_) => {}
        TokenEvent::SignatureObserved(_) => {}
        TokenEvent::FailureRecorded(_) => {}
        TokenEvent::ResetObserved(_) => {}
        TokenEvent::ClaimObserved(_) => {}
        TokenEvent::Issued(_) => {}
        TokenEvent::Released(_) => {}
    }
}

pub proof fn lemma_token_trace_preserves(d: TokenDriver, events: Seq<TokenEvent>)
    requires
        token_state_is_sound(d),
    ensures
        token_state_is_sound(token_run(d, events)),
        token_count_complete(d, events) + token_count_fail(d, events) <= 1,
        token_count_issue(d, events) <= if matches!(d.stage, TokenStage::Issue | TokenStage::Release | TokenStage::Done) { 0nat } else { 1nat },
    decreases events.len(),
{
    if events.len() > 0 {
        let ev = events[0];
        lemma_token_step_sound(d, ev);
        let t = token_step(d, ev);
        if matches!(t.effect, TokenEffect::Complete) || matches!(t.effect, TokenEffect::Fail(_)) {
            lemma_token_done_suffix_inert(t.driver, events.skip(1));
        } else {
            lemma_token_trace_preserves(t.driver, events.skip(1));
        }
    }
}

pub proof fn theorem_token_trace(events: Seq<TokenEvent>)
    ensures
        token_state_is_sound(token_run(begin_token().driver, events)),
        token_count_complete(begin_token().driver, events)
            + token_count_fail(begin_token().driver, events) <= 1,
        token_count_issue(begin_token().driver, events) <= 1,
{
    lemma_token_trace_preserves(begin_token().driver, events);
}

pub proof fn witness_token_success_reachable() {
    let sess = TokenSessionObservation {
        phase: SessionPhase::Granted,
        mode: SessionMode::ReadWrite,
        granted_user: Some(7u128),
        approver_user: Some(7u128),
        nonce_present: true,
        web_vk_present: true,
        key_epoch: 1i64,
        now: 100i64,
        expires_at: Some(2000i64),
    };
    let d0 = begin_token().driver;
    let t1 = token_step(d0, TokenEvent::LimitsObserved(TokenLimitObservation::Allowed));
    let t2 = token_step(t1.driver, TokenEvent::SessionObserved(TokenLookupObservation::Present(sess)));
    let t3 = token_step(t2.driver, TokenEvent::ChallengeObserved(TokenChallengeObservation::Observed(ChallengeConsumption::Accepted)));
    let t4 = token_step(t3.driver, TokenEvent::SignatureObserved(TokenSignatureObservation::Valid));
    let t5 = token_step(t4.driver, TokenEvent::ResetObserved(TokenResetObservation::Reset { now: 100i64 }));
    assert(matches!(t5.driver.stage, TokenStage::Claim));
    assert(t5.driver.granted_by_same_account);
    assert(t5.driver.granted_user == Some(7u128));
    assert(t5.driver.approver_user == Some(7u128));
    assert(t5.driver.nonce_present);
    assert(t5.driver.challenge_consumed);
    assert(t5.driver.signature_valid);
    assert(t5.driver.key_epoch == 1i64);
    assert(t5.driver.hard_cap == 2000i64);
    assert(t5.driver.now == 100i64);
    witness_token_claim_and_issue(t5.driver);
}

pub proof fn witness_token_claim_and_issue(d5: TokenDriver)
    requires
        token_state_is_sound(d5),
        matches!(d5.stage, TokenStage::Claim),
        d5.granted_by_same_account,
        d5.granted_user == Some(7u128),
        d5.approver_user == Some(7u128),
        d5.nonce_present,
        d5.challenge_consumed,
        d5.signature_valid,
        d5.key_epoch == 1i64,
        d5.hard_cap == 2000i64,
        d5.now == 100i64,
{
    let t6 = token_step(d5, TokenEvent::ClaimObserved(TokenClaimObservation::Claimed));
    assert(matches!(t6.effect, TokenEffect::IssueToken(_)));
    let t7 = token_step(t6.driver, TokenEvent::Issued(TokenIssueObservation::Issued));
    assert(matches!(t7.effect, TokenEffect::Complete));
    assert(t7.driver.token_issued && t7.driver.responded && !t7.driver.failed);
}

pub proof fn witness_token_replay_refused(d_at_claim: TokenDriver)
    requires
        token_state_is_sound(d_at_claim),
        matches!(d_at_claim.stage, TokenStage::Claim),
{
    let r6 = token_step(d_at_claim, TokenEvent::ClaimObserved(TokenClaimObservation::AlreadyClaimed));
    assert(matches!(r6.effect, TokenEffect::Fail(TokenFailure::AlreadyIssued)));
    assert(r6.driver.failed && !r6.driver.token_issued);
}

// ── DeleteDriver ───────────────────────────────────────────────────────────

pub open spec fn delete_run(d: DeleteDriver, events: Seq<DeleteEvent>) -> DeleteDriver
    decreases events.len(),
{
    if events.len() == 0 {
        d
    } else {
        delete_run(delete_step(d, events[0]).driver, events.skip(1))
    }
}

pub open spec fn delete_count_complete(d: DeleteDriver, events: Seq<DeleteEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let t = delete_step(d, events[0]);
        let hit: nat = if matches!(t.effect, DeleteEffect::Complete) { 1 } else { 0 };
        hit + delete_count_complete(t.driver, events.skip(1))
    }
}

pub open spec fn delete_count_fail(d: DeleteDriver, events: Seq<DeleteEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let t = delete_step(d, events[0]);
        let hit: nat = if matches!(t.effect, DeleteEffect::Fail(_)) { 1 } else { 0 };
        hit + delete_count_fail(t.driver, events.skip(1))
    }
}

pub proof fn lemma_delete_done_suffix_inert(d: DeleteDriver, events: Seq<DeleteEvent>)
    requires
        matches!(d.stage, DeleteStage::Done),
    ensures
        delete_run(d, events) == d,
        delete_count_complete(d, events) == 0,
        delete_count_fail(d, events) == 0,
    decreases events.len(),
{
    if events.len() > 0 {
        let t = delete_step(d, events[0]);
        assert(t.driver == d);
        assert(matches!(t.effect, DeleteEffect::Idle));
        lemma_delete_done_suffix_inert(d, events.skip(1));
    }
}

pub proof fn lemma_delete_trace_preserves(d: DeleteDriver, events: Seq<DeleteEvent>)
    requires
        delete_state_is_sound(d),
    ensures
        delete_state_is_sound(delete_run(d, events)),
        delete_count_complete(d, events) + delete_count_fail(d, events) <= 1,
    decreases events.len(),
{
    if events.len() > 0 {
        let t = delete_step(d, events[0]);
        assert(delete_state_is_sound(t.driver));
        if matches!(t.effect, DeleteEffect::Complete) || matches!(t.effect, DeleteEffect::Fail(_)) {
            assert(matches!(t.driver.stage, DeleteStage::Done));
            lemma_delete_done_suffix_inert(t.driver, events.skip(1));
        } else {
            lemma_delete_trace_preserves(t.driver, events.skip(1));
        }
    }
}

pub proof fn theorem_delete_trace(actor: DeleteActorObservation, events: Seq<DeleteEvent>)
    ensures
        delete_state_is_sound(delete_run(begin_delete(actor).driver, events)),
        delete_count_complete(begin_delete(actor).driver, events)
            + delete_count_fail(begin_delete(actor).driver, events) <= 1,
        !actor.authenticated
            ==> !delete_run(begin_delete(actor).driver, events).locked
                && !delete_run(begin_delete(actor).driver, events).recorded,
{
    let b = begin_delete(actor);
    lemma_delete_trace_preserves(b.driver, events);
    if !actor.authenticated {
        assert(matches!(b.driver.stage, DeleteStage::Done));
        lemma_delete_done_suffix_inert(b.driver, events);
    }
}

pub proof fn witness_delete_owner_succeeds_and_foreign_refused() {
    let owner = DeleteActorObservation { authenticated: true, user: 7u128 };
    let foreign = DeleteActorObservation { authenticated: true, user: 9u128 };
    let facts = DeleteSessionFacts { session_user: Some(7u128), approver_user: Some(7u128) };

    let d0 = begin_delete(owner).driver;
    let t1 = delete_step(d0, DeleteEvent::SessionObserved(DeleteLookupObservation::Present(facts)));
    let t2 = delete_step(t1.driver, DeleteEvent::SentinelWritten(DeleteSentinelObservation::Applied));
    let t3 = delete_step(t2.driver, DeleteEvent::RecordObserved(DeleteRecordObservation::Updated));
    assert(matches!(t3.effect, DeleteEffect::Complete));
    assert(t3.driver.locked && t3.driver.recorded && t3.driver.responded);

    let f0 = begin_delete(foreign).driver;
    let f1 = delete_step(f0, DeleteEvent::SessionObserved(DeleteLookupObservation::Present(facts)));
    assert(matches!(f1.effect, DeleteEffect::Fail(DeleteFailure::NotFound)));
    assert(f1.driver.failed && !f1.driver.locked && !f1.driver.recorded);
}

// ════════════════════════════════════════════════════════════════════════════
// 3. Concurrent multi-request composition over a shared world
// ════════════════════════════════════════════════════════════════════════════

pub struct StartSpec {
    pub approver_user: Option<u128>,
    pub rw: bool,
    pub epoch: i64,
    pub nonce_ok: bool,
    pub web_vk: bool,
}

pub struct SessionRow {
    pub phase: SessionPhase,
    pub owner: Option<u128>,
    pub approver_user: Option<u128>,
    pub approver_dev: Option<int>,
    pub rw: bool,
    pub epoch: i64,
    pub nonce_ok: bool,
    pub web_vk: bool,
    pub sentinel: bool,
    pub claimed: bool,
    pub claim_holder: Option<int>,
    pub released: nat,
    pub revoked_by_delete: bool,
    pub revoked_by_approver: bool,
}

pub struct DeviceRow {
    pub owner: u128,
    pub revoked: bool,
    pub cascaded: bool,
}

pub struct ChallengeRow {
    pub present: bool,
    pub web_token: bool,
}

#[allow(inconsistent_fields)]
pub enum WorldReq {
    StartReq { d: StartDriver, spec: StartSpec },
    GrantReq { d: GrantDriver, sid: int, dev_id: int, actor_user: u128, mode: SessionMode, epoch: i64 },
    TokenReq { d: TokenDriver, sid: int, cid: int },
    DeleteReq { d: DeleteDriver, sid: int },
    RevokeReq { d: RevocationDriver, dev_id: int, actor_user: u128 },
}

pub struct World {
    pub sessions: Seq<SessionRow>,
    pub devices: Seq<DeviceRow>,
    pub challenges: Seq<ChallengeRow>,
    pub reqs: Seq<WorldReq>,
    pub now: i64,
    pub expires_at: i64,
    pub tokens_issued: nat,
    pub token_after_delete: nat,
    pub token_after_approver: nat,
    pub cross_account_grant: nat,
    pub inactive_grant: nat,
    pub nonpending_grant: nat,
    pub start_authority: nat,
    pub token_from_pending: nat,
    pub cross_account_delete: nat,
}

pub enum WorldAction {
    SpawnStart { spec: StartSpec },
    StartLimit { rid: int, allowed: bool },
    StartValidated { rid: int, valid: bool },
    StartInserted { rid: int, ok: bool },
    SpawnGrant { sid: int, dev_id: int, authenticated: bool, mode: SessionMode, epoch: i64, ttl: Option<i64> },
    GrantValidated { rid: int, valid: bool },
    GrantSession { rid: int },
    GrantUpdate { rid: int, ok: bool },
    SpawnToken { sid: int, cid: int },
    TokenLimits { rid: int, allowed: bool },
    TokenSession { rid: int },
    TokenChallenge { rid: int },
    TokenSignature { rid: int, obs: TokenSignatureObservation },
    TokenFailureRecord { rid: int, ok: bool },
    TokenReset { rid: int, ok: bool },
    TokenClaim { rid: int },
    TokenIssued { rid: int, transient_ok: bool },
    TokenRelease { rid: int, ok: bool },
    SpawnDelete { sid: int, authenticated: bool, actor_user: u128 },
    DeleteSession { rid: int },
    DeleteSentinel { rid: int, ok: bool },
    DeleteRecord { rid: int, ok: bool },
    SpawnRevoke { dev_id: int, authenticated: bool, actor_user: u128 },
    RevokeTarget { rid: int },
    RevokeSentinel { rid: int, ok: bool },
    RevokeRecord { rid: int, ok: bool },
    RevokeCascade { rid: int },
}

pub open spec fn cascade_session_row(s: SessionRow, dev_id: int) -> SessionRow {
    if matches!(s.approver_dev, Some(d) if d == dev_id) {
        SessionRow {
            phase: SessionPhase::Revoked,
            sentinel: true,
            revoked_by_approver: true,
            ..s
        }
    } else {
        s
    }
}

pub open spec fn cascade_sessions(sessions: Seq<SessionRow>, dev_id: int) -> Seq<SessionRow> {
    Seq::new(sessions.len(), |i: int| cascade_session_row(sessions[i], dev_id))
}

pub open spec fn session_inv(i: int, w: World) -> bool {
    0 <= i && i < w.sessions.len() && {
        let s = w.sessions[i];
        s.released <= 1
            && (s.released > 0 ==> s.claimed && s.claim_holder.is_none())
            && (s.claim_holder.is_some() ==> s.claimed && s.released == 0)
            && (s.revoked_by_delete ==> s.sentinel && matches!(s.phase, SessionPhase::Revoked))
            && (s.revoked_by_approver ==> s.sentinel && matches!(s.phase, SessionPhase::Revoked))
            && (matches!(s.phase, SessionPhase::Pending)
                ==> s.owner.is_none()
                    && s.approver_dev.is_none()
                    && s.released == 0
                    && !s.claimed
                    && s.claim_holder.is_none())
            && (matches!(s.phase, SessionPhase::Granted)
                ==> s.owner.is_some()
                    && s.owner == s.approver_user
                    && match s.approver_dev {
                        Some(dev_id) => 0 <= dev_id && dev_id < w.devices.len(),
                        None => false,
                    })
            && (match s.claim_holder {
                Some(rid) => 0 <= rid && rid < w.reqs.len() && match w.reqs[rid] {
                    WorldReq::TokenReq { d, sid, .. } => {
                        sid == i
                            && d.token_claimed
                            && !d.token_issued
                            && !d.failed
                            && matches!(d.stage, TokenStage::Issue | TokenStage::Release)
                    }
                    _ => false,
                },
                None => true,
            })
    }
}

pub open spec fn req_inv(rid: int, w: World) -> bool {
    0 <= rid && rid < w.reqs.len() && match w.reqs[rid] {
        WorldReq::StartReq { d, .. } => start_state_is_sound(d),
        WorldReq::GrantReq { d, sid, dev_id, actor_user, .. } => {
            grant_state_is_sound(d)
                && (d.actor_active ==> 0 <= dev_id && dev_id < w.devices.len()
                    && w.devices[dev_id].owner == actor_user)
                && (d.plan_authorized ==> 0 <= sid && sid < w.sessions.len()
                    && w.sessions[sid].approver_user == Some(actor_user))
        }
        WorldReq::TokenReq { d, sid, .. } => {
            token_state_is_sound(d)
                && (d.session_eligible ==> 0 <= sid && sid < w.sessions.len()
                    && !matches!(w.sessions.index(sid).phase, SessionPhase::Pending))
                && (d.token_claimed && !d.token_issued && !d.failed
                    ==> 0 <= sid && sid < w.sessions.len()
                        && w.sessions[sid].claim_holder == Some(rid))
        }
        WorldReq::DeleteReq { d, sid } => {
            delete_state_is_sound(d)
                && (d.owner_matches ==> 0 <= sid && sid < w.sessions.len()
                    && (match w.sessions[sid].owner {
                        Some(u) => u == d.actor_user,
                        None => w.sessions[sid].approver_user == Some(d.actor_user),
                    }))
        }
        WorldReq::RevokeReq { d, .. } => {
            revocation_state_is_sound(d)
        }
    }
}

pub open spec fn world_inv(w: World) -> bool {
    w.token_after_delete == 0
        && w.token_after_approver == 0
        && w.cross_account_grant == 0
        && w.inactive_grant == 0
        && w.nonpending_grant == 0
        && w.start_authority == 0
        && w.token_from_pending == 0
        && w.cross_account_delete == 0
        && (forall|i: int| 0 <= i && i < w.sessions.len() ==> #[trigger] session_inv(i, w))
        && (forall|rid: int| 0 <= rid && rid < w.reqs.len() ==> #[trigger] req_inv(rid, w))
}

#[verifier::opaque]
pub open spec fn world_step_start(w: World, action: WorldAction) -> World {
    match action {
        WorldAction::SpawnStart { spec } => {
            let t = begin_start();
            World {
                reqs: w.reqs.push(WorldReq::StartReq { d: t.driver, spec }),
                ..w
            }
        }
        WorldAction::StartLimit { rid, allowed } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::StartReq { d, spec } => {
                        let obs = if allowed { StartLimitObservation::Allowed } else { StartLimitObservation::Limited };
                        let t = start_step(d, StartEvent::LimitObserved(obs));
                        World { reqs: w.reqs.update(rid, WorldReq::StartReq { d: t.driver, spec }), ..w }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        WorldAction::StartValidated { rid, valid } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::StartReq { d, spec } => {
                        let obs = if valid { StartValidationObservation::Valid } else { StartValidationObservation::Invalid };
                        let t = start_step(d, StartEvent::Validated(obs));
                        World { reqs: w.reqs.update(rid, WorldReq::StartReq { d: t.driver, spec }), ..w }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        WorldAction::StartInserted { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::StartReq { d, spec } => {
                        if matches!(d.stage, StartStage::Insert) {
                            let obs = if ok { StartInsertObservation::Inserted } else { StartInsertObservation::Failed };
                            let t = start_step(d, StartEvent::Inserted(obs));
                            let new_sessions = if ok {
                                w.sessions.push(SessionRow {
                                    phase: SessionPhase::Pending,
                                    owner: None,
                                    approver_user: spec.approver_user,
                                    approver_dev: None,
                                    rw: spec.rw,
                                    epoch: spec.epoch,
                                    nonce_ok: spec.nonce_ok,
                                    web_vk: spec.web_vk,
                                    sentinel: false,
                                    claimed: false,
                                    claim_holder: None,
                                    released: 0,
                                    revoked_by_delete: false,
                                    revoked_by_approver: false,
                                })
                            } else {
                                w.sessions
                            };
                            World {
                                sessions: new_sessions,
                                reqs: w.reqs.update(rid, WorldReq::StartReq { d: t.driver, spec }),
                                ..w
                            }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        _ => w,
    }
}

#[verifier::opaque]
pub open spec fn world_step_grant(w: World, action: WorldAction) -> World {
    match action {
        WorldAction::SpawnGrant { sid, dev_id, authenticated, mode, epoch, ttl } => {
            if 0 <= dev_id && dev_id < w.devices.len() {
                let dev = w.devices[dev_id];
                let t = begin_grant(
                    GrantActorObservation { authenticated, device_active: !dev.revoked },
                    ttl,
                );
                World {
                    reqs: w.reqs.push(WorldReq::GrantReq {
                        d: t.driver,
                        sid,
                        dev_id,
                        actor_user: dev.owner,
                        mode,
                        epoch,
                    }),
                    ..w
                }
            } else {
                w
            }
        }
        WorldAction::GrantValidated { rid, valid } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::GrantReq { d, sid, dev_id, actor_user, mode, epoch } => {
                        let obs = if valid { GrantValidationObservation::Valid } else { GrantValidationObservation::Invalid };
                        let t = grant_step(d, GrantEvent::Validated(obs));
                        World {
                            reqs: w.reqs.update(rid, WorldReq::GrantReq { d: t.driver, sid, dev_id, actor_user, mode, epoch }),
                            ..w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        WorldAction::GrantSession { rid } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::GrantReq { d, sid, dev_id, actor_user, mode, epoch } => {
                        if matches!(d.stage, GrantStage::ObserveSession) {
                            let obs = if 0 <= sid && sid < w.sessions.len() {
                                let s = w.sessions[sid];
                                GrantLookupObservation::Present(GrantObservation {
                                    phase: s.phase,
                                    mode,
                                    approver_user: s.approver_user,
                                    authenticated_user: actor_user,
                                    nonce_length: if s.nonce_ok { 32usize } else { 0usize },
                                    nonce_equal: s.nonce_ok,
                                    has_web_vk: s.web_vk,
                                    declared_epoch: epoch,
                                })
                            } else {
                                GrantLookupObservation::Absent
                            };
                            let t = grant_step(d, GrantEvent::SessionObserved(obs));
                            World {
                                reqs: w.reqs.update(rid, WorldReq::GrantReq { d: t.driver, sid, dev_id, actor_user, mode, epoch }),
                                ..w
                            }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        WorldAction::GrantUpdate { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::GrantReq { d, sid, dev_id, actor_user, mode, epoch } => {
                        if matches!(d.stage, GrantStage::Update) && 0 <= sid && sid < w.sessions.len() && 0 <= dev_id && dev_id < w.devices.len() {
                            let s = w.sessions[sid];
                            let dev = w.devices[dev_id];
                            let cas_ok = ok && matches!(s.phase, SessionPhase::Pending) && !dev.revoked;
                            let obs = if cas_ok {
                                GrantUpdateObservation::Updated
                            } else if ok {
                                GrantUpdateObservation::Conflict
                            } else {
                                GrantUpdateObservation::Failed
                            };
                            let t = grant_step(d, GrantEvent::UpdateObserved(obs));
                            let bad_cross: nat = if cas_ok && s.approver_user != Some(actor_user) { 1 } else { 0 };
                            let bad_inactive: nat = if cas_ok && dev.revoked { 1 } else { 0 };
                            let bad_nonpending: nat = if cas_ok && !matches!(s.phase, SessionPhase::Pending) { 1 } else { 0 };
                            let new_sessions = if cas_ok {
                                w.sessions.update(sid, SessionRow {
                                    phase: SessionPhase::Granted,
                                    owner: Some(actor_user),
                                    approver_dev: Some(dev_id),
                                    rw: matches!(d.permit_mode, SessionMode::ReadWrite),
                                    epoch: d.permit_epoch,
                                    ..s
                                })
                            } else {
                                w.sessions
                            };
                            World {
                                sessions: new_sessions,
                                reqs: w.reqs.update(rid, WorldReq::GrantReq { d: t.driver, sid, dev_id, actor_user, mode, epoch }),
                                cross_account_grant: w.cross_account_grant + bad_cross,
                                inactive_grant: w.inactive_grant + bad_inactive,
                                nonpending_grant: w.nonpending_grant + bad_nonpending,
                                ..w
                            }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        _ => w,
    }
}

#[verifier::opaque]
pub open spec fn world_step_token_pre_a(w: World, action: WorldAction) -> World {
    match action {
        WorldAction::SpawnToken { sid, cid } => {
            let t = begin_token();
            World {
                reqs: w.reqs.push(WorldReq::TokenReq { d: t.driver, sid, cid }),
                ..w
            }
        }
        WorldAction::TokenLimits { rid, allowed } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::TokenReq { d, sid, cid } => {
                        let obs = if allowed { TokenLimitObservation::Allowed } else { TokenLimitObservation::Limited };
                        let t = token_step(d, TokenEvent::LimitsObserved(obs));
                        World { reqs: w.reqs.update(rid, WorldReq::TokenReq { d: t.driver, sid, cid }), ..w }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        WorldAction::TokenChallenge { rid } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::TokenReq { d, sid, cid } => {
                        if matches!(d.stage, TokenStage::Challenge) {
                            let (obs, new_challenges) = if 0 <= cid && cid < w.challenges.len() {
                                let c = w.challenges[cid];
                                let consumed = if !c.present {
                                    ChallengeConsumption::Missing
                                } else if c.web_token {
                                    ChallengeConsumption::Accepted
                                } else {
                                    ChallengeConsumption::WrongPurpose
                                };
                                (
                                    TokenChallengeObservation::Observed(consumed),
                                    w.challenges.update(cid, ChallengeRow { present: false, web_token: false }),
                                )
                            } else {
                                (TokenChallengeObservation::Observed(ChallengeConsumption::Missing), w.challenges)
                            };
                            let t = token_step(d, TokenEvent::ChallengeObserved(obs));
                            World {
                                challenges: new_challenges,
                                reqs: w.reqs.update(rid, WorldReq::TokenReq { d: t.driver, sid, cid }),
                                ..w
                            }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        _ => w,
    }
}

#[verifier::opaque]
pub open spec fn world_step_token_session(w: World, action: WorldAction) -> World {
    match action {
        WorldAction::TokenSession { rid } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::TokenReq { d, sid, cid } => {
                        if matches!(d.stage, TokenStage::ObserveSession) {
                            let obs = if 0 <= sid && sid < w.sessions.len() {
                                let s = w.sessions[sid];
                                TokenLookupObservation::Present(TokenSessionObservation {
                                    phase: s.phase,
                                    mode: if s.rw { SessionMode::ReadWrite } else { SessionMode::ReadOnly },
                                    granted_user: s.owner,
                                    approver_user: s.approver_user,
                                    nonce_present: s.nonce_ok,
                                    web_vk_present: s.web_vk,
                                    key_epoch: s.epoch,
                                    now: w.now,
                                    expires_at: Some(w.expires_at),
                                })
                            } else {
                                TokenLookupObservation::Absent
                            };
                            let t = token_step(d, TokenEvent::SessionObserved(obs));
                            World { reqs: w.reqs.update(rid, WorldReq::TokenReq { d: t.driver, sid, cid }), ..w }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        _ => w,
    }
}

#[verifier::opaque]
pub open spec fn world_step_token_pre_b(w: World, action: WorldAction) -> World {
    match action {
        WorldAction::TokenSignature { rid, obs } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::TokenReq { d, sid, cid } => {
                        let t = token_step(d, TokenEvent::SignatureObserved(obs));
                        World { reqs: w.reqs.update(rid, WorldReq::TokenReq { d: t.driver, sid, cid }), ..w }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        WorldAction::TokenFailureRecord { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::TokenReq { d, sid, cid } => {
                        let obs = if ok { TokenFailureRecordObservation::Recorded } else { TokenFailureRecordObservation::StorageFailed };
                        let t = token_step(d, TokenEvent::FailureRecorded(obs));
                        World { reqs: w.reqs.update(rid, WorldReq::TokenReq { d: t.driver, sid, cid }), ..w }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        WorldAction::TokenReset { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::TokenReq { d, sid, cid } => {
                        let obs = if ok { TokenResetObservation::Reset { now: w.now } } else { TokenResetObservation::StorageFailed };
                        let t = token_step(d, TokenEvent::ResetObserved(obs));
                        World { reqs: w.reqs.update(rid, WorldReq::TokenReq { d: t.driver, sid, cid }), ..w }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        _ => w,
    }
}

#[verifier::opaque]
pub open spec fn world_step_token_claim(w: World, action: WorldAction) -> World {
    match action {
        WorldAction::TokenClaim { rid } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::TokenReq { d, sid, cid } => {
                        if matches!(d.stage, TokenStage::Claim) && 0 <= sid && sid < w.sessions.len() {
                            let s = w.sessions[sid];
                            let claim_won = !s.claimed;
                            let obs = if claim_won { TokenClaimObservation::Claimed } else { TokenClaimObservation::AlreadyClaimed };
                            let t = token_step(d, TokenEvent::ClaimObserved(obs));
                            let new_sessions = if claim_won && matches!(t.effect, TokenEffect::IssueToken(_)) {
                                w.sessions.update(sid, SessionRow {
                                    claimed: true,
                                    claim_holder: Some(rid),
                                    ..s
                                })
                            } else if claim_won {
                                w.sessions.update(sid, SessionRow {
                                    claimed: true,
                                    claim_holder: None,
                                    ..s
                                })
                            } else {
                                w.sessions
                            };
                            World {
                                sessions: new_sessions,
                                reqs: w.reqs.update(rid, WorldReq::TokenReq { d: t.driver, sid, cid }),
                                ..w
                            }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        _ => w,
    }
}

#[verifier::opaque]
pub open spec fn world_step_token_issued(w: World, action: WorldAction) -> World {
    match action {
        WorldAction::TokenIssued { rid, transient_ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::TokenReq { d, sid, cid } => {
                        if matches!(d.stage, TokenStage::Issue) && 0 <= sid && sid < w.sessions.len() {
                            let s = w.sessions[sid];
                            let obs = if s.sentinel {
                                TokenIssueObservation::Revoked
                            } else if transient_ok {
                                TokenIssueObservation::Issued
                            } else {
                                TokenIssueObservation::Failed
                            };
                            let t = token_step(d, TokenEvent::Issued(obs));
                            let issued_now = matches!(obs, TokenIssueObservation::Issued);
                            let bad_del: nat = if issued_now && s.revoked_by_delete { 1 } else { 0 };
                            let bad_app: nat = if issued_now && s.revoked_by_approver { 1 } else { 0 };
                            let bad_pend: nat = if issued_now && matches!(s.phase, SessionPhase::Pending) { 1 } else { 0 };
                            let new_sessions = match obs {
                                TokenIssueObservation::Issued => w.sessions.update(sid, SessionRow {
                                    released: s.released + 1,
                                    claim_holder: None,
                                    ..s
                                }),
                                TokenIssueObservation::Revoked => w.sessions.update(sid, SessionRow {
                                    claim_holder: None,
                                    ..s
                                }),
                                TokenIssueObservation::Failed => w.sessions,
                            };
                            World {
                                sessions: new_sessions,
                                reqs: w.reqs.update(rid, WorldReq::TokenReq { d: t.driver, sid, cid }),
                                tokens_issued: w.tokens_issued + if issued_now { 1nat } else { 0nat },
                                token_after_delete: w.token_after_delete + bad_del,
                                token_after_approver: w.token_after_approver + bad_app,
                                token_from_pending: w.token_from_pending + bad_pend,
                                ..w
                            }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        _ => w,
    }
}

#[verifier::opaque]
pub open spec fn world_step_token_release(w: World, action: WorldAction) -> World {
    match action {
        WorldAction::TokenRelease { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::TokenReq { d, sid, cid } => {
                        if matches!(d.stage, TokenStage::Release) && 0 <= sid && sid < w.sessions.len() {
                            let s = w.sessions[sid];
                            let obs = if ok { TokenReleaseObservation::Released } else { TokenReleaseObservation::StorageFailed };
                            let t = token_step(d, TokenEvent::Released(obs));
                            let new_sessions = if ok {
                                w.sessions.update(sid, SessionRow {
                                    claimed: false,
                                    claim_holder: None,
                                    ..s
                                })
                            } else {
                                w.sessions.update(sid, SessionRow {
                                    claim_holder: None,
                                    ..s
                                })
                            };
                            World {
                                sessions: new_sessions,
                                reqs: w.reqs.update(rid, WorldReq::TokenReq { d: t.driver, sid, cid }),
                                ..w
                            }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        _ => w,
    }
}

#[verifier::opaque]
pub open spec fn world_step_delete(w: World, action: WorldAction) -> World {
    match action {
        WorldAction::SpawnDelete { sid, authenticated, actor_user } => {
            let t = begin_delete(DeleteActorObservation { authenticated, user: actor_user });
            World {
                reqs: w.reqs.push(WorldReq::DeleteReq { d: t.driver, sid }),
                ..w
            }
        }
        WorldAction::DeleteSession { rid } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::DeleteReq { d, sid } => {
                        if matches!(d.stage, DeleteStage::Observe) {
                            let obs = if 0 <= sid && sid < w.sessions.len() {
                                let s = w.sessions[sid];
                                DeleteLookupObservation::Present(DeleteSessionFacts {
                                    session_user: s.owner,
                                    approver_user: s.approver_user,
                                })
                            } else {
                                DeleteLookupObservation::Absent
                            };
                            let t = delete_step(d, DeleteEvent::SessionObserved(obs));
                            World { reqs: w.reqs.update(rid, WorldReq::DeleteReq { d: t.driver, sid }), ..w }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        WorldAction::DeleteSentinel { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::DeleteReq { d, sid } => {
                        if matches!(d.stage, DeleteStage::Lockout) && 0 <= sid && sid < w.sessions.len() {
                            let s = w.sessions[sid];
                            let obs = if ok { DeleteSentinelObservation::Applied } else { DeleteSentinelObservation::StorageFailed };
                            let t = delete_step(d, DeleteEvent::SentinelWritten(obs));
                            let owner_ok = match s.owner {
                                Some(u) => u == d.actor_user,
                                None => s.approver_user == Some(d.actor_user),
                            };
                            let bad_cross: nat = if ok && !owner_ok { 1 } else { 0 };
                            let new_sessions = if ok {
                                w.sessions.update(sid, SessionRow { sentinel: true, ..s })
                            } else {
                                w.sessions
                            };
                            World {
                                sessions: new_sessions,
                                reqs: w.reqs.update(rid, WorldReq::DeleteReq { d: t.driver, sid }),
                                cross_account_delete: w.cross_account_delete + bad_cross,
                                ..w
                            }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        WorldAction::DeleteRecord { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::DeleteReq { d, sid } => {
                        if matches!(d.stage, DeleteStage::Record) && 0 <= sid && sid < w.sessions.len() {
                            let s = w.sessions[sid];
                            let obs = if ok { DeleteRecordObservation::Updated } else { DeleteRecordObservation::Failed };
                            let t = delete_step(d, DeleteEvent::RecordObserved(obs));
                            let new_sessions = if ok {
                                w.sessions.update(sid, SessionRow {
                                    phase: SessionPhase::Revoked,
                                    sentinel: true,
                                    revoked_by_delete: true,
                                    ..s
                                })
                            } else {
                                w.sessions
                            };
                            World {
                                sessions: new_sessions,
                                reqs: w.reqs.update(rid, WorldReq::DeleteReq { d: t.driver, sid }),
                                ..w
                            }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        _ => w,
    }
}

#[verifier::opaque]
pub open spec fn world_step_revoke_a(w: World, action: WorldAction) -> World {
    match action {
        WorldAction::SpawnRevoke { dev_id, authenticated, actor_user } => {
            let t = begin_revocation(ActorObservation { authenticated, device_active: true });
            World {
                reqs: w.reqs.push(WorldReq::RevokeReq { d: t.driver, dev_id, actor_user }),
                ..w
            }
        }
        WorldAction::RevokeTarget { rid } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::RevokeReq { d, dev_id, actor_user } => {
                        if matches!(d.stage, RevocationStage::Observe) {
                            let obs = if 0 <= dev_id && dev_id < w.devices.len() {
                                let dev = w.devices[dev_id];
                                DeviceLookupObservation::Present(TargetObservation {
                                    same_account: dev.owner == actor_user,
                                    already_revoked: dev.revoked,
                                })
                            } else {
                                DeviceLookupObservation::Absent
                            };
                            let t = revocation_step(d, RevocationEvent::TargetObserved(obs));
                            World { reqs: w.reqs.update(rid, WorldReq::RevokeReq { d: t.driver, dev_id, actor_user }), ..w }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        WorldAction::RevokeSentinel { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::RevokeReq { d, dev_id, actor_user } => {
                        if matches!(d.stage, RevocationStage::Lockout | RevocationStage::RepeatLockout) {
                            let obs = if ok { LockoutObservation::Applied } else { LockoutObservation::StorageFailed };
                            let t = revocation_step(d, RevocationEvent::LockoutObserved(obs));
                            World { reqs: w.reqs.update(rid, WorldReq::RevokeReq { d: t.driver, dev_id, actor_user }), ..w }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        _ => w,
    }
}

#[verifier::opaque]
pub open spec fn world_step_revoke_b(w: World, action: WorldAction) -> World {
    match action {
        WorldAction::RevokeRecord { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::RevokeReq { d, dev_id, actor_user } => {
                        if matches!(d.stage, RevocationStage::Record) && 0 <= dev_id && dev_id < w.devices.len() {
                            let obs = if ok { RecordObservation::Updated } else { RecordObservation::Failed };
                            let t = revocation_step(d, RevocationEvent::RecordObserved(obs));
                            let dev = w.devices[dev_id];
                            let new_devices = if ok {
                                w.devices.update(dev_id, DeviceRow { revoked: true, ..dev })
                            } else {
                                w.devices
                            };
                            World {
                                devices: new_devices,
                                reqs: w.reqs.update(rid, WorldReq::RevokeReq { d: t.driver, dev_id, actor_user }),
                                ..w
                            }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        WorldAction::RevokeCascade { rid } => {
            if 0 <= rid && rid < w.reqs.len() {
                match w.reqs[rid] {
                    WorldReq::RevokeReq { d, dev_id, actor_user } => {
                        if matches!(d.stage, RevocationStage::Cascade | RevocationStage::RepeatCascade)
                            && 0 <= dev_id && dev_id < w.devices.len()
                        {
                            let t = revocation_step(d, RevocationEvent::CascadeObserved(CascadeObservation::Completed));
                            let dev = w.devices[dev_id];
                            World {
                                sessions: cascade_sessions(w.sessions, dev_id),
                                devices: w.devices.update(dev_id, DeviceRow { cascaded: true, ..dev }),
                                reqs: w.reqs.update(rid, WorldReq::RevokeReq { d: t.driver, dev_id, actor_user }),
                                ..w
                            }
                        } else {
                            w
                        }
                    }
                    _ => w,
                }
            } else {
                w
            }
        }
        _ => w,
    }
}

pub open spec fn world_step(w: World, action: WorldAction) -> World {
    match action {
        WorldAction::SpawnStart { .. }
        | WorldAction::StartLimit { .. }
        | WorldAction::StartValidated { .. }
        | WorldAction::StartInserted { .. } => world_step_start(w, action),
        WorldAction::SpawnGrant { .. }
        | WorldAction::GrantValidated { .. }
        | WorldAction::GrantSession { .. }
        | WorldAction::GrantUpdate { .. } => world_step_grant(w, action),
        WorldAction::SpawnToken { .. }
        | WorldAction::TokenLimits { .. }
        | WorldAction::TokenChallenge { .. } => world_step_token_pre_a(w, action),
        WorldAction::TokenSession { .. } => world_step_token_session(w, action),
        WorldAction::TokenSignature { .. }
        | WorldAction::TokenFailureRecord { .. }
        | WorldAction::TokenReset { .. } => world_step_token_pre_b(w, action),
        WorldAction::TokenClaim { .. } => world_step_token_claim(w, action),
        WorldAction::TokenIssued { .. } => world_step_token_issued(w, action),
        WorldAction::TokenRelease { .. } => world_step_token_release(w, action),
        WorldAction::SpawnDelete { .. }
        | WorldAction::DeleteSession { .. }
        | WorldAction::DeleteSentinel { .. }
        | WorldAction::DeleteRecord { .. } => world_step_delete(w, action),
        WorldAction::SpawnRevoke { .. }
        | WorldAction::RevokeTarget { .. }
        | WorldAction::RevokeSentinel { .. } => world_step_revoke_a(w, action),
        WorldAction::RevokeRecord { .. }
        | WorldAction::RevokeCascade { .. } => world_step_revoke_b(w, action),
    }
}

pub open spec fn world_run(w: World, actions: Seq<WorldAction>) -> World
    decreases actions.len(),
{
    if actions.len() == 0 {
        w
    } else {
        world_run(world_step(w, actions[0]), actions.skip(1))
    }
}

proof fn lemma_world_step_start(w: World, action: WorldAction)
    requires
        world_inv(w),
        matches!(action, WorldAction::SpawnStart { .. }
            | WorldAction::StartLimit { .. }
            | WorldAction::StartValidated { .. }
            | WorldAction::StartInserted { .. }),
    ensures
        world_inv(world_step_start(w, action)),
{
    reveal(world_step_start);
    let w2 = world_step_start(w, action);
    match action {
        WorldAction::SpawnStart { .. } => {
            assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                assert(session_inv(i, w));
            };
            assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                if r < w.reqs.len() { assert(req_inv(r, w)); }
            };
        }
        WorldAction::StartLimit { rid, .. }
        | WorldAction::StartValidated { rid, .. }
        | WorldAction::StartInserted { rid, .. } => {
            if 0 <= rid && rid < w.reqs.len() && matches!(w.reqs.index(rid), WorldReq::StartReq { .. }) {
                assert(req_inv(rid, w));
                assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                    if i < w.sessions.len() {
                        assert(session_inv(i, w));
                        if let Some(h) = w.sessions[i].claim_holder { assert(h != rid); }
                    }
                };
                assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                    assert(req_inv(r, w));
                };
            } else {
                assert(w2 == w);
            }
        }
        _ => {}
    }
}

proof fn lemma_world_step_grant(w: World, action: WorldAction)
    requires
        world_inv(w),
        matches!(action, WorldAction::SpawnGrant { .. }
            | WorldAction::GrantValidated { .. }
            | WorldAction::GrantSession { .. }
            | WorldAction::GrantUpdate { .. }),
    ensures
        world_inv(world_step_grant(w, action)),
{
    reveal(world_step_grant);
    let w2 = world_step_grant(w, action);
    match action {
        WorldAction::SpawnGrant { .. } => {
            assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                assert(session_inv(i, w));
            };
            assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                if r < w.reqs.len() { assert(req_inv(r, w)); }
            };
        }
        WorldAction::GrantValidated { rid, .. }
        | WorldAction::GrantSession { rid }
        | WorldAction::GrantUpdate { rid, .. } => {
            if 0 <= rid && rid < w.reqs.len() && matches!(w.reqs.index(rid), WorldReq::GrantReq { .. }) {
                assert(req_inv(rid, w));
                if let WorldReq::GrantReq { sid, .. } = w.reqs[rid] {
                    if 0 <= sid && sid < w.sessions.len() {
                        assert(session_inv(sid, w));
                    }
                }
                assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                    assert(session_inv(i, w));
                    if let Some(h) = w.sessions[i].claim_holder { assert(h != rid); }
                };
                assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                    assert(req_inv(r, w));
                };
            } else {
                assert(w2 == w);
            }
        }
        _ => {}
    }
}

proof fn lemma_world_step_token_pre_a(w: World, action: WorldAction)
    requires
        world_inv(w),
        matches!(action, WorldAction::SpawnToken { .. }
            | WorldAction::TokenLimits { .. }
            | WorldAction::TokenChallenge { .. }),
    ensures
        world_inv(world_step_token_pre_a(w, action)),
{
    reveal(world_step_token_pre_a);
    let w2 = world_step_token_pre_a(w, action);
    match action {
        WorldAction::SpawnToken { .. } => {
            assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                assert(session_inv(i, w));
            };
            assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                if r < w.reqs.len() { assert(req_inv(r, w)); }
            };
        }
        WorldAction::TokenLimits { rid, .. }
        | WorldAction::TokenChallenge { rid } => {
            if 0 <= rid && rid < w.reqs.len() && matches!(w.reqs.index(rid), WorldReq::TokenReq { .. }) {
                assert(req_inv(rid, w));
                assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                    assert(session_inv(i, w));
                    if let Some(h) = w.sessions[i].claim_holder {
                        assert(req_inv(h, w));
                    }
                };
                assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                    assert(req_inv(r, w));
                };
            } else {
                assert(w2 == w);
            }
        }
        _ => {}
    }
}

proof fn lemma_world_step_token_session(w: World, action: WorldAction)
    requires
        world_inv(w),
        matches!(action, WorldAction::TokenSession { .. }),
    ensures
        world_inv(world_step_token_session(w, action)),
{
    reveal(world_step_token_session);
    let w2 = world_step_token_session(w, action);
    match action {
        WorldAction::TokenSession { rid } => {
            if 0 <= rid && rid < w.reqs.len() && matches!(w.reqs.index(rid), WorldReq::TokenReq { .. }) {
                assert(req_inv(rid, w));
                assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                    assert(session_inv(i, w));
                    if let Some(h) = w.sessions[i].claim_holder {
                        assert(req_inv(h, w));
                    }
                };
                assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                    assert(req_inv(r, w));
                };
            } else {
                assert(w2 == w);
            }
        }
        _ => {}
    }
}

proof fn lemma_world_step_token_pre_b(w: World, action: WorldAction)
    requires
        world_inv(w),
        matches!(action, WorldAction::TokenSignature { .. }
            | WorldAction::TokenFailureRecord { .. }
            | WorldAction::TokenReset { .. }),
    ensures
        world_inv(world_step_token_pre_b(w, action)),
{
    reveal(world_step_token_pre_b);
    let w2 = world_step_token_pre_b(w, action);
    match action {
        WorldAction::TokenSignature { rid, obs } => {
            if 0 <= rid && rid < w.reqs.len() {
                if let WorldReq::TokenReq { d, .. } = w.reqs[rid] {
                    assert(req_inv(rid, w));
                    lemma_token_step_sound(d, TokenEvent::SignatureObserved(obs));
                    assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                        assert(session_inv(i, w));
                        if let Some(h) = w.sessions[i].claim_holder { assert(req_inv(h, w)); }
                    };
                    assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                        assert(req_inv(r, w));
                    };
                } else { assert(w2 == w); }
            } else { assert(w2 == w); }
        }
        WorldAction::TokenFailureRecord { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                if let WorldReq::TokenReq { d, .. } = w.reqs[rid] {
                    assert(req_inv(rid, w));
                    let obs = if ok { TokenFailureRecordObservation::Recorded } else { TokenFailureRecordObservation::StorageFailed };
                    lemma_token_step_sound(d, TokenEvent::FailureRecorded(obs));
                    assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                        assert(session_inv(i, w));
                        if let Some(h) = w.sessions[i].claim_holder { assert(req_inv(h, w)); }
                    };
                    assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                        assert(req_inv(r, w));
                    };
                } else { assert(w2 == w); }
            } else { assert(w2 == w); }
        }
        WorldAction::TokenReset { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                if let WorldReq::TokenReq { d, .. } = w.reqs[rid] {
                    assert(req_inv(rid, w));
                    let obs = if ok { TokenResetObservation::Reset { now: w.now } } else { TokenResetObservation::StorageFailed };
                    lemma_token_step_sound(d, TokenEvent::ResetObserved(obs));
                    assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                        assert(session_inv(i, w));
                        if let Some(h) = w.sessions[i].claim_holder { assert(req_inv(h, w)); }
                    };
                    assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                        assert(req_inv(r, w));
                    };
                } else { assert(w2 == w); }
            } else { assert(w2 == w); }
        }
        _ => {}
    }
}

proof fn lemma_world_step_token_claim(w: World, action: WorldAction)
    requires
        world_inv(w),
        matches!(action, WorldAction::TokenClaim { .. }),
    ensures
        world_inv(world_step_token_claim(w, action)),
{
    reveal(world_step_token_claim);
    let w2 = world_step_token_claim(w, action);
    match action {
        WorldAction::TokenClaim { rid } => {
            if 0 <= rid && rid < w.reqs.len() {
                if let WorldReq::TokenReq { d, sid, .. } = w.reqs[rid] {
                    assert(req_inv(rid, w));
                    if matches!(d.stage, TokenStage::Claim) && 0 <= sid && sid < w.sessions.len() {
                        assert(session_inv(sid, w));
                        let obs = if !w.sessions[sid].claimed {
                            TokenClaimObservation::Claimed
                        } else {
                            TokenClaimObservation::AlreadyClaimed
                        };
                        lemma_token_step_sound(d, TokenEvent::ClaimObserved(obs));
                        assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                            assert(session_inv(i, w));
                            if let Some(h) = w.sessions[i].claim_holder {
                                assert(req_inv(h, w));
                            }
                        };
                        assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                            assert(req_inv(r, w));
                            if let WorldReq::TokenReq { sid: rsid, .. } = w.reqs[r] {
                                if 0 <= rsid && rsid < w.sessions.len() {
                                    assert(session_inv(rsid, w));
                                }
                            }
                        };
                    } else {
                        assert(w2 == w);
                    }
                } else {
                    assert(w2 == w);
                }
            } else {
                assert(w2 == w);
            }
        }
        _ => {}
    }
}

proof fn lemma_world_step_token_issued(w: World, action: WorldAction)
    requires
        world_inv(w),
        matches!(action, WorldAction::TokenIssued { .. }),
    ensures
        world_inv(world_step_token_issued(w, action)),
{
    reveal(world_step_token_issued);
    let w2 = world_step_token_issued(w, action);
    match action {
        WorldAction::TokenIssued { rid, transient_ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                if let WorldReq::TokenReq { d, sid, .. } = w.reqs[rid] {
                    assert(req_inv(rid, w));
                    if matches!(d.stage, TokenStage::Issue) && 0 <= sid && sid < w.sessions.len() {
                        assert(session_inv(sid, w));
                        let s = w.sessions[sid];
                        let obs = if s.sentinel {
                            TokenIssueObservation::Revoked
                        } else if transient_ok {
                            TokenIssueObservation::Issued
                        } else {
                            TokenIssueObservation::Failed
                        };
                        lemma_token_step_sound(d, TokenEvent::Issued(obs));
                        assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                            assert(session_inv(i, w));
                            if let Some(h) = w.sessions[i].claim_holder {
                                assert(req_inv(h, w));
                            }
                        };
                        assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                            assert(req_inv(r, w));
                            if let WorldReq::TokenReq { sid: rsid, .. } = w.reqs[r] {
                                if 0 <= rsid && rsid < w.sessions.len() {
                                    assert(session_inv(rsid, w));
                                }
                            }
                        };
                    } else {
                        assert(w2 == w);
                    }
                } else {
                    assert(w2 == w);
                }
            } else {
                assert(w2 == w);
            }
        }
        _ => {}
    }
}

proof fn lemma_world_step_token_release(w: World, action: WorldAction)
    requires
        world_inv(w),
        matches!(action, WorldAction::TokenRelease { .. }),
    ensures
        world_inv(world_step_token_release(w, action)),
{
    reveal(world_step_token_release);
    let w2 = world_step_token_release(w, action);
    match action {
        WorldAction::TokenRelease { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                if let WorldReq::TokenReq { d, sid, .. } = w.reqs[rid] {
                    assert(req_inv(rid, w));
                    if matches!(d.stage, TokenStage::Release) && 0 <= sid && sid < w.sessions.len() {
                        assert(session_inv(sid, w));
                        let obs = if ok { TokenReleaseObservation::Released } else { TokenReleaseObservation::StorageFailed };
                        lemma_token_step_sound(d, TokenEvent::Released(obs));
                        assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                            assert(session_inv(i, w));
                            if let Some(h) = w.sessions[i].claim_holder {
                                assert(req_inv(h, w));
                            }
                        };
                        assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                            assert(req_inv(r, w));
                            if let WorldReq::TokenReq { sid: rsid, .. } = w.reqs[r] {
                                if 0 <= rsid && rsid < w.sessions.len() {
                                    assert(session_inv(rsid, w));
                                }
                            }
                        };
                    } else {
                        assert(w2 == w);
                    }
                } else {
                    assert(w2 == w);
                }
            } else {
                assert(w2 == w);
            }
        }
        _ => {}
    }
}

proof fn lemma_world_step_delete(w: World, action: WorldAction)
    requires
        world_inv(w),
        matches!(action, WorldAction::SpawnDelete { .. }
            | WorldAction::DeleteSession { .. }
            | WorldAction::DeleteSentinel { .. }
            | WorldAction::DeleteRecord { .. }),
    ensures
        world_inv(world_step_delete(w, action)),
{
    reveal(world_step_delete);
    let w2 = world_step_delete(w, action);
    match action {
        WorldAction::SpawnDelete { .. } => {
            assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                assert(session_inv(i, w));
            };
            assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                if r < w.reqs.len() { assert(req_inv(r, w)); }
            };
        }
        WorldAction::DeleteSession { rid }
        | WorldAction::DeleteSentinel { rid, .. }
        | WorldAction::DeleteRecord { rid, .. } => {
            if 0 <= rid && rid < w.reqs.len() && matches!(w.reqs.index(rid), WorldReq::DeleteReq { .. }) {
                assert(req_inv(rid, w));
                assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                    assert(session_inv(i, w));
                    if let Some(h) = w.sessions[i].claim_holder { assert(h != rid); }
                };
                assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                    assert(req_inv(r, w));
                };
            } else {
                assert(w2 == w);
            }
        }
        _ => {}
    }
}

proof fn lemma_world_step_revoke_a(w: World, action: WorldAction)
    requires
        world_inv(w),
        matches!(action, WorldAction::SpawnRevoke { .. }
            | WorldAction::RevokeTarget { .. }
            | WorldAction::RevokeSentinel { .. }),
    ensures
        world_inv(world_step_revoke_a(w, action)),
{
    reveal(world_step_revoke_a);
    let w2 = world_step_revoke_a(w, action);
    match action {
        WorldAction::SpawnRevoke { authenticated, .. } => {
            crate::revocation_driver::verus_proofs::begin_sound(
                ActorObservation { authenticated, device_active: true }
            );
            assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                assert(session_inv(i, w));
            };
            assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                if r < w.reqs.len() { assert(req_inv(r, w)); }
            };
        }
        WorldAction::RevokeTarget { rid } => {
            if 0 <= rid && rid < w.reqs.len() {
                if let WorldReq::RevokeReq { d, dev_id, actor_user } = w.reqs[rid] {
                    assert(req_inv(rid, w));
                    if matches!(d.stage, RevocationStage::Observe) {
                        let obs = if 0 <= dev_id && dev_id < w.devices.len() {
                            let dev = w.devices[dev_id];
                            DeviceLookupObservation::Present(TargetObservation {
                                same_account: dev.owner == actor_user,
                                already_revoked: dev.revoked,
                            })
                        } else {
                            DeviceLookupObservation::Absent
                        };
                        crate::revocation_driver::verus_proofs::step_sound(d, RevocationEvent::TargetObserved(obs));
                        assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                            assert(session_inv(i, w));
                            if let Some(h) = w.sessions[i].claim_holder { assert(h != rid); }
                        };
                        assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                            assert(req_inv(r, w));
                        };
                    } else { assert(w2 == w); }
                } else { assert(w2 == w); }
            } else { assert(w2 == w); }
        }
        WorldAction::RevokeSentinel { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                if let WorldReq::RevokeReq { d, .. } = w.reqs[rid] {
                    assert(req_inv(rid, w));
                    if matches!(d.stage, RevocationStage::Lockout | RevocationStage::RepeatLockout) {
                        let obs = if ok { LockoutObservation::Applied } else { LockoutObservation::StorageFailed };
                        crate::revocation_driver::verus_proofs::step_sound(d, RevocationEvent::LockoutObserved(obs));
                        assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                            assert(session_inv(i, w));
                            if let Some(h) = w.sessions[i].claim_holder { assert(h != rid); }
                        };
                        assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                            assert(req_inv(r, w));
                        };
                    } else { assert(w2 == w); }
                } else { assert(w2 == w); }
            } else { assert(w2 == w); }
        }
        _ => {}
    }
}

proof fn lemma_world_step_revoke_b(w: World, action: WorldAction)
    requires
        world_inv(w),
        matches!(action, WorldAction::RevokeRecord { .. }
            | WorldAction::RevokeCascade { .. }),
    ensures
        world_inv(world_step_revoke_b(w, action)),
{
    reveal(world_step_revoke_b);
    let w2 = world_step_revoke_b(w, action);
    match action {
        WorldAction::RevokeRecord { rid, ok } => {
            if 0 <= rid && rid < w.reqs.len() {
                if let WorldReq::RevokeReq { d, dev_id, .. } = w.reqs[rid] {
                    assert(req_inv(rid, w));
                    if matches!(d.stage, RevocationStage::Record) && 0 <= dev_id && dev_id < w.devices.len() {
                        let obs = if ok { RecordObservation::Updated } else { RecordObservation::Failed };
                        crate::revocation_driver::verus_proofs::step_sound(d, RevocationEvent::RecordObserved(obs));
                        assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                            assert(session_inv(i, w));
                            if let Some(h) = w.sessions[i].claim_holder { assert(h != rid); }
                        };
                        assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                            assert(req_inv(r, w));
                        };
                    } else { assert(w2 == w); }
                } else { assert(w2 == w); }
            } else { assert(w2 == w); }
        }
        WorldAction::RevokeCascade { rid } => {
            if 0 <= rid && rid < w.reqs.len() {
                if let WorldReq::RevokeReq { d, dev_id, .. } = w.reqs[rid] {
                    assert(req_inv(rid, w));
                    if matches!(d.stage, RevocationStage::Cascade | RevocationStage::RepeatCascade)
                        && 0 <= dev_id && dev_id < w.devices.len()
                    {
                        crate::revocation_driver::verus_proofs::step_sound(
                            d,
                            RevocationEvent::CascadeObserved(CascadeObservation::Completed),
                        );
                        assert forall|i: int| 0 <= i && i < w2.sessions.len() implies #[trigger] session_inv(i, w2) by {
                            assert(session_inv(i, w));
                            if let Some(h) = w.sessions[i].claim_holder { assert(h != rid); }
                        };
                        assert forall|r: int| 0 <= r && r < w2.reqs.len() implies #[trigger] req_inv(r, w2) by {
                            assert(req_inv(r, w));
                        };
                    } else { assert(w2 == w); }
                } else { assert(w2 == w); }
            } else { assert(w2 == w); }
        }
        _ => {}
    }
}

pub proof fn lemma_world_step_preserves_inv(w: World, action: WorldAction)
    requires
        world_inv(w),
    ensures
        world_inv(world_step(w, action)),
{
    match action {
        WorldAction::SpawnStart { .. }
        | WorldAction::StartLimit { .. }
        | WorldAction::StartValidated { .. }
        | WorldAction::StartInserted { .. } => lemma_world_step_start(w, action),
        WorldAction::SpawnGrant { .. }
        | WorldAction::GrantValidated { .. }
        | WorldAction::GrantSession { .. }
        | WorldAction::GrantUpdate { .. } => lemma_world_step_grant(w, action),
        WorldAction::SpawnToken { .. }
        | WorldAction::TokenLimits { .. }
        | WorldAction::TokenChallenge { .. } => lemma_world_step_token_pre_a(w, action),
        WorldAction::TokenSession { .. } => lemma_world_step_token_session(w, action),
        WorldAction::TokenSignature { .. }
        | WorldAction::TokenFailureRecord { .. }
        | WorldAction::TokenReset { .. } => lemma_world_step_token_pre_b(w, action),
        WorldAction::TokenClaim { .. } => lemma_world_step_token_claim(w, action),
        WorldAction::TokenIssued { .. } => lemma_world_step_token_issued(w, action),
        WorldAction::TokenRelease { .. } => lemma_world_step_token_release(w, action),
        WorldAction::SpawnDelete { .. }
        | WorldAction::DeleteSession { .. }
        | WorldAction::DeleteSentinel { .. }
        | WorldAction::DeleteRecord { .. } => lemma_world_step_delete(w, action),
        WorldAction::SpawnRevoke { .. }
        | WorldAction::RevokeTarget { .. }
        | WorldAction::RevokeSentinel { .. } => lemma_world_step_revoke_a(w, action),
        WorldAction::RevokeRecord { .. }
        | WorldAction::RevokeCascade { .. } => lemma_world_step_revoke_b(w, action),
    }
}

/// Main concurrent composition theorem: over any finite schedule of interleaved
/// start, grant, token, delete, and approver-revocation requests, every
/// safety invariant holds.
pub proof fn theorem_websession_composition(w: World, actions: Seq<WorldAction>)
    requires
        world_inv(w),
    ensures
        world_inv(world_run(w, actions)),
    decreases actions.len(),
{
    if actions.len() > 0 {
        lemma_world_step_preserves_inv(w, actions[0]);
        theorem_websession_composition(world_step(w, actions[0]), actions.skip(1));
    }
}

} // verus!
