//! Verus formal proofs for `login_driver` and `login_interpreter`.
//!
//! Covers:
//! 1. **Per-request login traces**: state soundness, terminal idempotence,
//!    at-most-one `Respond` and at-most-one `Fail`, `responded` implies
//!    accepted login challenge + present device + valid verifier + backoff
//!    reset + issued & tracked token, and reachability witnesses.
//! 2. **Multi-request atomic-nonce composition over the raw-byte store**:
//!    arbitrary interleavings of nonce issuance, login spawning, atomic
//!    `Option<Seq<u8>>` takes classified by `spec_classify_taken` (proved equal
//!    to `classify_taken_challenge`), and driver steps guarantee that each
//!    nonce admits at most one request, at most one `Respond` effect, and at
//!    most one successful token issuance.
//! 3. **Interpreter termination rank**: `login_remaining` / `login_stage_remaining`
//!    proving `run_login` reaches a terminal verdict within 6 turns.

use vstd::prelude::*;

use crate::challenge::{verus_proofs::spec_classify_taken, ChallengeConsumption, ChallengePurpose};
use crate::login_driver::{
    begin_login, login_effect_is_sound, login_state_is_sound, step, BackoffResetObservation,
    ChallengeObservation, DeviceObservation, FailureRecordObservation, LoginDriver, LoginEffect,
    LoginEvent, LoginStage, TokenIssueObservation, TokenTrackObservation, VerifierObservation,
};

verus! {

// ── Interpreter termination ranks ────────────────────────────────────────────

pub open spec fn login_remaining(effect: LoginEffect) -> nat {
    match effect {
        LoginEffect::ConsumeChallenge => 6,
        LoginEffect::ObserveDevice => 5,
        LoginEffect::VerifySignature => 4,
        LoginEffect::ResetBackoff => 3,
        LoginEffect::IssueToken => 2,
        LoginEffect::RecordVerificationFailure | LoginEffect::TrackToken => 1,
        LoginEffect::Respond | LoginEffect::Fail(_) | LoginEffect::Idle => 0,
    }
}

pub open spec fn login_stage_remaining(stage: LoginStage) -> nat {
    match stage {
        LoginStage::Challenge => 6,
        LoginStage::Device => 5,
        LoginStage::Verify => 4,
        LoginStage::Reset => 3,
        LoginStage::Issue => 2,
        LoginStage::RecordFailure | LoginStage::Track => 1,
        LoginStage::Done => 0,
    }
}

// ── Part 1: Per-request login trace lemmas ───────────────────────────────────

pub open spec fn login_run(d: LoginDriver, events: Seq<LoginEvent>) -> LoginDriver
    decreases events.len(),
{
    if events.len() == 0 {
        d
    } else {
        login_run(step(d, events[0]).driver, events.skip(1))
    }
}

pub open spec fn login_run_from_begin(events: Seq<LoginEvent>) -> LoginDriver {
    login_run(begin_login().driver, events)
}

pub open spec fn count_respond(d: LoginDriver, events: Seq<LoginEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let tr = step(d, events[0]);
        let hit: nat = if matches!(tr.effect, LoginEffect::Respond) { 1 } else { 0 };
        hit + count_respond(tr.driver, events.skip(1))
    }
}

pub open spec fn count_login_fail(d: LoginDriver, events: Seq<LoginEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let tr = step(d, events[0]);
        let hit: nat = if matches!(tr.effect, LoginEffect::Fail(_)) { 1 } else { 0 };
        hit + count_login_fail(tr.driver, events.skip(1))
    }
}

pub proof fn login_step_sound(d: LoginDriver, e: LoginEvent)
    requires
        login_state_is_sound(d),
    ensures
        login_state_is_sound(step(d, e).driver),
        login_effect_is_sound(step(d, e).driver, step(d, e).effect),
{
}

pub proof fn login_step_after_done(d: LoginDriver, e: LoginEvent)
    requires
        matches!(d.stage, LoginStage::Done),
    ensures
        step(d, e).driver == d,
        matches!(step(d, e).effect, LoginEffect::Idle),
{
}

pub proof fn login_done_suffix_inert(d: LoginDriver, events: Seq<LoginEvent>)
    requires
        matches!(d.stage, LoginStage::Done),
    ensures
        login_run(d, events) == d,
        count_respond(d, events) == 0,
        count_login_fail(d, events) == 0,
    decreases events.len(),
{
    if events.len() > 0 {
        login_step_after_done(d, events[0]);
        login_done_suffix_inert(d, events.skip(1));
    }
}

pub proof fn login_run_preserves_soundness(d: LoginDriver, events: Seq<LoginEvent>)
    requires
        login_state_is_sound(d),
    ensures
        login_state_is_sound(login_run(d, events)),
    decreases events.len(),
{
    if events.len() > 0 {
        login_step_sound(d, events[0]);
        login_run_preserves_soundness(step(d, events[0]).driver, events.skip(1));
    }
}

pub proof fn respond_count_le_one(d: LoginDriver, events: Seq<LoginEvent>)
    requires
        login_state_is_sound(d),
    ensures
        count_respond(d, events) <= 1,
    decreases events.len(),
{
    if events.len() > 0 {
        let tr = step(d, events[0]);
        login_step_sound(d, events[0]);
        if matches!(tr.effect, LoginEffect::Respond) {
            login_done_suffix_inert(tr.driver, events.skip(1));
        } else {
            respond_count_le_one(tr.driver, events.skip(1));
        }
    }
}

pub proof fn login_fail_count_le_one(d: LoginDriver, events: Seq<LoginEvent>)
    requires
        login_state_is_sound(d),
    ensures
        count_login_fail(d, events) <= 1,
    decreases events.len(),
{
    if events.len() > 0 {
        let tr = step(d, events[0]);
        login_step_sound(d, events[0]);
        if matches!(tr.effect, LoginEffect::Fail(_)) {
            login_done_suffix_inert(tr.driver, events.skip(1));
        } else {
            login_fail_count_le_one(tr.driver, events.skip(1));
        }
    }
}

/// Master per-request login trace theorem.
pub proof fn login_trace_theorem(events: Seq<LoginEvent>)
    ensures
        ({
            let d0 = begin_login().driver;
            let fin = login_run_from_begin(events);
            login_state_is_sound(fin)
                && count_respond(d0, events) <= 1
                && count_login_fail(d0, events) <= 1
                && !(fin.responded && fin.failed)
                && (fin.responded ==> (
                    fin.challenge_accepted
                        && fin.device_present
                        && fin.verifier_valid
                        && fin.backoff_reset
                        && fin.token_issued
                        && fin.token_tracked
                ))
        }),
{
    let d0 = begin_login().driver;
    login_run_preserves_soundness(d0, events);
    respond_count_le_one(d0, events);
    login_fail_count_le_one(d0, events);
}

// ── Per-request reachability witnesses ───────────────────────────────────────

pub proof fn login_success_is_reachable()
    ensures
        ({
            let evs = seq![
                LoginEvent::ChallengeObserved(ChallengeObservation::Observed(
                    ChallengeConsumption::Accepted
                )),
                LoginEvent::DeviceObserved(DeviceObservation::Present),
                LoginEvent::VerifierObserved(VerifierObservation::Valid),
                LoginEvent::BackoffResetObserved(BackoffResetObservation::Reset),
                LoginEvent::TokenIssued(TokenIssueObservation::Issued),
                LoginEvent::TokenTracked(TokenTrackObservation::Tracked),
            ];
            let fin = login_run_from_begin(evs);
            matches!(fin.stage, LoginStage::Done) && fin.responded && !fin.failed
                && fin.token_tracked
        }),
{
    reveal_with_fuel(login_run, 7);
    let evs = seq![
        LoginEvent::ChallengeObserved(ChallengeObservation::Observed(
            ChallengeConsumption::Accepted
        )),
        LoginEvent::DeviceObserved(DeviceObservation::Present),
        LoginEvent::VerifierObserved(VerifierObservation::Valid),
        LoginEvent::BackoffResetObserved(BackoffResetObservation::Reset),
        LoginEvent::TokenIssued(TokenIssueObservation::Issued),
        LoginEvent::TokenTracked(TokenTrackObservation::Tracked),
    ];
    assert(evs.skip(1) =~= seq![evs[1], evs[2], evs[3], evs[4], evs[5]]);
    assert(evs.skip(1).skip(1) =~= seq![evs[2], evs[3], evs[4], evs[5]]);
    assert(evs.skip(1).skip(1).skip(1) =~= seq![evs[3], evs[4], evs[5]]);
    assert(evs.skip(1).skip(1).skip(1).skip(1) =~= seq![evs[4], evs[5]]);
    assert(evs.skip(1).skip(1).skip(1).skip(1).skip(1) =~= seq![evs[5]]);
    assert(evs.skip(1).skip(1).skip(1).skip(1).skip(1).skip(1) =~= Seq::<LoginEvent>::empty());
}

// ── Part 2: Multi-request atomic-nonce composition over raw store bytes ──────

pub struct LoginReq {
    pub nonce: nat,
    pub driver: LoginDriver,
}

pub struct LoginWorld {
    /// Raw byte store: `Some(bytes)` while live, `None` once atomically taken.
    pub store: Map<nat, Option<Seq<u8>>>,
    pub reqs: Seq<LoginReq>,
    /// Per-nonce counter of requests whose challenge take returned `Accepted`.
    pub accepted_for: Map<nat, nat>,
    /// Per-nonce counter of `Respond` effects emitted.
    pub responded_for: Map<nat, nat>,
    /// Per-nonce counter of successful `TokenIssued(Issued)` transitions.
    pub issued_for: Map<nat, nat>,
}

#[allow(inconsistent_fields)]
pub enum LoginWorldAction {
    /// Atomically take `req.nonce` from the raw byte store and classify it
    /// with `spec_classify_taken` (proved equal to `classify_taken_challenge`).
    TakeChallenge { req_idx: nat },
    /// Spawn a fresh login request targeting `nonce`.
    SpawnLogin { nonce: nat },
    /// Deliver any post-challenge observation to request `req_idx`.
    StepOther { req_idx: nat, ev: LoginEvent },
}

pub open spec fn map_get_nat(m: Map<nat, nat>, k: nat) -> nat {
    if m.dom().contains(k) { m[k] } else { 0 }
}

pub open spec fn map_inc(m: Map<nat, nat>, k: nat) -> Map<nat, nat> {
    m.insert(k, map_get_nat(m, k) + 1)
}

pub open spec fn nonce_present(w: LoginWorld, n: nat) -> bool {
    w.store.dom().contains(n) && w.store[n].is_some()
}

pub open spec fn login_world_inv(w: LoginWorld) -> bool {
    // Every request has a sound driver state.
    (forall|i: int| #![auto] 0 <= i < w.reqs.len() ==> login_state_is_sound(w.reqs[i].driver))
    // Any accepted request implies its nonce has already been atomically removed
    // from the store and accounted for in `accepted_for`.
    && (forall|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].driver.challenge_accepted ==>
        !nonce_present(w, w.reqs[i].nonce) && map_get_nat(w.accepted_for, w.reqs[i].nonce) == 1)
    // At most one request per nonce can ever accept that nonce.
    && (forall|i: int, j: int| #![auto]
        0 <= i < w.reqs.len() && 0 <= j < w.reqs.len()
            && w.reqs[i].nonce == w.reqs[j].nonce
            && w.reqs[i].driver.challenge_accepted
            && w.reqs[j].driver.challenge_accepted
        ==> i == j)
    // Once a request has responded or issued, its counter reflects that.
    && (forall|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].driver.token_issued ==>
        map_get_nat(w.issued_for, w.reqs[i].nonce) == 1)
    && (forall|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].driver.responded ==>
        map_get_nat(w.responded_for, w.reqs[i].nonce) == 1)
    // While a nonce is still live in the store, no request has accepted, issued, or responded for it.
    && (forall|n: nat| #![auto] nonce_present(w, n) ==>
        map_get_nat(w.accepted_for, n) == 0
            && map_get_nat(w.issued_for, n) == 0
            && map_get_nat(w.responded_for, n) == 0)
    // Any non-zero issued/responded counter has a witness request with that flag set.
    && (forall|n: nat| #![auto] map_get_nat(w.issued_for, n) > 0 ==>
        exists|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].nonce == n && w.reqs[i].driver.token_issued)
    && (forall|n: nat| #![auto] map_get_nat(w.responded_for, n) > 0 ==>
        exists|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].nonce == n && w.reqs[i].driver.responded)
    // Hard per-nonce upper bounds: at most one accepted take, one issuance, one response.
    && (forall|n: nat| #![auto] map_get_nat(w.accepted_for, n) <= 1)
    && (forall|n: nat| #![auto] map_get_nat(w.issued_for, n) <= 1)
    && (forall|n: nat| #![auto] map_get_nat(w.responded_for, n) <= 1)
}

pub open spec fn login_world_step(w: LoginWorld, act: LoginWorldAction) -> LoginWorld {
    match act {
        LoginWorldAction::SpawnLogin { nonce } => LoginWorld {
            reqs: w.reqs.push(LoginReq { nonce, driver: begin_login().driver }),
            ..w
        },
        LoginWorldAction::TakeChallenge { req_idx } => {
            if req_idx < w.reqs.len() {
                let req = w.reqs[req_idx as int];
                if matches!(req.driver.stage, LoginStage::Challenge) {
                    let raw = if w.store.dom().contains(req.nonce) {
                        w.store[req.nonce]
                    } else {
                        None
                    };
                    let consumption = spec_classify_taken(raw, ChallengePurpose::Login);
                    let tr = step(
                        req.driver,
                        LoginEvent::ChallengeObserved(ChallengeObservation::Observed(consumption)),
                    );
                    let accepted_for = if matches!(consumption, ChallengeConsumption::Accepted) {
                        map_inc(w.accepted_for, req.nonce)
                    } else {
                        w.accepted_for
                    };
                    LoginWorld {
                        store: w.store.insert(req.nonce, None),
                        reqs: w.reqs.update(req_idx as int, LoginReq { nonce: req.nonce, driver: tr.driver }),
                        accepted_for,
                        ..w
                    }
                } else {
                    w
                }
            } else {
                w
            }
        }
        LoginWorldAction::StepOther { req_idx, ev } => {
            if req_idx < w.reqs.len() && !matches!(ev, LoginEvent::ChallengeObserved(_)) {
                let req = w.reqs[req_idx as int];
                let tr = step(req.driver, ev);
                let issued_for = if !req.driver.token_issued && tr.driver.token_issued {
                    map_inc(w.issued_for, req.nonce)
                } else {
                    w.issued_for
                };
                let responded_for = if matches!(tr.effect, LoginEffect::Respond) {
                    map_inc(w.responded_for, req.nonce)
                } else {
                    w.responded_for
                };
                LoginWorld {
                    reqs: w.reqs.update(req_idx as int, LoginReq { nonce: req.nonce, driver: tr.driver }),
                    issued_for,
                    responded_for,
                    ..w
                }
            } else {
                w
            }
        }
    }
}

pub open spec fn login_world_run(w: LoginWorld, actions: Seq<LoginWorldAction>) -> LoginWorld
    decreases actions.len(),
{
    if actions.len() == 0 {
        w
    } else {
        login_world_run(login_world_step(w, actions[0]), actions.skip(1))
    }
}

pub proof fn login_world_step_preserves_inv(w: LoginWorld, act: LoginWorldAction)
    requires
        login_world_inv(w),
    ensures
        login_world_inv(login_world_step(w, act)),
{
    let w2 = login_world_step(w, act);
    match act {
        LoginWorldAction::SpawnLogin { .. } => {
            assert forall|n: nat| #![auto] nonce_present(w2, n) implies
                map_get_nat(w2.accepted_for, n) == 0
                    && map_get_nat(w2.issued_for, n) == 0
                    && map_get_nat(w2.responded_for, n) == 0 by {
                assert(nonce_present(w, n));
            }
            assert forall|n: nat| map_get_nat(w2.issued_for, n) > 0 implies
                exists|i: int| #![auto] 0 <= i < w2.reqs.len() && w2.reqs[i].nonce == n && w2.reqs[i].driver.token_issued by {
                let i = choose|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].nonce == n && w.reqs[i].driver.token_issued;
                assert(w2.reqs[i] == w.reqs[i]);
            }
            assert forall|n: nat| map_get_nat(w2.responded_for, n) > 0 implies
                exists|i: int| #![auto] 0 <= i < w2.reqs.len() && w2.reqs[i].nonce == n && w2.reqs[i].driver.responded by {
                let i = choose|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].nonce == n && w.reqs[i].driver.responded;
                assert(w2.reqs[i] == w.reqs[i]);
            }
        }
        LoginWorldAction::TakeChallenge { req_idx } => {
            if req_idx < w.reqs.len() {
                let req = w.reqs[req_idx as int];
                if matches!(req.driver.stage, LoginStage::Challenge) {
                    let raw = if w.store.dom().contains(req.nonce) {
                        w.store[req.nonce]
                    } else {
                        None
                    };
                    let consumption = spec_classify_taken(raw, ChallengePurpose::Login);
                    login_step_sound(
                        req.driver,
                        LoginEvent::ChallengeObserved(ChallengeObservation::Observed(consumption)),
                    );
                    if matches!(consumption, ChallengeConsumption::Accepted) {
                        assert(nonce_present(w, req.nonce));
                        assert(map_get_nat(w.accepted_for, req.nonce) == 0);
                        assert(!nonce_present(w2, req.nonce));
                    }
                    assert forall|n: nat| map_get_nat(w2.accepted_for, n) <= 1 by {
                        if n == req.nonce {
                            assert(map_get_nat(w2.accepted_for, n) <= 1);
                        } else {
                            assert(map_get_nat(w2.accepted_for, n) == map_get_nat(w.accepted_for, n));
                        }
                    }
                    assert forall|n: nat| #![auto] nonce_present(w2, n) implies
                        map_get_nat(w2.accepted_for, n) == 0
                            && map_get_nat(w2.issued_for, n) == 0
                            && map_get_nat(w2.responded_for, n) == 0 by {
                        assert(n != req.nonce);
                        assert(nonce_present(w, n));
                    }
                    assert forall|n: nat| map_get_nat(w2.issued_for, n) > 0 implies
                        exists|i: int| #![auto] 0 <= i < w2.reqs.len() && w2.reqs[i].nonce == n && w2.reqs[i].driver.token_issued by {
                        let i = choose|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].nonce == n && w.reqs[i].driver.token_issued;
                        assert(i != req_idx as int);
                        assert(w2.reqs[i] == w.reqs[i]);
                    }
                    assert forall|n: nat| map_get_nat(w2.responded_for, n) > 0 implies
                        exists|i: int| #![auto] 0 <= i < w2.reqs.len() && w2.reqs[i].nonce == n && w2.reqs[i].driver.responded by {
                        let i = choose|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].nonce == n && w.reqs[i].driver.responded;
                        assert(i != req_idx as int);
                        assert(w2.reqs[i] == w.reqs[i]);
                    }
                }
            }
        }
        LoginWorldAction::StepOther { req_idx, ev } => {
            if req_idx < w.reqs.len() && !matches!(ev, LoginEvent::ChallengeObserved(_)) {
                let req = w.reqs[req_idx as int];
                login_step_sound(req.driver, ev);
                let tr = step(req.driver, ev);
                if !req.driver.token_issued && tr.driver.token_issued {
                    assert(req.driver.challenge_accepted);
                    assert(!nonce_present(w, req.nonce));
                    if map_get_nat(w.issued_for, req.nonce) > 0 {
                        let i = choose|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].nonce == req.nonce && w.reqs[i].driver.token_issued;
                        assert(w.reqs[i].driver.challenge_accepted);
                        assert(i == req_idx as int);
                    }
                    assert(map_get_nat(w.issued_for, req.nonce) == 0);
                }
                if matches!(tr.effect, LoginEffect::Respond) {
                    assert(req.driver.challenge_accepted);
                    assert(!nonce_present(w, req.nonce));
                    if map_get_nat(w.responded_for, req.nonce) > 0 {
                        let i = choose|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].nonce == req.nonce && w.reqs[i].driver.responded;
                        assert(w.reqs[i].driver.challenge_accepted);
                        assert(i == req_idx as int);
                    }
                    assert(map_get_nat(w.responded_for, req.nonce) == 0);
                }
                assert forall|n: nat| #![auto] nonce_present(w2, n) implies
                    map_get_nat(w2.accepted_for, n) == 0
                        && map_get_nat(w2.issued_for, n) == 0
                        && map_get_nat(w2.responded_for, n) == 0 by {
                    assert(nonce_present(w, n));
                }
                assert forall|n: nat| map_get_nat(w2.issued_for, n) > 0 implies
                    exists|i: int| #![auto] 0 <= i < w2.reqs.len() && w2.reqs[i].nonce == n && w2.reqs[i].driver.token_issued by {
                    if n == req.nonce && !req.driver.token_issued && tr.driver.token_issued {
                        assert(w2.reqs[req_idx as int].driver.token_issued);
                    } else {
                        let i = choose|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].nonce == n && w.reqs[i].driver.token_issued;
                        if i == req_idx as int {
                            assert(w2.reqs[i].driver.token_issued);
                        } else {
                            assert(w2.reqs[i] == w.reqs[i]);
                        }
                    }
                }
                assert forall|n: nat| map_get_nat(w2.responded_for, n) > 0 implies
                    exists|i: int| #![auto] 0 <= i < w2.reqs.len() && w2.reqs[i].nonce == n && w2.reqs[i].driver.responded by {
                    if n == req.nonce && matches!(tr.effect, LoginEffect::Respond) {
                        assert(w2.reqs[req_idx as int].driver.responded);
                    } else {
                        let i = choose|i: int| #![auto] 0 <= i < w.reqs.len() && w.reqs[i].nonce == n && w.reqs[i].driver.responded;
                        if i == req_idx as int {
                            assert(w2.reqs[i].driver.responded);
                        } else {
                            assert(w2.reqs[i] == w.reqs[i]);
                        }
                    }
                }
            }
        }
    }
}

/// Master multi-request login composition theorem over the raw-byte store:
/// arbitrary interleavings of spawns, atomic raw-byte challenge takes, and
/// driver steps never admit more than one request, issue more than one token,
/// or emit more than one `Respond` effect per nonce.
pub proof fn login_world_run_preserves_inv(w: LoginWorld, actions: Seq<LoginWorldAction>)
    requires
        login_world_inv(w),
    ensures
        login_world_inv(login_world_run(w, actions)),
    decreases actions.len(),
{
    if actions.len() > 0 {
        login_world_step_preserves_inv(w, actions[0]);
        login_world_run_preserves_inv(login_world_step(w, actions[0]), actions.skip(1));
    }
}

} // verus!
