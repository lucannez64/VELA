//! Verus formal proofs for `revocation_driver` and `revocation_interpreter`.
//!
//! Replaces the slow F* `revocation-driver-lemmas`, `revocation-driver-composition`,
//! and `revocation-interpreter-lemmas` gates with direct Z3 proofs over the real
//! Rust types and functions:
//!
//! 1. **Per-request revocation & logout traces**: state soundness, lockout-before-
//!    SQL-record ordering, cascade-after-revoke ordering, terminal idempotence,
//!    at-most-one completion/failure, logout marker implication, and reachability
//!    witnesses for every outcome.
//! 2. **Concurrent multi-request composition**: arbitrary interleavings of device
//!    revocations, logouts, logins, and token admissions never authorize a
//!    cross-account or revoked-actor revoke and never admit a revoked device's or
//!    logged-out JTI's token.
//! 3. **Interpreter termination & soundness**: `revocation_remaining` and
//!    `logout_remaining` rank functions backing the loop invariants in
//!    `run_revocation` (<= 4 turns) and `run_logout` (<= 1 turn).

use vstd::prelude::*;

use crate::revocation_driver::{
    begin_logout, begin_revocation, logout_effect_is_sound, logout_state_is_sound, logout_step,
    plan_admission, revocation_effect_is_sound, revocation_state_is_sound, step, ActorObservation,
    AdmissionDecision, AdmissionObservation, CascadeObservation, DeviceLookupObservation,
    LockoutObservation, LogoutDriver, LogoutEffect, LogoutFailure, LogoutObservation, LogoutStage,
    RecordObservation, RevocationDriver, RevocationEffect, RevocationEvent, RevocationFailure,
    RevocationStage, TargetObservation,
};

verus! {

// ── Interpreter termination ranks ────────────────────────────────────────────

pub open spec fn revocation_remaining(effect: RevocationEffect) -> nat {
    match effect {
        RevocationEffect::LookupTarget => 4,
        RevocationEffect::LockoutDevice => 3,
        RevocationEffect::RecordRevocation => 2,
        RevocationEffect::CascadeWebSessions => 1,
        RevocationEffect::Complete | RevocationEffect::Fail(_) | RevocationEffect::Idle => 0,
    }
}

pub open spec fn stage_remaining(stage: RevocationStage) -> nat {
    match stage {
        RevocationStage::Observe => 4,
        RevocationStage::Lockout | RevocationStage::RepeatLockout => 3,
        RevocationStage::Record => 2,
        RevocationStage::Cascade | RevocationStage::RepeatCascade => 1,
        RevocationStage::Done => 0,
    }
}

pub open spec fn logout_remaining(effect: LogoutEffect) -> nat {
    match effect {
        LogoutEffect::RevokeJti => 1,
        LogoutEffect::Complete | LogoutEffect::Fail(_) | LogoutEffect::Idle => 0,
    }
}

// ── Part 1: Per-request revocation trace lemmas ──────────────────────────────

pub open spec fn run(d: RevocationDriver, events: Seq<RevocationEvent>) -> RevocationDriver
    decreases events.len(),
{
    if events.len() == 0 {
        d
    } else {
        run(step(d, events[0]).driver, events.skip(1))
    }
}

pub open spec fn run_from_actor(
    actor: ActorObservation,
    events: Seq<RevocationEvent>,
) -> RevocationDriver {
    run(begin_revocation(actor).driver, events)
}

pub open spec fn count_complete(d: RevocationDriver, events: Seq<RevocationEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let tr = step(d, events[0]);
        let hit: nat = if matches!(tr.effect, RevocationEffect::Complete) { 1 } else { 0 };
        hit + count_complete(tr.driver, events.skip(1))
    }
}

pub open spec fn count_fail(d: RevocationDriver, events: Seq<RevocationEvent>) -> nat
    decreases events.len(),
{
    if events.len() == 0 {
        0
    } else {
        let tr = step(d, events[0]);
        let hit: nat = if matches!(tr.effect, RevocationEffect::Fail(_)) { 1 } else { 0 };
        hit + count_fail(tr.driver, events.skip(1))
    }
}

/// True iff every `RecordRevocation` effect in the trace is preceded by a
/// `LockoutDevice` effect (or `locked_out` was already established) and every
/// `CascadeWebSessions` effect follows a completed lockout and either a SQL
/// record or an already-revoked retry.
pub open spec fn trace_order_holds(d: RevocationDriver, events: Seq<RevocationEvent>) -> bool
    decreases events.len(),
{
    if events.len() == 0 {
        true
    } else {
        let tr = step(d, events[0]);
        let effect_ok = match tr.effect {
            RevocationEffect::LockoutDevice => tr.driver.actor_active && tr.driver.same_account,
            RevocationEffect::RecordRevocation => {
                d.locked_out
                    && tr.driver.actor_active
                    && tr.driver.same_account
                    && tr.driver.locked_out
                    && tr.driver.lockout_done
                    && !tr.driver.already_revoked
            }
            RevocationEffect::CascadeWebSessions => {
                tr.driver.actor_active
                    && tr.driver.same_account
                    && tr.driver.locked_out
                    && tr.driver.lockout_done
                    && (tr.driver.recorded || tr.driver.already_revoked)
            }
            _ => true,
        };
        effect_ok && trace_order_holds(tr.driver, events.skip(1))
    }
}

pub proof fn begin_sound(actor: ActorObservation)
    ensures
        revocation_state_is_sound(begin_revocation(actor).driver),
        revocation_effect_is_sound(begin_revocation(actor).driver, begin_revocation(actor).effect),
{
}

pub proof fn step_sound(d: RevocationDriver, e: RevocationEvent)
    requires
        revocation_state_is_sound(d),
    ensures
        revocation_state_is_sound(step(d, e).driver),
        revocation_effect_is_sound(step(d, e).driver, step(d, e).effect),
{
}

pub proof fn step_after_done(d: RevocationDriver, e: RevocationEvent)
    requires
        matches!(d.stage, RevocationStage::Done),
    ensures
        step(d, e).driver == d,
        matches!(step(d, e).effect, RevocationEffect::Idle),
{
}

pub proof fn done_suffix_inert(d: RevocationDriver, events: Seq<RevocationEvent>)
    requires
        matches!(d.stage, RevocationStage::Done),
    ensures
        run(d, events) == d,
        count_complete(d, events) == 0,
        count_fail(d, events) == 0,
    decreases events.len(),
{
    if events.len() > 0 {
        step_after_done(d, events[0]);
        done_suffix_inert(d, events.skip(1));
    }
}

pub proof fn inactive_actor_never_revokes(
    actor: ActorObservation,
    events: Seq<RevocationEvent>,
)
    requires
        !(actor.authenticated && actor.device_active),
    ensures
        matches!(begin_revocation(actor).effect, RevocationEffect::Fail(RevocationFailure::Unauthenticated)),
        run_from_actor(actor, events) == begin_revocation(actor).driver,
        !run_from_actor(actor, events).locked_out,
        !run_from_actor(actor, events).recorded,
        !run_from_actor(actor, events).responded,
        run_from_actor(actor, events).failed,
{
    done_suffix_inert(begin_revocation(actor).driver, events);
}

pub proof fn trace_preserves_soundness_and_order(
    d: RevocationDriver,
    events: Seq<RevocationEvent>,
)
    requires
        revocation_state_is_sound(d),
    ensures
        revocation_state_is_sound(run(d, events)),
        trace_order_holds(d, events),
    decreases events.len(),
{
    if events.len() > 0 {
        let tr = step(d, events[0]);
        step_sound(d, events[0]);
        trace_preserves_soundness_and_order(tr.driver, events.skip(1));
    }
}

pub proof fn complete_count_le_one(d: RevocationDriver, events: Seq<RevocationEvent>)
    requires
        revocation_state_is_sound(d),
    ensures
        count_complete(d, events) <= 1,
    decreases events.len(),
{
    if events.len() > 0 {
        let tr = step(d, events[0]);
        step_sound(d, events[0]);
        if matches!(tr.effect, RevocationEffect::Complete) {
            done_suffix_inert(tr.driver, events.skip(1));
        } else {
            complete_count_le_one(tr.driver, events.skip(1));
        }
    }
}

pub proof fn fail_count_le_one(d: RevocationDriver, events: Seq<RevocationEvent>)
    requires
        revocation_state_is_sound(d),
    ensures
        count_fail(d, events) <= 1,
    decreases events.len(),
{
    if events.len() > 0 {
        let tr = step(d, events[0]);
        step_sound(d, events[0]);
        if matches!(tr.effect, RevocationEffect::Fail(_)) {
            done_suffix_inert(tr.driver, events.skip(1));
        } else {
            fail_count_le_one(tr.driver, events.skip(1));
        }
    }
}

/// Master per-request revocation trace theorem.
pub proof fn revocation_trace_theorem(
    actor: ActorObservation,
    events: Seq<RevocationEvent>,
)
    ensures
        revocation_state_is_sound(run_from_actor(actor, events)),
        trace_order_holds(begin_revocation(actor).driver, events),
        count_complete(begin_revocation(actor).driver, events) <= 1,
        count_fail(begin_revocation(actor).driver, events) <= 1,
        !(run_from_actor(actor, events).responded && run_from_actor(actor, events).failed),
{
    let d0 = begin_revocation(actor).driver;
    begin_sound(actor);
    trace_preserves_soundness_and_order(d0, events);
    complete_count_le_one(d0, events);
    fail_count_le_one(d0, events);
}

// ── Per-request reachability witnesses ───────────────────────────────────────

pub open spec fn active_actor() -> ActorObservation {
    ActorObservation { authenticated: true, device_active: true }
}

pub proof fn success_is_reachable()
    ensures
        ({
            let evs = seq![
                RevocationEvent::TargetObserved(DeviceLookupObservation::Present(
                    TargetObservation { same_account: true, already_revoked: false }
                )),
                RevocationEvent::LockoutObserved(LockoutObservation::Applied),
                RevocationEvent::RecordObserved(RecordObservation::Updated),
                RevocationEvent::CascadeObserved(CascadeObservation::Completed),
            ];
            let fin = run_from_actor(active_actor(), evs);
            matches!(fin.stage, RevocationStage::Done) && fin.responded && !fin.failed
                && fin.recorded && fin.cascade_done
        }),
{
    reveal_with_fuel(run, 5);
    let evs = seq![
        RevocationEvent::TargetObserved(DeviceLookupObservation::Present(
            TargetObservation { same_account: true, already_revoked: false }
        )),
        RevocationEvent::LockoutObserved(LockoutObservation::Applied),
        RevocationEvent::RecordObserved(RecordObservation::Updated),
        RevocationEvent::CascadeObserved(CascadeObservation::Completed),
    ];
    let d0 = begin_revocation(active_actor()).driver;
    assert(evs.skip(1) =~= seq![evs[1], evs[2], evs[3]]);
    assert(evs.skip(1).skip(1) =~= seq![evs[2], evs[3]]);
    assert(evs.skip(1).skip(1).skip(1) =~= seq![evs[3]]);
    assert(evs.skip(1).skip(1).skip(1).skip(1) =~= Seq::<RevocationEvent>::empty());
    let _ = run(d0, evs);
}

pub proof fn already_revoked_is_reachable()
    ensures
        ({
            let evs = seq![
                RevocationEvent::TargetObserved(DeviceLookupObservation::Present(
                    TargetObservation { same_account: true, already_revoked: true }
                )),
                RevocationEvent::LockoutObserved(LockoutObservation::Applied),
                RevocationEvent::CascadeObserved(CascadeObservation::Completed),
            ];
            let fin = run_from_actor(active_actor(), evs);
            matches!(fin.stage, RevocationStage::Done) && fin.failed && !fin.responded
                && !fin.recorded && fin.cascade_done
        }),
{
    reveal_with_fuel(run, 4);
    let evs = seq![
        RevocationEvent::TargetObserved(DeviceLookupObservation::Present(
            TargetObservation { same_account: true, already_revoked: true }
        )),
        RevocationEvent::LockoutObserved(LockoutObservation::Applied),
        RevocationEvent::CascadeObserved(CascadeObservation::Completed),
    ];
    let d0 = begin_revocation(active_actor()).driver;
    assert(evs.skip(1) =~= seq![evs[1], evs[2]]);
    assert(evs.skip(1).skip(1) =~= seq![evs[2]]);
    assert(evs.skip(1).skip(1).skip(1) =~= Seq::<RevocationEvent>::empty());
    let _ = run(d0, evs);
}

pub proof fn cross_account_and_missing_target_reachable()
    ensures
        ({
            let cross = seq![RevocationEvent::TargetObserved(DeviceLookupObservation::Present(
                TargetObservation { same_account: false, already_revoked: false }
            ))];
            let missing = seq![RevocationEvent::TargetObserved(DeviceLookupObservation::Absent)];
            let fc = run_from_actor(active_actor(), cross);
            let fm = run_from_actor(active_actor(), missing);
            fc.failed && !fc.locked_out && fm.failed && !fm.locked_out
        }),
{
    reveal_with_fuel(run, 2);
    let cross = seq![RevocationEvent::TargetObserved(DeviceLookupObservation::Present(
        TargetObservation { same_account: false, already_revoked: false }
    ))];
    let missing = seq![RevocationEvent::TargetObserved(DeviceLookupObservation::Absent)];
    assert(cross.skip(1) =~= Seq::<RevocationEvent>::empty());
    assert(missing.skip(1) =~= Seq::<RevocationEvent>::empty());
}

// ── Per-request logout trace lemmas ──────────────────────────────────────────

pub open spec fn logout_run(d: LogoutDriver, obs: Seq<LogoutObservation>) -> LogoutDriver
    decreases obs.len(),
{
    if obs.len() == 0 {
        d
    } else {
        logout_run(logout_step(d, obs[0]).driver, obs.skip(1))
    }
}

pub proof fn logout_after_done(d: LogoutDriver, o: LogoutObservation)
    requires
        matches!(d.stage, LogoutStage::Done),
    ensures
        logout_step(d, o).driver == d,
        matches!(logout_step(d, o).effect, LogoutEffect::Idle),
{
}

pub proof fn logout_run_preserves_soundness(d: LogoutDriver, obs: Seq<LogoutObservation>)
    requires
        logout_state_is_sound(d),
    ensures
        logout_state_is_sound(logout_run(d, obs)),
    decreases obs.len(),
{
    if obs.len() > 0 {
        let tr = logout_step(d, obs[0]);
        logout_run_preserves_soundness(tr.driver, obs.skip(1));
    }
}

pub proof fn logout_success_implies_marker(obs: Seq<LogoutObservation>)
    ensures
        ({
            let fin = logout_run(begin_logout().driver, obs);
            logout_state_is_sound(fin) && (fin.responded ==> fin.jti_revoked)
        }),
{
    logout_run_preserves_soundness(begin_logout().driver, obs);
}

pub proof fn logout_outcomes_reachable()
    ensures
        ({
            let ok = logout_run(begin_logout().driver, seq![LogoutObservation::Applied]);
            let err = logout_run(begin_logout().driver, seq![LogoutObservation::StorageFailed]);
            ok.responded && ok.jti_revoked && !ok.failed
                && err.failed && !err.responded && !err.jti_revoked
        }),
{
    reveal_with_fuel(logout_run, 2);
    assert(seq![LogoutObservation::Applied].skip(1) =~= Seq::<LogoutObservation>::empty());
    assert(seq![LogoutObservation::StorageFailed].skip(1) =~= Seq::<LogoutObservation>::empty());
}

// ── Part 2: Concurrent multi-request composition theorem ─────────────────────

pub struct Device {
    pub owner: nat,
    pub revoked: bool,
    pub sentinel: bool,
}

pub struct Token {
    pub device: nat,
    pub jti_revoked: bool,
    pub live: bool,
    pub web: bool,
}

pub struct ActorCtx {
    pub owner: nat,
    pub active: bool,
    pub target_owner: nat,
}

#[allow(inconsistent_fields)]
pub enum Request {
    RevokeReq { driver: RevocationDriver, actor: ActorCtx, target: nat },
    LogoutReq { driver: LogoutDriver, token: nat },
}

pub struct World {
    pub devices: Seq<Device>,
    pub tokens: Seq<Token>,
    pub reqs: Seq<Request>,
    pub cross_account: nat,
    pub revoked_actor: nat,
    pub admitted_after_revoke: nat,
    pub revoke_effects: nat,
}

#[allow(inconsistent_fields)]
pub enum WorldAction {
    SpawnRevoke { actor_dev: nat, target_dev: nat },
    LookupRevoke { req_idx: nat },
    LockoutRevoke { req_idx: nat, obs: LockoutObservation },
    RecordRevoke { req_idx: nat, obs: RecordObservation },
    CascadeRevoke { req_idx: nat, obs: CascadeObservation },
    Login { dev: nat },
    SpawnLogout { tok: nat },
    LogoutStep { req_idx: nat, obs: LogoutObservation },
    Use { tok: nat },
}

pub open spec fn row_revoked(w: World, i: nat) -> bool {
    i < w.devices.len() && w.devices[i as int].revoked
}

pub open spec fn sentinel_set(w: World, i: nat) -> bool {
    i < w.devices.len() && w.devices[i as int].sentinel
}

pub open spec fn device_owner(w: World, i: nat) -> nat {
    if i < w.devices.len() { w.devices[i as int].owner } else { 0 }
}

pub open spec fn is_revoke_effect(e: RevocationEffect) -> bool {
    matches!(e, RevocationEffect::LockoutDevice | RevocationEffect::RecordRevocation)
}

pub open spec fn request_ok(r: Request) -> bool {
    match r {
        Request::RevokeReq { driver, actor, target: _ } => {
            revocation_state_is_sound(driver)
                && (!driver.same_account || actor.owner == actor.target_owner)
                && (driver.actor_active == actor.active)
        }
        Request::LogoutReq { driver, token: _ } => logout_state_is_sound(driver),
    }
}

pub open spec fn world_inv(w: World) -> bool {
    (forall|i: int| #![auto] 0 <= i < w.reqs.len() ==> request_ok(w.reqs[i]))
        && (forall|i: int| #![auto] 0 <= i < w.tokens.len() ==> !w.tokens[i].web)
        && w.cross_account == 0
        && w.revoked_actor == 0
        && w.admitted_after_revoke == 0
}

pub open spec fn mark_sentinel(devs: Seq<Device>, i: nat) -> Seq<Device> {
    if i < devs.len() {
        devs.update(i as int, Device { sentinel: true, ..devs[i as int] })
    } else {
        devs
    }
}

pub open spec fn mark_revoked(devs: Seq<Device>, i: nat) -> Seq<Device> {
    if i < devs.len() {
        devs.update(i as int, Device { revoked: true, ..devs[i as int] })
    } else {
        devs
    }
}

pub open spec fn mark_device_jtis(tokens: Seq<Token>, dev: nat) -> Seq<Token> {
    Seq::new(tokens.len(), |i: int|
        if tokens[i].device == dev {
            Token { jti_revoked: true, ..tokens[i] }
        } else {
            tokens[i]
        }
    )
}

pub open spec fn apply_revocation_effect(w: World, target: nat, e: RevocationEffect) -> World {
    match e {
        RevocationEffect::LockoutDevice => World {
            devices: mark_sentinel(w.devices, target),
            tokens: mark_device_jtis(w.tokens, target),
            ..w
        },
        RevocationEffect::RecordRevocation => World {
            devices: mark_revoked(w.devices, target),
            ..w
        },
        _ => w,
    }
}

pub open spec fn apply_revoke_step(
    w: World,
    req_idx: nat,
    ev: RevocationEvent,
) -> World {
    if req_idx < w.reqs.len() {
        match w.reqs[req_idx as int] {
            Request::RevokeReq { driver, actor, target } => {
                let tr = step(driver, ev);
                let w1 = apply_revocation_effect(w, target, tr.effect);
                let rev_hit: nat = if is_revoke_effect(tr.effect) { 1 } else { 0 };
                let cross_hit: nat = if is_revoke_effect(tr.effect)
                    && actor.owner != actor.target_owner
                { 1 } else { 0 };
                let actor_hit: nat = if is_revoke_effect(tr.effect) && !actor.active {
                    1
                } else {
                    0
                };
                World {
                    reqs: w1.reqs.update(
                        req_idx as int,
                        Request::RevokeReq { driver: tr.driver, actor, target },
                    ),
                    cross_account: w1.cross_account + cross_hit,
                    revoked_actor: w1.revoked_actor + actor_hit,
                    revoke_effects: w1.revoke_effects + rev_hit,
                    ..w1
                }
            }
            Request::LogoutReq { .. } => w,
        }
    } else {
        w
    }
}

pub open spec fn world_step(w: World, act: WorldAction) -> World {
    match act {
        WorldAction::SpawnRevoke { actor_dev, target_dev } => {
            let active = actor_dev < w.devices.len() && !row_revoked(w, actor_dev);
            let tr = begin_revocation(ActorObservation {
                authenticated: actor_dev < w.devices.len(),
                device_active: active,
            });
            let actor = ActorCtx {
                owner: device_owner(w, actor_dev),
                active,
                target_owner: device_owner(w, target_dev),
            };
            World {
                reqs: w.reqs.push(Request::RevokeReq {
                    driver: tr.driver,
                    actor,
                    target: target_dev,
                }),
                ..w
            }
        }
        WorldAction::LookupRevoke { req_idx } => {
            if req_idx < w.reqs.len() {
                match w.reqs[req_idx as int] {
                    Request::RevokeReq { driver: _, actor, target } => {
                        let obs = if target < w.devices.len() {
                            DeviceLookupObservation::Present(TargetObservation {
                                same_account: actor.owner == actor.target_owner,
                                already_revoked: row_revoked(w, target),
                            })
                        } else {
                            DeviceLookupObservation::Absent
                        };
                        apply_revoke_step(w, req_idx, RevocationEvent::TargetObserved(obs))
                    }
                    Request::LogoutReq { .. } => w,
                }
            } else {
                w
            }
        }
        WorldAction::LockoutRevoke { req_idx, obs } => {
            apply_revoke_step(w, req_idx, RevocationEvent::LockoutObserved(obs))
        }
        WorldAction::RecordRevoke { req_idx, obs } => {
            apply_revoke_step(w, req_idx, RevocationEvent::RecordObserved(obs))
        }
        WorldAction::CascadeRevoke { req_idx, obs } => {
            apply_revoke_step(w, req_idx, RevocationEvent::CascadeObserved(obs))
        }
        WorldAction::Login { dev } => {
            if dev < w.devices.len() && !row_revoked(w, dev) {
                World {
                    tokens: w.tokens.push(Token {
                        device: dev,
                        jti_revoked: false,
                        live: true,
                        web: false,
                    }),
                    ..w
                }
            } else {
                w
            }
        }
        WorldAction::SpawnLogout { tok } => {
            let tr = begin_logout();
            World {
                reqs: w.reqs.push(Request::LogoutReq { driver: tr.driver, token: tok }),
                ..w
            }
        }
        WorldAction::LogoutStep { req_idx, obs } => {
            if req_idx < w.reqs.len() {
                match w.reqs[req_idx as int] {
                    Request::LogoutReq { driver, token } => {
                        let tr = logout_step(driver, obs);
                        let new_tokens = if matches!(tr.effect, LogoutEffect::Complete)
                            && token < w.tokens.len()
                        {
                            w.tokens.update(
                                token as int,
                                Token { jti_revoked: true, ..w.tokens[token as int] },
                            )
                        } else {
                            w.tokens
                        };
                        World {
                            tokens: new_tokens,
                            reqs: w.reqs.update(
                                req_idx as int,
                                Request::LogoutReq { driver: tr.driver, token },
                            ),
                            ..w
                        }
                    }
                    Request::RevokeReq { .. } => w,
                }
            } else {
                w
            }
        }
        WorldAction::Use { tok } => {
            if tok < w.tokens.len() {
                let tk = w.tokens[tok as int];
                let dev = tk.device;
                let decision = plan_admission(AdmissionObservation {
                    jti_revoked: tk.jti_revoked,
                    device_revoked: sentinel_set(w, dev),
                    account_present: dev < w.devices.len(),
                    device_row_active: dev < w.devices.len() && !row_revoked(w, dev),
                    device_scoped: !tk.web,
                });
                let bad_admit: nat = if matches!(decision, AdmissionDecision::Admit)
                    && (row_revoked(w, dev) || tk.jti_revoked)
                {
                    1
                } else {
                    0
                };
                World {
                    admitted_after_revoke: w.admitted_after_revoke + bad_admit,
                    ..w
                }
            } else {
                w
            }
        }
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

pub proof fn world_step_preserves_inv(w: World, act: WorldAction)
    requires
        world_inv(w),
    ensures
        world_inv(world_step(w, act)),
{
    match act {
        WorldAction::SpawnRevoke { actor_dev, target_dev } => {
            let active = actor_dev < w.devices.len() && !row_revoked(w, actor_dev);
            begin_sound(ActorObservation {
                authenticated: actor_dev < w.devices.len(),
                device_active: active,
            });
        }
        WorldAction::LookupRevoke { req_idx } => {
            if req_idx < w.reqs.len() {
                if let Request::RevokeReq { driver, actor, target } = w.reqs[req_idx as int] {
                    let obs = if target < w.devices.len() {
                        DeviceLookupObservation::Present(TargetObservation {
                            same_account: actor.owner == actor.target_owner,
                            already_revoked: row_revoked(w, target),
                        })
                    } else {
                        DeviceLookupObservation::Absent
                    };
                    step_sound(driver, RevocationEvent::TargetObserved(obs));
                }
            }
        }
        WorldAction::LockoutRevoke { req_idx, obs } => {
            if req_idx < w.reqs.len() {
                if let Request::RevokeReq { driver, actor: _, target: _ } = w.reqs[req_idx as int] {
                    step_sound(driver, RevocationEvent::LockoutObserved(obs));
                }
            }
        }
        WorldAction::RecordRevoke { req_idx, obs } => {
            if req_idx < w.reqs.len() {
                if let Request::RevokeReq { driver, actor: _, target: _ } = w.reqs[req_idx as int] {
                    step_sound(driver, RevocationEvent::RecordObserved(obs));
                }
            }
        }
        WorldAction::CascadeRevoke { req_idx, obs } => {
            if req_idx < w.reqs.len() {
                if let Request::RevokeReq { driver, actor: _, target: _ } = w.reqs[req_idx as int] {
                    step_sound(driver, RevocationEvent::CascadeObserved(obs));
                }
            }
        }
        WorldAction::Login { .. }
        | WorldAction::SpawnLogout { .. }
        | WorldAction::LogoutStep { .. }
        | WorldAction::Use { .. } => {}
    }
}

/// Master concurrent composition theorem: arbitrary interleavings of device
/// revocations, logouts, logins, and admissions never authorize a cross-account
/// or revoked-actor revoke and never admit a revoked device's or logged-out
/// JTI's token.
pub proof fn world_run_preserves_inv(w: World, actions: Seq<WorldAction>)
    requires
        world_inv(w),
    ensures
        world_inv(world_run(w, actions)),
    decreases actions.len(),
{
    if actions.len() > 0 {
        world_step_preserves_inv(w, actions[0]);
        world_run_preserves_inv(world_step(w, actions[0]), actions.skip(1));
    }
}

} // verus!
