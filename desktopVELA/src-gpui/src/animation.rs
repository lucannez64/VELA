//! Continuous decorative animations (pulse/ping) matching the original's CSS
//! `@keyframes pulse`/`@keyframes ping` (see `desktopVELA/src/index.css`).
//!
//! These are driven by a `cx.spawn` notify-loop in the owning view (same
//! idiom as `BiometricGate`'s lockout countdown / `ItemDetail`'s TOTP tick),
//! not gpui's `Transition` — `Transition` only animates in response to a
//! goal change (e.g. hover on/off, see [`hover_transition`]), it has no
//! built-in repeat/loop. A real infinite CSS keyframe animation still needs
//! *something* to keep nudging state forward forever; the perf-conscious
//! choice here is a low frequency tick (10fps, not 60fps — plenty smooth for
//! a slow "breathing" dot) that's skipped whenever no window is focused,
//! mirroring `index.css`'s own `html.anim-paused` rule that freezes these
//! exact animations when the app is unfocused/occluded so the compositor
//! isn't repainting every frame for no one to see. This matters more than
//! usual in this codebase specifically — the last five commits before this
//! migration started were entirely about killing idle CPU/memory burn in
//! the old WebKit shell, so reintroducing an unconditional 60fps decorative
//! loop here would undo exactly what this rewrite is for.
//!
//! Hover color transitions use gpui's real `Transition<T>` /
//! `window.use_keyed_transition` (confirmed via source: `Transition::
//! evaluate` only calls `window.request_animation_frame()` while the
//! transition is actually in progress, so it stops driving repaints the
//! moment it settles — no custom shader or manual interpolation loop
//! needed, gpui's own GPU-composited paint pipeline already handles the
//! actual drawing efficiently).

use std::ops::Deref;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gpui::{ease_in_out, App, Context, Entity, Hsla, Rgba, Task, Window};

/// Tick interval for continuous pulse/ping animations. 10fps is smooth
/// enough for a slow decorative breathing/ping effect and far cheaper than
/// a 60fps loop.
pub const TICK_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
/// How long to sleep between activity checks while no window is focused —
/// matches `index.css`'s `anim-paused` freeze, just polled instead of
/// event-driven since gpui has no direct "resumed" callback wired here.
const IDLE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

fn elapsed_secs() -> f32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f32()
}

/// Breathing opacity oscillation matching `@keyframes pulse` (opacity
/// 1 → 0.7 → 1 over a 2s period): `period_secs` lets callers slow/speed it
/// per-use without changing the shape.
pub fn pulse_alpha(period_secs: f32) -> f32 {
    let t = elapsed_secs();
    0.85 + 0.15 * (t * std::f32::consts::TAU / period_secs).cos()
}

/// 0..1 sawtooth for a "ping" ripple (`@keyframes ping`: scale 1→2, opacity
/// 1→0, restarting every `period_secs`). Callers derive scale as
/// `1. + progress` and opacity as `1. - progress`.
pub fn ping_progress(period_secs: f32) -> f32 {
    (elapsed_secs() / period_secs).fract()
}

/// `Hsla` doesn't implement gpui's `Lerp` trait (only `Rgba` does), so hover
/// transitions on this codebase's `Hsla`-typed `Palette` colors go through
/// an `Rgba` round-trip — which also matches how CSS itself blends color
/// transitions (in sRGB space) more closely than a naive per-channel HSL
/// lerp would (HSL lerp can swing through unrelated hues when interpolating
/// alpha-only or lightness-only differences, which is all every call site
/// in this codebase actually needs).
pub fn lerp_hsla(from: Hsla, to: Hsla, t: f32) -> Hsla {
    let from: Rgba = from.into();
    let to: Rgba = to.into();
    let t = t.clamp(0.0, 1.0);
    Rgba {
        r: from.r + (to.r - from.r) * t,
        g: from.g + (to.g - from.g) * t,
        b: from.b + (to.b - from.b) * t,
        a: from.a + (to.a - from.a) * t,
    }
    .into()
}

/// Spawns the perf-conscious notify-loop described above. Callers store the
/// returned `Task` in a struct field (dropping it cancels the loop) and read
/// `pulse_alpha`/`ping_progress` directly in `render()` — this task's only
/// job is to keep asking for repaints while something is actually animating
/// and a window is focused.
pub fn spawn_pulse_ticker<T: 'static>(cx: &mut Context<T>) -> Task<()> {
    spawn_pulse_ticker_when(cx, |_, _| true)
}

/// Like [`spawn_pulse_ticker`], but only calls `cx.notify()` when `should_tick`
/// returns `true`. When nothing in the view is currently pulsing (e.g. an idle
/// titlebar or settled screen), the loop stays quiet on a non-blocking timer
/// instead of forcing 10fps repaints forever.
pub fn spawn_pulse_ticker_when<T: 'static>(
    cx: &mut Context<T>,
    mut should_tick: impl FnMut(&T, &App) -> bool + 'static,
) -> Task<()> {
    cx.spawn(async move |this, cx| loop {
        let active = cx.update(|cx| cx.active_window().is_some());
        if !active {
            cx.background_executor().timer(IDLE_POLL_INTERVAL).await;
            continue;
        }
        let ticked = match this.update(cx, |this, cx| {
            if should_tick(this, cx) {
                cx.notify();
                true
            } else {
                false
            }
        }) {
            Ok(ticked) => ticked,
            Err(_) => break,
        };
        let delay = if ticked {
            TICK_INTERVAL
        } else {
            IDLE_POLL_INTERVAL
        };
        cx.background_executor().timer(delay).await;
    })
}

/// Evaluated scalar returned by [`HoverTransition::evaluate`], dereferencing to `f32`.
#[derive(Clone, Copy)]
pub struct EvaluatedFloat(f32);

impl Deref for EvaluatedFloat {
    type Target = f32;
    fn deref(&self) -> &f32 {
        &self.0
    }
}

pub struct HoverTransitionState {
    start: f32,
    goal: f32,
    current: f32,
    changed_at: Instant,
    duration: Duration,
}

/// Smooth hover transition handle backed by `window.use_keyed_state` and
/// `window.request_animation_frame()` (only requests frames while actively
/// interpolating, settling to 0 repaints once complete).
#[derive(Clone)]
pub struct HoverTransition {
    state: Entity<HoverTransitionState>,
}

impl HoverTransition {
    pub fn evaluate(&self, window: &mut Window, cx: &mut App) -> EvaluatedFloat {
        let value = self.state.update(cx, |s, _| {
            let elapsed = s.changed_at.elapsed();
            if elapsed >= s.duration || (s.goal - s.start).abs() < f32::EPSILON {
                s.current = s.goal;
                s.start = s.goal;
                s.goal
            } else {
                let raw = (elapsed.as_secs_f32() / s.duration.as_secs_f32()).clamp(0.0, 1.0);
                let eased = ease_in_out(raw);
                s.current = s.start + (s.goal - s.start) * eased;
                window.request_animation_frame();
                s.current
            }
        });
        EvaluatedFloat(value)
    }

    pub fn update<R>(
        &self,
        cx: &mut App,
        f: impl FnOnce(&mut f32, &mut Context<HoverTransitionState>) -> R,
    ) -> R {
        self.state.update(cx, |s, cx| {
            let prev_goal = s.goal;
            let mut next_goal = prev_goal;
            let res = f(&mut next_goal, cx);
            if (next_goal - prev_goal).abs() >= f32::EPSILON {
                s.start = s.current;
                s.goal = next_goal;
                s.changed_at = Instant::now();
            }
            res
        })
    }
}

/// Smooth hover color transition (ease-in-out, 150ms). Returns a handle whose
/// `.evaluate(window, cx)` yields the current `0..=1` progress and whose
/// `.update(cx, |v, cx| ...)` drives goal changes from `.on_hover(...)`.
pub fn hover_transition(
    id: impl Into<gpui::ElementId>,
    window: &mut Window,
    cx: &mut App,
) -> HoverTransition {
    let state = window.use_keyed_state(id, cx, |_, _| HoverTransitionState {
        start: 0.0,
        goal: 0.0,
        current: 0.0,
        changed_at: Instant::now(),
        duration: Duration::from_millis(150),
    });
    HoverTransition { state }
}
