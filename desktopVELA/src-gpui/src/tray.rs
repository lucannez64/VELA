//! Native system tray, via `ksni` (StatusNotifierItem over D-Bus). Uses
//! ksni's `async-io` backend (`zbus/async-io`), matching this app's existing
//! zbus-executor choice for `ashpd`/`secret-service` (see
//! `vela-desktop-core/Cargo.toml`'s comments on that fix) — async-io's
//! reactor self-initializes lazily regardless of what polls it, so calling
//! `.spawn().await` from gpui's own foreground executor (a plain
//! single-threaded cooperative scheduler, neither tokio nor async-io itself)
//! works the same way the secret-service fix already proved out.
//!
//! Menu matches the shipped Tauri app's tray 1:1 (Open VELA / Lock Now /
//! Sync Now / Quit). One deliberate behavior difference: left-click
//! activation always raises+focuses the window rather than the original's
//! hide/show toggle. gpui-ce's `Window` has no hide/is-visible primitive on
//! Linux (`activate_window`/`minimize_window` are the only lifecycle
//! methods) — Wayland has no client-side "hide" concept the way X11 does,
//! only minimize, which Hyprland's scrolling-tiling model doesn't
//! meaningfully support either. Raising is the closest available
//! equivalent, and the shipped app never hides the window any other way
//! (no close-to-tray interception exists there either — closing the window
//! quits, same as this port).

pub enum TrayCommand {
    /// Raise and focus the main window ("Open VELA" menu item, or left-click
    /// on the tray icon itself).
    Activate,
    /// A tray-triggered "Sync Now" finished — carries the same toast text
    /// `SettingsScreen::sync_now` shows for an in-app sync, so both trigger
    /// points give the same "small alert" the original shows for every sync
    /// (`App.tsx`'s `doSync`), not just the in-window one. Sent from ksni's
    /// own thread (via `runtime.spawn`, not gpui's foreground executor), so
    /// it has to cross to gpui the same way every other tray command does —
    /// through this channel, not a direct `&mut App` call.
    SyncFinished { message: String, kind: crate::toast::ToastKind },
    /// Session locked via the tray's "Lock Now" — same state-change alert as
    /// the in-app lock button.
    Locked,
    Quit,
}

#[cfg(not(target_os = "macos"))]
mod platform {
use super::TrayCommand;
use futures::channel::mpsc::UnboundedSender as Sender;
use std::sync::Arc;

use ksni::menu::{MenuItem, StandardItem};
use ksni::{Icon, ToolTip};
use vela_desktop_core::AppState;
use crate::i18n::{t, tf, Key};


pub struct VelaTray {
    app_state: Arc<AppState>,
    runtime: tokio::runtime::Handle,
    cmd_tx: Sender<TrayCommand>,
    icon: Icon,
}

impl VelaTray {
    pub fn new(app_state: Arc<AppState>, runtime: tokio::runtime::Handle, cmd_tx: Sender<TrayCommand>) -> Self {
        Self { app_state, runtime, cmd_tx, icon: load_icon() }
    }
}

/// Same bundled icon the shipped Tauri app's tray uses. `ksni::Icon` wants
/// ARGB32 in network (big-endian) byte order; `image` gives RGBA8, so the
/// channels are reordered per-pixel.
fn load_icon() -> Icon {
    let bytes = include_bytes!("../../src-tauri/icons/icon.png");
    let img = image::load_from_memory(bytes).expect("bundled tray icon must decode").to_rgba8();
    let (width, height) = img.dimensions();
    let mut data = img.into_raw();
    for px in data.chunks_exact_mut(4) {
        let (r, g, b, a) = (px[0], px[1], px[2], px[3]);
        px[0] = a;
        px[1] = r;
        px[2] = g;
        px[3] = b;
    }
    Icon { width: width as i32, height: height as i32, data }
}

impl ksni::Tray for VelaTray {
    fn id(&self) -> String {
        "com.vela.vault.desktop".into()
    }

    fn title(&self) -> String {
        "VELA".into()
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        vec![self.icon.clone()]
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip { title: t(Key::TrayTooltip).into(), ..Default::default() }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.cmd_tx.unbounded_send(TrayCommand::Activate);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        vec![
            StandardItem {
                label: t(Key::TrayOpen).into(),
                activate: Box::new(|this: &mut Self| {
                    let _ = this.cmd_tx.unbounded_send(TrayCommand::Activate);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: t(Key::TrayLockNow).into(),
                activate: Box::new(|this: &mut Self| {
                    vela_desktop_core::commands::session::lock_session(&this.app_state);
                    tracing::info!("Session locked via tray");
                    let _ = this.cmd_tx.unbounded_send(TrayCommand::Locked);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: t(Key::TraySyncNow).into(),
                activate: Box::new(|this: &mut Self| {
                    let app_state = this.app_state.clone();
                    let cmd_tx = this.cmd_tx.clone();
                    this.runtime.spawn(async move {
                        use crate::toast::ToastKind;
                        let (message, kind) = match vela_desktop_core::sync::trigger_sync(&app_state).await {
                            Ok(status) => {
                                if let Some(err) = status.error {
                                    tracing::warn!("Manual sync via tray finished with an error: {err}");
                                    (err, ToastKind::Info)
                                } else if !status.conflicts.is_empty() {
                                    tracing::warn!("Manual sync via tray found conflicts");
                                    (tf(Key::TrayConflicts, &[("count", &status.conflicts.len().to_string())]), ToastKind::Error)
                                } else {
                                    tracing::info!("Manual sync via tray complete");
                                    (t(Key::TrayVaultSynced).to_string(), ToastKind::Success)
                                }
                            }
                            Err(e) => {
                                tracing::warn!("Manual sync via tray failed: {e}");
                                (tf(Key::TraySyncFailed, &[("error", &crate::core_messages::localize(&e.to_string()))]), ToastKind::Error)
                            }
                        };
                        let _ = cmd_tx.unbounded_send(TrayCommand::SyncFinished { message, kind });
                    });
                    tracing::info!("Manual sync triggered via tray");
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: t(Key::TrayQuit).into(),
                activate: Box::new(|this: &mut Self| {
                    tracing::info!("Application quit requested via tray");
                    let _ = this.cmd_tx.unbounded_send(TrayCommand::Quit);
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

}

#[cfg(not(target_os = "macos"))]
pub use platform::VelaTray;
