//! Port of `desktopVELA/src/views/SettingsScreen.tsx`.
//!
//! Write-path safety: `theme`/`auto_lock_minutes`/`clipboard_clear_seconds`/
//! `require_biometric_on_reveal`/`quick_search_shortcut`/`server_url`/
//! `sync_on_startup`/`background_sync_minutes` are all real settings-file
//! writes via `vela_desktop_core::commands::settings::update_settings` (not
//! vault data — same trust level as any other real settings change made
//! through the shipped Tauri app). "Sign out" is a real `lock_session` call
//! (clears in-memory crypto/vault, no disk mutation beyond the existing
//! audit log). **Delete vault now calls the real `reset_vault`** — typing
//! "DELETE" to confirm really, permanently deletes the vault; on success the
//! app routes back to the Welcome (first-launch) screen.
//!
//! "Sync now" now calls the real `vela_desktop_core::sync::trigger_sync` —
//! the full chunked, encrypted, lamport-clocked sync protocol with
//! tombstone-aware conflict detection (extracted verbatim from
//! `src-tauri/src/commands/sync.rs`). "Last synced" reflects a real
//! `get_sync_status` read on mount, refreshed after every sync attempt.
//!
//! Not ported: RecoverySettings' cloud-backup/security-key/trusted-contact
//! flows (WebAuthn-dependent, deliberately deferred — see the plan's
//! "WebAuthn/FIDO2 last" scope cut), native Export/Import file dialogs. The
//! quick-search-shortcut edit and the global shortcut re-registration side
//! effect are not live in the gpui build yet (see `vela_desktop_core::
//! commands::settings::update_settings`'s doc comment) — a changed
//! shortcut is only persisted, applying after a restart.

#[path = "settings_instrument.rs"]
mod instrument_view;

use std::sync::Arc;
use std::time::Duration;

use gpui::{
    div, prelude::*, px, Context, EventEmitter, IntoElement, MouseButton, Render, SharedString,
    Task, Window,
};
use crate::gpui_elements::editable_text::{text_input, EditableTextState, StringStorage};

use vela_desktop_core::commands::settings::{get_settings, update_settings};
use vela_desktop_core::settings::Settings;
use vela_desktop_core::vault::VaultItem;
use vela_desktop_core::AppState;

use crate::animation;
use crate::background::GuardedSpawn;
use crate::fonts;
use crate::i18n::{t as tr, tf, Key};
use crate::icon::icon;
use crate::theme::{Palette, ThemeId};

pub enum SettingsScreenEvent {
    ThemeChanged(ThemeId),
    LanguageChanged(vela_desktop_core::settings::Language),
    SignedOut,
    /// The vault was actually, permanently deleted — the app should go back
    /// to the first-launch Welcome screen, not BiometricGate (there's no
    /// vault left to unlock).
    VaultDeleted,
}
impl EventEmitter<SettingsScreenEvent> for SettingsScreen {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SettingsCategory {
    General,
    Security,
    Recovery,
    Sync,
    Data,
    Account,
}
impl SettingsCategory {
    const ALL: [Self; 6] = [
        Self::General,
        Self::Security,
        Self::Recovery,
        Self::Sync,
        Self::Data,
        Self::Account,
    ];
    fn label(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Security => "Security",
            Self::Recovery => "Recovery",
            Self::Sync => "Sync",
            Self::Data => "Data",
            Self::Account => "Account",
        }
    }

    fn display(self) -> &'static str {
        match self {
            Self::General => tr(Key::SettingsGeneral),
            Self::Security => tr(Key::SettingsSecurity),
            Self::Recovery => tr(Key::SettingsRecovery),
            Self::Sync => tr(Key::SettingsSync),
            Self::Data => tr(Key::DataCategory),
            Self::Account => tr(Key::AccountCategory),
        }
    }
}

pub struct SettingsScreen {
    app_state: Arc<AppState>,
    settings: Option<Settings>,
    category: SettingsCategory,
    error: Option<SharedString>,
    editing_server_url: bool,
    server_url_state: gpui::Entity<EditableTextState>,
    editing_shortcut: bool,
    shortcut_state: gpui::Entity<EditableTextState>,
    show_delete_modal: bool,
    delete_confirm_state: gpui::Entity<EditableTextState>,
    deleting: bool,
    delete_error: Option<SharedString>,
    rotating: bool,
    rotate_status: Option<SharedString>,
    syncing: bool,
    sync_status: Option<vela_desktop_core::sync::SyncStatus>,
    sync_error: Option<SharedString>,
    conflict_modal: Option<ConflictResolutionState>,
    resolving: bool,
    resolve_error: Option<SharedString>,
    exporting: bool,
    importing: bool,
    export_import_status: Option<SharedString>,
    recovery_status: Option<vela_desktop_core::recovery::RecoveryStatus>,
    show_security_key_modal: bool,
    security_key_pin_state: gpui::Entity<EditableTextState>,
    registering_security_key: bool,
    /// System-wide passkey provider (Windows): last action result shown under
    /// the section, plus whether an action is in flight.
    passkey_message: Option<SharedString>,
    passkey_busy: bool,
    security_key_error: Option<SharedString>,
    show_cloud_backup_modal: bool,
    cloud_remotes: Option<Vec<SharedString>>,
    selected_cloud_remote: Option<SharedString>,
    loading_cloud_remotes: bool,
    uploading_cloud_backup: bool,
    cloud_backup_error: Option<SharedString>,
    show_trusted_contact_modal: bool,
    trusted_contact_share: Option<SharedString>,
    /// Contact KEM public key pasted by the user before sealing (M18).
    contact_key_state: gpui::Entity<EditableTextState>,
    loading_trusted_contact: bool,
    acknowledging_trusted_contact: bool,
    trusted_contact_error: Option<SharedString>,
    finalizing_recovery: bool,
    show_archive_modal: bool,
    /// What the open passphrase modal is for: creating a `.vela` backup, or
    /// restoring one whose bytes were already picked.
    archive_pending: Option<ArchivePending>,
    archive_passphrase_state: gpui::Entity<EditableTextState>,
    archive_confirm_state: gpui::Entity<EditableTextState>,
    archive_busy: bool,
    archive_error: Option<SharedString>,
    _pulse_task: Task<()>,
    /// Polls the in-memory extension status while this screen is open. Held
    /// (rather than detached) so dropping the screen stops it; tests replace
    /// it with a ready task, since an endless periodic task would keep
    /// `run_until_parked` from ever parking.
    _extension_status_task: Task<()>,
}

/// What the open passphrase modal is for: creating a `.vela` backup, or
/// restoring one whose bytes were already picked.
enum ArchivePending {
    Export,
    Import { data: Vec<u8>, file_name: String },
}

/// Port of `ConflictResolution.tsx`'s local carousel-index state.
struct ConflictResolutionState {
    conflicts: Vec<vela_desktop_core::sync::ConflictItem>,
    index: usize,
}

#[derive(Clone, Copy)]
enum ConflictAction {
    KeepLocal,
    KeepServer,
    KeepBoth,
}

impl SettingsScreen {
    pub fn show_recovery(&mut self, cx: &mut Context<Self>) {
        self.category = SettingsCategory::Recovery;
        cx.notify();
    }

    pub fn new(app_state: Arc<AppState>, cx: &mut Context<Self>) -> Self {
        cx.observe_global::<crate::theme::ActiveTheme>(|this, cx| {
            // The frame's theme picker also saves settings. Keep the mounted
            // page in sync so later edits cannot overwrite that choice.
            if let Some(settings) = &mut this.settings {
                settings.theme = cx.global::<crate::theme::ActiveTheme>().0.to_setting();
            }
            cx.notify();
        })
        .detach();
        cx.spawn({
            let app_state = app_state.clone();
            async move |this, cx| {
                let result = cx
                    .background_spawn_guarded("load settings", {
                        let app_state = app_state.clone();
                        async move { get_settings(&app_state) }
                    })
                    .await
                    .unwrap_or_else(|| Err(tr(Key::ErrorLoadSettings).to_string()));
                this.update(cx, |this, cx| {
                    match result {
                        Ok(settings) => this.settings = Some(settings),
                        Err(e) => this.error = Some(crate::core_messages::localize(&e).into()),
                    }
                    cx.notify();
                })
                .ok();
            }
        })
        .detach();

        Self::load_sync_status(&app_state, cx);
        Self::load_recovery_status(&app_state, cx);

        // The extension connects only for the duration of a single request,
        // so the core remembers that it has been seen this session. Poll the
        // in-memory flag so the indicator turns green while Settings is open
        // (e.g. right after opening the popup), without a disk read.
        let extension_status_task = cx.spawn({
            let app_state = app_state.clone();
            async move |this, cx| loop {
                cx.background_executor().timer(Duration::from_secs(2)).await;
                let connected = app_state.is_extension_connected();
                let alive = this.update(cx, |this, cx| {
                    if let Some(settings) = this.settings.as_mut() {
                        if settings.extension_connected != connected {
                            settings.extension_connected = connected;
                            cx.notify();
                        }
                    }
                });
                if alive.is_err() {
                    break;
                }
            }
        });

        Self {
            app_state,
            settings: None,
            category: SettingsCategory::General,
            error: None,
            editing_server_url: false,
            server_url_state: cx.new(|cx| EditableTextState::new(StringStorage::default(), cx)),
            editing_shortcut: false,
            shortcut_state: cx.new(|cx| EditableTextState::new(StringStorage::default(), cx)),
            show_delete_modal: false,
            delete_confirm_state: cx.new(|cx| EditableTextState::new(StringStorage::default(), cx)),
            deleting: false,
            delete_error: None,
            rotating: false,
            rotate_status: None,
            syncing: false,
            sync_status: None,
            sync_error: None,
            conflict_modal: None,
            resolving: false,
            resolve_error: None,
            exporting: false,
            importing: false,
            export_import_status: None,
            passkey_message: None,
            passkey_busy: false,
            recovery_status: None,
            show_security_key_modal: false,
            security_key_pin_state: cx
                .new(|cx| EditableTextState::new(StringStorage::default(), cx)),
            registering_security_key: false,
            security_key_error: None,
            show_cloud_backup_modal: false,
            cloud_remotes: None,
            selected_cloud_remote: None,
            loading_cloud_remotes: false,
            uploading_cloud_backup: false,
            cloud_backup_error: None,
            show_trusted_contact_modal: false,
            trusted_contact_share: None,
            contact_key_state: cx.new(|cx| EditableTextState::new(StringStorage::default(), cx)),
            loading_trusted_contact: false,
            acknowledging_trusted_contact: false,
            trusted_contact_error: None,
            finalizing_recovery: false,
            show_archive_modal: false,
            archive_pending: None,
            archive_passphrase_state: cx
                .new(|cx| EditableTextState::new(StringStorage::default(), cx)),
            archive_confirm_state: cx
                .new(|cx| EditableTextState::new(StringStorage::default(), cx)),
            archive_busy: false,
            archive_error: None,
            _pulse_task: if crate::instrument::is_instrument(cx) {
                Task::ready(())
            } else {
                animation::spawn_pulse_ticker_when(cx, |this, _| {
                    this.settings.is_none() || this.syncing || this.rotating
                })
            },
            _extension_status_task: extension_status_task,
        }
    }

    fn load_recovery_status(app_state: &Arc<AppState>, cx: &mut Context<Self>) {
        let app_state = app_state.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn_guarded("load recovery status", async move {
                    vela_desktop_core::recovery::get_recovery_setup_status(&app_state)
                })
                .await
                .unwrap_or_else(|| Err("Loading recovery status failed unexpectedly".to_string()));
            this.update(cx, |this, cx| {
                if let Ok(status) = result {
                    this.recovery_status = Some(status);
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn open_security_key_modal(&mut self, cx: &mut Context<Self>) {
        self.security_key_pin_state
            .update(cx, |s, cx| s.emplace("", cx));
        self.security_key_error = None;
        self.show_security_key_modal = true;
        cx.notify();
    }

    fn close_security_key_modal(&mut self, cx: &mut Context<Self>) {
        self.show_security_key_modal = false;
        cx.notify();
    }

    fn register_security_key(&mut self, cx: &mut Context<Self>) {
        let pin = self.security_key_pin_state.read(cx).as_str().to_string();
        if pin.is_empty() {
            self.security_key_error = Some(tr(Key::EnterSecurityKeyPin).into());
            cx.notify();
            return;
        }

        self.registering_security_key = true;
        self.security_key_error = None;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            // Real network calls (registration challenge/finish, recovery
            // share upload) plus a blocking hardware ceremony inside — must
            // run via gpui_tokio's bridge onto the actual tokio runtime, not
            // `cx.background_spawn` (a separate thread pool that never
            // entered that runtime and panics on real reactor I/O).
            let result = crate::gpui_tokio::Tokio::spawn(cx, async move {
                vela_desktop_core::webauthn::register_security_key(&app_state, pin).await
            })
            .await;
            this.update(cx, |this, cx| {
                this.registering_security_key = false;
                match result {
                    Ok(Ok(())) => {
                        this.show_security_key_modal = false;
                        let app_state = this.app_state.clone();
                        Self::load_recovery_status(&app_state, cx);
                    }
                    Ok(Err(e)) => {
                        this.security_key_error = Some(crate::core_messages::localize(&e).into())
                    }
                    Err(e) => {
                        this.security_key_error =
                            Some(tf(Key::TaskFailed, &[("error", &e.to_string())]).into())
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn open_cloud_backup_modal(&mut self, cx: &mut Context<Self>) {
        self.cloud_backup_error = None;
        self.cloud_remotes = None;
        self.selected_cloud_remote = None;
        self.loading_cloud_remotes = true;
        self.show_cloud_backup_modal = true;
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn_guarded("list cloud backup remotes", async {
                    vela_desktop_core::recovery::list_cloud_backup_remotes().await
                })
                .await
                .unwrap_or_else(|| Err(tr(Key::ListingRemotesFailed).to_string()));
            this.update(cx, |this, cx| {
                this.loading_cloud_remotes = false;
                match result {
                    Ok(remotes) => {
                        let remotes: Vec<SharedString> =
                            remotes.into_iter().map(SharedString::from).collect();
                        this.selected_cloud_remote = remotes.first().cloned();
                        this.cloud_remotes = Some(remotes);
                    }
                    Err(e) => {
                        this.cloud_backup_error = Some(crate::core_messages::localize(&e).into())
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn close_cloud_backup_modal(&mut self, cx: &mut Context<Self>) {
        self.show_cloud_backup_modal = false;
        cx.notify();
    }

    fn upload_cloud_backup(&mut self, cx: &mut Context<Self>) {
        let Some(remote) = self.selected_cloud_remote.clone() else {
            return;
        };
        self.uploading_cloud_backup = true;
        self.cloud_backup_error = None;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            // `rclone` upload is blocking process I/O; `ensure_shares_split`
            // ahead of it touches the vault. Both belong off the reactor.
            let result = cx
                .background_spawn_guarded("upload cloud backup share", async move {
                    vela_desktop_core::recovery::setup_cloud_backup_recovery(
                        &app_state,
                        remote.to_string(),
                    )
                    .await
                })
                .await
                .unwrap_or_else(|| Err(tr(Key::UploadRecoveryShareFailed).to_string()));
            this.update(cx, |this, cx| {
                this.uploading_cloud_backup = false;
                match result {
                    Ok(()) => {
                        this.show_cloud_backup_modal = false;
                        crate::toast::show(
                            cx,
                            tr(Key::RecoveryShareUploadedToast),
                            crate::toast::ToastKind::Success,
                        );
                        let app_state = this.app_state.clone();
                        Self::load_recovery_status(&app_state, cx);
                    }
                    Err(e) => {
                        this.cloud_backup_error = Some(crate::core_messages::localize(&e).into())
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn open_trusted_contact_modal(&mut self, cx: &mut Context<Self>) {
        self.trusted_contact_error = None;
        self.trusted_contact_share = None;
        self.loading_trusted_contact = false;
        self.show_trusted_contact_modal = true;
        cx.notify();
    }

    /// Seal Share 3 into an authenticated envelope for the pasted contact
    /// public key (M18). The result is a self-describing handoff the contact's
    /// VELA app can open; nothing usable leaks if it is forwarded.
    fn seal_trusted_contact_envelope(&mut self, cx: &mut Context<Self>) {
        let contact_key = self.contact_key_state.read(cx).as_str().trim().to_string();
        if contact_key.is_empty() {
            self.trusted_contact_error = Some(tr(Key::PasteContactKeyFirst).into());
            cx.notify();
            return;
        }
        self.trusted_contact_error = None;
        self.loading_trusted_contact = true;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn_guarded("seal trusted contact envelope", async move {
                    vela_desktop_core::recovery::seal_trusted_contact_share(
                        &app_state,
                        &contact_key,
                    )
                    .await
                })
                .await
                .unwrap_or_else(|| Err(tr(Key::SealEnvelopeFailed).to_string()));
            this.update(cx, |this, cx| {
                this.loading_trusted_contact = false;
                match result {
                    Ok(handoff) => {
                        // Keep the handoff self-describing so the contact's
                        // app can verify what it opens.
                        this.trusted_contact_share = Some(
                            serde_json::to_string(&handoff)
                                .unwrap_or_else(|_| "{}".into())
                                .into(),
                        );
                    }
                    Err(e) => {
                        this.trusted_contact_error = Some(crate::core_messages::localize(&e).into())
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn close_trusted_contact_modal(&mut self, cx: &mut Context<Self>) {
        self.show_trusted_contact_modal = false;
        // Don't leave a recovery share in the view after the modal closes.
        self.trusted_contact_share = None;
        cx.notify();
    }

    fn copy_trusted_contact_share(&mut self, cx: &mut Context<Self>) {
        let Some(share) = self.trusted_contact_share.clone() else {
            return;
        };
        // Key material: copied as a secret so it stays out of clipboard history.
        crate::clipboard::copy(cx, tr(Key::RecoveryShareLabel), share.as_ref());
    }

    fn acknowledge_trusted_contact(&mut self, cx: &mut Context<Self>) {
        self.acknowledging_trusted_contact = true;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn_guarded("acknowledge trusted contact share", async move {
                    vela_desktop_core::recovery::acknowledge_trusted_contact_share(&app_state).await
                })
                .await
                .unwrap_or_else(|| Err(tr(Key::RecordHandoverFailed).to_string()));
            this.update(cx, |this, cx| {
                this.acknowledging_trusted_contact = false;
                // Best-effort bookkeeping — the share was shown either way.
                if let Err(e) = result {
                    tracing::warn!("Could not record trusted-contact handover: {e}");
                }
                this.show_trusted_contact_modal = false;
                this.trusted_contact_share = None;
                crate::toast::show(
                    cx,
                    tr(Key::TrustedContactDeliveredToast),
                    crate::toast::ToastKind::Success,
                );
                let app_state = this.app_state.clone();
                Self::load_recovery_status(&app_state, cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Drop the locally cached shares once the user says setup is done.
    ///
    /// Until this runs, all three shares sit in `recovery_setup.enc` on this
    /// device, which makes the 2-of-3 split decorative. The delivered flags
    /// survive; only the material goes.
    fn finalize_recovery(&mut self, cx: &mut Context<Self>) {
        self.finalizing_recovery = true;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn_guarded("finalize recovery setup", async move {
                    vela_desktop_core::recovery::finalize_recovery_setup(&app_state).await
                })
                .await
                .unwrap_or_else(|| Err(tr(Key::FinishRecoveryFailed).to_string()));
            this.update(cx, |this, cx| {
                this.finalizing_recovery = false;
                match result {
                    Ok(()) => {
                        crate::toast::show(
                            cx,
                            tr(Key::RecoverySetupFinished),
                            crate::toast::ToastKind::Success,
                        );
                        let app_state = this.app_state.clone();
                        Self::load_recovery_status(&app_state, cx);
                    }
                    Err(e) => tracing::warn!("Could not clear cached recovery shares: {e}"),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Real, but purely local — reads `sync_meta.json`'s mtime and decrypts
    /// the local conflicts store. No network I/O, so plain `background_spawn`
    /// is fine here (unlike `sync_now`, which must go through
    /// `crate::gpui_tokio::Tokio::spawn`).
    fn load_sync_status(app_state: &Arc<AppState>, cx: &mut Context<Self>) {
        let app_state = app_state.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn_guarded("load sync status", async move {
                    vela_desktop_core::sync::get_sync_status(&app_state).await
                })
                .await
                .unwrap_or_else(|| Err("Loading sync status failed unexpectedly".to_string()));
            this.update(cx, |this, cx| {
                if let Ok(status) = result {
                    this.sync_status = Some(status);
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn sync_now(&mut self, cx: &mut Context<Self>) {
        self.syncing = true;
        self.sync_error = None;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            // Real network I/O (chunk upload/download, server auth) — must
            // run via gpui_tokio's bridge onto the actual tokio runtime, not
            // `cx.background_spawn` (a separate thread pool that never
            // entered that runtime and panics on real reactor I/O).
            let result = crate::gpui_tokio::Tokio::spawn(cx, async move {
                vela_desktop_core::sync::trigger_sync(&app_state).await
            })
            .await;
            this.update(cx, |this, cx| {
                this.syncing = false;
                // Same toast text/type mapping as the original's `doSync`
                // (`App.tsx`): a reported `status.error` is an "info" toast
                // (not fatal, e.g. "server unreachable, will retry"),
                // conflicts are "error", a clean sync is "success".
                use crate::toast::{show, ToastKind};
                match result {
                    Ok(Ok(status)) => {
                        if let Some(err) = &status.error {
                            show(cx, err.clone(), ToastKind::Info);
                        } else if !status.conflicts.is_empty() {
                            show(
                                cx,
                                tf(
                                    Key::TrayConflicts,
                                    &[("count", &status.conflicts.len().to_string())],
                                ),
                                ToastKind::Error,
                            );
                        } else {
                            show(cx, tr(Key::TrayVaultSynced), ToastKind::Success);
                        }
                        this.sync_error = status.error.clone().map(Into::into);
                        this.sync_status = Some(status);
                    }
                    Ok(Err(e)) => {
                        show(
                            cx,
                            tf(
                                Key::TraySyncFailed,
                                &[("error", &crate::core_messages::localize(&e.to_string()))],
                            ),
                            ToastKind::Error,
                        );
                        this.sync_error = Some(crate::core_messages::localize(&e).into());
                    }
                    Err(e) => {
                        show(
                            cx,
                            tf(
                                Key::SyncFailedTask,
                                &[("error", &crate::core_messages::localize(&e.to_string()))],
                            ),
                            ToastKind::Error,
                        );
                        this.sync_error =
                            Some(tf(Key::TaskFailed, &[("error", &e.to_string())]).into());
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn open_conflict_modal(&mut self, cx: &mut Context<Self>) {
        if let Some(status) = &self.sync_status {
            if !status.conflicts.is_empty() {
                self.conflict_modal = Some(ConflictResolutionState {
                    conflicts: status.conflicts.clone(),
                    index: 0,
                });
                self.resolve_error = None;
                cx.notify();
            }
        }
    }

    fn close_conflict_modal(&mut self, cx: &mut Context<Self>) {
        self.conflict_modal = None;
        self.resolve_error = None;
        cx.notify();
    }

    /// Ports `ConflictResolution.tsx`'s three handlers. Each first writes the
    /// chosen `VaultItem` for real (`update_item`/`add_item`), then marks the
    /// conflict resolved server-side via `resolve_conflict` — same two-step
    /// sequence as the original, same order (write wins even if the second
    /// call fails; a stale "unresolved" marker is recoverable, a lost edit
    /// isn't).
    fn resolve_conflict_action(&mut self, action: ConflictAction, cx: &mut Context<Self>) {
        let Some(modal) = &self.conflict_modal else {
            return;
        };
        let Some(conflict) = modal.conflicts.get(modal.index).cloned() else {
            return;
        };

        self.resolving = true;
        self.resolve_error = None;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            let item_id = conflict.item_id.clone();
            let result: Result<(), String> = crate::gpui_tokio::Tokio::spawn(cx, async move {
                match action {
                    ConflictAction::KeepLocal => {
                        vela_desktop_core::commands::vault::update_item(
                            &app_state,
                            conflict.local_version.clone(),
                        )
                        .await?;
                        vela_desktop_core::sync::resolve_conflict(
                            &app_state,
                            conflict.item_id.clone(),
                            true,
                        )
                        .await
                    }
                    ConflictAction::KeepServer => {
                        vela_desktop_core::commands::vault::update_item(
                            &app_state,
                            conflict.server_version.clone(),
                        )
                        .await?;
                        vela_desktop_core::sync::resolve_conflict(
                            &app_state,
                            conflict.item_id.clone(),
                            false,
                        )
                        .await
                    }
                    ConflictAction::KeepBoth => {
                        let duplicated =
                            conflict.local_version.with_id(String::new()).with_name(tf(
                                Key::ConflictCopyName,
                                &[("name", conflict.local_version.name())],
                            ));
                        vela_desktop_core::commands::vault::add_item(&app_state, duplicated)
                            .await?;
                        vela_desktop_core::sync::resolve_conflict(
                            &app_state,
                            conflict.item_id.clone(),
                            true,
                        )
                        .await
                    }
                }
            })
            .await
            .map_err(|e| tf(Key::TaskFailed, &[("error", &e.to_string())]))
            .and_then(|r| r);

            this.update(cx, |this, cx| {
                this.resolving = false;
                match result {
                    Ok(()) => {
                        if let Some(modal) = &mut this.conflict_modal {
                            modal.conflicts.retain(|c| c.item_id != item_id);
                            if modal.conflicts.is_empty() {
                                this.conflict_modal = None;
                            } else if modal.index >= modal.conflicts.len() {
                                modal.index = modal.conflicts.len() - 1;
                            }
                        }
                        // Reflect the resolution in the "N unresolved
                        // conflicts" summary immediately, without waiting
                        // for the next sync.
                        if let Some(status) = &mut this.sync_status {
                            status.conflicts.retain(|c| c.item_id != item_id);
                        }
                    }
                    Err(e) => {
                        this.resolve_error = Some(
                            tf(
                                Key::FailedResolveConflict,
                                &[("error", &crate::core_messages::localize(&e.to_string()))],
                            )
                            .into(),
                        )
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// CSV export (the migration-out format) — same shape as the React
    /// handler: generate in the background, native save dialog, write.
    fn export_vault_csv(&mut self, cx: &mut Context<Self>) {
        self.exporting = true;
        self.export_import_status = None;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            let result: Result<Option<()>, String> = async {
                let csv = cx
                        .background_spawn_guarded("export vault csv", {
                            let app_state = app_state.clone();
                            async move {
                                vela_desktop_core::commands::vault::export_vault_csv(&app_state)
                            }
                        })
                        .await
                        .unwrap_or_else(|| Err(tr(Key::ExportFailedUnexpected).to_string()))?;

                let default_name = format!(
                    "vela-export-{}.csv",
                    chrono::Local::now().format("%Y-%m-%d")
                );
                let file = rfd::AsyncFileDialog::new()
                    .set_file_name(&default_name)
                    .add_filter("CSV", &["csv"])
                    .save_file()
                    .await;
                let Some(file) = file else { return Ok(None) };
                file.write(csv.as_bytes()).await.map_err(|e| {
                    tf(
                        Key::FailedWriteExport,
                        &[("error", &crate::core_messages::localize(&e.to_string()))],
                    )
                })?;
                Ok(Some(()))
            }
            .await;

            this.update(cx, |this, cx| {
                this.exporting = false;
                this.export_import_status = match result {
                    Ok(Some(())) => Some(tr(Key::CsvExported).into()),
                    Ok(None) => None, // user cancelled the save dialog
                    Err(e) => Some(
                        tf(
                            Key::ExportFailed,
                            &[("error", &crate::core_messages::localize(&e))],
                        )
                        .into(),
                    ),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Port of `SettingsScreen.tsx`'s export handler: `@tauri-apps/plugin-
    /// dialog`'s native save picker + `save_vault_export_file` become one
    /// native `rfd` save dialog (no separate renderer process, so no IPC
    /// round-trip needed to hand the path back).
    fn export_vault(&mut self, cx: &mut Context<Self>) {
        self.exporting = true;
        self.export_import_status = None;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            let result: Result<Option<()>, String> = async {
                let json = cx
                    .background_spawn_guarded("export vault", {
                        let app_state = app_state.clone();
                        async move {
                            vela_desktop_core::commands::vault::export_vault_bitwarden_json(
                                &app_state,
                            )
                        }
                    })
                    .await
                    .unwrap_or_else(|| Err(tr(Key::ExportFailedUnexpected).to_string()))?;

                let default_name = format!(
                    "vela-export-{}.json",
                    chrono::Local::now().format("%Y-%m-%d")
                );
                let file = rfd::AsyncFileDialog::new()
                    .set_file_name(&default_name)
                    .add_filter("JSON", &["json"])
                    .save_file()
                    .await;
                let Some(file) = file else { return Ok(None) };
                file.write(json.as_bytes()).await.map_err(|e| {
                    tf(
                        Key::FailedWriteExport,
                        &[("error", &crate::core_messages::localize(&e.to_string()))],
                    )
                })?;
                Ok(Some(()))
            }
            .await;

            this.update(cx, |this, cx| {
                this.exporting = false;
                this.export_import_status = match result {
                    Ok(Some(())) => Some(tr(Key::VaultExported).into()),
                    Ok(None) => None, // user cancelled the save dialog
                    Err(e) => Some(
                        tf(
                            Key::ExportFailed,
                            &[("error", &crate::core_messages::localize(&e))],
                        )
                        .into(),
                    ),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Port of `SettingsScreen.tsx`'s import handler: the browser `<input
    /// type="file">` + `FileReader` dance becomes one native `rfd` open
    /// dialog + a direct `std::fs::read`.
    fn import_vault(&mut self, cx: &mut Context<Self>) {
        self.importing = true;
        self.export_import_status = None;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            let result: Result<Option<vela_desktop_core::commands::vault::ImportResult>, String> =
                async {
                    let file = rfd::AsyncFileDialog::new()
                        .add_filter("Password exports", &["json", "csv", "1pif", "1pux", "vela"])
                        .pick_file()
                        .await;
                    let Some(file) = file else { return Ok(None) };
                    let data = file.read().await;

                    let imported = cx
                        .background_spawn_guarded("import vault", {
                            let app_state = app_state.clone();
                            async move {
                                vela_desktop_core::commands::vault::import_vault_bytes(
                                    &app_state, &data,
                                )
                            }
                        })
                        .await
                        .unwrap_or_else(|| Err(tr(Key::ImportFailedUnexpected).to_string()))?;
                    Ok(Some(imported))
                }
                .await;

            this.update(cx, |this, cx| {
                this.importing = false;
                this.export_import_status = match result {
                    Ok(Some(r)) => {
                        let mut status = if r.source.is_empty() {
                            tf(
                                Key::ImportedOfItems,
                                &[
                                    ("added", &r.added.to_string()),
                                    ("total", &r.total.to_string()),
                                ],
                            )
                        } else {
                            tf(
                                Key::SourceImportedOfItems,
                                &[
                                    ("source", &r.source),
                                    ("added", &r.added.to_string()),
                                    ("total", &r.total.to_string()),
                                ],
                            )
                        };
                        if r.duplicates > 0 {
                            status.push_str(&tf(
                                Key::AlreadyInVault,
                                &[("count", &r.duplicates.to_string())],
                            ));
                        }
                        if r.preserved > 0 {
                            status.push_str(&tf(
                                Key::WithFoldersTagsFields,
                                &[("count", &r.preserved.to_string())],
                            ));
                        }
                        if r.converted > 0 {
                            status.push_str(&tf(
                                Key::ConvertedToNotes,
                                &[("count", &r.converted.to_string())],
                            ));
                        }
                        if r.skipped > 0 {
                            status.push_str(&tf(
                                Key::ItemTypesSkipped,
                                &[("count", &r.skipped.to_string())],
                            ));
                        }
                        if !r.unsupported.is_empty() {
                            status.push_str(&tf(
                                Key::UnsupportedList,
                                &[(
                                    "list",
                                    &r.unsupported
                                        .iter()
                                        .map(|label| crate::core_messages::localize(label))
                                        .collect::<Vec<_>>()
                                        .join(", "),
                                )],
                            ));
                        }
                        Some(status.into())
                    }
                    Ok(None) => None, // user cancelled the open dialog
                    Err(e) => Some(
                        tf(
                            Key::ImportFailed,
                            &[("error", &crate::core_messages::localize(&e))],
                        )
                        .into(),
                    ),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    // ── Encrypted backup (.vela) ─────────────────────────────────────────────

    fn open_archive_export(&mut self, cx: &mut Context<Self>) {
        self.archive_pending = Some(ArchivePending::Export);
        self.show_archive_modal = true;
        self.archive_error = None;
        self.archive_passphrase_state
            .update(cx, |s, cx| s.emplace("", cx));
        self.archive_confirm_state
            .update(cx, |s, cx| s.emplace("", cx));
        cx.notify();
    }

    fn open_archive_import(&mut self, cx: &mut Context<Self>) {
        self.archive_error = None;
        cx.spawn(async move |this, cx| {
            // The dialog runs on the main thread; the read is quick.
            let picked = rfd::AsyncFileDialog::new()
                .add_filter("VELA encrypted backup", &["vela"])
                .pick_file()
                .await;
            let Some(file) = picked else { return };
            let data = file.read().await;
            let file_name = file.file_name();
            this.update(cx, |this, cx| {
                this.archive_pending = Some(ArchivePending::Import { data, file_name });
                this.show_archive_modal = true;
                this.archive_passphrase_state
                    .update(cx, |s, cx| s.emplace("", cx));
                this.archive_confirm_state
                    .update(cx, |s, cx| s.emplace("", cx));
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn close_archive_modal(&mut self, cx: &mut Context<Self>) {
        self.show_archive_modal = false;
        self.archive_pending = None;
        self.archive_error = None;
        // Don't leave a passphrase sitting in the input after the modal
        // closes.
        self.archive_passphrase_state
            .update(cx, |s, cx| s.emplace("", cx));
        self.archive_confirm_state
            .update(cx, |s, cx| s.emplace("", cx));
        cx.notify();
    }

    fn confirm_archive_modal(&mut self, cx: &mut Context<Self>) {
        if self.archive_busy {
            return;
        }
        let Some(pending) = self.archive_pending.take() else {
            return;
        };

        let passphrase = self.archive_passphrase_state.read(cx).as_str().to_string();
        let confirm = self.archive_confirm_state.read(cx).as_str().to_string();

        if matches!(pending, ArchivePending::Export) && passphrase.chars().count() < 8 {
            self.archive_pending = Some(pending);
            self.archive_error = Some(tr(Key::PassphraseMin8).into());
            cx.notify();
            return;
        }
        if passphrase != confirm {
            self.archive_pending = Some(pending);
            self.archive_error = Some(tr(Key::PassphrasesDoNotMatch).into());
            cx.notify();
            return;
        }

        self.archive_busy = true;
        self.archive_error = None;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            let result: Result<Option<String>, String> = async {
                match pending {
                    ArchivePending::Export => {
                        let blob = cx
                            .background_spawn_guarded("encrypt vault backup", {
                                let app_state = app_state.clone();
                                let passphrase = passphrase.clone();
                                async move {
                                    vela_desktop_core::commands::vault::export_vault_encrypted(
                                        &app_state,
                                        &passphrase,
                                    )
                                }
                            })
                            .await
                            .unwrap_or_else(|| Err(tr(Key::ExportFailedUnexpected).to_string()))?;

                        let default_name = format!(
                            "vela-backup-{}.vela",
                            chrono::Local::now().format("%Y-%m-%d")
                        );
                        let file = rfd::AsyncFileDialog::new()
                            .set_file_name(&default_name)
                            .add_filter("VELA encrypted backup", &["vela"])
                            .save_file()
                            .await;
                        let Some(file) = file else { return Ok(None) };
                        file.write(&blob).await.map_err(|e| {
                            tf(
                                Key::FailedWriteBackup,
                                &[("error", &crate::core_messages::localize(&e.to_string()))],
                            )
                        })?;
                        Ok(Some(tr(Key::EncryptedBackupSaved).to_string()))
                    }
                    ArchivePending::Import { data, file_name } => {
                        let result = cx
                            .background_spawn_guarded("restore vault backup", {
                                let app_state = app_state.clone();
                                let passphrase = passphrase.clone();
                                async move {
                                    vela_desktop_core::commands::vault::import_vela_archive(
                                        &app_state,
                                        &data,
                                        &passphrase,
                                    )
                                }
                            })
                            .await
                            .unwrap_or_else(|| Err(tr(Key::RestoreFailedUnexpected).to_string()))?;
                        let mut status = tf(
                            Key::RestoredOfItems,
                            &[
                                ("added", &result.added.to_string()),
                                ("total", &result.total.to_string()),
                            ],
                        );
                        if result.duplicates > 0 {
                            status.push_str(&tf(
                                Key::AlreadyPresent,
                                &[("count", &result.duplicates.to_string())],
                            ));
                        }
                        let _ = file_name;
                        Ok(Some(status))
                    }
                }
            }
            .await;

            this.update(cx, |this, cx| {
                this.archive_busy = false;
                this.show_archive_modal = false;
                this.archive_pending = None;
                this.archive_passphrase_state
                    .update(cx, |s, cx| s.emplace("", cx));
                this.archive_confirm_state
                    .update(cx, |s, cx| s.emplace("", cx));
                this.export_import_status = match result {
                    Ok(Some(status)) => Some(status.into()),
                    Ok(None) => Some(tr(Key::BackupCancelled).into()), // path dialog cancelled
                    Err(e) => Some(
                        tf(
                            Key::BackupFailed,
                            &[("error", &crate::core_messages::localize(&e))],
                        )
                        .into(),
                    ),
                };
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn save(&mut self, new_settings: Settings, cx: &mut Context<Self>) {
        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn_guarded("save settings", {
                    let app_state = app_state.clone();
                    let settings = new_settings.clone();
                    async move { update_settings(&app_state, settings) }
                })
                .await
                .unwrap_or_else(|| Err(tr(Key::SavingSettingsFailed).to_string()));
            this.update(cx, |this, cx| match result {
                Ok(()) => {
                    let theme_changed = this
                        .settings
                        .as_ref()
                        .map(|s| s.theme != new_settings.theme)
                        .unwrap_or(true);
                    let language_changed = this
                        .settings
                        .as_ref()
                        .map(|s| s.language != new_settings.language)
                        .unwrap_or(true);
                    this.settings = Some(new_settings.clone());
                    this.error = None;
                    // Keep the clipboard helper's cached delay in step with
                    // what was just persisted, so a changed
                    // "clear clipboard after" takes effect on the very next
                    // copy instead of only after a restart.
                    crate::clipboard::set_clear_seconds(cx, new_settings.clipboard_clear_seconds);
                    if theme_changed {
                        cx.emit(SettingsScreenEvent::ThemeChanged(ThemeId::from_setting(
                            &new_settings.theme,
                        )));
                    }
                    if language_changed {
                        cx.emit(SettingsScreenEvent::LanguageChanged(new_settings.language));
                    }
                    // Every settings change goes through this one function
                    // in the original too (`handleUpdateSettings`), which
                    // toasts "Settings saved" on every single successful
                    // save, not just from one dedicated Save button.
                    crate::toast::show(
                        cx,
                        tr(Key::SettingsSaved),
                        crate::toast::ToastKind::Success,
                    );
                    cx.notify();
                }
                Err(e) => {
                    crate::toast::show(
                        cx,
                        tf(
                            Key::FailedSaveSettings,
                            &[("error", &crate::core_messages::localize(&e.to_string()))],
                        ),
                        crate::toast::ToastKind::Error,
                    );
                    this.error = Some(crate::core_messages::localize(&e).into());
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    fn sign_out(&mut self, cx: &mut Context<Self>) {
        vela_desktop_core::commands::session::lock_session(&self.app_state);
        crate::toast::show(cx, tr(Key::SignedOut), crate::toast::ToastKind::Info);
        cx.emit(SettingsScreenEvent::SignedOut);
    }

    fn copy_user_id(&self, cx: &mut Context<Self>) {
        if let Some(settings) = &self.settings {
            crate::clipboard::copy(cx, tr(Key::UserIdClipboard), &settings.user_id);
        }
    }

    /// Rotate the account's Root Master Seed (vault re-keying). Long-running:
    /// downloads, re-encrypts and re-uploads every chunk, so the row reports
    /// progress as a busy state rather than pretending to be instant.
    fn rotate_keys(&mut self, cx: &mut Context<Self>) {
        self.rotating = true;
        self.rotate_status = None;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            // Network-bound rotation — must run on the real tokio runtime via
            // gpui_tokio's bridge (same reason as `delete_vault` above).
            let result = crate::gpui_tokio::Tokio::spawn(cx, async move {
                vela_desktop_core::commands::rekey::rotate_vault_keys(&app_state).await
            })
            .await;
            this.update(cx, |this, cx| {
                this.rotating = false;
                match result {
                    Ok(Ok(summary)) => {
                        let mut message = tf(
                            Key::VaultRekeyed,
                            &[
                                ("from", &summary.from_epoch.to_string()),
                                ("to", &summary.to_epoch.to_string()),
                                ("chunks", &summary.chunks_rekeyed.to_string()),
                                ("devices", &summary.devices_sealed.to_string()),
                            ],
                        );
                        if summary.recovery_setup_required {
                            message.push_str(tr(Key::RecoveryRetiredSuffix));
                        }
                        this.rotate_status = Some(message.into());
                        if summary.recovery_setup_required {
                            let app_state = this.app_state.clone();
                            Self::load_recovery_status(&app_state, cx);
                        }
                    }
                    Ok(Err(e)) => {
                        this.rotate_status = Some(
                            tf(
                                Key::RotationFailed,
                                &[("error", &crate::core_messages::localize(&e.to_string()))],
                            )
                            .into(),
                        )
                    }
                    Err(e) => {
                        this.rotate_status =
                            Some(tf(Key::TaskFailed, &[("error", &e.to_string())]).into())
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn delete_vault(&mut self, cx: &mut Context<Self>) {
        self.deleting = true;
        self.delete_error = None;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            // `reset_vault` may perform a real server auth challenge (when
            // unlocked with a server configured, which is always true here
            // since Settings is only reachable post-unlock) — must run via
            // gpui_tokio's bridge onto the actual tokio runtime, not
            // `cx.background_spawn` (a separate thread pool that never
            // entered that runtime and panics on real reactor I/O).
            let result = crate::gpui_tokio::Tokio::spawn(cx, async move {
                vela_desktop_core::commands::session::reset_vault(
                    &app_state,
                    Some("DELETE".to_string()),
                    None,
                )
                .await
            })
            .await;
            this.update(cx, |this, cx| {
                this.deleting = false;
                match result {
                    Ok(Ok(())) => {
                        this.show_delete_modal = false;
                        cx.emit(SettingsScreenEvent::VaultDeleted);
                    }
                    Ok(Err(e)) => {
                        this.delete_error = Some(
                            tf(
                                Key::FailedDeleteVault,
                                &[("error", &crate::core_messages::localize(&e.to_string()))],
                            )
                            .into(),
                        )
                    }
                    Err(e) => {
                        this.delete_error =
                            Some(tf(Key::TaskFailed, &[("error", &e.to_string())]).into())
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }
}

impl Render for SettingsScreen {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = crate::theme::current_palette(cx);

        let Some(settings) = self.settings.clone() else {
            return div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(palette.surface)
                .child(
                    icon("progress_activity", px(36.), palette.primary)
                        .opacity(animation::pulse_alpha(1.0)),
                )
                .into_any_element();
        };

        if crate::instrument::is_instrument(cx) {
            return self.render_instrument(&settings, window, cx);
        }
        let category = self.category;
        let tab_columns =
            if crate::layout::content_width(window.viewport_size().width.into()) >= 720. {
                6
            } else {
                3
            };
        let content = match category {
            SettingsCategory::General => div()
                .child(appearance_section(&palette, &settings, window, cx))
                .child(extension_section(&palette, &settings, window, cx))
                .child(passkey_section(&palette, self, window, cx)),
            SettingsCategory::Security => {
                div().child(security_section(&palette, &settings, self, window, cx))
            }
            SettingsCategory::Recovery => div().child(recovery_section(&palette, self, window, cx)),
            SettingsCategory::Sync => {
                div().child(sync_section(&palette, &settings, self, window, cx))
            }
            SettingsCategory::Data => {
                div().child(import_export_section(&palette, self, window, cx))
            }
            SettingsCategory::Account => {
                div().child(account_section(&palette, &settings, window, cx))
            }
        };
        let page = {
            div()
                .relative()
                .size_full()
                .min_w_0()
                .min_h_0()
                .flex()
                .flex_col()
                .bg(palette.surface)
                .font_family(fonts::BODY)
                .child(
                    div()
                        .w_full()
                        .flex_shrink_0()
                        .p_4()
                        .border_b_1()
                        .border_color(palette.outline_variant)
                        .child(
                            div()
                                .font_family(fonts::HEADLINE)
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_2xl()
                                .text_color(palette.on_surface)
                                .mb_3()
                                .child(tr(Key::NavSettings)),
                        )
                        .child(
                            div()
                                .w_full()
                                .max_w(px(800.))
                                .flex()
                                .flex_col()
                                .gap_2()
                                .children(SettingsCategory::ALL.chunks(tab_columns).map(|row| {
                                    div().w_full().flex().gap_2().children(row.iter().map(
                                        |&item| {
                                            let focus = window
                                                .use_keyed_state(
                                                    ("settings-tab-focus", item as usize),
                                                    cx,
                                                    |_, cx| cx.focus_handle().tab_stop(true),
                                                )
                                                .read(cx)
                                                .clone();
                                            div()
                                                .track_focus(&focus)
                                                .border_1()
                                                .border_color(if item == category {
                                                    palette.primary
                                                } else {
                                                    palette.surface_container
                                                })
                                                .focus(|el| el.border_color(palette.primary))
                                                .on_key_down(cx.listener(
                                                    move |this, event: &gpui::KeyDownEvent, _, cx| {
                                                        if matches!(
                                                            event.keystroke.key.as_str(),
                                                            "enter" | "space"
                                                        ) {
                                                            this.category = item;
                                                            cx.stop_propagation();
                                                            cx.notify();
                                                        }
                                                    },
                                                ))
                                                .id(item.label())
                                                .debug_selector(move || item.label().into())
                                                .flex_1()
                                                .min_w_0()
                                                .h(px(36.))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .rounded_lg()
                                                .text_sm()
                                                .font_weight(gpui::FontWeight::MEDIUM)
                                                .bg(if item == category {
                                                    palette.primary
                                                } else {
                                                    palette.surface_container
                                                })
                                                .text_color(if item == category {
                                                    palette.on_primary
                                                } else {
                                                    palette.on_surface_variant
                                                })
                                                .cursor_pointer()
                                                .child(item.display())
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(move |this, _, _, cx| {
                                                        this.category = item;
                                                        cx.notify();
                                                    }),
                                                )
                                        },
                                    ))
                                })),
                        ),
                )
                .child(
                    div()
                        .id(("settings-scroll", category as usize))
                        .debug_selector(|| "settings-scroll".into())
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .overflow_x_hidden()
                        .overflow_y_scroll()
                        .p_4()
                        .child(
                            content
                                .debug_selector(|| "settings-content".into())
                                .w_full()
                                .max_w(px(800.))
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap_6(),
                        )
                        .when_some(self.error.clone(), |el, error| {
                            el.child(div().text_sm().text_color(palette.error).child(error))
                        }),
                )
        };
        page.when(self.show_delete_modal, |el| {
            el.child(delete_modal(&palette, self, window, cx))
        })
        .when(self.conflict_modal.is_some(), |el| {
            el.child(conflict_resolution_modal(&palette, self, window, cx))
        })
        .when(self.show_security_key_modal, |el| {
            el.child(security_key_modal(&palette, self, window, cx))
        })
        .when(self.show_cloud_backup_modal, |el| {
            el.child(cloud_backup_modal(&palette, self, window, cx))
        })
        .when(self.show_trusted_contact_modal, |el| {
            el.child(trusted_contact_modal(&palette, self, window, cx))
        })
        .when(self.show_archive_modal, |el| {
            el.child(archive_passphrase_modal(&palette, self, window, cx))
        })
        .into_any_element()
    }
}

fn section_label(palette: &Palette, label: &'static str, cx: &gpui::App) -> gpui::AnyElement {
    if crate::instrument::is_instrument(cx) {
        crate::instrument::mono(label, crate::instrument::tokens(cx).muted)
            .mb(px(12.))
            .into_any_element()
    } else {
        crate::ui::section_heading(label, palette)
            .mb_3()
            .into_any_element()
    }
}

fn card(palette: &Palette, cx: &gpui::App) -> gpui::Div {
    if crate::instrument::is_instrument(cx) {
        return crate::instrument::tile(&crate::instrument::tokens(cx))
            .w_full()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .items_stretch()
            .gap(px(20.));
    }
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .bg(palette.surface_container)
        .rounded_xl()
        .p_4()
        .flex()
        .flex_col()
        .items_stretch()
        .gap_6()
}

fn field_label(palette: &Palette, title: &'static str, subtitle: &'static str) -> impl IntoElement {
    div()
        .flex_1()
        .min_w_0()
        .gap_1()
        .flex()
        .flex_col()
        .child(
            div()
                .font_family(fonts::BODY)
                .font_weight(gpui::FontWeight::MEDIUM)
                .text_color(palette.on_surface)
                .child(title),
        )
        // An empty subtitle still rendered a blank (but height-occupying)
        // second line, making the whole label taller than just the title —
        // which threw off vertical centering for anything placed next to it
        // (e.g. the Browser Extension status dot). Skip the row entirely
        // when there's no subtitle instead of rendering it blank.
        .when(!subtitle.is_empty(), |el| {
            el.child(
                div()
                    .text_sm()
                    .text_color(palette.on_surface_variant)
                    .child(subtitle),
            )
        })
}

fn switch(palette: &Palette, checked: bool) -> impl IntoElement {
    div()
        .flex_shrink_0()
        .w(px(48.))
        .h(px(28.))
        .rounded_full()
        .bg(if checked {
            palette.primary
        } else {
            palette.surface_container_highest
        })
        .flex()
        .items_center()
        .px(px(2.))
        .when(checked, |el| el.justify_end())
        .when(!checked, |el| el.justify_start())
        .child(
            div()
                .w(px(20.))
                .h(px(20.))
                .rounded_full()
                .bg(gpui::rgb(0xffffff)),
        )
}

fn action_button(
    palette: &Palette,
    id: &'static str,
    label: &'static str,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> gpui::Stateful<gpui::Div> {
    let hover_t = crate::animation::hover_transition(id, window, cx);
    let t = *hover_t.evaluate(window, cx);
    let bg =
        crate::animation::lerp_hsla(palette.surface_container_highest, palette.surface_bright, t);
    div()
        .id(id)
        .debug_selector(move || id.into())
        .flex_shrink_0()
        .min_h(px(40.))
        .flex()
        .items_center()
        .justify_center()
        .px_4()
        .py_2()
        .rounded_lg()
        .bg(bg)
        .text_color(palette.on_surface)
        .cursor_pointer()
        .on_hover(move |is_hovered, _, cx| {
            hover_t.update(cx, |v, cx| {
                *v = *is_hovered as u8 as f32;
                cx.notify();
            });
        })
        .child(label)
}

fn appearance_section(
    palette: &Palette,
    settings: &Settings,
    window: &Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let current = ThemeId::from_setting(&settings.theme);
    let columns = if crate::layout::compact(window.viewport_size().width.into()) {
        1
    } else {
        2
    };
    // A manual 2-column grid (two explicit rows) rather than `flex_wrap` —
    // gpui's flex-wrap container didn't reserve height for the wrapped
    // second row, so it overlapped the section below it. Fixed row-based
    // layout sidesteps that entirely.
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .child(section_label(palette, tr(Key::Appearance), cx))
        .child(
            card(palette, cx)
                .child(field_label(
                    palette,
                    tr(Key::ThemeMenuTitle),
                    tr(Key::AppearanceHint),
                ))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .children(ThemeId::ALL.chunks(columns).map(|row| {
                            div().flex().gap_3().children(row.iter().map(|&theme_id| {
                                theme_card(palette, settings, theme_id, current, cx)
                            }))
                        })),
                )
                .child(
                    setting_row(window)
                        .mt_4()
                        .child(field_label(
                            palette,
                            tr(Key::LanguageTitle),
                            tr(Key::LanguageHint),
                        ))
                        .child(pill_options(
                            palette,
                            LANGUAGE_OPTIONS,
                            language_code(settings.language),
                            |this, value, cx| {
                                if let Some(settings) = this.settings.clone() {
                                    let mut updated = settings;
                                    updated.language = language_from_code(value);
                                    this.save(updated, cx);
                                }
                            },
                            cx,
                        )),
                ),
        )
}

fn theme_card(
    palette: &Palette,
    settings: &Settings,
    theme_id: ThemeId,
    current: ThemeId,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let selected = theme_id == current;
    let swatch_palette = theme_id.palette();
    let mut new_settings = settings.clone();
    new_settings.theme = theme_id.to_setting();
    div()
        .id(theme_id.label())
        .flex_1()
        .p_3()
        .rounded_xl()
        .cursor_pointer()
        .bg(if selected {
            gpui::Hsla {
                a: 0.05,
                ..palette.primary
            }
        } else {
            palette.surface_container_low
        })
        .border_1()
        .border_color(if selected {
            palette.primary
        } else {
            gpui::Hsla {
                a: 0.2,
                ..palette.outline_variant
            }
        })
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .gap(px(6.))
                        .child(swatch(swatch_palette.surface))
                        .child(swatch(swatch_palette.surface_container))
                        .child(swatch(swatch_palette.primary))
                        .child(swatch(swatch_palette.accent_violet)),
                )
                .when(selected, |el| {
                    el.child(icon("check_circle", px(18.), palette.primary))
                }),
        )
        .child(
            div()
                .font_family(fonts::BODY)
                .text_sm()
                .font_weight(gpui::FontWeight::MEDIUM)
                .text_color(palette.on_surface)
                .child(theme_id.label()),
        )
        .child(
            div()
                .text_xs()
                .text_color(palette.on_surface_variant)
                .child(theme_id.description()),
        )
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, _, cx| {
                this.save(new_settings.clone(), cx);
            }),
        )
}

fn swatch(color: gpui::Hsla) -> impl IntoElement {
    div().w(px(18.)).h(px(18.)).rounded_md().bg(color)
}

const AUTO_LOCK_OPTIONS: &[(u32, Key)] = &[
    (1, Key::OneMinute),
    (5, Key::FiveMinutes),
    (15, Key::FifteenMinutes),
    (30, Key::ThirtyMinutes),
    (60, Key::OneHour),
];
const CLIPBOARD_OPTIONS: &[(u32, Key)] = &[
    (15, Key::FifteenSeconds),
    (30, Key::ThirtySeconds),
    (60, Key::OneMinute),
    (120, Key::TwoMinutes),
];
const SYNC_INTERVAL_OPTIONS: &[(u32, Key)] = &[
    (1, Key::OneMinute),
    (5, Key::FiveMinutes),
    (15, Key::FifteenMinutes),
    (30, Key::ThirtyMinutes),
];

/// Pill values for the "Language" setting.
pub(crate) const LANGUAGE_OPTIONS: &[(u32, Key)] = &[
    (0, Key::LanguageSystem),
    (1, Key::LanguageEnglish),
    (2, Key::LanguageFrench),
];

pub(crate) fn language_code(language: vela_desktop_core::settings::Language) -> u32 {
    use vela_desktop_core::settings::Language;
    match language {
        Language::System => 0,
        Language::En => 1,
        Language::Fr => 2,
    }
}

pub(crate) fn language_from_code(code: u32) -> vela_desktop_core::settings::Language {
    use vela_desktop_core::settings::Language;
    match code {
        1 => Language::En,
        2 => Language::Fr,
        _ => Language::System,
    }
}

fn pill_options(
    palette: &Palette,
    options: &'static [(u32, Key)],
    current: u32,
    on_pick: impl Fn(&mut SettingsScreen, u32, &mut Context<SettingsScreen>) + Copy + 'static,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    div()
        .min_w_0()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap_2()
        .children(options.chunks(3).map(|row| {
            div()
                .flex()
                .gap_2()
                .children(row.iter().map(|&(value, label)| {
                    let selected = value == current;
                    div()
                        .id(SharedString::from(format!("pill-{value}")))
                        .w(px(68.))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .justify_center()
                        .px_2()
                        .py_2()
                        .rounded_lg()
                        .text_sm()
                        .cursor_pointer()
                        .bg(if selected {
                            palette.primary
                        } else {
                            palette.surface_container_highest
                        })
                        .text_color(if selected {
                            palette.on_primary
                        } else {
                            palette.on_surface
                        })
                        .child(tr(label))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                on_pick(this, value, cx);
                            }),
                        )
                }))
        }))
}

/// Wide rows share a right edge; narrow rows put controls below their labels.
fn setting_row(window: &Window) -> gpui::Div {
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .flex()
        .gap_3()
        .when(
            crate::layout::content_width(window.viewport_size().width.into()) < 720.,
            |el| el.flex_col(),
        )
        .when(
            crate::layout::content_width(window.viewport_size().width.into()) >= 720.,
            |el| el.items_center().justify_between(),
        )
}

fn security_section(
    palette: &Palette,
    settings: &Settings,
    screen: &SettingsScreen,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let auto_lock = settings.auto_lock_minutes;
    let clipboard = settings.clipboard_clear_seconds;
    let require_biometric = settings.require_biometric_on_reveal;
    let editing_shortcut = screen.editing_shortcut;
    let shortcut = settings.quick_search_shortcut.clone();

    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .child(section_label(palette, tr(Key::SettingsSecurity), cx))
        .child(
            card(palette, cx)
                .child(
                    setting_row(window)
                        .child(field_label(
                            palette,
                            tr(Key::AutoLockAfterIdle),
                            tr(Key::AutoLockAfterIdleHint),
                        ))
                        .child(pill_options(
                            palette,
                            AUTO_LOCK_OPTIONS,
                            auto_lock,
                            |this, value, cx| {
                                if let Some(settings) = this.settings.clone() {
                                    let mut updated = settings;
                                    updated.auto_lock_minutes = value;
                                    this.save(updated, cx);
                                }
                            },
                            cx,
                        )),
                )
                .child(
                    setting_row(window)
                        .child(field_label(
                            palette,
                            tr(Key::ClearClipboard),
                            tr(Key::ClearClipboardHint),
                        ))
                        .child(pill_options(
                            palette,
                            CLIPBOARD_OPTIONS,
                            clipboard,
                            |this, value, cx| {
                                if let Some(settings) = this.settings.clone() {
                                    let mut updated = settings;
                                    updated.clipboard_clear_seconds = value;
                                    this.save(updated, cx);
                                }
                            },
                            cx,
                        )),
                )
                .child(
                    div()
                        .id("toggle-require-biometric")
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .cursor_pointer()
                        .child(field_label(
                            palette,
                            tr(Key::RequireBiometricsOnReveal),
                            tr(Key::RequireBiometricsOnRevealHint),
                        ))
                        .child(switch(palette, require_biometric))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                if let Some(settings) = this.settings.clone() {
                                    let mut updated = settings;
                                    updated.require_biometric_on_reveal =
                                        !updated.require_biometric_on_reveal;
                                    this.save(updated, cx);
                                }
                            }),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            setting_row(window)
                                .child(field_label(
                                    palette,
                                    tr(Key::QuickSearchShortcut),
                                    tr(Key::QuickSearchShortcutHint),
                                ))
                                .when(!editing_shortcut, |el| {
                                    el.child(
                                        action_button(
                                            palette,
                                            "edit-shortcut",
                                            tr(Key::ChangeAction),
                                            window,
                                            cx,
                                        )
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, _, cx| {
                                                this.shortcut_state.update(cx, |state, cx| {
                                                    state.emplace(&shortcut, cx)
                                                });
                                                this.editing_shortcut = true;
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                }),
                        )
                        .child(if editing_shortcut {
                            div()
                                .flex()
                                .gap_2()
                                // Enter saves the edited shortcut, same as the
                                // Save button beside it.
                                .on_key_down(crate::keyboard::submit_on_enter(
                                    cx,
                                    |this, _window, cx| {
                                        let draft = this
                                            .shortcut_state
                                            .read(cx)
                                            .as_str()
                                            .trim()
                                            .to_string();
                                        if let Some(settings) = this.settings.clone() {
                                            let mut updated = settings;
                                            updated.quick_search_shortcut = draft;
                                            this.save(updated, cx);
                                        }
                                        this.editing_shortcut = false;
                                        cx.notify();
                                    },
                                ))
                                .child(
                                    text_input("shortcut-input")
                                        .state(screen.shortcut_state.downgrade())
                                        .placeholder("Ctrl+Alt+V")
                                        .caret_blink_interval_500ms()
                                        .font_family(fonts::MONO)
                                        .bg(palette.surface_container_highest)
                                        .text_color(palette.on_surface)
                                        .rounded_lg()
                                        .p_3()
                                        .flex_1()
                                        .min_w_0()
                                        .min_h_auto()
                                        .whitespace_nowrap()
                                        .overflow_x_scroll(),
                                )
                                .child(
                                    action_button(
                                        palette,
                                        "save-shortcut",
                                        tr(Key::Save),
                                        window,
                                        cx,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            let draft = this
                                                .shortcut_state
                                                .read(cx)
                                                .as_str()
                                                .trim()
                                                .to_string();
                                            if let Some(settings) = this.settings.clone() {
                                                let mut updated = settings;
                                                updated.quick_search_shortcut = draft;
                                                this.save(updated, cx);
                                            }
                                            this.editing_shortcut = false;
                                            cx.notify();
                                        }),
                                    ),
                                )
                                .child(
                                    action_button(
                                        palette,
                                        "cancel-shortcut",
                                        tr(Key::Cancel),
                                        window,
                                        cx,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.editing_shortcut = false;
                                            cx.notify();
                                        }),
                                    ),
                                )
                                .into_any_element()
                        } else {
                            div()
                                .font_family(fonts::MONO)
                                .text_sm()
                                .text_color(palette.on_surface_variant)
                                .child(settings.quick_search_shortcut.clone())
                                .into_any_element()
                        }),
                )
                // Vault re-keying: rotate the Root Master Seed so every
                // long-lived key derived from it — chunk keys an RW web
                // session held, old recovery shares, anything leaked — stops
                // working (docs/VAULT_REKEYING_DESIGN.md).
                .child(
                    setting_row(window)
                        .child(field_label(
                            palette,
                            tr(Key::RotateVaultKeys),
                            tr(Key::RotateVaultKeysHintClassic),
                        ))
                        .child(
                            action_button(
                                palette,
                                "rotate-keys",
                                if screen.rotating {
                                    tr(Key::Rotating)
                                } else {
                                    tr(Key::Rotate)
                                },
                                window,
                                cx,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    if !this.rotating {
                                        this.rotate_keys(cx);
                                    }
                                }),
                            ),
                        ),
                )
                .when_some(screen.rotate_status.clone(), |el, status| {
                    el.child(
                        div()
                            .text_xs()
                            .font_family(fonts::MONO)
                            .text_color(palette.on_surface_variant)
                            .child(status),
                    )
                }),
        )
}

/// Port of `RecoverySettings.tsx`'s method list. All three methods are real:
/// cloud backup (rclone remote picker), security key (native CTAP2 ceremony,
/// see `vela_desktop_core::webauthn`) and trusted contact (Share 3, shown for
/// the user to deliver out of band). "Finish setup" drops the locally cached
/// shares — while they are all still here, the 2-of-3 split protects nothing.
fn recovery_section(
    palette: &Palette,
    screen: &SettingsScreen,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let status = screen.recovery_status.clone();
    let cloud_backup_done = status
        .as_ref()
        .map(|s| s.cloud_backup_delivered)
        .unwrap_or(false);
    let security_key_done = status
        .as_ref()
        .map(|s| s.security_key_delivered)
        .unwrap_or(false);
    let trusted_contact_done = status
        .as_ref()
        .map(|s| s.trusted_contact_acknowledged)
        .unwrap_or(false);
    let completed_count = [cloud_backup_done, security_key_done, trusted_contact_done]
        .iter()
        .filter(|d| **d)
        .count();
    let setup_in_progress = status
        .as_ref()
        .map(|s| s.setup_in_progress)
        .unwrap_or(false);
    let finalizing = screen.finalizing_recovery;

    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .child(section_label(palette, tr(Key::SettingsRecovery), cx))
        .child(
            card(palette, cx)
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(icon(
                            if completed_count >= 2 {
                                "verified_user"
                            } else {
                                "gpp_maybe"
                            },
                            px(22.),
                            if completed_count >= 2 {
                                palette.primary
                            } else {
                                gpui::rgb(0xf59e0b).into()
                            },
                        ))
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .font_family(fonts::BODY)
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(palette.on_surface)
                                        .child(if completed_count >= 2 {
                                            tr(Key::RecoveryConfigured)
                                        } else {
                                            tr(Key::RecoveryNotConfigured)
                                        }),
                                )
                                .child(
                                    div()
                                        .text_sm()
                                        .text_color(palette.on_surface_variant)
                                        .child(if completed_count >= 2 {
                                            tf(
                                                Key::RecoveryMethodsActive,
                                                &[("count", &completed_count.to_string())],
                                            )
                                        } else {
                                            tr(Key::RecoverySetUpAtLeast2).to_string()
                                        }),
                                ),
                        ),
                )
                .child({
                    let mut row = recovery_method_row(
                        palette,
                        "cloud_upload",
                        tr(Key::CloudBackup),
                        cloud_backup_done,
                        tr(Key::CloudBackupRowSubtitle),
                        "",
                    )
                    .into_any_element();
                    if !cloud_backup_done {
                        row = setting_row(window)
                            .child(row)
                            .child(
                                div().flex().justify_end().child(
                                    action_button(
                                        palette,
                                        "enable-cloud-backup",
                                        tr(Key::Enable),
                                        window,
                                        cx,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.open_cloud_backup_modal(cx)
                                        }),
                                    ),
                                ),
                            )
                            .into_any_element();
                    }
                    row
                })
                .child({
                    let mut row = recovery_method_row(
                        palette,
                        "key",
                        tr(Key::SecurityKeyRow),
                        security_key_done,
                        tr(Key::RegisterPasskeyToGate),
                        "",
                    )
                    .into_any_element();
                    if !security_key_done {
                        row = setting_row(window)
                            .child(row)
                            .child(
                                div().flex().justify_end().child(
                                    action_button(
                                        palette,
                                        "enable-security-key",
                                        tr(Key::Enable),
                                        window,
                                        cx,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.open_security_key_modal(cx)
                                        }),
                                    ),
                                ),
                            )
                            .into_any_element();
                    }
                    row
                })
                .child({
                    let mut row = recovery_method_row(
                        palette,
                        "person_add",
                        tr(Key::TrustedContact),
                        trusted_contact_done,
                        tr(Key::GiveShareToTrusted),
                        "",
                    )
                    .into_any_element();
                    if !trusted_contact_done {
                        row = setting_row(window)
                            .child(row)
                            .child(
                                div().flex().justify_end().child(
                                    action_button(
                                        palette,
                                        "enable-trusted-contact",
                                        tr(Key::Enable),
                                        window,
                                        cx,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.open_trusted_contact_modal(cx)
                                        }),
                                    ),
                                ),
                            )
                            .into_any_element();
                    }
                    row
                })
                // Setup stays "in progress" while the split shares are still
                // cached locally. Finishing is what removes them, so it is an
                // explicit action rather than a side effect of navigating away.
                .when(setup_in_progress, |el| {
                    el.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(palette.on_surface_variant)
                                    .child(tr(Key::RecoverySharesCached)),
                            )
                            .child(
                                div().flex().justify_end().child(
                                    action_button(
                                        palette,
                                        "finish-recovery-setup",
                                        if finalizing {
                                            tr(Key::Finishing)
                                        } else {
                                            tr(Key::FinishSetup)
                                        },
                                        window,
                                        cx,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            if !this.finalizing_recovery {
                                                this.finalize_recovery(cx);
                                            }
                                        }),
                                    ),
                                ),
                            ),
                    )
                }),
        )
}

fn recovery_method_row(
    palette: &Palette,
    icon_name: &'static str,
    title: &'static str,
    done: bool,
    todo_label: &'static str,
    not_ported_note: &'static str,
) -> impl IntoElement {
    div()
        .min_w_0()
        .flex_1()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(icon(
                    if done { "check_circle" } else { icon_name },
                    px(18.),
                    if done {
                        palette.primary
                    } else {
                        palette.on_surface_variant
                    },
                ))
                .child(
                    div()
                        .min_w_0()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .font_family(fonts::BODY)
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .text_color(palette.on_surface)
                                .child(title),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(palette.on_surface_variant)
                                .child(if done {
                                    tr(Key::Delivered).to_string()
                                } else {
                                    todo_label.to_string()
                                }),
                        ),
                ),
        )
        .when(!done && !not_ported_note.is_empty(), |el| {
            el.child(
                div()
                    .pl(px(30.))
                    .text_xs()
                    .text_color(palette.outline)
                    .child(not_ported_note),
            )
        })
}

fn security_key_modal(
    palette: &Palette,
    screen: &SettingsScreen,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let registering = screen.registering_security_key;

    let cancel_hover = animation::hover_transition("security-key-cancel", window, cx);
    let cancel_t = *cancel_hover.evaluate(window, cx);
    let cancel_bg = animation::lerp_hsla(
        palette.surface_container_highest,
        palette.surface_bright,
        cancel_t,
    );

    let confirm_hover = animation::hover_transition("security-key-confirm", window, cx);
    let confirm_t = *confirm_hover.evaluate(window, cx);
    let confirm_bg = animation::lerp_hsla(
        palette.primary,
        gpui::Hsla {
            a: 0.9,
            ..palette.primary
        },
        confirm_t,
    );

    div()
        .id("security-key-modal-backdrop")
        .absolute()
        .inset_0()
        .occlude()
        .bg(gpui::Hsla {
            a: 0.6,
            h: 0.,
            s: 0.,
            l: 0.,
        })
        .flex()
        .items_center()
        .justify_center()
        .p_4()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| this.close_security_key_modal(cx)),
        )
        .child(
            div()
                .id("security-key-modal-body")
                .map(|el| crate::keyboard::trap_tab(el, "security-key-modal-trap", window, cx))
                .w(px(420.))
                .p_8()
                .rounded_2xl()
                .bg(palette.surface_container)
                .border_1()
                .border_color(gpui::Hsla {
                    a: 0.2,
                    ..palette.outline_variant
                })
                .flex()
                .flex_col()
                .gap_4()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_key_down(crate::keyboard::submit_on_enter(cx, |this, _window, cx| {
                    if !this.registering_security_key {
                        this.register_security_key(cx);
                    }
                }))
                .child(
                    div()
                        .font_family(fonts::HEADLINE)
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_xl()
                        .text_color(palette.on_surface)
                        .child(tr(Key::EnableSecurityKeyTitle)),
                )
                .child(
                    div()
                        .text_sm()
                        .text_color(palette.on_surface_variant)
                        .child(tr(Key::EnableSecurityKeyIntro)),
                )
                .child(
                    fonts::tracked_text(tr(Key::SecurityKeyPinUpper), px(10.), 0.15)
                        .text_xs()
                        .text_color(palette.outline),
                )
                .child(
                    text_input("security-key-pin-input")
                        .state(screen.security_key_pin_state.downgrade())
                        .placeholder(tr(Key::PinPlaceholder))
                        .caret_blink_interval_500ms()
                        .mask_char(Some('*'))
                        .font_family(fonts::MONO)
                        .bg(palette.surface_container_highest)
                        .text_color(palette.on_surface)
                        .caret_color(palette.on_surface)
                        .rounded_lg()
                        .p_3()
                        .w_full()
                        .min_h_auto()
                        .whitespace_nowrap()
                        .overflow_x_scroll(),
                )
                .when(registering, |el| {
                    el.child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .text_sm()
                            .text_color(palette.primary)
                            .child(
                                icon("progress_activity", px(14.), palette.primary)
                                    .opacity(animation::pulse_alpha(1.0)),
                            )
                            .child(tr(Key::WaitingForKeyTouch)),
                    )
                })
                .when_some(screen.security_key_error.clone(), |el, error| {
                    el.child(div().text_sm().text_color(palette.error).child(error))
                })
                .child(
                    div()
                        .flex()
                        .gap_4()
                        .child(
                            div()
                                .id("security-key-cancel")
                                .flex_1()
                                .py_3()
                                .rounded_xl()
                                .flex()
                                .items_center()
                                .justify_center()
                                .bg(cancel_bg)
                                .text_color(palette.on_surface)
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .cursor_pointer()
                                .child(tr(Key::Cancel))
                                .on_hover(move |is_hovered, _, cx| {
                                    cancel_hover.update(cx, |v, cx| {
                                        *v = *is_hovered as u8 as f32;
                                        cx.notify();
                                    });
                                })
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.close_security_key_modal(cx);
                                    }),
                                ),
                        )
                        .child(
                            div()
                                .id("security-key-confirm")
                                .flex_1()
                                .py_3()
                                .rounded_xl()
                                .flex()
                                .items_center()
                                .justify_center()
                                .bg(confirm_bg)
                                .text_color(palette.on_primary)
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .when(!registering, |el| el.cursor_pointer())
                                .opacity(if registering { 0.6 } else { 1.0 })
                                .child(if registering {
                                    tr(Key::Registering)
                                } else {
                                    tr(Key::Continue)
                                })
                                .on_hover(move |is_hovered, _, cx| {
                                    confirm_hover.update(cx, |v, cx| {
                                        *v = *is_hovered as u8 as f32;
                                        cx.notify();
                                    });
                                })
                                .when(!registering, |el| {
                                    el.on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.register_security_key(cx);
                                        }),
                                    )
                                }),
                        ),
                ),
        )
}

fn sync_section(
    palette: &Palette,
    settings: &Settings,
    screen: &SettingsScreen,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let editing_server_url = screen.editing_server_url;
    let server_url = settings.server_url.clone();
    let sync_on_startup = settings.sync_on_startup;
    let background_sync = settings.background_sync_minutes;
    let syncing = screen.syncing;
    let last_synced = screen
        .sync_status
        .as_ref()
        .and_then(|s| s.last_synced)
        .map(|dt| {
            let local = dt.with_timezone(&chrono::Local);
            local
                .format(&crate::i18n::date_pattern(
                    &local,
                    "%b %-d, %Y %-I:%M %p",
                    "%-d %b %Y %H:%M",
                ))
                .to_string()
        })
        .unwrap_or_else(|| tr(Key::Never).to_string());
    let conflict_count = screen
        .sync_status
        .as_ref()
        .map(|s| s.conflicts.len())
        .unwrap_or(0);
    let sync_error = screen.sync_error.clone();

    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .child(section_label(palette, tr(Key::SettingsSync), cx))
        .child(
            card(palette, cx)
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            setting_row(window)
                                .child(field_label(
                                    palette,
                                    tr(Key::ServerUrl),
                                    tr(Key::ServerUrlHint),
                                ))
                                .when(!editing_server_url, |el| {
                                    el.child(
                                        action_button(
                                            palette,
                                            "edit-server-url",
                                            tr(Key::Edit),
                                            window,
                                            cx,
                                        )
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, _, _, cx| {
                                                this.server_url_state.update(cx, |state, cx| {
                                                    state.emplace(&server_url, cx)
                                                });
                                                this.editing_server_url = true;
                                                cx.notify();
                                            }),
                                        ),
                                    )
                                }),
                        )
                        .child(if editing_server_url {
                            div()
                                .flex()
                                .gap_2()
                                // Enter saves the edited URL, same as the Save
                                // button beside it.
                                .on_key_down(crate::keyboard::submit_on_enter(
                                    cx,
                                    |this, _window, cx| {
                                        let draft = this
                                            .server_url_state
                                            .read(cx)
                                            .as_str()
                                            .trim()
                                            .to_string();
                                        if let Some(settings) = this.settings.clone() {
                                            let mut updated = settings;
                                            updated.server_url = draft;
                                            this.save(updated, cx);
                                        }
                                        this.editing_server_url = false;
                                        cx.notify();
                                    },
                                ))
                                .child(
                                    text_input("server-url-input")
                                        .state(screen.server_url_state.downgrade())
                                        .placeholder("http://192.168.1.34:8443")
                                        .caret_blink_interval_500ms()
                                        .font_family(fonts::MONO)
                                        .bg(palette.surface_container_highest)
                                        .text_color(palette.on_surface)
                                        .rounded_lg()
                                        .p_3()
                                        .flex_1()
                                        .min_w_0()
                                        .min_h_auto()
                                        .whitespace_nowrap()
                                        .overflow_x_scroll(),
                                )
                                .child(
                                    action_button(
                                        palette,
                                        "save-server-url",
                                        tr(Key::Save),
                                        window,
                                        cx,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            let draft = this
                                                .server_url_state
                                                .read(cx)
                                                .as_str()
                                                .trim()
                                                .to_string();
                                            if let Some(settings) = this.settings.clone() {
                                                let mut updated = settings;
                                                updated.server_url = draft;
                                                this.save(updated, cx);
                                            }
                                            this.editing_server_url = false;
                                            cx.notify();
                                        }),
                                    ),
                                )
                                .child(
                                    action_button(
                                        palette,
                                        "cancel-server-url",
                                        "Cancel",
                                        window,
                                        cx,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.editing_server_url = false;
                                            cx.notify();
                                        }),
                                    ),
                                )
                                .into_any_element()
                        } else {
                            let display = if settings.server_url.is_empty() {
                                tr(Key::NotConfigured).to_string()
                            } else {
                                settings.server_url.clone()
                            };
                            div()
                                .font_family(fonts::MONO)
                                .text_sm()
                                .text_color(palette.on_surface_variant)
                                .overflow_hidden()
                                .text_ellipsis()
                                .whitespace_nowrap()
                                .child(display)
                                .into_any_element()
                        }),
                )
                .child(
                    div()
                        .id("toggle-sync-startup")
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .cursor_pointer()
                        .child(field_label(
                            palette,
                            tr(Key::SyncOnStartup),
                            tr(Key::SyncStartupHint),
                        ))
                        .child(switch(palette, sync_on_startup))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                if let Some(settings) = this.settings.clone() {
                                    let mut updated = settings;
                                    updated.sync_on_startup = !updated.sync_on_startup;
                                    this.save(updated, cx);
                                }
                            }),
                        ),
                )
                .child(
                    setting_row(window)
                        .child(field_label(
                            palette,
                            tr(Key::BackgroundSyncInterval),
                            tr(Key::BackgroundSyncIntervalHint),
                        ))
                        .child(pill_options(
                            palette,
                            SYNC_INTERVAL_OPTIONS,
                            background_sync,
                            |this, value, cx| {
                                if let Some(settings) = this.settings.clone() {
                                    let mut updated = settings;
                                    updated.background_sync_minutes = value;
                                    this.save(updated, cx);
                                }
                            },
                            cx,
                        )),
                )
                .child(
                    setting_row(window)
                        .child(
                            div()
                                .min_w_0()
                                .flex_1()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .font_family(fonts::BODY)
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(palette.on_surface)
                                        .child(tr(Key::LastSynced)),
                                )
                                .child(
                                    div()
                                        .text_sm()
                                        .text_color(palette.on_surface_variant)
                                        .child(last_synced),
                                ),
                        )
                        .child(
                            action_button(
                                palette,
                                "sync-now",
                                if syncing {
                                    tr(Key::Syncing)
                                } else {
                                    tr(Key::SyncNow)
                                },
                                window,
                                cx,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| this.sync_now(cx)),
                            ),
                        ),
                )
                .when_some(sync_error, |el, error| {
                    el.child(div().text_sm().text_color(palette.error).child(error))
                })
                .when(conflict_count > 0, |el| {
                    el.child(
                        setting_row(window)
                            .child(div().text_sm().text_color(palette.error).child(tf(
                                Key::UnresolvedConflicts,
                                &[("count", &conflict_count.to_string())],
                            )))
                            .child(
                                action_button(
                                    palette,
                                    "resolve-conflicts",
                                    tr(Key::ResolveConflicts),
                                    window,
                                    cx,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| this.open_conflict_modal(cx)),
                                ),
                            ),
                    )
                }),
        )
}

fn import_export_section(
    palette: &Palette,
    screen: &SettingsScreen,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let exporting = screen.exporting;
    let importing = screen.importing;
    let archive_busy = screen.archive_busy;
    let status = screen.export_import_status.clone();

    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .child(section_label(palette, tr(Key::ImportExportSection), cx))
        .child(
            card(palette, cx)
                .child(
                    setting_row(window)
                        .child(field_label(
                            palette,
                            tr(Key::ExportVault),
                            tr(Key::ExportVaultJsonHint),
                        ))
                        .child(
                            action_button(
                                palette,
                                "export-vault",
                                if exporting {
                                    tr(Key::Exporting)
                                } else {
                                    tr(Key::ExportAction)
                                },
                                window,
                                cx,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| this.export_vault(cx)),
                            ),
                        ),
                )
                .child(
                    setting_row(window)
                        .child(field_label(
                            palette,
                            tr(Key::ExportCsv),
                            tr(Key::ExportCsvHint),
                        ))
                        .child(
                            action_button(
                                palette,
                                "export-vault-csv",
                                tr(Key::ExportAction),
                                window,
                                cx,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| this.export_vault_csv(cx)),
                            ),
                        ),
                )
                .child(
                    setting_row(window)
                        .child(field_label(
                            palette,
                            tr(Key::EncryptedBackupVela),
                            tr(Key::EncryptedBackupVelaHint),
                        ))
                        .child(
                            action_button(
                                palette,
                                "export-vault-encrypted",
                                if archive_busy {
                                    tr(Key::Working)
                                } else {
                                    tr(Key::BackupAction)
                                },
                                window,
                                cx,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| this.open_archive_export(cx)),
                            ),
                        ),
                )
                .child(
                    setting_row(window)
                        .child(field_label(
                            palette,
                            tr(Key::ImportVault),
                            tr(Key::ImportVaultClassicHint),
                        ))
                        .child(
                            action_button(
                                palette,
                                "import-vault",
                                if importing {
                                    tr(Key::Importing)
                                } else {
                                    tr(Key::Import)
                                },
                                window,
                                cx,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| this.import_vault(cx)),
                            ),
                        ),
                )
                .child(
                    setting_row(window)
                        .child(field_label(
                            palette,
                            tr(Key::RestoreBackupVela),
                            tr(Key::RestoreBackupVelaHint),
                        ))
                        .child(
                            action_button(
                                palette,
                                "import-vault-archive",
                                tr(Key::Restore),
                                window,
                                cx,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| this.open_archive_import(cx)),
                            ),
                        ),
                )
                .when_some(status, |el, status| {
                    el.child(
                        div()
                            .text_sm()
                            .text_color(palette.on_surface_variant)
                            .child(status),
                    )
                }),
        )
}

/// System-wide passkey provider (Windows). Registering makes VELA answer
/// WebAuthn for every browser and app on the machine — Settings → Accounts →
/// Passkeys → Advanced options still gates the final toggle, exactly like
/// 1Password/Bitwarden. Everywhere else this shows an honest "Windows only"
/// note rather than buttons that cannot work.
fn passkey_section(
    palette: &Palette,
    this: &SettingsScreen,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    #[cfg(not(windows))]
    {
        let _ = (this, window);
        div()
            .child(section_label(palette, tr(Key::SystemPasskeysSection), cx))
            .child(card(palette, cx).child(field_label(palette, tr(Key::WindowsOnlyPasskeys), "")))
    }

    #[cfg(windows)]
    {
        let status = this.passkey_message.clone();
        let busy = this.passkey_busy;
        let mut row = card(palette, cx)
            .flex_row()
            .items_center()
            .justify_between()
            .child(div().flex().items_center().gap_3().child(field_label(
                palette,
                "Use VELA for passkeys system-wide (all browsers and apps)",
                "",
            )));
        let buttons = div()
            .flex()
            .gap_2()
            .child(
                action_button(
                    palette,
                    "passkey-provider-enable",
                    tr(Key::Enable),
                    window,
                    cx,
                )
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.passkey_provider_action(ProviderAction::Enable, cx)
                    }),
                ),
            )
            .child(
                action_button(
                    palette,
                    "passkey-provider-sync",
                    "Sync passkeys",
                    window,
                    cx,
                )
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.passkey_provider_action(ProviderAction::Sync, cx)
                    }),
                ),
            )
            .child(
                action_button(
                    palette,
                    "passkey-provider-disable",
                    tr(Key::Disable),
                    window,
                    cx,
                )
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.passkey_provider_action(ProviderAction::Disable, cx)
                    }),
                ),
            );
        row = row.child(buttons);
        div()
            .child(section_label(palette, tr(Key::SystemPasskeysSection), cx))
            .child(row)
            .children(status.map(|message| {
                card(palette, cx).child(
                    div()
                        .font_family(fonts::BODY)
                        .text_xs()
                        .text_color(palette.on_surface_variant)
                        .child(if busy {
                            SharedString::from("Working...")
                        } else {
                            message
                        }),
                )
            }))
    }
}

#[derive(Clone, Copy)]
enum ProviderAction {
    Enable,
    Sync,
    Disable,
}

impl SettingsScreen {
    #[cfg(windows)]
    fn passkey_provider_action(&mut self, action: ProviderAction, cx: &mut Context<Self>) {
        if self.passkey_busy {
            return;
        }
        self.passkey_busy = true;
        self.passkey_message = None;
        cx.notify();

        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            let outcome = cx
                .background_spawn_guarded("passkey provider", async move {
                    match action {
                        ProviderAction::Enable => vela_desktop_core::commands::provider::register()
                            .and_then(|_| {
                                vela_desktop_core::commands::provider::sync_credentials(&app_state)
                                    .map(|n| {
                                        tf(
                                            Key::PasskeyProviderRegistered,
                                            &[("count", &n.to_string())],
                                        )
                                    })
                            }),
                        ProviderAction::Sync => {
                            vela_desktop_core::commands::provider::sync_credentials(&app_state).map(
                                |n| tf(Key::PasskeyProviderSynced, &[("count", &n.to_string())]),
                            )
                        }
                        ProviderAction::Disable => {
                            vela_desktop_core::commands::provider::unregister()
                                .map(|_| tr(Key::PasskeyProviderUnregistered).to_string())
                        }
                    }
                })
                .await
                .unwrap_or_else(|| Err(tr(Key::PasskeyProviderIncomplete).to_string()));
            this.update(cx, |this, cx| {
                this.passkey_busy = false;
                this.passkey_message = Some(match outcome {
                    Ok(message) => message.into(),
                    Err(e) => e.into(),
                });
                cx.notify();
            });
        })
        .detach();
    }
}

fn extension_section(
    palette: &Palette,
    settings: &Settings,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let connected = settings.extension_connected;
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .child(section_label(palette, tr(Key::BrowserExtensionSection), cx))
        .child(
            card(palette, cx).child(
                setting_row(window)
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(div().w(px(10.)).h(px(10.)).rounded_full().bg(if connected {
                                palette.primary
                            } else {
                                gpui::rgb(0xf59e0b).into()
                            }))
                            .child(field_label(
                                palette,
                                if connected {
                                    tr(Key::ExtensionConnected)
                                } else {
                                    tr(Key::ExtensionNotDetected)
                                },
                                "",
                            )),
                    )
                    .child(action_button(
                        palette,
                        "manage-extension",
                        tr(Key::ManageExtension),
                        window,
                        cx,
                    )),
            ),
        )
}

fn account_section(
    palette: &Palette,
    settings: &Settings,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let user_id = settings.user_id.clone();
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .child(section_label(palette, tr(Key::AccountCategory), cx))
        .child(
            card(palette, cx)
                .child(
                    setting_row(window)
                        .child(
                            div()
                                .min_w_0()
                                .flex_1()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .font_family(fonts::BODY)
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .text_color(palette.on_surface)
                                        .child(tr(Key::UserIdLabel)),
                                )
                                .child(
                                    div()
                                        .font_family(fonts::MONO)
                                        .text_xs()
                                        .text_color(palette.on_surface_variant)
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .whitespace_nowrap()
                                        .child(user_id),
                                ),
                        )
                        .child(
                            action_button(palette, "copy-user-id", tr(Key::Copy), window, cx)
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| this.copy_user_id(cx)),
                                ),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_4()
                        .child(
                            div()
                                .id("sign-out")
                                .flex_1()
                                .py_3()
                                .rounded_xl()
                                .flex()
                                .items_center()
                                .justify_center()
                                .bg(palette.surface_container_highest)
                                .text_color(palette.on_surface)
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .cursor_pointer()
                                .child(tr(Key::SignOutAndLock))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.sign_out(cx);
                                    }),
                                ),
                        )
                        .child(
                            div()
                                .id("delete-vault")
                                .flex_1()
                                .py_3()
                                .rounded_xl()
                                .flex()
                                .items_center()
                                .justify_center()
                                .bg(gpui::Hsla {
                                    a: 0.1,
                                    ..palette.error
                                })
                                .text_color(palette.error)
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .cursor_pointer()
                                .child(tr(Key::DeleteVault))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.show_delete_modal = true;
                                        cx.notify();
                                    }),
                                ),
                        ),
                ),
        )
}

fn delete_modal(
    palette: &Palette,
    screen: &SettingsScreen,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let confirm_text = screen.delete_confirm_state.read(cx).as_str().to_string();
    let can_delete = confirm_text == "DELETE";

    div()
        .id("delete-modal-backdrop")
        .absolute()
        .inset_0()
        .occlude()
        .bg(gpui::Hsla {
            a: 0.6,
            h: 0.,
            s: 0.,
            l: 0.,
        })
        .flex()
        .items_center()
        .justify_center()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                this.show_delete_modal = false;
                cx.notify();
            }),
        )
        .child(
            div()
                .id("delete-modal-body")
                .map(|el| crate::keyboard::trap_tab(el, "delete-modal-trap", window, cx))
                .w(px(420.))
                .p_8()
                .rounded_2xl()
                .bg(palette.surface_container)
                .border_1()
                .border_color(gpui::Hsla {
                    a: 0.3,
                    ..palette.error
                })
                .flex()
                .flex_col()
                .gap_4()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                // Enter confirms, but only once DELETE has actually been
                // typed — the same guard the button carries.
                .on_key_down(crate::keyboard::submit_on_enter(cx, |this, _window, cx| {
                    if !this.deleting && this.delete_confirm_state.read(cx).as_str() == "DELETE" {
                        this.delete_vault(cx);
                    }
                }))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_3()
                        .child(icon("warning", px(24.), palette.error))
                        .child(
                            div()
                                .font_family(fonts::HEADLINE)
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_xl()
                                .text_color(palette.on_surface)
                                .child(tr(Key::DeleteVaultTitle)),
                        ),
                )
                .child(
                    div()
                        .text_sm()
                        .text_color(palette.on_surface_variant)
                        .child(tr(Key::DeleteVaultWarning)),
                )
                .when_some(screen.delete_error.clone(), |el, error| {
                    el.child(div().text_sm().text_color(palette.error).child(error))
                })
                .child(
                    text_input("delete-confirm-input")
                        .state(screen.delete_confirm_state.downgrade())
                        .placeholder(tr(Key::TypeDeletePlaceholder))
                        .caret_blink_interval_500ms()
                        .bg(palette.surface_container_highest)
                        .text_color(palette.on_surface)
                        .rounded_xl()
                        .p_3()
                        .w_full()
                        .min_h_auto()
                        .whitespace_nowrap()
                        .overflow_x_scroll(),
                )
                .child(
                    div()
                        .flex()
                        .gap_4()
                        .child(
                            div()
                                .id("cancel-delete")
                                .flex_1()
                                .py_3()
                                .rounded_xl()
                                .flex()
                                .items_center()
                                .justify_center()
                                .bg(palette.surface_container_highest)
                                .text_color(palette.on_surface)
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .cursor_pointer()
                                .child(tr(Key::Cancel))
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.show_delete_modal = false;
                                        cx.notify();
                                    }),
                                ),
                        )
                        .child(
                            div()
                                .id("confirm-delete")
                                .flex_1()
                                .py_3()
                                .rounded_xl()
                                .flex()
                                .items_center()
                                .justify_center()
                                .bg(if can_delete {
                                    palette.error
                                } else {
                                    gpui::Hsla {
                                        a: 0.4,
                                        ..palette.error
                                    }
                                })
                                .text_color(gpui::white())
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .when(can_delete, |el| el.cursor_pointer())
                                .child(if screen.deleting {
                                    tr(Key::Deleting)
                                } else {
                                    tr(Key::DeleteForever)
                                })
                                .when(can_delete, |el| {
                                    el.on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.delete_vault(cx);
                                        }),
                                    )
                                }),
                        ),
                ),
        )
}

/// Matches `ConflictResolution.tsx`'s `getChangedFields` — a coarse,
/// type-aware diff naming which fields differ between the local and server
/// versions of a conflicted item. Sensitive values (password/CVV/PIN/SSN/
/// note content) are masked as "[changed]" rather than displayed, same as
/// the original; non-sensitive identifying fields (username/URL/title/
/// cardholder name/email) are shown plainly.
fn conflict_changed_fields(
    local: &VaultItem,
    server: &VaultItem,
) -> Vec<(&'static str, String, String)> {
    let mut out = Vec::new();
    match (local, server) {
        (
            VaultItem::Login {
                url: lu,
                username: luser,
                pass: lp,
                totp: ltotp,
                ..
            },
            VaultItem::Login {
                url: su,
                username: suser,
                pass: sp,
                totp: stotp,
                ..
            },
        ) => {
            if luser != suser {
                out.push((tr(Key::FieldUsername), luser.clone(), suser.clone()));
            }
            if lu != su {
                out.push((tr(Key::FieldUrl), lu.clone(), su.clone()));
            }
            if lp != sp {
                out.push((
                    tr(Key::FieldPassword),
                    tr(Key::ChangedMasked).to_string(),
                    tr(Key::ChangedMasked).to_string(),
                ));
            }
            if ltotp != stotp {
                out.push((
                    "TOTP",
                    tr(Key::ChangedMasked).to_string(),
                    tr(Key::ChangedMasked).to_string(),
                ));
            }
        }
        (
            VaultItem::CreditCard {
                number: ln,
                exp: le,
                cvv: lc,
                pin: lp,
                cardholder_name: lcn,
                ..
            },
            VaultItem::CreditCard {
                number: sn,
                exp: se,
                cvv: sc,
                pin: sp,
                cardholder_name: scn,
                ..
            },
        ) => {
            if lcn != scn {
                out.push((
                    tr(Key::CardholderNameField),
                    lcn.clone().unwrap_or_default(),
                    scn.clone().unwrap_or_default(),
                ));
            }
            if ln != sn {
                out.push((
                    tr(Key::LabelCardNumber),
                    tr(Key::ChangedMasked).to_string(),
                    tr(Key::ChangedMasked).to_string(),
                ));
            }
            if le != se {
                out.push((tr(Key::Expiration), le.clone(), se.clone()));
            }
            if lc != sc {
                out.push((
                    "CVV",
                    tr(Key::ChangedMasked).to_string(),
                    tr(Key::ChangedMasked).to_string(),
                ));
            }
            if lp != sp {
                out.push((
                    "PIN",
                    tr(Key::ChangedMasked).to_string(),
                    tr(Key::ChangedMasked).to_string(),
                ));
            }
        }
        (
            VaultItem::SecureNote {
                title: lt,
                content: lc,
                ..
            },
            VaultItem::SecureNote {
                title: st,
                content: sc,
                ..
            },
        ) => {
            if lt != st {
                out.push((tr(Key::FieldTitle), lt.clone(), st.clone()));
            }
            if lc != sc {
                out.push((
                    tr(Key::FieldNoteContent),
                    tr(Key::ChangedMasked).to_string(),
                    tr(Key::ChangedMasked).to_string(),
                ));
            }
        }
        (
            VaultItem::Identity {
                first_name: lf,
                last_name: ll,
                ssn: ls,
                ..
            },
            VaultItem::Identity {
                first_name: sf,
                last_name: sl,
                ssn: ss,
                ..
            },
        ) => {
            if lf != sf || ll != sl {
                out.push((
                    tr(Key::FieldName),
                    format!("{lf} {ll}"),
                    format!("{sf} {sl}"),
                ));
            }
            if ls != ss {
                out.push((
                    "SSN",
                    tr(Key::ChangedMasked).to_string(),
                    tr(Key::ChangedMasked).to_string(),
                ));
            }
        }
        (
            VaultItem::BreachMonitor { email: le, .. },
            VaultItem::BreachMonitor { email: se, .. },
        ) => {
            if le != se {
                out.push((tr(Key::FieldEmailShort), le.clone(), se.clone()));
            }
        }
        _ => {
            out.push((
                tr(Key::FieldItemType),
                format!("{:?}", local.item_type()),
                format!("{:?}", server.item_type()),
            ));
        }
    }
    out
}

/// The real conflict-resolution carousel — port of `ConflictResolution.tsx`.
/// Shown after `sync_now` (or the initial `get_sync_status` load) reports
/// unresolved conflicts; each conflict is resolved one at a time via the
/// three real actions (`resolve_conflict_action`), advancing to the next
/// automatically until none remain.
fn conflict_resolution_modal(
    palette: &Palette,
    screen: &SettingsScreen,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let Some(modal) = &screen.conflict_modal else {
        return div().into_any_element();
    };
    let total = modal.conflicts.len();
    let index = modal.index.min(total.saturating_sub(1));
    let Some(conflict) = modal.conflicts.get(index).cloned() else {
        return div().into_any_element();
    };
    let changed = conflict_changed_fields(&conflict.local_version, &conflict.server_version);
    let resolving = screen.resolving;

    let local_updated = {
        let updated = conflict
            .local_version
            .updated_at()
            .with_timezone(&chrono::Local);
        updated
            .format(&crate::i18n::date_pattern(
                &updated,
                "%b %-d, %-I:%M %p",
                "%-d %b %H:%M",
            ))
            .to_string()
    };
    let server_updated = {
        let updated = conflict
            .server_version
            .updated_at()
            .with_timezone(&chrono::Local);
        updated
            .format(&crate::i18n::date_pattern(
                &updated,
                "%b %-d, %-I:%M %p",
                "%-d %b %H:%M",
            ))
            .to_string()
    };

    let side_card =
        |label: &'static str,
         updated: String,
         values: Box<dyn Fn(&(&'static str, String, String)) -> String>| {
            div()
                .flex_1()
                .p_6()
                .rounded_xl()
                .bg(palette.surface_container_high)
                .border_1()
                .border_color(gpui::Hsla {
                    a: 0.05,
                    ..palette.outline_variant
                })
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .font_family(fonts::HEADLINE)
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(palette.on_surface)
                                .child(label),
                        )
                        .child(
                            div()
                                .text_xs()
                                .font_family(fonts::MONO)
                                .text_color(palette.on_surface_variant)
                                .child(updated),
                        ),
                )
                .children(changed.iter().map(move |field| {
                    div()
                        .flex()
                        .flex_col()
                        .child(
                            fonts::tracked_text(field.0, px(10.), 0.15)
                                .text_xs()
                                .text_color(gpui::rgb(0xf59e0b)),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(palette.on_surface)
                                .child(values(field)),
                        )
                }))
        };

    div()
        .id("conflict-modal-backdrop")
        .absolute()
        .inset_0()
        .occlude()
        .bg(gpui::Hsla {
            a: 0.6,
            h: 0.,
            s: 0.,
            l: 0.,
        })
        .flex()
        .items_center()
        .justify_center()
        .p_4()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| this.close_conflict_modal(cx)),
        )
        .child(
            div()
                .id("conflict-modal-body")
                .max_w(px(760.))
                .max_h(px(640.))
                .id("conflict-modal-scroll")
                .overflow_y_scroll()
                .rounded_2xl()
                .bg(palette.surface_container)
                .border_1()
                .border_color(gpui::Hsla {
                    a: 0.3,
                    h: 0.11,
                    s: 0.9,
                    l: 0.5,
                })
                .flex()
                .flex_col()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(
                    div()
                        .p_6()
                        .border_b_1()
                        .border_color(gpui::Hsla {
                            a: 0.1,
                            ..palette.outline_variant
                        })
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_3()
                                .child(icon("warning", px(20.), gpui::rgb(0xf59e0b).into()))
                                .child(
                                    div()
                                        .font_family(fonts::HEADLINE)
                                        .font_weight(gpui::FontWeight::BOLD)
                                        .text_2xl()
                                        .text_color(palette.on_surface)
                                        .child(tf(
                                            Key::SyncConflictTitleClassic,
                                            &[("name", conflict.local_version.name())],
                                        )),
                                ),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(palette.on_surface_variant)
                                .child(tr(Key::ChooseVersionHint)),
                        )
                        .child(
                            div()
                                .text_xs()
                                .font_family(fonts::LABEL)
                                .text_color(gpui::rgb(0xf59e0b))
                                .child(tf(
                                    Key::ConflictOfTotal,
                                    &[
                                        ("index", &(index + 1).to_string()),
                                        ("total", &total.to_string()),
                                    ],
                                )),
                        ),
                )
                .when_some(screen.resolve_error.clone(), |el, error| {
                    el.child(
                        div()
                            .px_6()
                            .pt_4()
                            .text_sm()
                            .text_color(palette.error)
                            .child(error),
                    )
                })
                .child(
                    div()
                        .p_6()
                        .flex()
                        .gap_6()
                        .child(side_card(
                            tr(Key::ThisDevice),
                            local_updated,
                            Box::new(|f: &(&'static str, String, String)| f.1.clone()),
                        ))
                        .child(side_card(
                            tr(Key::ServerVersion),
                            server_updated,
                            Box::new(|f: &(&'static str, String, String)| f.2.clone()),
                        )),
                )
                .child({
                    let keep_local_hover =
                        animation::hover_transition("conflict-keep-local", window, cx);
                    let keep_local_t = *keep_local_hover.evaluate(window, cx);
                    let keep_local_bg = animation::lerp_hsla(
                        palette.surface_container_highest,
                        palette.surface_bright,
                        keep_local_t,
                    );

                    let keep_server_hover =
                        animation::hover_transition("conflict-keep-server", window, cx);
                    let keep_server_t = *keep_server_hover.evaluate(window, cx);
                    let keep_server_bg = animation::lerp_hsla(
                        palette.surface_container_highest,
                        palette.surface_bright,
                        keep_server_t,
                    );

                    let keep_both_hover =
                        animation::hover_transition("conflict-keep-both", window, cx);
                    let keep_both_t = *keep_both_hover.evaluate(window, cx);
                    let keep_both_bg = animation::lerp_hsla(
                        gpui::Hsla {
                            a: 0.2,
                            ..palette.primary
                        },
                        gpui::Hsla {
                            a: 0.3,
                            ..palette.primary
                        },
                        keep_both_t,
                    );

                    div()
                        .p_6()
                        .border_t_1()
                        .border_color(gpui::Hsla {
                            a: 0.1,
                            ..palette.outline_variant
                        })
                        .flex()
                        .gap_4()
                        .child(
                            div()
                                .id("conflict-keep-local")
                                .flex_1()
                                .py_3()
                                .rounded_xl()
                                .flex()
                                .items_center()
                                .justify_center()
                                .bg(keep_local_bg)
                                .text_color(palette.on_surface)
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .when(!resolving, |el| el.cursor_pointer())
                                .opacity(if resolving { 0.6 } else { 1.0 })
                                .child(tr(Key::KeepThisDevice))
                                .on_hover(move |is_hovered, _, cx| {
                                    keep_local_hover.update(cx, |v, cx| {
                                        *v = *is_hovered as u8 as f32;
                                        cx.notify();
                                    });
                                })
                                .when(!resolving, |el| {
                                    el.on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.resolve_conflict_action(
                                                ConflictAction::KeepLocal,
                                                cx,
                                            );
                                        }),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .id("conflict-keep-server")
                                .flex_1()
                                .py_3()
                                .rounded_xl()
                                .flex()
                                .items_center()
                                .justify_center()
                                .bg(keep_server_bg)
                                .text_color(palette.on_surface)
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .when(!resolving, |el| el.cursor_pointer())
                                .opacity(if resolving { 0.6 } else { 1.0 })
                                .child(tr(Key::KeepServer))
                                .on_hover(move |is_hovered, _, cx| {
                                    keep_server_hover.update(cx, |v, cx| {
                                        *v = *is_hovered as u8 as f32;
                                        cx.notify();
                                    });
                                })
                                .when(!resolving, |el| {
                                    el.on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.resolve_conflict_action(
                                                ConflictAction::KeepServer,
                                                cx,
                                            );
                                        }),
                                    )
                                }),
                        )
                        .child(
                            div()
                                .id("conflict-keep-both")
                                .flex_1()
                                .py_3()
                                .rounded_xl()
                                .flex()
                                .items_center()
                                .justify_center()
                                .bg(keep_both_bg)
                                .text_color(palette.primary)
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .when(!resolving, |el| el.cursor_pointer())
                                .opacity(if resolving { 0.6 } else { 1.0 })
                                .child(if resolving {
                                    tr(Key::Resolving)
                                } else {
                                    tr(Key::KeepBoth)
                                })
                                .on_hover(move |is_hovered, _, cx| {
                                    keep_both_hover.update(cx, |v, cx| {
                                        *v = *is_hovered as u8 as f32;
                                        cx.notify();
                                    });
                                })
                                .when(!resolving, |el| {
                                    el.on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _, _, cx| {
                                            this.resolve_conflict_action(
                                                ConflictAction::KeepBoth,
                                                cx,
                                            );
                                        }),
                                    )
                                }),
                        )
                }),
        )
        .into_any_element()
}

/// Shared chrome for the two recovery modals added alongside the security-key
/// one: a dimmed backdrop that closes on click, and a body that doesn't.
fn recovery_modal_shell(
    palette: &Palette,
    id: &'static str,
    body_id: &'static str,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
    on_dismiss: impl Fn(&mut SettingsScreen, &mut Context<SettingsScreen>) + 'static,
) -> (gpui::Stateful<gpui::Div>, gpui::Stateful<gpui::Div>) {
    let backdrop = div()
        .id(id)
        .absolute()
        .inset_0()
        // Block the hit-test at the backdrop so the scrollable content behind
        // it doesn't keep handling `ScrollWheelEvent` (see add_item_modal).
        .occlude()
        .bg(gpui::Hsla {
            a: 0.6,
            h: 0.,
            s: 0.,
            l: 0.,
        })
        .flex()
        .items_center()
        .justify_center()
        .p_4()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, _, _, cx| on_dismiss(this, cx)),
        );

    let body = div()
        .id(body_id)
        .map(|el| crate::keyboard::trap_tab(el, body_id, window, cx))
        .w(px(420.))
        .p_8()
        .rounded_2xl()
        .bg(palette.surface_container)
        .border_1()
        .border_color(gpui::Hsla {
            a: 0.2,
            ..palette.outline_variant
        })
        .flex()
        .flex_col()
        .gap_4()
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation());

    (backdrop, body)
}

fn modal_title(palette: &Palette, title: &'static str) -> impl IntoElement {
    div()
        .font_family(fonts::HEADLINE)
        .font_weight(gpui::FontWeight::BOLD)
        .text_xl()
        .text_color(palette.on_surface)
        .child(title)
}

fn modal_action_row(
    palette: &Palette,
    cancel_id: &'static str,
    confirm_id: &'static str,
    confirm_label: SharedString,
    confirm_enabled: bool,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
    on_cancel: impl Fn(&mut SettingsScreen, &mut Context<SettingsScreen>) + 'static,
    on_confirm: impl Fn(&mut SettingsScreen, &mut Context<SettingsScreen>) + 'static,
) -> impl IntoElement {
    let cancel_hover = animation::hover_transition(cancel_id, window, cx);
    let cancel_t = *cancel_hover.evaluate(window, cx);
    let cancel_bg = animation::lerp_hsla(
        palette.surface_container_highest,
        palette.surface_bright,
        cancel_t,
    );

    let confirm_hover = animation::hover_transition(confirm_id, window, cx);
    let confirm_t = *confirm_hover.evaluate(window, cx);
    let confirm_bg = animation::lerp_hsla(
        palette.primary,
        gpui::Hsla {
            a: 0.9,
            ..palette.primary
        },
        confirm_t,
    );

    div()
        .flex()
        .gap_4()
        .child(
            div()
                .id(cancel_id)
                .flex_1()
                .py_3()
                .rounded_xl()
                .flex()
                .items_center()
                .justify_center()
                .bg(cancel_bg)
                .text_color(palette.on_surface)
                .font_weight(gpui::FontWeight::MEDIUM)
                .cursor_pointer()
                .child(tr(Key::Cancel))
                .on_hover(move |is_hovered, _, cx| {
                    cancel_hover.update(cx, |v, cx| {
                        *v = *is_hovered as u8 as f32;
                        cx.notify();
                    });
                })
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| on_cancel(this, cx)),
                ),
        )
        .child(
            div()
                .id(confirm_id)
                .flex_1()
                .py_3()
                .rounded_xl()
                .flex()
                .items_center()
                .justify_center()
                .bg(confirm_bg)
                .text_color(palette.on_primary)
                .font_weight(gpui::FontWeight::MEDIUM)
                .when(confirm_enabled, |el| el.cursor_pointer())
                .opacity(if confirm_enabled { 1.0 } else { 0.6 })
                .child(confirm_label)
                .on_hover(move |is_hovered, _, cx| {
                    confirm_hover.update(cx, |v, cx| {
                        *v = *is_hovered as u8 as f32;
                        cx.notify();
                    });
                })
                .when(confirm_enabled, |el| {
                    el.on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| on_confirm(this, cx)),
                    )
                }),
        )
}

/// Share 1: pick the rclone remote to upload it to.
fn cloud_backup_modal(
    palette: &Palette,
    screen: &SettingsScreen,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let uploading = screen.uploading_cloud_backup;
    let has_remote = screen.selected_cloud_remote.is_some();

    let (backdrop, body) = recovery_modal_shell(
        palette,
        "cloud-backup-modal-backdrop",
        "cloud-backup-modal-body",
        window,
        cx,
        |this, cx| this.close_cloud_backup_modal(cx),
    );

    backdrop.child(
        body.child(modal_title(palette, tr(Key::CloudBackup)))
            .child(
                div()
                    .text_sm()
                    .text_color(palette.on_surface_variant)
                    .child(tr(Key::CloudBackupModalIntro)),
            )
            .map(|el| {
                if screen.loading_cloud_remotes {
                    return el.child(
                        div()
                            .text_sm()
                            .text_color(palette.on_surface_variant)
                            .child(tr(Key::CheckingRcloneRemotesShort)),
                    );
                }
                match screen.cloud_remotes.as_ref() {
                    Some(remotes) if !remotes.is_empty() => el.child(
                        div()
                            .id("settings-cloud-remotes")
                            .max_h(px(180.))
                            .overflow_y_scroll()
                            .rounded_xl()
                            .border_1()
                            .border_color(gpui::Hsla {
                                a: 0.3,
                                ..palette.outline_variant
                            })
                            .bg(palette.surface_bright)
                            .flex()
                            .flex_col()
                            .children(remotes.iter().enumerate().map(|(index, remote)| {
                                let is_selected =
                                    screen.selected_cloud_remote.as_ref() == Some(remote);
                                let remote_for_click = remote.clone();
                                div()
                                    .id(("settings-cloud-remote", index))
                                    .px_4()
                                    .py_3()
                                    .flex()
                                    .items_center()
                                    .gap_3()
                                    .cursor_pointer()
                                    .when(is_selected, |el| {
                                        el.bg(gpui::Hsla {
                                            a: 0.1,
                                            ..palette.primary
                                        })
                                    })
                                    .child(icon(
                                        if is_selected {
                                            "radio_button_checked"
                                        } else {
                                            "radio_button_unchecked"
                                        },
                                        px(16.),
                                        if is_selected {
                                            palette.primary
                                        } else {
                                            palette.outline
                                        },
                                    ))
                                    .child(
                                        div()
                                            .text_sm()
                                            .text_color(palette.on_surface)
                                            .child(remote.clone()),
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(move |this, _, _, cx| {
                                            this.selected_cloud_remote =
                                                Some(remote_for_click.clone());
                                            cx.notify();
                                        }),
                                    )
                            })),
                    ),
                    _ => el.child(
                        div()
                            .text_sm()
                            .text_color(palette.on_surface_variant)
                            .child(tr(Key::NoRcloneRemotesShort)),
                    ),
                }
            })
            .when_some(screen.cloud_backup_error.clone(), |el, error| {
                el.child(div().text_sm().text_color(palette.error).child(error))
            })
            .child(modal_action_row(
                palette,
                "cloud-backup-cancel",
                "cloud-backup-confirm",
                if uploading {
                    tr(Key::Uploading).into()
                } else {
                    SharedString::from(tr(Key::UploadShare))
                },
                has_remote && !uploading,
                window,
                cx,
                |this, cx| this.close_cloud_backup_modal(cx),
                |this, cx| this.upload_cloud_backup(cx),
            )),
    )
}

/// Share 3, shown for the user to deliver themselves.
///
/// A lone share below the 2-of-3 threshold is information-theoretically
/// indistinguishable from random bytes, so displaying it reveals nothing
/// about the vault — it only means something beside a second share.
fn trusted_contact_modal(
    palette: &Palette,
    screen: &SettingsScreen,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let has_share = screen.trusted_contact_share.is_some();
    let acknowledging = screen.acknowledging_trusted_contact;

    let (backdrop, body) = recovery_modal_shell(
        palette,
        "trusted-contact-modal-backdrop",
        "trusted-contact-modal-body",
        window,
        cx,
        |this, cx| this.close_trusted_contact_modal(cx),
    );

    backdrop.child(
        body.child(modal_title(palette, tr(Key::TrustedContact)))
            .child(
                div()
                    .text_sm()
                    .text_color(palette.on_surface_variant)
                    .child(tr(Key::TrustedContactModalIntro)),
            )
            .when(screen.trusted_contact_share.is_none(), |el| {
                el.child(
                    fonts::tracked_text(tr(Key::ContactPublicKeyUpper), px(10.), 0.15)
                        .text_xs()
                        .text_color(palette.outline),
                )
                .child(
                    text_input("contact-public-key-input")
                        .state(screen.contact_key_state.downgrade())
                        .placeholder(tr(Key::ContactPublicKeyPlaceholder))
                        .caret_blink_interval_500ms()
                        .font_family(fonts::MONO)
                        .bg(palette.surface_container_highest)
                        .text_color(palette.on_surface)
                        .caret_color(palette.on_surface)
                        .rounded_lg()
                        .p_3()
                        .w_full()
                        .min_h_auto(),
                )
                .child(
                    div().flex().justify_end().child(
                        action_button(
                            palette,
                            "seal-contact-envelope",
                            tr(Key::SealEnvelope),
                            window,
                            cx,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| this.seal_trusted_contact_envelope(cx)),
                        ),
                    ),
                )
            })
            .map(|el| {
                if screen.loading_trusted_contact {
                    return el.child(
                        div()
                            .text_sm()
                            .text_color(palette.on_surface_variant)
                            .child(tr(Key::SealingRecoveryEnvelope)),
                    );
                }
                match screen.trusted_contact_share.as_ref() {
                    Some(share) => el.child(
                        div()
                            .id("settings-trusted-contact-share")
                            .max_h(px(160.))
                            .overflow_y_scroll()
                            .p_3()
                            .rounded_xl()
                            .border_1()
                            .border_color(gpui::Hsla {
                                a: 0.3,
                                ..palette.outline_variant
                            })
                            .bg(palette.surface_bright)
                            .font_family(fonts::MONO)
                            .text_xs()
                            .text_color(palette.on_surface)
                            .child(share.clone()),
                    ),
                    None => el,
                }
            })
            .when_some(screen.trusted_contact_error.clone(), |el, error| {
                el.child(div().text_sm().text_color(palette.error).child(error))
            })
            .when(has_share, |el| {
                el.child(
                    div().flex().justify_end().child(
                        action_button(
                            palette,
                            "copy-trusted-contact-share",
                            tr(Key::CopyEnvelope),
                            window,
                            cx,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| this.copy_trusted_contact_share(cx)),
                        ),
                    ),
                )
            })
            .child(modal_action_row(
                palette,
                "trusted-contact-cancel",
                "trusted-contact-confirm",
                if acknowledging {
                    tr(Key::Saving).into()
                } else {
                    SharedString::from(tr(Key::IveSentIt))
                },
                has_share && !acknowledging,
                window,
                cx,
                |this, cx| this.close_trusted_contact_modal(cx),
                |this, cx| this.acknowledge_trusted_contact(cx),
            )),
    )
}

/// Passphrase prompt for the encrypted `.vela` backup — export (create,
/// passphrase + confirmation) and import (restore, passphrase + repeat).
/// Styled after `security_key_modal`; the passphrase never outlives the
/// modal (inputs are cleared on open and on close).
fn archive_passphrase_modal(
    palette: &Palette,
    screen: &SettingsScreen,
    window: &mut Window,
    cx: &mut Context<SettingsScreen>,
) -> impl IntoElement {
    let is_export = matches!(screen.archive_pending, Some(ArchivePending::Export));
    let busy = screen.archive_busy;

    let cancel_hover = animation::hover_transition("archive-cancel", window, cx);
    let cancel_t = *cancel_hover.evaluate(window, cx);
    let cancel_bg = animation::lerp_hsla(
        palette.surface_container_highest,
        palette.surface_bright,
        cancel_t,
    );

    let confirm_hover = animation::hover_transition("archive-confirm", window, cx);
    let confirm_t = *confirm_hover.evaluate(window, cx);
    let confirm_bg = animation::lerp_hsla(
        palette.primary,
        gpui::Hsla {
            a: 0.9,
            ..palette.primary
        },
        confirm_t,
    );

    div()
        .id("archive-modal-backdrop")
        .absolute()
        .inset_0()
        .occlude()
        .bg(gpui::Hsla {
            a: 0.6,
            h: 0.,
            s: 0.,
            l: 0.,
        })
        .flex()
        .items_center()
        .justify_center()
        .p_4()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| this.close_archive_modal(cx)),
        )
        .child(
            div()
                .id("archive-modal-body")
                .map(|el| crate::keyboard::trap_tab(el, "archive-modal-trap", window, cx))
                .w(px(420.))
                .p_8()
                .rounded_2xl()
                .bg(palette.surface_container)
                .border_1()
                .border_color(gpui::Hsla {
                    a: 0.2,
                    ..palette.outline_variant
                })
                .flex()
                .flex_col()
                .gap_4()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_key_down(crate::keyboard::submit_on_enter(cx, |this, _window, cx| {
                    this.confirm_archive_modal(cx);
                }))
                .child(
                    div()
                        .font_family(fonts::HEADLINE)
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_xl()
                        .text_color(palette.on_surface)
                        .child(if is_export {
                            tr(Key::EncryptedBackup)
                        } else {
                            tr(Key::RestoreBackup)
                        }),
                )
                .child(
                    div()
                        .text_sm()
                        .text_color(palette.on_surface_variant)
                        .child(if is_export {
                            tr(Key::ArchiveExportHint)
                        } else {
                            tr(Key::ArchiveImportHint)
                        }),
                )
                .child(
                    fonts::tracked_text(
                        if is_export {
                            tr(Key::NewPassphraseUpper)
                        } else {
                            tr(Key::PassphraseUpper)
                        },
                        px(10.),
                        0.15,
                    )
                    .text_xs()
                    .text_color(palette.outline),
                )
                .child(
                    text_input("archive-passphrase-input")
                        .state(screen.archive_passphrase_state.downgrade())
                        .placeholder(tr(Key::TagPassphrase))
                        .caret_blink_interval_500ms()
                        .mask_char(Some('*'))
                        .font_family(fonts::MONO)
                        .bg(palette.surface_container_highest)
                        .text_color(palette.on_surface)
                        .caret_color(palette.on_surface)
                        .rounded_lg()
                        .p_3()
                        .w_full()
                        .min_h_auto()
                        .whitespace_nowrap()
                        .overflow_x_scroll(),
                )
                .child(
                    fonts::tracked_text(
                        if is_export {
                            tr(Key::RepeatUpper)
                        } else {
                            tr(Key::PassphraseConfirmUpper)
                        },
                        px(10.),
                        0.15,
                    )
                    .text_xs()
                    .text_color(palette.outline),
                )
                .child(
                    text_input("archive-confirm-input")
                        .state(screen.archive_confirm_state.downgrade())
                        .placeholder(if is_export {
                            tr(Key::RepeatPassphrase)
                        } else {
                            tr(Key::PassphraseAgain)
                        })
                        .caret_blink_interval_500ms()
                        .mask_char(Some('*'))
                        .font_family(fonts::MONO)
                        .bg(palette.surface_container_highest)
                        .text_color(palette.on_surface)
                        .caret_color(palette.on_surface)
                        .rounded_lg()
                        .p_3()
                        .w_full()
                        .min_h_auto()
                        .whitespace_nowrap()
                        .overflow_x_scroll(),
                )
                .when_some(screen.archive_error.clone(), |el, error| {
                    el.child(div().text_sm().text_color(palette.error).child(error))
                })
                .child(
                    div()
                        .flex()
                        .gap_4()
                        .child(
                            div()
                                .id("archive-cancel")
                                .flex_1()
                                .py_3()
                                .rounded_xl()
                                .flex()
                                .items_center()
                                .justify_center()
                                .bg(cancel_bg)
                                .text_color(palette.on_surface)
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .cursor_pointer()
                                .child(tr(Key::Cancel))
                                .on_hover(move |is_hovered, _, cx| {
                                    cancel_hover.update(cx, |v, cx| {
                                        *v = *is_hovered as u8 as f32;
                                        cx.notify();
                                    });
                                })
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.close_archive_modal(cx);
                                    }),
                                ),
                        )
                        .child(
                            div()
                                .id("archive-confirm")
                                .flex_1()
                                .py_3()
                                .rounded_xl()
                                .flex()
                                .items_center()
                                .justify_center()
                                .bg(confirm_bg)
                                .text_color(palette.on_surface)
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .cursor_pointer()
                                .child(if busy {
                                    tr(Key::Working).to_string()
                                } else if is_export {
                                    tr(Key::CreateBackup).to_string()
                                } else {
                                    tr(Key::Restore).to_string()
                                })
                                .on_hover(move |is_hovered, _, cx| {
                                    confirm_hover.update(cx, |v, cx| {
                                        *v = *is_hovered as u8 as f32;
                                        cx.notify();
                                    });
                                })
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _, _, cx| {
                                        this.confirm_archive_modal(cx);
                                    }),
                                ),
                        ),
                ),
        )
}

#[cfg(test)]
mod layout_tests {
    use super::*;
    use crate::modal_test_support as ui;
    use gpui::{point, size, Modifiers, ScrollDelta, ScrollWheelEvent, TestAppContext};

    struct SettingsHost {
        child: gpui::Entity<SettingsScreen>,
    }
    impl Render for SettingsHost {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            div()
                .size_full()
                .pl(px(64.))
                .pt(px(126.))
                .child(self.child.clone())
        }
    }

    #[gpui::test]
    fn settings_categories_stay_reachable_and_controls_align(cx: &mut TestAppContext) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = runtime.enter();
        let directory = tempfile::tempdir().unwrap();
        for (width, height) in [(945., 508.), (640., 480.), (360., 480.), (1280., 720.)] {
            let state = ui::state(&directory);
            let (host, cx) = cx.add_window_view(|_, cx| {
                ui::fonts(cx);
                let child = cx.new(|cx| {
                    let mut screen = SettingsScreen::new(state, cx);
                    let mut settings = Settings::default();
                    settings.user_id = "long-user-id-".repeat(20);
                    settings.server_url =
                        format!("https://{}.example.invalid", "long-host-".repeat(20));
                    screen.settings = Some(settings);
                    screen._pulse_task = Task::ready(());
                    screen._extension_status_task = Task::ready(());
                    screen
                });
                SettingsHost { child }
            });
            cx.simulate_resize(size(px(width), px(height)));
            cx.run_until_parked();
            let navigation = ui::bounds(cx, "Data");
            for category in SettingsCategory::ALL {
                let tab = ui::bounds(cx, category.label());
                cx.simulate_click(tab.center(), Modifiers::default());
                cx.run_until_parked();
                assert_eq!(
                    host.read_with(cx, |host, cx| host.child.read(cx).category),
                    category
                );
                let body = ui::bounds(cx, "settings-scroll");
                let content = ui::bounds(cx, "settings-content");
                assert!(
                    body.size.height > px(100.),
                    "No room for settings at {width}×{height}"
                );
                assert!(content.right() <= px(width) && content.left() >= px(64.));
                if category == SettingsCategory::Data {
                    let mut right = None;
                    let mut previous_bottom = None;
                    for selector in [
                        "export-vault",
                        "export-vault-csv",
                        "export-vault-encrypted",
                        "import-vault",
                        "import-vault-archive",
                    ] {
                        let button = ui::bounds(cx, selector);
                        assert!(
                            button.left() >= content.left() && button.right() <= content.right()
                        );
                        if let Some(edge) = right {
                            assert_eq!(button.right(), edge, "Action columns drift");
                        }
                        if let Some(bottom) = previous_bottom {
                            assert!(button.top() > bottom, "Setting rows overlap");
                        }
                        right = Some(button.right());
                        previous_bottom = Some(button.bottom());
                    }
                }
                cx.simulate_event(ScrollWheelEvent {
                    position: body.center(),
                    delta: ScrollDelta::Pixels(point(px(0.), px(-3000.))),
                    ..Default::default()
                });
                cx.run_until_parked();
                assert_eq!(
                    ui::bounds(cx, "Data"),
                    navigation,
                    "Categories scrolled out of reach"
                );
            }
            // Changing category after scrolling starts its content at the top.
            let tab = ui::bounds(cx, "Sync");
            cx.simulate_click(tab.center(), Modifiers::default());
            cx.run_until_parked();
            assert!(
                ui::bounds(cx, "edit-server-url").top() >= ui::bounds(cx, "settings-scroll").top()
            );
        }
    }
}
