//! Language of the text the Rust side of the Tauri app shows itself: the
//! tray menu, its tooltip, and native confirmation dialogs. The webview
//! translates its own text; this follows the same "Language" setting.

use std::sync::atomic::{AtomicBool, Ordering};

use tauri::menu::{Menu, MenuItem};
use tauri::{AppHandle, Wry};
use vela_desktop_core::settings::Language;

static FRENCH: AtomicBool = AtomicBool::new(false);

/// Applies the "Language" setting ("System" follows the OS locale).
pub fn apply(preference: Language) {
    let french = match preference {
        Language::En => false,
        Language::Fr => true,
        Language::System => sys_locale::get_locale()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .starts_with("fr"),
    };
    FRENCH.store(french, Ordering::Relaxed);
}

/// `message` (English text from Rust) in the active language.
pub fn tr(message: &str) -> String {
    vela_desktop_core::core_messages::localize(message, FRENCH.load(Ordering::Relaxed))
}

/// The tray menu, labelled in the active language.
pub fn tray_menu(app: &AppHandle) -> tauri::Result<Menu<Wry>> {
    let open = MenuItem::with_id(app, "open", tr("Open VELA"), true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", tr("Lock Now"), true, None::<&str>)?;
    let sync = MenuItem::with_id(app, "sync", tr("Sync Now"), true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", tr("Quit"), true, None::<&str>)?;
    Menu::with_items(app, &[&open, &lock, &sync, &quit])
}

/// Re-labels the tray after the language changed.
pub fn refresh_tray(app: &AppHandle) {
    if let Some(tray) = app.tray_by_id("main-tray") {
        if let Ok(menu) = tray_menu(app) {
            let _ = tray.set_menu(Some(menu));
        }
        let _ = tray.set_tooltip(Some(tr("VELA — Locked")));
    }
}
