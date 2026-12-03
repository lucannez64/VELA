//! Text produced by VELA's Rust core (errors, toasts, statuses), shown in
//! the active language through the shared catalogue; see
//! [`vela_desktop_core::core_messages`].

use crate::i18n::{lang, Lang};

/// `message` in the active language; unchanged in English or when the
/// catalogue does not know it.
pub fn localize(message: &str) -> String {
    vela_desktop_core::core_messages::localize(message, lang() == Lang::Fr)
}
