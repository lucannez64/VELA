//! Process-wide rustls crypto provider for the desktop HTTP clients.
//!
//! `reqwest` is built here with the `*-no-provider` rustls features (see the
//! crate `Cargo.toml`), which means it does **not** bundle a `ring` provider
//! and instead reads the process-level [`rustls::crypto::CryptoProvider`].
//! We install `aws-lc-rs`, which — with rustls's `prefer-post-quantum`
//! feature enabled — advertises the `X25519MLKEM768` hybrid key exchange
//! ahead of classical X25519. That is the whole point of this module: the
//! desktop client negotiates post-quantum-hybrid TLS wherever the peer (e.g.
//! a Cloudflare edge in front of a VELA server) offers it, and falls back to
//! classical X25519 otherwise.
//!
//! `ring`, by contrast, has no ML-KEM, so a `ring`-backed client silently
//! stays classical even against a PQ-capable peer.
//!
//! Every site that builds a `reqwest::Client` calls [`ensure_crypto_provider`]
//! first. It is cheap after the first call and safe to call from any thread:
//! installing a default provider is a one-shot, process-global operation, so
//! it must happen before the first `ClientConfig::builder()` runs or that
//! builder panics with "no process-level CryptoProvider available".

use std::sync::Once;

static INSTALL: Once = Once::new();

/// Install `aws-lc-rs` as the process-wide rustls provider, once.
///
/// Idempotent: the first caller installs it; later callers are a no-op. If
/// some other code already installed a default provider, `install_default`
/// returns `Err` and we leave the existing one in place — we never panic and
/// never override a provider another component chose on purpose.
pub fn ensure_crypto_provider() {
    INSTALL.call_once(|| {
        // Ignore the error: `Err` means a default was already installed, which
        // is fine — we only need *some* provider present before a client is
        // built, and we are not in the business of evicting another's choice.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}
