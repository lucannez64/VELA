pub mod api;
pub use uuid::Uuid;
pub use vela_core::rich_items;
pub mod audit;
pub mod biometric;
pub mod breach;
/// The browser-driven login tier: a disposable real browser driven by the core
/// over CDP. Only compiled behind `--features browser-login`. See
/// `security/browser-driven-login-design.md`.
#[cfg(feature = "browser-login")]
pub mod browser;
pub mod clipboard;
pub mod commands;
pub mod core_messages;
pub mod credential_key;
pub mod credential_key_mldsa;
pub mod crypto;
pub mod crypto_provider;
pub mod device;
pub mod favicon;
pub mod host;
pub use vela_import as import;
pub mod ipc;
pub mod ipc_gate;
pub mod ipc_peer;
pub mod js_login;
pub mod login;
pub mod passkey;
pub mod presence;
pub mod rclone;
pub mod recovery;
pub mod session;
pub mod settings;
pub mod share_link;
pub mod sharing;
pub mod store;
pub mod sync;
pub mod token;
pub mod totp;
pub mod vault;
#[cfg(target_os = "linux")]
pub mod wayland_shortcut;
pub mod webauthn;

#[cfg(test)]
mod passkey_rp_test;
#[cfg(test)]
mod perf_bench;
#[cfg(test)]
mod vault_lifecycle_test;

use chrono::Utc;
use parking_lot::RwLock;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::session::RateLimitEntry;
use crate::store::Store;

pub const DEFAULT_SERVER_URL: &str = "";

pub fn normalize_server_url(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        String::new()
    } else {
        trimmed.to_string()
    }
}

/// Validate a user-supplied server URL. Allows empty (offline mode), `https://`
/// anywhere, and plain `http://` only for loopback (`localhost` / `127.0.0.1`
/// / `::1`). Prevents a compromised renderer from redirecting sync traffic
/// (which carries encrypted chunks + a Bearer token) to a plaintext endpoint.
pub fn validate_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("Invalid server URL: {e}"))?;
    match parsed.scheme() {
        "https" => Ok(trimmed.to_string()),
        "http" => {
            let host = parsed.host_str().unwrap_or("");
            let is_loopback =
                host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "[::1]";
            if !is_loopback {
                return Err(
                    "Insecure server URL: plain HTTP is only allowed for localhost / 127.0.0.1"
                        .to_string(),
                );
            }
            Ok(trimmed.to_string())
        }
        other => Err(format!(
            "Unsupported server URL scheme '{other}'; use https:// (or http://localhost)"
        )),
    }
}

pub struct AppState {
    pub session: RwLock<session::Session>,
    pub vault: RwLock<vault::VaultStore>,
    pub crypto: RwLock<Option<crypto::Crypto>>,
    pub store: Arc<Store>,
    pub api: Arc<api::ApiClient>,
    pub server_url: RwLock<String>,
    pub rate_limiter: RwLock<HashMap<String, RateLimitState>>,
    pub token_store: RwLock<token::TokenStore>,
    pub secret_key: token::SecretKey,
    /// True once a browser-extension request has been admitted during this
    /// app session. The extension's native-messaging host is short-lived
    /// (Chrome starts one per message), so this is deliberately *not* cleared
    /// when a connection closes — doing that reported a healthy, idle
    /// extension as missing whenever the user opened Settings.
    pub extension_connected: Arc<AtomicBool>,
    /// Serializes sync runs so local edits and merges cannot interleave.
    pub sync_mutex: tokio::sync::Mutex<()>,
    /// Serializes all sharing snapshots across network awaits and durable commits.
    pub(crate) sharing_mutex: tokio::sync::Mutex<()>,
    /// Wakes the live-sync listener after a local vault mutation so the change
    /// reaches the server without waiting for the next scheduled tick. `Notify`
    /// coalesces a burst of saves into at most one pending wake-up.
    pub vault_changed: tokio::sync::Notify,
    /// Coordinates synchronous secret-file writers with an RMS transition.
    /// Ordinary writers take a read guard before choosing the active crypto;
    /// migration takes the write guard through file rewrite + in-memory swap.
    pub(crate) key_transition_lock: std::sync::RwLock<()>,
    /// Allows only one disposable-browser login ceremony at a time. Both
    /// desktop frontends share this core state, and the owned guard acquired
    /// by `browser::login` releases on return, error, cancellation, or panic.
    #[cfg(feature = "browser-login")]
    pub(crate) browser_login_mutex: Arc<tokio::sync::Mutex<()>>,
    /// Bumped on every lock/unlock. Sync captures it and aborts if it changes
    /// mid-flight (vault locked during sync).
    pub session_generation: AtomicU64,
    /// Master password retained only for the lifetime of a password-unlocked
    /// session. Re-keying needs it to re-wrap the new RMS; keeping it here
    /// avoids persisting a transition key under the retired RMS (which would
    /// defeat rotation). Cleared and zeroized on lock.
    rekey_password: RwLock<Option<zeroize::Zeroizing<String>>>,
    /// Distinct domains plaintext has been released for since the last
    /// unlock. Not persisted: the cap is per unlocked session by design.
    released_domains: RwLock<HashSet<String>>,
    /// An enrollment v3 grant this device opened and is waiting on, with the
    /// fingerprint the user has to pick. Deliberately not persisted: a restart
    /// mid-enrollment should mean starting over, not resuming a comparison the
    /// user never finished.
    pub pending_enrollment: RwLock<Option<commands::enrollment_v3::PendingEnrollment>>,
    /// The grant this device opened, kept so that dismissing and reopening the
    /// enrollment dialog resumes the same one-time code instead of stranding the
    /// joining device, which is sitting on a fingerprint waiting to be picked.
    /// Deliberately not persisted, like `pending_enrollment`: a restart should
    /// cost a fresh grant.
    pub pending_invite: RwLock<Option<commands::enrollment_v3::PendingInvite>>,
    /// The keypair this device generated to join an account, held between
    /// claiming a grant and opening the capsule sealed to it. The private
    /// halves in here never leave the process (audit P-1).
    pub pending_join: RwLock<Option<commands::enrollment_v3::PendingJoin>>,
    /// The toolkit host, registered once at startup by whichever binary is
    /// hosting the core (`TauriHost` or `GpuiHost`). Core code that must put a
    /// question to a human — destructive-action presence gates — reaches the UI
    /// through this, so a gate cannot be forgotten by a new caller: an absent
    /// host means there is nobody to ask, and every gate fails closed.
    host: RwLock<Option<Arc<dyn host::Host>>>,
    /// Cached decrypted audit log keyed by `(session_generation, file_len, mtime_nanos)`
    /// so `record_audit_event` does not re-read, decrypt, and JSON-parse all 1,000
    /// entries on every item action or autofill release.
    pub(crate) audit_cache: RwLock<Option<audit::CachedAuditLog>>,
}

/// How many *distinct* domains one unlock may release plaintext credentials
/// for, in total, across all callers (issue #149, option D).
///
/// No prompt can tell a malicious local process from the browser when the two
/// ask for the same site at the same moment, so the bound a local attacker
/// cannot talk their way past is how much one unlock is worth. A patient
/// enumerator working a candidate-site list burns the cap in seconds and is
/// then done; a human logging into a handful of sites never notices it.
/// Generous on purpose — this converts a silent full-vault drain into a
/// bounded partial one, it does not try to be usable-UX's enemy.
pub const MAX_RELEASED_DOMAINS_PER_UNLOCK: usize = 25;

impl AppState {
    /// Locking the vault resets the per-unlock autofill budget with it
    /// (issue #149, D): the distinct-domain cap is "per unlock", so a
    /// relock starts a fresh budget.
    pub fn clear_release_budget(&self) {
        self.released_domains.write().clear();
    }

    /// Record that plaintext was (about to be) released for `domain`, or
    /// refuse when this unlocked session has already spent its distinct-domain
    /// budget. A repeat release for a domain already served stays free — the
    /// cap bounds how *many different* sites one unlock can be drained for,
    /// not how often the user fills the same one.
    ///
    /// The error text is user-facing: it reaches both the caller's UI and,
    /// through the IPC error response, whoever is reading the screen.
    pub fn try_record_credential_release(&self, domain: &str) -> Result<(), String> {
        let mut released = self.released_domains.write();
        if released.contains(domain) {
            return Ok(());
        }
        if released.len() >= MAX_RELEASED_DOMAINS_PER_UNLOCK {
            return Err(format!(
                "VELA has filled credentials for {MAX_RELEASED_DOMAINS_PER_UNLOCK} different sites since \
                 the last unlock. Lock and unlock the vault to keep filling."
            ));
        }
        released.insert(domain.to_string());
        Ok(())
    }

    pub fn is_extension_connected(&self) -> bool {
        self.extension_connected.load(Ordering::Relaxed)
    }

    /// Note that the browser extension reached this desktop. Sticky for the
    /// lifetime of `AppState` (one app session): the IPC connection itself is
    /// short-lived, so clearing it on disconnect would flap the status.
    pub fn mark_extension_connected(&self) {
        self.extension_connected.store(true, Ordering::Relaxed);
    }

    pub fn bump_session_generation(&self) {
        self.session_generation.fetch_add(1, Ordering::SeqCst);
        *self.audit_cache.write() = None;
    }

    pub fn session_generation(&self) -> u64 {
        self.session_generation.load(Ordering::SeqCst)
    }

    /// Proof that the vault is still unlocked: session active, unexpired, the
    /// crypto context present, and no lock/unlock happened since `generation`.
    pub fn ensure_unlocked_since(&self, generation: u64) -> Result<(), String> {
        if self.session_generation() != generation {
            return Err("Vault locked during sync — aborting".to_string());
        }
        let session = self.session.read();
        if !session.active || session.is_expired() {
            return Err("Vault locked during sync — aborting".to_string());
        }
        drop(session);
        if self.crypto.read().is_none() {
            return Err("Vault locked during sync — aborting".to_string());
        }
        Ok(())
    }

    /// True when the vault is currently unlocked and usable.
    pub fn is_unlocked(&self) -> bool {
        let session = self.session.read();
        session.active && !session.is_expired() && self.crypto.read().is_some()
    }

    /// Hermetic state for tests (unit and the headless `vela-e2e` integration
    /// tests): the store is rooted at `store_dir` (a tempdir) instead of the
    /// real app data dir, so tests never touch the developer's vault, OS
    /// keychain, or app config.
    pub fn for_test(store_dir: &std::path::Path) -> Self {
        let store = Store::new_at(store_dir.to_path_buf()).expect("test store");
        Self {
            session: RwLock::new(session::Session::new()),
            vault: RwLock::new(vault::VaultStore::new()),
            crypto: RwLock::new(None),
            store: Arc::new(store),
            api: Arc::new(api::ApiClient::with_url(String::new())),
            server_url: RwLock::new(String::new()),
            rate_limiter: RwLock::new(HashMap::new()),
            token_store: RwLock::new(token::TokenStore::new()),
            secret_key: token::SecretKey::generate(),
            extension_connected: Arc::new(AtomicBool::new(false)),
            sync_mutex: tokio::sync::Mutex::new(()),
            sharing_mutex: tokio::sync::Mutex::new(()),
            vault_changed: tokio::sync::Notify::new(),
            key_transition_lock: std::sync::RwLock::new(()),
            #[cfg(feature = "browser-login")]
            browser_login_mutex: Arc::new(tokio::sync::Mutex::new(())),
            session_generation: AtomicU64::new(0),
            rekey_password: RwLock::new(None),
            released_domains: RwLock::new(HashSet::new()),
            pending_enrollment: RwLock::new(None),
            pending_invite: RwLock::new(None),
            pending_join: RwLock::new(None),
            host: RwLock::new(None),
            audit_cache: RwLock::new(None),
        }
    }

    /// Put a `for_test` state into the unlocked condition (active session +
    /// crypto context) without going through biometric/password unlock.
    pub fn unlock_for_test(&self, rms: &[u8; 32]) {
        {
            let mut session = self.session.write();
            session.unlock("test-device".to_string(), "test-user".to_string(), 900);
        }
        *self.crypto.write() = Some(crypto::Crypto::new(rms));
    }

    /// Called once at startup by the hosting binary.
    pub fn register_host(&self, host: Arc<dyn host::Host>) {
        *self.host.write() = Some(host);
    }

    pub(crate) fn set_rekey_password(&self, password: Option<String>) {
        *self.rekey_password.write() = password.map(zeroize::Zeroizing::new);
    }

    pub(crate) fn rekey_password(&self) -> Option<zeroize::Zeroizing<String>> {
        self.rekey_password.read().as_ref().cloned()
    }

    /// Put a yes/no question to a human through the host's UI — the same
    /// native-modal channel the passkey presence gate uses, deliberately not a
    /// web-view dialog the requesting renderer could answer itself.
    ///
    /// `title` names the action (the dialog caption); `prompt` is the body.
    /// The caption must say what is being approved — a dialog always titled
    /// like a passkey request would let somebody clicking through captions
    /// approve a vault wipe without ever reading it.
    ///
    /// Fails closed in every direction: no registered host means nobody can be
    /// asked (`None`), a refusal is an answer (`Some(false)`), and only an
    /// explicit approval proceeds. Blocking — waits for a human — so callers
    /// must invoke it off the async runtime.
    pub fn confirm_with_human(&self, title: &str, prompt: &str) -> Result<(), String> {
        let host = self
            .host
            .read()
            .clone()
            .ok_or_else(|| "No way to ask for confirmation; action refused".to_string())?;
        match host.confirm_presence(title, prompt) {
            Some(true) => Ok(()),
            Some(false) => Err("You declined this action.".to_string()),
            None => Err("No way to ask for confirmation; action refused".to_string()),
        }
    }

    /// Persist the current in-memory vault under whichever RMS is authoritative
    /// when this write actually runs. Holding the transition read guard before
    /// reading `crypto` prevents a writer from retaining RMS1 across the RMS2
    /// migration and stranding `vault.enc` after the journal is removed.
    pub(crate) fn persist_current_vault(&self) -> anyhow::Result<()> {
        let _transition = self
            .key_transition_lock
            .read()
            .map_err(|_| anyhow::anyhow!("key transition lock poisoned"))?;
        let crypto = self.crypto.read();
        let crypto = crypto
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("vault is locked"))?;
        // Match `lock_session`'s crypto -> vault order so a concurrent lock
        // cannot hold crypto while waiting on the vault snapshot we own.
        let vault = self.vault.read();
        let result = self.store.save_vault(&vault, crypto);
        if result.is_ok() {
            // A persisted local edit is exactly what live sync exists to push:
            // wake it now instead of waiting for the next scheduled tick. Sync's
            // own writes call `store.save_vault` directly, so this cannot loop.
            self.notify_vault_changed();
        }
        result
    }

    /// Signal that the local vault changed and should reach the server
    /// promptly. Safe from any thread; extra calls while one wake-up is still
    /// pending collapse into a single notification.
    pub fn notify_vault_changed(&self) {
        self.vault_changed.notify_one();
    }
}

struct RateLimitState {
    entry: RateLimitEntry,
    ip_attempts: u32,
    last_ip_attempt: Instant,
}

impl RateLimitState {
    fn new() -> Self {
        Self {
            entry: RateLimitEntry::new(),
            ip_attempts: 0,
            last_ip_attempt: Instant::now(),
        }
    }
}

impl AppState {
    pub fn check_rate_limit(&self, device_id: &str, _ip: &str) -> RateLimitResult {
        let mut limiter = self.rate_limiter.write();
        let now = Instant::now();

        // Bounded memory: drop entries that are neither blocking anyone nor
        // recently active. Without this the map grows by one entry per
        // distinct device_id forever — IPC peers can mint arbitrary ids, so
        // that is a slow leak an attacker can drive.
        //
        // The window comfortably exceeds RateLimitEntry::MAX_BACKOFF_SECS,
        // so a pruned entry can never be one a live block depends on; the
        // only effect of pruning is dropping an attempts counter after a day
        // of total inactivity.
        let now_utc = Utc::now();
        let prune_after = chrono::Duration::hours(24);
        limiter.retain(|_, state| {
            state.entry.is_blocked()
                || now_utc.signed_duration_since(state.entry.last_attempt) < prune_after
        });

        let state = limiter
            .entry(device_id.to_string())
            .or_insert_with(RateLimitState::new);

        if state.entry.is_blocked() {
            return RateLimitResult::Blocked;
        }

        if now.duration_since(state.last_ip_attempt).as_secs() > 60 {
            state.ip_attempts = 0;
        }

        RateLimitResult::Allowed
    }

    pub fn record_failed_attempt(&self, device_id: &str, _ip: &str) {
        let mut limiter = self.rate_limiter.write();
        let state = limiter
            .entry(device_id.to_string())
            .or_insert_with(RateLimitState::new);
        state.entry.record_failure();
        state.ip_attempts += 1;
        state.last_ip_attempt = Instant::now();
    }

    pub fn record_successful_auth(&self, device_id: &str) {
        let mut limiter = self.rate_limiter.write();
        if let Some(state) = limiter.get_mut(device_id) {
            state.entry.record_success();
        }
    }

    /// The cached server auth token, or `None` if the session is inactive,
    /// expired, or never authenticated. Callers must not bypass this by
    /// reading `session.get_server_token()` directly — a token surviving
    /// past auto-lock would let locked-vault commands keep hitting the
    /// server as if still unlocked.
    pub fn get_session_token(&self) -> Option<String> {
        let session = self.session.read();
        if !session.active || session.is_expired() {
            return None;
        }
        session.get_server_token().map(|s| s.to_string())
    }

    pub fn validate_session_token(&self, token: &str) -> Result<token::PasetoToken, String> {
        token::validate_local_token(token, &self.secret_key).map_err(|e| e.to_string())
    }

    // ── Persisted master-password unlock throttle (finding: unthrottled
    //    master-password guessing). Survives restarts; capped at 5 minutes;
    //    reset on success. ────────────────────────────────────────────────

    fn unlock_throttle_path(&self) -> std::path::PathBuf {
        self.store.store_path().join("unlock_throttle.json")
    }

    fn load_unlock_throttle(&self) -> RateLimitEntry {
        let path = self.unlock_throttle_path();
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default()
    }

    fn save_unlock_throttle(&self, entry: &RateLimitEntry) {
        if let Ok(json) = serde_json::to_string(entry) {
            let _ = std::fs::write(self.unlock_throttle_path(), json);
        }
    }

    /// Err with a user-facing message when unlock attempts are throttled.
    pub fn check_unlock_throttle(&self) -> Result<(), String> {
        let entry = self.load_unlock_throttle();
        if entry.is_blocked() {
            return Err(format!(
                "Too many failed attempts. Try again in {}s.",
                entry.blocked_remaining_secs()
            ));
        }
        Ok(())
    }

    pub fn record_unlock_failure(&self) {
        let mut entry = self.load_unlock_throttle();
        entry.record_failure();
        self.save_unlock_throttle(&entry);
    }

    pub fn record_unlock_success(&self) {
        self.save_unlock_throttle(&RateLimitEntry::default());
    }
}

#[derive(Debug, Clone, Copy)]
pub enum RateLimitResult {
    Allowed,
    Blocked,
}
impl Default for AppState {
    fn default() -> Self {
        let store = Store::new().expect("Failed to create store");
        let server_url = store
            .load_settings()
            .ok()
            .and_then(|s| {
                let server_url = normalize_server_url(&s.server_url);
                if server_url.is_empty() {
                    None
                } else {
                    Some(server_url)
                }
            })
            .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
        Self {
            session: RwLock::new(session::Session::new()),
            vault: RwLock::new(vault::VaultStore::new()),
            crypto: RwLock::new(None),
            store: Arc::new(store),
            api: Arc::new(api::ApiClient::with_url(server_url.clone())),
            server_url: RwLock::new(server_url),
            rate_limiter: RwLock::new(HashMap::new()),
            token_store: RwLock::new(token::TokenStore::new()),
            secret_key: token::SecretKey::generate(),
            extension_connected: Arc::new(AtomicBool::new(false)),
            sync_mutex: tokio::sync::Mutex::new(()),
            sharing_mutex: tokio::sync::Mutex::new(()),
            vault_changed: tokio::sync::Notify::new(),
            key_transition_lock: std::sync::RwLock::new(()),
            #[cfg(feature = "browser-login")]
            browser_login_mutex: Arc::new(tokio::sync::Mutex::new(())),
            session_generation: AtomicU64::new(0),
            rekey_password: RwLock::new(None),
            released_domains: RwLock::new(HashSet::new()),
            pending_enrollment: RwLock::new(None),
            pending_invite: RwLock::new(None),
            pending_join: RwLock::new(None),
            host: RwLock::new(None),
            audit_cache: RwLock::new(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_server_url_accepts_empty_and_https() {
        assert_eq!(validate_server_url("").unwrap(), "");
        assert_eq!(validate_server_url("   ").unwrap(), "");
        assert_eq!(
            validate_server_url("https://vault.example.com").unwrap(),
            "https://vault.example.com"
        );
        assert_eq!(
            validate_server_url("  https://vault.example.com:8443/sync ").unwrap(),
            "https://vault.example.com:8443/sync"
        );
    }

    #[test]
    fn validate_server_url_allows_http_only_for_loopback() {
        for ok in [
            "http://localhost",
            "http://localhost:8080",
            "http://127.0.0.1:8080/api",
            "http://[::1]:9000",
        ] {
            assert!(validate_server_url(ok).is_ok(), "{ok} should be allowed");
        }
        for rejected in [
            "http://example.com",
            "http://192.168.1.10",
            "http://vault.internal.lan",
        ] {
            let err = validate_server_url(rejected).unwrap_err();
            assert!(err.contains("Insecure"), "{rejected}: {err}");
        }
    }

    #[test]
    fn validate_server_url_rejects_other_schemes_and_garbage() {
        let err = validate_server_url("ftp://example.com").unwrap_err();
        assert!(err.contains("Unsupported"), "{err}");
        assert!(validate_server_url("not a url at all :::").is_err());
    }

    #[test]
    fn normalize_server_url_trims() {
        assert_eq!(
            normalize_server_url("  https://x.example  "),
            "https://x.example"
        );
        assert_eq!(normalize_server_url("   "), "");
    }

    #[test]
    fn rate_limiter_blocks_after_repeated_failures() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::for_test(dir.path());

        assert!(matches!(
            state.check_rate_limit("dev-1", "ip"),
            RateLimitResult::Allowed
        ));
        for _ in 0..5 {
            state.record_failed_attempt("dev-1", "ip");
        }
        // new() starts at 1 attempt + 5 recorded = 6 > FREE_ATTEMPTS → blocked.
        assert!(matches!(
            state.check_rate_limit("dev-1", "ip"),
            RateLimitResult::Blocked
        ));
        // A different device is unaffected.
        assert!(matches!(
            state.check_rate_limit("dev-2", "ip"),
            RateLimitResult::Allowed
        ));

        state.record_successful_auth("dev-1");
        assert!(matches!(
            state.check_rate_limit("dev-1", "ip"),
            RateLimitResult::Allowed
        ));
    }

    #[test]
    fn session_token_is_none_when_locked_or_expired() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::for_test(dir.path());
        assert!(state.get_session_token().is_none());

        state.unlock_for_test(&crypto::Crypto::generate_rms());
        // Unlocked but no server token yet.
        assert!(state.get_session_token().is_none());

        state.session.write().set_server_token("srv".into());
        assert_eq!(state.get_session_token().as_deref(), Some("srv"));

        state.session.write().lock();
        assert!(
            state.get_session_token().is_none(),
            "locked vault must not hand out tokens"
        );
    }

    #[test]
    fn is_unlocked_and_generation_guard() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::for_test(dir.path());
        assert!(!state.is_unlocked());

        state.unlock_for_test(&crypto::Crypto::generate_rms());
        assert!(state.is_unlocked());

        let generation = state.session_generation();
        assert!(state.ensure_unlocked_since(generation).is_ok());
        state.bump_session_generation();
        assert!(state.ensure_unlocked_since(generation).is_err());

        state.session.write().lock();
        assert!(!state.is_unlocked());
    }

    #[test]
    fn unlock_throttle_persists_across_restarts_and_resets_on_success() {
        let dir = tempfile::tempdir().unwrap();
        let rms = crypto::Crypto::generate_rms();

        let state = AppState::for_test(dir.path());
        state.unlock_for_test(&rms);
        assert!(state.check_unlock_throttle().is_ok());
        for _ in 0..5 {
            state.record_unlock_failure();
        }
        assert!(
            state.check_unlock_throttle().is_err(),
            "6th attempt must throttle"
        );

        // A "restarted" app (fresh AppState over the same store dir) still
        // sees the throttle — it is persisted to disk.
        let restarted = AppState::for_test(dir.path());
        assert!(restarted.check_unlock_throttle().is_err());

        restarted.record_unlock_success();
        assert!(restarted.check_unlock_throttle().is_ok());
    }
}

pub(crate) mod extension_management;
