use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{error, info, warn};

use crate::host::Host;
use crate::vault::VaultItem;
use crate::ipc_peer::PeerIdentity;

const IPC_AUTH_FILE: &str = "ipc_auth.json";
const MAX_IPC_MESSAGE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcMessage {
    pub msg_type: IpcMessageType,
    #[serde(default)]
    pub payload: serde_json::Value,
    #[serde(default)]
    pub capability: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum IpcMessageType {
    #[serde(alias = "AutofillRequest")]
    #[serde(alias = "autofillRequest")]
    AutofillRequest,
    #[serde(alias = "AutofillResponse")]
    #[serde(alias = "autofillResponse")]
    AutofillResponse,
    #[serde(alias = "SaveCredentials")]
    #[serde(alias = "saveCredentials")]
    SaveCredentials,
    #[serde(alias = "SaveResponse")]
    #[serde(alias = "saveResponse")]
    SaveResponse,
    BiometricChallenge,
    BiometricResponse,
    #[serde(alias = "PasskeyCreate")]
    #[serde(alias = "passkeyCreate")]
    PasskeyCreate,
    #[serde(alias = "PasskeyCreateResponse")]
    #[serde(alias = "passkeyCreateResponse")]
    PasskeyCreateResponse,
    #[serde(alias = "PasskeyGet")]
    #[serde(alias = "passkeyGet")]
    PasskeyGet,
    #[serde(alias = "PasskeyGetResponse")]
    #[serde(alias = "passkeyGetResponse")]
    PasskeyGetResponse,
    #[serde(alias = "PasskeyList")]
    #[serde(alias = "passkeyList")]
    PasskeyList,
    #[serde(alias = "PasskeyListResponse")]
    #[serde(alias = "passkeyListResponse")]
    PasskeyListResponse,
    #[serde(alias = "InCoreLogin")]
    #[serde(alias = "inCoreLogin")]
    InCoreLogin,
    #[serde(alias = "InCoreLoginResponse")]
    #[serde(alias = "inCoreLoginResponse")]
    InCoreLoginResponse,
    #[serde(alias = "InCoreLoginCandidates")]
    #[serde(alias = "inCoreLoginCandidates")]
    InCoreLoginCandidates,
    #[serde(alias = "InCoreLoginCandidatesResponse")]
    #[serde(alias = "inCoreLoginCandidatesResponse")]
    InCoreLoginCandidatesResponse,
    #[serde(alias = "TotpCode")]
    #[serde(alias = "totpCode")]
    TotpCode,
    #[serde(alias = "TotpCodeResponse")]
    #[serde(alias = "totpCodeResponse")]
    TotpCodeResponse,
    // Windows system-wide passkey provider (vela-win-passkey). The COM
    // server asks the first one to answer GetLockStatus; the second returns
    // the vault's passkey metadata for the OS autofill cache.
    #[serde(alias = "ProviderStatus")]
    #[serde(alias = "providerStatus")]
    ProviderStatus,
    #[serde(alias = "ProviderStatusResponse")]
    #[serde(alias = "providerStatusResponse")]
    ProviderStatusResponse,
    #[serde(alias = "ProviderSyncCredentials")]
    #[serde(alias = "providerSyncCredentials")]
    ProviderSyncCredentials,
    #[serde(alias = "ProviderSyncCredentialsResponse")]
    #[serde(alias = "providerSyncCredentialsResponse")]
    ProviderSyncCredentialsResponse,
    VaultManage,
    VaultManageResponse,
    SessionStatus,
    SyncStatus,
    OpenVault,
    Ping,
    Pong,
    Error,
}

impl IpcMessage {
    pub fn ping() -> Self {
        Self {
            msg_type: IpcMessageType::Ping,
            payload: serde_json::json!({}),
            capability: None,
        }
    }

    pub fn pong() -> Self {
        Self {
            msg_type: IpcMessageType::Pong,
            payload: serde_json::json!({ "connected": true }),
            capability: None,
        }
    }

    pub fn error(message: String) -> Self {
        Self {
            msg_type: IpcMessageType::Error,
            payload: serde_json::json!({ "message": message }),
            capability: None,
        }
    }
}

pub mod server {
    //! The desktop side of the autofill bridge.
    //!
    //! There is no capability file and no shared secret (issue #149, option
    //! B): the endpoint is a well-known per-user socket/pipe, and the only
    //! caller admitted is the VELA native messaging host binary that a
    //! browser spawned — see [`crate::ipc_gate`] for what that means exactly.

    use super::*;
    use crate::ipc_gate::{authorize_host, is_provider, OsProcessTable};

    pub struct IpcServer;

    impl Default for IpcServer {
        fn default() -> Self {
            Self::new()
        }
    }

    impl IpcServer {
        pub fn new() -> Self {
            Self
        }

        pub async fn start(&self, host: Arc<dyn Host>) {
            // The capability file is gone. Anything left on disk from an
            // earlier version is a stale bearer token plus an endpoint nobody
            // listens on — remove it so nothing keeps treating it as live.
            let legacy = host.state().store.store_path().join(IPC_AUTH_FILE);
            if legacy.exists() {
                match std::fs::remove_file(&legacy) {
                    Ok(()) => info!("Removed legacy {}", IPC_AUTH_FILE),
                    Err(e) => warn!("Could not remove legacy {}: {}", IPC_AUTH_FILE, e),
                }
            }

            let endpoint = well_known_endpoint();

            if let Err(e) = start_platform_server(host, endpoint).await {
                error!("IPC server stopped: {}", e);
            }
        }
    }

    /// Where the native messaging host finds us, on every platform, without
    /// reading any file: a fixed per-user name.
    ///
    /// On Unix this lives under `XDG_RUNTIME_DIR` (a 0700 directory on any
    /// conforming desktop; `/tmp/vela-<uid>` fallback created 0700), so other
    /// users cannot even see the socket. On Windows, named pipes are
    /// session-global, so the username namespaces the pipe.
    #[cfg(unix)]
    fn runtime_dir() -> PathBuf {
        let uid = crate::ipc_peer::current_uid();
        if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
            if !dir.is_empty() {
                return PathBuf::from(dir).join(format!("vela-{uid}"));
            }
        }
        std::env::temp_dir().join(format!("vela-{uid}"))
    }

    #[cfg(unix)]
    fn well_known_endpoint() -> String {
        runtime_dir().join("desktop.sock").to_string_lossy().to_string()
    }

    #[cfg(windows)]
    fn well_known_endpoint() -> String {
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
        let sanitized: String = user
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        format!(r"\\.\pipe\com.vela.VELA.native.{sanitized}")
    }

    #[cfg(not(any(unix, windows)))]
    fn well_known_endpoint() -> String {
        String::new()
    }


    async fn handle_connection<S>(
        mut stream: S,
        host: Arc<dyn Host>,
        peer: PeerIdentity,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        // The gate replaces the old capability check (issue #149, B): who may
        // connect at all is decided here, once, from kernel facts about the
        // peer — not from anything it says.
        if let Err(reason) = authorize_host(&OsProcessTable, &peer) {
            warn!("Refused IPC connection from {}: {}", peer.describe(), reason);
            return Ok(());
        }
        info!("IPC connection accepted from {}", peer.describe());

        // Remember that the extension is installed and talking to us for the
        // rest of this session. The connection is only alive for a single
        // message (the browser starts a fresh native-messaging host each
        // time), so the flag must not be tied to it. The passkey provider is
        // a separate, browser-independent caller and does not count.
        if !peer
            .exe
            .as_deref()
            .is_some_and(crate::ipc_gate::is_provider)
        {
            host.state().mark_extension_connected();
        }

        let message = read_frame(&mut stream).await?;
        let response = match serde_json::from_slice::<IpcMessage>(&message) {
            Ok(message) => process_message(message, &host, &peer).await,
            Err(e) => {
                warn!("Rejected malformed IPC message: {}", e);
                IpcMessage::error("Malformed IPC message".to_string())
            }
        };
        let body = serde_json::to_vec(&response)?;
        write_frame(&mut stream, &body).await?;
        stream.shutdown().await?;
        Ok(())
    }

    async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
        let mut len_bytes = [0u8; 4];
        reader.read_exact(&mut len_bytes).await?;
        let len = u32::from_le_bytes(len_bytes) as usize;
        if len == 0 || len > MAX_IPC_MESSAGE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid IPC frame length",
            ));
        }
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).await?;
        Ok(body)
    }

    async fn write_frame<W: AsyncWrite + Unpin>(
        writer: &mut W,
        body: &[u8],
    ) -> std::io::Result<()> {
        writer.write_all(&(body.len() as u32).to_le_bytes()).await?;
        writer.write_all(body).await?;
        writer.flush().await
    }

    async fn process_message(
        message: IpcMessage,
        host: &Arc<dyn Host>,
        peer: &PeerIdentity,
    ) -> IpcMessage {
        info!("Processing IPC message: {:?}", message.msg_type);

        match message.msg_type {
            IpcMessageType::VaultManage => match crate::extension_management::handle(host, peer, &message.payload).await {
                Ok(payload) => IpcMessage { msg_type: IpcMessageType::VaultManageResponse, payload, capability: None },
                Err(error) => IpcMessage::error(error),
            },
            IpcMessageType::Ping => IpcMessage::pong(),
            IpcMessageType::OpenVault => {
                host.focus_main_window();
                IpcMessage::pong()
            }
            IpcMessageType::AutofillRequest => handle_autofill_request(&message, host, peer).await,
            IpcMessageType::SaveCredentials => handle_save_credentials(&message, host).await,
            IpcMessageType::PasskeyCreate => handle_passkey_create(&message, host, peer).await,
            IpcMessageType::PasskeyGet => handle_passkey_get(&message, host, peer).await,
            IpcMessageType::PasskeyList => handle_passkey_list(&message, host, peer),
            IpcMessageType::ProviderStatus => handle_provider_status(host, peer),
            IpcMessageType::ProviderSyncCredentials => {
                handle_provider_sync_credentials(host, peer)
            }
            IpcMessageType::InCoreLogin => handle_in_core_login(&message, host, peer).await,
            IpcMessageType::InCoreLoginCandidates => {
                handle_in_core_login_candidates(&message, host, peer)
            }
            IpcMessageType::TotpCode => handle_totp_code(&message, host, peer).await,
            _ => IpcMessage::error("Unknown message type".to_string()),
        }
    }

    // ── Passkeys (M7) ────────────────────────────────────────────────────────
    //
    // The autofill path above hands over a reusable password and is bounded by
    // the working set as a result. These three hand over a signature and a
    // little public metadata, and nothing else: no code path below can emit a
    // credential key, which is what makes the model's `credential_never_leaks`
    // hold even for the credential in active use.
    //
    // Both ceremonies run inside `spawn_blocking` because the presence gate
    // puts a modal on screen and waits for a person.

    fn b64url_decode(value: Option<&str>) -> Option<Vec<u8>> {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
        B64URL.decode(value?).ok()
    }

    fn b64url_encode(bytes: &[u8]) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
        B64URL.encode(bytes)
    }

    fn client_data_hash_from(payload: &serde_json::Value) -> Option<[u8; 32]> {
        let raw = b64url_decode(payload.get("client_data_hash").and_then(|v| v.as_str()))?;
        <[u8; 32]>::try_from(raw.as_slice()).ok()
    }

    fn string_list(payload: &serde_json::Value, key: &str) -> Vec<String> {
        payload
            .get(key)
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Ask the human, then run `ceremony`. One token, one ceremony.
    async fn with_presence<T, F>(
        host: &Arc<dyn Host>,
        request: crate::presence::PresenceRequest,
        ceremony: F,
    ) -> Result<T, String>
    where
        F: FnOnce(&Arc<dyn Host>, crate::passkey::PresenceToken) -> Result<T, String>
            + Send
            + 'static,
        T: Send + 'static,
    {
        let host = host.clone();
        tokio::task::spawn_blocking(move || {
            let token = crate::presence::confirm(&host, &request).map_err(|e| e.to_string())?;
            ceremony(&host, token)
        })
        .await
        .unwrap_or_else(|e| Err(format!("Passkey ceremony did not complete: {e}")))
    }

    /// The peer check, restated for passkeys.
    ///
    /// What no caller can forge is the kernel's answer to "who is on the
    /// other end of this socket" — and the connection gate has already used
    /// it to admit only browser-spawned VELA hosts before we get here.
    fn passkey_peer_is_ours(peer: &PeerIdentity) -> Result<(), String> {
        if !peer.is_same_user() {
            return Err("This request did not come from your own session.".to_string());
        }
        Ok(())
    }

    async fn handle_passkey_create(
        message: &IpcMessage,
        host: &Arc<dyn Host>,
        peer: &PeerIdentity,
    ) -> IpcMessage {
        if let Err(reason) = passkey_peer_is_ours(peer) {
            return IpcMessage::error(reason);
        }

        let payload = &message.payload;
        let Some(client_data_hash) = client_data_hash_from(payload) else {
            return IpcMessage::error("Missing or malformed client_data_hash".to_string());
        };
        let rp_id = payload.get("rp_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if rp_id.is_empty() {
            return IpcMessage::error("Missing rp_id".to_string());
        }

        let request = crate::passkey::MakeCredentialRequest {
            rp_id: rp_id.clone(),
            rp_name: payload.get("rp_name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            user_handle: b64url_decode(payload.get("user_handle").and_then(|v| v.as_str()))
                .unwrap_or_default(),
            user_name: payload.get("user_name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            user_display_name: payload
                .get("user_display_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            client_data_hash,
            algorithms: payload
                .get("algorithms")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_i64().map(|n| n as i32)).collect())
                .unwrap_or_default(),
            excluded_credential_ids: string_list(payload, "exclude_credentials"),
            require_user_verification: payload
                .get("require_user_verification")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        };

        let presence = crate::presence::PresenceRequest {
            rp_id,
            requester: peer.describe(),
            kind: crate::presence::CeremonyKind::Register,
        };

        // Kept out of the `move` closure that consumes `request`: the
        // Windows autofill push below needs the same entity fields after
        // the ceremony completes.
        let autofill_source = (
            request.rp_id.clone(),
            request.rp_name.clone(),
            request.user_handle.clone(),
            request.user_name.clone(),
            request.user_display_name.clone(),
        );

        let outcome = with_presence(host, presence, move |host, token| {
            crate::passkey::make_credential(host.state(), &request, token)
                .map_err(|e| e.to_string())
        })
        .await;

        match outcome {
            Ok(response) => {
                host.notify_vault_items_changed();
                // Keep the Windows autofill cache current for passkeys created
                // through the extension path too. Metadata only, best effort:
                // a cache miss degrades autofill, never the ceremony.
                #[cfg(windows)]
                {
                    let (rp_id, rp_name, user_handle, user_name, user_display_name) =
                        autofill_source;
                    let metadata = vela_win_passkey::CredentialMetadata {
                        credential_id: b64url_decode(Some(response.credential_id.as_str()))
                            .unwrap_or_default(),
                        rp_id,
                        rp_name,
                        user_handle,
                        user_name,
                        user_display_name,
                    };
                    if let Err(e) = vela_win_passkey::push_credential_metadata(&[metadata]) {
                        warn!("Could not update OS autofill cache: {}", e);
                    }
                }
                IpcMessage {
                    msg_type: IpcMessageType::PasskeyCreateResponse,
                    payload: serde_json::json!({
                        "success": true,
                        "credential_id": response.credential_id,
                        "attestation_object": b64url_encode(&response.attestation_object),
                        "authenticator_data": b64url_encode(&response.authenticator_data),
                    }),
                    capability: None,
                }
            }
            Err(reason) => {
                warn!("Refused passkey registration for {}: {}", peer.describe(), reason);
                IpcMessage::error(reason)
            }
        }
    }

    async fn handle_passkey_get(
        message: &IpcMessage,
        host: &Arc<dyn Host>,
        peer: &PeerIdentity,
    ) -> IpcMessage {
        if let Err(reason) = passkey_peer_is_ours(peer) {
            return IpcMessage::error(reason);
        }

        let payload = &message.payload;
        let Some(client_data_hash) = client_data_hash_from(payload) else {
            return IpcMessage::error("Missing or malformed client_data_hash".to_string());
        };
        let rp_id = payload.get("rp_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if rp_id.is_empty() {
            return IpcMessage::error("Missing rp_id".to_string());
        }

        // Refuse before prompting when there is nothing to sign with, so a page
        // cannot make the vault nag its owner about sites they have no passkey
        // for. A user trained to dismiss prompts is a user who will dismiss the
        // one that mattered.
        {
            let state = host.state();
            let session_ok = {
                let session = state.session.read();
                session.active && !session.is_expired()
            };
            if !session_ok {
                return IpcMessage::error("Vault is locked".to_string());
            }
            if state.vault.read().passkeys_for_rp(&rp_id).is_empty() {
                return IpcMessage::error("No passkey for this site".to_string());
            }
        }

        let request = crate::passkey::GetAssertionRequest {
            rp_id: rp_id.clone(),
            client_data_hash,
            allow_credential_ids: string_list(payload, "allow_credentials"),
            require_user_verification: payload
                .get("require_user_verification")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        };

        let presence = crate::presence::PresenceRequest {
            rp_id,
            requester: peer.describe(),
            kind: crate::presence::CeremonyKind::Authenticate,
        };

        let outcome = with_presence(host, presence, move |host, token| {
            crate::passkey::get_assertion(host.state(), &request, token).map_err(|e| e.to_string())
        })
        .await;

        match outcome {
            Ok(response) => IpcMessage {
                msg_type: IpcMessageType::PasskeyGetResponse,
                payload: serde_json::json!({
                    "success": true,
                    "credential_id": response.credential_id,
                    "authenticator_data": b64url_encode(&response.authenticator_data),
                    "signature": b64url_encode(&response.signature),
                    "user_handle": b64url_encode(&response.user_handle),
                }),
                capability: None,
            },
            Err(reason) => {
                warn!("Refused passkey assertion for {}: {}", peer.describe(), reason);
                IpcMessage::error(reason)
            }
        }
    }

    /// Which passkeys exist for a relying party — public metadata only.
    ///
    /// The shim uses this to decide whether to offer a passkey at all, without
    /// putting a prompt on screen. Nothing here is secret: the relying party
    /// already knows every field, having issued them.
    fn handle_passkey_list(
        message: &IpcMessage,
        host: &Arc<dyn Host>,
        peer: &PeerIdentity,
    ) -> IpcMessage {
        if let Err(reason) = passkey_peer_is_ours(peer) {
            return IpcMessage::error(reason);
        }

        let rp_id = message
            .payload
            .get("rp_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let state = host.state();
        {
            let session = state.session.read();
            if !session.active || session.is_expired() {
                return IpcMessage {
                    msg_type: IpcMessageType::PasskeyListResponse,
                    payload: serde_json::json!({ "credentials": [], "locked": true }),
                    capability: None,
                };
            }
        }

        let vault = state.vault.read();
        let credentials: Vec<_> = vault
            .passkeys_for_rp(rp_id)
            .into_iter()
            .map(|item| {
                serde_json::json!({
                    "credential_id": item.credential_id(),
                    "user_name": item.username(),
                    "rp_id": item.rp_id(),
                })
            })
            .collect();

        IpcMessage {
            msg_type: IpcMessageType::PasskeyListResponse,
            payload: serde_json::json!({ "credentials": credentials, "locked": false }),
            capability: None,
        }
    }

    // ── Windows passkey provider (vela-win-passkey) ─────────────────────────
    //
    // The COM server needs exactly two things from the desktop: whether the
    // vault is unlocked (GetLockStatus, answered on every Settings page and
    // before every autofill render) and the vault's passkey metadata (the OS
    // keeps its own autofill cache). Both are public metadata — nothing
    // secret crosses this boundary, matching `handle_passkey_list` above.

    /// Only the provider process may ask for the full credential metadata
    /// dump. The connection gate already admitted it by exe identity; this
    /// re-check means a browser-spawned native messaging host — which passes
    /// the same gate — cannot harvest every RP's passkey list in one call.
    fn provider_peer_is_ours(peer: &PeerIdentity) -> Result<(), String> {
        if !peer.is_same_user() {
            return Err("This request did not come from your own session.".to_string());
        }
        let is_provider = peer
            .exe
            .as_deref()
            .map(crate::ipc_gate::is_provider)
            .unwrap_or(false);
        if !is_provider {
            return Err("This endpoint serves only the VELA passkey provider.".to_string());
        }
        Ok(())
    }

    fn handle_provider_status(host: &Arc<dyn Host>, peer: &PeerIdentity) -> IpcMessage {
        if let Err(reason) = provider_peer_is_ours(peer) {
            return IpcMessage::error(reason);
        }
        let state = host.state();
        let locked = {
            let session = state.session.read();
            !session.active || session.is_expired()
        };
        IpcMessage {
            msg_type: IpcMessageType::ProviderStatusResponse,
            payload: serde_json::json!({ "locked": locked }),
            capability: None,
        }
    }

    fn handle_provider_sync_credentials(host: &Arc<dyn Host>, peer: &PeerIdentity) -> IpcMessage {
        if let Err(reason) = provider_peer_is_ours(peer) {
            return IpcMessage::error(reason);
        }
        let state = host.state();
        {
            let session = state.session.read();
            if !session.active || session.is_expired() {
                return IpcMessage {
                    msg_type: IpcMessageType::ProviderSyncCredentialsResponse,
                    payload: serde_json::json!({ "credentials": [], "locked": true }),
                    capability: None,
                };
            }
        }
        let vault = state.vault.read();
        let credentials: Vec<_> = vault
            .by_type(&crate::vault::ItemType::Passkey)
            .into_iter()
            .filter_map(|item| {
                let crate::vault::VaultItem::Passkey {
                    meta,
                    rp_id,
                    rp_name,
                    credential_id,
                    user_handle,
                    user_name,
                    user_display_name,
                    ..
                } = item
                else {
                    return None;
                };
                Some(serde_json::json!({
                    // Metadata only: the private key stays sealed in the vault.
                    "id": meta.id,
                    "credential_id": credential_id,
                    "rp_id": rp_id,
                    "rp_name": rp_name,
                    "user_handle": user_handle,
                    "user_name": user_name,
                    "user_display_name": user_display_name,
                }))
            })
            .collect();

        IpcMessage {
            msg_type: IpcMessageType::ProviderSyncCredentialsResponse,
            payload: serde_json::json!({ "credentials": credentials, "locked": false }),
            capability: None,
        }
    }

    // ── In-core login (M9a) ──────────────────────────────────────────────────
    //
    // The middle rung of the ladder, for sites that have no passkey to offer.
    // `AutofillRequest` below answers "give me the password"; this answers
    // "sign me in", and the difference is that the password stays here. What
    // goes back is the session the site issued — which the model
    // (`m9a_in_core_login.spthy`) is explicit about being in the domain, and
    // which the response therefore annotates with what it is worth.

    /// Which saved logins could sign in to this page — no secrets.
    ///
    /// The same shape as `handle_passkey_list`, and for the same reason: the
    /// caller has to be able to decide whether to offer in-core login at all
    /// without a prompt appearing, and it must be able to do that without the
    /// password. Usernames and item names are already on the user's screen.
    fn handle_in_core_login_candidates(
        message: &IpcMessage,
        host: &Arc<dyn Host>,
        peer: &PeerIdentity,
    ) -> IpcMessage {
        if let Err(reason) = passkey_peer_is_ours(peer) {
            return IpcMessage::error(reason);
        }

        let url = message.payload.get("url").and_then(|v| v.as_str()).unwrap_or("");
        let state = host.state();
        {
            let session = state.session.read();
            if !session.active || session.is_expired() {
                return IpcMessage {
                    msg_type: IpcMessageType::InCoreLoginCandidatesResponse,
                    payload: serde_json::json!({ "candidates": [], "locked": true }),
                    capability: None,
                };
            }
        }

        let vault = state.vault.read();
        let candidates: Vec<_> = vault
            .search_by_domain(url)
            .into_iter()
            .map(|item| {
                serde_json::json!({
                    "item_id": item.id(),
                    "name": item.name(),
                    "username": item.username().unwrap_or_default(),
                    "credential_change_needs_reauth": item.credential_change_needs_reauth(),
                    // So the caller can warn *before* the click. Being told
                    // afterwards that a security key was bypassed is being told
                    // too late to decide anything.
                    "allow_second_factor_downgrade": item.allow_second_factor_downgrade(),
                    // How this site signs in, so the caller can render the
                    // right button and orchestrate the right flow: "form" for
                    // the ordinary page-fetch path, "recipe" for a recipe with
                    // no human gate, "recipe_captcha" for one the browser must
                    // sit through a CAPTCHA for first.
                    "login_mode": crate::login::recipe::mode_for_site(
                        crate::login::site_for_item(item),
                    ),
                })
            })
            .collect();

        IpcMessage {
            msg_type: IpcMessageType::InCoreLoginCandidatesResponse,
            payload: serde_json::json!({ "candidates": candidates, "locked": false }),
            capability: None,
        }
    }

    async fn handle_in_core_login(
        message: &IpcMessage,
        host: &Arc<dyn Host>,
        peer: &PeerIdentity,
    ) -> IpcMessage {
        if let Err(reason) = passkey_peer_is_ours(peer) {
            return IpcMessage::error(reason);
        }

        let payload = &message.payload;
        let item_id = payload
            .get("item_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if item_id.is_empty() {
            // Resolving "the login for this page" here would mean guessing when
            // a user has several accounts on a site, and guessing wrong means
            // signing them in as the wrong person. The caller asks for
            // candidates and picks one.
            return IpcMessage::error("Missing item_id".to_string());
        }
        let login_url = payload
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::to_string);

        // Browser-minted artifacts for a recipe login: the CAPTCHA token the
        // human solved on the page, and the browser's cookie jar for the tab.
        // Both are short-lived and single-use — they are parsed here, used for
        // one submission inside `perform_login`, and never persisted.
        let browser_artifacts = {
            let captcha_token = payload
                .get("captcha_token")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);
            let cookies: Vec<crate::login::BrowserCookie> = serde_json::from_value(
                payload
                    .get("browser_cookies")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!([])),
            )
            .unwrap_or_default();
            if captcha_token.is_none() && cookies.is_empty() {
                None
            } else {
                Some(crate::login::BrowserArtifacts {
                    captcha_token,
                    cookies,
                })
            }
        };

        // Work out the site *before* prompting, and prompt about that site. A
        // prompt naming the item but not the destination would be answerable
        // without knowing where the password is going.
        let (site, item_name) = {
            let state = host.state();
            {
                let session = state.session.read();
                if !session.active || session.is_expired() {
                    return IpcMessage::error("Vault is locked".to_string());
                }
            }
            let vault = state.vault.read();
            let Some(item) = vault.get_item(&item_id) else {
                return IpcMessage::error("No such vault item".to_string());
            };
            match crate::login::site_for_item(item) {
                Some(site) => (site, item.name().to_string()),
                None => {
                    return IpcMessage::error(
                        "That login has no website address saved".to_string(),
                    )
                }
            }
        };

        let presence = crate::presence::PresenceRequest {
            rp_id: site,
            requester: peer.describe(),
            kind: crate::presence::CeremonyKind::SubmitPassword,
        };

        let grant = match with_login_grant(host, presence, item_id.clone()).await {
            Ok(grant) => grant,
            Err(reason) => {
                warn!("Refused in-core login for {}: {}", peer.describe(), reason);
                return IpcMessage::error(reason);
            }
        };

        let request = crate::login::LoginRequest {
            item_id,
            login_url,
            browser: browser_artifacts,
        };
        match crate::login::perform_login(host.state(), &request, grant).await {
            Ok(outcome) => {
                info!("In-core login to {} completed", item_name);
                // Serialising the outcome wholesale is deliberate: the type has
                // no field that can hold a credential, so there is nothing here
                // to filter, and hand-copying fields is how a future field
                // quietly stops being filtered.
                let mut payload = serde_json::to_value(&outcome)
                    .unwrap_or_else(|_| serde_json::json!({}));
                if let Some(object) = payload.as_object_mut() {
                    object.insert("success".to_string(), serde_json::json!(true));
                }
                IpcMessage {
                    msg_type: IpcMessageType::InCoreLoginResponse,
                    payload,
                    capability: None,
                }
            }
            Err(reason) => {
                warn!("In-core login failed for {}: {}", peer.describe(), reason);
                IpcMessage::error(reason.to_string())
            }
        }
    }

    /// Ask the human, then hand back the grant. One approval, one login.
    ///
    /// Separate from [`with_presence`] because the work that spends this token
    /// is `async` — it talks to a website — while the prompt itself blocks a
    /// thread waiting for a person. So the prompt runs in `spawn_blocking` and
    /// the grant is carried out of it, rather than the ceremony running inside.
    async fn with_login_grant(
        host: &Arc<dyn Host>,
        request: crate::presence::PresenceRequest,
        item_id: String,
    ) -> Result<crate::login::LoginGrant, String> {
        let host = host.clone();
        tokio::task::spawn_blocking(move || {
            crate::presence::confirm_login(&host, &request, &item_id).map_err(|e| e.to_string())
        })
        .await
        .unwrap_or_else(|e| Err(format!("Sign-in approval did not complete: {e}")))
    }

    async fn handle_autofill_request(
        message: &IpcMessage,
        host: &Arc<dyn Host>,
        peer: &PeerIdentity,
    ) -> IpcMessage {
        let url = message
            .payload
            .get("domain")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let base_domain = extract_base_domain(&url);
        let user_initiated = message
            .payload
            .get("user_initiated")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        // Cards and identities apply across sites. Their release is explicit
        // and is still audited against the destination domain. Login queries
        // retain their domain matching behaviour.
        let credential_type = message
            .payload
            .get("credential_type")
            .and_then(|v| v.as_str());
        let wants_cards = credential_type == Some("card");
        let wants_identities = credential_type == Some("identity");
        let state = host.state();

        {
            let session = state.session.read();
            if !session.active || session.is_expired() {
                if user_initiated {
                    host.focus_main_window();
                }
                return autofill_response(Vec::new(), true);
            }
        }

        // Plain autofill releases on the connection gate plus the unlocked,
        // non-idle session — no biometric, password, or approval prompt. The
        // gate (`ipc_gate`) already admitted only a browser-spawned VELA host
        // running as this user, and the session check above refused a locked
        // or idle-expired vault (auto-lock is what bounds this, not a prompt:
        // a prompt per fill trains reflexive approval, and a prompt that
        // cannot name its caller gates less than it appears to). What still
        // bounds a co-resident caller is below: the per-unlock distinct-domain
        // cap, a mandatory audit entry per release, and a toast naming both
        // halves. Ceremonies that hand out more than a fill — passkey
        // signatures and in-core logins, which sign the user in elsewhere —
        // still ask the human every time through `crate::presence`.
        let vault = state.vault.read();
        let items: Vec<VaultItem> = if wants_cards || wants_identities {
            vault
                .items_snapshot()
                .iter()
                .filter(|item| match item {
                    VaultItem::CreditCard { .. } => wants_cards,
                    VaultItem::Identity { .. } => wants_identities,
                    _ => false,
                })
                .cloned()
                .collect()
        } else {
            vault
                .search_by_domain(&url)
                .into_iter()
                .cloned()
                .collect()
        };
        if user_initiated {
            if !items.is_empty() {
                // Blast-radius limits (issue #149, D). No prompt can tell a
                // hostile same-uid process from the browser when both ask for
                // the same site at the same instant, so what bounds that
                // attacker instead: how many *distinct* domains one unlock is
                // worth, and how loud each release is. Both fire only when
                // something was actually released — a miss matches nothing.
                // A card is keyed to the page it was filled on (the release is
                // what is being bounded, not the card), so this is unchanged.
                let release_key = if base_domain.is_empty() {
                    "card-fill"
                } else {
                    base_domain.as_str()
                };
                drop(vault);
                if let Err(reason) = state.try_record_credential_release(release_key) {
                    warn!(
                        "Per-unlock domain cap reached at '{release_key}' for {}",
                        peer.describe()
                    );
                    return IpcMessage::error(reason);
                }
                // The audit entry is not decoration: its guarantee is that
                // every release leaves durable evidence. If it cannot be
                // written, the release does not happen — a credential handed
                // out with no record of it is exactly what these limits exist
                // to prevent. (The cap budget was already spent above; that
                // is the conservative order.)
                if let Err(audit_error) = crate::audit::record_audit_event_checked(
                    &state,
                    crate::audit::AuditAction::CredentialReleased {
                        caller: peer.describe(),
                        domain: release_key.to_string(),
                    },
                ) {
                    warn!(
                        "Refused plaintext release for '{release_key}' to {}: audit write failed: {audit_error}",
                        peer.describe()
                    );
                    return IpcMessage::error(
                        "Credential not filled: the activity log could not be updated. \
                         Check disk space and try again."
                            .to_string(),
                    );
                }
                if wants_cards {
                    host.show_toast(&format!("Filled a card for {}", peer.describe()));
                } else {
                    host.show_toast(&format!("Filled {base_domain} for {}", peer.describe()));
                }
            }
            if wants_identities {
                let values: Vec<_> = items.iter().map(|item| match item {
                    VaultItem::Identity { meta, first_name, last_name, .. } => {
                        let details = meta.rich.identity_details.as_ref();
                        let addresses: Vec<_> = details.into_iter().flat_map(|d| &d.addresses).map(|a| serde_json::json!({
                            "id": a.id, "label": a.label, "line1": a.line1, "line2": a.line2,
                            "city": a.city, "region": a.region, "postalCode": a.postal_code,
                            "countryCode": a.country_code,
                        })).collect();
                        serde_json::json!({
                            "item_type": "identity", "id": meta.id, "name": meta.name,
                            "firstName": first_name, "lastName": last_name,
                            "middleName": details.and_then(|d| d.middle_name.as_ref()),
                            "email": details.and_then(|d| d.email.as_ref()),
                            "phone": details.and_then(|d| d.phone.as_ref()),
                            "company": details.and_then(|d| d.company.as_ref()), "addresses": addresses,
                        })
                    },
                    _ => serde_json::Value::Null,
                }).collect();
                return autofill_value_response(serde_json::json!(values), false);
            }
            return autofill_response(items, false);
        }

        let metadata: Vec<_> = items
            .iter()
            .map(|item| match item {
                VaultItem::Login { .. } => serde_json::json!({
                    "item_type": "login",
                    "id": item.id(),
                    "name": item.name(),
                    "username": item.username(),
                    "url": item.url(),
                }),
                VaultItem::CreditCard { number, exp, cardholder_name, .. } => serde_json::json!({
                    "item_type": "creditCard",
                    "id": item.id(),
                    "name": item.name(),
                    "exp": exp,
                    "last4": number.chars().filter(|c| c.is_ascii_digit()).collect::<String>().chars().rev().take(4).collect::<String>().chars().rev().collect::<String>(),
                    "cardholder_name": cardholder_name,
                }),
                VaultItem::Identity { meta, .. } => serde_json::json!({
                    "item_type": "identity", "id": meta.id, "name": meta.name,
                    "addresses": meta.rich.identity_details.as_ref().map(|d| d.addresses.iter().map(|a| serde_json::json!({"id":a.id, "label":a.label})).collect::<Vec<_>>()).unwrap_or_default(),
                }),
                other => serde_json::json!({
                    "item_type": "item",
                    "id": other.id(),
                    "name": other.name(),
                }),
            })
            .collect();
        autofill_value_response(serde_json::Value::Array(metadata), false)
    }

    /// Release a single one-time authenticator code for a login.
    ///
    /// Deliberately returns the *code*, never the standing TOTP secret. The
    /// extension needs a fresh code on the OTP step and in the popup, and
    /// handing it the secret (as the plain user-initiated autofill path still
    /// does) would widen the secret surface for a value that expires in
    /// seconds. Scoping is the same as a password release: the login must be a
    /// login that matches the caller's current domain, and the release leaves a
    /// durable audit entry.
    async fn handle_totp_code(
        message: &IpcMessage,
        host: &Arc<dyn Host>,
        peer: &PeerIdentity,
    ) -> IpcMessage {
        let item_id = message
            .payload
            .get("item_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let url = message
            .payload
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let base_domain = extract_base_domain(url);
        let state = host.state();

        {
            let session = state.session.read();
            if !session.active || session.is_expired() {
                return totp_code_response(None, Some("Vault is locked"));
            }
        }

        // Match by URL first, exactly like `handle_autofill_request`: an id
        // alone must not let a caller pull a code for a login that belongs to
        // another site.
        let secret = if base_domain.is_empty() {
            None
        } else {
            let vault = state.vault.read();
            vault
                .search_by_domain(url)
                .into_iter()
                .find(|item| item.id() == item_id)
                .and_then(|item| match item {
                    VaultItem::Login { totp: Some(secret), .. } if !secret.is_empty() => {
                        Some(secret.clone())
                    }
                    _ => None,
                })
        };

        let Some(secret) = secret else {
            return totp_code_response(None, Some("No authenticator code for this login"));
        };

        let totp = match crate::totp::generate_totp(secret) {
            Ok(totp) => totp,
            Err(_) => {
                return totp_code_response(None, Some("Could not generate an authenticator code"))
            }
        };

        // Same guarantee as a password release: if the evidence cannot be
        // written, the value is not handed out.
        let audit_domain = if base_domain.is_empty() {
            "totp-code".to_string()
        } else {
            base_domain.clone()
        };
        if let Err(audit_error) = crate::audit::record_audit_event_checked(
            &state,
            crate::audit::AuditAction::CredentialReleased {
                caller: peer.describe(),
                domain: audit_domain,
            },
        ) {
            warn!(
                "Refused TOTP code for '{base_domain}' to {}: audit write failed: {audit_error}",
                peer.describe()
            );
            return totp_code_response(
                None,
                Some("Authenticator code not released: the activity log could not be updated."),
            );
        }

        totp_code_response(Some(totp), None)
    }

    fn totp_code_response(code: Option<crate::totp::TotpCode>, error: Option<&str>) -> IpcMessage {
        let payload = match code {
            Some(totp) => serde_json::json!({
                "success": true,
                "code": totp.code,
                "remaining_secs": totp.remaining_secs,
                "period": totp.period,
            }),
            None => serde_json::json!({
                "success": false,
                "error": error.unwrap_or("Could not generate an authenticator code"),
            }),
        };
        IpcMessage {
            msg_type: IpcMessageType::TotpCodeResponse,
            payload,
            capability: None,
        }
    }

    async fn handle_save_credentials(message: &IpcMessage, host: &Arc<dyn Host>) -> IpcMessage {
        let payload = &message.payload;
        let username = payload
            .get("username")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let password = payload
            .get("password")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let url = payload
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        // Kept raw: on the update path an absent/empty name means "keep the
        // existing", and only the create path below defaults it to the domain.
        let name = payload
            .get("name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        // An `item_id` turns the save into an update: the browser's
        // "password changed — update item?" prompt sends the id of the login
        // whose password was replaced. Absent, this stays a plain create.
        let item_id = payload
            .get("item_id")
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        if password.is_empty() {
            return save_response(false, None, Some("Password is required".to_string()));
        }

        let state = host.state();

        // Require an active, unlocked session. If the vault is locked, surface the
        // window so the user can unlock, mirroring the autofill flow.
        let device_id = {
            let session = state.session.read();
            if !session.active || session.is_expired() {
                host.focus_main_window();
                return save_response(false, None, Some("Vault is locked".to_string()));
            }
            session.device_id.clone()
        };

        if state.crypto.read().is_none() {
            host.focus_main_window();
            return save_response(false, None, Some("Vault is locked".to_string()));
        }

        if let Some(id) = item_id {
            return update_login_credentials(
                &state,
                host.as_ref(),
                device_id.as_deref(),
                &id,
                name,
                username,
                password,
                url,
            )
            .await;
        }

        let now = chrono::Utc::now();
        let new_item = VaultItem::Login {
            meta: crate::vault::VaultMeta {
                rich: Default::default(),
                id: uuid::Uuid::new_v4().to_string(),
                name: if name.is_empty() {
                    extract_base_domain(&url)
                } else {
                    name
                },
                notes: None,
                created_at: now,
                updated_at: now,
                last_modified_device: device_id,
                favorite: false,
                shared: false,
                share_recipient: None,
            },
            url,
            username,
            pass: password,
            totp: None,
            app_ids: Vec::new(),
            credential_change_needs_reauth: None,
            allow_second_factor_downgrade: None,
        };

        {
            let mut vault = state.vault.write();
            vault.add_item(new_item.clone());
        }

        // Persist the encrypted vault to disk.
        if let Err(e) = state.persist_current_vault() {
            error!("Failed to persist vault after save: {}", e);
            return save_response(false, None, Some("Failed to save vault".to_string()));
        }

        crate::audit::record_audit_event(
            state,
            crate::audit::AuditAction::ItemAdded {
                item_type: "login".to_string(),
            },
        );

        host.notify_vault_items_changed();

        save_response(true, Some(new_item.id().to_string()), None)
    }

    /// Replace a login's password from the browser's "password changed"
    /// prompt. Deliberately narrow: only username, password, url and (if the
    /// caller supplied one) name move; TOTP, notes, app ids, favorite and
    /// share state are kept — a browser capture never sees them, and wiping
    /// them because the prompt did not send them would be data loss.
    async fn update_login_credentials(
        state: &Arc<crate::AppState>,
        host: &dyn Host,
        device_id: Option<&str>,
        item_id: &str,
        name: String,
        username: String,
        password: String,
        url: String,
    ) -> IpcMessage {
        let now = chrono::Utc::now();
        let mut vault = state.vault.write();

        // Guard on a shared borrow first: type and share state, plus the name
        // to keep if the prompt sent an empty one.
        let existing_name = match vault.get_item(item_id) {
            None => {
                return save_response(false, None, Some("Item not found".to_string()));
            }
            Some(item) if !matches!(item, VaultItem::Login { .. }) => {
                return save_response(false, None, Some("Item is not a login".to_string()));
            }
            Some(item) if item.is_received_share() => {
                return save_response(
                    false,
                    None,
                    Some("Cannot modify a received shared item".to_string()),
                );
            }
            Some(item) => item.meta().name.clone(),
        };
        let effective_name = if name.is_empty() { existing_name } else { name };

        // In-place edit: `VaultItem` implements `Drop` (secret zeroisation),
        // so the item cannot be taken apart and rebuilt. `get_item_mut` bumps
        // the vault generation, which is what sync watches.
        let Some(VaultItem::Login {
            meta,
            url: item_url,
            username: item_username,
            pass: item_pass,
            ..
        }) = vault.get_item_mut(item_id)
        else {
            return save_response(false, None, Some("Item not found".to_string()));
        };

        let matched_additional_only = !item_url.is_empty()
            && !crate::vault::urls_match(&url, item_url)
            && meta
                .rich
                .additional_urls
                .as_deref()
                .is_some_and(|urls| urls.iter().any(|u| u.matches_url(&url)));

        *item_pass = password;
        *item_username = username;
        if !matched_additional_only {
            *item_url = url;
        }
        meta.name = effective_name;
        meta.updated_at = now;
        meta.last_modified_device = device_id.map(|s| s.to_string());
        drop(vault);

        if let Err(e) = state.persist_current_vault() {
            error!("Failed to persist vault after update: {}", e);
            return save_response(false, None, Some("Failed to save vault".to_string()));
        }

        crate::audit::record_audit_event(
            state,
            crate::audit::AuditAction::ItemUpdated {
                item_type: "login".to_string(),
            },
        );

        host.notify_vault_items_changed();

        save_response(true, Some(item_id.to_string()), None)
    }

    fn save_response(success: bool, id: Option<String>, error: Option<String>) -> IpcMessage {
        IpcMessage {
            msg_type: IpcMessageType::SaveResponse,
            payload: serde_json::json!({
                "success": success,
                "id": id,
                "error": error,
            }),
            capability: None,
        }
    }

    fn autofill_response(items: Vec<VaultItem>, requires_biometric: bool) -> IpcMessage {
        autofill_value_response(serde_json::json!(items), requires_biometric)
    }

    fn autofill_value_response(items: serde_json::Value, requires_biometric: bool) -> IpcMessage {
        IpcMessage {
            msg_type: IpcMessageType::AutofillResponse,
            payload: serde_json::json!({
                "items": items,
                "requires_biometric": requires_biometric
            }),
            capability: None,
        }
    }

    #[cfg(windows)]
    async fn start_platform_server(
        host: Arc<dyn Host>,
        endpoint: String,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use tokio::net::windows::named_pipe::ServerOptions;
        use tokio::time::{sleep, Duration};

        info!("IPC server listening on Windows named pipe");

        loop {
            let server = match ServerOptions::new()
                .reject_remote_clients(true)
                .create(&endpoint)
            {
                Ok(server) => server,
                Err(e) => {
                    error!("Failed to create IPC named pipe server: {}", e);
                    sleep(Duration::from_millis(250)).await;
                    continue;
                }
            };

            if let Err(e) = server.connect().await {
                error!("IPC named pipe connect failed: {}", e);
                sleep(Duration::from_millis(100)).await;
                continue;
            }

            let host = host.clone();
            let peer = crate::ipc_peer::identify_named_pipe(&server);
            tokio::spawn(async move {
                if let Err(e) = handle_connection(server, host.clone(), peer).await {
                    error!("IPC connection error: {}", e);
                }
            });
        }
    }

    #[cfg(unix)]
    async fn start_platform_server(
        host: Arc<dyn Host>,
        endpoint: String,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use tokio::net::UnixListener;
        use tokio::time::{sleep, Duration};

        // The socket sits in its own per-user directory (0700), so other
        // users cannot even attempt to connect to it. Creating it here rather
        // than assuming it exists is what makes the `/tmp/vela-<uid>` fallback
        // safe; if the directory exists but is not ours, binding would still
        // work only for someone who could write there — refuse that loudly.
        {
            let dir = runtime_dir();
            match std::fs::create_dir_all(&dir) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ =
                            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                    }
                }
                Err(e) => {
                    return Err(format!("could not create IPC runtime dir {}: {e}", dir.display()).into());
                }
            }
        }

        let _ = std::fs::remove_file(&endpoint);
        let listener = UnixListener::bind(&endpoint)?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&endpoint, std::fs::Permissions::from_mode(0o600))?;
        }
        info!("IPC server listening on Unix domain socket");

        loop {
            let (stream, _) = match listener.accept().await {
                Ok(connection) => connection,
                Err(e) => {
                    error!("IPC unix socket accept failed: {}", e);
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let peer = crate::ipc_peer::identify_unix(&stream);
            // The gate refuses same-user strangers anyway; this early check
            // just avoids handing another user's connection to it at all.
            if !peer.is_same_user() {
                warn!("Refused IPC connection from another user: {}", peer.describe());
                continue;
            }
            let host = host.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_connection(stream, host.clone(), peer).await {
                    error!("IPC connection error: {}", e);
                }
            });
        }
    }

    #[cfg(not(any(windows, unix)))]
    async fn start_platform_server(
        _host: Arc<dyn Host>,
        _endpoint: String,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Err("No supported local IPC transport for this platform".into())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::crypto::Crypto;
        use crate::vault::{VaultItem, VaultMeta};
        use crate::AppState;
        use std::sync::atomic::{AtomicI8, AtomicUsize, Ordering};

        /// A peer identical to what the kernel reports for a genuine local
        /// connection: this process, running as this user.
        fn test_peer() -> PeerIdentity {
            PeerIdentity {
                pid: Some(std::process::id()),
                uid: Some(crate::ipc_peer::current_uid()),
                exe: std::env::current_exe().ok(),
            }
        }

        struct MockHost {
            state: Arc<AppState>,
            focus_calls: AtomicUsize,
            quick_search_calls: AtomicUsize,
            notify_calls: AtomicUsize,
            /// Messages handed to `show_toast`, oldest first.
            toasts: std::sync::Mutex<Vec<String>>,
            /// What this host answers when asked to confirm presence:
            /// -1 = cannot ask at all, 0 = the user declined, 1 = approved.
            /// Defaults to "cannot ask", so a test that wants a ceremony to
            /// succeed has to say so.
            presence_answer: AtomicI8,
            presence_prompts: AtomicUsize,
        }

        impl MockHost {
            fn new(unlocked: bool) -> (tempfile::TempDir, Arc<Self>) {
                let dir = tempfile::tempdir().unwrap();
                let state = Arc::new(AppState::for_test(dir.path()));
                if unlocked {
                    state.unlock_for_test(&Crypto::generate_rms());
                }
                let host = Arc::new(Self {
                    state,
                    focus_calls: AtomicUsize::new(0),
                    quick_search_calls: AtomicUsize::new(0),
                    notify_calls: AtomicUsize::new(0),
                    toasts: std::sync::Mutex::new(Vec::new()),
                    presence_answer: AtomicI8::new(-1),
                    presence_prompts: AtomicUsize::new(0),
                });
                (dir, host)
            }

            fn focuses(&self) -> usize {
                self.focus_calls.load(Ordering::SeqCst)
            }

            fn notifies(&self) -> usize {
                self.notify_calls.load(Ordering::SeqCst)
            }

            fn toasts(&self) -> Vec<String> {
                self.toasts.lock().unwrap().clone()
            }

            fn set_presence_answer(&self, answer: Option<bool>) {
                self.presence_answer.store(
                    match answer {
                        None => -1,
                        Some(false) => 0,
                        Some(true) => 1,
                    },
                    Ordering::SeqCst,
                );
            }

            /// How many times the user was actually asked.
            fn presence_prompts(&self) -> usize {
                self.presence_prompts.load(Ordering::SeqCst)
            }
        }

        impl Host for MockHost {
            fn state(&self) -> &Arc<AppState> {
                &self.state
            }
            fn focus_main_window(&self) {
                self.focus_calls.fetch_add(1, Ordering::SeqCst);
            }
            fn app_identifier(&self) -> String {
                "com.vela.test".into()
            }
            fn open_quick_search(&self) {
                self.quick_search_calls.fetch_add(1, Ordering::SeqCst);
            }
            fn notify_vault_items_changed(&self) {
                self.notify_calls.fetch_add(1, Ordering::SeqCst);
            }
            fn show_toast(&self, message: &str) {
                self.toasts.lock().unwrap().push(message.to_string());
            }
            fn confirm_presence(&self, _title: &str, _prompt: &str) -> Option<bool> {
                self.presence_prompts.fetch_add(1, Ordering::SeqCst);
                match self.presence_answer.load(Ordering::SeqCst) {
                    1 => Some(true),
                    0 => Some(false),
                    _ => None,
                }
            }
        }

        /// Capability is still accepted on the wire (older callers may send it)
        /// but is ignored — the connection gate decides everything now.
        fn message(msg_type: IpcMessageType, payload: serde_json::Value, _capability: &str) -> IpcMessage {
            IpcMessage { msg_type, payload, capability: Some(_capability.into()) }
        }

        #[tokio::test]
        async fn frames_roundtrip() {
            let (mut a, mut b) = tokio::io::duplex(64);
            write_frame(&mut a, b"hello ipc").await.unwrap();
            let got = read_frame(&mut b).await.unwrap();
            assert_eq!(got, b"hello ipc");
        }

        #[tokio::test]
        async fn frames_reject_bad_lengths() {
            // Zero-length frame.
            let (mut a, mut b) = tokio::io::duplex(64);
            a.write_all(&0u32.to_le_bytes()).await.unwrap();
            assert!(read_frame(&mut b).await.is_err());

            // Over the 1 MiB cap — rejected from the header alone.
            let (mut a, mut b) = tokio::io::duplex(64);
            a.write_all(&((MAX_IPC_MESSAGE_BYTES + 1) as u32).to_le_bytes())
                .await
                .unwrap();
            assert!(read_frame(&mut b).await.is_err());
        }

        #[tokio::test]
        async fn no_capability_file_and_a_well_known_endpoint() {
            // The old scheme's whole point was a per-boot random endpoint plus
            // a bearer token in ipc_auth.json. Option B removes both: the
            // endpoint is derivable without reading anything.
            let (_dir, _mock) = MockHost::new(false);

            let endpoint = super::server::well_known_endpoint();
            assert!(
                !endpoint.contains("ipc_auth"),
                "endpoint must not be tied to any auth file: {endpoint}"
            );

            #[cfg(unix)]
            {
                let path = std::path::Path::new(&endpoint);
                assert_eq!(path.file_name().unwrap(), "desktop.sock");
                // The directory name carries our uid, so two users never share.
                let dir = path.parent().unwrap();
                assert!(
                    dir.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .contains(&crate::ipc_peer::current_uid().to_string()),
                    "runtime dir {dir:?} must be namespaced by uid"
                );
            }
        }

        #[tokio::test]
        async fn the_capability_field_is_dead_wire_weight() {
            // Older callers still send a capability; it is accepted and
            // ignored. What decides everything now is the connection gate,
            // covered in ipc_gate's own tests.
            let (_dir, host) = MockHost::new(false);
            let host: Arc<dyn Host> = host;

            let no_cap = IpcMessage { msg_type: IpcMessageType::Ping, payload: serde_json::json!({}), capability: None };
            let resp = process_message(no_cap, &host, &test_peer()).await;
            assert_eq!(resp.msg_type, IpcMessageType::Pong);

            let wrong = message(IpcMessageType::Ping, serde_json::json!({}), "nope");
            let resp = process_message(wrong, &host, &test_peer()).await;
            assert_eq!(resp.msg_type, IpcMessageType::Pong);
        }

        #[tokio::test]
        async fn ping_pong_and_open_vault() {
            let (_dir, mock) = MockHost::new(false);
            let host: Arc<dyn Host> = mock.clone();

            let resp = process_message(message(IpcMessageType::Ping, serde_json::json!({}), "cap"), &host, &test_peer()).await;
            assert_eq!(resp.msg_type, IpcMessageType::Pong);
            assert_eq!(resp.payload["connected"], true);

            let resp = process_message(message(IpcMessageType::OpenVault, serde_json::json!({}), "cap"), &host, &test_peer()).await;
            assert_eq!(resp.msg_type, IpcMessageType::Pong);
            assert_eq!(mock.focuses(), 1, "open_vault surfaces the main window");

            let resp = process_message(
                message(IpcMessageType::BiometricChallenge, serde_json::json!({}), "cap"),
                &host,
                &test_peer(),
            )
            .await;
            assert_eq!(resp.payload["message"], "Unknown message type");
        }

        /// Strangers never reach `process_message`: the connection gate
        /// (`authorize_host`, run once in `handle_connection`) refuses them
        /// first. Plain autofill performs no per-message peer check — the peer
        /// it sees already passed the gate at connect time. The gate's own
        /// decisions are covered by `ipc_gate`'s unit tests and end-to-end by
        /// `vela-nm-host`'s `e2e` test; this pins the layering from the inside.
        #[tokio::test]
        async fn a_stranger_is_refused_before_any_message_is_read() {
            let (_dir, mock) = MockHost::new(true);
            let host: Arc<dyn Host> = mock.clone();
            let stranger = PeerIdentity { pid: Some(1), uid: Some(crate::ipc_peer::current_uid() + 1), exe: None };

            let (client, server) = tokio::io::duplex(64);
            handle_connection(server, host, stranger).await.unwrap();

            let mut client = client;
            assert!(
                read_frame(&mut client).await.is_err(),
                "a refused connection must answer nothing"
            );
            assert!(
                !mock.state.is_extension_connected(),
                "a refused connection must not mark the extension as connected"
            );
        }

        /// The wire names are the contract with the native messaging host,
        /// which matches on these strings. A rename here that is not mirrored
        /// there breaks passkeys silently — the host just stops recognising the
        /// reply — so pin them.
        #[test]
        fn passkey_message_types_have_the_wire_names_the_native_host_expects() {
            let name = |t: IpcMessageType| serde_json::to_string(&t).unwrap();

            assert_eq!(name(IpcMessageType::PasskeyCreate), "\"passkey_create\"");
            assert_eq!(
                name(IpcMessageType::PasskeyCreateResponse),
                "\"passkey_create_response\""
            );
            assert_eq!(name(IpcMessageType::PasskeyGet), "\"passkey_get\"");
            assert_eq!(name(IpcMessageType::PasskeyGetResponse), "\"passkey_get_response\"");
            assert_eq!(name(IpcMessageType::PasskeyList), "\"passkey_list\"");
            assert_eq!(
                name(IpcMessageType::PasskeyListResponse),
                "\"passkey_list_response\""
            );

            for alias in ["\"passkey_get\"", "\"PasskeyGet\"", "\"passkeyGet\""] {
                let parsed: IpcMessageType = serde_json::from_str(alias).unwrap();
                assert_eq!(parsed, IpcMessageType::PasskeyGet, "alias {alias}");
            }
        }

        /// The provider's wire names are the contract with
        /// `vela-win-passkey`'s `desktop.rs`, which sends
        /// `provider_status` / `provider_sync_credentials` and matches the
        /// `<name>_response` replies. Pin them the same way.
        #[test]
        fn provider_message_types_have_the_wire_names_the_provider_expects() {
            let name = |t: IpcMessageType| serde_json::to_string(&t).unwrap();

            assert_eq!(name(IpcMessageType::ProviderStatus), "\"provider_status\"");
            assert_eq!(
                name(IpcMessageType::ProviderStatusResponse),
                "\"provider_status_response\""
            );
            assert_eq!(
                name(IpcMessageType::ProviderSyncCredentials),
                "\"provider_sync_credentials\""
            );
            assert_eq!(
                name(IpcMessageType::ProviderSyncCredentialsResponse),
                "\"provider_sync_credentials_response\""
            );

            for alias in ["\"providerStatus\"", "\"ProviderStatus\""] {
                let parsed: IpcMessageType = serde_json::from_str(alias).unwrap();
                assert_eq!(parsed, IpcMessageType::ProviderStatus, "alias {alias}");
            }
        }

        /// TOTP code release wire names, matched by `vela-nm-host`'s
        /// `handle_get_totp_code`.
        #[test]
        fn totp_message_types_have_the_wire_names_the_native_host_expects() {
            let name = |t: IpcMessageType| serde_json::to_string(&t).unwrap();

            assert_eq!(name(IpcMessageType::TotpCode), "\"totp_code\"");
            assert_eq!(
                name(IpcMessageType::TotpCodeResponse),
                "\"totp_code_response\""
            );

            for alias in ["\"totpCode\"", "\"TotpCode\""] {
                let parsed: IpcMessageType = serde_json::from_str(alias).unwrap();
                assert_eq!(parsed, IpcMessageType::TotpCode, "alias {alias}");
            }
        }

        /// A browser-spawned host may never pull the vault-wide passkey
        /// metadata dump: that endpoint is provider-only. The gate admits
        /// both VELA binaries; this check is the second lock on the wider
        /// of the two surfaces.
        #[tokio::test]
        async fn provider_sync_credentials_refuses_a_browser_host() {
            let (_dir, host) = MockHost::new(true);
            let host: Arc<dyn Host> = host;
            let response = process_message(
                message(IpcMessageType::ProviderSyncCredentials, serde_json::json!({}), ""),
                &host,
                &test_peer(), // test_peer's exe is this test binary, not the provider
            )
            .await;
            assert_eq!(response.msg_type, IpcMessageType::Error);
            assert!(response.payload["message"]
                .as_str()
                .unwrap()
                .contains("passkey provider"));
        }

        #[tokio::test]
        async fn provider_status_reports_lock_state() {
            let (dir, unlocked) = MockHost::new(true);
            let host: Arc<dyn Host> = unlocked;
            let provider_peer = PeerIdentity {
                pid: Some(std::process::id()),
                uid: Some(crate::ipc_peer::current_uid()),
                exe: Some(std::env::current_exe().unwrap().with_file_name("vela-passkey-provider.exe")),
            };
            let response =
                process_message(message(IpcMessageType::ProviderStatus, serde_json::json!({}), ""), &host, &provider_peer).await;
            assert_eq!(response.msg_type, IpcMessageType::ProviderStatusResponse);
            assert_eq!(response.payload["locked"], false);

            let (dir2, locked_mock) = MockHost::new(false);
            drop(dir);
            let host: Arc<dyn Host> = locked_mock;
            let response =
                process_message(message(IpcMessageType::ProviderStatus, serde_json::json!({}), ""), &host, &provider_peer).await;
            assert_eq!(response.payload["locked"], true);
            drop(dir2);
        }

        // ── M7: the passkey tier ─────────────────────────────────────────────
        //
        // These mirror the lemmas in
        // `security/formal/m7_oneshot_assertion.spthy`. The model's `Out()` is
        // this IPC boundary, so testing here is testing the same claim the
        // prover checks: what can a co-resident process obtain by asking?

        /// The vault the model calls `!Vault(cred, $O)`.
        fn seed_passkey(mock: &Arc<MockHost>, rp_id: &str) -> String {
            let request = crate::passkey::MakeCredentialRequest {
                rp_id: rp_id.to_string(),
                rp_name: rp_id.to_string(),
                user_handle: b"handle".to_vec(),
                user_name: "alice".to_string(),
                user_display_name: "Alice".to_string(),
                client_data_hash: [7u8; 32],
                algorithms: vec![-7],
                excluded_credential_ids: Vec::new(),
                require_user_verification: false,
            };
            let response = crate::passkey::make_credential(
                &mock.state,
                &request,
                crate::passkey::PresenceToken::mint(true),
            )
            .expect("seeding a credential should succeed");
            response.credential_id
        }

        fn passkey_get(rp_id: &str) -> IpcMessage {
            message(
                IpcMessageType::PasskeyGet,
                serde_json::json!({
                    "rp_id": rp_id,
                    "client_data_hash": b64url_encode(&[9u8; 32]),
                }),
                "cap",
            )
        }

        /// `credential_never_leaks`: the key is never in anything that crosses
        /// this boundary, even for the credential in active use.
        #[tokio::test]
        async fn an_assertion_response_never_carries_the_credential_key() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(Some(true));
            let host: Arc<dyn Host> = mock.clone();
            seed_passkey(&mock, "github.com");

            let resp = process_message(passkey_get("github.com"), &host, &test_peer()).await;

            assert_eq!(resp.msg_type, IpcMessageType::PasskeyGetResponse);
            // The stored secret, in the form it is stored in.
            let stored = {
                let vault = mock.state.vault.read();
                match vault.passkeys_for_rp("github.com")[0] {
                    crate::vault::VaultItem::Passkey { private_key, .. } => private_key.clone(),
                    _ => unreachable!(),
                }
            };
            let rendered = serde_json::to_string(&resp).unwrap();
            assert!(!rendered.contains(&stored), "credential key crossed the IPC boundary");
        }

        /// `assertion_requires_user_presence`: no human, no signature. This is
        /// the lemma that bounds the entire M7 residual — without it the
        /// assertion path is an oracle a resident process can call at will.
        #[tokio::test]
        async fn no_assertion_without_a_presence_confirmation() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(Some(false));
            let host: Arc<dyn Host> = mock.clone();
            seed_passkey(&mock, "github.com");

            let resp = process_message(passkey_get("github.com"), &host, &test_peer()).await;

            assert_eq!(resp.msg_type, IpcMessageType::Error, "{:?}", resp.payload);
            assert_eq!(mock.presence_prompts(), 1, "the user must actually have been asked");
        }

        /// Where nothing can ask a human, the ceremony is refused rather than
        /// assumed — the deliberate difference from plain autofill, which
        /// releases on the unlocked session alone.
        #[tokio::test]
        async fn no_assertion_where_there_is_no_way_to_ask() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(None);
            let host: Arc<dyn Host> = mock.clone();
            seed_passkey(&mock, "github.com");

            let resp = process_message(passkey_get("github.com"), &host, &test_peer()).await;

            assert_eq!(resp.msg_type, IpcMessageType::Error);
        }

        /// `assertions_bounded_by_presence`: n logins cost n human actions.
        #[tokio::test]
        async fn every_assertion_costs_its_own_confirmation() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(Some(true));
            let host: Arc<dyn Host> = mock.clone();
            seed_passkey(&mock, "github.com");

            for _ in 0..3 {
                let resp = process_message(passkey_get("github.com"), &host, &test_peer()).await;
                assert_eq!(resp.msg_type, IpcMessageType::PasskeyGetResponse);
            }

            assert_eq!(mock.presence_prompts(), 3, "one prompt per assertion, not one per burst");
        }

        /// `assertion_is_origin_bound`: the signature covers the RP ID hash, so
        /// a credential for one site cannot answer for another.
        #[tokio::test]
        async fn an_assertion_is_bound_to_the_relying_party_that_asked() {
            use sha2::{Digest, Sha256};
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(Some(true));
            let host: Arc<dyn Host> = mock.clone();
            seed_passkey(&mock, "github.com");

            let resp = process_message(passkey_get("github.com"), &host, &test_peer()).await;

            let auth_data = b64url_decode(resp.payload["authenticator_data"].as_str()).unwrap();
            assert_eq!(&auth_data[..32], Sha256::digest(b"github.com").as_slice());
            assert_ne!(&auth_data[..32], Sha256::digest(b"evil-github.com").as_slice());
        }

        /// A lookalike origin gets nothing — and is refused before any prompt,
        /// so it cannot even be used to nag the user.
        #[tokio::test]
        async fn a_lookalike_relying_party_gets_no_assertion_and_no_prompt() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(Some(true));
            let host: Arc<dyn Host> = mock.clone();
            seed_passkey(&mock, "github.com");

            let resp =
                process_message(passkey_get("evil-github.com"), &host, &test_peer()).await;

            assert_eq!(resp.msg_type, IpcMessageType::Error);
            assert_eq!(mock.presence_prompts(), 0, "a site with no passkey must not prompt");
        }

        /// The capability token is not enough here either — same reasoning as
        /// the plaintext path, since anything running as this user can read it.
        #[tokio::test]
        async fn an_assertion_is_refused_to_a_peer_the_kernel_says_is_someone_else() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(Some(true));
            let host: Arc<dyn Host> = mock.clone();
            seed_passkey(&mock, "github.com");
            let stranger = PeerIdentity {
                pid: Some(1),
                uid: Some(crate::ipc_peer::current_uid() + 1),
                exe: None,
            };

            let resp = process_message(passkey_get("github.com"), &host, &stranger).await;

            assert_eq!(resp.msg_type, IpcMessageType::Error);
            assert_eq!(mock.presence_prompts(), 0);
        }

        /// A relying party that demands user *verification* is satisfied by an
        /// explicit dialog approval when no biometric is available — otherwise
        /// sites like eduid.ch could never register a passkey on such a
        /// machine, and the refusal came silently right after Approve.
        #[tokio::test]
        async fn user_verification_is_satisfied_by_an_explicit_dialog_approval() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(Some(true));
            let host: Arc<dyn Host> = mock.clone();
            seed_passkey(&mock, "github.com");

            let resp = process_message(
                message(
                    IpcMessageType::PasskeyGet,
                    serde_json::json!({
                        "rp_id": "github.com",
                        "client_data_hash": b64url_encode(&[9u8; 32]),
                        "require_user_verification": true,
                    }),
                    "cap",
                ),
                &host,
                &test_peer(),
            )
            .await;

            assert_eq!(resp.msg_type, IpcMessageType::PasskeyGetResponse, "{:?}", resp.payload);
            let auth_data = b64url_decode(resp.payload["authenticator_data"].as_str()).unwrap();
            // The UV flag must be set, since the ceremony was allowed.
            assert_ne!(auth_data[32] & 0b0100, 0, "UV flag not set in authenticator data");
        }

        /// The signature counter moves, so a relying party can still detect a
        /// cloned authenticator.
        #[tokio::test]
        async fn the_signature_counter_advances_per_assertion() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(Some(true));
            let host: Arc<dyn Host> = mock.clone();
            seed_passkey(&mock, "github.com");

            let first = process_message(passkey_get("github.com"), &host, &test_peer()).await;
            let second = process_message(passkey_get("github.com"), &host, &test_peer()).await;

            let count = |resp: &IpcMessage| {
                let d = b64url_decode(resp.payload["authenticator_data"].as_str()).unwrap();
                u32::from_be_bytes([d[33], d[34], d[35], d[36]])
            };
            assert!(count(&second) > count(&first), "counter did not advance");
        }

        /// A locked vault signs nothing, and does not ask.
        #[tokio::test]
        async fn a_locked_vault_produces_no_assertion() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(false);
            mock.set_presence_answer(Some(true));
            let host: Arc<dyn Host> = mock.clone();

            let resp = process_message(passkey_get("github.com"), &host, &test_peer()).await;

            assert_eq!(resp.msg_type, IpcMessageType::Error);
            assert_eq!(mock.presence_prompts(), 0);
        }

        /// The list endpoint is metadata only — it must never become a way to
        /// read a credential without a prompt.
        #[tokio::test]
        async fn listing_passkeys_returns_metadata_and_no_key() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            let host: Arc<dyn Host> = mock.clone();
            seed_passkey(&mock, "github.com");

            let resp = process_message(
                message(
                    IpcMessageType::PasskeyList,
                    serde_json::json!({ "rp_id": "github.com" }),
                    "cap",
                ),
                &host,
                &test_peer(),
            )
            .await;

            assert_eq!(resp.msg_type, IpcMessageType::PasskeyListResponse);
            assert_eq!(resp.payload["credentials"].as_array().unwrap().len(), 1);
            let rendered = serde_json::to_string(&resp).unwrap();
            assert!(!rendered.contains("private_key"), "{rendered}");
            assert_eq!(mock.presence_prompts(), 0, "listing must not prompt");
        }

        #[tokio::test]
        async fn metadata_does_not_need_a_presence_confirmation() {
            // Names and usernames are not the secret; only the plaintext path is
            // gated, so a locked-down machine still gets useful suggestions.
            let (_dir, mock) = MockHost::new(true);
            let host: Arc<dyn Host> = mock.clone();

            let resp = process_message(
                message(
                    IpcMessageType::AutofillRequest,
                    serde_json::json!({ "domain": "https://github.com", "user_initiated": false }),
                    "cap",
                ),
                &host,
                &PeerIdentity::default(),
            )
            .await;

            assert_ne!(resp.msg_type, IpcMessageType::Error);
        }

        /// Plain autofill asks nobody: with the vault unlocked and the session
        /// live, the connection gate plus the per-unlock cap, audit entry and
        /// toast are what bound a release. The locked-vault refusal is covered
        /// by `autofill_locked_vault_requires_biometric`.
        #[tokio::test]
        async fn autofill_needs_no_prompt_when_the_vault_is_open() {
            let (_dir, mock) = MockHost::new(true);
            let host: Arc<dyn Host> = mock.clone();
            let us = test_peer();

            let resp = process_message(
                message(
                    IpcMessageType::AutofillRequest,
                    serde_json::json!({ "domain": "https://github.com", "user_initiated": true }),
                    "cap",
                ),
                &host,
                &us,
            )
            .await;

            assert!(us.is_same_user());
            assert_eq!(
                resp.msg_type,
                IpcMessageType::AutofillResponse,
                "an unlocked vault must fill without prompting"
            );
            assert_eq!(mock.presence_prompts(), 0, "no biometric, no approval dialog");
        }

        #[tokio::test]
        async fn autofill_locked_vault_requires_biometric() {
            let (_dir, mock) = MockHost::new(false);
            let host: Arc<dyn Host> = mock.clone();

            let req = message(
                IpcMessageType::AutofillRequest,
                serde_json::json!({ "domain": "https://github.com", "user_initiated": true }),
                "cap",
            );
            let resp = process_message(req, &host, &test_peer()).await;
            assert_eq!(resp.msg_type, IpcMessageType::AutofillResponse);
            assert_eq!(resp.payload["requires_biometric"], true);
            assert_eq!(resp.payload["items"].as_array().unwrap().len(), 0);
            assert_eq!(mock.focuses(), 1, "user-initiated autofill surfaces the unlock UI");
        }

        #[tokio::test]
        async fn autofill_returns_full_items_when_user_initiated() {
            let (_dir, mock) = MockHost::new(true);
            {
                let now = chrono::Utc::now();
                mock.state.vault.write().add_item(VaultItem::Login {
                    meta: VaultMeta {
                rich: Default::default(),
                        id: "1".into(),
                        name: "GH".into(),
                        notes: None,
                        created_at: now,
                        updated_at: now,
                        last_modified_device: None,
                        favorite: false,
                        shared: false,
                        share_recipient: None,
                    },
                    url: "https://github.com".into(),
                    username: "alice".into(),
                    pass: "s3cret".into(),
                    totp: None,
                    app_ids: Vec::new(),
                    credential_change_needs_reauth: None,
                    allow_second_factor_downgrade: None,
                });
            }
            let host: Arc<dyn Host> = mock.clone();

            // user_initiated: full credentials, no prompt — the vault is
            // unlocked and the session is live.
            let peer = test_peer();

            let req = message(
                IpcMessageType::AutofillRequest,
                serde_json::json!({ "domain": "https://github.com/login", "user_initiated": true }),
                "cap",
            );
            let resp = process_message(req, &host, &peer).await;
            let items = resp.payload["items"].as_array().unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["password"], "s3cret");

            // Passive (page-load) request: metadata only, never passwords.
            let req = message(
                IpcMessageType::AutofillRequest,
                serde_json::json!({ "domain": "https://github.com/login", "user_initiated": false }),
                "cap",
            );
            let resp = process_message(req, &host, &peer).await;
            let items = resp.payload["items"].as_array().unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["username"], "alice");
            assert!(items[0].get("password").is_none(), "passive autofill must not leak passwords");
        }

        #[tokio::test]
        async fn autofill_totp_and_update_support_additional_urls() {
            let (_dir, mock) = MockHost::new(true);
            {
                let now = chrono::Utc::now();
                let mut rich = vela_core::rich_items::RichItemData::default();
                rich.additional_urls = Some(vec![
                    vela_core::rich_items::AdditionalUrl {
                        id: uuid::Uuid::new_v4(),
                        url: "https://server-1.taild94bbc.ts.net".into(),
                        match_mode: vela_core::rich_items::UrlMatch::Origin,
                        extra: Default::default(),
                    },
                    vela_core::rich_items::AdditionalUrl {
                        id: uuid::Uuid::new_v4(),
                        url: "https://exact.example.test/login".into(),
                        match_mode: vela_core::rich_items::UrlMatch::Exact,
                        extra: Default::default(),
                    },
                ]);
                mock.state.vault.write().add_item(VaultItem::Login {
                    meta: VaultMeta {
                        rich,
                        id: "alt-1".into(),
                        name: "Homelab".into(),
                        notes: None,
                        created_at: now,
                        updated_at: now,
                        last_modified_device: None,
                        favorite: false,
                        shared: false,
                        share_recipient: None,
                    },
                    url: "https://primary.example.com".into(),
                    username: "admin".into(),
                    pass: "old-pass".into(),
                    totp: Some("JBSWY3DPEHPK3PXP".into()),
                    app_ids: Vec::new(),
                    credential_change_needs_reauth: None,
                    allow_second_factor_downgrade: None,
                });
            }
            let host: Arc<dyn Host> = mock.clone();
            let peer = test_peer();

            // Origin additional URL matches passive & explicit autofill.
            let resp = process_message(
                message(
                    IpcMessageType::AutofillRequest,
                    serde_json::json!({ "domain": "https://server-1.taild94bbc.ts.net/signin", "user_initiated": false }),
                    "cap",
                ),
                &host,
                &peer,
            )
            .await;
            assert_eq!(resp.payload["items"].as_array().unwrap().len(), 1);
            assert_eq!(resp.payload["items"][0]["id"], "alt-1");

            // HTTP downgrade on additional URL is rejected.
            let resp = process_message(
                message(
                    IpcMessageType::AutofillRequest,
                    serde_json::json!({ "domain": "http://server-1.taild94bbc.ts.net/signin", "user_initiated": false }),
                    "cap",
                ),
                &host,
                &peer,
            )
            .await;
            assert_eq!(resp.payload["items"].as_array().unwrap().len(), 0);

            // Exact additional URL matches /login but not /other.
            let resp = process_message(
                message(
                    IpcMessageType::AutofillRequest,
                    serde_json::json!({ "domain": "https://exact.example.test/login", "user_initiated": false }),
                    "cap",
                ),
                &host,
                &peer,
            )
            .await;
            assert_eq!(resp.payload["items"].as_array().unwrap().len(), 1);

            let resp = process_message(
                message(
                    IpcMessageType::AutofillRequest,
                    serde_json::json!({ "domain": "https://exact.example.test/other", "user_initiated": false }),
                    "cap",
                ),
                &host,
                &peer,
            )
            .await;
            assert_eq!(resp.payload["items"].as_array().unwrap().len(), 0);

            // TOTP release also matches the additional URL.
            let resp = process_message(
                message(
                    IpcMessageType::TotpCode,
                    serde_json::json!({ "item_id": "alt-1", "url": "https://server-1.taild94bbc.ts.net/otp" }),
                    "cap",
                ),
                &host,
                &peer,
            )
            .await;
            assert_eq!(resp.payload["success"], true);
            assert!(resp.payload["code"].as_str().is_some_and(|c| c.len() == 6));

            // Password update from an additional URL preserves the primary URL.
            let resp = process_message(
                message(
                    IpcMessageType::SaveCredentials,
                    serde_json::json!({
                        "item_id": "alt-1",
                        "username": "admin",
                        "password": "new-pass",
                        "url": "https://server-1.taild94bbc.ts.net"
                    }),
                    "cap",
                ),
                &host,
                &peer,
            )
            .await;
            assert_eq!(resp.payload["success"], true);
            let vault = mock.state.vault.read();
            let updated = vault.get_item("alt-1").unwrap();
            assert_eq!(updated.url(), Some("https://primary.example.com"));
            assert_eq!(updated.password(), Some("new-pass"));
        }

        /// Cards are not scoped to a domain: a card request returns every card
        /// in the vault (and only cards), no matter which site asked. Logins
        /// still never come back on a card request, and vice versa.
        #[tokio::test]
        async fn autofill_card_request_returns_cards_regardless_of_domain() {
            let (_dir, mock) = MockHost::new(true);
            let now = chrono::Utc::now();
            let meta = |id: &str, name: &str| VaultMeta {
                rich: Default::default(),
                id: id.into(),
                name: name.into(),
                notes: None,
                created_at: now,
                updated_at: now,
                last_modified_device: None,
                favorite: false,
                shared: false,
                share_recipient: None,
            };
            {
                let mut vault = mock.state.vault.write();
                vault.add_item(VaultItem::CreditCard {
                    meta: meta("card1", "Visa"),
                    number: "4111111111111111".into(),
                    exp: "12/29".into(),
                    cvv: "123".into(),
                    pin: Some("9999".into()),
                    cardholder_name: Some("Ada Lovelace".into()),
                });
                vault.add_item(VaultItem::Login {
                    meta: meta("login1", "Shop"),
                    url: "https://shop.example".into(),
                    username: "ada".into(),
                    pass: "hunter2".into(),
                    totp: None,
                    app_ids: Vec::new(),
                    credential_change_needs_reauth: None,
                    allow_second_factor_downgrade: None,
                });
            }
            let host: Arc<dyn Host> = mock.clone();
            let peer = test_peer();

            // Asked from a site the card has no relationship with.
            let req = message(
                IpcMessageType::AutofillRequest,
                serde_json::json!({
                    "domain": "https://shop.example",
                    "credential_type": "card",
                    "user_initiated": true
                }),
                "cap",
            );
            let resp = process_message(req, &host, &peer).await;
            let items = resp.payload["items"].as_array().unwrap();
            assert_eq!(items.len(), 1, "only the card, not the login");
            assert_eq!(items[0]["item_type"], "creditCard");
            assert_eq!(items[0]["number"], "4111111111111111");
            assert_eq!(items[0]["cvv"], "123");
            assert_eq!(items[0]["cardholder_name"], "Ada Lovelace");

            // A login request is unchanged: no cards leak into it.
            let req = message(
                IpcMessageType::AutofillRequest,
                serde_json::json!({ "domain": "https://shop.example", "user_initiated": true }),
                "cap",
            );
            let resp = process_message(req, &host, &peer).await;
            let items = resp.payload["items"].as_array().unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["item_type"], "login");
        }

        #[tokio::test]
        async fn autofill_identity_is_explicit_and_excludes_sensitive_extras() {
            let (_dir, mock) = MockHost::new(true);
            let now = chrono::Utc::now();
            let rich = serde_json::from_value(serde_json::json!({
                "identityDetails": {"email":"ada@example.test", "addresses":[{
                    "id":"00000000-0000-0000-0000-000000000001", "line1":"12 Computing Lane", "countryCode":"GB", "privateExtra":"not-for-browser"
                }]}
            })).unwrap();
            mock.state.vault.write().add_item(VaultItem::Identity {
                meta: VaultMeta {rich, id:"identity1".into(), name:"Ada".into(), notes:Some("private notes".into()), created_at:now, updated_at:now, last_modified_device:None, favorite:false, shared:false, share_recipient:None},
                first_name:"Ada".into(), last_name:"Lovelace".into(), ssn:"SECRET-SSN".into(),
            });
            let host: Arc<dyn Host> = mock.clone();
            let peer = test_peer();
            let request = |initiated| message(IpcMessageType::AutofillRequest, serde_json::json!({"domain":"https://shop.example", "credential_type":"identity", "user_initiated":initiated}), "cap");
            let passive = process_message(request(false), &host, &peer).await;
            assert!(passive.payload["items"][0].get("email").is_none());
            let response = process_message(request(true), &host, &peer).await;
            let items = response.payload["items"].as_array().unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0]["firstName"], "Ada");
            assert_eq!(items[0]["email"], "ada@example.test");
            assert_eq!(items[0]["addresses"][0]["countryCode"], "GB");
            let json = response.payload.to_string();
            for secret in ["SECRET-SSN", "private notes", "not-for-browser"] { assert!(!json.contains(secret)); }
            mock.state.session.write().active = false;
            let locked = process_message(request(true), &host, &peer).await;
            assert!(locked.payload["requires_biometric"].as_bool().unwrap());
            assert!(locked.payload["items"].as_array().unwrap().is_empty());
        }

        /// Issue #149, D: a drain should be visible while it happens, not
        /// discoverable afterwards. Every actual plaintext release leaves an
        /// encrypted audit entry naming who got it and for what site.
        #[tokio::test]
        async fn a_release_is_audited_with_the_caller_named() {
            let (_dir, mock) = MockHost::new(true);
            {
                let now = chrono::Utc::now();
                mock.state.vault.write().add_item(VaultItem::Login {
                    meta: VaultMeta {
                rich: Default::default(),
                        id: "1".into(),
                        name: "GH".into(),
                        notes: None,
                        created_at: now,
                        updated_at: now,
                        last_modified_device: None,
                        favorite: false,
                        shared: false,
                        share_recipient: None,
                    },
                    url: "https://github.com".into(),
                    username: "alice".into(),
                    pass: "s3cret".into(),
                    totp: None,
                    app_ids: Vec::new(),
                    credential_change_needs_reauth: None,
                    allow_second_factor_downgrade: None,
                });
            }
            let peer = test_peer();
            let host: Arc<dyn Host> = mock.clone();

            let req = message(
                IpcMessageType::AutofillRequest,
                serde_json::json!({ "domain": "https://github.com/login", "user_initiated": true }),
                "cap",
            );
            process_message(req, &host, &peer).await;

            let log = crate::audit::load_audit_log(&mock.state).unwrap();
            let released: Vec<_> = log
                .entries
                .iter()
                .filter_map(|e| match &e.action {
                    crate::audit::AuditAction::CredentialReleased { caller, domain } => {
                        Some((caller.as_str(), domain.as_str()))
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(
                released,
                [(peer.describe().as_str(), "github.com")],
                "the audit entry names who got the credential and for what site"
            );

            // And the same release surfaces as a toast naming both halves.
            let toasts = mock.toasts();
            assert_eq!(toasts, [format!("Filled github.com for {}", peer.describe())]);
        }

        /// The audit entry is a precondition, not a side effect: when the
        /// encrypted log cannot be written (full disk, broken permissions),
        /// the release is refused — no secret leaves without its record.
        #[tokio::test]
        async fn a_release_is_refused_when_its_audit_entry_cannot_be_written() {
            let (_dir, mock) = MockHost::new(true);
            {
                let now = chrono::Utc::now();
                mock.state.vault.write().add_item(VaultItem::Login {
                    meta: VaultMeta {
                rich: Default::default(),
                        id: "1".into(),
                        name: "GH".into(),
                        notes: None,
                        created_at: now,
                        updated_at: now,
                        last_modified_device: None,
                        favorite: false,
                        shared: false,
                        share_recipient: None,
                    },
                    url: "https://github.com".into(),
                    username: "alice".into(),
                    pass: "s3cret".into(),
                    totp: None,
                    app_ids: Vec::new(),
                    credential_change_needs_reauth: None,
                    allow_second_factor_downgrade: None,
                });
            }
            let peer = test_peer();
            let host: Arc<dyn Host> = mock.clone();

            // A directory at the audit file path rejects writes even when
            // tests run as root inside the proof image. Permission bits alone
            // do not reliably inject a write failure for privileged users.
            let audit_path = mock.state.store.store_path().join("audit.enc");
            std::fs::create_dir(&audit_path).unwrap();
            let req = message(
                IpcMessageType::AutofillRequest,
                serde_json::json!({ "domain": "https://github.com/login", "user_initiated": true }),
                "cap",
            );
            let resp = process_message(req, &host, &peer).await;
            std::fs::remove_dir(&audit_path).unwrap();

            assert_eq!(resp.msg_type, IpcMessageType::Error, "{resp:?}");
            assert!(
                resp.payload["message"]
                    .as_str()
                    .unwrap()
                    .contains("activity log"),
                "{resp:?}"
            );
            // And nothing was given out: no items, no toast.
            assert!(mock.toasts().is_empty(), "no audit entry, no release");
        }

        /// A request that matches nothing releases nothing — so it must not
        /// burn cap budget, write audit entries, or raise toasts.
        #[tokio::test]
        async fn a_missed_match_is_not_a_release() {            let (_dir, mock) = MockHost::new(true);
            let peer = test_peer();
            let host: Arc<dyn Host> = mock.clone();

            let req = message(
                IpcMessageType::AutofillRequest,
                serde_json::json!({ "domain": "https://nowhere.example", "user_initiated": true }),
                "cap",
            );
            let resp = process_message(req, &host, &peer).await;
            assert_eq!(resp.payload["items"].as_array().unwrap().len(), 0);

            let log = crate::audit::load_audit_log(&mock.state).unwrap();
            assert!(
                !log.entries.iter().any(|e| matches!(
                    e.action,
                    crate::audit::AuditAction::CredentialReleased { .. }
                )),
                "no release, no entry"
            );
            assert!(mock.toasts().is_empty(), "no release, no toast");
        }

        /// Issue #149, D: one unlock is only worth so many *distinct* domains.
        /// An enumerator working a candidate-site list hits the wall; repeats
        /// of a domain already served stay free, because the cap bounds how
        /// much a session can be drained for, not how often the user fills
        /// the same site.
        #[tokio::test]
        async fn one_unlock_only_releases_so_many_distinct_domains() {
            let (_dir, mock) = MockHost::new(true);
            {
                let mut vault = mock.state.vault.write();
                for i in 0..(crate::MAX_RELEASED_DOMAINS_PER_UNLOCK + 1) {
                    let now = chrono::Utc::now();
                    vault.add_item(VaultItem::Login {
                        meta: VaultMeta {
                rich: Default::default(),
                            id: format!("item{i}"),
                            name: format!("Site{i}"),
                            notes: None,
                            created_at: now,
                            updated_at: now,
                            last_modified_device: None,
                            favorite: false,
                            shared: false,
                            share_recipient: None,
                        },
                        url: format!("https://site{i}.example"),
                        username: "alice".into(),
                        pass: "s3cret".into(),
                        totp: None,
                        app_ids: Vec::new(),
                        credential_change_needs_reauth: None,
                        allow_second_factor_downgrade: None,
                    });
                }
            }
            let peer = test_peer();
            let host: Arc<dyn Host> = mock.clone();

            let fill = |i: usize| {
                message(
                    IpcMessageType::AutofillRequest,
                    serde_json::json!({
                        "domain": format!("https://site{i}.example/login"),
                        "user_initiated": true
                    }),
                    "cap",
                )
            };

            // The whole budget releases normally...
            for i in 0..crate::MAX_RELEASED_DOMAINS_PER_UNLOCK {
                let resp = process_message(fill(i), &host, &peer).await;
                assert_eq!(resp.msg_type, IpcMessageType::AutofillResponse, "site {i}");
            }
            // ...then a new domain is refused outright...
            let resp = process_message(
                fill(crate::MAX_RELEASED_DOMAINS_PER_UNLOCK),
                &host,
                &peer,
            )
            .await;
            assert_eq!(resp.msg_type, IpcMessageType::Error);
            // ...while an already-served domain keeps working.
            let resp = process_message(fill(0), &host, &peer).await;
            assert_eq!(resp.msg_type, IpcMessageType::AutofillResponse);
            assert_eq!(
                mock.toasts().len(),
                crate::MAX_RELEASED_DOMAINS_PER_UNLOCK + 1
            );

            // Relocking resets the per-unlock budget.
            mock.state.clear_release_budget();
            let resp = process_message(
                fill(crate::MAX_RELEASED_DOMAINS_PER_UNLOCK),
                &host,
                &peer,
            )
            .await;
            assert_eq!(resp.msg_type, IpcMessageType::AutofillResponse);
        }

        #[tokio::test]
        async fn save_credentials_validates_and_persists() {
            let (_dir, mock) = MockHost::new(true);
            let host: Arc<dyn Host> = mock.clone();

            // Password is mandatory.
            let req = message(
                IpcMessageType::SaveCredentials,
                serde_json::json!({ "username": "alice", "password": "", "url": "https://github.com" }),
                "cap",
            );
            let resp = process_message(req, &host, &test_peer()).await;
            assert_eq!(resp.payload["success"], false);
            assert_eq!(resp.payload["error"], "Password is required");

            // Happy path: item lands in the vault, UI notified, name defaults
            // to the domain.
            let req = message(
                IpcMessageType::SaveCredentials,
                serde_json::json!({ "username": "alice", "password": "pw", "url": "https://github.com/login", "name": "" }),
                "cap",
            );
            let resp = process_message(req, &host, &test_peer()).await;
            assert_eq!(resp.payload["success"], true);
            assert!(!resp.payload["id"].as_str().unwrap().is_empty());
            assert_eq!(mock.notifies(), 1);

            let vault = mock.state.vault.read();
            assert_eq!(vault.items.len(), 1);
            assert_eq!(vault.items[0].name(), "github.com");
            assert_eq!(vault.items[0].password(), Some("pw"));
        }

        #[tokio::test]
        async fn save_credentials_locked_vault_surfaces_window() {
            let (_dir, mock) = MockHost::new(false);
            let host: Arc<dyn Host> = mock.clone();

            let req = message(
                IpcMessageType::SaveCredentials,
                serde_json::json!({ "username": "alice", "password": "pw", "url": "https://github.com" }),
                "cap",
            );
            let resp = process_message(req, &host, &test_peer()).await;
            assert_eq!(resp.payload["success"], false);
            assert_eq!(resp.payload["error"], "Vault is locked");
            assert_eq!(mock.focuses(), 1);
        }

        /// The browser's "password changed — update item?" prompt sends the id
        /// of the login whose password was replaced. That must edit the item in
        /// place — same id, no duplicate — and must not lose anything the
        /// browser prompt never saw: TOTP, notes, favorite, the M9a flags, the
        /// created timestamp.
        #[tokio::test]
        async fn save_credentials_with_item_id_updates_the_login() {
            let (_dir, mock) = MockHost::new(true);
            let host: Arc<dyn Host> = mock.clone();

            let now = chrono::Utc::now();
            {
                let mut vault = mock.state.vault.write();
                vault.add_item(VaultItem::Login {
                    meta: VaultMeta {
                rich: Default::default(),
                        id: "login-1".into(),
                        name: "GitHub".into(),
                        notes: Some("personal".into()),
                        created_at: now,
                        updated_at: now,
                        last_modified_device: None,
                        favorite: true,
                        shared: false,
                        share_recipient: None,
                    },
                    url: "https://github.com/login".into(),
                    username: "alice".into(),
                    pass: "old-pw".into(),
                    totp: Some("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into()),
                    app_ids: vec!["androidapp://com.example".into()],
                    credential_change_needs_reauth: Some(true),
                    allow_second_factor_downgrade: Some(false),
                });
            }

            let req = message(
                IpcMessageType::SaveCredentials,
                serde_json::json!({
                    "item_id": "login-1",
                    "name": "",
                    "username": "alice@new.example",
                    "password": "new-pw",
                    "url": "https://github.com/login"
                }),
                "cap",
            );
            let resp = process_message(req, &host, &test_peer()).await;
            assert_eq!(resp.payload["success"], true, "{resp:?}");
            assert_eq!(resp.payload["id"], "login-1");

            let vault = mock.state.vault.read();
            assert_eq!(vault.items.len(), 1, "update, not a duplicate");
            let item = &vault.items[0];
            assert_eq!(item.password(), Some("new-pw"));
            assert_eq!(item.username(), Some("alice@new.example"));
            // Everything the browser prompt never saw is preserved. An empty
            // name means "keep the existing", not "blank it".
            assert_eq!(item.name(), "GitHub");
            assert_eq!(item.notes(), Some("personal"));
            assert!(item.favorite());
            assert!(item.credential_change_needs_reauth());
            assert!(matches!(item, VaultItem::Login { totp: Some(_), .. }));
            assert_eq!(item.created_at(), now);
            assert!(item.updated_at() > now, "updated_at bumped");
            assert_eq!(mock.notifies(), 1);
        }

        /// An update naming an id that is not in the vault must not quietly
        /// fall back to creating an item — the prompt said *update*, and a
        /// fallback would double every login it raced.
        #[tokio::test]
        async fn save_credentials_update_of_missing_item_is_refused() {
            let (_dir, mock) = MockHost::new(true);
            let host: Arc<dyn Host> = mock.clone();

            let req = message(
                IpcMessageType::SaveCredentials,
                serde_json::json!({
                    "item_id": "does-not-exist",
                    "username": "alice",
                    "password": "pw",
                    "url": "https://github.com"
                }),
                "cap",
            );
            let resp = process_message(req, &host, &test_peer()).await;
            assert_eq!(resp.payload["success"], false);
            assert_eq!(resp.payload["error"], "Item not found");

            let vault = mock.state.vault.read();
            assert!(vault.items.is_empty(), "nothing created by a failed update");
        }

        /// A login received through sharing is read-only on this device, the
        /// same rule the desktop UI's edit path enforces.
        #[tokio::test]
        async fn save_credentials_update_refuses_received_share() {
            let (_dir, mock) = MockHost::new(true);
            let host: Arc<dyn Host> = mock.clone();

            let now = chrono::Utc::now();
            {
                let mut vault = mock.state.vault.write();
                vault.add_item(VaultItem::Login {
                    meta: VaultMeta {
                rich: Default::default(),
                        id: "shared-1".into(),
                        name: "Shared".into(),
                        notes: None,
                        created_at: now,
                        updated_at: now,
                        last_modified_device: None,
                        favorite: false,
                        shared: true,
                        share_recipient: None,
                    },
                    url: "https://shared.example".into(),
                    username: "bob".into(),
                    pass: "shared-pw".into(),
                    totp: None,
                    app_ids: Vec::new(),
                    credential_change_needs_reauth: None,
                    allow_second_factor_downgrade: None,
                });
            }

            let req = message(
                IpcMessageType::SaveCredentials,
                serde_json::json!({
                    "item_id": "shared-1",
                    "username": "bob",
                    "password": "new-pw",
                    "url": "https://shared.example"
                }),
                "cap",
            );
            let resp = process_message(req, &host, &test_peer()).await;
            assert_eq!(resp.payload["success"], false);
            assert_eq!(resp.payload["error"], "Cannot modify a received shared item");

            let vault = mock.state.vault.read();
            assert_eq!(vault.items[0].password(), Some("shared-pw"), "untouched");
        }

        // ── M9a: the in-core login tier ──────────────────────────────────────
        //
        // `security/formal/m9a_in_core_login.spthy` puts the session artifact
        // in the domain and keeps the credential out of it. The IPC boundary is
        // that `Out()`, so the question these ask is the model's question: what
        // does a co-resident process get by asking for a login?

        /// A site with a login form, plus a vault item pointing at it.
        async fn seed_site_and_login(
            mock: &Arc<MockHost>,
        ) -> (wiremock::MockServer, String) {
            use wiremock::matchers::{method as http_method, path as http_path};
            use wiremock::{Mock, MockServer, ResponseTemplate};

            let server = MockServer::start().await;
            Mock::given(http_method("GET"))
                .and(http_path("/login"))
                .respond_with(ResponseTemplate::new(200).set_body_string(
                    r#"<form method="POST" action="/session">
                       <input type="text" name="user"><input type="password" name="pw"></form>"#,
                ))
                .mount(&server)
                .await;
            Mock::given(http_method("POST"))
                .and(http_path("/session"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .append_header("set-cookie", "sid=granted; Path=/; HttpOnly")
                        .set_body_string("<html>Welcome</html>"),
                )
                .mount(&server)
                .await;

            let now = chrono::Utc::now();
            let item = VaultItem::Login {
                meta: crate::vault::VaultMeta {
                rich: Default::default(),
                    id: "login-1".to_string(),
                    name: "Test site".to_string(),
                    notes: None,
                    created_at: now,
                    updated_at: now,
                    last_modified_device: None,
                    favorite: false,
                    shared: false,
                    share_recipient: None,
                },
                url: format!("{}/login", server.uri()),
                username: "alice".to_string(),
                pass: "hunter2-not-in-any-response".to_string(),
                totp: None,
                app_ids: Vec::new(),
                credential_change_needs_reauth: None,
                allow_second_factor_downgrade: None,
            };
            mock.state.vault.write().add_item(item);
            (server, "login-1".to_string())
        }

        fn in_core_login(item_id: &str) -> IpcMessage {
            message(
                IpcMessageType::InCoreLogin,
                serde_json::json!({ "item_id": item_id }),
                "cap",
            )
        }

        /// `credential_never_leaks`, at the boundary the model draws it at. The
        /// caller gets a session; the password is not in the reply in any form.
        #[tokio::test]
        async fn an_in_core_login_returns_a_session_and_never_the_password() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(Some(true));
            let host: Arc<dyn Host> = mock.clone();
            let (_server, item_id) = seed_site_and_login(&mock).await;

            let resp = process_message(in_core_login(&item_id), &host, &test_peer()).await;

            assert_eq!(resp.msg_type, IpcMessageType::InCoreLoginResponse);
            let rendered = serde_json::to_string(&resp).unwrap();
            assert!(
                !rendered.contains("hunter2-not-in-any-response"),
                "the password crossed the IPC boundary: {rendered}"
            );
            assert_eq!(resp.payload["cookies"][0]["name"], "sid");
            assert_eq!(resp.payload["cookies"][0]["http_only"], true);
            assert_eq!(resp.payload["looks_authenticated"], true);
        }

        /// `Human_Approve_Login`: no approval, no login. Checked by asking the
        /// site whether it heard from us at all — an error reply would also be
        /// produced by a login that happened and then failed.
        #[tokio::test]
        async fn a_declined_in_core_login_never_contacts_the_site() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(Some(false));
            let host: Arc<dyn Host> = mock.clone();
            let (server, item_id) = seed_site_and_login(&mock).await;

            let resp = process_message(in_core_login(&item_id), &host, &test_peer()).await;

            assert_eq!(resp.msg_type, IpcMessageType::Error);
            assert_eq!(mock.presence_prompts(), 1, "the user should have been asked");
            assert!(
                server.received_requests().await.unwrap().is_empty(),
                "a declined login still sent the password"
            );
        }

        /// A machine with no way to ask refuses rather than proceeding. This is
        /// the opposite of plain autofill, and deliberately: a fill is bounded
        /// by the working set, a login that signs an attacker in as the user
        /// is not.
        #[tokio::test]
        async fn a_machine_that_cannot_ask_refuses_the_login() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(None);
            let host: Arc<dyn Host> = mock.clone();
            let (server, item_id) = seed_site_and_login(&mock).await;

            let resp = process_message(in_core_login(&item_id), &host, &test_peer()).await;

            assert_eq!(resp.msg_type, IpcMessageType::Error);
            assert!(server.received_requests().await.unwrap().is_empty());
        }

        /// A locked vault refuses before prompting, so a page cannot make the
        /// vault nag its owner.
        #[tokio::test]
        async fn a_locked_vault_refuses_an_in_core_login_without_asking() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(false);
            mock.set_presence_answer(Some(true));
            let host: Arc<dyn Host> = mock.clone();

            let resp = process_message(in_core_login("login-1"), &host, &test_peer()).await;

            assert_eq!(resp.msg_type, IpcMessageType::Error);
            assert_eq!(resp.payload["message"], "Vault is locked");
            assert_eq!(mock.presence_prompts(), 0);
        }

        /// The response says what the session is worth. `Site_Session_Escalate`
        /// is the reason: at a site where a session can rotate the credential,
        /// the takeover outlives the session, and the user is the only one who
        /// can be told that.
        #[tokio::test]
        async fn the_response_says_what_the_session_residual_is_worth() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(Some(true));
            let host: Arc<dyn Host> = mock.clone();
            let (_server, item_id) = seed_site_and_login(&mock).await;

            let resp = process_message(in_core_login(&item_id), &host, &test_peer()).await;

            assert_eq!(resp.payload["site_mode"], "self_serve");
            assert!(
                resp.payload["residual_note"]
                    .as_str()
                    .unwrap()
                    .contains("change the account password"),
                "{}",
                resp.payload["residual_note"]
            );
        }

        /// Candidates are metadata. It must never become a way to read a
        /// password without a prompt.
        #[tokio::test]
        async fn listing_login_candidates_returns_no_password_and_does_not_prompt() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            let host: Arc<dyn Host> = mock.clone();
            let (server, _item_id) = seed_site_and_login(&mock).await;

            let resp = process_message(
                message(
                    IpcMessageType::InCoreLoginCandidates,
                    serde_json::json!({ "url": format!("{}/login", server.uri()) }),
                    "cap",
                ),
                &host,
                &test_peer(),
            )
            .await;

            assert_eq!(resp.msg_type, IpcMessageType::InCoreLoginCandidatesResponse);
            assert_eq!(resp.payload["candidates"].as_array().unwrap().len(), 1);
            assert_eq!(resp.payload["candidates"][0]["username"], "alice");
            // This mock site has no recipe, so it must come back as the plain
            // form path. Pinning the key so the popup's flow decision cannot
            // silently change shape.
            assert_eq!(resp.payload["candidates"][0]["login_mode"], "form");
            let rendered = serde_json::to_string(&resp).unwrap();
            assert!(!rendered.contains("hunter2"), "{rendered}");
            assert_eq!(mock.presence_prompts(), 0, "listing must not prompt");
        }

        /// The payload keys are a contract too, and a quieter one than the
        /// message names: the native messaging host reads these strings
        /// out of the reply, and a rename here produces a login that "succeeds"
        /// with no cookies rather than an error anyone would notice. Pinning
        /// the exact key set means a field added, removed or renamed in
        /// `LoginOutcome` fails here, pointing at the Python that has to change
        /// with it. Also the last line of defence on secrecy: a key set that
        /// cannot grow without this failing cannot grow a password field.
        #[tokio::test]
        async fn the_login_response_payload_keys_are_the_ones_the_native_host_reads() {
            crate::presence::force_platform_presence_unavailable();
            let (_dir, mock) = MockHost::new(true);
            mock.set_presence_answer(Some(true));
            let host: Arc<dyn Host> = mock.clone();
            let (_server, item_id) = seed_site_and_login(&mock).await;

            let resp = process_message(in_core_login(&item_id), &host, &test_peer()).await;

            let mut keys: Vec<&str> = resp
                .payload
                .as_object()
                .expect("the payload is an object")
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                [
                    "cookies",
                    "landing_url",
                    "looks_authenticated",
                    "residual_note",
                    "second_factor_downgraded",
                    "site_mode",
                    "success",
                    "used_second_factor",
                    "user_verified",
                ]
            );

            let mut cookie_keys: Vec<&str> = resp.payload["cookies"][0]
                .as_object()
                .expect("a cookie is an object")
                .keys()
                .map(String::as_str)
                .collect();
            cookie_keys.sort_unstable();
            // `same_site` and `expires_at` are skipped when absent, which this
            // site's cookie exercises: it sets neither.
            assert_eq!(
                cookie_keys,
                ["domain", "host_only", "http_only", "name", "path", "secure", "value"]
            );
        }

        /// Same contract as the passkey names: the native messaging host
        /// matches on these strings, so a silent rename breaks the feature.
        #[test]
        fn in_core_login_message_types_have_the_wire_names_the_native_host_expects() {
            let name = |t: IpcMessageType| serde_json::to_string(&t).unwrap();

            assert_eq!(name(IpcMessageType::InCoreLogin), "\"in_core_login\"");
            assert_eq!(
                name(IpcMessageType::InCoreLoginResponse),
                "\"in_core_login_response\""
            );
            assert_eq!(
                name(IpcMessageType::InCoreLoginCandidates),
                "\"in_core_login_candidates\""
            );
            assert_eq!(
                name(IpcMessageType::InCoreLoginCandidatesResponse),
                "\"in_core_login_candidates_response\""
            );
        }
    }
}

/// Extract the host the autofill request is for.
///
/// We return the full host (not a naively truncated "last two labels") and let
/// `vault::urls_match` apply the Public Suffix List. The old last-two-labels
/// reduction both broke multi-label suffixes (e.g. `victim.co.uk` collapsed to
/// the public suffix `co.uk`, which never matches) and discarded the subdomain
/// that `urls_match` needs for correct, PSL-aware scoping.
fn extract_base_domain(url: &str) -> String {
    let url = url.trim();

    if url.starts_with("http://") || url.starts_with("https://") {
        if let Ok(parsed) = url::Url::parse(url) {
            if let Some(host) = parsed.host_str() {
                return host.to_lowercase();
            }
        }
    }

    url.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_base_domain_returns_full_lowercase_host() {
        assert_eq!(
            extract_base_domain("https://www.Example.COM/login?next=/x"),
            "www.example.com"
        );
        assert_eq!(extract_base_domain("http://localhost:3000/app"), "localhost");
        // Multi-label suffixes must NOT be collapsed to the public suffix.
        assert_eq!(extract_base_domain("https://sub.victim.co.uk/"), "sub.victim.co.uk");
        // Scheme-less input passes through lowercased.
        assert_eq!(extract_base_domain("  Gist.GitHub.com "), "gist.github.com");
    }

    #[test]
    fn ipc_message_type_serde_and_aliases() {
        let json = serde_json::to_string(&IpcMessageType::AutofillRequest).unwrap();
        assert_eq!(json, "\"autofill_request\"");

        // Legacy spellings from older extension builds still parse.
        for alias in ["\"autofill_request\"", "\"AutofillRequest\"", "\"autofillRequest\""] {
            let parsed: IpcMessageType = serde_json::from_str(alias).unwrap();
            assert_eq!(parsed, IpcMessageType::AutofillRequest, "alias {alias}");
        }

        let parsed: IpcMessageType = serde_json::from_str("\"open_vault\"").unwrap();
        assert_eq!(parsed, IpcMessageType::OpenVault);
    }

    #[test]
    fn message_constructors() {
        let ping = IpcMessage::ping();
        assert_eq!(ping.msg_type, IpcMessageType::Ping);

        let pong = IpcMessage::pong();
        assert_eq!(pong.msg_type, IpcMessageType::Pong);
        assert_eq!(pong.payload["connected"], true);

        let err = IpcMessage::error("boom".into());
        assert_eq!(err.msg_type, IpcMessageType::Error);
        assert_eq!(err.payload["message"], "boom");
    }
}
