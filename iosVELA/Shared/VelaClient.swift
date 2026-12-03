import Foundation

/// Redirect policy shared by every VELA API request.
///
/// URLSession re-sends request headers — including the Authorization Bearer
/// token — when it follows a redirect. The sync server is untrusted in
/// VELA's threat model, so a compromised/misconfigured server (or an open
/// redirect on it) could bounce an authenticated request at an attacker's
/// host and hand over the bearer token. Same-host redirects are followed;
/// anything else cancels the request.
final class VelaRedirectGuard: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        if Self.shouldFollow(original: task.originalRequest?.url, target: request.url) {
            completionHandler(request)
        } else {
            completionHandler(nil)
        }
    }

    /// The policy, pure so it can be tested directly: driving a 302 through
    /// URLSession + URLProtocol in tests crashed the runner, and the delegate
    /// shape needs a live task that can't be constructed headlessly.
    static func shouldFollow(original: URL?, target: URL?) -> Bool {
        guard let originalHost = original?.host, let targetHost = target?.host else {
            return false
        }
        return originalHost.caseInsensitiveCompare(targetHost) == .orderedSame
    }
}

/// Async URLSession client for the VELA server (default `https://vault.klyt.eu`).
///
/// Implements the SPEC §§6-8 client surface used by Phase 4: account register,
/// the challenge/verify auth handshake, PASETO session with `X-New-Token`
/// renewal, the chunk sync protocol, sharing, and recovery-share storage.
/// The server only ever sees opaque ciphertext — all crypto happens via the core.
actor VelaClient {
    struct ServerError: LocalizedError {
        let status: Int
        let body: String
        var errorDescription: String? { String(localized: "server \(status): \(body)") }
    }

    let baseURL: URL
    private let session: URLSession
    private var token: String?

    /// Session used when the caller does not supply one. A non-shared
    /// session is required so the redirect guard actually runs — `.shared`
    /// has no delegate and follows redirects unconditionally.
    private static let guardedSession: URLSession = {
        let config = URLSessionConfiguration.default
        return URLSession(configuration: config, delegate: VelaRedirectGuard(), delegateQueue: nil)
    }()

    init(baseURL: URL = URL(string: "https://vault.klyt.eu")!,
         token: String? = nil,
         session: URLSession = VelaClient.guardedSession) {
        self.baseURL = baseURL
        self.token = token
        self.session = session
    }

    var currentToken: String? { token }
    func setToken(_ token: String?) { self.token = token }

    // MARK: - Health / account / auth

    struct Health: Decodable { let status: String }

    func health() async throws -> Health {
        try await request("GET", "/health", auth: false)
    }

    struct RegisterResponse: Decodable {
        let user_id: String
        let device_id: String
        let token: String?
    }

    func register(hybridEK: String, hybridVK: String, deviceName: String, deviceType: String = "ios",
                  shareEK: String? = nil, shareEKSignedAt: String? = nil,
                  shareEKSignature: String? = nil) async throws -> RegisterResponse {
        var body: [String: Any] = [
            "hybrid_ek": hybridEK, "hybrid_vk": hybridVK,
            "device_name": deviceName, "device_type": deviceType,
        ]
        // M19: an initial share key must arrive device-signed.
        if let shareEK = shareEK {
            body["share_ek"] = shareEK
            body["share_ek_signed_at"] = shareEKSignedAt ?? ""
            body["share_ek_signature"] = shareEKSignature ?? ""
        }
        let resp: RegisterResponse = try await request("POST", "/account/register", json: body, auth: false)
        if let t = resp.token { token = t }
        return resp
    }

    struct ChallengeResponse: Decodable { let challenge: String }

    func challenge() async throws -> String {
        let resp: ChallengeResponse = try await request("GET", "/auth/challenge", auth: false)
        return resp.challenge
    }

    struct VerifyResponse: Decodable {
        let token: String
        let user_id: String
    }

    func verify(deviceID: String, challenge: String, signature: String,
                deviceName: String? = nil, deviceType: String? = nil) async throws -> VerifyResponse {
        var body: [String: Any] = [
            "device_id": deviceID, "challenge": challenge, "signature": signature,
        ]
        if let deviceName = deviceName { body["device_name"] = deviceName }
        if let deviceType = deviceType { body["device_type"] = deviceType }
        let resp: VerifyResponse = try await request("POST", "/auth/verify", json: body, auth: false)
        token = resp.token
        return resp
    }

    func logout() async throws {
        _ = try await requestRaw("POST", "/auth/logout", body: nil)
        token = nil
    }

    // MARK: - Vault sync (chunk protocol)

    struct ChunkMeta: Decodable {
        let chunk_id: String
        let version: Int
        let lamport_clock: Int
        let last_writer: String?
    }
    struct SyncManifest: Decodable {
        let chunks: [ChunkMeta]
        /// Account key epoch the manifest was served under. Pre-epoch servers
        /// omit the field and can only serve epoch 1 (same rule as Android).
        let epoch: Int

        private enum CodingKeys: String, CodingKey { case chunks, epoch }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            chunks = try container.decode([ChunkMeta].self, forKey: .chunks)
            epoch = try container.decodeIfPresent(Int.self, forKey: .epoch) ?? 1
        }
    }

    func syncManifest() async throws -> SyncManifest {
        try await request("GET", "/vault/sync", auth: true)
    }

    struct VaultEpoch: Decodable {
        let epoch: Int
        let state: String
    }

    /// Fetch the epoch whose key material must be used for new capsules.
    func vaultEpoch() async throws -> VaultEpoch {
        try await request("GET", "/vault/epoch", auth: true)
    }

    /// A fetched chunk: the base64 ciphertext (ready for `decryptVaultChunk`) and its version.
    struct FetchedChunk {
        let ciphertextBase64: String
        let version: Int
        let lamportClock: Int
    }

    func getChunk(_ chunkID: String) async throws -> FetchedChunk {
        let (data, http) = try await requestRaw("GET", "/vault/chunk/\(Self.pathComponent(chunkID))", body: nil)
        // The server returns the raw ciphertext bytes; base64-encode them for the core.
        let ciphertextB64 = data.base64EncodedString()
        let version = Int(http.value(forHTTPHeaderField: "X-Chunk-Version") ?? "") ?? 0
        let lamport = Int(http.value(forHTTPHeaderField: "X-Lamport-Clock") ?? "") ?? 0
        return FetchedChunk(ciphertextBase64: ciphertextB64, version: version, lamportClock: lamport)
    }

    /// This client preserves folders, tags and richer fields (vault schema 2).
    static let writeSchema = "2"

    struct SchemaStatus: Decodable {
        let minimum_write_schema: Int
        let supported_schema: Int
    }

    /// Raise the account's schema floor so clients that would drop folders
    /// and richer fields can no longer overwrite this vault.
    func activateRichSchema() async throws {
        let status: SchemaStatus
        do {
            status = try await request("POST", "/vault/schema", auth: true)
        } catch let error as ServerError where error.status == 404 {
            throw ServerError(status: 404, body: "Update the server to sync folders and custom fields")
        }
        guard status.supported_schema >= 2 else {
            throw ServerError(status: 0, body: "This server does not support folders and custom fields")
        }
    }

    /// Delete a stale chunk (used when the vault shrinks or migrates chunk ids).
    func deleteChunk(_ chunkID: String, ifMatch: Int, keyEpoch: Int) async throws {
        guard keyEpoch >= 1 else {
            throw ServerError(status: 0, body: "vault epoch must be positive")
        }
        _ = try await requestRaw("DELETE", "/vault/chunk/\(Self.pathComponent(chunkID))", body: nil,
                                 headers: ["If-Match": String(ifMatch),
                                           "X-Vela-Epoch": String(keyEpoch),
                                           "X-Vela-Write-Schema": Self.writeSchema])
    }

    /// Upload a chunk. `ifMatch` = 0 to insert, else the current version. Returns the new version.
    func putChunk(_ chunkID: String, ciphertextBase64: String, ifMatch: Int,
                  lamportClock: Int, keyEpoch: Int) async throws -> Int {
        guard keyEpoch >= 1 else {
            throw ServerError(status: 0, body: "vault epoch must be positive")
        }
        guard let raw = Data(base64Encoded: ciphertextBase64) else {
            throw ServerError(status: 0, body: "invalid ciphertext base64")
        }
        let (data, _) = try await requestRaw(
            "PUT", "/vault/chunk/\(Self.pathComponent(chunkID))", body: raw,
            headers: ["If-Match": String(ifMatch), "X-Lamport-Clock": String(lamportClock),
                      "X-Vela-Epoch": String(keyEpoch),
                      "X-Vela-Write-Schema": Self.writeSchema,
                      "Content-Type": "application/octet-stream"]
        )
        struct PutResp: Decodable { let version: Int }
        return (try? JSONDecoder().decode(PutResp.self, from: data))?.version ?? (ifMatch + 1)
    }

    // MARK: - Vault change stream (SSE)

    /// One decoded `GET /vault/events` payload. `hello` has no kind; `resync`
    /// (epoch commit / lagged subscriber) has a kind but no writer.
    struct VaultEvent: Decodable, Sendable {
        let revision: Int?
        let writer: String?
        let epoch: Int?
        let kind: String?
    }

    /// Whether an event asks this device to sync. The opening `hello` is
    /// informational, and a change this device wrote is already on the server.
    static func eventRequestsSync(_ event: VaultEvent, deviceID: String?) -> Bool {
        guard event.kind != nil else { return false }
        guard let writer = event.writer else { return true }
        return writer != deviceID
    }

    /// Join the `data:` lines of one SSE frame into its payload.
    static func payload(fromEventLines lines: [String]) -> String? {
        let data = lines.compactMap { line -> String? in
            guard line.hasPrefix("data:") else { return nil }
            var value = String(line.dropFirst(5))
            if value.hasPrefix(" ") { value.removeFirst() }
            return value
        }.joined(separator: "\n")
        return data.isEmpty ? nil : data
    }

    /// Follow `GET /vault/events`. The stream throws (or finishes) when the
    /// connection ends; the caller owns reconnection and backoff. Only decoded
    /// events are yielded — keep-alive comments and hello frames are skipped
    /// here so callers cannot mistake them for changes.
    func vaultEvents() async throws -> AsyncThrowingStream<VaultEvent, Error> {
        guard let url = URL(string: "/vault/events", relativeTo: baseURL) else {
            throw ServerError(status: 0, body: "bad path /vault/events")
        }
        var req = URLRequest(url: url)
        req.setValue("text/event-stream", forHTTPHeaderField: "Accept")
        if let token = token {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }

        let (bytes, response) = try await session.bytes(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw ServerError(status: 0, body: "no HTTP response")
        }
        guard (200..<300).contains(http.statusCode) else {
            throw ServerError(status: http.statusCode, body: "event stream refused")
        }
        // Adopt a rotated token from the stream's response headers, then forget
        // the rest of the response: the body is read via `bytes`.
        if let newToken = http.value(forHTTPHeaderField: "X-New-Token"), !newToken.isEmpty {
            token = newToken
        }

        return AsyncThrowingStream { continuation in
            let task = Task {
                var lines: [String] = []
                do {
                    for try await line in bytes.lines {
                        if line.isEmpty {
                            if let payload = Self.payload(fromEventLines: lines),
                               let event = try? JSONDecoder().decode(VaultEvent.self, from: Data(payload.utf8)) {
                                continuation.yield(event)
                            }
                            lines.removeAll(keepingCapacity: true)
                        } else {
                            lines.append(line)
                        }
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }

    // MARK: - Sharing

    struct ShareSendResponse: Decodable {
        let inbox_id: String
        let share_id: String
    }

    func sendShare(recipientUserID: String, capsuleBase64: String) async throws -> ShareSendResponse {
        try await request("POST", "/share/send",
                          json: ["recipient_user_id": recipientUserID, "capsule": capsuleBase64], auth: true)
    }

    struct InboxItem: Decodable {
        let id: String
        let sender_user_id: String
        let capsule: String
        let created_at: String
    }
    struct InboxResponse: Decodable {
        let items: [InboxItem]
        let has_more: Bool
    }

    func shareInbox(limit: Int = 50) async throws -> InboxResponse {
        try await request("GET", "/share/inbox?limit=\(limit)", auth: true)
    }

    func deleteInboxItem(_ id: String) async throws {
        _ = try await requestRaw("DELETE", "/share/inbox/\(Self.pathComponent(id))", body: nil)
    }

    struct LinkedShareItem: Decodable, Identifiable {
        let id: String
        let sender_user_id: String
        let recipient_user_id: String
        let capsule: String
        let created_at: String
        let updated_at: String
        let revoked: Bool
    }
    struct LinkedSharesResponse: Decodable { let items: [LinkedShareItem] }

    func linkedShares() async throws -> [LinkedShareItem] {
        let resp: LinkedSharesResponse = try await request("GET", "/share/linked", auth: true)
        return resp.items
    }

    func deleteLinkedShare(_ id: String) async throws {
        _ = try await requestRaw("DELETE", "/share/linked/\(Self.pathComponent(id))", body: nil)
    }

    struct RecipientEKResponse: Decodable { let share_ek: String }

    /// Fetch the share public key registered by a given user.
    func getRecipientShareEK(userID: String) async throws -> String {
        let resp: RecipientEKResponse = try await request("GET", "/share/recipient/\(Self.pathComponent(userID))/ek", auth: true)
        return resp.share_ek
    }

    /// Update the capsule of an existing linked share (used when the sender changes the vault item).
    func updateLinkedShare(id: String, capsuleBase64: String) async throws {
        let _: EmptyResponse = try await request("PUT", "/share/linked/\(Self.pathComponent(id))",
                                                  json: ["capsule": capsuleBase64], auth: true)
    }

    /// Register (or update) the caller's own share encapsulation key.
    /// M19: requires a binding signature from one of the account's devices.
    func putMyShareEK(_ shareEK: String, deviceID: String, signedAt: String,
                      signature: String) async throws {
        let _: EmptyResponse = try await request("PUT", "/share/my-ek",
                                                  json: ["share_ek": shareEK,
                                                         "device_id": deviceID,
                                                         "signed_at": signedAt,
                                                         "signature": signature], auth: true)
    }

    struct WebKeysResponse: Decodable { let ephemeral_pk: String; let web_vk: String }

    /// Look up a pending web session's ephemeral public keys (the QR carries only
    /// the session id). Returns `(ephemeral_pk, web_vk)`; `web_vk` is empty for RO.
    func getWebSessionKeys(sessionID: String) async throws -> (String, String) {
        let resp: WebKeysResponse = try await request("GET", "/web-session/\(Self.pathComponent(sessionID))/keys", auth: true)
        return (resp.ephemeral_pk, resp.web_vk)
    }

    struct GrantWebResponse: Decodable { let granted: Bool; let expires_at: String }

    /// Approve an ephemeral web session: deliver the sealed capsule with the
    /// chosen mode and TTL. `linkNonce` is echoed back from the link code so the
    /// server can bind the grant to the requesting browser.
    /// Returns the server-clamped expiry (RFC3339).
    func grantWebSession(sessionID: String, mode: String,
                         capsuleBase64: String, ttlSecs: Int,
                         linkNonce: String, keyEpoch: Int) async throws -> String {
        let json: [String: Any] = [
            "mode": mode, "capsule": capsuleBase64, "ttl_secs": ttlSecs, "link_nonce": linkNonce,
            "key_epoch": keyEpoch,
        ]
        let resp: GrantWebResponse = try await request(
            "POST", "/web-session/\(Self.pathComponent(sessionID))/grant",
            json: json, auth: true)
        return resp.expires_at
    }

    // MARK: - Web sessions

    struct WebSessionInfo: Decodable, Identifiable {
        let id: String
        let mode: String
        let status: String
        let created_at: String
        let expires_at: String?
    }
    private struct WebSessionsResponse: Decodable { let sessions: [WebSessionInfo] }

    func listWebSessions() async throws -> [WebSessionInfo] {
        let resp: WebSessionsResponse = try await request("GET", "/web-sessions", auth: true)
        return resp.sessions
    }

    func revokeWebSession(id: String) async throws {
        _ = try await requestRaw("DELETE", "/web-session/\(Self.pathComponent(id))", body: nil)
    }

    // MARK: - Devices

    struct DeviceInfo: Decodable, Identifiable {
        let id: String
        let name: String
        let device_type: String
        let enrolled_by: String?
        let last_active: String?
        let revoked: Bool
        let pending: Bool
        let created_at: String
    }
    struct ListDevicesResponse: Decodable { let devices: [DeviceInfo] }

    func listDevices() async throws -> [DeviceInfo] {
        let resp: ListDevicesResponse = try await request("GET", "/devices", auth: true)
        return resp.devices
    }

    func revokeDevice(targetDeviceID: String) async throws {
        let _: EmptyResponse = try await request("POST", "/device/revoke",
                                                 json: ["target_device_id": targetDeviceID], auth: true)
    }

    // MARK: - Enrollment (joining side)

    struct CapsuleResponse: Decodable { let capsule: String }

    /// Download this device's one-shot RMS capsule (cleared server-side after).
    func getCapsule() async throws -> String {
        let resp: CapsuleResponse = try await request("GET", "/device/capsule", auth: true)
        return resp.capsule
    }

    // ── Enrollment v3 (audit P-1) ───────────────────────────────────────────
    //
    // Both calls are unauthenticated by necessity: this device has no identity
    // the server knows about yet, which is the thing it is asking for. What
    // stands in is the grant id for the claim, and a signature under the key
    // that claimed for the result.

    /// Present this device's *public* keys under a grant.
    ///
    /// A grant admits exactly one claim, so losing the race is reported (409)
    /// rather than silently replacing whoever claimed first — a hijack nobody
    /// noticed is the failure this design exists to prevent.
    func claimEnrollmentGrant(grantID: String, hybridEK: String, hybridVK: String,
                              deviceName: String, deviceType: String) async throws {
        let body: [String: Any] = [
            "hybrid_ek": hybridEK, "hybrid_vk": hybridVK,
            "device_name": deviceName, "device_type": deviceType,
        ]
        let _: EmptyResponse = try await request(
            "POST", "/device/enrollment-grant/\(Self.pathComponent(grantID))/claim", json: body, auth: false)
    }

    private struct EnrollmentResultResponse: Decodable {
        let status: String
        let device_id: String?
    }

    /// Ask which device this one became. `nil` while the other device's user
    /// has not confirmed yet.
    func collectEnrollmentResult(grantID: String, signature: String) async throws -> String? {
        let resp: EnrollmentResultResponse = try await request(
            "POST", "/device/enrollment-grant/\(Self.pathComponent(grantID))/result",
            json: ["signature": signature], auth: false)
        return resp.status == "enrolled" ? resp.device_id : nil
    }

    struct EnrollmentPackageResponse: Decodable { let ciphertext: String }

    /// Fetch an enrollment package by token (no auth — the token is the secret).
    func getEnrollmentPackage(token: String) async throws -> String {
        let resp: EnrollmentPackageResponse = try await request("GET", "/device/enrollment-package/\(Self.pathComponent(token))", auth: false)
        return resp.ciphertext
    }

    // MARK: - Recovery share

    func putRecoveryShare(_ shareBase64: String, keyEpoch: Int, splitID: String, possessionHashBase64: String) async throws {
        guard keyEpoch >= 1 else {
            throw ServerError(status: 0, body: "recovery share epoch must be positive")
        }
        guard !splitID.isEmpty else {
            throw ServerError(status: 0, body: "recovery split ID is required")
        }
        guard !possessionHashBase64.isEmpty else {
            throw ServerError(status: 0, body: "RMS possession hash is required")
        }
        let _: EmptyResponse = try await request(
            "PUT", "/recovery/share",
            json: ["share": shareBase64, "key_epoch": keyEpoch, "split_id": splitID,
                   "possession_hash": possessionHashBase64], auth: true)
    }

    func finalizeRecoveryShare(keyEpoch: Int, splitID: String) async throws {
        guard keyEpoch >= 1, !splitID.isEmpty else {
            throw ServerError(status: 0, body: "valid recovery epoch and split ID are required")
        }
        let _: EmptyResponse = try await request(
            "POST", "/recovery/share/finalize",
            json: ["key_epoch": keyEpoch, "split_id": splitID], auth: true)
    }

    struct RecoveryShareResponse: Decodable { let share: String }

    func getRecoveryShare() async throws -> String {
        let resp: RecoveryShareResponse = try await request("GET", "/recovery/share", auth: true)
        return resp.share
    }

    func deleteRecoveryShare(keyEpoch: Int) async throws {
        guard keyEpoch >= 1 else {
            throw ServerError(status: 0, body: "recovery share epoch must be positive")
        }
        _ = try await requestRaw(
            "DELETE", "/recovery/share", body: nil,
            headers: ["X-Vela-Epoch": String(keyEpoch)])
    }

    // MARK: - WebAuthn recovery credential (registration side)

    func startRecoveryWebAuthnRegistration() async throws -> [String: Any] {
        let bodyData = try JSONSerialization.data(withJSONObject: [String: Any]())
        let (data, _) = try await requestRaw(
            "POST", "/recovery/webauthn/register/start", body: bodyData,
            headers: ["Content-Type": "application/json"], auth: true)
        return try Self.jsonObject(data)
    }

    func finishRecoveryWebAuthnRegistration(credentialJSON: [String: Any]) async throws -> Bool {
        let bodyData = try JSONSerialization.data(withJSONObject: credentialJSON)
        let (data, _) = try await requestRaw(
            "POST", "/recovery/webauthn/register/finish", body: bodyData,
            headers: ["Content-Type": "application/json"], auth: true)
        let obj = try Self.jsonObject(data)
        return (obj["registered"] as? Bool) ?? false
    }

    // MARK: - Account recovery (download side, SPEC.md §4.3)

    struct RecoveryInitiateResult {
        let recoveryID: String?
        let publicKeyJSON: [String: Any]
    }

    /// Starts the WebAuthn assertion ceremony for a user with a stored
    /// recovery share and recovery passkey. Unauthenticated — there is no
    /// session yet on a brand-new device.
    func initiateRecovery(userID: String) async throws -> RecoveryInitiateResult {
        let bodyData = try JSONSerialization.data(withJSONObject: ["user_id": userID])
        let (data, _) = try await requestRaw(
            "POST", "/recovery/initiate", body: bodyData,
            headers: ["Content-Type": "application/json"], auth: false)
        let obj = try Self.jsonObject(data)
        let publicKey = (obj["public_key"] as? [String: Any]) ?? [:]
        return RecoveryInitiateResult(recoveryID: obj["recovery_id"] as? String, publicKeyJSON: publicKey)
    }

    struct RecoveryRecoverResult {
        let shareBase64: String
        let recoveryGrant: String
        let keyEpoch: Int
        let splitID: String?
    }

    /// Submits the WebAuthn assertion; the server releases Share 2 plus a
    /// single-use grant redeemable at `enrollDeviceViaRecovery`.
    func recoverAccount(userID: String, recoveryID: String?, credentialJSON: [String: Any]) async throws -> RecoveryRecoverResult {
        var body: [String: Any] = ["user_id": userID, "credential": credentialJSON]
        if let recoveryID = recoveryID { body["recovery_id"] = recoveryID }
        let bodyData = try JSONSerialization.data(withJSONObject: body)
        let (data, _) = try await requestRaw(
            "POST", "/recovery/recover", body: bodyData,
            headers: ["Content-Type": "application/json"], auth: false)
        struct Resp: Decodable {
            let share: String
            let recovery_grant: String
            let key_epoch: Int
            let split_id: String?
        }
        let resp = try JSONDecoder().decode(Resp.self, from: data)
        guard resp.key_epoch >= 1 else {
            throw ServerError(status: 0, body: "server returned an invalid recovery epoch")
        }
        return RecoveryRecoverResult(
            shareBase64: resp.share, recoveryGrant: resp.recovery_grant,
            keyEpoch: resp.key_epoch, splitID: resp.split_id)
    }

    /// Registers this device's identity key against an existing account once
    /// its RMS has been reconstructed from Share 1 + Share 2. There is no
    /// other enrolled device to authorize this one (SPEC.md §4.2) — the
    /// single-use `recoveryGrant` from `recoverAccount` stands in for that
    /// signature.
    func enrollDeviceViaRecovery(userID: String, recoveryGrant: String, hybridEK: String, hybridVK: String,
                                  deviceName: String?, deviceType: String = "ios") async throws -> String {
        var body: [String: Any] = [
            "user_id": userID, "recovery_grant": recoveryGrant,
            "hybrid_ek": hybridEK, "hybrid_vk": hybridVK, "device_type": deviceType,
        ]
        if let deviceName = deviceName { body["device_name"] = deviceName }
        struct Resp: Decodable { let device_id: String }
        let resp: Resp = try await request("POST", "/recovery/enroll-device", json: body, auth: false)
        return resp.device_id
    }

    private static func jsonObject(_ data: Data) throws -> [String: Any] {
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw ServerError(status: 0, body: "invalid JSON response")
        }
        return obj
    }

    // MARK: - Request plumbing

    /// Percent-encodes an untrusted value for interpolation into a URL path.
    /// `URL(string:relativeTo:)` resolves `..` segments and raw `/`s, so a
    /// crafted chunk id / session id / token could reach a different endpoint
    /// of the base host while still carrying our Authorization header.
    private static func pathComponent(_ value: String) -> String {
        var allowed = CharacterSet.urlPathAllowed
        allowed.remove("/")
        return value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
    }

    private struct EmptyResponse: Decodable {
        init() {}
        init(from decoder: Decoder) throws {}
    }

    private func request<T: Decodable>(_ method: String, _ path: String,
                                       json: [String: Any]? = nil, auth: Bool = true) async throws -> T {
        let body = try json.map { try JSONSerialization.data(withJSONObject: $0) }
        var headers: [String: String] = [:]
        if json != nil { headers["Content-Type"] = "application/json" }
        let (data, _) = try await requestRaw(method, path, body: body, headers: headers, auth: auth)
        if T.self == EmptyResponse.self { return EmptyResponse() as! T }
        return try JSONDecoder().decode(T.self, from: data)
    }

    @discardableResult
    private func requestRaw(_ method: String, _ path: String, body: Data?,
                            headers: [String: String] = [:], auth: Bool = true) async throws -> (Data, HTTPURLResponse) {
        guard let url = URL(string: path, relativeTo: baseURL) else {
            throw ServerError(status: 0, body: "bad path \(path)")
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.httpBody = body
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        if auth, let token = token {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }

        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw ServerError(status: 0, body: "no HTTP response")
        }
        // Sliding-session renewal: adopt a rotated token when offered — but
        // only on a 2xx response to an authenticated request. Harvesting the
        // header unconditionally would let any error response, redirect
        // landing page, or unauthenticated endpoint plant a token of its
        // choosing into this client's session state.
        guard (200..<300).contains(http.statusCode) else {
            throw ServerError(status: http.statusCode, body: String(decoding: data, as: UTF8.self))
        }
        if auth, let newToken = http.value(forHTTPHeaderField: "X-New-Token"), !newToken.isEmpty {
            token = newToken
        }
        return (data, http)
    }
}
