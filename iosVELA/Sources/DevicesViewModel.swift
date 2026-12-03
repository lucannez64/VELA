import Foundation
import SwiftUI

/// Lists the account's devices and revokes them (not the current device).
@MainActor
final class DevicesViewModel: ObservableObject {
    @Published var devices: [VelaClient.DeviceInfo] = []
    @Published var webSessions: [VelaClient.WebSessionInfo] = []
    @Published var status = ""
    @Published var busy = false

    private let account: AccountViewModel

    init(account: AccountViewModel) { self.account = account }

    var currentDeviceID: String? { account.deviceID }

    func refresh() {
        run(String(localized: "Loading")) { [self] in
            guard let client = account.makeClient() else { throw Fail(String(localized: "register first")) }
            // Keep authenticated calls sequential: the first can rotate and
            // revoke the bearer token that the second request would otherwise
            // already have captured.
            let list = try await client.listDevices()
            await account.adoptToken(from: client)
            let sessions = try await client.listWebSessions()
            await account.adoptToken(from: client)
            devices = list
            webSessions = sessions
            return String(localized: "\(list.filter { !$0.revoked }.count) active device(s)")
        }
    }

    func revoke(_ device: VelaClient.DeviceInfo) {
        run(String(localized: "Revoking")) { [self] in
            guard let client = account.makeClient() else { throw Fail(String(localized: "register first")) }
            try await client.revokeDevice(targetDeviceID: device.id)
            let list = try await client.listDevices()
            await account.adoptToken(from: client)
            devices = list
            AuditLog.shared.record("device_revoked", device.name)
            return String(localized: "Revoked \(device.name)")
        }
    }

    func revokeWebSession(_ session: VelaClient.WebSessionInfo) {
        run(String(localized: "Revoking web session")) { [self] in
            guard let client = account.makeClient() else { throw Fail(String(localized: "register first")) }
            try await client.revokeWebSession(id: session.id)
            let sessions = try await client.listWebSessions()
            await account.adoptToken(from: client)
            webSessions = sessions
            AuditLog.shared.record("web_session_revoked", session.mode)
            return String(localized: "Web session revoked")
        }
    }

    private func run(_ label: String, _ work: @escaping () async throws -> String) {
        // Without this guard, a double-tap (e.g. "Revoke" fired twice, or a
        // refresh racing a revoke) would run both concurrently.
        guard !busy else { return }
        busy = true
        status = String(localized: "\(label)…")
        Task { @MainActor in
            do { status = try await work() }
            catch { status = String(localized: "\(label) failed: \(error.localizedDescription)") }
            busy = false
        }
    }

    private struct Fail: LocalizedError {
        let message: String
        init(_ m: String) { message = m }
        var errorDescription: String? { message }
    }
}
