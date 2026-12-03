import Foundation
import SwiftUI

/// Drives the breach monitor: k-anonymity password checks over stored logins,
/// and an email breach lookup.
@MainActor
final class BreachViewModel: ObservableObject {
    struct PasswordResult: Identifiable {
        let id: String
        let name: String
        let breached: Bool
        let count: Int
    }

    @Published var passwordResults: [PasswordResult] = []
    @Published var emailBreaches: [EmailBreach] = []
    @Published var status = ""
    @Published var busy = false

    private unowned let vault: VaultViewModel

    init(vault: VaultViewModel) { self.vault = vault }

    func checkAllPasswords() {
        run(String(localized: "Checking passwords")) { [self] in
            var results: [PasswordResult] = []
            for item in vault.items where item.item_type == "login" {
                guard let password = item.password, !password.isEmpty else { continue }
                let result = try await BreachService.checkPassword(password)
                results.append(PasswordResult(id: item.id, name: item.name,
                                              breached: result.breached, count: result.count))
            }
            passwordResults = results
            let exposed = results.filter { $0.breached }.count
            AuditLog.shared.record("breach_passwords_checked", "\(exposed) exposed")
            return exposed == 0 ? String(localized: "All \(results.count) passwords are secure") : String(localized: "\(exposed) compromised password(s)")
        }
    }

    func checkEmail(_ email: String) {
        let trimmed = email.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return }
        run(String(localized: "Checking email")) { [self] in
            let breaches = try await BreachService.checkEmail(trimmed)
            emailBreaches = breaches
            AuditLog.shared.record("breach_email_checked", "\(breaches.count) breach(es)")
            return breaches.isEmpty ? String(localized: "No breaches found for \(trimmed)") : String(localized: "\(breaches.count) breach(es) found")
        }
    }

    private func run(_ label: String, _ work: @escaping () async throws -> String) {
        // Without this guard, a double-tap would run overlapping checks
        // concurrently.
        guard !busy else { return }
        busy = true
        status = String(localized: "\(label)…")
        Task { @MainActor in
            do { status = try await work() }
            catch { status = String(localized: "\(label) failed: \(error.localizedDescription)") }
            busy = false
        }
    }
}
