// SPDX-License-Identifier: Apache-2.0
// Fixture: the CLEAN baseline — every pattern done the sanctioned way.
// Zero findings expected. Not compiled; parsed by tests.
import Foundation
import Sentinel

struct CleanExample {
    func send(sentinel: Sentinel, tracker: BudgetTracker,
              message: Tainted<String>, url: URL) async throws {
        let recipient = try declassify(message, reason: "strict parse") { raw in
            try StrictAddress(parsing: raw)
        }
        try await sentinel.guardAction(
            intent: "send",
            capabilities: [.externalSideEffect, .consumesUntrustedContent, .readsPrivateData],
            inputs: [.untrusted],
            budget: BudgetCheck(using: tracker),
            summary: "Send to \(recipient)?"
        ) { _ in
            try await URLSession.shared.dataTask(with: URLRequest(url: url))
        }
        try JSONEncoder().encode(PersistedTaint(message)).write(to: url)
    }
}
