// SPDX-License-Identifier: Apache-2.0
// Fixture: SENTA001 — a guarded body that touches URLSession while the
// declaration covers only .readsPrivateData. Not compiled; parsed by tests.
import Foundation

struct Mailer {
    static func summarize(_ text: String) async throws -> String { text }
}

func sendSummary(sentinel: Sentinel, session: URLSession) async throws {
    try await sentinel.guardAction(
        intent: "send-summary",
        capabilities: [.readsPrivateData],
        inputs: [.untrusted],
        summary: "Send the summary?"
    ) { _ in
        let (data, _) = try await session.dataTask(with: URLRequest(url: someURL))
        _ = data
    }
}
