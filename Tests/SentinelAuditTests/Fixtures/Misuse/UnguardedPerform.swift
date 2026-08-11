// SPDX-License-Identifier: Apache-2.0
// Fixture: SENTA005 — an AppIntent whose perform() reaches for URLSession
// with no gate in the body. Not compiled; parsed by tests.
import AppIntents
import Foundation

struct ShareNotesIntent: AppIntent {
    static let title: LocalizedStringResource = "Share Notes"

    func perform() async throws -> some IntentResult {
        let session = URLSession.shared
        _ = try await session.dataTask(with: URLRequest(url: uploadURL))
        return .result()
    }
}

struct GuardedShareIntent: AppIntent {
    static let title: LocalizedStringResource = "Share Notes (guarded)"

    func perform() async throws -> some IntentResult {
        // Gated — must NOT fire, even though URLSession appears.
        try await sentinel.guardAction(
            intent: "share-notes",
            capabilities: [.externalSideEffect],
            inputs: [.untrusted],
            summary: "Share?"
        ) { _ in
            _ = try await URLSession.shared.dataTask(with: URLRequest(url: uploadURL))
        }
        return .result()
    }
}

struct NotAnIntent {
    // Same body, but the type conforms to nothing intent-like — must NOT fire.
    func perform() async throws {
        _ = try await URLSession.shared.dataTask(with: URLRequest(url: uploadURL))
    }
}
