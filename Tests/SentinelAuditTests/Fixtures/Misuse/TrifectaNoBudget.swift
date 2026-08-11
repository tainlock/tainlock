// SPDX-License-Identifier: Apache-2.0
// Fixture: SENTA003 — the lethal trifecta declared, no budget: check.
// Both spellings: the compound and the three explicit legs. Not compiled.
import Sentinel

func summarizeAndSend(sentinel: Sentinel) async throws {
    try await sentinel.guardAction(
        intent: "summarize-and-send",
        capabilities: .lethalTrifecta,
        inputs: [.untrusted],
        summary: "Send?"
    ) { _ in
        await Mailer.send()
    }

    try await sentinel.guardAction(
        intent: "explicit-legs",
        capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
        inputs: [.untrusted],
        summary: "Send?"
    ) { _ in
        await Mailer.send()
    }
}

func boundedVariant(sentinel: Sentinel, tracker: BudgetTracker) async throws {
    // budget: attached — must NOT fire.
    try await sentinel.guardAction(
        intent: "bounded",
        capabilities: .lethalTrifecta,
        inputs: [.untrusted],
        budget: BudgetCheck(using: tracker),
        summary: "Send?"
    ) { _ in
        await Mailer.send()
    }
}
