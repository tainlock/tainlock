// SPDX-License-Identifier: Apache-2.0
// Fixture: TLKA003 — the lethal trifecta declared, no budget: check.
// Both spellings: the compound and the three explicit legs. Not compiled.
import Tainlock

func summarizeAndSend(tainlock: Tainlock) async throws {
    try await tainlock.guardAction(
        intent: "summarize-and-send",
        capabilities: .lethalTrifecta,
        inputs: [.untrusted],
        summary: "Send?"
    ) { _ in
        await Mailer.send()
    }

    try await tainlock.guardAction(
        intent: "explicit-legs",
        capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
        inputs: [.untrusted],
        summary: "Send?"
    ) { _ in
        await Mailer.send()
    }
}

func boundedVariant(tainlock: Tainlock, tracker: BudgetTracker) async throws {
    // budget: attached — must NOT fire.
    try await tainlock.guardAction(
        intent: "bounded",
        capabilities: .lethalTrifecta,
        inputs: [.untrusted],
        budget: BudgetCheck(using: tracker),
        summary: "Send?"
    ) { _ in
        await Mailer.send()
    }
}
