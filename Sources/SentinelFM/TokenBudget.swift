// SPDX-License-Identifier: Apache-2.0
//
//  TokenBudget.swift
//  SentinelFM
//
//  Token-denominated session caps — the token counterpart of the core
//  `ResourceBudget` (steps / wall-clock / spend), living in the adapter
//  layer because that is where a DETERMINISTIC counter exists: the
//  platform's own tokenizer, `SystemLanguageModel.tokenCount(for:)`
//  (iOS 26.4+, verified against the 26.5 swiftinterface). No estimation
//  heuristic may stand in for it on the security path (Principle 1 — the
//  count is a security input, and a guessed count is a guessed limit), so
//  where the API is unavailable the budget is honestly UNENFORCEABLE:
//  the ledger cannot be constructed without a counter, and Assurance
//  SENT011 warns when an intent declares a token budget no counting API
//  backs. Never a silent no-op.
//

import Foundation
import Sentinel

// MARK: - The budget

/// Hard token caps for one model session. Every limit is optional; an unset
/// limit is unlimited. A budget with NO cap set enforces nothing — declare
/// `IntentProfile.declaresTokenBudget` from ``enforcesAnyCap``, not from this
/// value's mere existence: Assurance audits the developer's declaration and
/// cannot see the budget itself (the declaration is defined as "a token
/// budget with at least one cap set").
///
/// **Guarantees:** caps that ARE set are enforced deterministically by
/// ``TokenBudgetLedger`` against the counts its counter returns.
/// **Does not guarantee:** anything about limits left unset, or about text
/// that reaches the model without being admitted through the ledger.
public struct TokenBudget: Sendable {
    /// Maximum tokens for any single admitted prompt.
    public let maxPromptTokens: Int?

    /// Cumulative cap across every COUNTED admission attempt in the session —
    /// denied ones included (a countable denied attempt still consumes; an
    /// uncountable one — throwing/negative counter — is refused without
    /// charging; see ``TokenBudgetLedger/admit(prompt:)``).
    public let maxSessionTokens: Int?

    /// Negative caps are clamped to zero — zero means "already exhausted",
    /// never reinterpreted as "unset" (same rule as `ResourceBudget`).
    public init(maxPromptTokens: Int? = nil, maxSessionTokens: Int? = nil) {
        self.maxPromptTokens = maxPromptTokens.map { max(0, $0) }
        self.maxSessionTokens = maxSessionTokens.map { max(0, $0) }
    }

    /// True when at least one cap is actually set.
    public var enforcesAnyCap: Bool {
        maxPromptTokens != nil || maxSessionTokens != nil
    }
}

// MARK: - The counting seam

/// A deterministic token counter — in production, the platform tokenizer
/// (``SystemLanguageModelTokenCounter`` where the SDK provides one).
///
/// Implementations must be deterministic for a given text on a given device;
/// they may throw when the platform cannot produce a count, and the ledger
/// resolves a throw to DENY (an uncountable prompt is never admitted on a
/// guess). Do not implement this with a heuristic estimate — a wrong count
/// is a wrong security limit, which is why the ledger's fail-closed answers
/// all key on the counter's actual behavior.
public protocol TokenCounting: Sendable {
    /// The number of tokens `text` costs, per the platform tokenizer.
    func countTokens(in text: String) async throws -> Int
}

// MARK: - The ledger

/// Session-scoped token ledger and enforcement point: count each prompt with
/// the platform tokenizer BEFORE sending it, and send it only on `.allow`.
///
/// **Guarantees:** verdicts are a pure function of the budget, the admitted
/// history, and the counter's answer; the actor serializes admissions, so
/// concurrent attempts can never jointly overshoot a cap; every COUNTED
/// attempt is charged before any cap is checked, so a denied-but-countable
/// attempt consumes exactly like an admitted one (hammering a denial never
/// mints headroom); a counter that throws or returns a negative count DENIES
/// before anything is charged — refusal without charge, which mints no
/// headroom either (a broken security input takes the stricter path);
/// counter arithmetic saturates, and a saturated ledger is permanently
/// exhausted — never wrapped back to fresh headroom, never a trap. Boundary
/// semantics match `BudgetTracker`: an admission may land exactly ON a cap;
/// the attempt that would exceed it is denied.
///
/// **Does not guarantee:** enforcement for text that never passes through
/// ``admit(prompt:)`` — instructions, tool schemas, or transcript growth the
/// host does not admit here are not counted (admit what you send); or any
/// bound on what the model itself generates (cap responses with the SDK's
/// own `GenerationOptions.maximumResponseTokens`).
public actor TokenBudgetLedger {
    public let budget: TokenBudget

    private let counter: any TokenCounting
    private var admitted = 0
    private var saturated = false

    /// A ledger REQUIRES a counter by construction — there is deliberately no
    /// counterless form that would "enforce" a cap without counting.
    public init(budget: TokenBudget, counting counter: any TokenCounting) {
        self.budget = budget
        self.counter = counter
    }

    /// Total tokens charged so far — admitted and denied attempts alike.
    public var tokensAdmitted: Int { admitted }

    /// Count `text` and charge it against the session, returning the verdict
    /// for sending it. Charge-then-evaluate: a COUNTED attempt is charged
    /// before any cap is checked, so a denied-but-countable attempt consumes
    /// exactly like an admitted one. An uncountable attempt — the counter
    /// threw, or returned a negative — is refused before anything is charged:
    /// there is no count to charge, and refusal mints no headroom.
    public func admit(prompt text: String) async -> BudgetVerdict {
        let count: Int
        do {
            count = try await counter.countTokens(in: text)
        } catch {
            return .deny(reason:
                "Token budget: the platform could not count this prompt "
                + "(\(String(describing: error))) — an uncountable prompt is refused, "
                + "never admitted on a guess (fail closed).")
        }
        guard count >= 0 else {
            return .deny(reason:
                "Token budget: the counter returned a negative count (\(count)) — "
                + "a broken security input resolves to refusal (fail closed).")
        }

        if admitted.addSaturating(count) { saturated = true }
        if saturated {
            return .deny(reason:
                "Token budget: the session token counter saturated — a ledger that "
                + "can no longer count can no longer enforce, so it is exhausted "
                + "(fail closed).")
        }
        if let cap = budget.maxPromptTokens, count > cap {
            return .deny(reason:
                "Token budget: this prompt is \(count) tokens, over the per-prompt "
                + "cap of \(cap).")
        }
        if let cap = budget.maxSessionTokens, admitted > cap {
            return .deny(reason:
                "Token budget: the session token cap of \(cap) is exhausted "
                + "(\(admitted) tokens charged).")
        }
        return .allow
    }
}

// MARK: - Foundation Models glue (needs the iOS 26.4 / macOS 26.4 SDK)

// The deterministic counter itself. End-to-end behavior needs a device or
// simulator with the on-device model present; CI without the SDK compiles
// none of this, and the ledger logic above is what the cross-platform tests
// exercise (through fakes, per this package's adapter pattern).
#if canImport(FoundationModels)
    import FoundationModels

    /// `TokenCounting` backed by the platform tokenizer —
    /// `SystemLanguageModel.tokenCount(for:)`. Deterministic per Apple's own
    /// model assets on this device; Sentinel adds no estimation of its own.
    ///
    /// **Does not guarantee** count stability across OS or model-asset
    /// updates (the tokenizer belongs to the platform; see
    /// PLATFORM_ASSUMPTIONS.md §11) — budgets are enforced against the
    /// count the platform gives at admission time, which is the count the
    /// model would actually incur.
    @available(iOS 26.4, macOS 26.4, visionOS 26.4, *)
    public struct SystemLanguageModelTokenCounter: TokenCounting {
        private let model: SystemLanguageModel

        public init(model: SystemLanguageModel = .default) {
            self.model = model
        }

        public func countTokens(in text: String) async throws -> Int {
            try await model.tokenCount(for: text)
        }
    }
#endif
