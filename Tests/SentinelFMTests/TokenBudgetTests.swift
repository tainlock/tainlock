// SPDX-License-Identifier: Apache-2.0
//
//  TokenBudgetTests.swift
//  SentinelFMTests
//
//  Adversarial proof of the token-denominated budget. Counting is a
//  protocol seam (`TokenCounting`) because the deterministic counter is the
//  platform's own tokenizer (`SystemLanguageModel.tokenCount(for:)`,
//  iOS 26.4+, verified against the 26.5 swiftinterface) — no estimation
//  heuristic may stand in for it on the security path, so where the API is
//  absent the budget is honestly unenforceable (Assurance SENT011), never
//  silently approximated. These tests drive the ledger through fakes.
//
//  Invariants under test:
//    T1  the verdict is a pure function of (budget, admitted history, the
//        counter's answer) — same inputs, same verdict;
//    T2  charge-then-evaluate: a COUNTED attempt is charged before any cap is
//        checked, so a denied-but-countable attempt still consumes and
//        hammering a denial can never mint fresh headroom; an UNCOUNTABLE
//        attempt (throwing/negative counter) is refused without charging —
//        refusal without charge is not headroom either;
//    T3  boundary semantics match `BudgetTracker`: an admission may land
//        exactly on the cap; the attempt that would EXCEED it is denied;
//    T4  a counter that throws — or returns a negative count — is a broken
//        security input and resolves to deny (fail closed), never to a
//        skipped check;
//    T5  a saturated ledger is permanently exhausted — counters never wrap
//        back to fresh headroom;
//    T6  concurrent admissions serialize on the actor: no interleaving can
//        admit past the cap;
//    T7  declaring a token budget without a deterministic counting API is
//        surfaced by Assurance (SENT011) — tested in SentinelDetectTests,
//        referenced here for the invariant list's completeness;
//    T8  negative caps clamp to zero (already exhausted, never "unset");
//        nil caps are unlimited and enforce nothing.
//

import Foundation
import Sentinel
import SentinelDetect
import Testing

@testable import SentinelFM

/// Deterministic fake counter: configurable behavior, no model, no SDK.
private struct FakeCounter: TokenCounting {
    enum Behavior: Sendable {
        case perCharacter(Int)
        case fixed(Int)
        case throwsError
        case negative
    }
    let behavior: Behavior

    struct Unavailable: Error {}

    func countTokens(in text: String) async throws -> Int {
        switch behavior {
        case .perCharacter(let cost): return text.count * cost
        case .fixed(let count): return count
        case .throwsError: throw Unavailable()
        case .negative: return -42
        }
    }
}

@Suite("TokenBudget — deterministic token-denominated caps")
struct TokenBudgetTests {
    // MARK: - T1: purity / determinism

    @Test("T1: identical ledgers given identical inputs return identical verdicts")
    func verdictsAreDeterministic() async throws {
        func replay() async -> [BudgetVerdict] {
            let ledger = TokenBudgetLedger(
                budget: TokenBudget(maxPromptTokens: 10, maxSessionTokens: 25),
                counting: FakeCounter(behavior: .perCharacter(1)))
            var verdicts: [BudgetVerdict] = []
            for prompt in ["12345678", "12345678", "12345678", "12345678"] {
                verdicts.append(await ledger.admit(prompt: prompt))
            }
            return verdicts
        }
        let first = await replay()
        let second = await replay()
        #expect(first == second)
    }

    // MARK: - T2/T3: charge-then-evaluate and boundary semantics

    @Test("T3: an admission may land exactly on the session cap; the next attempt is denied")
    func exactBoundaryIsExhaustionNotHeadroom() async throws {
        let ledger = TokenBudgetLedger(
            budget: TokenBudget(maxSessionTokens: 20),
            counting: FakeCounter(behavior: .fixed(10)))

        #expect(await ledger.admit(prompt: "a") == .allow)
        #expect(await ledger.admit(prompt: "b") == .allow)  // lands exactly on 20
        guard case .deny = await ledger.admit(prompt: "c") else {
            Issue.record("the attempt exceeding the cap must be denied")
            return
        }
    }

    @Test("T2: a denied oversized prompt still consumes — hammering a denial mints no headroom")
    func deniedAttemptsStillConsume() async throws {
        let ledger = TokenBudgetLedger(
            budget: TokenBudget(maxPromptTokens: 5, maxSessionTokens: 100),
            counting: FakeCounter(behavior: .fixed(60)))

        // Oversized per-prompt: denied, but its count is charged to the session.
        guard case .deny = await ledger.admit(prompt: "huge") else {
            Issue.record("a prompt over the per-prompt cap must be denied")
            return
        }
        // A second identical attempt now ALSO breaches the session cap — the
        // first denial consumed. Either way it is denied; the ledger must
        // never have been refunded.
        guard case .deny = await ledger.admit(prompt: "huge") else {
            Issue.record("hammering must not mint headroom")
            return
        }
        #expect(await ledger.tokensAdmitted >= 60)
    }

    @Test("T3: a prompt over maxPromptTokens is denied even with session headroom to spare")
    func promptCapIsIndependentOfSessionCap() async throws {
        let ledger = TokenBudgetLedger(
            budget: TokenBudget(maxPromptTokens: 10, maxSessionTokens: 1_000_000),
            counting: FakeCounter(behavior: .fixed(11)))
        guard case .deny(let reason) = await ledger.admit(prompt: "p") else {
            Issue.record("prompt cap must deny")
            return
        }
        #expect(reason.contains("prompt"))
    }

    // MARK: - T4: broken counter fails closed

    @Test("T4: a throwing counter denies — an uncountable prompt is never admitted")
    func throwingCounterDenies() async throws {
        let ledger = TokenBudgetLedger(
            budget: TokenBudget(maxSessionTokens: 100),
            counting: FakeCounter(behavior: .throwsError))
        guard case .deny(let reason) = await ledger.admit(prompt: "p") else {
            Issue.record("an uncountable prompt must be denied, not waved through")
            return
        }
        #expect(reason.contains("count"))
    }

    @Test("T4/T2: an uncountable attempt charges nothing — refusal without charge, never headroom")
    func throwingCounterChargesNothing() async throws {
        let ledger = TokenBudgetLedger(
            budget: TokenBudget(maxSessionTokens: 100),
            counting: FakeCounter(behavior: .throwsError))
        _ = await ledger.admit(prompt: "p")
        _ = await ledger.admit(prompt: "p")
        // Nothing was countable, so nothing was charged — the precise claim
        // the ledger's docstring makes (refusal, not consumption).
        #expect(await ledger.tokensAdmitted == 0)
    }

    @Test("T4: a negative count is a broken security input and denies")
    func negativeCountDenies() async throws {
        let ledger = TokenBudgetLedger(
            budget: TokenBudget(maxSessionTokens: 100),
            counting: FakeCounter(behavior: .negative))
        guard case .deny = await ledger.admit(prompt: "p") else {
            Issue.record("a negative token count must fail closed")
            return
        }
        // And it must not have widened headroom by charging a negative amount.
        #expect(await ledger.tokensAdmitted >= 0)
    }

    // MARK: - T5: saturation is permanent exhaustion

    @Test("T5: a ledger driven to saturation denies forever — no wrap to fresh headroom")
    func saturationIsPermanent() async throws {
        let ledger = TokenBudgetLedger(
            budget: TokenBudget(maxPromptTokens: nil, maxSessionTokens: nil),
            counting: FakeCounter(behavior: .fixed(Int.max)))
        // First admission: charges Int.max. With no caps set it may pass.
        _ = await ledger.admit(prompt: "a")
        // Second: the add saturates — that IS exhaustion, never a wrap.
        guard case .deny(let reason) = await ledger.admit(prompt: "b") else {
            Issue.record("a saturated token counter must fail closed")
            return
        }
        #expect(reason.contains("saturat"))
    }

    // MARK: - T6: concurrency

    @Test("T6: concurrent admissions serialize — the cap is never overshot by a race")
    func concurrentAdmissionsCannotOvershoot() async throws {
        let ledger = TokenBudgetLedger(
            budget: TokenBudget(maxSessionTokens: 50),
            counting: FakeCounter(behavior: .fixed(10)))

        let allowed = await withTaskGroup(of: Bool.self, returning: Int.self) { group in
            for _ in 0..<20 {
                group.addTask {
                    if case .allow = await ledger.admit(prompt: "p") { return true }
                    return false
                }
            }
            var count = 0
            for await ok in group where ok { count += 1 }
            return count
        }
        // 50 / 10 = at most 5 admissions can land at or under the cap.
        #expect(allowed == 5)
    }

    // MARK: - T8: cap normalization

    @Test("T8: negative caps clamp to zero (already exhausted); nil caps enforce nothing")
    func capNormalization() async throws {
        let clamped = TokenBudget(maxPromptTokens: -5, maxSessionTokens: -1)
        #expect(clamped.maxPromptTokens == 0)
        #expect(clamped.maxSessionTokens == 0)
        #expect(clamped.enforcesAnyCap)

        let zeroLedger = TokenBudgetLedger(
            budget: clamped, counting: FakeCounter(behavior: .fixed(1)))
        guard case .deny = await zeroLedger.admit(prompt: "p") else {
            Issue.record("a zero cap is already exhausted")
            return
        }

        let unlimited = TokenBudget()
        #expect(!unlimited.enforcesAnyCap)
        let openLedger = TokenBudgetLedger(
            budget: unlimited, counting: FakeCounter(behavior: .fixed(1_000_000)))
        #expect(await openLedger.admit(prompt: "p") == .allow)
    }

    @Test("A zero-length prompt counts as zero and is admitted under any non-zero cap")
    func zeroTokenPromptAdmits() async throws {
        let ledger = TokenBudgetLedger(
            budget: TokenBudget(maxPromptTokens: 1, maxSessionTokens: 1),
            counting: FakeCounter(behavior: .perCharacter(1)))
        #expect(await ledger.admit(prompt: "") == .allow)
    }
}

// MARK: - Assurance SENT011 (T7: unavailability is loud, never a silent no-op)

@Suite("Assurance — SENT011 unenforceable token budget")
struct AssuranceTokenBudgetTests {
    @Test("SENT011: declaring a token budget without a deterministic counting API warns")
    func sent011Fires() {
        let p = IntentProfile(
            name: "Summarize", declaredCapabilities: [.readsPrivateData],
            inputTrust: [.trusted], hasActivePolicy: true, performsNetworkIO: false,
            declaresTokenBudget: true, hasDeterministicTokenCounting: false)
        #expect(Assurance.audit([p]).contains { $0.code == "SENT011" && $0.severity == .warning })
    }

    @Test("SENT011: does NOT fire when a counting API backs the budget, nor when no token budget is declared")
    func sent011Quiet() {
        let backed = IntentProfile(
            name: "Summarize", declaredCapabilities: [.readsPrivateData],
            inputTrust: [.trusted], hasActivePolicy: true, performsNetworkIO: false,
            declaresTokenBudget: true, hasDeterministicTokenCounting: true)
        let none = IntentProfile(
            name: "Rename", declaredCapabilities: [.mutatesLocalState],
            inputTrust: [.trusted], hasActivePolicy: true, performsNetworkIO: false)
        #expect(!Assurance.audit([backed, none]).contains { $0.code == "SENT011" })
    }
}
