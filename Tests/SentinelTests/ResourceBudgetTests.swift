// SPDX-License-Identifier: Apache-2.0
//
//  ResourceBudgetTests.swift
//  SentinelTests
//
//  Enforced resource governance: every cap must actually DENY under attack
//  (step, wall-clock, per-tool, spend, loop circuit breaker), the gate must
//  charge the budget before the policy, and a normal within-budget session
//  must feel nothing. Wall-clock tests use an injected clock — no sleeping.
//

import Testing
import Foundation
import os
@testable import Sentinel
import SentinelDetect

/// Controllable clock for wall-clock enforcement tests.
private final class TestClock: Sendable {
    private let state: OSAllocatedUnfairLock<Date>
    init(start: Date = Date(timeIntervalSinceReferenceDate: 0)) {
        state = OSAllocatedUnfairLock(initialState: start)
    }
    var now: Date { state.withLock { $0 } }
    func advance(by seconds: TimeInterval) {
        state.withLock { $0 = $0.addingTimeInterval(seconds) }
    }
}

// MARK: - Tracker unit behaviour

@Suite("BudgetTracker — cap enforcement")
struct BudgetTrackerTests {
    @Test("Step cap: allows exactly maxSteps attempts, denies the next")
    func stepCap() async {
        let t = BudgetTracker(budget: ResourceBudget(maxSteps: 2))
        #expect(await t.consume(intent: "A") == .allow)
        #expect(await t.consume(intent: "B") == .allow)
        #expect(await t.consume(intent: "C") != .allow, "third attempt should breach a step cap of 2")
    }

    @Test("Wall clock: denies once the session is older than the limit")
    func wallClock() async {
        let clock = TestClock()
        let t = BudgetTracker(budget: ResourceBudget(maxWallClock: 60), now: { clock.now })
        #expect(await t.consume(intent: "A") == .allow)
        clock.advance(by: 59)
        #expect(await t.consume(intent: "A") == .allow)
        clock.advance(by: 1) // exactly at the limit — boundary is exhaustion
        #expect(await t.consume(intent: "A") != .allow, "attempt at the wall-clock boundary should deny")
    }

    @Test("Wall clock is latched: a clock rollback cannot reopen an expired session")
    func wallClockRollback() async {
        let clock = TestClock()
        let t = BudgetTracker(budget: ResourceBudget(maxWallClock: 60), now: { clock.now })
        clock.advance(by: 61)
        #expect(await t.consume(intent: "A") != .allow)
        // NTP step-back / hostile clock adjustment after expiry.
        clock.advance(by: -600)
        #expect(await t.consume(intent: "A") != .allow, "session age is a high-water mark; rollback must not mint headroom")
        #expect(await t.check() != .allow)
    }

    @Test("Per-tool cap: capped tool denies past its limit, others unaffected")
    func perToolCap() async {
        let t = BudgetTracker(budget: ResourceBudget(maxToolCalls: ["SendEmail": 1]))
        #expect(await t.consume(intent: "SendEmail") == .allow)
        #expect(await t.consume(intent: "SendEmail") != .allow, "second SendEmail should breach its cap of 1")
        // An uncapped tool keeps working even after another tool is exhausted.
        #expect(await t.consume(intent: "SearchNotes") == .allow)
    }

    @Test("Per-tool-cap denials plant no fresh fingerprints — the breaker ledger stays bounded under a flood")
    func toolCapDenialsDoNotGrowFingerprintLedger() async {
        // With `maxToolCalls` set but no session-wide cap, a hijacked loop
        // hammering the capped tool with model-varied parameters must not
        // grow the fingerprint ledger without bound: the per-tool cap is
        // checked BEFORE the ledger is touched.
        let t = BudgetTracker(budget: ResourceBudget(maxToolCalls: ["fetch": 3]))
        for i in 0..<200 {
            _ = await t.consume(intent: "fetch", parameterFingerprint: "model-varied-\(i)")
        }
        // Exactly the three admitted attempts entered the ledger.
        #expect(await t.identicalRunLedgerCountForTesting == 3)
    }

    @Test("Circuit-breaker ledger is hard-bounded fail-closed when no step cap limits distinct invocations")
    func breakerLedgerBoundedWithoutStepCap() async {
        // A loop breaker with NO session-wide count cap (maxWallClock/spendCap
        // bound time/spend, not call count): without a ledger ceiling a
        // hijacked model varying its fingerprint every call would grow
        // `identicalRuns` without bound. Fill the ledger to its ceiling with
        // distinct, model-varied fingerprints.
        let ceiling = BudgetTracker.maxFingerprintLedgerEntries
        let t = BudgetTracker(budget: ResourceBudget(maxIdenticalInvocations: 5))
        for i in 0..<ceiling {
            #expect(await t.consume(intent: "loop", parameterFingerprint: "fp-\(i)") == .allow)
        }
        #expect(await t.identicalRunLedgerCountForTesting == ceiling)

        // One MORE distinct fingerprint would grow the ledger past the ceiling
        // — denied fail-closed, and the ledger does not grow.
        #expect(await t.consume(intent: "loop", parameterFingerprint: "fp-overflow") != .allow)
        #expect(await t.identicalRunLedgerCountForTesting == ceiling)

        // An ALREADY-tracked fingerprint still counts even with the ledger full
        // — the breaker keeps working, and it grows nothing.
        #expect(await t.consume(intent: "loop", parameterFingerprint: "fp-0") == .allow)
        #expect(await t.identicalRunLedgerCountForTesting == ceiling)
    }

    @Test("An explicit step cap above the ledger ceiling still governs — the ceiling never fires below maxSteps")
    func stepCapRaisesLedgerCeiling() async {
        // With maxSteps set, the ledger cannot exceed it anyway; the ceiling
        // floats up to maxSteps so a step-capped session is unaffected by the
        // backstop. A ledger just past the default ceiling is admitted because
        // the larger step cap governs.
        let over = BudgetTracker.maxFingerprintLedgerEntries + 5
        let t = BudgetTracker(budget: ResourceBudget(maxSteps: over + 10, maxIdenticalInvocations: 1))
        for i in 0..<over {
            #expect(await t.consume(intent: "loop", parameterFingerprint: "fp-\(i)") == .allow)
        }
        #expect(await t.identicalRunLedgerCountForTesting == over)
    }

    // ── The three ledger bounds external review found open ───────────────────

    @Test("The per-tool ledger is bounded too — an undeclared tool name is model-chosen")
    func toolLedgerBoundedUnderModelChosenNames() async {
        // The per-tool ledger used to be planted unconditionally, justified in a
        // comment by "keyed by developer-declared intent names and stays small".
        // That is false for the adapter this package ships: `ToolCallGate`
        // charges the budget on the UNDECLARED-tool path, under the tool name
        // the MODEL chose — a name that matched no declaration, which is exactly
        // why it is being refused. Every refused call planted a permanent key.
        let ceiling = BudgetTracker.maxFingerprintLedgerEntries
        let t = BudgetTracker(budget: ResourceBudget(maxIdenticalInvocations: 5))
        for i in 0..<ceiling {
            #expect(await t.consume(intent: "mystery-\(i)") == .allow)
        }
        #expect(await t.toolLedgerCountForTesting == ceiling)

        #expect(await t.consume(intent: "mystery-overflow") != .allow)
        #expect(await t.toolLedgerCountForTesting == ceiling)

        // An already-tracked tool keeps counting with the ledger full, so the
        // per-tool caps that DO exist still enforce.
        #expect(await t.consume(intent: "mystery-0") == .allow)
        #expect(await t.toolLedgerCountForTesting == ceiling)
    }

    @Test("A declared-but-enormous maxSteps cannot disable the ledger ceiling")
    func absurdStepCapCannotDisableTheCeiling() async {
        // `ResourceBudget(maxSteps: 10_000_000)` is a plausible way to write
        // "declared but effectively unlimited", and it satisfies Assurance
        // SENT006 because a cap IS set. The ceiling used to float all the way up
        // to it, restoring the unbounded growth it exists to stop.
        let hard = BudgetTracker.maxLedgerEntriesHardCeiling
        let t = BudgetTracker(budget: ResourceBudget(maxSteps: 10_000_000,
                                                    maxIdenticalInvocations: 1))
        for i in 0..<hard {
            #expect(await t.consume(intent: "loop", parameterFingerprint: "fp-\(i)") == .allow)
        }
        #expect(await t.identicalRunLedgerCountForTesting == hard)
        // The step cap is nowhere near exhausted, but the hard ceiling governs.
        #expect(await t.consume(intent: "loop", parameterFingerprint: "fp-past-hard") != .allow)
        #expect(await t.identicalRunLedgerCountForTesting == hard)
    }

    @Test("A megabyte-scale fingerprint is not retained verbatim for the session")
    func hugeFingerprintIsDigestedNotRetained() async {
        // `ToolCallGate` builds the fingerprint by joining canonicalized
        // argument VALUES verbatim, so a tool call carrying a huge argument used
        // to be held, in full, for the life of the session — under a ledger
        // documented as hard-bounded.
        let huge = String(repeating: "A", count: 1_000_000)
        let t = BudgetTracker(budget: ResourceBudget(maxIdenticalInvocations: 3))
        #expect(await t.consume(intent: "sendMail", parameterFingerprint: huge) == .allow)
        let widest = await t.widestLedgerKeyByteCountForTesting
        #expect(widest <= BudgetTracker.maxLedgerKeyBytes + 80,
                "a ledger key grew to \(widest) bytes; keys must be bounded")

        // Bounding must not blur two DIFFERENT huge invocations into one
        // counter, or the breaker would deny honest distinct calls.
        #expect(await t.consume(intent: "sendMail", parameterFingerprint: huge + "B") == .allow)
        #expect(await t.identicalRunLedgerCountForTesting == 2)

        // And the SAME huge invocation must still count as a repeat.
        for _ in 0..<3 {
            _ = await t.consume(intent: "sendMail", parameterFingerprint: huge)
        }
        #expect(await t.consume(intent: "sendMail", parameterFingerprint: huge) != .allow)
    }

    @Test("Spend cap: reaching the cap exhausts the session")
    func spendCap() async {
        let t = BudgetTracker(budget: ResourceBudget(spendCap: 10))
        await t.recordSpend(9.5)
        #expect(await t.consume(intent: "A") == .allow)
        await t.recordSpend(0.5) // total 10 == cap → exhausted
        #expect(await t.consume(intent: "A") != .allow, "spend at the cap should deny further actions")
    }

    @Test("Spend only accumulates: negative amounts are ignored")
    func spendRefusesRefunds() async {
        let t = BudgetTracker(budget: ResourceBudget(spendCap: 5))
        await t.recordSpend(5)
        await t.recordSpend(-100)        // hostile "refund"
        await t.recordSpend(-.infinity)
        #expect(await t.consume(intent: "A") != .allow, "a refund must not reopen an exhausted budget")
    }

    @Test("A positive-infinite or NaN spend report exhausts, it is not dropped")
    func brokenSpendAccountingExhausts() async {
        let inf = BudgetTracker(budget: ResourceBudget(spendCap: 1_000_000))
        await inf.recordSpend(.infinity)
        #expect(await inf.consume(intent: "A") != .allow)

        let nan = BudgetTracker(budget: ResourceBudget(spendCap: 1_000_000))
        await nan.recordSpend(.nan)
        #expect(await nan.consume(intent: "A") != .allow)
    }

    @Test("Circuit breaker: identical invocations deny past the threshold")
    func loopBreaker() async {
        let t = BudgetTracker(budget: ResourceBudget(maxIdenticalInvocations: 2))
        let fp = "to=x@y.z|subject=Hi"
        #expect(await t.consume(intent: "SendEmail", parameterFingerprint: fp) == .allow)
        #expect(await t.consume(intent: "SendEmail", parameterFingerprint: fp) == .allow)
        #expect(await t.consume(intent: "SendEmail", parameterFingerprint: fp) != .allow,
                "third identical invocation should trip the breaker")
        // Different parameters are a different invocation — not a loop.
        #expect(await t.consume(intent: "SendEmail", parameterFingerprint: "to=other@y.z") == .allow)
    }

    @Test("Circuit breaker without a fingerprint is per-intent (stricter, not looser)")
    func loopBreakerNilFingerprint() async {
        let t = BudgetTracker(budget: ResourceBudget(maxIdenticalInvocations: 1))
        #expect(await t.consume(intent: "SendEmail") == .allow)
        // Semantically different calls, but with no fingerprint the breaker
        // cannot tell them apart — ambiguity resolves to deny.
        #expect(await t.consume(intent: "SendEmail") != .allow, "nil fingerprint must count every call as identical")
    }

    @Test("Empty budget is unlimited — nothing ever denies")
    func emptyBudgetIsUnlimited() async {
        let t = BudgetTracker(budget: ResourceBudget())
        for i in 0..<50 {
            #expect(await t.consume(intent: "A", parameterFingerprint: "same") == .allow, "call \(i)")
        }
    }

    @Test("Negative caps clamp to zero (exhausted), not to unlimited")
    func negativeCapsClamp() async {
        let steps = BudgetTracker(budget: ResourceBudget(maxSteps: -3))
        #expect(await steps.consume(intent: "A") != .allow, "a negative step cap must behave as zero, not unset")

        let spend = BudgetTracker(budget: ResourceBudget(spendCap: -5))
        #expect(await spend.consume(intent: "A") != .allow)

        let tool = BudgetTracker(budget: ResourceBudget(maxToolCalls: ["A": -1]))
        #expect(await tool.consume(intent: "A") != .allow)

        let loop = BudgetTracker(budget: ResourceBudget(maxIdenticalInvocations: -1))
        #expect(await loop.consume(intent: "A") != .allow)
    }

    @Test("Non-finite caps: NaN is exhausted (stricter), +infinity is unset")
    func nonFiniteCaps() async {
        // NaN in a security limit is a bug in the caller's arithmetic; the
        // stricter resolution is zero (exhausted), which also surfaces it.
        let nan = BudgetTracker(budget: ResourceBudget(maxWallClock: .nan))
        #expect(await nan.consume(intent: "A") != .allow)
        let nanSpend = BudgetTracker(budget: ResourceBudget(spendCap: .nan))
        #expect(await nanSpend.consume(intent: "A") != .allow)

        // -infinity is a negative cap — clamped to zero (exhausted), never unset.
        let negInf = BudgetTracker(budget: ResourceBudget(maxWallClock: -.infinity))
        #expect(await negInf.consume(intent: "A") != .allow)
        let negInfSpend = BudgetTracker(budget: ResourceBudget(spendCap: -.infinity))
        #expect(await negInfSpend.consume(intent: "A") != .allow)

        // +infinity bounds nothing either way — identical to unset.
        let inf = BudgetTracker(budget: ResourceBudget(maxWallClock: .infinity, spendCap: .infinity))
        #expect(await inf.consume(intent: "A") == .allow)
        #expect(ResourceBudget(maxWallClock: .infinity).enforcesAnyCap == false)
    }

    @Test("check() is a non-consuming preflight")
    func checkDoesNotConsume() async {
        let t = BudgetTracker(budget: ResourceBudget(maxSteps: 1))
        for _ in 0..<10 { // repeated preflights must not eat the budget
            #expect(await t.check() == .allow)
        }
        #expect(await t.consume(intent: "A") == .allow)
        #expect(await t.check() != .allow, "check() should report exhaustion once steps are spent")
    }
}

// MARK: - Gate integration

@Suite("Gate × budget enforcement")
struct GateBudgetTests {
    private func make(_ host: some SentinelHost = FakeHost()) -> (Sentinel, AuditLog) {
        let log = AuditLog()
        return (Sentinel(host: host, audit: log), log)
    }

    @Test("Budget breach denies before the body runs and records .deniedByBudget")
    func breachDeniesAndRecords() async throws {
        let (s, log) = make()
        let tracker = BudgetTracker(budget: ResourceBudget(maxSteps: 1))
        try await s.guardAction(intent: "T", capabilities: [.readsPrivateData], inputs: [.trusted],
            budget: BudgetCheck(using: tracker), summary: "x") {}

        var ran = false
        await #expect(throws: SentinelError.self) {
            try await s.guardAction(intent: "T", capabilities: [.readsPrivateData], inputs: [.trusted],
                budget: BudgetCheck(using: tracker), summary: "x") { ran = true }
        }
        #expect(ran == false)
        let last = await log.recent().last
        #expect(last?.outcome == .deniedByBudget)
        #expect(last?.disposition == "deny")
    }

    @Test("Budget is consulted before policy: exhausted trifecta reports budgetExhausted, not denied")
    func budgetBeforePolicy() async {
        let (s, _) = make()
        let tracker = BudgetTracker(budget: ResourceBudget(maxSteps: 0))
        await #expect(throws: SentinelError.budgetExhausted(
            reason: "Resource budget: step cap of 0 exhausted.")) {
            try await s.guardAction(intent: "T", capabilities: .lethalTrifecta, inputs: [.untrusted],
                budget: BudgetCheck(using: tracker), summary: "x") {}
        }
    }

    @Test("Loop breaker through the gate: repeated identical calls stop executing")
    func loopBreakerThroughGate() async throws {
        let (s, log) = make(FakeHost(confirmReturns: true))
        let tracker = BudgetTracker(budget: ResourceBudget(maxIdenticalInvocations: 2))
        let check = BudgetCheck(using: tracker, parameterFingerprint: "to=victim|body=payload")

        var executions = 0
        for _ in 0..<5 {
            try? await s.guardAction(intent: "SendEmail", capabilities: [.externalSideEffect],
                inputs: [.userProvided], budget: check, summary: "send?") { executions += 1 }
        }
        #expect(executions == 2)
        #expect(await log.recent().last?.outcome == .deniedByBudget)
    }

    @Test("A policy denial still consumes budget — retrying denials mints no headroom")
    func deniedAttemptsConsume() async {
        let (s, _) = make()
        let tracker = BudgetTracker(budget: ResourceBudget(maxSteps: 2))
        // Two attempts the policy denies (trifecta + untrusted)…
        for _ in 0..<2 {
            _ = try? await s.guardAction(intent: "T", capabilities: .lethalTrifecta, inputs: [.untrusted],
                budget: BudgetCheck(using: tracker), summary: "x") {}
        }
        // …exhaust the budget for a call the policy would have allowed.
        await #expect(throws: SentinelError.budgetExhausted(
            reason: "Resource budget: step cap of 2 exhausted.")) {
            try await s.guardAction(intent: "T", capabilities: [.readsPrivateData], inputs: [.trusted],
                budget: BudgetCheck(using: tracker), summary: "x") {}
        }
    }

    @Test("User-declined and egress-blocked attempts also consume budget")
    func declinedAndBlockedAttemptsConsume() async {
        let (s, _) = make(FakeHost(confirmReturns: false))
        let tracker = BudgetTracker(budget: ResourceBudget(maxSteps: 2))

        _ = try? await s.guardAction(intent: "T", capabilities: [.externalSideEffect],
            inputs: [.userProvided], budget: BudgetCheck(using: tracker), summary: "send?") {}
        _ = try? await s.guardAction(intent: "T", capabilities: [.readsPrivateData], inputs: [.trusted],
            budget: BudgetCheck(using: tracker),
            egress: EgressCheck(using: StubEgress(allow: false), destination: "evil", payload: "p"),
            summary: "x") {}

        await #expect(throws: SentinelError.budgetExhausted(
            reason: "Resource budget: step cap of 2 exhausted.")) {
            try await s.guardAction(intent: "T", capabilities: [.readsPrivateData], inputs: [.trusted],
                budget: BudgetCheck(using: tracker), summary: "x") {}
        }
    }

    @Test("An approval granted before session expiry cannot execute after it")
    func approvalCannotOutliveSession() async {
        // The confirmation wait is unbounded user time: the clock crosses
        // maxWallClock while the sheet is up; the gate's post-wait re-screen
        // must catch it.
        let clock = TestClock()
        let host = ClockAdvancingHost(clock: clock, advanceOnConfirm: 61)
        let log = AuditLog()
        let s = Sentinel(host: host, audit: log)
        let tracker = BudgetTracker(budget: ResourceBudget(maxWallClock: 60), now: { clock.now })

        var ran = false
        await #expect(throws: SentinelError.self) {
            try await s.guardAction(intent: "T", capabilities: [.externalSideEffect],
                inputs: [.userProvided], budget: BudgetCheck(using: tracker), summary: "send?") { ran = true }
        }
        #expect(ran == false)
        #expect(await log.recent().last?.outcome == .deniedByBudget)
    }

    @Test("Concurrent attempts against one remaining step: exactly one body executes")
    func concurrentAttemptsRaceOneStep() async {
        let (s, _) = make()
        let tracker = BudgetTracker(budget: ResourceBudget(maxSteps: 1))
        let counter = Counter()

        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<10 {
                group.addTask {
                    try? await s.guardAction(intent: "T", capabilities: [.readsPrivateData],
                        inputs: [.trusted], budget: BudgetCheck(using: tracker), summary: "x") {
                        await counter.increment()
                    }
                }
            }
        }
        #expect(await counter.value == 1, "the actor ledger must admit exactly one of ten racing attempts")
    }

    @Test("Within-budget session is unaffected: outcomes and results are the normal ones")
    func normalSessionUnaffected() async throws {
        let (s, log) = make(FakeHost(confirmReturns: true))
        let tracker = BudgetTracker(budget: ResourceBudget(
            maxSteps: 10, maxWallClock: 3600, maxToolCalls: ["SendEmail": 5],
            spendCap: 100, maxIdenticalInvocations: 5))
        await tracker.recordSpend(1)

        let out = try await s.guardAction(intent: "SendEmail", capabilities: [.externalSideEffect],
            inputs: [.userProvided], budget: BudgetCheck(using: tracker, parameterFingerprint: "a"),
            summary: "send?") { 42 }
        #expect(out == 42)
        #expect(await log.recent().last?.outcome == .confirmed)

        try await s.guardAction(intent: "SearchNotes", capabilities: [.readsPrivateData],
            inputs: [.trusted], budget: BudgetCheck(using: tracker), summary: "x") {}
        #expect(await log.recent().last?.outcome == .allowed)
    }

    @Test("No budget attached — the gate behaves exactly as before")
    func noBudgetNoChange() async throws {
        let (s, log) = make()
        for _ in 0..<20 {
            try await s.guardAction(intent: "T", capabilities: [.readsPrivateData],
                inputs: [.trusted], summary: "x") {}
        }
        #expect(await log.recent().last?.outcome == .allowed)
    }
}

/// A host whose confirmation prompt advances the injected clock — models the
/// user leaving a confirmation sheet up while the session expires.
private struct ClockAdvancingHost: SentinelHost {
    let clock: TestClock
    let advanceOnConfirm: TimeInterval
    var isDeviceLocked: Bool { false }
    func requestConfirmation(summary: String) async -> Bool {
        clock.advance(by: advanceOnConfirm)
        return true
    }
    func authenticate(reason: String) async -> Bool { true }
}

private actor Counter {
    var value = 0
    func increment() { value += 1 }
}

// MARK: - Assurance SENT006

@Suite("Assurance — SENT006 resource budget")
struct AssuranceBudgetTests {
    @Test("SENT006: lethal trifecta with no budget warns")
    func trifectaWithoutBudgetWarns() {
        let p = IntentProfile(name: "Unbounded", declaredCapabilities: .lethalTrifecta,
                              inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: false)
        #expect(Assurance.audit([p]).contains { $0.code == "SENT006" && $0.severity == .warning })
    }

    @Test("SENT006: an empty budget (no cap set) counts as no budget")
    func emptyBudgetStillWarns() {
        let p = IntentProfile(name: "Hollow", declaredCapabilities: .lethalTrifecta,
                              inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: false,
                              resourceBudget: ResourceBudget())
        #expect(Assurance.audit([p]).contains { $0.code == "SENT006" })
    }

    @Test("SENT006 is silent when a budget with a real cap is attached")
    func trifectaWithBudgetIsClean() {
        let p = IntentProfile(name: "Bounded", declaredCapabilities: .lethalTrifecta,
                              inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: false,
                              resourceBudget: ResourceBudget(maxSteps: 20))
        #expect(!Assurance.audit([p]).contains { $0.code == "SENT006" })
    }

    @Test("SENT006 does not fire below the trifecta")
    func nonTrifectaIsExempt() {
        let p = IntentProfile(name: "Modest", declaredCapabilities: [.externalSideEffect],
                              inputTrust: [.userProvided], hasActivePolicy: true, performsNetworkIO: false)
        #expect(!Assurance.audit([p]).contains { $0.code == "SENT006" })
    }
}
