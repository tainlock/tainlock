// SPDX-License-Identifier: Apache-2.0
//
//  GateConcurrencyTests.swift
//  TainlockTests
//
//  Reentrancy, parallel-consistency, and counter-overflow behavior of the
//  gate. Three claims are proven here, each with an adversarial shape:
//   1. a guarded body invoking another guarded action nests correctly —
//      parent→child audit linkage, trust inheritance (the anti-laundering
//      ratchet), one budget charge per decision, and a fail-closed depth cap;
//   2. N parallel guarded actions never lose a budget update — the shared
//      ledgers admit exactly the capped number, no more;
//   3. a counter forced to its representational limit fails closed (denies),
//      never wraps and never traps.
//

import Testing
import Foundation
@testable import Tainlock
@testable import TainlockDetect

// MARK: - Reentrancy & nesting

@Suite("Gate reentrancy & nesting")
struct GateReentrancyTests {

    @Test("A nested guarded action records parent→child linkage both can be correlated on")
    func nestedAuditLinkage() async throws {
        let audit = AuditLog()
        let s = Tainlock(policy: Policy {}, host: FakeHost(), audit: audit)

        try await s.guardAction(
            intent: "Parent", capabilities: [], inputs: [.userProvided], summary: "p"
        ) { _ in
            try await s.guardAction(
                intent: "Child", capabilities: [], inputs: [.userProvided], summary: "c"
            ) {}
        }

        // Admission entries are written before each body runs: parent first.
        let entries = await audit.recent(10)
        try #require(entries.count == 2)
        let parent = entries[0], child = entries[1]
        #expect(parent.intentName == "Parent")
        #expect(!parent.provenance.contains { $0.hasPrefix("parent-decision:") })

        #expect(child.intentName == "Child")
        let link = try #require(child.provenance.first { $0.hasPrefix("parent-decision:") })
        #expect(link.contains("Parent"))
        #expect(link.contains("depth 2"))
        // The linkage carries the SAME decision-token fingerprint the
        // parent's own admission entry recorded — one identifier correlates
        // the pair.
        let parentToken = try #require(
            parent.provenance.first { $0.hasPrefix("decision-token: ") })
        let fingerprint = String(parentToken.dropFirst("decision-token: ".count))
        #expect(link.contains(fingerprint))
    }

    @Test("A child's refusal is linked too — the audit tree has no unlabelled leaves")
    func nestedRefusalCarriesLinkage() async throws {
        let audit = AuditLog()
        let s = Tainlock(policy: Policy { Rule.denyLethalTrifecta() }, host: FakeHost(), audit: audit)

        try await s.guardAction(
            intent: "Parent", capabilities: [], inputs: [.userProvided], summary: "p"
        ) { _ in
            await #expect(throws: TainlockError.self) {
                try await s.guardAction(
                    intent: "Child", capabilities: .lethalTrifecta,
                    inputs: [.untrusted], summary: "c"
                ) {}
            }
        }

        let child = try #require(await audit.recent(10).first { $0.intentName == "Child" })
        #expect(child.outcome == .denied)
        #expect(child.provenance.contains { $0.hasPrefix("parent-decision: Parent") })
    }

    @Test("A nested action inherits the parent's incoming trust — the gate cannot be re-entered to launder provenance")
    func nestedTrustInheritanceBlocksLaundering() async throws {
        let audit = AuditLog()
        let s = Tainlock(policy: .strictDefault, host: FakeHost(), audit: audit)

        // Control: a top-level trifecta action whose every input is .trusted
        // is admitted by strictDefault (no untrusted content is in play).
        try await s.guardAction(
            intent: "TopLevel", capabilities: .lethalTrifecta, inputs: [.trusted], summary: "t"
        ) {}

        // Attack shape: a body admitted under .untrusted inputs re-invokes
        // the gate for a trifecta action, declaring its inputs .trusted.
        // Without inheritance this would be the laundering bypass; with it,
        // the child's effective trust is .untrusted and the trifecta rule
        // denies.
        try await s.guardAction(
            intent: "Parent", capabilities: [], inputs: [.untrusted], summary: "p"
        ) { _ in
            await #expect(throws: TainlockError.self) {
                try await s.guardAction(
                    intent: "Child", capabilities: .lethalTrifecta,
                    inputs: [.trusted], summary: "c"
                ) {}
            }
        }

        let child = try #require(await audit.recent(10).first { $0.intentName == "Child" })
        #expect(child.outcome == .denied)
        #expect(child.incomingTrust == .untrusted)
        #expect(child.provenance.contains {
            $0.hasPrefix("nested-trust: inherited untrusted")
        })
    }

    @Test("The trust ratchet is transitive — a grandchild cannot launder through an intermediate clean hop")
    func nestedTrustInheritanceIsTransitive() async throws {
        let audit = AuditLog()
        let s = Tainlock(policy: .strictDefault, host: FakeHost(), audit: audit)

        // Attack shape: the laundering re-entry with one extra hop. The parent
        // is admitted under .untrusted; an intermediate child declares .trusted
        // and no capabilities (admitted — nothing for strictDefault to fire
        // on); the grandchild then declares a .trusted lethal trifecta. If the
        // ratchet only reached one level, the intermediate hop would have
        // washed the provenance and the grandchild would be admitted.
        try await s.guardAction(
            intent: "Parent", capabilities: [], inputs: [.untrusted], summary: "p"
        ) { _ in
            try await s.guardAction(
                intent: "Middle", capabilities: [], inputs: [.trusted], summary: "m"
            ) { _ in
                await #expect(throws: TainlockError.self) {
                    try await s.guardAction(
                        intent: "Grandchild", capabilities: .lethalTrifecta,
                        inputs: [.trusted], summary: "g"
                    ) {}
                }
            }
        }

        // The intermediate hop itself was already ratcheted up...
        let middle = try #require(await audit.recent(10).first { $0.intentName == "Middle" })
        #expect(middle.incomingTrust == .untrusted)
        // ...and the grandchild inherited THAT effective trust, transitively.
        let grandchild = try #require(
            await audit.recent(10).first { $0.intentName == "Grandchild" })
        #expect(grandchild.outcome == .denied)
        #expect(grandchild.incomingTrust == .untrusted)
        #expect(grandchild.provenance.contains {
            $0.hasPrefix("nested-trust: inherited untrusted")
        })
    }

    @Test("A shared budget is charged exactly once per decision — parent one step, child one step")
    func nestedBudgetChargesOncePerDecision() async throws {
        let audit = AuditLog()
        let s = Tainlock(policy: Policy {}, host: FakeHost(), audit: audit)
        let tracker = BudgetTracker(budget: ResourceBudget(maxSteps: 2))

        // Two decisions, two steps: if the child were double-charged the
        // child itself would breach the cap of 2 and throw here.
        try await s.guardAction(
            intent: "Parent", capabilities: [], inputs: [.userProvided],
            budget: BudgetCheck(using: tracker), summary: "p"
        ) { _ in
            try await s.guardAction(
                intent: "Child", capabilities: [], inputs: [.userProvided],
                budget: BudgetCheck(using: tracker), summary: "c"
            ) {}
        }

        // ...and if the child were NOT charged at all, this third decision
        // would still be inside the cap. It must be denied.
        await #expect(throws: TainlockError.self) {
            try await s.guardAction(
                intent: "Third", capabilities: [], inputs: [.userProvided],
                budget: BudgetCheck(using: tracker), summary: "t"
            ) {}
        }
        let third = try #require(await audit.recent(10).last)
        #expect(third.outcome == .deniedByBudget)
    }

    // The `.timeLimit(.minutes(10))` on the five tests in this file is a HANG
    // DETECTOR, not a performance claim. It exists so that a deadlock fails
    // fast and names the test; it says nothing about how fast the gate is.
    //
    // Why ten minutes (measured 2026-12-16): the limit counts wall-clock
    // time, and wall-clock time includes queue time, not only the test's own
    // work.
    // - Alone under `swift test --sanitize=thread --filter
    //   GateConcurrencyTests` (Xcode 26.5, three runs) each of the five
    //   took 8-24 ms.
    // - In the full suite under `swift test --sanitize=thread`, where tests
    //   run in parallel, the same five reported 48-55 s locally (Xcode
    //   26.5), 214.8-215.6 s in CI run 17 (all passed) and 158.3-158.4 s in
    //   CI run 18 (CI pins Xcode 26.4.1), where three of them failed the
    //   old one-minute limit.
    // - No ThreadSanitizer report appeared in any of those runs.
    // Across all eight limits in Tests/ (the other three are in
    // TainlockDetectTests.swift) CI reported 158-216 s. Ten minutes is about
    // 2.8x the worst of those and still finite, so a real deadlock is still
    // caught. Run 17 passed with every one of these tests far past one
    // minute and run 18 failed at less; why the limit fires in one run and
    // not the other is NOT established. That its timer waits behind the same
    // saturated thread pool as the test body is an unverified hypothesis.
    @Test("Runaway recursion is cut by the depth cap, fail closed", .timeLimit(.minutes(10)))
    func depthCapStopsRecursion() async throws {
        let audit = AuditLog()
        let s = Tainlock(policy: Policy {}, host: FakeHost(), audit: audit)

        func recurse() async throws {
            try await s.guardAction(
                intent: "Recurse", capabilities: [], inputs: [.userProvided], summary: "r"
            ) { _ in
                try await recurse()
            }
        }

        do {
            try await recurse()
            Issue.record("recursion should have been denied at the depth cap")
        } catch let TainlockError.denied(reason) {
            #expect(reason.contains("reentrancy circuit breaker"))
        }

        let entries = await audit.recent(50)
        #expect(entries.filter { $0.outcome == .allowed }.count == GateNesting.maxDepth)
        let denial = try #require(entries.last)
        #expect(denial.outcome == .denied)
        #expect(denial.provenance.contains { $0.hasPrefix("nesting-depth:") })
    }

    // Hang detector, not a performance claim: see the note above depthCapStopsRecursion.
    @Test("A depth-cap denial still consumes budget — hammering the breaker cannot mint fresh headroom", .timeLimit(.minutes(10)))
    func depthCapDenialConsumesBudget() async throws {
        let audit = AuditLog()
        let s = Tainlock(policy: Policy {}, host: FakeHost(), audit: audit)
        // Exactly enough steps for the 32 admitted levels plus the ONE charge
        // the depth-denied 33rd decision must consume.
        let tracker = BudgetTracker(
            budget: ResourceBudget(maxSteps: GateNesting.maxDepth + 1))

        func recurse() async throws {
            try await s.guardAction(
                intent: "Recurse", capabilities: [], inputs: [.userProvided],
                budget: BudgetCheck(using: tracker), summary: "r"
            ) { _ in
                try await recurse()
            }
        }

        // The recursion must die at the DEPTH cap, not the budget — proving
        // the 33rd decision was charged first (budget headroom of exactly one
        // step remained) and then denied by the circuit breaker.
        do {
            try await recurse()
            Issue.record("recursion should have been denied at the depth cap")
        } catch let TainlockError.denied(reason) {
            #expect(reason.contains("reentrancy circuit breaker"))
        }

        // If the depth-cap denial had NOT consumed, one step of headroom would
        // be left and this fresh top-level decision would be admitted. It must
        // be denied by budget.
        await #expect(throws: TainlockError.self) {
            try await s.guardAction(
                intent: "AfterCap", capabilities: [], inputs: [.userProvided],
                budget: BudgetCheck(using: tracker), summary: "a"
            ) {}
        }
        let last = try #require(await audit.recent(60).last)
        #expect(last.intentName == "AfterCap")
        #expect(last.outcome == .deniedByBudget)
    }

    // Hang detector, not a performance claim: see the note above depthCapStopsRecursion.
    @Test("Parallel children fanned out inside one body all link to the same parent and each charge once", .timeLimit(.minutes(10)))
    func parallelNestedChildren() async throws {
        let audit = AuditLog()
        let s = Tainlock(policy: Policy {}, host: FakeHost(), audit: audit)
        let tracker = BudgetTracker(budget: ResourceBudget(maxSteps: 11))

        try await s.guardAction(
            intent: "Parent", capabilities: [], inputs: [.untrusted],
            budget: BudgetCheck(using: tracker), summary: "p"
        ) { _ in
            // Structured children inherit the task-local: all ten link back.
            try await withThrowingTaskGroup(of: Void.self) { group in
                for i in 0..<10 {
                    group.addTask {
                        try await s.guardAction(
                            intent: "Child-\(i)", capabilities: [], inputs: [.trusted],
                            budget: BudgetCheck(using: tracker), summary: "c"
                        ) {}
                    }
                }
                try await group.waitForAll()
            }
        }

        let entries = await audit.recent(20)
        let children = entries.filter { $0.intentName.hasPrefix("Child-") }
        #expect(children.count == 10)
        for child in children {
            #expect(child.provenance.contains { $0.hasPrefix("parent-decision: Parent") })
            #expect(child.incomingTrust == .untrusted) // inherited, all ten
        }
        // 1 parent + 10 children exactly exhausted the cap of 11: a lost or
        // doubled charge under the fan-out would have shifted this boundary.
        await #expect(throws: TainlockError.self) {
            try await s.guardAction(
                intent: "Twelfth", capabilities: [], inputs: [.userProvided],
                budget: BudgetCheck(using: tracker), summary: "t"
            ) {}
        }
    }

    @Test("Task.detached severs linkage — an unstructured handoff starts a new top level")
    func detachedTaskStartsFresh() async throws {
        let audit = AuditLog()
        let s = Tainlock(policy: Policy {}, host: FakeHost(), audit: audit)

        try await s.guardAction(
            intent: "Parent", capabilities: [], inputs: [.untrusted], summary: "p"
        ) { _ in
            try await Task.detached {
                try await s.guardAction(
                    intent: "Detached", capabilities: [], inputs: [.trusted], summary: "d"
                ) {}
            }.value
        }

        let detached = try #require(await audit.recent(10).first { $0.intentName == "Detached" })
        // Documented honest limit: no linkage and no inherited trust across
        // a detached boundary — the developer must carry taint explicitly.
        #expect(!detached.provenance.contains { $0.hasPrefix("parent-decision:") })
        #expect(detached.incomingTrust == .trusted)
    }
}

// MARK: - Parallel consistency

@Suite("Gate parallel consistency")
struct GateParallelConsistencyTests {

    // Hang detector, not a performance claim: see the note above depthCapStopsRecursion.
    @Test("100 parallel guarded actions all charge the shared ledger — no lost updates", .timeLimit(.minutes(10)))
    func parallelChargesAreNeverLost() async throws {
        let audit = AuditLog()
        let s = Tainlock(policy: Policy {}, host: FakeHost(), audit: audit)
        let tracker = BudgetTracker(
            budget: ResourceBudget(maxSteps: 100, maxToolCalls: ["Stress": 100]))

        try await withThrowingTaskGroup(of: Void.self) { group in
            for i in 0..<100 {
                group.addTask {
                    try await s.guardAction(
                        intent: "Stress", capabilities: [], inputs: [.userProvided],
                        budget: BudgetCheck(using: tracker, parameterFingerprint: "call-\(i)"),
                        summary: "s"
                    ) {}
                }
            }
            try await group.waitForAll()
        }

        // Every one of the 100 charges must have landed: the 101st attempt
        // has to breach BOTH the step cap and the per-tool cap. A single
        // lost update on either counter admits it.
        await #expect(throws: TainlockError.self) {
            try await s.guardAction(
                intent: "Stress", capabilities: [], inputs: [.userProvided],
                budget: BudgetCheck(using: tracker, parameterFingerprint: "call-101"),
                summary: "s"
            ) {}
        }

        let entries = await audit.recent(200)
        #expect(entries.filter { $0.outcome == .allowed }.count == 100)
        #expect(entries.filter { $0.outcome == .deniedByBudget }.count == 1)
    }

    // Hang detector, not a performance claim: see the note above depthCapStopsRecursion.
    @Test("Under contention a partial cap admits exactly the cap, no more", .timeLimit(.minutes(10)))
    func contendedCapAdmitsExactlyTheCap() async throws {
        let s = Tainlock(policy: Policy {}, host: FakeHost(), audit: AuditLog(capacity: 200))
        let tracker = BudgetTracker(budget: ResourceBudget(maxSteps: 60))

        let outcomes = await withTaskGroup(of: Bool.self) { group in
            for _ in 0..<100 {
                group.addTask {
                    do {
                        try await s.guardAction(
                            intent: "Contended", capabilities: [], inputs: [.userProvided],
                            budget: BudgetCheck(using: tracker), summary: "c"
                        ) {}
                        return true
                    } catch {
                        return false
                    }
                }
            }
            var admitted = 0, refused = 0
            for await ok in group { ok ? (admitted += 1) : (refused += 1) }
            return (admitted, refused)
        }
        #expect(outcomes.0 == 60)
        #expect(outcomes.1 == 40)
    }
}

// MARK: - Counter overflow safety

@Suite("Counter overflow safety")
struct CounterOverflowTests {

    @Test("addSaturating clamps at the bounds and reports it, in both directions")
    func saturatingArithmetic() {
        var x = Int.max - 1
        #expect(x.addSaturating(1) == false)
        #expect(x == Int.max)
        #expect(x.addSaturating(1) == true)
        #expect(x == Int.max) // pinned, not wrapped

        var u = UInt64.max - 2
        #expect(u.addSaturating(5) == true)
        #expect(u == UInt64.max)

        var n = Int.min
        #expect(n.addSaturating(-1) == true)
        #expect(n == Int.min)

        var ordinary = 7
        #expect(ordinary.addSaturating(3) == false)
        #expect(ordinary == 10)
    }

    @Test("A step counter at Int.max fails closed — even with no cap configured")
    func saturatedStepCounterDenies() async throws {
        let tracker = BudgetTracker(budget: ResourceBudget()) // no caps at all
        await tracker.preloadCountersForTesting(stepsTaken: Int.max - 1)

        // The counter can still count this attempt (it lands exactly on max).
        #expect(await tracker.consume(intent: "op") == .allow)

        // Now it cannot; a ledger that can no longer count can no longer
        // enforce, so the verdict is deny — never a wrap, never a trap.
        guard case .deny(let reason) = await tracker.consume(intent: "op") else {
            Issue.record("saturated step counter must deny")
            return
        }
        #expect(reason.contains("saturated"))

        // And through the gate: the saturated ledger blocks the action.
        let audit = AuditLog()
        let s = Tainlock(policy: Policy {}, host: FakeHost(), audit: audit)
        await #expect(throws: TainlockError.self) {
            try await s.guardAction(
                intent: "op", capabilities: [], inputs: [.userProvided],
                budget: BudgetCheck(using: tracker), summary: "o"
            ) {}
        }
        #expect(await audit.recent(1).first?.outcome == .deniedByBudget)
    }

    @Test("A per-tool call counter at Int.max fails closed")
    func saturatedToolCounterDenies() async throws {
        let tracker = BudgetTracker(budget: ResourceBudget())
        await tracker.preloadCountersForTesting(callsPerTool: ["op": Int.max])

        guard case .deny(let reason) = await tracker.consume(intent: "op") else {
            Issue.record("saturated tool counter must deny")
            return
        }
        #expect(reason.contains("saturated"))
    }

    @Test("A circuit-breaker repeat counter at Int.max fails closed")
    func saturatedRepeatCounterDenies() async throws {
        let tracker = BudgetTracker(budget: ResourceBudget())
        await tracker.preloadCountersForTesting(
            identicalRuns: ["op\u{1F}fp": Int.max])

        guard case .deny(let reason) = await tracker.consume(
            intent: "op", parameterFingerprint: "fp") else {
            Issue.record("saturated repeat counter must deny")
            return
        }
        #expect(reason.contains("saturated"))
    }

    @Test("The audit chain refuses to append past sequence exhaustion — no trap, chain intact")
    func chainSequenceExhaustionFailsClosed() async throws {
        let log = SecureAuditLog()
        await log.forceBaseSequenceForTesting(AuditChainStore.maxHonestValue - 1)

        // The last mintable sequence still appends…
        _ = try await log.append(sampleAuditEntry("last"))

        // …and the next refuses (throws — on the gate's durable path that
        // denies lethal-trifecta actions) instead of trapping or minting a
        // sequence the next launch would have to reject as tamper.
        await #expect(throws: AuditStoreError.self) {
            try await log.append(sampleAuditEntry("past-the-end"))
        }
        #expect(await log.count() == 1) // the refused append touched nothing
    }
}
