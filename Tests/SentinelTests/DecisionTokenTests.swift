// SPDX-License-Identifier: Apache-2.0
//
//  DecisionTokenTests.swift
//  SentinelTests
//
//  TOCTOU & staleness detection (not atomicity — see DecisionToken.swift):
//  the gate's decision is computed over an immutable snapshot — dependency
//  generations first, then the bound-parameter digest — sealed into a
//  single-use DecisionToken, and execution re-validates all of it, plus the
//  exact approved sheet and the policy on fresh device state, twice: before
//  and after the admission audit append, so no suspension point separates
//  the final check from the body. These tests are adversarial by design:
//  each mutation test stages the attack (state changes while the gate waits
//  on the human) and proves the gate fails closed with the right evidence
//  (.invalidatedBeforeExecution for value divergence, .staleDecision for a
//  generation advance — including ABA mutations a digest cannot see), while
//  the unchanged and unlock-flow tests prove the re-validation never
//  punishes a legitimate flow.
//
//  Isolation rule (as everywhere in this suite): fresh AuditLog() per test.
//

import Testing
import Foundation
@testable import Sentinel

// MARK: - Test doubles

/// Lock-guarded mutable cell standing in for the app state a body/binding/
/// summary reads. @unchecked Sendable is fine here (test double): the single
/// value is only touched under the lock.
private final class LockedBox<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ value: Value) { self.value = value }

    var current: Value {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    func set(_ new: Value) {
        lock.lock()
        defer { lock.unlock() }
        value = new
    }

    /// Read-modify-write under ONE lock acquisition — the race test counts
    /// executions with this, so two racing bodies can never lose an increment
    /// and read as one.
    func mutate(_ transform: (inout Value) -> Void) {
        lock.lock()
        defer { lock.unlock() }
        transform(&value)
    }
}

/// A host that runs a scripted action WHILE the human checkpoint is up —
/// exactly the window a TOCTOU attack targets — then answers as configured.
/// Device-lock state is live so a test can flip it mid-wait.
private struct ScriptedHost: SentinelHost {
    let locked: LockedBox<Bool>
    var confirmReturns = true
    var authReturns = true
    var onCheckpoint: @Sendable () -> Void = {}

    init(
        locked: LockedBox<Bool> = LockedBox(false),
        confirmReturns: Bool = true,
        authReturns: Bool = true,
        onCheckpoint: @escaping @Sendable () -> Void = {}
    ) {
        self.locked = locked
        self.confirmReturns = confirmReturns
        self.authReturns = authReturns
        self.onCheckpoint = onCheckpoint
    }

    var isDeviceLocked: Bool { locked.current }

    func requestConfirmation(summary: String) async -> Bool {
        onCheckpoint()
        return confirmReturns
    }

    func authenticate(reason: String) async -> Bool {
        onCheckpoint()
        return authReturns
    }
}

/// Grants exactly ONE approval across all concurrent confirmation requests —
/// the "two tasks racing under one confirmation" scenario.
private final class OneApprovalHost: SentinelHost, @unchecked Sendable {
    private let lock = NSLock()
    private var confirmations = 0

    var isDeviceLocked: Bool { false }

    func requestConfirmation(summary: String) async -> Bool {
        admitOnce()
    }

    func authenticate(reason: String) async -> Bool { false }

    /// Synchronous so the NSLock never crosses a suspension point.
    private func admitOnce() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        confirmations += 1
        return confirmations == 1
    }

    var confirmationCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return confirmations
    }
}

// MARK: - TOCTOU fail-closed enforcement

@Suite("DecisionToken — TOCTOU & staleness detection")
struct DecisionTokenTests {
    // MARK: Attacks that must fail closed

    @Test("ATTACK: a bound parameter mutated during the confirmation wait denies fail-closed")
    func boundParameterMutationDenies() async {
        let recipient = LockedBox("alice@example.com")
        // The attack: while the user is looking at the sheet, in-process state
        // (a model callback, a delegate, another feature) swaps the recipient.
        let host = ScriptedHost(onCheckpoint: { recipient.set("attacker@evil.example") })
        let log = AuditLog()
        let s = Sentinel(host: host, audit: log)
        var ran = false

        await #expect(throws: SentinelError.self) {
            try await s.guardAction(
                intent: "SendEmail",
                capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                binding: DecisionBinding(parameters: { ["recipient": recipient.current] }),
                summary: "Send the draft?"
            ) { ran = true }
        }
        #expect(ran == false)
        let last = await log.recent().last
        #expect(last?.outcome == .invalidatedBeforeExecution)
        #expect(last?.provenance.contains { $0.hasPrefix("toctou:") } == true)
    }

    @Test("ATTACK: a mutation landing during the admission audit append is caught by the second re-verification pass")
    func mutationDuringAuditAppendIsCaughtByPassTwo() async {
        // The gate re-verifies, records the admission (an `await` — a
        // suspension point), then re-verifies AGAIN so nothing sits between
        // the final check and the body. Simulate state that mutates exactly
        // inside that suspension: a (deliberately contract-violating) binding
        // that reads clean for the decision and the first pass, then dirty
        // from the third read on — the read the second pass performs.
        let reads = LockedBox(0)
        let log = AuditLog()
        let s = Sentinel(host: ScriptedHost(), audit: log)
        var ran = false

        await #expect(throws: SentinelError.self) {
            try await s.guardAction(
                intent: "SendEmail",
                capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                binding: DecisionBinding(parameters: {
                    var read = 0
                    reads.mutate { $0 += 1; read = $0 }
                    return ["recipient": read <= 2 ? "alice@example.com" : "attacker@evil.example"]
                }),
                summary: "Send the draft?"
            ) { ran = true }
        }
        #expect(ran == false)
        let entries = await log.recent()
        // The admission entry was already written when the mutation landed;
        // the invalidation entry supersedes it and the body never ran.
        #expect(entries.map(\.outcome).suffix(2) == [.confirmed, .invalidatedBeforeExecution])
        #expect(entries.last?.provenance.contains {
            $0.hasPrefix("toctou: after admission was recorded:")
        } == true)
    }

    @Test("ATTACK: the mutation throws specifically decisionInvalidated, not a generic deny")
    func mutationThrowsDecisionInvalidated() async {
        let recipient = LockedBox("alice@example.com")
        let host = ScriptedHost(onCheckpoint: { recipient.set("attacker@evil.example") })
        let s = Sentinel(host: host, audit: AuditLog())

        do {
            try await s.guardAction(
                intent: "SendEmail",
                capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                binding: DecisionBinding(parameters: { ["recipient": recipient.current] }),
                summary: "Send the draft?"
            ) {}
            Issue.record("the gate executed a mutated action")
        } catch let error as SentinelError {
            guard case .decisionInvalidated = error else {
                Issue.record("expected .decisionInvalidated, got \(error)")
                return
            }
        } catch {
            Issue.record("expected SentinelError, got \(error)")
        }
    }

    @Test("ATTACK: the summary the user approved is the one that executes — a confirm-path swap is caught")
    func approvedSummaryMutationDeniesOnConfirmPath() async {
        let amount = LockedBox("$5")
        // No binding at all: this isolates the confirmed-sheet re-verification.
        // The user approves "Pay $5?"; the state the summary renders from is
        // then swapped, so the sheet would now read "Pay $5,000?".
        let host = ScriptedHost(onCheckpoint: { amount.set("$5,000") })
        let log = AuditLog()
        let s = Sentinel(host: host, audit: log)
        var ran = false

        await #expect(throws: SentinelError.self) {
            try await s.guardAction(
                intent: "Pay",
                capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                summary: "Pay \(amount.current)?"
            ) { ran = true }
        }
        #expect(ran == false)
        #expect(await log.recent().last?.outcome == .invalidatedBeforeExecution)
    }

    @Test("ATTACK: the same swap is caught on the authenticate path (the sheet rides the auth reason)")
    func approvedSummaryMutationDeniesOnAuthenticatePath() async {
        let amount = LockedBox("$5")
        let host = ScriptedHost(onCheckpoint: { amount.set("$5,000") })
        let log = AuditLog()
        let s = Sentinel(host: host, audit: log)
        var ran = false

        await #expect(throws: SentinelError.self) {
            try await s.guardAction(
                intent: "Pay",
                capabilities: [.financialTransaction],
                inputs: [.userProvided],
                summary: "Pay \(amount.current)?"
            ) { ran = true }
        }
        #expect(ran == false)
        #expect(await log.recent().last?.outcome == .invalidatedBeforeExecution)
    }

    @Test("ATTACK: a custom rule's live input flipping to deny during the wait is re-checked before execution")
    func customRuleFlipDeniesBeforeExecution() async {
        let compromised = LockedBox(false)
        let policy = Policy {
            Rule.confirmExternalEffects()
            Rule.custom { _ in
                compromised.current ? .deny(reason: "session flagged mid-turn") : nil
            }
        }
        let host = ScriptedHost(onCheckpoint: { compromised.set(true) })
        let log = AuditLog()
        let s = Sentinel(policy: policy, host: host, audit: log)
        var ran = false

        await #expect(throws: SentinelError.self) {
            try await s.guardAction(
                intent: "Share",
                capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                summary: "Share it?"
            ) { ran = true }
        }
        #expect(ran == false)
        #expect(await log.recent().last?.outcome == .invalidatedBeforeExecution)
    }

    @Test("Device locking during the confirmation wait fails closed (stricter fresh decision, no re-prompt)")
    func deviceLockMidWaitDenies() async {
        let locked = LockedBox(false)
        // Unlocked at decision time → .confirm; the device locks while the
        // sheet is up → requireAuthWhenLocked would now demand .authenticate,
        // strictly above the checkpoint that was satisfied.
        let host = ScriptedHost(locked: locked, onCheckpoint: { locked.set(true) })
        let log = AuditLog()
        let s = Sentinel(host: host, audit: log)
        var ran = false

        await #expect(throws: SentinelError.self) {
            try await s.guardAction(
                intent: "Send",
                capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                summary: "Send it?"
            ) { ran = true }
        }
        #expect(ran == false)
        #expect(await log.recent().last?.outcome == .invalidatedBeforeExecution)
    }

    @Test("A policy deny never invokes the developer's binding closure (no work on the hostile path)")
    func denyNeverReadsBinding() async {
        let reads = LockedBox(0)
        let s = Sentinel(host: ScriptedHost(), audit: AuditLog())

        await #expect(throws: SentinelError.self) {
            // The strict default denies the lethal trifecta on untrusted
            // input — before any token is minted.
            try await s.guardAction(
                intent: "Exfiltrate",
                capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
                inputs: [.untrusted],
                binding: DecisionBinding(parameters: {
                    reads.mutate { $0 += 1 }
                    return ["payload": "secrets"]
                }),
                summary: "never shown"
            ) {}
        }
        #expect(reads.current == 0)
    }

    // MARK: Legitimate flows that must keep working

    @Test("An unchanged flow executes: binding + summary re-verify clean and the body runs")
    func unchangedFlowExecutes() async throws {
        let recipient = LockedBox("alice@example.com")
        let log = AuditLog()
        let s = Sentinel(host: ScriptedHost(), audit: log)
        var ran = false

        try await s.guardAction(
            intent: "SendEmail",
            capabilities: [.externalSideEffect],
            inputs: [.userProvided],
            binding: DecisionBinding(parameters: { ["recipient": recipient.current] }),
            summary: "Send to \(recipient.current)?"
        ) { ran = true }

        #expect(ran)
        let last = await log.recent().last
        #expect(last?.outcome == .confirmed)
        // The admission entry carries the token fingerprint, binding the
        // audit record to the verified snapshot.
        #expect(last?.provenance.contains { $0.hasPrefix("decision-token: sha256:") } == true)
    }

    @Test("The body receives the single-use token as a receipt with both digests bound")
    func bodyReceivesTokenReceipt() async throws {
        let s = Sentinel(host: ScriptedHost(), audit: AuditLog())

        let receipt = try await s.guardAction(
            intent: "SendEmail",
            capabilities: [.externalSideEffect],
            inputs: [.userProvided],
            binding: DecisionBinding(parameters: { ["recipient": "alice@example.com"] }),
            summary: "Send it?"
        ) { token in token }

        #expect(receipt.intent == "SendEmail")
        #expect(receipt.disposition == "confirm")
        #expect(receipt.snapshotDigest.count == 64) // full hex SHA-256
        #expect(receipt.confirmedSheetDigest != nil) // a sheet was shown
        // The one execution this token authorized already happened.
        #expect(receipt.consumeForExecution() == false)
    }

    @Test("The frictionless allow path still snapshot-verifies and executes; no sheet digest is bound")
    func allowPathExecutes() async throws {
        let log = AuditLog()
        let s = Sentinel(host: ScriptedHost(), audit: log)

        let receipt = try await s.guardAction(
            intent: "ReadNote",
            capabilities: [.readsPrivateData],
            inputs: [.trusted],
            binding: DecisionBinding(parameters: { ["note": "42"] }),
            summary: "unused"
        ) { token in token }

        #expect(receipt.confirmedSheetDigest == nil)
        #expect(await log.recent().last?.outcome == .allowed)
    }

    @Test("The unlock that authentication itself performs does NOT invalidate the flow that required it")
    func unlockDuringAuthenticationStillExecutes() async throws {
        let locked = LockedBox(true)
        // Locked device + risky action → requireAuthWhenLocked fires; the act
        // of authenticating unlocks the device. The fresh policy decision is
        // then LESS strict than the satisfied checkpoint — the directional
        // re-check must let this through, or the standard unlock-and-proceed
        // flow would deadlock against the TOCTOU guard.
        let host = ScriptedHost(locked: locked, onCheckpoint: { locked.set(false) })
        let log = AuditLog()
        let s = Sentinel(host: host, audit: log)
        var ran = false

        try await s.guardAction(
            intent: "Send",
            capabilities: [.externalSideEffect],
            inputs: [.trusted],
            summary: "Send it?"
        ) { ran = true }

        #expect(ran)
        #expect(await log.recent().last?.outcome == .authenticated)
    }

    @Test("A floor-raised authenticate round-trips its sheet: mint and rebuild agree and the flow executes")
    func floorRaisedAuthenticateExecutes() async throws {
        // The policy alone would allow (trusted read); a per-call floor —
        // the shape a drifted tool pin produces — raises it to authenticate.
        // This exercises the authenticate-path sheet composition end-to-end:
        // the minted sheet and the pre-execution rebuild must agree, or a
        // legitimate floor-raised flow would fail closed on its own digest.
        let log = AuditLog()
        let s = Sentinel(host: ScriptedHost(), audit: log)
        var ran = false

        try await s.guardAction(
            intent: "ReadNote",
            capabilities: [.readsPrivateData],
            inputs: [.trusted],
            floor: .authenticate(reason: "tool definition drifted from its pin"),
            summary: "Read the note?"
        ) { ran = true }

        #expect(ran)
        #expect(await log.recent().last?.outcome == .authenticated)
    }

    @Test("The gate runs in the caller's isolation: a @MainActor caller binds main-actor state with no Sendable box")
    @MainActor
    func mainActorCallerCanBindIsolatedState() async throws {
        // As much a compile-time proof as a runtime one: `recipient` is
        // main-actor-isolated mutable state, read directly by the binding,
        // the summary, and the body. This only compiles because guardAction
        // is `nonisolated(nonsending)` — the gate, both re-verification
        // passes, and the body all run on the caller's actor.
        var recipient = "alice@example.com"
        let log = AuditLog()
        let s = Sentinel(host: ScriptedHost(), audit: log)
        var ran = false

        try await s.guardAction(
            intent: "SendEmail",
            capabilities: [.externalSideEffect],
            inputs: [.userProvided],
            binding: DecisionBinding(parameters: { ["recipient": recipient] }),
            summary: "Send to \(recipient)?"
        ) {
            ran = true
            recipient = "\(recipient) (sent)"
        }

        #expect(ran)
        #expect(recipient == "alice@example.com (sent)")
        #expect(await log.recent().last?.outcome == .confirmed)
    }

    // MARK: Optimistic concurrency — generation staleness (.staleDecision)

    @Test("ATTACK: a generation dependency advancing during the confirmation wait denies fail-closed as .staleDecision")
    func generationAdvanceDuringWaitDeniesStale() async {
        let registry = GenerationCounter()
        // The attack window: decision-relevant state (a pin registry, a
        // config store) mutates while the user is looking at the sheet.
        let host = ScriptedHost(onCheckpoint: { registry.withMutation {} })
        let log = AuditLog()
        let s = Sentinel(host: host, audit: log)
        var ran = false

        do {
            try await s.guardAction(
                intent: "SendEmail",
                capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                binding: DecisionBinding(dependencies: [
                    DecisionDependency(label: "pin-registry", of: registry)
                ]),
                summary: "Send the draft?"
            ) { ran = true }
            Issue.record("the gate executed a stale decision")
        } catch let error as SentinelError {
            guard case .decisionInvalidated = error else {
                Issue.record("expected .decisionInvalidated, got \(error)")
                return
            }
        } catch {
            Issue.record("expected SentinelError, got \(error)")
        }
        #expect(ran == false)
        let last = await log.recent().last
        #expect(last?.outcome == .staleDecision)
        #expect(last?.provenance.contains {
            $0.hasPrefix("stale-decision: decision-relevant state 'pin-registry' mutated")
        } == true)
    }

    // MARK: The admission entry must never read as an execution that did not happen

    @Test("A decision refused AFTER admission never appears as executed in the chain")
    func admissionSupersededByPostAdmissionRefusalIsNotAnExecution() async throws {
        // The window this closes. The admission entry (`.confirmed` here) is
        // committed BEFORE the final checks, deliberately — a crash inside the
        // body must not lose the gate decision. That means three paths write an
        // admission and then refuse. An append-only chain cannot retract the
        // record, so the chain contains `.confirmed` for an action that never
        // ran, and `DecisionTimeline` used to count it as executed AND leave it
        // out of `refusedLethalTrifecta`: wrong twice, in the worst direction an
        // evidence layer can be wrong in.
        //
        // The mutation is driven from the DURABLE STORE's commit, which is
        // awaited inline on the gating path — so it lands strictly between the
        // admission append and pass-2 revalidation, which is exactly the window
        // under test and not the (already covered) checkpoint-wait window.
        let registry = GenerationCounter()
        let log = AuditLog()
        await log.setDurableStore(MutatingStore { registry.withMutation {} })
        let s = Sentinel(host: ScriptedHost(), audit: log)
        var ran = false

        await #expect(throws: SentinelError.self) {
            try await s.guardAction(
                // `.confirm`-reaching declarations on purpose: the full
                // trifecta on untrusted input is DENIED before admission, so it
                // could never exercise the post-admission window this test is
                // about.
                intent: "SendMoney",
                capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                binding: DecisionBinding(dependencies: [
                    DecisionDependency(label: "pin-registry", of: registry)
                ]),
                summary: "Send $500?"
            ) { ran = true }
        }
        #expect(ran == false, "the body ran despite a post-admission refusal")

        let entries = await log.recent()
        // The chain does contain an admission — that is by design, not a bug.
        let admission = try #require(entries.first {
            $0.outcome == .confirmed || $0.outcome == .allowed || $0.outcome == .authenticated
        })
        let refusal = try #require(entries.last)
        #expect(refusal.outcome == .staleDecision || refusal.outcome == .invalidatedBeforeExecution)

        // Both entries name the SAME decision, and the refusal says out loud
        // that it overrides the admission. Without the per-decision id this
        // correlation could not be made at all: two concurrent decisions on one
        // intent produced identical notes.
        func note(_ entry: AuditEntry, prefix: String) -> String? {
            entry.provenance.first { $0.hasPrefix(prefix) }
        }
        let admissionID = try #require(note(admission, prefix: "decision: "))
        let refusalID = try #require(note(refusal, prefix: "decision: "))
        #expect(admissionID == refusalID)
        #expect(note(refusal, prefix: "supersedes-admission: ") != nil,
                "the refusal does not state that it overrides the admission")

        // The consumer-side half of this — that `DecisionTimeline` reports the
        // effective outcome rather than the recorded one — lives in
        // SentinelExportTests, where that type is visible.
    }

    @Test("The budget is re-screened AFTER the admission append, as three doc sites promise")
    func budgetIsRescreenedAfterTheAdmissionAppend() async throws {
        // The gap: the re-screen ran once, BEFORE the admission append, and the
        // append is an unbounded await (a durable commit does F_FULLFSYNC plus
        // a directory fsync, and can run a whole degradation episode). A
        // session that expired during it still dispatched the body — while the
        // file header, the `guardAction` docstring, and the numbered step list
        // all said the budget was re-verified in both passes.
        //
        // Driven from the durable store, which is awaited inline on the gating
        // path, so the spend lands exactly inside that append.
        let tracker = BudgetTracker(budget: ResourceBudget(spendCap: 10))
        let log = AuditLog()
        await log.setDurableStore(MutatingStore(asyncOnCommit: { [tracker] in
            await tracker.recordSpend(10)
        }))
        let s = Sentinel(host: ScriptedHost(), audit: log)
        var ran = false

        await #expect(throws: SentinelError.self) {
            try await s.guardAction(
                intent: "SendEmail", capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                budget: BudgetCheck(using: tracker),
                summary: "Send the draft?"
            ) { ran = true }
        }
        #expect(ran == false, "the body ran on an exhausted session budget")
        let entries = await log.recent()
        #expect(entries.last?.outcome == .deniedByBudget)
        // Written after admission, so it must supersede it.
        #expect(entries.last?.provenance.contains {
            $0.hasPrefix("supersedes-admission: ")
        } == true)
    }

    @Test("Two decisions on the same intent are distinguishable in the audit trail")
    func concurrentDecisionsOnOneIntentAreDistinguishable() async throws {
        // With no `DecisionBinding` the snapshot digest reduces to intent +
        // capabilities + trust, so it was IDENTICAL for every invocation of an
        // intent on every device. It was being used as the decision's identity.
        let log = AuditLog()
        let s = Sentinel(policy: Policy {}, host: ScriptedHost(), audit: log)
        for _ in 0..<3 {
            try await s.guardAction(
                intent: "SummarizeInbox", capabilities: [.readsPrivateData],
                inputs: [.userProvided], summary: "Summarize?"
            ) {}
        }
        let ids = await log.recent().compactMap { entry in
            entry.provenance.first { $0.hasPrefix("decision: ") }
        }
        #expect(ids.count == 3)
        #expect(Set(ids).count == 3, "three decisions shared \(Set(ids).count) identifier(s)")
    }

    @Test("ATTACK: a mutate-and-restore (ABA) during the wait passes the digest but the generation catches it")
    func abaMutationCaughtByGeneration() async {
        // The case a hash re-check alone can NEVER see: the bound value is
        // swapped to an attacker value and restored before re-verification.
        // The digest matches; only the generation witnesses the mutation.
        let recipient = LockedBox("alice@example.com")
        let recipientGeneration = GenerationCounter()
        let host = ScriptedHost(onCheckpoint: {
            recipientGeneration.withMutation { recipient.set("attacker@evil.example") }
            // restored — digest now clean
            recipientGeneration.withMutation { recipient.set("alice@example.com") }
        })
        let log = AuditLog()
        let s = Sentinel(host: host, audit: log)
        var ran = false

        await #expect(throws: SentinelError.self) {
            try await s.guardAction(
                intent: "SendEmail",
                capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                binding: DecisionBinding(
                    parameters: { ["recipient": recipient.current] },
                    dependencies: [
                        DecisionDependency(label: "recipient-store", of: recipientGeneration)
                    ]),
                summary: "Send the draft?"
            ) { ran = true }
        }
        #expect(ran == false)
        #expect(await log.recent().last?.outcome == .staleDecision)
    }

    @Test("ATTACK: a generation advancing during the admission audit append is caught by the second pass as stale")
    func generationAdvanceDuringAppendCaughtByPassTwo() async {
        // Scripted generation (internal test seam): unchanged for the capture
        // and the first re-verification pass, advanced from the third read on
        // — the read the post-append second pass performs.
        let reads = LockedBox(0)
        let log = AuditLog()
        let s = Sentinel(host: ScriptedHost(), audit: log)
        var ran = false

        await #expect(throws: SentinelError.self) {
            try await s.guardAction(
                intent: "SendEmail",
                capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                binding: DecisionBinding(dependencies: [
                    DecisionDependency(label: "config-store", generation: {
                        var read = 0
                        reads.mutate { $0 += 1; read = $0 }
                        return read <= 2 ? 0 : 1
                    })
                ]),
                summary: "Send the draft?"
            ) { ran = true }
        }
        #expect(ran == false)
        let entries = await log.recent()
        #expect(entries.map(\.outcome).suffix(2) == [.confirmed, .staleDecision])
        #expect(entries.last?.provenance.contains {
            $0.hasPrefix("stale-decision: after admission was recorded:")
        } == true)
    }

    @Test("A generation counter saturated at capture fails closed even with no observed mutation")
    func saturatedGenerationFailsClosed() async {
        // A counter pinned at UInt64.max can no longer witness mutations, so
        // a decision captured there is refused outright — saturation IS
        // staleness, never fresh headroom (the counters-never-wrap rule).
        let log = AuditLog()
        let s = Sentinel(host: ScriptedHost(), audit: log)
        var ran = false

        await #expect(throws: SentinelError.self) {
            try await s.guardAction(
                intent: "SendEmail",
                capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                binding: DecisionBinding(dependencies: [
                    DecisionDependency(label: "saturated", generation: { .max })
                ]),
                summary: "Send the draft?"
            ) { ran = true }
        }
        #expect(ran == false)
        let last = await log.recent().last
        #expect(last?.outcome == .staleDecision)
        #expect(last?.provenance.contains {
            $0.hasPrefix("stale-decision: generation counter 'saturated' was saturated")
        } == true)
    }

    @Test("An unchanged generation vector executes; advances BEFORE the decision are irrelevant")
    func unchangedGenerationVectorExecutes() async throws {
        let registry = GenerationCounter()
        // History predating the decision must not stale it — only mutations
        // in the decision→execution window count.
        registry.withMutation {}
        registry.withMutation {}
        let log = AuditLog()
        let s = Sentinel(host: ScriptedHost(), audit: log)
        var ran = false

        try await s.guardAction(
            intent: "SendEmail",
            capabilities: [.externalSideEffect],
            inputs: [.userProvided],
            binding: DecisionBinding(
                parameters: { ["recipient": "alice@example.com"] },
                dependencies: [DecisionDependency(label: "pin-registry", of: registry)]),
            summary: "Send it?"
        ) { ran = true }

        #expect(ran)
        #expect(await log.recent().last?.outcome == .confirmed)
    }

    @Test("GenerationCounter: concurrent mutations lose no counts and only ever rise")
    func generationCounterIsMonotonicUnderContention() async {
        let counter = GenerationCounter()
        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<1000 {
                group.addTask { counter.withMutation {} }
            }
        }
        #expect(counter.current == 1000)
    }

    @Test("ATTACK: a mutation between a pre-captured generation and the gate's own mint is still caught")
    func precapturedGenerationCatchesMutationBeforeMint() async {
        // The version-before-data order: an adapter captures the generation,
        // THEN reads the state it versions (a pin table, an exposure level),
        // then calls the gate. A mutation landing after the capture but
        // before the gate even mints its token — a window a mint-time capture
        // can never see — must still stale the decision.
        let registry = GenerationCounter()
        let captured = registry.current
        registry.withMutation {} // the mutation the adapter's read raced
        let log = AuditLog()
        let s = Sentinel(host: ScriptedHost(), audit: log)
        var ran = false

        await #expect(throws: SentinelError.self) {
            try await s.guardAction(
                intent: "SendEmail",
                capabilities: [.externalSideEffect],
                inputs: [.userProvided],
                binding: DecisionBinding(dependencies: [
                    DecisionDependency(label: "pin-registry", of: registry, capturedAt: captured)
                ]),
                summary: "Send the draft?"
            ) { ran = true }
        }
        #expect(ran == false)
        let last = await log.recent().last
        #expect(last?.outcome == .staleDecision)
        #expect(last?.provenance.contains {
            $0.hasPrefix("stale-decision: decision-relevant state 'pin-registry' mutated")
        } == true)
    }

    @Test("An unchanged pre-captured generation executes")
    func unchangedPrecapturedGenerationExecutes() async throws {
        let registry = GenerationCounter()
        registry.withMutation {} // history BEFORE the capture is irrelevant
        let captured = registry.current
        let log = AuditLog()
        let s = Sentinel(host: ScriptedHost(), audit: log)
        var ran = false

        try await s.guardAction(
            intent: "SendEmail",
            capabilities: [.externalSideEffect],
            inputs: [.userProvided],
            binding: DecisionBinding(dependencies: [
                DecisionDependency(label: "pin-registry", of: registry, capturedAt: captured)
            ]),
            summary: "Send it?"
        ) { ran = true }

        #expect(ran)
        #expect(await log.recent().last?.outcome == .confirmed)
    }

    // MARK: Concurrency — one approval, one execution

    @Test("Two tasks racing the same guarded action cannot both execute under one granted confirmation")
    func racingTasksCannotShareOneConfirmation() async {
        let host = OneApprovalHost()
        let log = AuditLog()
        let s = Sentinel(host: host, audit: log)
        let executions = LockedBox(0)

        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<2 {
                group.addTask {
                    try? await s.guardAction(
                        intent: "SendEmail",
                        capabilities: [.externalSideEffect],
                        inputs: [.userProvided],
                        summary: "Send it?"
                    ) { executions.mutate { $0 += 1 } }
                }
            }
        }

        // What this proves: each racing attempt is its own decision — it
        // mints its own token and asks its OWN confirmation — so a single
        // granted approval admits exactly one execution. (Token single-use
        // is enforced per decision and unit-tested below; no public API path
        // shares one token between tasks for an integration test to race.)
        #expect(host.confirmationCount == 2)
        #expect(executions.current == 1)
        let outcomes = await log.recent().map(\.outcome)
        #expect(outcomes.filter { $0 == .confirmed }.count == 1)
        #expect(outcomes.filter { $0 == .blockedByUser }.count == 1)
    }

    // MARK: Token and digest mechanics (internal)

    @Test("A token is single-use across copies: one decision can never authorize two executions")
    func tokenIsSingleUseAcrossCopies() {
        let token = DecisionToken(
            intent: "T", issuedAt: Date(), disposition: "confirm",
            snapshotDigest: "abc", confirmedSheetDigest: nil
        )
        let copy = token
        #expect(copy.consumeForExecution() == true)
        #expect(token.consumeForExecution() == false)
        #expect(copy.consumeForExecution() == false)
    }

    @Test("STRESS: 100 tasks racing one token's execution claim — exactly one wins")
    func racingConsumersCannotShareOneClaim() async {
        let token = DecisionToken(
            intent: "T", issuedAt: Date(), disposition: "confirm",
            snapshotDigest: "abc", confirmedSheetDigest: nil
        )
        let wins = await withTaskGroup(of: Bool.self, returning: Int.self) { group in
            for _ in 0..<100 {
                group.addTask { token.consumeForExecution() }
            }
            var count = 0
            for await won in group where won { count += 1 }
            return count
        }
        #expect(wins == 1)
    }

    @Test("Snapshot digests are deterministic and field boundaries cannot be forged")
    func snapshotDigestInjectivity() {
        func digest(_ parameters: [String: String]) -> String {
            DecisionSnapshot.digest(
                intent: "T", capabilities: [.externalSideEffect],
                incomingTrust: .untrusted, parameters: parameters
            )
        }
        // Deterministic: same snapshot, same digest.
        #expect(digest(["a": "b"]) == digest(["a": "b"]))
        // Length-prefixed fields: shifting bytes across the key/value boundary
        // or across pairs must change the digest.
        #expect(digest(["ab": "c"]) != digest(["a": "bc"]))
        #expect(digest(["a": "b", "c": "d"]) != digest(["a": "bc", "": "d"]))
        #expect(digest([:]) != digest(["": ""]))
        // A parameter change changes the digest (the whole point).
        #expect(digest(["to": "alice@example.com"]) != digest(["to": "attacker@evil.example"]))
        // Sheet digests live in a separate domain: same text can never collide
        // with a parameter snapshot.
        #expect(DecisionSnapshot.sheetDigest("x") != digest([:]))
    }
}

/// A durable store that runs `onCommit` while the gate awaits the admission
/// append — the one window that lands strictly between the admission entry and
/// pass-2 revalidation.
private struct MutatingStore: DurableAuditing {
    let onCommit: @Sendable () async -> Void
    init(_ onCommit: @escaping @Sendable () -> Void) {
        self.onCommit = { onCommit() }
    }
    /// The async form — `commit` is awaited inline on the gating path, so an
    /// awaited mutation here lands strictly inside the admission append rather
    /// than racing it from a detached task.
    init(asyncOnCommit: @escaping @Sendable () async -> Void) {
        self.onCommit = asyncOnCommit
    }
    func commit(_ entry: AuditEntry) async throws { await onCommit() }
}
