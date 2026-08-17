// SPDX-License-Identifier: Apache-2.0
//
//  HeadlessCheckpointTests.swift
//  TainlockTests
//
//  The fail-closed rule for a checkpoint nobody can see: a `.confirm` /
//  `.authenticate` disposition in a context with no way to present UI (App
//  Intents extension process, backgrounded app) must DENY — consent is never
//  assumed — audit the refusal distinctly, and leave a resumable
//  pending-action record when a recorder is wired. These tests drive the gate
//  against injected headless hosts; nothing here needs a device.
//
//  Isolation rule: every test wires its own AuditLog — never `.shared`.
//

import Testing
import Foundation
@testable import Tainlock

/// Host whose checkpoint availability is scripted per call, so a test can
/// model "backgrounded now, foregrounded later". Consent answers are `true`
/// on purpose: if the gate ever consulted the host DESPITE unavailability,
/// the action would run and the test would fail loudly.
private final class ScriptedAvailabilityHost: TainlockHost, @unchecked Sendable {
    private let lock = NSLock()
    private var script: [CheckpointAvailability]
    private(set) var presentations = 0

    init(script: [CheckpointAvailability]) { self.script = script }

    var checkpointAvailability: CheckpointAvailability {
        lock.lock(); defer { lock.unlock() }
        return script.isEmpty ? .available : script.removeFirst()
    }

    var isDeviceLocked: Bool { false }

    func requestConfirmation(summary: String) async -> Bool {
        lock.withLock { presentations += 1 }
        return true
    }

    func authenticate(reason: String) async -> Bool {
        lock.withLock { presentations += 1 }
        return true
    }
}

@Suite("Headless checkpoint — deny, audit, resumable pending record")
struct HeadlessCheckpointTests {
    private let confirmPolicy = Policy { Rule.confirmExternalEffects() }
    private let authPolicy = Policy { Rule.authenticateHighStakes() }

    /// A gate wired with a headless host, a fresh log, and a pending queue.
    private func makeHeadless(
        policy: Policy, reason: String = "extension process — no UI"
    ) -> (Tainlock, AuditLog, PendingActionQueue) {
        let audit = AuditLog()
        let queue = PendingActionQueue()
        let gate = Tainlock(
            policy: policy,
            host: HeadlessTainlockHost(reason: reason, isDeviceLocked: { false }),
            audit: audit,
            pendingActions: queue)
        return (gate, audit, queue)
    }

    @Test("Confirmation-required action in a headless context denies, audits, and records a resumable pending action")
    func confirmRequiredDenies() async throws {
        let (gate, audit, queue) = makeHeadless(policy: confirmPolicy)
        var bodyRan = false
        await #expect(throws: TainlockError.self) {
            try await gate.guardAction(
                intent: "SendEmail",
                capabilities: [.externalSideEffect],
                inputs: [.untrusted],
                summary: "Send draft to bob@example.com"
            ) { bodyRan = true }
        }
        #expect(!bodyRan)

        // The audit entry: outcome .denied, the policy's ACTUAL disposition,
        // and the distinct checkpoint-unavailable note cross-referencing the
        // pending record's id.
        let entries = await audit.recent()
        let denial = try #require(entries.last)
        #expect(denial.outcome == .denied)
        #expect(denial.disposition == "confirm")
        #expect(denial.provenance.contains { $0.hasPrefix("checkpoint-unavailable: extension process") })

        let pending = await queue.pending()
        let record = try #require(pending.first)
        #expect(pending.count == 1)
        #expect(record.intentName == "SendEmail")
        #expect(record.requiredDisposition == "confirm")
        #expect(record.summary == "Send draft to bob@example.com")
        #expect(record.unavailableReason == "extension process — no UI")
        #expect(record.incomingTrust == .untrusted)
        #expect(denial.provenance.contains("pending-action: \(record.id.uuidString)"))
    }

    @Test("The thrown error is checkpointUnavailable, not userDeclined — nobody declined anything")
    func errorIsDistinct() async {
        let (gate, _, _) = makeHeadless(policy: confirmPolicy)
        do {
            try await gate.guardAction(
                intent: "SendEmail", capabilities: [.externalSideEffect],
                inputs: [.untrusted], summary: "s") {}
            Issue.record("the gate admitted a confirmation-required action with no UI")
        } catch let TainlockError.checkpointUnavailable(reason) {
            #expect(reason.contains("confirm"))
            #expect(reason.contains("denied fail-closed"))
        } catch {
            Issue.record("expected checkpointUnavailable, got \(error)")
        }
    }

    @Test("Authentication-required action in a headless context denies the same way")
    func authRequiredDenies() async throws {
        let (gate, audit, queue) = makeHeadless(policy: authPolicy)
        var bodyRan = false
        await #expect(throws: TainlockError.self) {
            try await gate.guardAction(
                intent: "PayInvoice",
                capabilities: [.financialTransaction],
                inputs: [.trusted],
                summary: "Pay invoice #42"
            ) { bodyRan = true }
        }
        #expect(!bodyRan)
        let denial = try #require(await audit.recent().last)
        #expect(denial.outcome == .denied)
        #expect(denial.disposition == "authenticate")
        let record = try #require(await queue.pending().first)
        #expect(record.requiredDisposition == "authenticate")
    }

    @Test("The headless host is never asked to present — the denial happens before any prompt")
    func hostNeverConsulted() async {
        // A host that would CONSENT if asked, but reports unavailable: the
        // action must still be denied, proving the gate refuses before
        // consulting the host rather than relying on the host to say no.
        let host = ScriptedAvailabilityHost(script: [.unavailable(reason: "backgrounded")])
        let gate = Tainlock(policy: confirmPolicy, host: host, audit: AuditLog())
        await #expect(throws: TainlockError.self) {
            try await gate.guardAction(
                intent: "Share", capabilities: [.externalSideEffect],
                inputs: [.userProvided], summary: "s") {}
        }
        #expect(host.presentations == 0)
    }

    @Test("Availability is read fresh per decision: unavailable while backgrounded, available after foregrounding")
    func availabilityIsDynamic() async throws {
        let host = ScriptedAvailabilityHost(script: [
            .unavailable(reason: "backgrounded"), .available,
        ])
        let audit = AuditLog()
        let gate = Tainlock(policy: confirmPolicy, host: host, audit: audit)
        await #expect(throws: TainlockError.self) {
            try await gate.guardAction(
                intent: "Share", capabilities: [.externalSideEffect],
                inputs: [.userProvided], summary: "s") {}
        }
        // Same gate, next decision: the app is foregrounded and the exact
        // same action now confirms and runs.
        var bodyRan = false
        try await gate.guardAction(
            intent: "Share", capabilities: [.externalSideEffect],
            inputs: [.userProvided], summary: "s") { bodyRan = true }
        #expect(bodyRan)
        #expect(host.presentations == 1)
        let last = try #require(await audit.recent().last)
        #expect(last.outcome == .confirmed)
    }

    @Test("Allowed and denied dispositions are untouched by headlessness")
    func allowAndDenyUnaffected() async throws {
        let (gate, audit, queue) = makeHeadless(policy: Policy {
            Rule.denyLethalTrifecta()
            Rule.confirmExternalEffects()
        })
        // .allow: headless benign work still runs.
        var ran = false
        try await gate.guardAction(
            intent: "ReadOnly", capabilities: [], inputs: [.trusted],
            summary: "read") { ran = true }
        #expect(ran)

        // .deny: a policy denial stays a policy denial (denied reason, no
        // pending record — there is no checkpoint to resume).
        do {
            try await gate.guardAction(
                intent: "Exfil", capabilities: .lethalTrifecta,
                inputs: [.untrusted], summary: "s") {}
            Issue.record("trifecta action admitted")
        } catch let TainlockError.denied(reason) {
            #expect(reason.contains("lethal trifecta"))
        } catch {
            Issue.record("expected TainlockError.denied, got \(error)")
        }
        #expect(await queue.pending().isEmpty)
        let outcomes = await audit.recent().map(\.outcome)
        #expect(outcomes == [.allowed, .denied])
    }

    @Test("No recorder wired: the denial still happens and audits, with no pending-action note")
    func noRecorderStillDenies() async throws {
        let audit = AuditLog()
        let gate = Tainlock(
            policy: confirmPolicy,
            host: HeadlessTainlockHost(isDeviceLocked: { false }),
            audit: audit)
        await #expect(throws: TainlockError.self) {
            try await gate.guardAction(
                intent: "Share", capabilities: [.externalSideEffect],
                inputs: [.untrusted], summary: "s") {}
        }
        let denial = try #require(await audit.recent().last)
        #expect(denial.outcome == .denied)
        #expect(denial.provenance.contains { $0.hasPrefix("checkpoint-unavailable:") })
        #expect(!denial.provenance.contains { $0.hasPrefix("pending-action:") })
    }

    @Test("HeadlessTainlockHost refuses consent even if asked directly (defense-in-depth)")
    func headlessHostNeverConsents() async {
        let host = HeadlessTainlockHost(isDeviceLocked: { true })
        #expect(await host.requestConfirmation(summary: "s") == false)
        #expect(await host.authenticate(reason: "r") == false)
        #expect(host.isDeviceLocked)
        #expect(host.checkpointAvailability == .unavailable(reason: "no UI is available in this context"))
    }

    @Test("A default host (no override) reports available — existing conformances are unchanged")
    func defaultAvailability() {
        #expect(FakeHost().checkpointAvailability == .available)
    }
}

@Suite("PendingActionQueue — bounded, resumable store")
struct PendingActionQueueTests {
    private func sampleRecord(_ intent: String) -> PendingActionRecord {
        PendingActionRecord(
            intentName: intent, capabilities: [.externalSideEffect],
            incomingTrust: .untrusted, requiredDisposition: "confirm",
            checkpointReason: "r", summary: "s", unavailableReason: "no UI")
    }

    @Test("Records are retained oldest-first and removable by id")
    func retainAndRemove() async throws {
        let queue = PendingActionQueue()
        let a = sampleRecord("A"), b = sampleRecord("B")
        await queue.record(a)
        await queue.record(b)
        #expect(await queue.pending().map(\.intentName) == ["A", "B"])
        let removed = await queue.remove(id: a.id)
        #expect(removed == a)
        #expect(await queue.remove(id: a.id) == nil)
        #expect(await queue.pending().map(\.intentName) == ["B"])
        await queue.removeAll()
        #expect(await queue.pending().isEmpty)
    }

    @Test("The cap sheds the OLDEST records and counts the loss — a denial flood cannot grow memory")
    func capShedsOldest() async {
        let queue = PendingActionQueue(capacity: 3)
        for i in 0..<10 { await queue.record(sampleRecord("I\(i)")) }
        #expect(await queue.pending().map(\.intentName) == ["I7", "I8", "I9"])
        #expect(await queue.droppedRecords == 7)
    }

    @Test("Capacity is clamped to at least 1 — a zero/negative cap cannot make every record vanish silently")
    func capacityClamped() async {
        let queue = PendingActionQueue(capacity: 0)
        await queue.record(sampleRecord("A"))
        #expect(await queue.pending().count == 1)
    }

    @Test("PendingActionRecord round-trips through Codable (extension → host app handoff)")
    func codableRoundTrip() throws {
        let record = sampleRecord("SendEmail")
        let data = try JSONEncoder().encode(record)
        let decoded = try JSONDecoder().decode(PendingActionRecord.self, from: data)
        #expect(decoded == record)
    }
}
