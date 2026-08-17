// SPDX-License-Identifier: Apache-2.0
//
//  DurableAuditPolicyTests.swift
//  TainlockTests
//
//  `Rule.requiresDurableAudit(for:)` — the OPT-IN strictness knob over the
//  durability degradation ladder.
//
//  The ladder's default is a deliberate availability trade: while commits are
//  landing on the bounded emergency reserve (Tier 2), ordinary actions keep
//  running, and only reserve EXHAUSTION denies a lethal-trifecta action. This
//  rule is how an adopter says "not for THESE capabilities" — a financial or
//  irreversible action whose evidence would live on the degraded tier is
//  denied outright.
//
//  What the suite has to prove, in both directions:
//   • With the rule set, a degraded state DENIES the protected capabilities…
//   • …while ordinary actions still proceed, or the knob is not a knob, it is
//     just a stricter ladder (and the default behaviour would be gone).
//   • The deny reason NAMES the durability state, so the operator learns what
//     to fix rather than that "policy said no".
//   • Without the rule, nothing changes — the default ladder is untouched.
//

import Foundation
import Testing
@testable import Tainlock

// MARK: - Fixtures

/// A durable store whose degradation state the test drives directly. The real
/// ladder lives in `TainlockDetect.SecureAuditLog` (exercised end to end in
/// `AuditDurabilityLadderTests`); what THIS suite tests is the policy rule
/// reading the state through the `DurableAuditing` seam, so a fake at that
/// seam is the precise instrument.
private actor FakeDurableStore: DurableAuditing {
    private var degraded: Bool
    private(set) var committed: [AuditEntry] = []

    init(degraded: Bool) { self.degraded = degraded }

    func commit(_ entry: AuditEntry) async throws { committed.append(entry) }
    var isDurabilityDegraded: Bool { degraded }
    func setDegraded(_ value: Bool) { degraded = value }
}

private struct ApprovingHost: TainlockHost {
    var isDeviceLocked: Bool { false }
    func requestConfirmation(summary: String) async -> Bool { true }
    func authenticate(reason: String) async -> Bool { true }
}

/// The policy an adopter writes: the default rules, plus a Tier-1 durability
/// demand for the two capability classes whose evidence they will not accept
/// on a degraded medium.
private let durabilityDemandingPolicy = Policy {
    Rule.denyLethalTrifecta()
    Rule.confirmExternalEffects()
    Rule.authenticateHighStakes()
    Rule.requiresDurableAudit(for: [.financialTransaction, .irreversible])
}

@Suite("requiresDurableAudit — opt-in Tier-1 durability for chosen capabilities")
struct DurableAuditPolicyTests {

    // MARK: - The rule itself

    @Test("Degraded durability denies a protected capability")
    func degradedDeniesProtectedCapability() {
        let decided = durabilityDemandingPolicy.decide(PolicyContext(
            capabilities: [.financialTransaction], incomingTrust: .trusted,
            intentName: "Pay", isDeviceLocked: false, auditDurability: .degraded))
        guard case .deny(let reason) = decided else {
            Issue.record("a financial action was not denied while durability was degraded")
            return
        }
        // The reason must name the STATE: an operator reading this learns the
        // audit store is degraded, not merely that a rule objected.
        #expect(reason.contains("degraded"))
        #expect(reason.contains("requiresDurableAudit"))
    }

    @Test("Degraded durability leaves an ORDINARY action at its normal disposition")
    func degradedAllowsOrdinaryAction() {
        // The load-bearing counterweight. Without it, a rule that denied
        // everything while degraded would satisfy the test above — and the
        // knob would have silently replaced the ladder's availability trade
        // rather than layering on top of it.
        let decided = durabilityDemandingPolicy.decide(PolicyContext(
            capabilities: [.mutatesLocalState], incomingTrust: .trusted,
            intentName: "SaveDraft", isDeviceLocked: false, auditDurability: .degraded))
        #expect(decided == .allow)
    }

    @Test("A durable store leaves the protected capability at its normal disposition")
    func durableStateDoesNotDeny() {
        let decided = durabilityDemandingPolicy.decide(PolicyContext(
            capabilities: [.financialTransaction], incomingTrust: .trusted,
            intentName: "Pay", isDeviceLocked: false, auditDurability: .durable))
        // Still `.authenticate` from authenticateHighStakes — the durability
        // rule adds nothing when durability is fine.
        #expect(decided.severity == Disposition.authenticate(reason: "").severity)
    }

    @Test("An action declaring ANY protected capability is denied — intersection, not subset")
    func intersectionSemantics() {
        let decided = durabilityDemandingPolicy.decide(PolicyContext(
            capabilities: [.irreversible, .mutatesLocalState], incomingTrust: .trusted,
            intentName: "DeleteAll", isDeviceLocked: false, auditDurability: .degraded))
        #expect(decided.severity == Disposition.deny(reason: "").severity)
    }

    @Test("No durable store configured is treated as failing the demand")
    func notConfiguredFailsClosed() {
        // Demanding Tier-1 durability while wiring no durable store is a
        // misconfiguration (Principle 4). Treating it as satisfied would make
        // the strictest rule in the policy silently unenforceable — the
        // failure mode this project treats as first-class, not an edge case.
        let decided = durabilityDemandingPolicy.decide(PolicyContext(
            capabilities: [.financialTransaction], incomingTrust: .trusted,
            intentName: "Pay", isDeviceLocked: false, auditDurability: .notConfigured))
        guard case .deny(let reason) = decided else {
            Issue.record("an unwired durable store did not fail closed")
            return
        }
        #expect(reason.contains("not-configured"))
    }

    @Test("Without the rule, a degraded state changes nothing — the default ladder stands")
    func defaultLadderIsUnchanged() {
        // The knob is opt-in. `strictDefault` must decide identically whether
        // durability is fine or degraded; the ladder alone governs, exactly as
        // before this rule existed.
        for state in [AuditDurabilityState.durable, .degraded, .notConfigured] {
            let decided = Policy.strictDefault.decide(PolicyContext(
                capabilities: [.financialTransaction], incomingTrust: .trusted,
                intentName: "Pay", isDeviceLocked: false, auditDurability: state))
            #expect(decided.severity == Disposition.authenticate(reason: "").severity,
                    "strictDefault changed behaviour under \(state)")
        }
    }

    // MARK: - Through the gate (the state is read live, not passed in)

    @Test("The gate reads the live durability state: a degraded store denies the financial action")
    func gateDeniesFinancialWhileDegraded() async throws {
        let audit = AuditLog()
        await audit.setDurableStore(FakeDurableStore(degraded: true))
        let tainlock = Tainlock(
            policy: durabilityDemandingPolicy, host: ApprovingHost(), audit: audit)

        var ran = false
        do {
            try await tainlock.guardAction(
                intent: "Pay", capabilities: [.financialTransaction], inputs: [.trusted],
                summary: "pay") { _ in ran = true }
            Issue.record("the financial action ran while durability was degraded")
        } catch let error as TainlockError {
            guard case .denied(let reason) = error else {
                Issue.record("expected a denial, got \(error)")
                return
            }
            #expect(reason.contains("degraded"))
        }
        #expect(!ran)

        // …and the ordinary action, through the SAME gate and the SAME
        // degraded store, still runs. This is the pair that shows the knob is
        // capability-scoped rather than a global stop.
        var ordinaryRan = false
        try await tainlock.guardAction(
            intent: "SaveDraft", capabilities: [.mutatesLocalState], inputs: [.trusted],
            summary: "save") { _ in ordinaryRan = true }
        #expect(ordinaryRan)
    }

    @Test("Recovery re-opens the protected action without restarting the gate")
    func recoveryReopensTheAction() async throws {
        let store = FakeDurableStore(degraded: true)
        let audit = AuditLog()
        await audit.setDurableStore(store)
        let tainlock = Tainlock(
            policy: durabilityDemandingPolicy, host: ApprovingHost(), audit: audit)

        await #expect(throws: (any Error).self) {
            try await tainlock.guardAction(
                intent: "Pay", capabilities: [.financialTransaction], inputs: [.trusted],
                summary: "pay") { _ in }
        }
        // The state is read per decision, so the flush that ends a degradation
        // episode restores the action on the very next call — no restart, no
        // cached verdict.
        await store.setDegraded(false)
        var ran = false
        try await tainlock.guardAction(
            intent: "Pay", capabilities: [.financialTransaction], inputs: [.trusted],
            summary: "pay") { _ in ran = true }
        #expect(ran)
    }

    @Test("The denial is attributed to the rule and reaches the audit trail")
    func denialIsAttributed() async throws {
        let audit = AuditLog()
        await audit.setDurableStore(FakeDurableStore(degraded: true))
        let tainlock = Tainlock(
            policy: durabilityDemandingPolicy, host: ApprovingHost(), audit: audit)
        await #expect(throws: (any Error).self) {
            try await tainlock.guardAction(
                intent: "Pay", capabilities: [.financialTransaction], inputs: [.trusted],
                summary: "pay") { _ in }
        }
        let entries = await audit.recent(10)
        let denial = entries.first { $0.intentName == "Pay" }
        #expect(denial?.outcome == .denied)
        #expect(denial?.provenance.contains { $0.contains("requiresDurableAudit") } == true)
    }

    // MARK: - The serialized form

    @Test("The rule round-trips through a policy document as capability NAMES")
    func documentRoundTrip() throws {
        let document = PolicyDocument(rules: [
            .denyLethalTrifecta(),
            .requiresDurableAudit(capabilities: [.financialTransaction, .irreversible]),
        ])
        let data = try JSONEncoder().encode(document)
        // Names, not a bit mask: a policy document has to stay reviewable.
        let json = String(decoding: data, as: UTF8.self)
        #expect(json.contains("financialTransaction"))
        #expect(json.contains("irreversible"))
        #expect(!json.contains("\"capabilities\":80"))

        let reloaded = try PolicyDocument.load(from: data)
        #expect(reloaded.rules == document.rules)
        // …and it decides identically to the code-authored rule.
        let ctx = PolicyContext(
            capabilities: [.irreversible], incomingTrust: .trusted,
            intentName: "DeleteAll", isDeviceLocked: false, auditDurability: .degraded)
        #expect(reloaded.compiled().decide(ctx).severity
            == Disposition.deny(reason: "").severity)
    }

    @Test("A document naming an unknown capability is REFUSED, never narrowed")
    func unknownCapabilityIsRefused() {
        // Narrowing the protected set to the names this binary happens to know
        // would silently weaken a deny — the same fail-closed reasoning that
        // rejects an unknown RULE rather than dropping it.
        let json = """
        {"policyFormatVersion":1,"rules":[
          {"rule":"requiresDurableAudit","capabilities":["financialTransaction","quantumTeleport"]}
        ]}
        """
        #expect(throws: PolicyFormatError.self) {
            try PolicyDocument.load(from: Data(json.utf8))
        }
    }

    @Test("A document with an EMPTY capability list is refused")
    func emptyCapabilityListIsRefused() {
        // A rule that protects nothing makes a document look stricter than it
        // is — the reader sees `requiresDurableAudit` and believes something
        // is covered.
        for body in ["""
        {"policyFormatVersion":1,"rules":[{"rule":"requiresDurableAudit","capabilities":[]}]}
        """, """
        {"policyFormatVersion":1,"rules":[{"rule":"requiresDurableAudit"}]}
        """] {
            #expect(throws: PolicyFormatError.self) {
                try PolicyDocument.load(from: Data(body.utf8))
            }
        }
    }

    @Test("An unnamed capability bit cannot be serialized lossily")
    func unnamedCapabilityBitRefusesToEncode() {
        // A rawValue minted outside the vocabulary has no stable wire name.
        // Encoding the named subset would emit a document WEAKER than the rule
        // in memory — silently.
        let rule = PolicyRule.requiresDurableAudit(
            capabilities: Capability(rawValue: 1 << 20))
        #expect(throws: (any Error).self) { try JSONEncoder().encode(rule) }
    }
}
