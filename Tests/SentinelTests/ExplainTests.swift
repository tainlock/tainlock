// SPDX-License-Identifier: Apache-2.0
//
//  ExplainTests.swift
//  SentinelTests
//
//  The explain surface is only trustworthy if it provably narrates the SAME
//  decision the gate enforces. These tests pin that: exhaustive
//  explain==decide agreement, gate-vs-explain fidelity (nesting and floors
//  included), attribution correctness, the read-only guarantee, and the
//  stable shape of enriched denial reasons and error guidance.
//

import Foundation
import Testing
@testable import Sentinel

@Suite("Policy.explain — trace fidelity")
struct PolicyExplainTests {

    /// Every capability subset × every trust level × both lock states ×
    /// representative signal sets × representative injection-signal sets,
    /// against the strict default policy: the trace's resolution must equal
    /// `decide`'s answer, bit for bit. The injection axis deliberately
    /// crosses the escalating/non-escalating split with every trust level,
    /// pinning `structuralInjectionRequiresConfirmation`'s trust gate
    /// (`incomingTrust > .trusted`) at the explain level too.
    @Test("explain.resolved == decide over the exhaustive context grid")
    func exhaustiveAgreement() {
        let policy = Policy.strictDefault
        let signalSets: [Set<CanonicalizationSignal>] = [
            [], [.compatibilityFolded], [.decodedTagBlock], [.mixedScriptConfusable, .bidiOverride],
        ]
        let injectionSets: [Set<InjectionSignal>] = [
            [], [.policyPuppetry], [.instructionOverride, .roleImpersonation, .encodedPayload],
        ]
        for rawCaps in 0..<(1 << 7) {
            for trust in [TrustLevel.trusted, .userProvided, .untrusted] {
                for locked in [false, true] {
                    for signals in signalSets {
                        for injections in injectionSets {
                        let ctx = PolicyContext(
                            capabilities: Capability(rawValue: rawCaps),
                            incomingTrust: trust,
                            intentName: "grid",
                            isDeviceLocked: locked,
                            canonicalizationSignals: signals,
                            injectionSignals: injections
                        )
                        let explained = policy.explain(ctx)
                        #expect(explained.resolved == policy.decide(ctx))
                        // The winner, when present, must carry exactly the
                        // resolved verdict; when absent, resolution is the
                        // default allow.
                        if let winner = explained.winningRule {
                            #expect(winner.verdict == explained.resolved)
                        } else {
                            #expect(explained.resolved == .allow)
                        }
                        }
                    }
                }
            }
        }
    }

    @Test("The trifecta denial is attributed to denyLethalTrifecta with its remediation")
    func trifectaAttribution() {
        let ctx = PolicyContext(
            capabilities: .lethalTrifecta, incomingTrust: .untrusted,
            intentName: "t", isDeviceLocked: false)
        let explained = Policy.strictDefault.explain(ctx)
        #expect(explained.winningRule?.name == "denyLethalTrifecta")
        #expect(explained.winningRule?.remediation?.isEmpty == false)
        #expect(explained.ruleTraces.count == 7)
    }

    @Test("A severity tie keeps the EARLIEST rule — same tie-break as decide's fold")
    func tieKeepsEarliest() {
        let policy = Policy {
            Rule.custom(name: "first") { _ in .confirm(reason: "first says confirm") }
            Rule.custom(name: "second") { _ in .confirm(reason: "second says confirm") }
        }
        let ctx = PolicyContext(
            capabilities: [], incomingTrust: .trusted, intentName: "t", isDeviceLocked: false)
        let explained = policy.explain(ctx)
        #expect(explained.winningRule?.name == "first")
        #expect(explained.resolved == .confirm(reason: "first says confirm"))
        #expect(explained.resolved == policy.decide(ctx))
    }

    @Test("A rule that does not apply is traced as not applicable, in order")
    func inapplicableRulesAreTraced() {
        let ctx = PolicyContext(
            capabilities: [], incomingTrust: .trusted, intentName: "t", isDeviceLocked: false)
        let explained = Policy.strictDefault.explain(ctx)
        #expect(explained.resolved == .allow)
        #expect(explained.winningRule == nil)
        #expect(explained.ruleTraces.map(\.name) == [
            "denyLethalTrifecta", "confirmExternalEffects",
            "confusableInputRequiresConfirmation", "structuralInjectionRequiresConfirmation",
            "oversizedInputRequiresConfirmation",
            "authenticateHighStakes", "requireAuthWhenLocked",
        ])
        #expect(explained.ruleTraces.allSatisfy { $0.verdict == nil })
        #expect(explained.description.contains("not applicable"))
    }

    @Test("An empty policy renders honestly as default allow")
    func emptyPolicy() {
        let explained = Policy(rules: []).explain(PolicyContext(
            capabilities: .lethalTrifecta, incomingTrust: .untrusted,
            intentName: "t", isDeviceLocked: false))
        #expect(explained.resolved == .allow)
        #expect(explained.description.contains("no rules — default allow"))
    }
}

@Suite("Sentinel.explain — gate fidelity")
struct SentinelExplainTests {

    private func makeSentinel(
        policy: Policy = .strictDefault, host: FakeHost = FakeHost(), audit: AuditLog = AuditLog()
    ) -> Sentinel {
        Sentinel(policy: policy, host: host, audit: audit)
    }

    @Test("Explain's final disposition matches the gate's behavior for deny/confirm/allow")
    func explainMatchesGate() async throws {
        let audit = AuditLog()
        let sentinel = makeSentinel(audit: audit)

        // Deny: trifecta + untrusted.
        let denyTrace = sentinel.explain(
            intent: "Exfil", capabilities: .lethalTrifecta, inputs: [.untrusted])
        #expect(denyTrace.finalDisposition.severity == Disposition.deny(reason: "").severity)
        await #expect(throws: SentinelError.self) {
            try await sentinel.guardAction(
                intent: "Exfil", capabilities: .lethalTrifecta, inputs: [.untrusted],
                summary: "x") {}
        }
        #expect(await audit.recent(1).first?.disposition == "deny")

        // Confirm: external effect + user-provided (host approves).
        let confirmTrace = sentinel.explain(
            intent: "Send", capabilities: [.externalSideEffect], inputs: [.userProvided])
        #expect(confirmTrace.finalDisposition.severity == Disposition.confirm(reason: "").severity)
        #expect(confirmTrace.decidedBy == .rule(name: "confirmExternalEffects"))
        try await sentinel.guardAction(
            intent: "Send", capabilities: [.externalSideEffect], inputs: [.userProvided],
            summary: "Send?") {}
        #expect(await audit.recent(1).first?.outcome == .confirmed)

        // Allow: no capabilities, trusted input.
        let allowTrace = sentinel.explain(intent: "Noop", capabilities: [], inputs: [.trusted])
        #expect(allowTrace.finalDisposition == .allow)
        #expect(allowTrace.decidedBy == .defaultAllow)
        try await sentinel.guardAction(
            intent: "Noop", capabilities: [], inputs: [.trusted], summary: "x") {}
        #expect(await audit.recent(1).first?.outcome == .allowed)
    }

    @Test("Empty inputs fail closed to .untrusted in the trace, exactly like the gate")
    func emptyInputsFailClosed() {
        let sentinel = makeSentinel()
        let trace = sentinel.explain(intent: "Forgot", capabilities: .lethalTrifecta, inputs: [])
        #expect(trace.declaredTrust == .untrusted)
        #expect(trace.effectiveTrust == .untrusted)
        #expect(trace.finalDisposition.severity == Disposition.deny(reason: "").severity)
    }

    @Test("Injection signals thread into the trace — a signal-driven escalation is reproducible")
    func injectionSignalsThreadIntoTrace() async throws {
        let audit = AuditLog()
        let sentinel = makeSentinel(audit: audit)

        // Without the signals these declarations resolve to allow…
        let without = sentinel.explain(
            intent: "Summarize", capabilities: [.readsPrivateData], inputs: [.untrusted])
        #expect(without.finalDisposition == .allow)

        // …and with them the trace reproduces the structural-injection
        // escalation. The deny guidance points developers at explain "with the
        // same declarations" — injection signals are one of those
        // declarations, so the two surfaces must read them identically.
        let trace = sentinel.explain(
            intent: "Summarize", capabilities: [.readsPrivateData], inputs: [.untrusted],
            injectionSignals: [.policyPuppetry])
        #expect(trace.finalDisposition.severity == Disposition.confirm(reason: "").severity)
        #expect(trace.decidedBy == .rule(name: "structuralInjectionRequiresConfirmation"))
        #expect(trace.injectionSignals == ["policyPuppetry"])
        #expect(trace.description.contains("injection signals: policyPuppetry"))

        // The gate agrees with the trace, end to end.
        try await sentinel.guardAction(
            intent: "Summarize", capabilities: [.readsPrivateData], inputs: [.untrusted],
            injectionSignals: [.policyPuppetry], summary: "Summarize?") {}
        #expect(await audit.recent(1).first?.outcome == .confirmed)
    }

    @Test("A call-site floor is merged strictest-wins and attributed to the floor")
    func floorAttribution() {
        let sentinel = makeSentinel()
        let trace = sentinel.explain(
            intent: "Routine", capabilities: [], inputs: [.trusted],
            floor: .confirm(reason: "tool definition drifted"))
        #expect(trace.finalDisposition == .confirm(reason: "tool definition drifted"))
        #expect(trace.decidedBy == .callSiteFloor)
        #expect(trace.remediation == nil)
        // An allow floor is a no-op and the attribution stays with the policy.
        let noop = sentinel.explain(
            intent: "Routine", capabilities: [], inputs: [.trusted], floor: .allow)
        #expect(noop.finalDisposition == .allow)
        #expect(noop.decidedBy == .defaultAllow)
    }

    @Test("A floor can never soften a policy decision in the trace")
    func floorCannotSoften() {
        let sentinel = makeSentinel()
        let trace = sentinel.explain(
            intent: "Exfil", capabilities: .lethalTrifecta, inputs: [.untrusted], floor: .allow)
        #expect(trace.finalDisposition.severity == Disposition.deny(reason: "").severity)
        #expect(trace.decidedBy == .rule(name: "denyLethalTrifecta"))
    }

    @Test("Inside a guarded body, explain inherits the parent's trust ratchet")
    func nestedTrustInheritance() async throws {
        let sentinel = makeSentinel(policy: Policy { Rule.custom { _ in nil } })
        try await sentinel.guardAction(
            intent: "Parent", capabilities: [], inputs: [.untrusted], summary: "p"
        ) {
            let trace = sentinel.explain(
                intent: "Child", capabilities: .lethalTrifecta, inputs: [.trusted])
            #expect(trace.declaredTrust == .trusted)
            #expect(trace.effectiveTrust == .untrusted)
            #expect(trace.parentIntent == "Parent")
            // The ratchet is what makes the trifecta rule fire for the child.
            let strict = Sentinel(policy: .strictDefault, host: FakeHost(), audit: AuditLog())
                .explain(intent: "Child", capabilities: .lethalTrifecta, inputs: [.trusted])
            #expect(strict.effectiveTrust == .untrusted)
            #expect(strict.finalDisposition.severity == Disposition.deny(reason: "").severity)
        }
    }

    @Test("Explain is read-only: no audit entry, no budget consumption")
    func explainIsReadOnly() async throws {
        let audit = AuditLog()
        let sentinel = makeSentinel(audit: audit)
        let tracker = BudgetTracker(budget: ResourceBudget(maxSteps: 1))

        for _ in 0..<20 {
            _ = sentinel.explain(
                intent: "Probe", capabilities: .lethalTrifecta, inputs: [.untrusted])
        }
        #expect(await audit.recent().isEmpty)
        // The single budgeted step is still available after 20 explains.
        try await sentinel.guardAction(
            intent: "Probe", capabilities: [], inputs: [.trusted],
            budget: BudgetCheck(using: tracker),
            summary: "x") {}
        #expect(await audit.recent().count == 1)
    }

    @Test("The rendered trace is deterministic and structurally complete")
    func renderedTrace() {
        let sentinel = makeSentinel()
        let trace = sentinel.explain(
            intent: "Exfil", capabilities: .lethalTrifecta, inputs: [.untrusted],
            canonicalization: [.decodedTagBlock])
        let rendered = trace.description
        #expect(rendered.contains("decision trace for 'Exfil':"))
        #expect(rendered.contains(
            "capabilities: readsPrivateData+consumesUntrustedContent+externalSideEffect (lethal trifecta)"))
        #expect(rendered.contains("incoming trust: untrusted"))
        #expect(rendered.contains("canonicalization signals: decodedTagBlock"))
        #expect(rendered.contains("1. denyLethalTrifecta → deny"))
        #expect(rendered.contains("← decided"))
        #expect(rendered.contains("decided by rule 'denyLethalTrifecta'"))
        #expect(rendered.contains("remediation:"))
        // Rendering twice is byte-identical (pure function of the value).
        #expect(rendered == trace.description)
    }
}

@Suite("Enriched errors — stable, actionable, payload-free")
struct EnrichedErrorTests {

    @Test("A policy denial's reason carries rule, capabilities, trust, signals, and remediation")
    func enrichedDenialReason() async throws {
        let sentinel = Sentinel(host: FakeHost(), audit: AuditLog())
        do {
            try await sentinel.guardAction(
                intent: "Exfil", capabilities: .lethalTrifecta, inputs: [.untrusted],
                canonicalization: [.decodedTagBlock],
                summary: "x") {}
            Issue.record("must throw")
        } catch let SentinelError.denied(reason) {
            let lines = reason.split(separator: "\n").map(String.init)
            // Line 1 is ALWAYS the rule's verbatim reason.
            #expect(lines.first == "Untrusted content cannot drive an external action while private data is in scope (lethal trifecta).")
            #expect(reason.contains("decided-by: rule 'denyLethalTrifecta'"))
            #expect(reason.contains(
                "capabilities: readsPrivateData+consumesUntrustedContent+externalSideEffect"))
            #expect(reason.contains("trust: untrusted"))
            #expect(reason.contains("signals: decodedTagBlock"))
            #expect(reason.contains("remediation: "))
        }
    }

    @Test("The denied audit entry carries the decided-by attribution note")
    func auditAttributionNote() async throws {
        let audit = AuditLog()
        let sentinel = Sentinel(host: FakeHost(), audit: audit)
        _ = try? await sentinel.guardAction(
            intent: "Exfil", capabilities: .lethalTrifecta, inputs: [.untrusted],
            summary: "x") {}
        let entry = try #require(await audit.recent(1).first)
        #expect(entry.outcome == .denied)
        #expect(entry.provenance.contains("decided-by: rule 'denyLethalTrifecta'"))
    }

    @Test("An admitted confirmation's audit entry attributes the confirming rule")
    func confirmAttributionNote() async throws {
        let audit = AuditLog()
        let sentinel = Sentinel(host: FakeHost(), audit: audit)
        try await sentinel.guardAction(
            intent: "Send", capabilities: [.externalSideEffect], inputs: [.userProvided],
            summary: "Send?") {}
        let entry = try #require(await audit.recent(1).first)
        #expect(entry.outcome == .confirmed)
        #expect(entry.provenance.contains("decided-by: rule 'confirmExternalEffects'"))
    }

    @Test("An allowed record carries no decided-by note — sink or no sink (evidence is a pure function of the decision)")
    func allowCarriesNoAttribution() async throws {
        for sink in [nil, CapturingSink()] as [CapturingSink?] {
            let audit = AuditLog()
            let sentinel = Sentinel(host: FakeHost(), audit: audit, diagnostics: sink)
            try await sentinel.guardAction(
                intent: "Noop", capabilities: [], inputs: [.trusted], summary: "x") {}
            let entry = try #require(await audit.recent(1).first)
            #expect(entry.outcome == .allowed)
            // An allow's attribution is provably constant (.defaultAllow), so
            // recording it would add a zero-information note — and the record
            // must read identically whether or not diagnostics are wired.
            #expect(!entry.provenance.contains { $0.hasPrefix("decided-by:") })
        }
    }

    @Test("An impure rule that diverges on re-trace yields NO attribution — never a wrong one")
    func impureRuleIsUnattributed() async throws {
        final class FlipFlop: @unchecked Sendable {
            private let lock = NSLock()
            private var calls = 0
            func nextIsDeny() -> Bool {
                lock.lock(); defer { lock.unlock() }
                calls += 1
                return calls == 1
            }
        }
        let flipflop = FlipFlop()
        let audit = AuditLog()
        let sentinel = Sentinel(
            policy: Policy {
                Rule.custom(name: "impure") { _ in
                    flipflop.nextIsDeny() ? .deny(reason: "impure said no") : nil
                }
            },
            host: FakeHost(), audit: audit)
        do {
            try await sentinel.guardAction(
                intent: "op", capabilities: [], inputs: [.trusted], summary: "x") {}
            Issue.record("must throw")
        } catch let SentinelError.denied(reason) {
            // The decision stands (decide's verdict is authoritative); the
            // attribution honestly reports that it could not be re-derived.
            #expect(reason.split(separator: "\n").first == "impure said no")
            #expect(reason.contains("decided-by: policy (unattributed)"))
        }
        let entry = try #require(await audit.recent(1).first)
        #expect(entry.outcome == .denied)
        #expect(!entry.provenance.contains { $0.hasPrefix("decided-by:") })
    }

    @Test("Every SentinelError case has non-empty guidance and an errorDescription")
    func guidanceIsTotal() {
        let all: [SentinelError] = [
            .denied(reason: "r"), .userDeclined, .authenticationFailed, .egressBlocked,
            .budgetExhausted(reason: "r"), .decisionInvalidated(reason: "r"),
            .auditUnavailable(reason: "r"), .checkpointUnavailable(reason: "r"),
        ]
        for error in all {
            #expect(!error.guidance.isEmpty)
            #expect(error.errorDescription?.isEmpty == false)
            #expect(error.recoverySuggestion == error.guidance)
        }
        // The reason payload must surface in the description (legibility),
        // and guidance is static per case (stability).
        #expect(SentinelError.denied(reason: "specific reason").errorDescription?
            .contains("specific reason") == true)
        #expect(SentinelError.denied(reason: "a").guidance == SentinelError.denied(reason: "b").guidance)
    }

    @Test("Unrecognized capability bits render visibly, never silently dropped")
    func unrecognizedCapabilityBits() {
        let known: Capability = [.readsPrivateData]
        let unknown = Capability(rawValue: known.rawValue | (1 << 20))
        #expect(unknown.componentNames == ["readsPrivateData", "unrecognized(0x100000)"])
        #expect(Capability().componentNames.isEmpty)
    }
}
