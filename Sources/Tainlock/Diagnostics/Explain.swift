// SPDX-License-Identifier: Apache-2.0
//
//  Explain.swift
//  Tainlock
//
//  READ-ONLY decision legibility. `Policy.explain` traces every rule's
//  verdict and the strictest-wins resolution; `Tainlock.explain` wraps that
//  in the same context `guardAction` would compute (empty-inputs fail-closed,
//  nesting trust ratchet, per-call floor merge) so a developer can see
//  exactly why the gate decides as it does — without running anything.
//
//  Two invariants, both load-bearing:
//
//  1. Explain NEVER influences a decision. The gate consults `Policy.decide`
//     only; everything in this file is a derived, after-the-fact narration.
//     A bug here can mislabel a trace — it cannot loosen (or tighten) the
//     gate.
//
//  2. Explain contains no input VALUES by construction — with one named
//     exception a reader must know about, because "by construction" is a
//     strong claim and this file makes it more than once. The INTENT NAME is
//     rendered verbatim, and on the Foundation Models path that name is not
//     always library-authored: `ToolCallGate` passes `request.toolName` (chosen
//     by the model or advertised by an MCP/A2A server) and `AgentBoundary` keys
//     on external tool names. So an intent name reaching `description` is
//     model-influenced text, and a caller printing it into a log line inherits
//     whatever it contains. Everything else here is a trust level, a capability
//     flag, a signal label, or rule metadata, and none of those can carry a
//     payload. Read the guarantee as: no tainted VALUE, and no attacker-chosen
//     text except an intent name the DEVELOPER chose to accept.
//
//     Explain contains no input payloads. It consumes trust
//     levels, capability flags, signal labels, and rule metadata — never the
//     tainted values themselves — so a trace (and its rendered description)
//     is safe to print or log in release builds. What it does contain is
//     developer-authored metadata: intent names, rule names/reasons, and
//     remediation text. Keep those free of user content (they already flow
//     to the audit log under the same rule).
//

import Foundation

/// The verdict a single rule produced during one policy evaluation.
public struct RuleTrace: Sendable, Equatable {
    /// The rule's stable name (see ``Rule/name``).
    public let name: String
    /// What the rule returned: a disposition, or `nil` when it did not apply.
    public let verdict: Disposition?
    /// The rule's remediation hint, when it declares one.
    public let remediation: String?
}

/// A full, ordered narration of one `Policy` evaluation: every rule's
/// verdict plus the strictest-wins resolution.
///
/// **Guarantees:** produced by the identical fold `Policy.decide` performs —
/// same rule closures, same order, same tie-breaking (the earliest rule that
/// reached the final severity wins) — so for pure rules `resolved` always
/// equals `decide`'s answer, and the winning-rule attribution names the rule
/// whose verdict the fold kept. **Does not guarantee:** agreement with a
/// *different* evaluation instant for rules that read live state (device
/// lock, custom probes) — the trace narrates the evaluation it ran, not the
/// one the gate ran; and it is diagnostics only — the gate never consults it.
public struct PolicyExplanation: Sendable, Equatable, CustomStringConvertible {
    /// One entry per rule, in policy declaration order.
    public let ruleTraces: [RuleTrace]
    /// The strictest-wins resolution over `ruleTraces` (`.allow` when no rule
    /// applied).
    public let resolved: Disposition
    /// Index into `ruleTraces` of the rule whose verdict the fold kept, or
    /// `nil` when `resolved` is the default `.allow` (no rule raised it).
    let winnerIndex: Int?

    /// The rule whose verdict became `resolved`, or `nil` when the resolution
    /// is the default `.allow`.
    public var winningRule: RuleTrace? {
        winnerIndex.map { ruleTraces[$0] }
    }

    /// A deterministic, multi-line rendering of the trace. Contains rule
    /// names, verdict labels, and rule-authored reason text only — no input
    /// payloads (see the file-level invariants).
    public var description: String {
        var lines = ["policy evaluation (strictest disposition wins):"]
        if ruleTraces.isEmpty {
            lines.append("  (no rules — default allow)")
        }
        for (index, trace) in ruleTraces.enumerated() {
            let verdict = trace.verdict.map(\.renderedWithReason) ?? "not applicable"
            let marker = index == winnerIndex ? "  ← decided" : ""
            lines.append("  \(index + 1). \(trace.name) → \(verdict)\(marker)")
        }
        lines.append("resolved: \(resolved.renderedWithReason)")
        return lines.joined(separator: "\n")
    }
}

extension Policy {
    /// Trace this policy against a context: every rule's verdict and the
    /// strictest-wins resolution, in evaluation order.
    ///
    /// Read-only and side-effect free (given pure rules — the standing
    /// requirement). The gate never calls this to decide; see
    /// ``PolicyExplanation`` for exactly what the trace does and does not
    /// promise.
    public func explain(_ context: PolicyContext) -> PolicyExplanation {
        var traces: [RuleTrace] = []
        traces.reserveCapacity(rules.count)
        var resolved: Disposition = .allow
        var winnerIndex: Int?
        for (index, rule) in rules.enumerated() {
            let verdict = rule.evaluate(context)
            traces.append(RuleTrace(
                name: rule.name, verdict: verdict, remediation: rule.remediation))
            // Mirrors `decide`'s fold exactly: `strictest` keeps the current
            // disposition on a severity tie, so only a STRICTLY stricter
            // verdict takes over — and with it, the attribution.
            if let verdict, verdict.severity > resolved.severity {
                resolved = verdict
                winnerIndex = index
            }
        }
        return PolicyExplanation(
            ruleTraces: traces, resolved: resolved, winnerIndex: winnerIndex)
    }
}

/// What ultimately decided a gate outcome, for attribution in traces, audit
/// notes, and enriched error reasons.
public enum DecisionAttribution: Sendable, Equatable {
    /// A policy rule's verdict was kept by the strictest-wins fold.
    case rule(name: String)
    /// The per-call `floor:` argument raised the decision above every rule.
    case callSiteFloor
    /// The gate's MANDATORY oversized-input floor raised the decision: the
    /// inputs carried `CanonicalizationSignal.inputOversized` (an unscanned
    /// tail past the `ScanInputBudget`) and no rule — including a policy that
    /// omits `Rule.oversizedInputRequiresConfirmation` — reached at least a
    /// confirmation on its own. See `ScanInputBudget` for why this floor is
    /// not a policy option.
    case oversizedInputFloor
    /// No rule objected — every rule returned `nil` or `.allow` (an `.allow`
    /// verdict never wins the fold, so the two are indistinguishable here) —
    /// and no floor raised anything: the default `.allow` stood.
    case defaultAllow

    /// Stable label for audit notes and rendering.
    public var label: String {
        switch self {
        case .rule(let name): return "rule '\(name)'"
        case .callSiteFloor: return "call-site floor"
        case .oversizedInputFloor: return "mandatory oversized-input floor"
        case .defaultAllow: return "default allow (no rule objected)"
        }
    }
}

/// The gate-level decision trace ``Tainlock/explain(intent:capabilities:inputs:canonicalization:injectionSignals:floor:auditDurability:)``
/// returns: the context `guardAction` would compute from the same
/// declarations, the full per-rule policy trace, the floor merge, and the
/// attribution of the final disposition.
///
/// **Guarantees:** deterministic; read-only (no audit entry, no budget
/// charge, no checkpoint, no egress screen — nothing observable changes);
/// payload-free by construction (see Explain.swift's file-level invariants);
/// and computed by the same rules `guardAction` applies — declared trust from
/// `inputs.max()` with empty inputs failing closed to `.untrusted`, the
/// nesting trust ratchet from the current task's parent decision, and the
/// per-call floor merged strictest-wins with ties keeping the policy's
/// disposition. **Does not guarantee:** that a later `guardAction` reaches
/// the same disposition — device state, session budget, checkpoint
/// availability, egress screening, and the nesting-depth circuit breaker
/// are evaluated live by the gate and can only tighten the outcome relative
/// to this trace; nor rule-attribution fidelity for impure rules (the trace
/// narrates its own evaluation).
public struct DecisionExplanation: Sendable, Equatable, CustomStringConvertible {
    /// The intent name the trace was computed for.
    public let intentName: String
    /// Stable names of the declared capability flags (see
    /// ``Capability/componentNames``).
    public let capabilityNames: [String]
    /// Whether the declared capabilities contain all three trifecta legs.
    public let isLethalTrifecta: Bool
    /// The worst trust level among the declared `inputs` (`.untrusted` when
    /// `inputs` was empty — the same fail-closed reading the gate applies).
    public let declaredTrust: TrustLevel
    /// The trust the policy actually evaluated: `declaredTrust`, ratcheted up
    /// to the parent decision's effective trust when called inside a guarded
    /// body (the anti-laundering inheritance).
    public let effectiveTrust: TrustLevel
    /// The enclosing guarded decision's intent when this trace was computed
    /// inside a guarded body, `nil` at top level.
    public let parentIntent: String?
    /// Device-lock state at trace time (read fresh, like the gate does).
    public let isDeviceLocked: Bool
    /// Sorted labels of the canonicalization signals passed in.
    public let canonicalizationSignals: [String]
    /// Sorted labels of the structural injection signals passed in.
    public let injectionSignals: [String]
    /// The full per-rule policy trace.
    public let policy: PolicyExplanation
    /// The per-call floor, when one was supplied.
    public let floor: Disposition?
    /// The gate's MANDATORY oversized-input floor, present exactly when the
    /// canonicalization signals include `inputOversized` — mirrored here so
    /// the trace folds precisely as `guardAction` does even under a policy
    /// with no oversized rule (see `ScanInputBudget`).
    public let mandatoryFloor: Disposition?
    /// The disposition after the floor merge — what `guardAction` would
    /// enforce for this context at this instant.
    public let finalDisposition: Disposition
    /// What decided `finalDisposition`.
    public let decidedBy: DecisionAttribution
    /// The deciding rule's remediation hint, when it declares one. `nil` for
    /// floor- and default-decided outcomes.
    public let remediation: String?

    /// A deterministic, multi-line rendering of the whole trace — safe to
    /// print in release (payload-free by construction).
    public var description: String {
        var lines = ["decision trace for '\(intentName)':"]
        let caps = capabilityNames.isEmpty ? "none" : capabilityNames.joined(separator: "+")
        lines.append("  capabilities: \(caps)\(isLethalTrifecta ? " (lethal trifecta)" : "")")
        if effectiveTrust > declaredTrust, let parentIntent {
            lines.append("  incoming trust: \(effectiveTrust) — declared \(declaredTrust), "
                + "inherited from parent decision '\(parentIntent)'")
        } else {
            lines.append("  incoming trust: \(effectiveTrust)"
                + (parentIntent.map { " (inside parent decision '\($0)')" } ?? ""))
        }
        lines.append("  device locked: \(isDeviceLocked)")
        let signals = canonicalizationSignals.isEmpty
            ? "none" : canonicalizationSignals.joined(separator: ", ")
        lines.append("  canonicalization signals: \(signals)")
        let injections = injectionSignals.isEmpty
            ? "none" : injectionSignals.joined(separator: ", ")
        lines.append("  injection signals: \(injections)")
        for policyLine in policy.description.split(separator: "\n", omittingEmptySubsequences: false) {
            lines.append("  \(policyLine)")
        }
        if let floor {
            lines.append("  call-site floor: \(floor.renderedWithReason)")
        }
        if let mandatoryFloor {
            lines.append("  mandatory oversized-input floor: \(mandatoryFloor.renderedWithReason)")
        }
        lines.append("final: \(finalDisposition.renderedWithReason) — decided by \(decidedBy.label)")
        if let remediation {
            lines.append("remediation: \(remediation)")
        }
        return lines.joined(separator: "\n")
    }
}

extension Tainlock {
    /// Trace the decision the gate would reach for these declarations, right
    /// now, without running anything.
    ///
    /// Mirrors `guardAction`'s decision computation — empty `inputs` fail
    /// closed to `.untrusted`, the nesting trust ratchet applies when called
    /// inside a guarded body, the floor merges strictest-wins with ties
    /// keeping the policy's disposition — and reads device-lock state fresh
    /// from the host. See ``DecisionExplanation`` for the full guarantees and
    /// honest limits (budget, egress, checkpoints, the nesting-depth circuit
    /// breaker, and TOCTOU re-verification are gate-only and can further
    /// tighten a live outcome).
    public func explain(
        intent: String,
        capabilities: Capability,
        inputs: [TrustLevel],
        canonicalization: Set<CanonicalizationSignal> = [],
        injectionSignals: Set<InjectionSignal> = [],
        floor: Disposition? = nil,
        auditDurability: AuditDurabilityState = .notConfigured
    ) -> DecisionExplanation {
        let declaredTrust = inputs.max() ?? .untrusted
        let parent = GateNesting.parent
        let effectiveTrust = max(declaredTrust, parent?.incomingTrust ?? .trusted)
        // `auditDurability` is caller-supplied (read it via
        // `AuditLog.durabilityState()` when tracing a policy that uses
        // `Rule.requiresDurableAudit`): this trace is synchronous and cannot
        // consult the actor-isolated store the gate reads live. The default
        // `.notConfigured` is the conservative direction — the trace can show
        // a durability denial the live gate would not reach, never hide one.
        let context = PolicyContext(
            capabilities: capabilities,
            incomingTrust: effectiveTrust,
            intentName: intent,
            isDeviceLocked: host.isDeviceLocked,
            canonicalizationSignals: canonicalization,
            injectionSignals: injectionSignals,
            auditDurability: auditDurability
        )
        let policyExplanation = policy.explain(context)
        return Tainlock.assembleExplanation(
            intent: intent,
            capabilities: capabilities,
            declaredTrust: declaredTrust,
            effectiveTrust: effectiveTrust,
            parentIntent: parent?.intent,
            isDeviceLocked: context.isDeviceLocked,
            canonicalization: canonicalization,
            injectionSignals: injectionSignals,
            policyExplanation: policyExplanation,
            floor: floor
        )
    }

    /// The floor merge + attribution for
    /// ``explain(intent:capabilities:inputs:canonicalization:injectionSignals:floor:)``.
    /// Deliberately the same merge expression `guardAction` applies
    /// (`Disposition.strictest`, ties keep the policy's disposition); the
    /// equivalence is pinned by ExplainTests.
    static func assembleExplanation(
        intent: String,
        capabilities: Capability,
        declaredTrust: TrustLevel,
        effectiveTrust: TrustLevel,
        parentIntent: String?,
        isDeviceLocked: Bool,
        canonicalization: Set<CanonicalizationSignal>,
        injectionSignals: Set<InjectionSignal>,
        policyExplanation: PolicyExplanation,
        floor: Disposition?
    ) -> DecisionExplanation {
        // Identical merge to the gate: the caller's floor and the MANDATORY
        // oversized-input floor combine strictest-wins (ties keep the
        // caller's floor), then the effective floor merges with the policy —
        // strictest wins, ties keep the policy's disposition (and therefore
        // its reason and attribution). See `guardAction` for the enforcement
        // twin of this fold; the equivalence is pinned by ExplainTests.
        let mandatoryFloor: Disposition? = canonicalization.contains(.inputOversized)
            ? .confirm(reason: PolicyRuleDefaults.oversizedInputReason)
            : nil
        let effectiveFloor: Disposition?
        switch (floor, mandatoryFloor) {
        case (nil, nil): effectiveFloor = nil
        case (let f?, nil): effectiveFloor = f
        case (nil, let o?): effectiveFloor = o
        case (let f?, let o?): effectiveFloor = Disposition.strictest(f, o)
        }
        let final = effectiveFloor.map { Disposition.strictest(policyExplanation.resolved, $0) }
            ?? policyExplanation.resolved
        let floorWon = effectiveFloor.map { $0.severity > policyExplanation.resolved.severity } ?? false
        let decidedBy: DecisionAttribution
        let remediation: String?
        if floorWon {
            let callerFloorWon = floor.map { $0.severity > policyExplanation.resolved.severity } ?? false
            decidedBy = callerFloorWon ? .callSiteFloor : .oversizedInputFloor
            remediation = nil
        } else if let winner = policyExplanation.winningRule {
            decidedBy = .rule(name: winner.name)
            remediation = winner.remediation
        } else {
            decidedBy = .defaultAllow
            remediation = nil
        }
        return DecisionExplanation(
            intentName: intent,
            capabilityNames: capabilities.componentNames,
            isLethalTrifecta: capabilities.isLethalTrifecta,
            declaredTrust: declaredTrust,
            effectiveTrust: effectiveTrust,
            parentIntent: parentIntent,
            isDeviceLocked: isDeviceLocked,
            canonicalizationSignals: canonicalization.map(\.rawValue).sorted(),
            injectionSignals: injectionSignals.map(\.rawValue).sorted(),
            policy: policyExplanation,
            floor: floor,
            mandatoryFloor: mandatoryFloor,
            finalDisposition: final,
            decidedBy: decidedBy,
            remediation: remediation
        )
    }
}

extension Disposition {
    /// The label plus the rule-authored reason, for traces and enriched
    /// errors. (`description` deliberately stays label-only for audit
    /// records; this rendering is the legibility surface.)
    var renderedWithReason: String {
        switch self {
        case .allow: return "allow"
        case .confirm(let reason): return "confirm — \(reason)"
        case .authenticate(let reason): return "authenticate — \(reason)"
        case .deny(let reason): return "deny — \(reason)"
        }
    }
}
