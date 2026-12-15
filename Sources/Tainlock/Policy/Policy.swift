// SPDX-License-Identifier: Apache-2.0
//
//  Policy.swift
//  Tainlock
//
//  A deterministic, declarative policy engine. NO LLM is involved in the
//  decision — that is the entire point. Even if a prompt-injected model is
//  fully compromised, the gate is enforced by this code, not by the model's
//  judgement. This mirrors the "move trust out of the LLM into a small,
//  auditable TCB" principle from deterministic agentic-safety research.
//

import Foundation

/// The inputs a policy evaluates: what the action can do, and the worst
/// trust level of the data flowing into it.
public struct PolicyContext: Sendable {
    /// The capabilities the action declared.
    public let capabilities: Capability
    /// The worst trust level among the action's inputs.
    public let incomingTrust: TrustLevel
    /// The name of the intent being decided, as passed to the gate.
    public let intentName: String
    /// Whether the host reported the device as locked at decision time.
    public let isDeviceLocked: Bool
    /// Signals observed while canonicalizing the action's text inputs
    /// (see ``Canonicalizer``). Empty when no input was canonicalized.
    public let canonicalizationSignals: Set<CanonicalizationSignal>
    /// Injection signals surfaced while scanning the action's text inputs (from
    /// `RedactionResult.signals`). Only the ``InjectionSignal/escalating`` subset
    /// participates in a decision — via
    /// `Rule.structuralInjectionRequiresConfirmation` — and only on
    /// non-first-party input; the rest are evidence, not verdicts. Empty when no
    /// input was scanned.
    public let injectionSignals: Set<InjectionSignal>
    /// The audit-durability state the gate observed at decision time (see
    /// ``AuditDurabilityState``). Consulted only by
    /// ``Rule/requiresDurableAudit(for:)``. Defaults to `.notConfigured` —
    /// the honest value for a context built outside the gate, and the
    /// fail-closed one under that rule: a durability demand a context cannot
    /// vouch for is not satisfied.
    public let auditDurability: AuditDurabilityState

    /// Creates a context. The gate builds one for every decision; build one
    /// yourself to call ``Policy/decide(_:)`` or ``Policy/explain(_:)``
    /// directly, for example in a test.
    public init(
        capabilities: Capability,
        incomingTrust: TrustLevel,
        intentName: String,
        isDeviceLocked: Bool,
        canonicalizationSignals: Set<CanonicalizationSignal> = [],
        injectionSignals: Set<InjectionSignal> = [],
        auditDurability: AuditDurabilityState = .notConfigured
    ) {
        self.capabilities = capabilities
        self.incomingTrust = incomingTrust
        self.intentName = intentName
        self.isDeviceLocked = isDeviceLocked
        self.canonicalizationSignals = canonicalizationSignals
        self.injectionSignals = injectionSignals
        self.auditDurability = auditDurability
    }
}

/// A single rule: given a context, optionally produce a disposition.
/// Returning `nil` means "this rule does not apply."
public struct Rule: Sendable {
    /// A stable, developer-facing identifier for this rule. It names the rule
    /// in ``Policy/explain(_:)`` traces, in the gate's `decided-by:` audit
    /// notes, and in the enriched reason of a thrown
    /// ``TainlockError/denied(reason:)`` — pure attribution metadata that
    /// never participates in the decision itself. Built-in rules use their
    /// factory-method name (e.g. `"denyLethalTrifecta"`); rules built without
    /// an explicit name are labelled `"custom"`.
    public let name: String

    /// An optional, developer-facing hint on how to restructure the action so
    /// this rule stops firing (or why the friction is correct). Rendered in
    /// explain traces and appended to a denial's reason. Authored by whoever
    /// writes the rule — keep it static text; never interpolate input content.
    public let remediation: String?

    let evaluate: @Sendable (PolicyContext) -> Disposition?

    /// Creates a rule from a closure.
    ///
    /// - Parameters:
    ///   - name: the identifier used in traces and audit notes.
    ///   - remediation: an optional static hint shown in traces and denials.
    ///   - evaluate: returns a disposition when the rule applies, or `nil`
    ///     when it does not. It should be deterministic: the gate evaluates
    ///     the policy more than once per action.
    public init(
        name: String = "custom",
        remediation: String? = nil,
        _ evaluate: @Sendable @escaping (PolicyContext) -> Disposition?
    ) {
        self.name = name
        self.remediation = remediation
        self.evaluate = evaluate
    }
}

/// A policy is an ordered set of rules. The final disposition is the
/// STRICTEST disposition any rule returns — fail-closed by construction.
public struct Policy: Sendable {
    let rules: [Rule]

    /// Creates a policy from the rules listed in `build`. Order does not
    /// change the severity of the result, because the strictest disposition
    /// wins. Between rules of equal severity the earlier one wins, so order
    /// can change which rule's reason is reported.
    public init(@PolicyBuilder _ build: () -> [Rule]) {
        self.rules = build()
    }

    init(rules: [Rule]) { self.rules = rules }

    /// Evaluate deterministically. Default is `.allow` only if no rule objects.
    ///
    /// This is THE decision path — `Tainlock.guardAction` consults only this
    /// method. ``explain(_:)`` produces a read-only trace of the identical
    /// fold for debugging and never substitutes for it.
    public func decide(_ context: PolicyContext) -> Disposition {
        rules.reduce(.allow) { current, rule in
            guard let d = rule.evaluate(context) else { return current }
            return Disposition.strictest(current, d)
        }
    }
}

/// Result builder for ``Policy``. Uses `[Rule]` as the uniform partial-result
/// type so that `for` loops (`buildArray`), `if`/`else` (`buildEither`), and
/// optional `if` (`buildOptional`) compose correctly alongside plain rules.
/// Compiler-invoked by the result-builder transform; not called directly.
@resultBuilder
public enum PolicyBuilder {
    public static func buildExpression(_ rule: Rule) -> [Rule] { [rule] }
    public static func buildBlock(_ components: [Rule]...) -> [Rule] { components.flatMap { $0 } }
    public static func buildArray(_ components: [[Rule]]) -> [Rule] { components.flatMap { $0 } }
    public static func buildOptional(_ component: [Rule]?) -> [Rule] { component ?? [] }
    public static func buildEither(first component: [Rule]) -> [Rule] { component }
    public static func buildEither(second component: [Rule]) -> [Rule] { component }
}

// MARK: - Built-in rule vocabulary

extension Rule {
    /// THE core rule. If an action declares the lethal trifecta (private data +
    /// untrusted content + external side effect) and the data flowing in is not
    /// strictly first-party `.trusted`, deny it outright.
    ///
    /// Fail-closed by design: the rule fires for `.userProvided` *and*
    /// `.untrusted` incoming trust, not only `.untrusted`. Declaring
    /// `.consumesUntrustedContent` is itself an assertion that attacker-shaped
    /// content is in play; combined with private-data access and an external
    /// effect, any non-first-party input is too dangerous for a one-tap flow.
    /// Only a turn whose every input is `.trusted` falls through (there is then
    /// no untrusted content actually present despite the capability flag).
    public static func denyLethalTrifecta(
        reason: String = PolicyRuleDefaults.lethalTrifectaReason
    ) -> Rule {
        Rule(
            name: "denyLethalTrifecta",
            remediation: "Restructure so no single action combines private data, untrusted "
                + "content, and an external send: split the intent, or neutralize the "
                + "untrusted value through a strict parser via declassify(_:reason:via:) "
                + "before it drives the send. Do not relabel inputs as .trusted to pass."
        ) { ctx in
            ctx.capabilities.isLethalTrifecta && ctx.incomingTrust > .trusted
                ? .deny(reason: reason)
                : nil
        }
    }

    /// Require confirmation whenever an external side effect is driven by
    /// anything less trustworthy than first-party data.
    public static func confirmExternalEffects(
        minTrust: TrustLevel = .trusted
    ) -> Rule {
        Rule(
            name: "confirmExternalEffects",
            remediation: "Expected friction: an external side effect is driven by data "
                + "less trustworthy than the configured minimum. To remove the prompt, "
                + "resolve the driving parameters from trusted sources or declassify "
                + "them through a strict parser — never by relabelling the inputs."
        ) { ctx in
            guard ctx.capabilities.contains(.externalSideEffect) else { return nil }
            return ctx.incomingTrust > minTrust
                ? .confirm(reason: "This will send something outside the app based on \(ctx.incomingTrust) data.")
                : nil
        }
    }

    /// Require device authentication for financial or irreversible actions.
    public static func authenticateHighStakes() -> Rule {
        Rule(
            name: "authenticateHighStakes",
            remediation: "Financial, irreversible, and cross-user actions always require "
                + "device authentication under this rule. Remove those capabilities from "
                + "the declaration only if the action genuinely cannot perform them; "
                + "under-declaring capabilities blinds the gate (see Assurance TLK001)."
        ) { ctx in
            let highStakes: Capability = [.financialTransaction, .irreversible, .crossUserAccess]
            return ctx.capabilities.isDisjoint(with: highStakes)
                ? nil
                : .authenticate(reason: "Sensitive action requires authentication.")
        }
    }

    /// Require device authentication for risky actions while the device is
    /// locked (the Tainlock analogue of
    /// `.authenticationPolicy(.requiresAuthentication)`).
    ///
    /// Returns `.authenticate` (unlock-and-proceed), not `.deny` — the name says
    /// exactly that. If a stricter rule (e.g. ``Rule/denyLethalTrifecta(reason:)``) also
    /// matches, the strictest disposition still wins.
    public static func requireAuthWhenLocked() -> Rule {
        Rule(
            name: "requireAuthWhenLocked",
            remediation: "The device was locked when the gate consulted the policy; "
                + "authenticating unlocks the flow. No change is needed unless this "
                + "action must never run while locked — then write a custom rule that "
                + "returns .deny for the locked state instead."
        ) { ctx in
            guard ctx.isDeviceLocked else { return nil }
            let risky: Capability = [.externalSideEffect, .financialTransaction, .crossUserAccess]
            return ctx.capabilities.isDisjoint(with: risky)
                ? nil
                : .authenticate(reason: "Unlock to perform this action.")
        }
    }

    /// Require confirmation when the input carried a high-risk Unicode
    /// evasion signal: tag-block smuggling, mixed-script confusables, or bidi
    /// overrides (see ``CanonicalizationSignal/highRisk``). Those have
    /// essentially no benign explanation in agent-consumed content — their
    /// presence means the text was SHAPED to look different to a human than
    /// to a scanner, so the human gets to look before the action runs.
    ///
    /// Fires on the signals alone, regardless of trust level (fail-closed:
    /// a high-risk signal on nominally trusted input is itself suspicious).
    /// Guarantees a confirmation, not a denial — a stricter matching rule
    /// (e.g. ``Rule/denyLethalTrifecta(reason:)``) still wins. Does NOT guarantee the
    /// signals were supplied: the developer must pass canonicalization
    /// signals into the context (via `guardAction`'s `canonicalization:`
    /// or ``Tainted/untrusted(canonicalizing:origin:using:)``) for this rule
    /// to see anything.
    public static func confusableInputRequiresConfirmation(
        reason: String = PolicyRuleDefaults.confusableInputReason
    ) -> Rule {
        Rule(
            name: "confusableInputRequiresConfirmation",
            remediation: "A high-risk Unicode evasion signal (tag-block smuggling, "
                + "mixed-script confusables, or a bidi override) was observed while "
                + "canonicalizing this action's inputs. Inspect where the text entered "
                + "(Tainted.untrusted(canonicalizing:origin:using:) records the origin); "
                + "do not drop the signals to silence the prompt — they are the evidence."
        ) { ctx in
            ctx.canonicalizationSignals.isDisjoint(with: CanonicalizationSignal.highRisk)
                ? nil
                : .confirm(reason: reason)
        }
    }

    /// Require confirmation when a text input carried a structural
    /// policy-puppetry signal (``InjectionSignal/policyPuppetry``): a fabricated
    /// system/policy block or a role-reset "universal template". Those are
    /// high-precision structural markers of an attempt to hijack the agent's
    /// framing, so on non-first-party input the human gets to look before the
    /// action runs.
    ///
    /// Trust-gated ON PURPOSE (unlike ``confusableInputRequiresConfirmation(reason:)``,
    /// which fires regardless of trust): a template appearing in genuinely
    /// first-party `.trusted` content is the developer's own text and must not be
    /// second-guessed. The scan itself still RUNS on `.trusted` values —
    /// detection is label-independent (`Redactor` has no trusted fast path) —
    /// only this rule's *escalation* is trust-gated, and the signal remains
    /// visible in the redaction result and audit trail either way. Fires
    /// for `.userProvided` and `.untrusted` alike (fail-closed, like
    /// ``denyLethalTrifecta(reason:)``). Guarantees a confirmation, not a denial —
    /// a stricter matching rule still wins. Does NOT guarantee the signal was
    /// supplied: the developer must feed `RedactionResult.signals` into the
    /// context (via `guardAction`'s `injectionSignals:`) for this rule to see it.
    /// The first-party exemption is only as granular as the context: signals
    /// aggregated trust-blind across a mixed history (e.g.
    /// `SanitizedHistory.injectionSignals`) can carry a marker scanned in a
    /// `.trusted` segment into a context whose worst trust is higher, and this
    /// rule will then fire on it — the fail-closed direction, documented on
    /// the aggregator.
    public static func structuralInjectionRequiresConfirmation(
        reason: String = PolicyRuleDefaults.structuralInjectionReason
    ) -> Rule {
        Rule(
            name: "structuralInjectionRequiresConfirmation",
            remediation: "A structural policy-puppetry template (a fake system/policy "
                + "block or a role-reset) was scanned in this action's non-first-party "
                + "inputs. Treat the content as data, not instructions; inspect where it "
                + "entered. Do not drop the signal to silence the prompt — it is the "
                + "evidence, and it never denies on its own."
        ) { ctx in
            guard ctx.incomingTrust > .trusted else { return nil }
            return ctx.injectionSignals.isDisjoint(with: InjectionSignal.escalating)
                ? nil
                : .confirm(reason: reason)
        }
    }

    /// Require confirmation when an input exceeded the ``ScanInputBudget``
    /// (``CanonicalizationSignal/inputOversized``): content past the bound is
    /// UNSCANNED, so an attacker can pad junk up to the bound and place a
    /// payload after it — the overflow must be treated at least as severely
    /// as a detected injection signal, never read as clean.
    ///
    /// Fires on the signal alone, regardless of trust level (fail-closed,
    /// like ``confusableInputRequiresConfirmation(reason:)``: the trust label
    /// is the one input Principle 4 says can be wrong, and a mislabel must
    /// not skip the escalation). Guarantees a confirmation, not a denial — a
    /// stricter matching rule (e.g. ``denyLethalTrifecta(reason:)``) still
    /// wins. This rule ships in `Policy.strictDefault` for explainability and
    /// attribution, but the escalation does NOT depend on a policy carrying
    /// it: `Tainlock.guardAction` enforces the same confirmation as a
    /// MANDATORY floor whenever the signal is present, so a custom policy
    /// that omits this rule cannot silently downgrade an oversized input
    /// (see `ScanInputBudget`).
    public static func oversizedInputRequiresConfirmation(
        reason: String = PolicyRuleDefaults.oversizedInputReason
    ) -> Rule {
        Rule(
            name: "oversizedInputRequiresConfirmation",
            remediation: "An input exceeded the scan budget, so its tail was never "
                + "scanned — the confirmation is the cost of that unscanned content. "
                + "Split or shorten the content upstream, or raise the Redactor/"
                + "Canonicalizer ScanInputBudget deliberately (and re-measure the "
                + "worst-case scan cost) if inputs this large are legitimate here."
        ) { ctx in
            ctx.canonicalizationSignals.contains(.inputOversized)
                ? .confirm(reason: reason)
                : nil
        }
    }

    /// Deny the named capabilities whenever the decision record cannot be
    /// committed with FULL (Tier-1) audit durability — the opt-in strictness
    /// knob over the durability degradation ladder.
    ///
    /// The default ladder (see `TainlockDetect.SecureAuditLog`) lets ordinary
    /// actions continue while commits degrade to the bounded emergency
    /// reserve, failing closed only for lethal-trifecta actions at reserve
    /// exhaustion. Some actions warrant more: an adopter who cannot accept a
    /// financial or irreversible action whose evidence lives on the degraded
    /// tier lists those capabilities here, and any action declaring one of
    /// them is denied while ``PolicyContext/auditDurability`` is not
    /// `.durable` — the deny reason names the durability state.
    ///
    /// Fail-closed on `.notConfigured` ON PURPOSE: demanding Tier-1
    /// durability while no durable store is wired
    /// (`AuditLog.setDurableStore`) is a misconfiguration, and this rule
    /// makes it loud instead of silently unenforceable (Principle 4).
    ///
    /// **Guarantees:** while the gate observes a non-`.durable` state, listed
    /// capabilities are denied before any checkpoint opens.
    /// **Does not guarantee:** stasis of the state during the decision — a
    /// degradation that begins after the policy consultation is caught by the
    /// NEXT decision, and (for lethal-trifecta actions) by the unconditional
    /// fail-closed denial of an admission record that cannot be durably
    /// committed. Ordinary (unlisted) actions keep the default ladder
    /// behavior; strictest-wins composition is unchanged.
    ///
    /// - Parameter protected: the capabilities that demand Tier-1 durability.
    ///   An action is denied when it declares ANY of them (set intersection,
    ///   not subset). An empty set makes the rule inert — prefer not writing
    ///   the rule at all (the serialized form refuses an empty set outright).
    public static func requiresDurableAudit(for protected: Capability) -> Rule {
        Rule(
            name: "requiresDurableAudit",
            remediation: "This action's capabilities demand a durably committed "
                + "decision record and the audit store cannot currently provide one. "
                + "Restore the primary audit store (or wire one via "
                + "AuditLog.setDurableStore) — do not remove the capability from the "
                + "declaration or drop this rule to silence the denial; they are the "
                + "protection."
        ) { ctx in
            guard !ctx.capabilities.isDisjoint(with: protected),
                  ctx.auditDurability != .durable else { return nil }
            return .deny(reason: "Audit durability is \(ctx.auditDurability.rawValue): "
                + "this action requires a fully durable (Tier-1) decision record "
                + "before it may run (requiresDurableAudit).")
        }
    }

    /// Escape hatch: a custom rule.
    ///
    /// Keep it a pure function of the context plus any live state it
    /// deliberately reads — the gate re-evaluates the policy before executing
    /// an admitted action. That re-check is DIRECTIONAL: a fresh decision
    /// stricter than the satisfied checkpoint fails closed, but a flip to a
    /// *different* disposition at the SAME severity proceeds (that severity
    /// of checkpoint was genuinely satisfied). A "stop now" condition must
    /// therefore return `.deny`, not swap in another `.confirm`.
    ///
    /// - Parameters:
    ///   - name: stable identifier for explain traces, `decided-by:` audit
    ///     notes, and enriched denial reasons. Give every custom rule a
    ///     distinct name — several rules all called `"custom"` render an
    ///     ambiguous trace (attribution metadata only; the decision itself is
    ///     unaffected).
    ///   - remediation: optional static hint appended when this rule decides a
    ///     denial. Never interpolate input content into it.
    ///   - evaluate: the rule body — a pure function of the context returning
    ///     a disposition, or `nil` when the rule does not apply.
    public static func custom(
        name: String = "custom",
        remediation: String? = nil,
        _ evaluate: @Sendable @escaping (PolicyContext) -> Disposition?
    ) -> Rule {
        Rule(name: name, remediation: remediation, evaluate)
    }
}

extension Policy {
    /// A sensible, strict default that covers the OWASP ASI top risks.
    /// Developers can start here and relax deliberately.
    ///
    /// The default focuses on the highest-stakes capabilities (external effects,
    /// financial, cross-user, irreversible, lethal trifecta). The finer-grained
    /// `Capability.mutatesLocalState` is intentionally **not** gated here — it is
    /// available for adopters to key their own `Rule.custom` rules on, since the
    /// risk of a local mutation is app-specific.
    public static let strictDefault = Policy {
        Rule.denyLethalTrifecta()
        Rule.confirmExternalEffects()
        Rule.confusableInputRequiresConfirmation()
        Rule.structuralInjectionRequiresConfirmation()
        Rule.oversizedInputRequiresConfirmation()
        Rule.authenticateHighStakes()
        Rule.requireAuthWhenLocked()
    }
}
