// SPDX-License-Identifier: Apache-2.0
//
//  GateDerivation.swift
//  Tainlock
//
//  The `deriving:` surface: `guardAction` overloads that read the gate's
//  `inputs:` / `provenance:` / `canonicalization:` arguments off the labelled
//  values themselves, instead of asking the caller to destructure three
//  parallel arrays by hand. Every hand-destructured leg is a chance to drop
//  one — "forget one → gate is blind to it" — so the derivation makes that
//  slip structurally inexpressible at the call site: a value you list is a
//  value the gate sees, and a raw unlabelled value does not compile.
//
//  Sugar ONLY. Both overloads forward to the frozen `guardAction` entry
//  point; no decision, ordering, or audit behavior differs from spelling the
//  same arguments by hand. The gate never reads a payload through this
//  surface — `TaintCarrying` exposes labels exclusively.
//

/// The label surface of a provenance-carrying value: what the gate reads,
/// and nothing else.
///
/// `Tainlock.guardAction(deriving:)` consumes values through this protocol
/// to derive its `inputs:`, `provenance:`, and `canonicalization:` arguments.
/// The protocol deliberately has **no payload requirement**: a conforming
/// type hands the gate its trust level, provenance chain, and
/// canonicalization signals, and the gate can never reach the wrapped value
/// through it. Trust and signals are closed label types; `provenance` is
/// free text bound for the audit record, so keeping payloads out of it is
/// the conformance's job — `Tainted`'s factories do (origin labels and
/// signal names only), exactly as a hand-written `provenance:` argument
/// must. That keeps the gate's payload-free evidence property (audit
/// records and diagnostics carry labels, never content) arguable by
/// construction.
///
/// `Tainted` is the conformance you normally use. Conforming your own type
/// is supported and is exactly as powerful as passing the same labels to
/// `guardAction(inputs:provenance:canonicalization:)` by hand — no more: a
/// conformance that misreports its trust, or writes content into its
/// provenance notes, is the same misconfiguration as the equivalent
/// hand-written arguments, and the same backstops apply (Principle 4;
/// runtime `Assurance`). This protocol is a compile-time guarantee about
/// what the gate *reads*, not a runtime guarantee that the labels are
/// *true*.
public protocol TaintCarrying: Sendable {
    /// The value's trust level. The gate takes the worst level across every
    /// derived value, exactly as `inputs:` does.
    var trust: TrustLevel { get }
    /// The value's provenance chain, appended into the decision's audit
    /// record.
    var provenance: [String] { get }
    /// Unicode-evasion signals observed when the value was canonicalized at
    /// ingest; empty for values that never passed a canonicalizer. Unioned
    /// across every derived value and handed to the policy.
    var canonicalizationSignals: Set<CanonicalizationSignal> { get }
}

/// `Tainted` already stores all three labels; the conformance adds nothing.
extension Tainted: TaintCarrying {}

extension Tainlock {
    /// Guard a risky action, deriving the gate's `inputs:`, `provenance:`,
    /// and `canonicalization:` arguments from the labelled values themselves.
    ///
    /// List every ``Tainted`` (or ``TaintCarrying``) value the action
    /// consumes; the gate takes the worst trust level across them, appends
    /// all of their provenance chains, and unions their canonicalization
    /// signals — the exact arguments you would otherwise assemble by hand,
    /// with the hand assembly's failure mode (dropping one value's leg from
    /// one of the three arrays) made inexpressible at this call site.
    ///
    /// ```swift
    /// try await tainlock.guardAction(
    ///     intent: "SendSummaryIntent",
    ///     capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
    ///     deriving: body, recipient, summary,
    ///     injectionSignals: shaped.injectionSignals,
    ///     summary: "Send this summary?"
    /// ) { try await mailer.send() }
    /// ```
    ///
    /// **Compile-time guarantees** (and only these): a listed value
    /// contributes all three of its labels — no leg can be dropped; a raw,
    /// unlabelled value (`String`, `Data`, …) does not compile here; and at
    /// least one value is required — an action that genuinely consumes no
    /// labelled values must say so deliberately, via the base overload's
    /// `inputs: [.trusted]`, never by an empty list that could also mean
    /// "forgot".
    ///
    /// **Runtime limits** — what the derivation does NOT do: it covers only
    /// the values you list (a consumed-but-unlisted value is invisible to
    /// the gate — the same misconfiguration class as an undeclared
    /// `Capability`, and runtime `Assurance` remains the backstop); it
    /// cannot verify a label is true (Principle 4: the developer's
    /// declarations are part of the threat model); and it derives **no
    /// injection signals**, because `Tainted` does not carry them — thread
    /// the scan's findings through `injectionSignals:` (see
    /// ``Redactor/shape(instruction:untrusted:)``), or
    /// `structuralInjectionRequiresConfirmation` has nothing to fire on.
    ///
    /// Identical gate semantics: this forwards to the frozen
    /// ``guardAction(intent:capabilities:inputs:provenance:canonicalization:injectionSignals:floor:binding:budget:egress:consent:summary:perform:)-(_,_,_,_,_,_,_,_,_,_,_,_,(DecisionToken)->Output)``
    /// and differs from the hand-written spelling in nothing but who
    /// assembles the arguments.
    ///
    /// - Parameters:
    ///   - intent: stable identifier for the action (see the base overload).
    ///   - capabilities: what the action can DO — always declared, never
    ///     derived.
    ///   - first: the first labelled value the action consumes.
    ///   - rest: every further labelled value it consumes.
    ///   - provenance: extra provenance notes appended AFTER the derived
    ///     chains (e.g. egress-finding labels). Appending can add evidence,
    ///     never remove it.
    ///   - injectionSignals: structural injection markers observed in content
    ///     this action consumes — not derivable from `Tainted`, so always
    ///     threaded explicitly.
    ///   - floor: call-site minimum disposition (stricter-only; merged via
    ///     strictest-wins).
    ///   - binding: decision→execution staleness detection for mutable state
    ///     the body reads.
    ///   - budget: the session resource ledger to charge at admission.
    ///   - egress: outbound destination/payload screen, run after the
    ///     disposition is satisfied.
    ///   - consent: risk-proportional consent wiring for the `.confirm` tier.
    ///   - summary: the human-readable sheet, from resolved values only.
    ///   - body: the actual work; runs only if the gate is satisfied.
    @discardableResult
    nonisolated(nonsending)
    public func guardAction<Output: Sendable>(
        intent: String,
        capabilities: Capability,
        deriving first: any TaintCarrying,
        _ rest: any TaintCarrying...,
        provenance: [String] = [],
        injectionSignals: Set<InjectionSignal> = [],
        floor: Disposition? = nil,
        binding: DecisionBinding? = nil,
        budget: BudgetCheck? = nil,
        egress: EgressCheck? = nil,
        consent: ConsentCheck? = nil,
        summary: @autoclosure () -> String,
        perform body: (DecisionToken) async throws -> Output
    ) async throws -> Output {
        try await guardAction(
            intent: intent,
            capabilities: capabilities,
            deriving: first,
            // Variadic re-forwarding is not expressible in Swift; the private
            // seam takes the remaining values as an array instead.
            inputsTail: rest,
            provenance: provenance,
            injectionSignals: injectionSignals,
            floor: floor,
            binding: binding,
            budget: budget,
            egress: egress,
            consent: consent,
            summary: summary(),
            perform: body
        )
    }

    /// The token-free convenience of the `deriving:` overload: identical
    /// gate, body takes no receipt. See
    /// ``guardAction(intent:capabilities:deriving:_:provenance:injectionSignals:floor:binding:budget:egress:consent:summary:perform:)``
    /// for the derivation rules, the compile-time guarantees, and the
    /// runtime limits — all of which apply unchanged here.
    @discardableResult
    nonisolated(nonsending)
    public func guardAction<Output: Sendable>(
        intent: String,
        capabilities: Capability,
        deriving first: any TaintCarrying,
        _ rest: any TaintCarrying...,
        provenance: [String] = [],
        injectionSignals: Set<InjectionSignal> = [],
        floor: Disposition? = nil,
        binding: DecisionBinding? = nil,
        budget: BudgetCheck? = nil,
        egress: EgressCheck? = nil,
        consent: ConsentCheck? = nil,
        summary: @autoclosure () -> String,
        perform body: () async throws -> Output
    ) async throws -> Output {
        try await guardAction(
            intent: intent,
            capabilities: capabilities,
            deriving: first,
            inputsTail: rest,
            provenance: provenance,
            injectionSignals: injectionSignals,
            floor: floor,
            binding: binding,
            budget: budget,
            egress: egress,
            consent: consent,
            summary: summary()
        ) { _ in try await body() }
    }

    /// The one derivation, private: both public `deriving:` overloads forward
    /// through here (Swift cannot re-forward a variadic argument to another
    /// variadic parameter, so the tail travels as an array). One
    /// implementation on purpose — the two public spellings cannot drift.
    nonisolated(nonsending)
    private func guardAction<Output: Sendable>(
        intent: String,
        capabilities: Capability,
        deriving first: any TaintCarrying,
        inputsTail rest: [any TaintCarrying],
        provenance: [String],
        injectionSignals: Set<InjectionSignal>,
        floor: Disposition?,
        binding: DecisionBinding?,
        budget: BudgetCheck?,
        egress: EgressCheck?,
        consent: ConsentCheck?,
        summary: @autoclosure () -> String,
        perform body: (DecisionToken) async throws -> Output
    ) async throws -> Output {
        let values = [first] + rest
        return try await guardAction(
            intent: intent,
            capabilities: capabilities,
            inputs: values.map(\.trust),
            provenance: values.flatMap(\.provenance) + provenance,
            canonicalization: values.reduce(into: Set<CanonicalizationSignal>()) {
                $0.formUnion($1.canonicalizationSignals)
            },
            injectionSignals: injectionSignals,
            floor: floor,
            binding: binding,
            budget: budget,
            egress: egress,
            consent: consent,
            summary: summary(),
            perform: body
        )
    }
}
