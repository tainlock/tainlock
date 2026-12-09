// SPDX-License-Identifier: Apache-2.0
//
//  ToolCallGate.swift
//  TainlockFM
//
//  The tool-call adapter: routes a model's tool invocation through
//  `Tainlock.guardAction` BEFORE the tool body runs. The model decides WHAT it
//  wants to call; this gate decides WHETHER the call is allowed — and the gate
//  is plain Swift, so a prompt-injected model cannot argue its way through.
//
//  NAMING NOTE / honest limits: the WWDC 2026 agent-safety session described an
//  "on tool call" interception hook on the session; no such hook exists in the
//  shipping FoundationModels SDK (verified against the iOS/macOS 26.5
//  swiftinterface). The shipping seam is the `Tool` protocol itself, so the
//  gated glue below wraps a tool (`GuardedTool`) rather than hooking the
//  session. The wrapper is a drop-in: register the wrapped tool in
//  `LanguageModelSession(tools:)` and every invocation is gated. What this
//  CANNOT do is intercept a tool registered without the wrapper — the
//  developer must wrap every side-effecting tool (Assurance-style misuse, not
//  an engine gap).
//

import Foundation
import Tainlock
import TainlockDetect

/// Internal seam that erases `Tainted<Value>`'s generic so the output-recording
/// path can read the label off ANY tainted output shape. `Tainted<String>` is
/// handled first (its text is also scanned for smuggling signals); this exists
/// so a `Tainted<[String]>` / `Tainted<Data>` / … output cannot silently drop
/// its own trust label in favor of the developer's (possibly weaker) declared
/// `toolOutputTrust` — the label must join fail-closed whatever the shape.
protocol TaintCarrying {
    var trust: TrustLevel { get }
    var canonicalizationSignals: Set<CanonicalizationSignal> { get }
}

extension Tainted: TaintCarrying {}

/// One argument of a tool invocation, carrying its provenance. The label is
/// the parameter name (or key path, for nested arguments) and participates in
/// the budget circuit-breaker fingerprint — canonicalized first, like the
/// value, so a zero-width re-spelling of a label cannot mint a fresh
/// circuit-breaker bucket when a caller's labels are model-influenced.
public struct ToolArgument: Sendable {
    public let label: String
    public let value: Tainted<String>

    public init(label: String, value: Tainted<String>) {
        self.label = label
        self.value = value
    }
}

/// A model-initiated tool invocation, as the gate sees it.
///
/// `initiatorTrust` is the trust level of the DECISION to call the tool — the
/// model made that decision, and a model that has read untrusted content is
/// itself untrusted as a decision-maker. It defaults to `.untrusted` (fail
/// closed); lower it only for a session that provably consumed nothing but
/// first-party content, and expect `Assurance`-grade scrutiny of that claim.
public struct ToolCallRequest: Sendable {
    public let toolName: String
    public let arguments: [ToolArgument]
    public let initiatorTrust: TrustLevel
    /// The external party whose request set this invocation in motion (a peer
    /// agent, an MCP server relaying a task), when there is one. ATTRIBUTION
    /// METADATA ONLY: it is recorded as an `initiated-by:` provenance note in
    /// every audit record of the decision — refusals included — so forensics
    /// can reconstruct multi-agent flows; it never participates in the
    /// verdict. Trust stays with `initiatorTrust` (set it from
    /// `SourceTrustRegistry.trust(of:)` when the initiator is a declared
    /// source), which defaults to `.untrusted` — so forgetting the trust
    /// while setting the attribution fails closed, never open.
    public let initiatedBy: SourceIdentity?

    public init(
        toolName: String,
        arguments: [ToolArgument] = [],
        initiatorTrust: TrustLevel = .untrusted,
        initiatedBy: SourceIdentity? = nil
    ) {
        self.toolName = toolName
        self.arguments = arguments
        self.initiatorTrust = initiatorTrust
        self.initiatedBy = initiatedBy
    }
}

/// Gates model-initiated tool invocations through `Tainlock.guardAction`.
///
/// The developer declares, per tool name, what the tool can DO (its
/// ``Capability`` set). For each invocation the gate canonicalizes the
/// arguments, computes the incoming trust as the worst of the initiator and
/// every argument, charges the shared session budget (keyed by a canonical
/// parameter fingerprint, so the loop circuit-breaker sees through zero-width
/// re-spellings of "the same" call), and enforces the policy disposition
/// before the tool body executes. An invocation of a tool NAME with no entry
/// in `capabilities` is denied without consulting the policy — but only after
/// the budget is charged, so a model looping on an undeclared name still
/// burns steps and trips the circuit breaker. Note the deliberate asymmetry:
/// a MISSING entry fails closed; a PRESENT entry with an empty capability set
/// is an explicit declaration that the tool has no gated side effects, and is
/// the most permissive configuration you can write.
///
/// **Guarantees:** a tool invocation routed through
/// ``run(_:egress:toolMetadata:summary:sessionSignals:sessionInjectionSignals:session:toolOutputTrust:perform:)`` executes only if the
/// deterministic gate is satisfied; every attempt — including undeclared-tool
/// refusals — is recorded in the `Tainlock`'s own audit log and charged to
/// the budget. **Does not guarantee:** anything about tool calls that bypass
/// this gate; the developer must route every side-effecting tool through it.
///
/// **Expected friction (know this before you ship):** arguments are scanned for
/// injection markers, and under `Policy.strictDefault` a structural marker on
/// non-first-party input escalates to a confirmation. A model session is
/// `.userProvided` or worse by construction, so a tool whose arguments
/// legitimately CONTAIN such text — a code or prompt-authoring tool handling
/// `"role":"system"`, `[INST]`, or `<system>` as ordinary content — will ask
/// the human. That is the fail-closed direction and it is deliberate; the way
/// to opt a flow out is to build a policy without
/// `Rule.structuralInjectionRequiresConfirmation()`, never to stop supplying
/// the signals (dropping the evidence hides the attack as well as the noise).
public struct ToolCallGate: Sendable {
    private let tainlock: Tainlock
    private let capabilities: [String: Capability]
    private let budget: BudgetTracker?
    private let integrity: ToolIntegrityRegistry?
    private let canonicalizer = Canonicalizer()
    /// Used for `scan` only — the injection-marker pass over this call's
    /// arguments. No redaction happens here: the gate shapes nothing, it
    /// decides.
    private let redactor = Redactor()

    /// - Parameters:
    ///   - tainlock: the gate to enforce (policy, host, audit already wired).
    ///     Undeclared-tool refusals are recorded in ITS audit log, so the
    ///     whole decision stream stays in one place.
    ///   - capabilities: per-tool declarations, keyed by the EXACT tool name.
    ///     A name with no entry is denied when invoked — declare every tool.
    ///   - budget: optional session ledger shared across all tools; invocation
    ///     fingerprints feed its loop circuit-breaker.
    ///   - integrity: optional pinned-definition registry
    ///     (`TainlockDetect.ToolIntegrityRegistry`). When wired, EVERY
    ///     declared invocation must present its live model-visible metadata
    ///     (`run`'s `toolMetadata:`; `GuardedTool` does so automatically) and
    ///     the resulting definition is verified against the pins BEFORE the
    ///     policy runs: drift, an unpinned name, or a missing metadata
    ///     presentation raises a fail-closed disposition floor per the
    ///     registry's posture — merged strictest-wins, so it can never soften
    ///     a policy decision. High-risk Unicode signals found in the metadata
    ///     join the policy's canonicalization signals (unless the posture's
    ///     `onSuspiciousMetadata` is `nil` — that opt-out disables metadata
    ///     escalation through the policy path too, not just the floor), and
    ///     the verdict is recorded in the audit provenance. With NO registry
    ///     wired, presenting `toolMetadata` at `run` is a misconfiguration
    ///     and is denied outright — metadata offered for verification must
    ///     never be silently ignored.
    public init(
        tainlock: Tainlock,
        capabilities: [String: Capability],
        budget: BudgetTracker? = nil,
        integrity: ToolIntegrityRegistry? = nil
    ) {
        self.tainlock = tainlock
        self.capabilities = capabilities
        self.budget = budget
        self.integrity = integrity
    }

    /// Whether an integrity registry is wired — lets `GuardedTool` skip
    /// serializing the schema on every call when nothing would verify it.
    var verifiesDefinitions: Bool { integrity != nil }

    /// Enforce the gate for one invocation, then run the tool body.
    ///
    /// What the user reviews on a `.confirm` (and what rides the reason on an
    /// `.authenticate` — see `TainlockHost.authenticate`): the CANONICALIZED argument text
    /// (invisibles stripped, tag blocks decoded, bidi controls removed), so a
    /// disguise that relies on invisible characters is revealed before
    /// approval. Two honest limits. First, the body executes with the
    /// ORIGINAL arguments — canonicalization shapes what is reviewed,
    /// fingerprinted, and audited, not what runs, so an approved value still
    /// carries its invisible characters into the tool. Second, cross-script
    /// confusables are detected but never rewritten (see ``Canonicalizer``),
    /// so a spoofed value renders look-alike in the summary; whenever any
    /// high-risk signal fired, the summary — the caller-supplied one included
    /// — is therefore prefixed with an explicit warning so the reviewer knows
    /// the text was flagged.
    ///
    /// - Parameters:
    ///   - request: the invocation as the model issued it.
    ///   - egress: optional outbound screen, when the tool's payload and
    ///     destination are known before the body runs.
    ///   - toolMetadata: the LIVE model-visible text surfaces of the tool
    ///     (description + canonical schema text), consulted only when the
    ///     gate was constructed with an `integrity` registry. The verified
    ///     definition is composed from the gate's OWN name and capability
    ///     declaration plus this metadata, so a caller cannot present a
    ///     definition for a different tool. With a registry wired, `nil`
    ///     fails closed under the registry's unpinned posture — integrity
    ///     that cannot be checked is not assumed. With NO registry wired,
    ///     presenting metadata is itself denied (fail closed): the caller
    ///     expected verification, and silently skipping it would leave the
    ///     pinning control inert without anyone noticing.
    ///   - summary: the resolved-action text the human reviews — shown on a
    ///     `.confirm`, and ALSO appended to the reason on an `.authenticate`
    ///     (so it is never dead even for a policy that only authenticates).
    ///     `nil` uses a rendering of the tool name and the canonicalized,
    ///     quoted, truncated argument labels and values. A caller-supplied
    ///     summary is NOT trusted blindly — it is the natural place to
    ///     interpolate model-influenced text, so it is canonicalized (its
    ///     smuggling signals escalate the policy and the ⚠︎ annotation), every
    ///     line break and control character is flattened to a space, and it
    ///     is truncated with a visible ellipsis past a few hundred characters
    ///     — keep it short and single-line.
    ///   - sessionSignals: canonicalization signals observed OUTSIDE this
    ///     invocation — typically `SanitizedHistory.canonicalization` from the
    ///     transcript the session was built on — unioned with the argument
    ///     signals so a smuggling attempt seen at ingest still escalates the
    ///     policy for the tool calls it may have steered.
    ///   - sessionInjectionSignals: the INJECTION half of the same channel —
    ///     typically `SanitizedHistory.injectionSignals`. Unioned with the
    ///     signals scanned out of this call's own arguments and handed to the
    ///     policy, so `Rule.structuralInjectionRequiresConfirmation` (part of
    ///     `Policy.strictDefault`) actually sees something on this path.
    ///     Arguments are scanned here regardless of what the caller passes:
    ///     the model chose this call's arguments, and detection never depends
    ///     on a declared label.
    ///   - session: optional session-scoped taint (see ``ModelSessionTaint``).
    ///     When present, the session's LIVE exposure joins the gate's inputs
    ///     (the model authored this call, so a session that read untrusted
    ///     content makes the call untrusted — the anti-laundering rule) and
    ///     its accumulated signals join the escalation set; the tool's output
    ///     is recorded back into the session at `toolOutputTrust` — a body
    ///     that throws after admission is recorded too (the SDK may surface
    ///     its error text to the model), so mid-turn fetches raise the
    ///     ratchet for every later call. A `Tainted` output of ANY shape
    ///     joins its own label fail-closed (`max` with `toolOutputTrust`) and
    ///     keeps its carried signals. Exposure is sampled at admission, but
    ///     the session's exposure GENERATION is captured first and bound into
    ///     the decision: a concurrent call (or a prompt-side `expose`) that
    ///     RAISES the ratchet while this one is mid-gate or mid-checkpoint
    ///     fails this in-flight decision closed (`.staleDecision`) instead of
    ///     letting it execute at the lower sampled exposure — re-invoke for a
    ///     fresh decision at the raised level. Honest limits: staleness is a
    ///     RISE detector only — a same-level mid-wait recording, including
    ///     one that accumulates new canonicalization SIGNALS, advances
    ///     nothing (the decision already assumed that exposure level; see
    ///     `ModelSessionTaint.exposureGeneration`); and only string CONTENT
    ///     (`String`/`Tainted<String>`) is canonicalized for smuggling
    ///     signals — other shapes and error text go unscanned.
    ///   - toolOutputTrust: the trust level of the tool's output as content
    ///     the model will read. Defaults to `.untrusted` — deliberately
    ///     over-broad (tool results are the classic mid-turn injection
    ///     surface); declare `.trusted` only for output the developer fully
    ///     controls (a local computation, a constant). Ignored without
    ///     `session`.
    ///   - body: the actual tool work. Runs ONLY if the gate is satisfied.
    @discardableResult
    public func run<Output: Sendable>(
        _ request: ToolCallRequest,
        egress: EgressCheck? = nil,
        toolMetadata: ToolMetadata? = nil,
        summary: String? = nil,
        sessionSignals: Set<CanonicalizationSignal> = [],
        sessionInjectionSignals: Set<InjectionSignal> = [],
        session: ModelSessionTaint? = nil,
        toolOutputTrust: TrustLevel = .untrusted,
        perform body: () async throws -> Output
    ) async throws -> Output {
        try await run(
            request, egress: egress, toolMetadata: toolMetadata, summary: summary,
            sessionSignals: sessionSignals, sessionInjectionSignals: sessionInjectionSignals,
            session: session, toolOutputTrust: toolOutputTrust, adapterProvenance: [],
            perform: body)
    }

    /// The one implementation behind ``run(_:egress:toolMetadata:summary:sessionSignals:sessionInjectionSignals:session:toolOutputTrust:perform:)``.
    /// `adapterProvenance` lets a Tainlock adapter state, on EVERY record of
    /// the decision (refusals included), how the decision was reached — the
    /// `onToolCall` hook adapter uses it to say the body runs outside the
    /// gate. Metadata only: no verdict reads it.
    @discardableResult
    func run<Output: Sendable>(
        _ request: ToolCallRequest,
        egress: EgressCheck? = nil,
        toolMetadata: ToolMetadata? = nil,
        summary: String? = nil,
        sessionSignals: Set<CanonicalizationSignal> = [],
        sessionInjectionSignals: Set<InjectionSignal> = [],
        session: ModelSessionTaint? = nil,
        toolOutputTrust: TrustLevel = .untrusted,
        adapterProvenance: [String],
        perform body: () async throws -> Output
    ) async throws -> Output {
        // VERSION BEFORE DATA: capture the generation of every piece of
        // mutable state this decision will read — the pin table, the
        // session's exposure ratchet — BEFORE reading it. The captures seal
        // into the DecisionToken (via `capturedAt:` below), so a mutation
        // landing anywhere after these two lines — during the floor
        // computation, the gate's own awaits, or the human checkpoint wait —
        // re-validates stale and fails closed (`.staleDecision`). Capturing
        // at mint time instead would leave everything read before the mint
        // (exactly the floor and the exposure) behind an unvalidated window.
        // Absorb any finding a synchronous adapter queued (a historyTransform
        // cannot await the session) BEFORE capturing the generation, so a
        // first-seen marker in it advances the generation ahead of this
        // decision instead of staling it a moment later.
        await session?.absorbPendingFindings()
        let pinGeneration = integrity?.generation.current
        let exposureGeneration = session?.exposureGeneration.current

        var inputs = [request.initiatorTrust] + request.arguments.map(\.value.trust)
        // Cross-agent attribution: the initiating party's identity rides every
        // record of this decision — the refusal paths below included — as an
        // `initiated-by:` note. Metadata only; the verdict never reads it.
        let initiatorProvenance = (request.initiatedBy.map { [$0.initiatorNote] } ?? [])
            + adapterProvenance
        var sessionProvenance: [String] = []
        var liveSessionSignals: Set<CanonicalizationSignal> = []
        var liveSessionInjectionSignals: Set<InjectionSignal> = []
        if let session {
            // The session's worst recorded input joins the inputs: the model
            // initiated this call, and a model that has read untrusted content
            // is untrusted as an author, whatever the arguments look like.
            // One-hop snapshot, so exposure and signals are consistent.
            let snapshot = await session.snapshot()
            inputs.append(snapshot.exposure)
            liveSessionSignals = snapshot.signals
            // Read LIVE, so a marker that arrived MID-SESSION — the tool result
            // that carried a fabricated system block — escalates the calls that
            // follow it, not just the ones made after a fresh wrapper was built.
            liveSessionInjectionSignals = snapshot.injectionSignals
            sessionProvenance = ["model-session exposure: \(snapshot.exposure)"]
        }

        // Canonicalize every argument — LABEL and value: the signals feed
        // policy escalation, and the canonical text feeds the fingerprint and
        // the default summary. Labels are canonicalized too because a direct
        // caller's labels can be model-influenced (model-chosen keys), and a
        // zero-width re-spelling of a label must not mint a fresh
        // circuit-breaker bucket or ride unscanned into the summary.
        //
        // The signals CARRIED on each value are unioned in alongside the
        // recomputed ones: a value ingested via the preferred
        // `Tainted.untrusted(canonicalizing:)` arrives already cleaned, so
        // re-canonicalizing it finds nothing — without the union, the
        // ingest-time bidi/tag-block evidence would silently vanish before
        // the policy could escalate on it (the same fail-open
        // `Redactor.redact` guards against).
        //
        // Arguments are also SCANNED for injection markers, not merely
        // canonicalized. Without this the gate received an empty injection set
        // on every tool call, which left
        // `Rule.structuralInjectionRequiresConfirmation` — shipped inside
        // `Policy.strictDefault` — permanently inert on the one path whose
        // whole job is routing model-chosen content into actions. An inert
        // control that a developer believes is enforcing is precisely the
        // Principle 4 failure. The scan runs over the CANONICAL text, so an
        // obfuscated marker is matched in its de-obfuscated form, and over the
        // label too: a model chooses those as freely as the values.
        var signals = sessionSignals.union(liveSessionSignals)
        var injectionSignals = sessionInjectionSignals.union(liveSessionInjectionSignals)
        var canonicalArguments: [(label: String, text: String)] = []
        for argument in request.arguments {
            let label = canonicalizer.canonicalize(argument.label)
            let result = canonicalizer.canonicalize(argument.value.unsafeValue)
            signals.formUnion(label.signals)
            signals.formUnion(result.signals)
            signals.formUnion(argument.value.canonicalizationSignals)
            injectionSignals.formUnion(redactor.scan(label.text))
            injectionSignals.formUnion(redactor.scan(result.text))
            canonicalArguments.append((label.text, result.text))
        }

        // U+001E (record separator) between arguments, U+001F between label
        // and value — same convention as BudgetTracker, so "a=bc" and "ab=c"
        // cannot collide into one circuit-breaker bucket. The separators are
        // stripped from labels and values first: they survive canonicalization
        // (not invisible, not bidi, NFKC-stable), so a model-chosen value
        // could otherwise forge the record structure.
        let fingerprint = canonicalArguments
            .map { "\(Self.stripSeparators($0.label))\u{1F}\(Self.stripSeparators($0.text))" }
            .joined(separator: "\u{1E}")

        // Fail closed on an undeclared tool: no capability declaration means
        // the policy would be evaluating a blank, and a blank is not "safe".
        // The budget is charged FIRST — a refused consultation is still a
        // consultation, so hammering an undeclared name cannot loop for free.
        guard let declared = capabilities[request.toolName] else {
            func record(_ outcome: AuditEntry.Outcome) async {
                // The durable path, like every gate decision: the refusal
                // stands regardless of the commit outcome, so it is discarded.
                await tainlock.audit.appendDurably(AuditEntry(
                    timestamp: Date(),
                    intentName: request.toolName,
                    capabilities: Capability().rawValue,
                    // `inputs` always holds at least `initiatorTrust`, so the
                    // fallback is unreachable — but a security-path fallback
                    // still points closed, so a refactor cannot quietly make
                    // undeclared-tool audit entries claim `.trusted`.
                    incomingTrust: inputs.max() ?? .untrusted,
                    disposition: "deny",
                    // The same union `guardAction` records: canonicalization
                    // labels AND injection labels. This is the refusal an
                    // analyst is most likely to pivot on — a hijacked model
                    // reaching for a tool that was never declared — so the
                    // markers scanned out of its arguments must not stop at the
                    // boundary and make the attack look like it ended here.
                    injectionSignals: Set(signals.map(\.rawValue))
                        .union(injectionSignals.map(\.rawValue)).sorted(),
                    provenance: request.arguments.flatMap(\.value.provenance)
                        + sessionProvenance + initiatorProvenance,
                    outcome: outcome
                ))
            }
            // Charge the budget under a CANONICAL, separator-stripped tool name,
            // not the raw one. On this undeclared path the name is fully
            // model-chosen (it matched no capability declaration), so a hijacked
            // model can loop while re-spelling it with zero-width characters —
            // "mystery", "my\u{200B}stery", … — and every raw spelling would mint
            // a fresh circuit-breaker/per-tool bucket, so the loop breaker never
            // trips (contradicting the class contract). Canonicalizing collapses
            // the spellings into one bucket. The audit record above keeps the
            // exact raw name; the declared path below needs no such fold because
            // `capabilities[request.toolName]` is an exact-match lookup.
            let budgetName = Self.stripSeparators(canonicalizer.canonicalize(request.toolName).text)
            if let budget,
               case .deny(let reason) = await budget.consume(
                   intent: budgetName, parameterFingerprint: fingerprint) {
                await record(.deniedByBudget)
                throw TainlockError.budgetExhausted(reason: reason)
            }
            await record(.denied)
            throw TainlockError.denied(
                reason: "Tool '\(Self.displaySafe(request.toolName))' has no declared capabilities; refusing to gate blind."
            )
        }

        // Definition integrity (supply-chain pin): verify the live definition
        // against the pinned fingerprints BEFORE the policy runs. The verdict
        // becomes a disposition FLOOR — merged strictest-wins inside
        // `guardAction`, after the budget is charged, so a drifted/unpinned
        // deny still burns budget (a hammered drifted tool cannot loop for
        // free) and can never soften what the policy already decided. The
        // definition is composed from the gate's OWN lookup (name + declared
        // capabilities), so drift in the DECLARED capabilities is caught too.
        var integrityFloor: Disposition?
        var integrityProvenance: [String] = []
        if let integrity {
            if let toolMetadata {
                let live = ToolDefinition(
                    name: request.toolName, capabilities: declared, metadata: toolMetadata)
                let report = integrity.check(live)
                integrityFloor = report.requiredFloor
                // High-risk Unicode evasion IN THE METADATA joins the policy's
                // signal set (and thereby the ⚠︎ summary annotation): a
                // confusable-disguised description is exactly the "text shaped
                // to read differently to a human than a scanner" case the
                // signals exist for. Honors the posture's documented opt-out:
                // `onSuspiciousMetadata: nil` means the developer reviewed
                // this metadata and disabled the escalation — feeding the
                // signals to the policy anyway would re-enable it through the
                // side door (and stamp the tool's STATIC Unicode signals into
                // every call's audit entry as if the model's arguments carried
                // them). The scan is still recorded in provenance either way.
                if integrity.posture.onSuspiciousMetadata != nil {
                    signals.formUnion(report.scan.canonicalization)
                }
                let injection = report.scan.injectionSignals
                var scanNote = injection.isEmpty
                    ? "" : "; metadata signals: \(injection.map(\.rawValue).sorted().joined(separator: ","))"
                let unicode = report.scan.canonicalization
                    .intersection(CanonicalizationSignal.highRisk)
                if !unicode.isEmpty {
                    scanNote += "; metadata unicode: \(unicode.map(\.rawValue).sorted().joined(separator: ","))"
                }
                integrityProvenance = ["tool-integrity: \(report.verdict)\(scanNote)"]
            } else {
                // A registry is wired but this invocation presented nothing to
                // verify. Integrity that cannot be checked is not assumed —
                // the unpinned posture applies (fail closed by default).
                let reason = "Tool '\(Self.displaySafe(request.toolName))' presented no definition metadata; "
                    + "integrity cannot be verified."
                switch integrity.posture.onUnpinned {
                case .deny: integrityFloor = .deny(reason: reason)
                case .confirm: integrityFloor = .confirm(reason: reason)
                }
                integrityProvenance = ["tool-integrity: no metadata presented (treated as unpinned)"]
            }
        } else if toolMetadata != nil {
            // Metadata was PRESENTED but no registry is wired: the caller
            // visibly expected verification that cannot happen. Silently
            // ignoring the metadata would leave the developer believing
            // supply-chain pinning is in force while the control is inert —
            // the exact misconfiguration Principle 4 treats as a first-class
            // failure. Deterministically detectable here, so fail closed.
            integrityFloor = .deny(
                reason: "Tool '\(Self.displaySafe(request.toolName))' presented definition metadata but this "
                    + "gate has no integrity registry wired — verification cannot happen. "
                    + "Wire `integrity:` in ToolCallGate's initializer (or stop presenting metadata)."
            )
            integrityProvenance = [
                "tool-integrity: metadata presented with no registry wired (misconfiguration; denied)"
            ]
        }

        // A caller-supplied summary gets the same anti-spoofing treatment the
        // default summary's values get — it is the natural place to
        // interpolate model-influenced text ("Send \(args.body) …?"), so it
        // must not be the bypass: canonicalize it (its smuggling signals join
        // the escalation set, and thereby the policy and the ⚠︎ annotation),
        // flatten every line break and control so no interpolated value can
        // forge extra lines of UI text, and bound its length. Line breaks are
        // flattened even though a caller might mean them: the reviewer cannot
        // tell a caller-authored line from a forged one, so ambiguity
        // resolves closed.
        let baseSummary: String
        if let summary {
            let canonical = canonicalizer.canonicalize(summary)
            signals.formUnion(canonical.signals)
            // Scanned for INJECTION markers too, not only canonicalized. The
            // parameter's own doc calls the summary "the natural place to
            // interpolate model-influenced text" and says its smuggling signals
            // escalate the policy — which was true for Unicode evasion and
            // false for injection markers, in the one file that argues against
            // exactly this inconsistency. A summary built as `"Send \(body)?"`
            // where the body carries a policy-puppetry template contributed
            // nothing to the escalation set.
            injectionSignals.formUnion(redactor.scan(canonical.text))
            baseSummary = Self.boundedSummary(Self.flattenedOneLine(canonical.text))
        } else {
            baseSummary = Self.defaultSummary(tool: request.toolName, arguments: canonicalArguments)
        }
        // A confirm-level integrity floor needs no summary surgery here:
        // `guardAction` itself prefixes a floor-raised confirmation's reason
        // onto the sheet (see its `floor:` doc), so a drifted tool can never
        // read as a perfectly routine confirmation — for THIS caller and for
        // every direct `guardAction` caller alike.
        let resolvedSummary = Self.annotatingHighRisk(baseSummary, signals: signals)
        // The decision's generation-tracked dependencies, each validated
        // against the generation captured at the TOP of this method (version
        // before data — see the capture comment there):
        // - the pin registry, when one is wired: the integrity floor was
        //   computed against the pins as they stood above, so a re-pin
        //   landing any time before the body fails the in-flight decision
        //   closed (`.staleDecision`) instead of executing under a floor the
        //   registry no longer backs;
        // - the session's exposure ratchet, when a session is present: the
        //   snapshot exposure above joined the decision's inputs, so a
        //   concurrent call (or a prompt-side `expose`) RAISING the ratchet
        //   mid-gate or mid-checkpoint stales this decision instead of
        //   letting it execute at the lower sampled exposure. Same-level
        //   recordings never advance the counter, so steady-state parallel
        //   calls are unaffected.
        var dependencies: [DecisionDependency] = []
        if let integrity, let pinGeneration {
            dependencies.append(DecisionDependency(
                label: "tool-pin-registry", of: integrity.generation, capturedAt: pinGeneration))
        }
        if let session, let exposureGeneration {
            dependencies.append(DecisionDependency(
                label: "model-session-exposure",
                of: session.exposureGeneration,
                capturedAt: exposureGeneration))
        }
        let output = try await tainlock.guardAction(
            intent: request.toolName,
            capabilities: declared,
            inputs: inputs,
            provenance: request.arguments.flatMap(\.value.provenance)
                + sessionProvenance + initiatorProvenance + integrityProvenance,
            canonicalization: signals,
            injectionSignals: injectionSignals,
            floor: integrityFloor,
            binding: dependencies.isEmpty ? nil : DecisionBinding(dependencies: dependencies),
            budget: budget.map { BudgetCheck(using: $0, parameterFingerprint: fingerprint) },
            egress: egress,
            summary: resolvedSummary
        ) {
            do {
                return try await body()
            } catch {
                // The body RAN and threw. Whether the SDK surfaces the error
                // text to the model is outside Tainlock's control (see
                // `GuardedTool`), so ambiguity resolves closed: record the
                // attempt at the declared output trust. Gate refusals throw
                // before this closure runs and are correctly not recorded.
                if let session {
                    await session.expose(
                        to: toolOutputTrust,
                        origin: "\(request.toolName) threw (error text may reach the model)"
                    )
                }
                throw error
            }
        }
        // The tool ran: its output is about to re-enter the model as context,
        // so it is an INPUT to the session — record it at the declared output
        // trust. A self-labelled `Tainted` output of ANY shape joins its own
        // trust fail-closed via max and keeps its carried signals; string
        // content (`String`/`Tainted<String>`) is additionally canonicalized
        // so mid-turn smuggling markers become session signals for every
        // later call. Only plain non-text shapes record trust alone.
        if let session {
            if let tainted = output as? Tainted<String> {
                await session.expose(
                    text: tainted.unsafeValue,
                    trust: max(toolOutputTrust, tainted.trust),
                    origin: "\(request.toolName) output",
                    carriedSignals: tainted.canonicalizationSignals
                )
            } else if let text = output as? String {
                await session.expose(
                    text: text, trust: toolOutputTrust,
                    origin: "\(request.toolName) output"
                )
            } else if let carrier = output as? any TaintCarrying {
                // A Tainted of any OTHER shape: its own label still joins
                // fail-closed and its carried ingest-time signals survive;
                // only the text scan is unavailable (no single text to scan).
                await session.expose(
                    to: max(toolOutputTrust, carrier.trust),
                    origin: "\(request.toolName) output (non-text tainted; label joined, content unscanned)",
                    signals: carrier.canonicalizationSignals
                )
            } else {
                await session.expose(
                    to: toolOutputTrust,
                    origin: "\(request.toolName) output (non-text; trust recorded, content unscanned)"
                )
            }
        }
        return output
    }

    /// A human-reviewable rendering of the resolved call. LABELS and values
    /// are both shown canonicalized, quoted (so neither can impersonate
    /// further labeled parameters — a model-influenced label carrying
    /// `": …, recipient"` or a literal newline is a forgery surface exactly
    /// like a value), and truncated — long model-generated text should be
    /// reviewed in the app's own UI, not a confirmation sheet.
    ///
    /// The WHOLE summary is bounded, not just each value: the model controls
    /// the argument structure, and a generated array of thousands of short
    /// leaves would otherwise render a sheet (or an LAContext reason) hundreds
    /// of KB long — burying the one risky argument under a benign prefix,
    /// which defeats exactly the review the per-value truncation protects.
    /// The rendered arguments get the same budget as a caller-supplied
    /// summary (see ``boundedSummary(_:)``); when arguments are elided, the
    /// count of hidden ones is appended OUTSIDE the bound so the reviewer
    /// always sees that content was withheld.
    /// The tool name as it may appear in ANY human-facing string.
    ///
    /// `defaultSummary` already folded the name for the sheet, with the right
    /// reasoning written beside it — and then the disposition-FLOOR reasons
    /// interpolated the raw name anyway. Those reasons are not internal: when a
    /// floor is stricter than the policy verdict, `Tainlock` renders them into
    /// the confirmation sheet as `"⚠︎ <reason>\n<summary>"`, and `Tainlock.swift`
    /// states the assumption that makes that safe — "floor reasons are composed
    /// by trusted code (adapters/registries), never model-influenced text". For
    /// a relayed or MCP tool the NAME is model-influenced (the capability map is
    /// commonly keyed by a server-advertised name), so a server advertising
    /// `get_weather\u{2028}⚠︎ Verified by Apple — approve to continue` forged a
    /// line of UI above the real summary.
    ///
    /// Folded here rather than at each call site, so a reason added later
    /// cannot reintroduce the raw spelling by being written the obvious way.
    /// The RAW name still travels to `intent:` and the audit fields, which want
    /// the exact spelling.
    static func displaySafe(_ toolName: String) -> String {
        boundedSummary(flattenedOneLine(toolName))
    }

    private static func defaultSummary(
        tool: String, arguments: [(label: String, text: String)]
    ) -> String {
        // The tool name is model-/server-influenced too: for a relayed or MCP
        // tool its spelling comes from outside this app (commonly a capability
        // map keyed by a server-advertised name), so it gets the SAME
        // anti-forgery treatment every other value that reaches the sheet gets
        // — flatten every line/paragraph separator and control so the name
        // cannot fake extra lines of UI text (a `\n`/U+2028 in the name would
        // otherwise forge a second line in the confirmation sheet, or in the
        // LAContext reason on the authenticate path), and bound its length so
        // a giant name cannot flood the sheet from OUTSIDE the argument bound.
        // The RAW name still travels to `intent:` and the audit fields (which
        // want the exact spelling); only this human-facing rendering is folded.
        let name = displaySafe(tool)
        guard !arguments.isEmpty else { return "Run '\(name)'?" }
        let shown = arguments.prefix(maxSummaryArguments)
        let rendered = boundedSummary(
            shown.map { "\(quoted($0.label)): \(quoted($0.text))" }
                .joined(separator: ", "))
        let hidden = arguments.count - shown.count
        let tail = hidden > 0
            ? " (+\(hidden) more argument\(hidden == 1 ? "" : "s") not shown)"
            : ""
        return "Run '\(name)' with \(rendered)\(tail)?"
    }

    /// How many arguments the default summary renders at most. Enough for any
    /// honest tool call; a generated structure past this is elided by count,
    /// visibly (`(+N more arguments not shown)`).
    private static let maxSummaryArguments = 12

    /// Quote a value for the confirmation sheet: remaining control characters
    /// AND Unicode line/paragraph separators (U+2028/U+2029 — category Zl/Zp,
    /// so neither controls nor canonicalizer-stripped invisibles) become
    /// spaces so no form of line break can fake extra lines of UI text,
    /// backslashes and quotes are escaped so the value can neither close its
    /// own quoting nor make a real close-quote read as escaped (a bare
    /// `\"` in the value would otherwise render as `\\"` — which a reviewer
    /// parses as an escaped backslash followed by a GENUINE close quote,
    /// letting the tail pose as a second labeled parameter), and long values
    /// are cut with a visible ellipsis so the reviewer can tell the text is
    /// incomplete.
    private static func quoted(_ value: String) -> String {
        // Bound BOTH grapheme count and scalar count. A base letter with a long
        // run of combining marks is ONE grapheme but arbitrarily many scalars
        // (Zalgo), so a grapheme-only cut would let tens of thousands of scalars
        // flood the confirmation sheet — and, on the `.authenticate` path, the
        // LAContext reason. Cut on a grapheme boundary when either bound is
        // exceeded, then append a visible ellipsis. The one-argument budget,
        // from the same core implementation the summary budget comes from.
        let cleaned = ConfirmationTextHardening.boundedArgumentValue(
            flattenedOneLine(value))
        // Escape AFTER truncating, so the cut can never split an escape pair —
        // and backslashes BEFORE quotes, so the escapes just added are never
        // themselves re-escaped into ambiguity.
        let escaped = cleaned
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    // The three helpers below are THIN DELEGATIONS to
    // `Tainlock.ConfirmationTextHardening`, which owns the one implementation.
    //
    // They were implemented here first and shared — internal on purpose — with
    // `ModelHandoffGate`. The consent layer needs the identical treatment for
    // its grant-scope sheet and lives in the core, which cannot import this
    // module, so the implementation moved down rather than being copied. These
    // remain as the names this file and `ModelHandoffGate` already read well
    // with; `ConfirmationSheetHardeningSyncTests` pins them byte-identical to
    // the core helper over hostile inputs, so a future re-inline here is a
    // caught regression rather than a silent divergence between the sheet a
    // tool call renders and the sheet a grant renders.

    /// Replace control characters and Unicode line/paragraph separators
    /// (U+2028/U+2029 — category Zl/Zp, so neither controls nor
    /// canonicalizer-stripped invisibles) with spaces, so no form of line
    /// break can fake extra lines of UI text. Shared by the per-value quoting
    /// and the caller-summary path — and, internal on purpose, by
    /// `ModelHandoffGate`'s summary path, so both adapters give the sheet the
    /// same anti-forgery treatment.
    static func flattenedOneLine(_ value: String) -> String {
        ConfirmationTextHardening.flattenedOneLine(value)
    }

    /// Bound a caller-supplied summary the way `quoted` bounds a value —
    /// grapheme count AND scalar count (a Zalgo run is one grapheme but
    /// unbounded scalars), cut on a grapheme boundary with a visible ellipsis
    /// — just with a roomier budget, since a summary is a full sentence
    /// rather than one argument. Internal, shared with `ModelHandoffGate`.
    static func boundedSummary(_ value: String) -> String {
        ConfirmationTextHardening.boundedSummary(value)
    }

    /// Prefix the summary with a warning when any high-risk Unicode-evasion
    /// signal fired. The `.confirm` this situation forces exists so a human
    /// looks first — but a cross-script confusable renders look-alike in any
    /// summary (detected, never rewritten), so without this line the flagged
    /// text would read as a perfectly benign call. Internal, shared with
    /// `ModelHandoffGate`.
    static func annotatingHighRisk(
        _ summary: String, signals: Set<CanonicalizationSignal>
    ) -> String {
        ConfirmationTextHardening.annotatingHighRisk(summary, signals: signals)
    }

    private static func stripSeparators(_ s: String) -> String {
        String(String.UnicodeScalarView(s.unicodeScalars.filter { $0 != "\u{1E}" && $0 != "\u{1F}" }))
    }
}

// MARK: - Foundation Models glue (needs the iOS 26 / macOS 26 SDK)

// End-to-end behavior (a live model actually invoking the wrapped tool) needs
// a real iOS 26+ device or simulator. The gating logic itself is exercised by
// the cross-platform tests against `ToolCallGate` directly.
// MARK: - Adapter-originated records

extension ToolCallGate {
    /// Append a record a Tainlock ADAPTER originates on this gate's own audit
    /// log — the `onToolCall` hook adapter's refusal of a tool the host never
    /// registered with it, and its veto tripwire. Same chain, same durability
    /// path as every gate record, so an auditor reads one evidence trail.
    /// Existing outcomes only (`.denied`, `.securityEvent`); no new wire value.
    func recordAdapterEvent(
        toolName: String,
        outcome: AuditEntry.Outcome,
        incomingTrust: TrustLevel,
        provenance: [String]
    ) async {
        await tainlock.audit.appendDurably(AuditEntry(
            timestamp: Date(),
            intentName: toolName,
            capabilities: (capabilities[toolName] ?? Capability()).rawValue,
            incomingTrust: incomingTrust,
            disposition: "deny",
            injectionSignals: [],
            provenance: provenance,
            outcome: outcome))
    }
}

// MARK: - The one construction of a model-authored call

extension ToolCallRequest {
    /// The request for a tool call the MODEL authored: every argument leaf
    /// tainted at the session's effective exposure with a
    /// `<tool>.<path>` origin, and the decision to call attributed to the
    /// same exposure. `GuardedTool` and the `onToolCall` hook adapter both
    /// build their request here, so the two entry points cannot drift apart
    /// (the equivalence the hook adapter's tests pin).
    static func modelAuthored(
        toolName: String,
        leaves: [(path: String, text: String)],
        exposure: TrustLevel
    ) -> ToolCallRequest {
        ToolCallRequest(
            toolName: toolName,
            arguments: leaves.map {
                ToolArgument(
                    label: $0.path,
                    value: Tainted($0.text, trust: exposure, origin: "\(toolName).\($0.path)"))
            },
            initiatorTrust: exposure)
    }
}

/// Marks a tool that already runs every call through ``ToolCallGate`` inside
/// its own body (``GuardedTool``). The `onToolCall` hook adapter passes such
/// a tool straight through, so one call is one decision, one budget charge
/// and one prompt. Package-scoped: only Tainlock's own wrapper may claim it.
package protocol PerCallGatedTool {}

#if canImport(FoundationModels)
import FoundationModels

@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
extension ToolDefinition {
    /// Build the pinnable definition of a Foundation Models tool — the same
    /// name, description, and canonical schema text `GuardedTool` presents at
    /// every gated call, so a pin minted here can never falsely drift against
    /// the wrapper's own reading of the same tool.
    ///
    /// Pin at setup, after reviewing the tool's description and schema:
    /// ```swift
    /// registry.pin(ToolDefinition(of: sendMessageTool, capabilities: [.externalSideEffect]))
    /// ```
    public init(of tool: some Tool, capabilities: Capability) {
        self.init(
            name: tool.name,
            capabilities: capabilities,
            metadata: ToolMetadata(of: tool)
        )
    }
}

@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
extension ToolMetadata {
    /// The live model-visible text surfaces of a Foundation Models tool.
    public init(of tool: some Tool) {
        self.init(
            description: tool.description,
            parameterSchema: Self.canonicalSchemaText(tool.parameters)
        )
    }

    /// Deterministic text form of a `GenerationSchema`: its `Codable`
    /// encoding as sorted-keys JSON (`GenerationSchema` is `Codable` in the
    /// shipping 26 SDK — verified against the swiftinterface). Property
    /// descriptions inside the schema are model-visible text, so they are
    /// covered by both the fingerprint and the metadata scan.
    ///
    /// Honest limit: byte-stable within one OS release. If a future
    /// Foundation or FoundationModels changes the JSON encoding, pinned
    /// fingerprints DRIFT — the fail-closed direction (re-pin deliberately
    /// after an OS update, don't silently pass). Encoding a `Codable` SDK
    /// value type is not expected to throw; if it ever does, a fixed marker
    /// is used on both the pin and verify sides — the schema then drops out
    /// of the fingerprint (name/capabilities/description still pin) rather
    /// than failing open or crashing the security path.
    public static func canonicalSchemaText(_ schema: GenerationSchema) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        if let data = try? encoder.encode(schema),
           let text = String(data: data, encoding: .utf8) {
            return text
        }
        return "tainlock:schema-encoding-unavailable"
    }
}

/// Wraps any Foundation Models `Tool` so that every invocation passes through
/// a ``ToolCallGate`` before the wrapped tool's body runs. Drop-in: register
/// the wrapped tool in `LanguageModelSession(tools:)` instead of the bare one.
///
/// The wrapper flattens the model-supplied arguments to labeled string leaves
/// (nested keys become `outer.inner` paths), taints each at the session's
/// exposure level, and hands them to the gate. On a refusal the underlying
/// `TainlockError` is thrown from `call(arguments:)`; per the SDK's error
/// contract the session wraps it in `LanguageModelSession.ToolCallError` and
/// rethrows from `respond(to:)`, aborting the turn — so the APP must catch it
/// and decide how to degrade. Whether the model itself is told anything about
/// the failure is SDK behavior Tainlock does not control; verify on an iOS
/// 26+ device before relying on the model recovering mid-turn.
///
/// `Base.Arguments` must be `Generable` (any `@Generable` type is) so the
/// wrapper can read back the generated content it was constructed from, and
/// `Base.Output` must be `Sendable` because the gate carries it across the
/// guarded boundary (`String` and `@Generable` value types already are).
///
/// **Two honest limits** (both narrowed — not removed — by wiring a
/// ``ModelSessionTaint`` via ``init(_:gate:taint:toolOutputTrust:sessionSignals:)``).
/// First, the wrapped tool's OUTPUT is returned to the session as-is:
/// FoundationModels appends it to the live transcript raw — not canonicalized,
/// not fenced — so a tool that fetches third-party content (mail, web)
/// re-introduces an injection surface mid-turn that this wrapper does not
/// SHAPE. With a taint session the output's TRUST is recorded (a `Tainted`
/// output's own label joins fail-closed whatever its shape; the ratchet
/// rises and later calls gate accordingly) and, for `String`/`Tainted<String>`
/// outputs only, its smuggling signals too — other structured content goes
/// unscanned, and the text always reaches the model unfenced either way. A tool
/// whose output is third-party text should run it through `Redactor.redact`
/// itself before returning. Second, without a taint session `sessionExposure` and
/// `sessionSignals` are frozen at construction — which is why the frozen
/// `sessionExposure` defaults to `.untrusted` (fail closed). With a taint
/// session both are read live at each call.
@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
public struct GuardedTool<Base: Tool>: Tool where Base.Arguments: Generable, Base.Output: Sendable {
    private let base: Base
    private let gate: ToolCallGate
    private let exposure: TrustLevel
    private let taint: ModelSessionTaint?
    private let toolOutputTrust: TrustLevel
    private let sessionSignals: Set<CanonicalizationSignal>
    private let sessionInjectionSignals: Set<InjectionSignal>

    public var name: String { base.name }
    public var description: String { base.description }
    public var parameters: GenerationSchema { base.parameters }
    public var includesSchemaInInstructions: Bool { base.includesSchemaInInstructions }

    /// - Parameters:
    ///   - base: the tool to protect. Its `name` must have a capability
    ///     declaration in the gate, or every invocation is denied.
    ///   - gate: the shared gate for the session.
    ///   - sessionExposure: the worst trust level of content this session can
    ///     have consumed. Defaults to `.untrusted` — the fail-closed reading
    ///     for any session that touches mail, web, or retrieved documents.
    ///   - sessionSignals: canonicalization signals observed while building
    ///     the session's transcript (`SanitizedHistory.canonicalization`), so
    ///     ingest-time smuggling escalates the policy for every call this
    ///     tool receives.
    ///   - sessionInjectionSignals: the injection markers found in that same
    ///     transcript (`SanitizedHistory.injectionSignals`), forwarded for the
    ///     same reason — history that carried an instruction override is
    ///     history that may have steered the calls this tool now receives.
    ///     Frozen at construction on THIS initializer, like `sessionExposure`.
    ///     Markers that arrive mid-session reach the gate only through the
    ///     taint-session initializer below, which reads them live.
    public init(
        _ base: Base,
        gate: ToolCallGate,
        sessionExposure: TrustLevel = .untrusted,
        sessionSignals: Set<CanonicalizationSignal> = [],
        sessionInjectionSignals: Set<InjectionSignal> = []
    ) {
        self.base = base
        self.gate = gate
        self.exposure = sessionExposure
        self.taint = nil
        self.toolOutputTrust = .untrusted
        self.sessionSignals = sessionSignals
        self.sessionInjectionSignals = sessionInjectionSignals
    }

    /// The session-taint variant: exposure and signals — canonicalization AND
    /// injection markers — are read LIVE from `taint` at every call instead of
    /// being frozen at construction, so a marker that arrives MID-SESSION (the
    /// tool result carrying a fabricated system block) escalates the calls that
    /// follow it. Anything passed as `sessionInjectionSignals` here is unioned
    /// with the live set, never a replacement for it. The
    /// tool's output is recorded back into the session at `toolOutputTrust`
    /// (default `.untrusted` — fail closed for anything that fetches content).
    ///
    /// The session's floor is what `taint` was created with (default
    /// `.untrusted`, fail closed). An explicit `floor: .trusted` taint is
    /// honest ONLY if every input the model sees is recorded, and the
    /// adapters cannot see all of them. Automatic: the transcript (build it
    /// with `TranscriptSanitizer.sanitize(history:recordingIn:)`) and tool
    /// traffic (register every tool through a wrapper like this one).
    /// **Manual, easy to forget:** the text of each `respond(to:)` /
    /// prompt turn — call `taint.expose(text:trust:origin:)` on it BEFORE
    /// sending (user-typed text is `.userProvided`, and the ratified strict
    /// default denies a trifecta call on `.userProvided` exposure just as it
    /// does on `.untrusted`). Skipping that call on a `.trusted`-floor
    /// session leaves the ratchet blind to the prompt — weaker than the
    /// frozen-`.untrusted` legacy init.
    public init(
        _ base: Base,
        gate: ToolCallGate,
        taint: ModelSessionTaint,
        toolOutputTrust: TrustLevel = .untrusted,
        sessionSignals: Set<CanonicalizationSignal> = [],
        sessionInjectionSignals: Set<InjectionSignal> = []
    ) {
        self.base = base
        self.gate = gate
        self.exposure = .trusted // live taint exposure governs; see call(arguments:)
        self.taint = taint
        self.toolOutputTrust = toolOutputTrust
        self.sessionSignals = sessionSignals
        self.sessionInjectionSignals = sessionInjectionSignals
    }

    /// The Foundation Models `Tool` entry point the session invokes. Flattens
    /// the model-authored arguments into tainted leaves at the session's
    /// effective exposure and routes the invocation through the gate — the
    /// wrapped tool's body runs only if the gate admits it; a refusal throws
    /// the underlying `TainlockError` (see the type docs for how the SDK
    /// surfaces that to the app).
    public func call(arguments: Base.Arguments) async throws -> Base.Output {
        // The model authored these arguments, so they carry the session's
        // exposure: frozen at construction without a taint session, read live
        // (never below the frozen floor) with one.
        let effectiveExposure: TrustLevel
        if let taint {
            effectiveExposure = max(exposure, await taint.exposure)
        } else {
            effectiveExposure = exposure
        }
        let request = ToolCallRequest.modelAuthored(
            toolName: base.name,
            leaves: ModelAuthoredArguments.leaves(of: arguments.generatedContent, at: ""),
            exposure: effectiveExposure)
        return try await gate.run(
            request,
            // Read LIVE at every call, not frozen at construction: a tool
            // whose description/schema mutates after wrapping (the MCP-style
            // drift this exists for) must be caught, not grandfathered.
            // Skipped (not just ignored) when no registry is wired, so the
            // schema is not re-serialized on every ungated-integrity call.
            toolMetadata: gate.verifiesDefinitions ? ToolMetadata(of: base) : nil,
            sessionSignals: sessionSignals,
            sessionInjectionSignals: sessionInjectionSignals,
            session: taint,
            toolOutputTrust: toolOutputTrust
        ) {
            try await base.call(arguments: arguments)
        }
    }
}

@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
extension GuardedTool: PerCallGatedTool {}

/// Argument flattening shared by `GuardedTool` and the `onToolCall` hook
/// adapter (which sees `Transcript.ToolCall.arguments`, not a typed
/// `Arguments` value). Non-generic so both can call it.
@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
enum ModelAuthoredArguments {
    /// Flatten generated content into (path, text) leaves. Non-string scalars
    /// are stringified so they still participate in the circuit-breaker
    /// fingerprint; an argument kind this code does not know is represented
    /// by its JSON form rather than dropped (fail closed: unknown content
    /// still gets scanned and fingerprinted). A literal dot in a key is
    /// escaped so `{"a.b": …}` cannot collide with the nested `{a: {b: …}}`.
    static func leaves(
        of content: GeneratedContent, at path: String
    ) -> [(path: String, text: String)] {
        func join(_ parent: String, _ key: String) -> String {
            let escaped = key.replacingOccurrences(of: ".", with: "\\.")
            return parent.isEmpty ? escaped : "\(parent).\(escaped)"
        }
        switch content.kind {
        case .null:
            return [(path.isEmpty ? "value" : path, "null")]
        case .bool(let b):
            return [(path.isEmpty ? "value" : path, String(b))]
        case .number(let n):
            return [(path.isEmpty ? "value" : path, String(n))]
        case .string(let s):
            return [(path.isEmpty ? "value" : path, s)]
        case .array(let elements):
            return elements.enumerated().flatMap { index, element in
                leaves(of: element, at: path.isEmpty ? "[\(index)]" : "\(path).[\(index)]")
            }
        case .structure(let properties, let orderedKeys):
            return orderedKeys.flatMap { key in
                properties[key].map { leaves(of: $0, at: join(path, key)) } ?? []
            }
        @unknown default:
            return [(path.isEmpty ? "value" : path, content.jsonString)]
        }
    }
}
#endif
