// SPDX-License-Identifier: Apache-2.0
//
//  ModelSessionTaint.swift
//  Tainlock
//
//  Closes the taint-LAUNDERING gap: untrusted content is "summarized" (or
//  translated, rephrased, extracted…) by the model, and the summary then
//  drives a sensitive action as if it were clean. Tainlock cannot see inside
//  the model and cannot prove which output tokens derive from which inputs,
//  so the only sound deterministic rule is deliberately COARSE:
//
//      worst trust IN  ⇒  at least that trust OUT, for the whole session.
//
//  This is session-scoped over-approximation, not data-flow tracking. It will
//  over-tag: a genuinely harmless answer produced while untrusted mail was in
//  context is still tagged `.untrusted`. That utility cost is deliberate —
//  the alternative is letting the model launder provenance.
//

import Foundation

/// Session-scoped taint for a model conversation: records the WORST trust
/// level of every input fed to the model, and tags every output at that level.
///
/// The exposure level is a **monotonic ratchet** — there is deliberately no
/// API to lower it. The model never resets taint; the only sanctioned way to
/// lower a tagged output's trust is the explicit, provenance-logged
/// ``declassify(_:reason:via:)`` free function with a genuinely validating
/// parser (an identity declassify is developer misuse — `Assurance` TLK004
/// flags it).
///
/// **Taint is never derived from a transcript, so no transcript transform can
/// lower it.** This state is session-scoped and lives here; nothing in this
/// type reads a `Transcript`. A history that is trimmed, summarized, rewritten
/// by a rolling window, or REVERTED by iOS 27's
/// `TranscriptErrorHandlingPolicy.revertTranscript` leaves exposure, both
/// signal sets, and `exposureGeneration` exactly where they were — not because
/// each case was handled, but because none of them is an input here. That is
/// the property `CompactionBoundary` rests on, and it answers the
/// error-path question directly (PLATFORM_ASSUMPTIONS.md §13a).
///
/// The one thing that DOES lose taint is discarding this object: a host that
/// builds a fresh session from a reverted or compacted transcript starts
/// clean, and must carry taint forward explicitly with
/// `ModelSessionTaint.stage(inheriting:)`. That is ASSUMPTIONS B17's hole, not
/// a second one — the ratchet cannot protect state its owner threw away.
///
/// **Guarantees:** deterministic bookkeeping in plain Swift (no model in the
/// path); exposure only rises; a value tagged by ``tagOutput(_:origin:)``
/// carries at least the worst trust recorded so far, the session's
/// accumulated canonicalization signals, and a provenance entry naming the
/// session and its exposure; tagged text is canonicalized (see
/// ``Canonicalizer``) and any signals observed fold back into the session.
///
/// **Does not guarantee — read this:** this is NOT precise data-flow tracking
/// through the model. Tainlock cannot observe derivation inside a model, so
/// the rule is a coarse, session-wide over-approximation that WILL over-tag
/// (trusted-derived answers in an exposed session are tagged at the session's
/// worst level — a deliberate utility cost). It is also only as complete as
/// the recording: on a session created with an explicit `floor: .trusted`,
/// an input fed to the model without a matching ``expose(to:origin:signals:injectionSignals:)``
/// call leaves the ratchet blind — the developer is part of the threat model,
/// which is why the floor DEFAULTS to `.untrusted`. The recording variants in
/// `TainlockFM` (`TranscriptSanitizer.sanitize(history:recordingIn:)`,
/// `ToolCallGate.run(_:session:…)`, `GuardedTool`) record what the ADAPTERS
/// see — the transcript build, tool calls, tool outputs. What no adapter
/// sees, and the developer must record, is the text of each subsequent
/// PROMPT/`respond(to:)` turn: one
/// ``expose(text:trust:origin:carriedSignals:)`` call before sending it
/// (user-typed text is `.userProvided`).
public actor ModelSessionTaint {
    /// A short name for provenance/audit entries (e.g. "mail-triage-session").
    public let label: String

    /// The worst trust level of any input recorded so far. Starts at the
    /// `floor` the session was created with and only ever rises.
    public var exposure: TrustLevel {
        absorbPendingFindings()
        return storedExposure
    }
    private var storedExposure: TrustLevel

    /// Monotonic generation that advances on EITHER security-relevant change a
    /// live decision must not miss: the ``exposure`` level RISES, or a
    /// first-seen INJECTION marker is recorded (the session's floor counts as
    /// neither — it predates every decision). Wire into a `DecisionBinding` as
    /// a `DecisionDependency` — capture ``GenerationCounter/current`` BEFORE
    /// reading the exposure, and hand the capture in via
    /// `init(label:of:capturedAt:)`; `ToolCallGate` does this automatically for
    /// sessioned calls — so a gate decision made before a mid-wait exposure
    /// raise, or before a mid-wait injection marker lands, fails closed as
    /// `.staleDecision` instead of executing in a session that has since seen
    /// worse input. The injection-marker leg is load-bearing: with the
    /// recommended `floor: .untrusted` the exposure ratchet starts at its
    /// maximum and can never rise, so a marker arriving between a decision and
    /// its execution would otherwise go unnoticed even though the policy reads
    /// that marker set independently (pinned by `newInjectionMarkerAdvances-
    /// Generation`).
    ///
    /// **Guarantees:** advances when — and only when — the exposure level rises
    /// or an injection marker not already in ``injectionSignals`` is recorded
    /// (see ``GenerationCounter``); readable synchronously from any isolation
    /// (`nonisolated let` of a lock-guarded counter), which is what lets the
    /// gate check it inside its synchronous re-verification passes. **Does not
    /// guarantee:** visibility of same-level re-exposures, of a repeated
    /// marker, or of canonicalization-signal accumulation — recording more
    /// `.untrusted` input carrying only already-seen markers into an
    /// already-`.untrusted` session does not advance it (the decision was
    /// already made under that worst case), and like the ratchet itself it only
    /// sees inputs that were actually recorded.
    public nonisolated let exposureGeneration = GenerationCounter()

    /// Union of every canonicalization signal observed on recorded inputs and
    /// tagged outputs. Signals never leave the set — evidence accumulates.
    public var signals: Set<CanonicalizationSignal> {
        absorbPendingFindings()
        return storedSignals
    }
    private var storedSignals: Set<CanonicalizationSignal> = []

    /// Union of every INJECTION marker scanned in recorded inputs and tagged
    /// outputs — the structural half of the same evidence, accumulating by the
    /// same rule.
    ///
    /// It exists because the ratchet's whole premise is that what the model
    /// READ constrains what it may DO, and that premise cannot hold for one
    /// signal class only. A mid-turn tool result carrying a fabricated system
    /// block is the canonical injection this layer is built for; without this
    /// channel its marker reached the session, raised the trust ratchet, and
    /// then vanished before any policy could escalate on it.
    ///
    /// **Does not guarantee** attribution: like ``signals``, this is a
    /// session-wide union with no memory of WHICH input carried what, and it
    /// only ever sees inputs that were actually recorded.
    public var injectionSignals: Set<InjectionSignal> {
        absorbPendingFindings()
        return storedInjectionSignals
    }
    private var storedInjectionSignals: Set<InjectionSignal> = []

    /// Human-readable record of the floor, every exposure, every tagged
    /// output, and any adapter-recorded session event (history compaction is
    /// the current one — see `TainlockFM`'s `recordCompaction`) — the
    /// session-side log of the taint decisions. Pass (or append)
    /// to `guardAction`'s `provenance:` when its length is acceptable; tagged
    /// outputs carry a compact summary instead so long sessions do not splice
    /// an unbounded chain into every value. Capped at the oldest end (the
    /// newest entries are always kept); ``droppedLogEntries`` says how many
    /// were shed, so truncation is never silent.
    public var exposureLog: [String] {
        absorbPendingFindings()
        return storedLog
    }
    private var storedLog: [String] = []

    /// How many oldest ``exposureLog`` entries were dropped to honor the cap.
    /// Zero for any session of ordinary length.
    public var droppedLogEntries: Int {
        absorbPendingFindings()
        return storedDroppedLogEntries
    }
    private var storedDroppedLogEntries = 0

    /// Findings recorded from a SYNCHRONOUS context (a `historyTransform`
    /// adapter cannot await this actor), absorbed before every isolated read
    /// or write of the session — see ``PendingSessionFindings`` and
    /// ``absorbPendingFindings()``. Package-scoped: only Tainlock's own
    /// adapters enqueue.
    package nonisolated let pendingFindings = PendingSessionFindings()

    private static let maxLogEntries = 256
    private var recordedInputs = 0
    private let canonicalizer = Canonicalizer()
    /// Used for `scan` only — the injection-marker pass over recorded text.
    /// Nothing is redacted here; the session records evidence, it does not
    /// shape content.
    ///
    /// INVARIANT for every recording path below: `scan` runs on the
    /// CANONICALIZED text, never on the raw text. `Redactor.scan` has no input
    /// bound of its own — the ``ScanInputBudget`` lives in the canonicalization
    /// stage that fronts it — so scanning raw text makes the cost of recording
    /// one attacker-supplied tool result grow with that result's size, which is
    /// the guardrail self-DoS this package exists to refuse (THREAT_MODEL.md).
    /// Canonicalizing first is also the order every other ingestion path uses
    /// (`Redactor.redact`, `ToolCallGate`, `TranscriptSanitizer`,
    /// `AgentBoundary`, `MediaBoundary`), so it keeps detection identical
    /// rather than merely cheaper.
    private let redactor = Redactor()

    /// - Parameters:
    ///   - label: name used in provenance entries.
    ///   - floor: the exposure the session starts at. Defaults to
    ///     `.untrusted` — fail closed, like every trust default in this
    ///     package: a session is presumed exposed until the developer claims
    ///     otherwise. Pass `floor: .trusted` ONLY when every input the model
    ///     sees is recorded through this wrapper: the transcript and tool
    ///     traffic (the `TainlockFM` recording paths cover those) AND the
    ///     text of every prompt/`respond(to:)` turn, which no adapter sees —
    ///     record it yourself with `expose(text:trust:origin:)`; user-typed
    ///     text is `.userProvided`. Instructions the developer wrote need no
    ///     recording — they are `.trusted` and cannot raise the ratchet. The
    ///     explicit argument is a deliberate, greppable claim, like
    ///     `unsafeValue`.
    public init(label: String = "model-session", floor: TrustLevel = .untrusted) {
        self.label = label
        self.storedExposure = floor
        // The floor is ALWAYS logged — especially the `.trusted` one, which is
        // the developer's riskiest claim and the one an auditor most needs to
        // see was made.
        storedLog.append(
            floor == .trusted
                ? "floor: trusted (developer claims a fully recorded session)"
                : "floor: \(floor)"
        )
    }

    /// Record that content of the given trust level was fed to the model.
    /// Raises the exposure ratchet (never lowers it) and accumulates signals.
    public func expose(
        to trust: TrustLevel,
        origin: String,
        signals: Set<CanonicalizationSignal> = [],
        injectionSignals: Set<InjectionSignal> = []
    ) {
        absorbPendingFindings()
        record(to: trust, origin: origin, signals: signals, injectionSignals: injectionSignals)
    }

    /// The one recording core every path ends in. Absorbs nothing itself —
    /// ``absorbPendingFindings()`` calls it, so it must not recurse.
    private func record(
        to trust: TrustLevel,
        origin: String,
        signals: Set<CanonicalizationSignal>,
        injectionSignals: Set<InjectionSignal>
    ) {
        if trust > storedExposure {
            // The raise and the generation advance are ONE atomic section
            // (see GenerationCounter.withMutation): a capture serialized
            // against it either precedes the raise — re-validation then sees
            // the advance and refuses stale — or follows it, in which case
            // the decision reads the already-raised exposure. Never a raised
            // exposure behind an unchanged generation.
            exposureGeneration.withMutation { storedExposure = trust }
        }
        storedSignals.formUnion(signals)
        recordInjectionSignals(injectionSignals)
        // Saturating, never trapping: the count is informational (it rides in
        // provenance), and the ratchet above — the security state — has
        // already been raised regardless of what the counter can still say.
        recordedInputs.addSaturating(1)
        appendLog("exposed(\(trust)): \(origin)")
    }

    /// Union injection markers into the session set, advancing the exposure
    /// generation iff at least one marker is FIRST-SEEN. The single seam every
    /// path that records model-visible injection markers routes through
    /// (``expose(to:origin:signals:injectionSignals:)`` for inputs,
    /// ``tagOutput(_:origin:)`` for model output) so a marker stales in-flight
    /// decisions IDENTICALLY no matter which door it arrived through — the two
    /// used to diverge, and a marker echoed back by the model reached
    /// ``injectionSignals`` without ever advancing the generation (THREAT_MODEL.md).
    ///
    /// Why an advance, and why only on a first-seen marker: a trust RAISE used
    /// to be the only trigger, justified for trust alone ("the decision was
    /// already made under that worst case"). That argument does not carry to
    /// injection markers, which the policy reads INDEPENDENTLY through
    /// `structuralInjectionRequiresConfirmation`; and in the recommended
    /// `floor: .untrusted` configuration the ratchet starts at its maximum and
    /// can never rise, so trust-only advancing left the dependency inert for the
    /// session's whole life. Guarded on actually being new because re-recording
    /// a marker the session already carries changes nothing a decision could
    /// read, and advancing on it would refuse live decisions for no reason (its
    /// own denial of service).
    private func recordInjectionSignals(_ incoming: Set<InjectionSignal>) {
        let unseen = incoming.subtracting(storedInjectionSignals)
        if unseen.isEmpty {
            storedInjectionSignals.formUnion(incoming)
        } else {
            exposureGeneration.withMutation {
                storedInjectionSignals.formUnion(incoming)
            }
        }
    }

    /// Record a tainted value fed to the model: its trust level raises the
    /// ratchet and its carried ingest-time signals accumulate (the "signals
    /// travel with the value" invariant — see `Tainted.canonicalizationSignals`).
    public func expose<Value: Sendable>(_ value: Tainted<Value>, origin: String = "input") {
        // Overload resolution is static, so a generic call path (`Value`
        // bound to `String` through a generic helper) lands HERE, not on the
        // text overload below — which would silently skip the payload
        // re-canonicalization guard. Recover the text path dynamically so the
        // "recompute + union at every ingestion point" rule holds no matter
        // which overload the compiler chose. `Substring` gets the same
        // recovery: slicing an untrusted string (`split`, range subscripts)
        // is an ordinary shape and must not shed the payload re-scan.
        //
        // HONEST LIMIT: other text-carrying payload shapes — `String?`,
        // `[String]`, a custom struct with string fields — take the
        // metadata-only path below: the trust ratchet and carried signals
        // still apply (no fail-open at the boundary), but the payload is
        // neither re-canonicalized nor injection-scanned here. Expose such text as `Tainted<String>` (or
        // ingest it through the canonicalizing factory) to keep the
        // recompute-and-union guard.
        if let text = value as? Tainted<String> {
            expose(text, origin: origin)
            return
        }
        if let slice = value as? Tainted<Substring> {
            let canonical = canonicalizer.canonicalize(String(slice.unsafeValue))
            expose(
                to: slice.trust,
                origin: "\(origin): \(slice.provenance.first ?? "?")",
                signals: slice.canonicalizationSignals.union(canonical.signals),
                injectionSignals: Set(redactor.scan(canonical.text))
            )
            return
        }
        expose(
            to: value.trust,
            origin: "\(origin): \(value.provenance.first ?? "?")",
            signals: value.canonicalizationSignals
        )
    }

    /// Tainted-TEXT overload: also re-canonicalizes the payload and unions
    /// what it finds with the carried signals — the same "recompute + union
    /// at every ingestion point" guard `Redactor.redact`, `ToolCallGate.run`,
    /// and `TranscriptSanitizer` apply, so a value ingested WITHOUT the
    /// canonicalizing factory still surfaces its smuggling markers here.
    public func expose(_ value: Tainted<String>, origin: String = "input") {
        let canonical = canonicalizer.canonicalize(value.unsafeValue)
        expose(
            to: value.trust,
            origin: "\(origin): \(value.provenance.first ?? "?")",
            signals: value.canonicalizationSignals.union(canonical.signals),
            injectionSignals: Set(redactor.scan(canonical.text))
        )
    }

    /// Record raw TEXT fed to the model (a tool result, a fetched document),
    /// canonicalizing it first so smuggling markers in mid-session content are
    /// captured as signals — the same fail-open guard the ingest paths apply.
    /// The text itself is not stored; only its trust and signals.
    /// `carriedSignals` are ingest-time signals already attached to the text's
    /// source (e.g. a `Tainted` wrapper's), unioned in so they cannot vanish.
    public func expose(
        text: String,
        trust: TrustLevel,
        origin: String,
        carriedSignals: Set<CanonicalizationSignal> = []
    ) {
        let canonical = canonicalizer.canonicalize(text)
        expose(
            to: trust,
            origin: origin,
            signals: carriedSignals.union(canonical.signals),
            // Scanned, not taken on the caller's word, and scanned whatever
            // `trust` claims: this is the mid-session tool result or fetched
            // document, the exact place a fabricated system block arrives, and
            // detection here is label-independent like everywhere else.
            injectionSignals: Set(redactor.scan(canonical.text))
        )
    }

    /// One-hop consistent read of the ratchet: the exposure and the signal
    /// set as of the same instant. Prefer this over reading ``exposure`` and
    /// ``signals`` separately when both feed one decision — two awaits can
    /// interleave with a concurrent `expose` (harmless — both values are
    /// monotonic — but needlessly wobbly).
    public func snapshot() -> (
        exposure: TrustLevel,
        signals: Set<CanonicalizationSignal>,
        injectionSignals: Set<InjectionSignal>
    ) {
        absorbPendingFindings()
        return (storedExposure, storedSignals, storedInjectionSignals)
    }

    /// Tag text the model produced this session. The result is tainted at the
    /// session's CURRENT exposure — untrusted-in means untrusted-out, however
    /// benign the text looks. The text is canonicalized (the wrapped value is
    /// the cleaned form) and its signals — plus the session's accumulated
    /// ones — ride on the returned value, so a downstream
    /// `Tainlock.guardAction` can escalate on them; signals observed here
    /// also fold back into the session (model output re-enters history).
    ///
    /// To use a tagged output in a sensitive action at a LOWER trust level,
    /// the only sanctioned route is ``declassify(_:reason:via:)`` with a
    /// strict validating parser (parse to a typed value; reject on any
    /// mismatch). Never declassify via identity — TLK004 exists for that.
    public func tagOutput(_ text: String, origin: String = "model-output") -> Tainted<String> {
        absorbPendingFindings()
        let result = canonicalizer.canonicalize(text)
        storedSignals.formUnion(result.signals)
        // Model output re-enters history, so its markers accumulate exactly
        // like an input's — a model that echoes an injected template back into
        // the transcript has put it in front of itself again. Routed through the
        // shared seam so a FIRST-SEEN marker here advances the exposure
        // generation and stales in-flight decisions, exactly as one arriving via
        // `expose` does: a marker surfacing in streamed output while a
        // confirmation sheet is up must invalidate that decision, not merely be
        // recorded (THREAT_MODEL.md).
        recordInjectionSignals(Set(redactor.scan(result.text)))
        appendLog("tagged-output(\(storedExposure)): \(origin)")
        return Tainted(
            result.text,
            trust: storedExposure,
            provenance: [
                "model-output(\(label)): \(origin)",
                "session-exposure: \(storedExposure) after \(recordedInputs) recorded input(s)",
            ],
            canonicalizationSignals: storedSignals
        )
    }

    /// Append an adapter-recorded session event to ``exposureLog``.
    ///
    /// **Guarantees:** touches NOTHING but the log — exposure, both signal
    /// sets, and the exposure generation are structurally out of reach, so an
    /// adapter cannot lower (or raise) taint through this seam. Package-scoped
    /// on purpose: the log's vocabulary stays owned by this package, and the
    /// caller is expected to have flattened/bounded any hostile-influenced
    /// text (`ConfirmationTextHardening`) before it becomes a log line.
    /// **Does not guarantee** persistence or ordering against concurrent
    /// exposures beyond actor serialization, like every other entry.
    package func noteSessionEvent(_ entry: String) {
        absorbPendingFindings()
        appendLog(entry)
    }

    /// Absorb every finding queued in ``pendingFindings`` through the same
    /// canonicalize-and-scan path as ``expose(text:trust:origin:carriedSignals:)``,
    /// plus any injection markers the enqueuing adapter established itself.
    /// A non-zero drop count is absorbed as `.untrusted` exposure with
    /// `.inputOversized`: content that was never scanned must not pass as
    /// clean.
    ///
    /// Every isolated read and write of this actor calls it first, so no
    /// reader can run ahead of a queued finding. Readers that capture
    /// ``exposureGeneration`` (a synchronous read that cannot absorb) call it
    /// explicitly BEFORE the capture — `ToolCallGate.run` and
    /// `ModelHandoffGate.guardHandoff` do — so absorbing a first-seen marker
    /// advances the generation before the decision is bound to it, rather
    /// than staling the decision a moment later.
    ///
    /// **Guarantees:** idempotent and cheap when the inbox is empty (one lock
    /// round-trip); never lowers anything. **Does not guarantee** that a
    /// decision already past its generation capture sees an item enqueued
    /// later; that item is absorbed at the next access.
    package func absorbPendingFindings() {
        guard !pendingFindings.isEmpty else { return }
        let (items, dropped) = pendingFindings.take()
        for item in items {
            let canonical = canonicalizer.canonicalize(item.text)
            record(
                to: item.trust,
                origin: item.origin,
                signals: canonical.signals,
                injectionSignals: Set(redactor.scan(canonical.text)).union(item.injectionSignals))
        }
        if dropped > 0 {
            record(
                to: .untrusted,
                origin: "pending findings overflowed: \(dropped) item(s) dropped unscanned "
                    + "(treated as untrusted, oversized input)",
                signals: [.inputOversized],
                injectionSignals: [])
        }
    }

    /// Append to the log, shedding the OLDEST entries past the cap (the floor
    /// entry included — `droppedLogEntries` keeps the shedding visible).
    private func appendLog(_ entry: String) {
        storedLog.append(entry)
        let overflow = storedLog.count - Self.maxLogEntries
        if overflow > 0 {
            storedLog.removeFirst(overflow)
            // Saturating: a shed count pinned at `Int.max` still reports
            // "truncation happened", which is all this counter promises.
            storedDroppedLogEntries.addSaturating(overflow)
        }
    }
}
