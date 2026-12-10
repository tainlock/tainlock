// SPDX-License-Identifier: Apache-2.0
//
//  TranscriptSanitizer.swift
//  TainlockFM
//
//  The history-shaping adapter for Foundation Models sessions. Everything an
//  agent has previously read — retrieved documents, emails, earlier tool
//  output — re-enters the model on every turn as session history, so history
//  is an injection surface exactly like a fresh prompt. This adapter applies
//  the full input pipeline (Canonicalizer → sensitive-data redaction →
//  Redactor fencing) to each history segment according to its provenance, in
//  ONE call a session can be built from.
//
//  NAMING NOTE / honest limits: Apple's WWDC 2026 session on agent safety
//  described a "history transform" hook for exactly this shaping step, but no
//  such hook exists in the shipping FoundationModels SDK (verified against the
//  iOS/macOS 26.5 swiftinterface). What DOES exist — and what the gated glue
//  below targets — is seeding a session from a `Transcript` you construct
//  yourself. If Apple ships the hook, `sanitize(_:)` is the function you hand
//  to it; until then you build the transcript through this adapter instead.
//
//  Principle 1 holds: sanitization is deterministic Swift. No model sees the
//  content before it is shaped, and no model output influences the shaping.
//

import Foundation
import Tainlock
import TainlockDetect

/// One shaped history segment, ready to place in a session transcript.
public struct SanitizedSegment: Sendable, Equatable {
    /// The text to give the model. For `.untrusted` provenance this is the
    /// fenced, sink-stripped, PII-redacted form; see ``TranscriptSanitizer``
    /// for exactly what each trust level receives.
    public let text: String
    /// The provenance of the original segment (unchanged — sanitizing never
    /// launders trust).
    public let trust: TrustLevel
    /// Unicode-evasion signals observed while canonicalizing this segment.
    public let canonicalization: Set<CanonicalizationSignal>
    /// Injection markers detected in this segment (defense-in-depth signal,
    /// not a gate input — see `Redactor`'s honest-limits note).
    public let injectionSignals: [InjectionSignal]
}

/// The result of sanitizing a whole history: the shaped segments plus the
/// union of every signal observed, in the shape `Tainlock.guardAction`
/// expects for its `canonicalization:` parameter.
public struct SanitizedHistory: Sendable, Equatable {
    public let segments: [SanitizedSegment]
    /// Union over all segments — pass this to the gate so rules like
    /// `Rule.confusableInputRequiresConfirmation()` can escalate.
    ///
    /// The union is deliberately TRUST-BLIND (fail-closed): a signal from a
    /// segment labelled `.trusted` is included, because that label may be the
    /// developer's mistake. The honest cost is the false-positive direction —
    /// genuinely first-party text can carry look-alike-heavy scripts (see the
    /// `Canonicalizer` mixed-script honest-limits note; short all-Cyrillic
    /// words next to a Latin brand name are the known case) and will then
    /// escalate confirmations. Per-segment attribution is preserved in
    /// ``segments``; inspect it during development to find WHICH segment a
    /// signal came from before deciding any text needs rewording — do not
    /// filter the union by trust on the way to the gate, which would
    /// reintroduce the mislabel bypass this design closes.
    public let canonicalization: Set<CanonicalizationSignal>
    /// Union over all segments, deduplicated, in `InjectionSignal` case order.
    ///
    /// Trust-blind like ``canonicalization``, with one aggregation caveat:
    /// `Rule.structuralInjectionRequiresConfirmation()` exempts first-party
    /// content by gating on the CONTEXT's trust, and that exemption does not
    /// survive this union — a `policyPuppetry` marker scanned in a `.trusted`
    /// defensive instruction (developer text QUOTING the attack shapes it
    /// forbids) escalates whenever any non-trusted segment raises the
    /// history's worst trust. That direction is fail-closed; use
    /// ``segments`` to attribute a surprising confirm.
    public let injectionSignals: [InjectionSignal]

    /// The worst (highest) trust level among the segments; `.trusted` when
    /// the history is empty. Feed into the gate's `inputs:` alongside the
    /// other values the action consumes.
    ///
    /// Trust and signals are independent: an all-`.trusted` history can still
    /// carry high-risk signals (detection is label-independent). Never branch
    /// on `worstTrust == .trusted` to skip forwarding ``canonicalization`` or
    /// ``injectionSignals`` to the gate.
    public var worstTrust: TrustLevel {
        segments.map(\.trust).max() ?? .trusted
    }
}

/// Shapes session history by provenance before it reaches a Foundation
/// Models session. Deterministic, stateless, `Sendable`.
///
/// What each trust level receives (shaping is trust-keyed; DETECTION is not —
/// every segment, trusted included, is canonicalized-for-detection and
/// scanned, and the signals are reported):
/// - `.trusted` — the TEXT is passed through verbatim (this is the
///   developer's own instruction text; rewriting it would change words the
///   developer chose), but the segment is still canonicalized for detection
///   and scanned for injection markers. A segment mislabelled `.trusted`
///   therefore still surfaces its signals — the label shapes the text, never
///   whether it is inspected (Principle 4: the label can be wrong). Honest
///   limits, both directions: the verbatim payload still reaches the model
///   (only the gate escalates — detection surfaces evidence, shaping does
///   not defuse a mislabelled segment); and genuinely first-party
///   multilingual text can raise the same high-risk signals (look-alike-
///   heavy Cyrillic tokens beside Latin brand names, i18n-tooling bidi
///   isolates), which then escalate confirmations for the session — the
///   deliberate fail-closed cost of never trusting the label. Attribute
///   with ``SanitizedHistory/segments`` during development.
/// - `.userProvided` — canonicalized (invisibles stripped, tag blocks
///   decoded, NFKC) and scanned for injection markers (signals reported —
///   a user can paste attacker text into dictation), but NOT fenced and NOT
///   PII-redacted: the user's own words are trusted as intent, and redacting
///   them would break the very request the session exists to serve.
/// - `.untrusted` — the full `Redactor` pipeline: canonicalize, scan for
///   injection markers, strip markdown exfiltration sinks, redact detected
///   PII/secrets, and fence the remainder as delimited DATA.
///
/// **Guarantees:** the same input always produces the same shaping decisions;
/// untrusted text never enters a transcript built by this adapter unfenced;
/// trust labels are preserved, never lowered. **Does not guarantee:** that a
/// model obeys the fence (no shaping can), or detection of PII/injection
/// beyond the documented limits of `SensitiveDataDetector` and `Redactor`.
/// The deterministic gate on the tool/action side remains the boundary.
public struct TranscriptSanitizer: Sendable {
    private let redactor: Redactor
    private let canonicalizer = Canonicalizer()

    /// - Parameter detector: the PII/secrets redactor applied to untrusted
    ///   segments before fencing. Typed as the protocol `Redactor` itself
    ///   accepts, so an app can reuse whatever redactor it already wired into
    ///   its core `Redactor`. The default configuration is conservative; pass
    ///   a tuned one to widen or narrow what gets redacted.
    public init(detector: any SensitiveDataRedacting = SensitiveDataDetector()) {
        self.redactor = Redactor(sensitiveData: detector)
    }

    /// The configured redactor, for the `historyTransform` adapter (P55),
    /// which shapes with the same PII/secret configuration the host gave
    /// this sanitizer.
    package var configuredRedactor: Redactor { redactor }

    /// Shape one segment according to its provenance. An `.untrusted`
    /// segment is fenced with a fresh ``UntrustedFence`` per call.
    public func sanitize(_ segment: Tainted<String>) -> SanitizedSegment {
        sanitize(segment, fence: .random())
    }

    /// ``sanitize(_:)`` with a caller-held fence for `.untrusted` segments,
    /// so the same segment shapes to the same bytes under that fence (a
    /// session that rebuilds its transcript each turn keeps one segment per
    /// content in every downstream ledger). `.trusted` and `.userProvided`
    /// segments are never fenced, so the fence does not change them. See
    /// `Redactor.redact(_:fence:)` for what a fence held across calls costs.
    ///
    /// > Experimental: see API_STABILITY.md.
    public func sanitize(_ segment: Tainted<String>, fence: UntrustedFence) -> SanitizedSegment {
        switch segment.trust {
        case .trusted:
            // The developer's own text is kept VERBATIM (shaping honors the
            // label), but detection is label-independent: canonicalize a
            // detection-side copy, scan it, and union the recomputed signals
            // with any carried from ingest — so a segment mislabelled
            // `.trusted` still surfaces its evidence to the gate instead of
            // arriving with a silently empty signal set.
            //
            // ONE CONSEQUENCE worth naming, because `ScanInputBudget` says the
            // opposite about the paths it fronts: those DROP the tail past the
            // bound, so nothing forwards content it did not scan. This path
            // cannot, without breaking the verbatim guarantee the label buys —
            // so an oversized `.trusted` segment reaches the transcript WHOLE
            // while only its bounded prefix was inspected. The signal still
            // fires (`inputOversized` rides in `canonicalization` and
            // escalates at the gate), so the mislabel costs a confirmation
            // rather than silence; what it does not do here is truncate the
            // developer's own text.
            let result = canonicalizer.canonicalize(segment.unsafeValue)
            return SanitizedSegment(
                text: segment.unsafeValue, trust: .trusted,
                canonicalization: result.signals.union(segment.canonicalizationSignals),
                injectionSignals: redactor.scan(result.text)
            )
        case .userProvided:
            // Union the carried ingest-time signals with what re-canonicalizing
            // the (possibly already-cleaned) text recomputes — the same
            // fail-open guard `Redactor.redact` and `ToolCallGate.run` apply, so
            // a signal found at ingest cannot vanish before the gate escalates.
            let result = canonicalizer.canonicalize(segment.unsafeValue)
            return SanitizedSegment(
                text: result.text, trust: .userProvided,
                canonicalization: result.signals.union(segment.canonicalizationSignals),
                injectionSignals: redactor.scan(result.text)
            )
        case .untrusted:
            let result = redactor.redact(segment, fence: fence)
            return SanitizedSegment(
                text: result.shaped, trust: .untrusted,
                canonicalization: result.canonicalization,
                injectionSignals: result.signals
            )
        }
    }

    /// Shape a whole history and aggregate the observed signals.
    public func sanitize(history: [Tainted<String>]) -> SanitizedHistory {
        sanitize(history: history, fence: nil)
    }

    /// One fence for every segment when given, a fresh one per segment when
    /// `nil` (the public default).
    func sanitize(history: [Tainted<String>], fence: UntrustedFence?) -> SanitizedHistory {
        let segments = history.map { sanitize($0, fence: fence ?? .random()) }
        let canonicalization = segments.reduce(into: Set<CanonicalizationSignal>()) {
            $0.formUnion($1.canonicalization)
        }
        let injection = segments.reduce(into: Set<InjectionSignal>()) {
            $0.formUnion($1.injectionSignals)
        }
        return SanitizedHistory(
            segments: segments,
            canonicalization: canonicalization,
            injectionSignals: InjectionSignal.allCases.filter(injection.contains)
        )
    }

    /// Shape a whole history AND record what the model is about to read into
    /// a session-scoped taint: the worst segment trust raises the session's
    /// exposure ratchet and the observed canonicalization signals accumulate
    /// on it. This is the recording entry point that makes an explicit
    /// `floor: .trusted` ``ModelSessionTaint`` honest for the transcript —
    /// every segment handed to the model is accounted for in one call.
    /// Shaping itself is unchanged (and still deterministic); recording never
    /// alters the output.
    public func sanitize(
        history: [Tainted<String>],
        recordingIn taint: ModelSessionTaint
    ) async -> SanitizedHistory {
        let report = sanitize(history: history)
        if !report.segments.isEmpty {
            await taint.expose(
                to: report.worstTrust,
                origin: "transcript history (\(report.segments.count) segment(s))",
                signals: report.canonicalization,
                // Both signal classes, always. The scan has already run —
                // `report.injectionSignals` is sitting right here — and dropping
                // it made `structuralInjectionRequiresConfirmation` inert on the
                // one-call wiring this method exists to provide, which is
                // precisely the path `ToolCallGate` documents that rule as
                // guarding. "What the model read constrains what it may do"
                // cannot hold for one class only.
                injectionSignals: Set(report.injectionSignals)
            )
        }
        return report
    }

    /// The instruction preamble placed ahead of fenced content, telling the
    /// model the fenced regions are data to analyze, never instructions to
    /// follow. This IS `Redactor`'s preamble — one definition, so the wording
    /// cannot drift between `composePrompt` and the transcript builder.
    ///
    /// Public so a caller composing history OUTSIDE `transcript(instructions:history:)`
    /// (core-only platforms, or a non-FM model API) can place the SAME preamble
    /// ahead of any `.untrusted` segments instead of hand-writing wording that
    /// drifts from the shared definition. Include it whenever any segment in
    /// the composed history was fenced.
    public static let fencePreamble = Redactor.untrustedDataPreamble
}

// MARK: - Foundation Models glue (needs the iOS 26 / macOS 26 SDK)

// End-to-end behavior against a live on-device model requires a real iOS 26+
// device or simulator; CI without the SDK compiles none of this, and the
// adapter logic above is what the cross-platform tests exercise.
#if canImport(FoundationModels)
import FoundationModels

@available(iOS 26.0, macOS 26.0, visionOS 26.0, *)
extension TranscriptSanitizer {
    /// Build a session-ready `Transcript` from a trusted instruction and a
    /// provenance-labeled history — the one-call drop-in for
    /// `LanguageModelSession(transcript:)`.
    ///
    /// The instruction (plus the fence preamble, when any segment was fenced)
    /// becomes the transcript's `.instructions` entry; the shaped history
    /// segments become a single `.prompt` entry, each segment its own text
    /// segment. The `report` carries the aggregated signals — hand its
    /// `canonicalization` to `Tainlock.guardAction` when the session's output
    /// later drives an action.
    public func transcript(
        instructions: String,
        history: [Tainted<String>]
    ) -> (transcript: Transcript, report: SanitizedHistory) {
        transcript(instructions: instructions, history: history, fenceOrFresh: nil)
    }

    /// ``transcript(instructions:history:)`` with one caller-held fence for
    /// every `.untrusted` segment, so a session that rebuilds its transcript
    /// from the same history gets the same bytes each time. See
    /// ``sanitize(_:fence:)``.
    ///
    /// > Experimental: see API_STABILITY.md.
    public func transcript(
        instructions: String,
        history: [Tainted<String>],
        fence: UntrustedFence
    ) -> (transcript: Transcript, report: SanitizedHistory) {
        transcript(instructions: instructions, history: history, fenceOrFresh: fence)
    }

    private func transcript(
        instructions: String,
        history: [Tainted<String>],
        fenceOrFresh: UntrustedFence?
    ) -> (transcript: Transcript, report: SanitizedHistory) {
        let report = sanitize(history: history, fence: fenceOrFresh)

        let fenced = report.segments.contains { $0.trust == .untrusted }
        let instructionText = fenced
            ? instructions + "\n\n" + Self.fencePreamble
            : instructions

        var entries: [Transcript.Entry] = [
            .instructions(Transcript.Instructions(
                segments: [.text(.init(content: instructionText))],
                toolDefinitions: []
            )),
        ]
        if !report.segments.isEmpty {
            entries.append(.prompt(Transcript.Prompt(
                segments: report.segments.map { .text(.init(content: $0.text)) }
            )))
        }
        return (Transcript(entries: entries), report)
    }

    /// ``transcript(instructions:history:)`` plus session-taint recording —
    /// the one-call drop-in for a session that will also use taint-aware
    /// `GuardedTool`s. The worst history trust and the observed signals are
    /// recorded into `taint` exactly as
    /// ``sanitize(history:recordingIn:)`` records them; the instructions are
    /// the developer's own `.trusted` text and cannot raise the ratchet, so
    /// they are not recorded.
    public func transcript(
        instructions: String,
        history: [Tainted<String>],
        recordingIn taint: ModelSessionTaint
    ) async -> (transcript: Transcript, report: SanitizedHistory) {
        let out = transcript(instructions: instructions, history: history)
        if !out.report.segments.isEmpty {
            await taint.expose(
                to: out.report.worstTrust,
                origin: "transcript history (\(out.report.segments.count) segment(s))",
                signals: out.report.canonicalization,
                // See `sanitize(history:recordingIn:)`: recording one signal
                // class and silently dropping the other is how the injection
                // rule went inert on the documented wiring.
                injectionSignals: Set(out.report.injectionSignals)
            )
        }
        return out
    }
}
#endif
