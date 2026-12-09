// SPDX-License-Identifier: Apache-2.0
//
//  CompactionBoundary.swift
//  TainlockFM
//
//  Maps the session worst-trust rule (`ModelSessionTaint`) onto transcript
//  COMPACTION. A host bounds context growth in two different ways:
//    · a PER-INFERENCE VIEW (`historyTransform`) bounds what one inference
//      sees and leaves the session transcript intact — the
//      `apple/foundation-models-utilities` modifiers
//      `.droppingCompletedToolCalls()` and `.rollingWindow(entries:)` work
//      this way from package version 1.1.0 (before it, they overwrote the
//      stored history);
//    · STORED-HISTORY REPLACEMENT rewrites what the session keeps —
//      `.summarizeHistory(entryThreshold:model:)`, or a host assigning
//      `@SessionProperty(\.history)` itself.
//  The laundering risk below lives in the second kind. Verified against the
//  package's SOURCES at `6c5a04c` (tag 1.1.0; first at 376ca60, 2026-07-10),
//  with the per-inference scope documented by WWDC26 Session 347 and
//  observed on macOS 27.2.1 (PLATFORM_ASSUMPTIONS.md §12b); the package is
//  explicitly experimental and its README already disagrees with its code
//  about the summarization trigger, so the coupling is isolated HERE:
//  Tainlock has NO dependency on the package (the runtime-TCB rule), models
//  no modifier, and ships only the carry-forward seam the host calls.
//  PLATFORM_ASSUMPTIONS.md §12b records what was verified.
//
//  Why this boundary exists — compaction is a LAUNDERING channel:
//  summarization is a model pass over possibly-tainted history whose output
//  re-enters the transcript as clean-looking text. In the verified package
//  the summary REPLACES the entire history, spliced in front of the user's
//  own prompt segments inside a `.prompt` entry — provenance-erasing by
//  construction. Unit 42 demonstrated the attack in a real agent (October
//  2025, summarization poisoning persisting across sessions);
//  arXiv:2606.04329 names the trigger-manipulation variant "V-S3:
//  Manipulable Compaction Trigger". Whether summarization fires is
//  attacker-influenceable (the verified trigger is a transcript ENTRY
//  COUNT the attacker can grow with induced tool calls and turns), so the
//  carry-forward below is UNCONDITIONAL — nothing in this file branches on
//  whether, or how, a compaction pass ran.
//
//  The rule: compaction may reduce TOKENS; it may never reduce TAINT.
//  `ModelSessionTaint` already makes this hold for a session that keeps its
//  taint object across compaction — exposure and signals are session-scoped
//  and monotonic, never derived from the transcript, so no transcript
//  rewrite can lower them. What this file adds is the two escape hatches
//  and the visibility:
//    · `ingestSummary` — the summary is MODEL OUTPUT: it re-enters at the
//      session's exposure (never cleaner than what the summarizer read), is
//      canonicalized and injection-scanned label-independently, and a NEW
//      marker in a poisoned summary advances the exposure generation so
//      in-flight gate decisions refuse as `.staleDecision`;
//    · `recordCompaction` — trim is not forgetting: the event becomes a
//      session-log line while the audit chain and every signal set stay
//      untouched (the API takes no trust parameter, so "compaction lowers
//      taint" is unrepresentable);
//    · the guarded-model boundary observes transcript rewrites it can see
//      (GuardedModelBoundary; it receives the per-inference VIEW, so a view
//      reads to it as a rewrite) and Assurance TLK017 warns when a profile
//      declares compaction without carry-forward — the host that rebuilds a
//      session from a compacted transcript with a fresh taint is the one
//      hole the session-scoped ratchet cannot close by itself (for that
//      transition, `ModelSessionTaint.stage(inheriting:)` is the rule).
//
//  A summarizer that runs on a DIFFERENT model is a boundary crossing in
//  its own right: pass a `TainlockGuardedModel`-wrapped model to the
//  package's `model:` parameter and the existing decorator screens the
//  history leaving for the summarizer through `ModelHandoffGate` — no new
//  policy here. If the summarizer runs as its own session, wrap it in a
//  `ModelSessionTaint` (staged from the main session) and hand it to
//  `ingestSummary(_:summarizer:)` so its evidence flows back.
//
//  Principle 1 holds: everything below is deterministic bookkeeping in
//  plain Swift. The summarizer is a model; the carry-forward is not.
//

import Foundation
import Tainlock

/// One transcript-compaction transform, as the host applied it. Attribution
/// metadata for the session log — never a key, never a decision input.
public enum TranscriptCompactionKind: Sendable, Equatable, Hashable {
    /// Completed tool-call/tool-output entries were removed
    /// (`.droppingCompletedToolCalls()` in the utilities package). From
    /// package 1.1.0 that modifier only hides them from each inference; the
    /// session transcript keeps them, so recording this kind overstates
    /// what happened (PLATFORM_ASSUMPTIONS.md §12b). Harmless: the record
    /// never changes taint.
    case droppedCompletedToolCalls
    /// Only the most recent entries were kept (`.rollingWindow(entries:)`).
    /// From package 1.1.0 that is a per-inference view, not a trim of the
    /// stored history — the same over-statement as above.
    /// A negative count is clamped to zero in the log — it cannot mean
    /// anything and must not trap.
    case rollingWindow(retainedEntries: Int)
    /// Older history was summarized by a model pass. Prefer
    /// ``ModelSessionTaint/ingestSummary(_:summarizer:replacing:origin:)``,
    /// which records this kind itself AND folds the summary text back into
    /// the session; use the bare kind only when the summary text genuinely
    /// never passes through your code.
    case summarized
    /// A host-defined transform. The label is display-folded
    /// (canonicalized, flattened, bounded) before it becomes a log line —
    /// attribution only.
    case other(label: String)

    /// The log spelling. Hostile-influenced text (the `.other` label) is
    /// folded; everything else is a library constant.
    var logLabel: String {
        switch self {
        case .droppedCompletedToolCalls: "dropped-completed-tool-calls"
        case .rollingWindow(let n): "rolling-window(\(max(0, n)))"
        case .summarized: "summarized"
        case .other(let label): "other: \(CompactionLogText.folded(label))"
        }
    }
}

/// The display fold for hostile-influenced text destined for the session
/// log: canonicalize (strips bidi overrides and invisibles — the scalars
/// `flattenedOneLine` deliberately leaves to the canonicalizer), flatten to
/// one line, bound. Signals observed on a LABEL are dropped on purpose: a
/// label is attribution for the log, not session content, and folding its
/// look-alikes into the session's evidence would let a mislabeled origin
/// string masquerade as model-context findings.
enum CompactionLogText {
    private static let canonicalizer = Canonicalizer()

    static func folded(_ text: String) -> String {
        ConfirmationTextHardening.boundedSummary(
            ConfirmationTextHardening.flattenedOneLine(
                canonicalizer.canonicalize(text).text))
    }
}

extension ModelSessionTaint {
    /// Record that the session's transcript was compacted — a rolling
    /// window, a tool-call trim, or any host-defined transform that removed
    /// or rewrote entries. Call it once per transform application, in the
    /// order the transforms ran.
    ///
    /// **Guarantees:** deterministic; touches NOTHING but the session log —
    /// there is no trust parameter and no signal parameter, so a compaction
    /// record cannot lower (or raise) exposure or evidence, unconditionally
    /// and by construction; the entry counts are clamped non-negative; the
    /// origin and any `.other` label are display-folded before they become a
    /// log line, so hostile text cannot forge log entries. **Does not
    /// guarantee:** that the transcript WAS compacted as described (the
    /// developer is part of the threat model — this is the host's own
    /// record), or anything about a session whose taint object did not
    /// survive the compaction; nor that a view counts as compaction at all —
    /// a per-inference `historyTransform` view (utilities 1.1.0's
    /// `rollingWindow`/`droppingCompletedToolCalls`) removes nothing from
    /// the session, so recording it over-warns, deliberately left so for
    /// hosts on older package versions. Taint survives compaction because it
    /// is session-scoped, never transcript-derived: keep ONE `ModelSessionTaint`
    /// across every transform, and when a NEW session continues from a
    /// compacted transcript, derive its taint with
    /// ``ModelSessionTaint/stage(inheriting:label:)`` — a fresh taint over a
    /// compacted transcript is exactly the laundering seam (Assurance
    /// TLK017 watches for it).
    ///
    /// For summarization, prefer
    /// ``ingestSummary(_:summarizer:replacing:origin:)`` — a summary is
    /// content re-entering the session, not just an event.
    public func recordCompaction(
        _ kind: TranscriptCompactionKind,
        entriesBefore: Int,
        entriesAfter: Int,
        origin: String = "history-compaction"
    ) {
        noteSessionEvent(
            "compacted(\(kind.logLabel)): \(max(0, entriesBefore)) → "
                + "\(max(0, entriesAfter)) entries [\(CompactionLogText.folded(origin))]")
    }

    /// Fold a model-generated history summary back into the session it
    /// summarizes. The summary is MODEL OUTPUT over possibly-tainted
    /// history: it re-enters at the session's current exposure — never
    /// cleaner than what the summarizer read — and the returned value is
    /// what belongs in the rebuilt transcript.
    ///
    /// **Guarantees:** deterministic bookkeeping (the summarizer already
    /// ran; nothing here consults a model); the summary text is
    /// canonicalized and injection-scanned label-independently under
    /// `ScanInputBudget` (an oversized summary records `.inputOversized`,
    /// which the gate's mandatory floor escalates); a NEW injection marker
    /// in a poisoned summary advances the exposure generation, so an
    /// in-flight gate decision refuses as `.staleDecision`; when a
    /// `summarizer` session is supplied, its exposure and both signal
    /// classes are unioned in FIRST, so a summarizer that read worse content
    /// than this session raises the ratchet before the summary is tagged;
    /// the returned value carries the session's exposure and accumulated
    /// signals, like every ``ModelSessionTaint/tagOutput(_:origin:)``.
    /// **Does not guarantee:** attribution (session-wide union, like the
    /// ratchet itself); gating of the summarizer CALL — history leaving for
    /// a server-side summarizer is a handoff, screened by wrapping the
    /// summarizer model in `TainlockGuardedModel` (or routing the transport
    /// through `ModelHandoffGate`), not by this fold.
    ///
    /// - Parameters:
    ///   - summaryText: the summarizer's output, verbatim.
    ///   - summarizer: the summarizer session's taint, when it ran as its
    ///     own tracked session. Pass it so evidence the summarizer
    ///     accumulated cannot vanish; `nil` means "the same session's
    ///     content, untracked summarizer" and the current exposure is used.
    ///   - entriesBefore: how many transcript entries the summary replaced,
    ///     for the log line; `nil` when unknown.
    ///   - origin: attribution for provenance and the log; display-folded.
    public func ingestSummary(
        _ summaryText: String,
        summarizer: ModelSessionTaint? = nil,
        replacing entriesBefore: Int? = nil,
        origin: String = "history-summarization"
    ) async -> Tainted<String> {
        let foldedOrigin = CompactionLogText.folded(origin)
        if let summarizer, summarizer !== self {
            let summarizerLabel = await summarizer.label
            let snapshot = await summarizer.snapshot()
            expose(
                to: snapshot.exposure,
                origin: "\(foldedOrigin): summarizer session "
                    + "'\(CompactionLogText.folded(summarizerLabel))'",
                signals: snapshot.signals,
                injectionSignals: snapshot.injectionSignals)
        }
        // Read-ratchet-then-record is one isolation with no suspension in
        // between: the summary enters at exactly the exposure the session
        // holds now. Routing through `expose` (not only `tagOutput`) is
        // load-bearing — it is the path that advances the exposure
        // generation on a NEW injection marker, which is what stales an
        // in-flight decision when a poisoned summary lands mid-wait.
        expose(text: summaryText, trust: exposure, origin: foldedOrigin)
        noteSessionEvent(
            "compacted(summarized): \(entriesBefore.map { String(max(0, $0)) } ?? "?") → "
                + "1 entries [\(foldedOrigin)]")
        return tagOutput(summaryText, origin: foldedOrigin)
    }
}
