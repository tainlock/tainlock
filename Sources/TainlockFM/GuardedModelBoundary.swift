// SPDX-License-Identifier: Apache-2.0
//
//  GuardedModelBoundary.swift
//  TainlockFM
//
//  The SDK-independent core behind the iOS/macOS 27 `LanguageModel`
//  decorator (`TainlockGuardedModel` in GuardedLanguageModel.swift). Every
//  DECISION the decorator makes lives here, driven by fakes on every
//  platform; the decorator itself only renders a `Transcript` into a
//  ``GuardedModelRequestContext`` and forwards to the wrapped executor.
//
//  The model slot is a trust boundary in both directions:
//
//  OUTBOUND — every generation request carries the session's accumulated
//  context (transcript, tool definitions). For an on-device model that is
//  not an egress event, so it is SCANNED and RECORDED but never gated; for
//  a server destination — Private Cloud Compute, a third-party provider, or
//  a wrapped model whose transport cannot be determined — it is the lethal
//  trifecta's third leg, and it goes through ``ModelHandoffGate`` exactly
//  like any other handoff. This file REUSES that gate; it deliberately owns
//  no policy table, no egress screen, and no audit path of its own.
//
//  INBOUND — the 27.0 executor channel is WRITE-ONLY (its `Event`/`Action`
//  types expose constructors and no readers — verified against the 27.0
//  swiftinterface; PLATFORM_ASSUMPTIONS.md §13), so streamed output cannot
//  be inspected in the turn that produces it. What Tainlock does instead:
//  the NEXT request's transcript contains that output, and the bookkeeping
//  scan reads it there, label-independently. A final turn's output never
//  re-enters a request; that residual is documented, pinned by test (M7),
//  and never claimed defended.
//
//  Principle 1 holds: nothing below consults a model — the scans are the
//  deterministic detectors, the gate is the deterministic gate.
//

import Foundation
import CryptoKit
import Tainlock
import UniformTypeIdentifiers

// MARK: - Destination of the wrapped model

/// Where a wrapped model's generation actually runs. `.onDevice` is not an
/// egress crossing; everything else is, and gates as the corresponding
/// ``ModelHandoffDestination`` — including `.server(.unknown)`, the
/// fail-closed class for a model whose transport cannot be determined.
public enum GuardedModelDestination: Sendable, Equatable, Hashable {
    /// Generation stays on this device. Scanned and recorded, never gated.
    case onDevice
    /// Generation leaves the device for the given server class.
    case server(ModelHandoffDestination)

    /// The destination a wrapped type is allowed to SELF-DECLARE through
    /// ``ModelDestinationDeclaring``: a self-declaration may refine the
    /// server class (PCC vs third-party — both keep the egress gate) but must
    /// never take the model OFF the egress path. A declared `.onDevice`
    /// therefore clamps to `.server(.unknown)`, the strictest reading —
    /// `.onDevice` disables the gate entirely, and the conformance lives on a
    /// wrapped type that may be a third-party provider outside the trust base
    /// (Principle 3, fail closed; Principle 4, the provider is in the threat
    /// model). Only Apple's on-device type (settled by TYPE IDENTITY, not
    /// self-report) or the adopter's explicit `destination:` at the wiring
    /// site may yield `.onDevice`.
    ///
    /// Factored out and SDK-independent on purpose: the derivation that calls
    /// it (`TainlockGuardedModel.derivedDestination`) is gated to a 27
    /// runtime, so keeping the trust-boundary clamp here is what lets it be
    /// verified on every platform rather than only on-device.
    static func honoringSelfDeclaration(
        _ declared: GuardedModelDestination
    ) -> GuardedModelDestination {
        declared == .onDevice ? .server(.unknown) : declared
    }
}

/// Adopted by a wrapped `LanguageModel` type to DECLARE which SERVER class
/// its generation leaves for, so the decorator can gate it as that class
/// (PCC vs third-party) instead of the strictest `.server(.unknown)` fallback.
///
/// The conformance lives on the wrapped type, which may be a third-party
/// provider outside the trust base (Principle 4: the provider is part of the
/// threat model) — Tainlock cannot verify a provider's transport. So a
/// self-declaration may only REFINE the server class; it can never take the
/// model OFF the egress path. A conformer that declares `.onDevice` is
/// deliberately NOT honored through derivation — it is clamped to
/// `.server(.unknown)`, because `.onDevice` disables the gate entirely and
/// taking an unverifiable party's word for "this never leaves the device" is
/// the one misdeclaration that leaks silently (Principle 3). A genuinely
/// on-device custom model is declared by the ADOPTER at the wiring site, via
/// the `destination:` argument to `TainlockGuardedModel.init` — an
/// unmistakable local decision, not a value inherited from a dependency.
/// When unsure, do not conform and take the strict default.
public protocol ModelDestinationDeclaring {
    /// The server class this model's generation leaves for. A returned
    /// `.onDevice` is clamped to `.server(.unknown)` by derivation (see the
    /// type note); use `init(destination:)` to vouch for on-device locally.
    var tainlockModelDestination: GuardedModelDestination { get }
}

// MARK: - What one generation request exposes

/// The screenable content of one generation request, as the executor seam
/// exposes it: the transcript's text segments, the enabled tools' rendered
/// definitions (name, description, schema text — model-visible text that
/// leaves the device with the request), and a COUNT of segments the
/// rendering could not read as text (image attachments, non-textual data
/// payloads, unknown kinds). The count exists so unscannable content is
/// evidence, never silence. Textual data payloads (SDK 27.2) are rendered
/// INTO ``transcriptSegments`` — see ``textualDataContent(contentType:content:)``.
///
/// **Does not contain** the request's `generationOptions` or `metadata`:
/// the seam exposes them, but they are host/SDK-authored configuration, not
/// session content — they are NOT screened, and the decorator's docs say so.
public struct GuardedModelRequestContext: Sendable {
    /// Text of every transcript segment, in transcript order.
    public var transcriptSegments: [String]
    /// Rendered definition text of every enabled tool.
    public var toolDefinitionTexts: [String]
    /// Segments (image attachments, non-textual data, unknown kinds) the
    /// rendering could not read.
    public var unscannableSegmentCount: Int
    /// Rendered request and entry METADATA (SDK 27.2: request, prompt,
    /// response, reasoning and tool-call metadata, and the `metadata` of
    /// data entries and data attachments), one text per metadata source.
    /// Kept APART from `transcriptSegments` on purpose: metadata is host
    /// bookkeeping — ids, timestamps — and takes a narrower egress screen
    /// (injection scan, canary check, and only the card/IBAN/API-key/JWT/
    /// e-mail detector kinds; P52-F6) because the full screen misreads
    /// epoch timestamps as phone numbers and ULIDs as secrets. Internal:
    /// set by the SDK glue only.
    var metadataTexts: [String] = []

    public init(
        transcriptSegments: [String],
        toolDefinitionTexts: [String] = [],
        unscannableSegmentCount: Int = 0
    ) {
        self.transcriptSegments = transcriptSegments
        self.toolDefinitionTexts = toolDefinitionTexts
        // A negative count cannot mean anything; clamp rather than trap.
        self.unscannableSegmentCount = max(0, unscannableSegmentCount)
    }

    /// The text of a typed data payload (the SDK 27.2 `Transcript.DataEntry`
    /// and `Transcript.DataAttachment` carry a declared `UTType` and raw
    /// bytes), or `nil` when the payload must count as UNSCANNABLE.
    ///
    /// Textual means BOTH: the declared type conforms to `public.text`, AND
    /// the bytes decode as UTF-8. Neither alone suffices. A declared text
    /// type whose bytes do not decode (UTF-16 text, a mislabelled binary, a
    /// truncated sequence) is unscannable — never skipped, never decoded
    /// with replacement characters, because a lossy decode is text the model
    /// never saw and the scan would be judging the wrong thing. Bytes that
    /// happen to decode under a non-text type stay unscannable too: the
    /// declared type is what the receiving model is told, and guessing
    /// past it is how a renderer and a model end up reading different
    /// content.
    ///
    /// **Guarantees:** a non-`nil` result is exactly the payload's bytes as
    /// UTF-8 text, and it is scanned like every other segment — the caller
    /// appends it to ``transcriptSegments``, so it rides the per-segment
    /// ledger, the label-independent `ModelSessionTaint` scan (bounded by
    /// `ScanInputBudget`, the overflow itself a signal), and for a server
    /// destination the joined egress screen.
    /// **Does not guarantee:** that a model interprets the text the way the
    /// scan does (formats such as RTF or HTML are scanned as their raw
    /// markup); anything about the payload's `metadata`, which is not
    /// rendered.
    static func textualDataContent(contentType: UTType, content: Data) -> String? {
        guard contentType.conforms(to: .text) else { return nil }
        return String(data: content, encoding: .utf8)
    }
}

// MARK: - The per-session scan ledger

/// Remembers which transcript segments have already been scanned into the
/// session taint, keyed on a SHA-256 of the segment text, so an append-only
/// transcript costs one scan per NEW segment instead of one scan of the
/// whole history per turn (the whole-history rescan would be quadratic over
/// the session in attacker-growable content, and would eventually cross the
/// scan budget on sheer benign length — a manufactured `.inputOversized`).
///
/// **Guarantees:** skipping a remembered segment changes nothing — the scan
/// is a pure function and its findings were already unioned into the
/// session, so a skip can never lose a signal. The memory is bounded
/// (`maxRememberedSegments`); past the cap the OLDEST digests are evicted
/// and their segments simply re-scan on reappearance — degradation is
/// re-work, never a skipped scan. **Does not guarantee:** cost linearity
/// for a transcript rewritten wholesale every turn (each rewrite re-scans;
/// each segment stays individually bounded by `ScanInputBudget`); nor does
/// it reunite a marker STRADDLING two segments — each segment is scanned in
/// isolation, so a needle split across a boundary is not recorded into the
/// ratchet HERE. That reuniting is the GATE's job, not the ledger's: every
/// server handoff re-scans the joined outbound context (separators, the
/// join included, collapse before needle matching), so a straddle is DETECTED
/// at the gate — surfaced on the handoff's audit record — even though this
/// per-segment feed missed it (pinned by `GuardedModelBoundaryTests` M12).
/// This ledger only advances the session ratchet's coverage; it is never the
/// sole screen on an egress.
///
/// **What it sees is the per-inference VIEW.** The executor request carries
/// the history after any `historyTransform` (PLATFORM_ASSUMPTIONS.md §12b,
/// observed on macOS 27.2.1). So text a transform REMOVES is not scanned
/// here until some later view carries it, and text a transform INSERTS is
/// scanned once per distinct content (a constant insertion costs one scan
/// for the session; text that varies per inference costs one bounded scan
/// per inference, tool-loop iterations included). This matches the
/// ratchet's rule — it records what the model read — and the egress screen
/// likewise inspects exactly the view that leaves.
actor TranscriptScanLedger {
    static let maxRememberedSegments = 4096

    /// What one batch admission observed: the segments to scan, and whether
    /// the transcript looks REWRITTEN rather than appended-to.
    struct Admission {
        let fresh: [String]
        let rewriteObserved: Bool
    }

    private var seen: Set<Data> = []
    private var order: [Data] = []
    private var previousSegmentCount = 0
    private var everAdmitted = false
    private var previousUnscannableCount = 0

    /// The subset of `segments` not yet scanned, remembered as scanned.
    /// Duplicate text within one batch is admitted once.
    ///
    /// The rewrite observation is the compaction tell an append-only
    /// transcript cannot produce: unseen segments arriving WITHOUT growth
    /// (the steady-state rolling window — count constant, content sliding),
    /// or a shrink (entries dropped). **Does not guarantee** detection of a
    /// rewrite masked by net growth (drop two, append three), or of an
    /// eviction-forced re-scan on a transcript past the remembered-segment
    /// cap misreading as "unseen" — both directions cost only a log line,
    /// never a gating change: taint is session-scoped and survives every
    /// rewrite regardless (see `CompactionBoundary.swift`).
    func admitting(_ segments: [String]) -> Admission {
        var fresh: [String] = []
        for text in segments {
            let digest = Data(SHA256.hash(data: Data(text.utf8)))
            guard !seen.contains(digest) else { continue }
            seen.insert(digest)
            order.append(digest)
            if order.count > Self.maxRememberedSegments {
                seen.remove(order.removeFirst())
            }
            fresh.append(text)
        }
        let rewriteObserved = everAdmitted
            && (segments.count < previousSegmentCount
                || (!fresh.isEmpty && segments.count <= previousSegmentCount))
        previousSegmentCount = segments.count
        everAdmitted = true
        return Admission(fresh: fresh, rewriteObserved: rewriteObserved)
    }

    /// The subset of `texts` not yet scanned, remembered as scanned — for
    /// METADATA texts. Shares the seen-set (one digest space, one bound) but
    /// deliberately not the rewrite observation: metadata is not transcript
    /// history, and counting it there would make every metadata change read
    /// as a compaction.
    func admittingMetadata(_ texts: [String]) -> [String] {
        var fresh: [String] = []
        for text in texts {
            let digest = Data(SHA256.hash(data: Data(("metadata\u{0}" + text).utf8)))
            guard !seen.contains(digest) else { continue }
            seen.insert(digest)
            order.append(digest)
            if order.count > Self.maxRememberedSegments {
                seen.remove(order.removeFirst())
            }
            fresh.append(text)
        }
        return fresh
    }

    /// The previous request's unscannable count, when `count` differs from
    /// it — `nil` when it is unchanged. The on-device path logs a CHANGE,
    /// not every request: content the renderer cannot read (an image
    /// attachment) stays in the transcript for the rest of the session, and
    /// one line per turn would flood the session's bounded log and shed
    /// the entries an auditor needs. A change in either direction is
    /// logged — a drop means unreadable content left the context, which is
    /// as much a part of the record as its arrival.
    func unscannableCountChange(to count: Int) -> Int? {
        let previous = previousUnscannableCount
        previousUnscannableCount = count
        return count == previous ? nil : previous
    }
}

// MARK: - The boundary

/// Screens one wrapped-model generation request and forwards it only if the
/// screen admits. This is the decorator's brain: `TainlockGuardedModel`'s
/// executor calls ``screenAndForward(_:forward:)`` with the rendered request
/// and the call into the wrapped executor as `forward`.
///
/// **Guarantees:** for a `.server` destination the forward runs only after
/// ``ModelHandoffGate/guardHandoff(of:to:session:sessionReadPrivateData:endpoint:provenance:summary:perform:)``
/// admits — same policy table, same egress screen, same audit trail, same
/// staleness binding as a hand-written handoff; a screening failure of any
/// kind refuses rather than forwards; unscannable segments count as
/// private-data evidence (unknown content leaving resolves strict); the
/// bookkeeping scan records BOTH signal classes into the session taint
/// label-independently, per NEW segment, each segment separately bounded.
/// **Does not guarantee:** inspection of streamed output in the turn that
/// produces it (write-only channel — see the header), screening of
/// generation options or request metadata, or anything about a model call
/// that does not pass through a decorator wired to this boundary.
public struct GuardedModelBoundary: Sendable {
    let gate: ModelHandoffGate
    let destination: GuardedModelDestination
    let session: ModelSessionTaint
    let sessionReadPrivateData: Bool
    private let ledger = TranscriptScanLedger()

    /// - Parameters:
    ///   - gate: the handoff gate to route server-bound requests through.
    ///     Its policy, inspector, and budget apply exactly as for any
    ///     hand-written handoff.
    ///   - destination: where the wrapped model actually runs. When in
    ///     doubt, `.server(.unknown)` — the strictest reading — never a
    ///     guessed class.
    ///   - session: the session taint the boundary records into and gates
    ///     against.
    ///   - sessionReadPrivateData: the caller's standing declaration that
    ///     the session was exposed to private data beyond what the context
    ///     scan can see. OR-ed with detection — `false` cannot suppress a
    ///     detected secret.
    public init(
        gate: ModelHandoffGate,
        destination: GuardedModelDestination,
        session: ModelSessionTaint,
        sessionReadPrivateData: Bool = false
    ) {
        self.gate = gate
        self.destination = destination
        self.session = session
        self.sessionReadPrivateData = sessionReadPrivateData
    }

    /// Whether a prewarm request may reach the wrapped executor. A prewarm
    /// carries the transcript, and the SDK hook is synchronous and
    /// non-throwing — it cannot await a checkpoint, so it cannot be gated.
    /// On-device that is harmless (nothing leaves); for every server or
    /// unknown destination the prewarm is DROPPED, trading warm-start
    /// latency for not leaking a transcript around the gate.
    public var forwardsPrewarm: Bool { destination == .onDevice }

    /// Screen one generation request, then run `forward` (the call into the
    /// wrapped executor) if the screen admits.
    ///
    /// Order is deliberate: the bookkeeping scan runs FIRST, so markers in
    /// the request itself escalate the very decision that gates it — and a
    /// NEW escalating marker advances the exposure generation before the
    /// gate captures it, invalidating any in-flight sibling decision
    /// instead of this one.
    @discardableResult
    public func screenAndForward<Output: Sendable>(
        _ context: GuardedModelRequestContext,
        forward: () async throws -> Output
    ) async throws -> Output {
        // Bookkeeping: canonicalize + scan each segment not yet seen, each
        // separately bounded, recording both signal classes at the session's
        // CURRENT exposure (the boundary has no provenance knowledge — it
        // must not raise the ratchet, and `expose` at the current level
        // cannot; detection is label-independent regardless).
        let admission = await ledger.admitting(context.transcriptSegments)
        // A request history that changed WITHOUT growing was compacted,
        // rewritten, or transformed for this inference (a summarization
        // splice, a trim, or a `historyTransform` view such as a steady-state
        // rolling window — the executor request carries the VIEW, not the
        // session's stored transcript; PLATFORM_ASSUMPTIONS.md §12b).
        // Legibility only — no gating change: exposure and signals are
        // session-scoped, so the rewrite carried them already. The log line
        // is what lets an auditor line the session's taint up against a
        // transcript that no longer shows where it came from.
        //
        // NAMED LIMIT: a per-inference view fires this on EVERY inference,
        // tool-loop iterations included, and the session's `exposureLog` is
        // capped (oldest dropped, the drop counted). A long session under a
        // rolling window can push older evidence lines out of that log. The
        // signal sets and the audit chain are unaffected; only the log's
        // reach back in time shrinks. Left as is (P54): rate-limiting it is a
        // behaviour change for separate work.
        if admission.rewriteObserved {
            await session.noteSessionEvent(
                "transcript-rewrite observed (guarded-model boundary): "
                    + "\(context.transcriptSegments.count) segment(s), "
                    + "\(admission.fresh.count) unseen, no growth — the request's "
                    + "history was compacted, rewritten, or transformed for this "
                    + "inference; taint is session-scoped and carried")
        }
        let fresh = admission.fresh
        if !fresh.isEmpty {
            let exposure = await session.exposure
            for text in fresh {
                await session.expose(
                    text: text,
                    trust: exposure,
                    origin: "guarded-model outbound scan")
            }
        }
        // Metadata gets the same label-independent INJECTION scan into the
        // session ratchet as any segment (P52-F6), on every destination, so
        // a marker smuggled through metadata constrains what the model may
        // do next even on-device. The PII/canary screens are egress-only and
        // run in the handoff below.
        let freshMetadata = await ledger.admittingMetadata(context.metadataTexts)
        if !freshMetadata.isEmpty {
            let exposure = await session.exposure
            for text in freshMetadata {
                await session.expose(
                    text: text,
                    trust: exposure,
                    origin: "guarded-model outbound metadata scan")
            }
        }

        switch destination {
        case .onDevice:
            // Not an egress crossing: no gate, no sheet, no audit event.
            // The scan above is the whole job — except for what it could
            // not read. Content the renderer cannot read (image
            // attachments, non-textual data, unknown kinds) raises no
            // signal, and on this path it is NOT private-data evidence
            // either, so without this line it would leave no trace at all.
            // Recorded as a session EVENT only (P53 Item 2b, option 2):
            // exposure, both signal sets, and the exposure generation are
            // untouched — `noteSessionEvent` cannot reach them — so a
            // session's exposure still means what it meant. Logged on
            // CHANGE, so a long-lived attachment costs one line, not one per
            // turn of a bounded log.
            if let previous = await ledger.unscannableCountChange(
                to: context.unscannableSegmentCount) {
                await session.noteSessionEvent(
                    "unscannable-content (guarded-model boundary, on-device): "
                        + "\(context.unscannableSegmentCount) segment(s) the screen could "
                        + "not read (was \(previous)) — not scanned, not evidence on this "
                        + "path; exposure unchanged")
            }
            return try await forward()

        case .server(let server):
            // Everything the request would carry off-device, rendered for
            // the screen: transcript first, then tool definitions (their
            // descriptions and schemas are model-visible text that leaves
            // with the request — a smuggling channel if unscreened).
            let rendered = (context.transcriptSegments + context.toolDefinitionTexts)
                .joined(separator: "\n")
            let unscannable = context.unscannableSegmentCount
            return try await gate.guardHandoff(
                of: rendered,
                metadata: context.metadataTexts.joined(separator: "\n"),
                to: server,
                session: session,
                // Content the rendering cannot read is unknown content
                // leaving the device: evidence, never silence.
                sessionReadPrivateData: sessionReadPrivateData || unscannable > 0,
                provenance: unscannable > 0
                    ? ["unscannable-segments: \(unscannable) "
                        + "(counted as private-data evidence — content the "
                        + "screen could not read is leaving the device)"]
                    : []
            ) { _ in
                try await forward()
            }
        }
    }
}
