// SPDX-License-Identifier: Apache-2.0
//
//  SystemSurfaceIngestion.swift
//  Tainlock
//
//  The WWDC26 system-surface front doors. Onscreen awareness, Siri personal
//  context, Vision OCR and Spotlight results, and Foundation Models system
//  tools all hand an app text it did not author — and because the SYSTEM
//  delivered it, the common developer error is treating it as first-party.
//  It is not: screen context is whatever app happens to be frontmost, a
//  personal-context snippet quotes content other people wrote, and a system
//  tool's web result is exactly as hostile as fetching the page yourself.
//
//  `SystemSurfaceBoundary` gives each surface an explicit, correctly-labelled
//  front door: text ingests canonicalize → injection-scan (the same
//  label-independent pipeline as every other boundary) and is tainted at the
//  surface's documented level. There is deliberately NO trust parameter — the
//  only optional knob is a FLOOR that can tighten, never loosen. A developer
//  who disagrees with a label can raise it only through the sanctioned,
//  provenance-logged `declassify(_:reason:via:)` path — visibly, never
//  silently.
//
//  HONEST LIMITS (Principle 2):
//   • Tainlock does not integrate with these system frameworks. It labels
//     whatever text the HOST obtained from them; text handed to a model
//     directly bypasses this boundary exactly as any raw string bypasses
//     `Tainted`. `Assurance` TLK003/TLK010/TLK012 flag the shapes of that
//     misuse it can see.
//   • The injection scan is presence-based and deterministic; novel phrasing
//     passes it. The GATE — not the scanner — is the boundary: an undetected
//     payload still enters the session at the surface's label.
//   • PII/secrets screening is the detective layer's job: run
//     `TainlockDetect.SensitiveDataDetector` over the ingested value where
//     the content may feed egress or capability derivation.
//

import Foundation

/// A system surface that delivers text the app did not author (the WWDC26
/// ingestion surfaces). Each case documents its label with a one-line
/// justification; the label is a property of the SURFACE, not a parameter —
/// see ``SystemSurfaceBoundary``.
public enum SystemSurface: String, Sendable, Codable, CaseIterable {
    /// Onscreen-awareness / screen-context content: `.untrusted` — the screen
    /// shows arbitrary third-party app content (a web page, a message thread),
    /// pixel-provenance unknown, exactly like a screenshot (`MediaKind`).
    case screenContext

    /// A Siri AI personal-context snippet: `.userProvided` at MOST, never
    /// `.trusted` — the system assembled it FROM the user's data, but the user
    /// did not type it in this session, and the underlying content (emails,
    /// invites, messages) was largely authored by OTHER people. `.trusted`
    /// would let a hostile calendar invite quoted into a snippet count as
    /// first-party. Pass `floor: .untrusted` when a snippet is known to quote
    /// external content wholesale.
    case siriPersonalContext

    /// A Vision-framework OCR result fed into a session: `.untrusted` — the
    /// P20 rule (`MediaBoundary`: extracted text is untrusted content that
    /// took a detour through pixels) extended to the system tool. This is the
    /// surface for the system-shipped `OCRTool` (iOS 27; verified on 27.2,
    /// `_Vision_FoundationModels`; PLATFORM_ASSUMPTIONS.md §12).
    case visionOCR

    /// A Spotlight system-tool result: `.untrusted` — the index holds content
    /// authored by arbitrary senders (mail bodies, documents, messages), and
    /// the semantic-search RAG shape retrieves exactly the content a query
    /// resembles, which is what a planted document optimizes for. This is the
    /// surface for the system-shipped `SpotlightSearchTool` (iOS 27; verified on 27.2,
    /// `_CoreSpotlight_FoundationModels`; PLATFORM_ASSUMPTIONS.md §12).
    case spotlightResult

    /// A machine-decoded barcode/QR payload fed into a session: `.untrusted`
    /// — the payload was authored by whoever printed the code, a classic
    /// hostile carrier (a QR code on a poster is a URL or text chosen by a
    /// stranger). This is the surface for the system-shipped
    /// `BarcodeReaderTool` (iOS 27; verified on 27.2, `_Vision_FoundationModels`;
    /// PLATFORM_ASSUMPTIONS.md §12).
    case barcodePayload

    /// A web or tool result surfaced through a Foundation Models system tool:
    /// `.untrusted` — a system-run fetch is still someone else's content.
    /// The GENERAL rule, and the catch-all for system tools without a named
    /// surface: any system-shipped tool whose output originates outside the
    /// app ingests `.untrusted`, because "the system delivered it" says who
    /// CARRIED the content, never who AUTHORED it.
    case foundationModelsToolResult

    /// The documented trust label for text from this surface. There is no
    /// stricter-than-documented case to miss: every surface except
    /// ``siriPersonalContext`` is `.untrusted`, and nothing is `.trusted`.
    public var trust: TrustLevel {
        self == .siriPersonalContext ? .userProvided : .untrusted
    }

    /// Human-readable surface name used in the provenance note.
    var originDescription: String {
        switch self {
        case .screenContext: "onscreen third-party content"
        case .siriPersonalContext: "Siri personal-context snippet"
        case .visionOCR: "Vision OCR result"
        case .spotlightResult: "Spotlight system-tool result"
        case .barcodePayload: "barcode/QR payload"
        case .foundationModelsToolResult: "Foundation Models system-tool result"
        }
    }
}

/// One piece of system-delivered text after the boundary has processed it.
/// Everything here is a deterministic function of the text and the declared
/// surface — no model, no I/O.
public struct IngestedSystemText: Sendable {
    /// The text, canonicalized and tainted at the surface's documented level
    /// (or stricter, if a `floor` raised it), with the surface and the
    /// canonicalization evidence in its provenance chain.
    public let value: Tainted<String>

    /// Which surface the text came from. Attribution only — the label was
    /// already applied structurally.
    public let surface: SystemSurface

    /// What canonicalization observed. Pass to `guardAction(canonicalization:)`.
    public let canonicalization: Set<CanonicalizationSignal>

    /// Injection markers the deterministic scanner found in the canonicalized
    /// text. Pass to `guardAction(injectionSignals:)` (or merge into the
    /// session's signal set) — the escalating subset can raise the
    /// disposition; the rest are recorded evidence.
    public let injectionSignals: Set<InjectionSignal>

    /// The full provenance chain of ``value`` — surface attribution first.
    public var provenance: [String] { value.provenance }
}

/// Deterministic ingestion for text a system surface delivered (see the file
/// header for the full contract and honest limits).
///
/// **Guarantees:** every ingested value carries the surface's documented trust
/// or stricter — there is no parameter, surface, or content that can produce
/// a better label (`.trusted` is unrepresentable here, not merely
/// discouraged); processing is deterministic and model-free (canonicalize →
/// injection-scan, label-independent — `.siriPersonalContext` is scanned
/// exactly like `.screenContext`); input is bounded by ``ScanInputBudget``
/// with the overflow surfaced as `inputOversized`, never silently dropped;
/// a hostile source label is canonicalized, flattened, and bounded before it
/// can reach a provenance note.
///
/// **Does not guarantee:** anything about text that bypasses `ingest`,
/// detection of novel injection phrasing (presence-based tier — see
/// `Redactor`), or PII screening (run `SensitiveDataDetector` separately).
public struct SystemSurfaceBoundary: Sendable {
    private let canonicalizer = Canonicalizer()
    private let redactor = Redactor()

    public init() {}

    /// Process one piece of system-delivered text. Deterministic, in order:
    /// canonicalize (bounded — see ``ScanInputBudget``), scan the canonical
    /// text for injection markers, and taint at
    /// `max(surface.trust, floor)` with the surface stamped into provenance.
    ///
    /// - Parameters:
    ///   - raw: the text exactly as the host received it from the surface.
    ///   - surface: which system surface delivered it. Decides the label.
    ///   - label: an optional human-readable source label for the audit trail
    ///     (a frontmost-app name, a result title). Treated as hostile — it
    ///     arrives with the content it names — and canonicalized, flattened,
    ///     and bounded before entering provenance.
    ///   - floor: the MINIMUM taint of the result — `max(surface.trust,
    ///     floor)`, so the parameter can only tighten (strictest wins), never
    ///     loosen. The default (`.trusted`) is the identity floor: the
    ///     surface's documented label stands.
    public func ingest(
        _ raw: String,
        from surface: SystemSurface,
        label: String? = nil,
        floor: TrustLevel = .trusted
    ) -> IngestedSystemText {
        let canonical = canonicalizer.canonicalize(raw)
        let injection = Set(redactor.scan(canonical.text))

        // The sanitized label is quoted with ASCII apostrophes; any apostrophe
        // INSIDE the label becomes U+2019 (visually similar, structurally
        // distinct — NFKC does not fold it back), so a hostile label cannot
        // close the quote and impersonate the surrounding note text.
        let labelPart = label.map {
            " '\(PersistedTaintFormat.sanitizedNote($0).replacingOccurrences(of: "'", with: "\u{2019}"))'"
        } ?? ""
        var provenance = [
            "\(surface.originDescription)\(labelPart) (system-surface ingestion)",
            canonical.signals.isEmpty
                ? "canonicalized: clean"
                : "canonicalized: \(canonical.signals.map(\.rawValue).sorted().joined(separator: ", "))",
        ]

        let effective = max(surface.trust, floor)
        if effective > surface.trust {
            provenance.append(
                "system-surface floor: raised \(surface.trust) to \(effective)")
        }

        return IngestedSystemText(
            value: Tainted(
                canonical.text,
                trust: effective,
                provenance: provenance,
                canonicalizationSignals: canonical.signals),
            surface: surface,
            canonicalization: canonical.signals,
            injectionSignals: injection)
    }
}
