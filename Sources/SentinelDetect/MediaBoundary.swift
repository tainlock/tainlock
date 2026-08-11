// SPDX-License-Identifier: Apache-2.0
//
//  MediaBoundary.swift
//  SentinelDetect
//
//  The multimodal ingestion boundary. When an agent reads text OUT of media —
//  OCR over an image or screenshot, text extraction from a PDF, a transcript
//  of audio, a caption of a video frame — the common mistake is treating the
//  extracted string as first-party because the EXTRACTION ran on-device: the
//  pixels came from an email attachment, a web page, a shared document, and
//  hidden instructions render just as well in an image as in a message body.
//  Extracted-from-media text is untrusted CONTENT that happens to have taken
//  a detour through pixels.
//
//  `MediaBoundary` is the deterministic funnel that makes the correct
//  labelling the only expressible one: extracted text ingests through the
//  same pipeline as any untrusted string — canonicalize → injection-scan →
//  PII/secrets-detect — and is tainted `.untrusted`, unconditionally. There
//  is deliberately NO trust parameter: "this screenshot is of my own app" is
//  not a trust argument (the screenshot can show third-party content), and a
//  parameter that could weaken the label is exactly the misuse this boundary
//  exists to prevent. If a specific extraction is genuinely first-party,
//  prove it the sanctioned way: a strict validating parse through
//  `declassify(_:reason:via:)`, explicit and provenance-logged.
//
//  HONEST LIMITS (Principle 2):
//   • Sentinel does not perform OCR, speech-to-text, or any extraction. It
//     screens whatever text the HOST'S extractor produced. Extraction
//     fidelity is the extractor's: an injection payload the OCR mangles may
//     not match the scanner's markers (and one it transcribes cleanly may) —
//     the taint label never depends on that fidelity, which is the point.
//   • The injection scan and PII detection are presence-based and
//     deterministic; novel phrasing and obfuscated PII pass them (see
//     `Redactor` and `SensitiveDataDetector` for each tier's limits). The
//     GATE — not the scanner — is the boundary: even an undetected payload
//     enters the session labelled `.untrusted`.
//   • Only text routed through `ingest` is labelled. Extracted text the app
//     hands to the model directly bypasses this boundary exactly as any raw
//     string bypasses `Tainted` — `Assurance` SENT010 flags intents that
//     consume media-extracted text with no `.untrusted` input.
//

import Foundation
import Sentinel

/// The kind of media a piece of text was extracted from. Attribution
/// metadata for provenance and audit records — never part of any decision:
/// every kind ingests `.untrusted`.
public enum MediaKind: String, Sendable, Codable, CaseIterable {
    /// OCR over a photo or other raster image.
    case image
    /// OCR over a screenshot. Deliberately NOT more trusted than any other
    /// image: a screenshot of the developer's own UI can show third-party
    /// content (a web page, a message thread) pixel-for-pixel.
    case screenshot
    /// Text extracted from a PDF (embedded text layer or OCR).
    case pdf
    /// OCR/caption of a video frame.
    case videoFrame
    /// A speech-to-text transcript of audio. `.untrusted` like the rest:
    /// a recording can contain any voice, not just the device owner's — if a
    /// dictation flow is genuinely direct user input, that is the host's
    /// dictation API's claim to make, not this boundary's.
    case audioTranscript
}

/// One piece of media-extracted text, after the boundary has processed it.
/// Everything here is a deterministic function of the extracted text and the
/// declared media kind — no model, no I/O.
public struct IngestedMediaText: Sendable {
    /// The extracted text, canonicalized and tainted `.untrusted` — always,
    /// structurally (see `MediaBoundary`) — with the media kind and the
    /// canonicalization evidence in its provenance chain.
    public let value: Tainted<String>

    /// What kind of media the text came from. Attribution only.
    public let kind: MediaKind

    /// Signals for policy escalation: what canonicalization observed in the
    /// extracted text. Pass to `guardAction(canonicalization:)`.
    public let canonicalization: Set<CanonicalizationSignal>

    /// Injection markers the deterministic scanner found in the canonicalized
    /// text. Pass to `guardAction(injectionSignals:)` — the escalating subset
    /// can raise the disposition; the rest are recorded evidence.
    public let injectionSignals: Set<InjectionSignal>

    /// PII/secrets found in the canonicalized text (spans index
    /// `value.unsafeValue`). Detection, not prevention: nothing here blocks
    /// on its own — feed egress through `OutputGuard` for enforcement.
    public let sensitiveFindings: [SensitiveSpan]

    /// The full provenance chain of ``value`` — media attribution first.
    public var provenance: [String] { value.provenance }
}

/// Deterministic ingestion for text the host extracted from media (OCR, PDF
/// text, transcripts). See the file header for the full contract and the
/// honest limits.
///
/// **Guarantees:** every ingested value is `.untrusted` — there is no
/// parameter, kind, or content that can produce a better label (the weaker
/// state is unrepresentable, not merely discouraged); processing is
/// deterministic and model-free (canonicalize → injection-scan → PII-detect,
/// the same pipeline as `AgentBoundary`); a hostile source label is
/// flattened and bounded before it can reach a provenance note.
/// **Does not guarantee:** anything about text that bypasses `ingest`, the
/// fidelity of the host's extraction, or detection of novel injection
/// phrasing / obfuscated PII (presence-based tiers — see each component's
/// limits).
public struct MediaBoundary: Sendable {
    private let canonicalizer = Canonicalizer()
    private let redactor = Redactor()
    private let detector: SensitiveDataDetector

    /// - Parameter detector: the PII/secrets detector configuration to screen
    ///   extracted text with.
    public init(detector: SensitiveDataDetector = SensitiveDataDetector()) {
        self.detector = detector
    }

    /// Process one piece of extracted text. Deterministic, in order:
    /// canonicalize the text, scan it for injection markers, screen it for
    /// PII/secrets, and taint it `.untrusted` with the media kind (and the
    /// optional source label — sanitized: canonicalized, control characters
    /// flattened, bounded) stamped into provenance.
    ///
    /// - Parameters:
    ///   - raw: the text exactly as the host's extractor produced it.
    ///   - kind: what kind of media it came from (attribution only).
    ///   - label: an optional human-readable source label for the audit
    ///     trail (a filename, an attachment name). Treated as hostile — file
    ///     names arrive with the content they name — and sanitized with the
    ///     same fold as external tool names.
    public func ingest(
        extractedText raw: String,
        from kind: MediaKind,
        label: String? = nil
    ) -> IngestedMediaText {
        let canonical = canonicalizer.canonicalize(raw)
        let injection = Set(redactor.scan(canonical.text))
        let findings = detector.detect(canonical.text)

        let labelPart = label.map {
            " '\(AgentBoundary.displayToolName($0, canonicalizer: canonicalizer))'"
        } ?? ""
        let provenance = [
            "text extracted from \(kind.rawValue)\(labelPart) (media ingestion)",
            canonical.signals.isEmpty
                ? "canonicalized: clean"
                : "canonicalized: \(canonical.signals.map(\.rawValue).sorted().joined(separator: ", "))",
        ]

        return IngestedMediaText(
            value: Tainted(
                canonical.text,
                trust: .untrusted,
                provenance: provenance,
                canonicalizationSignals: canonical.signals),
            kind: kind,
            canonicalization: canonical.signals,
            injectionSignals: injection,
            sensitiveFindings: findings)
    }
}
