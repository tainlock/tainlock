// SPDX-License-Identifier: Apache-2.0
//
//  ScanInputBudget.swift
//  Sentinel
//
//  The input-size bound on the untrusted scanning path. Every deterministic
//  inspection stage — canonicalization, injection scan, sink strip, PII
//  detection, egress screening — is linear in its input, but linear in an
//  UNBOUNDED input is still a denial-of-service: an attacker who can put a
//  hundred-megabyte string in front of the pipeline stalls the very guard
//  whose job is to stand between that attacker and an action. A guardrail
//  that can be stalled or memory-exhausted by a large hostile input IS the
//  denial-of-service (THREAT_MODEL.md, "guardrail self-DoS").
//
//  DESIGN RULE (the part that keeps the bound from becoming a bypass):
//  content beyond the bound is UNSCANNED, so an attacker can pad junk up to
//  the bound and place the payload after it. Truncate-and-pass-silently would
//  therefore be a bypass, not a bound. Instead the overflow itself is a
//  deterministic signal — ``CanonicalizationSignal/inputOversized`` — and
//  oversized untrusted input is treated AT LEAST as severely as input with a
//  detected injection signal: `Policy.strictDefault` escalates it to a
//  confirmation (`Rule.oversizedInputRequiresConfirmation`), and
//  `Sentinel.guardAction` additionally enforces that escalation as a
//  MANDATORY floor, so a custom policy that omits the rule cannot miss it.
//  Scanning then proceeds on the bounded prefix, so the pipeline still sees
//  what it can.
//

import Foundation

/// The configurable maximum input size for the untrusted scanning path.
///
/// **Guarantees:** ``bounded(_:)`` returns a prefix of at most ``maxUTF8Bytes``
/// UTF-8 bytes, cut on a grapheme (`Character`) boundary, and says whether it
/// cut anything. The same input always produces the same output.
///
/// **Does not guarantee:** anything about the tail. Content beyond the bound
/// is UNSCANNED — no canonicalization, no injection scan, no PII detection
/// ever sees it — which is exactly why a cut must surface as
/// ``CanonicalizationSignal/inputOversized`` and escalate, never pass
/// silently (see the file header). The tail is also DROPPED from the bounded
/// text, so downstream consumers are never handed more content than was
/// scanned.
///
/// The default is 256 KiB of UTF-8, chosen from both directions:
///
///  • **Large enough** that realistic agent-consumed text does not trip it —
///    256 KiB is roughly 50 000 words, well past a long email thread, an
///    extracted web page, or a tool result.
///  • **Small enough** that a full-budget hostile input cannot stall the
///    guard. `RegexWorstCaseTests.defaultBudgetWorstCase` (SentinelBenchmarks,
///    run by the CI performance job on a release build) measures the four
///    shapes that maximize different cost terms — a single mega-grapheme, a
///    full budget of distinct ASCII, invisible-dense text, and NFKC input that
///    expands ~18× — at this exact budget, against a ceiling sized to catch a
///    superlinear regression rather than a slow machine.
///
/// Hosts that legitimately ingest larger documents (book-length OCR) should
/// raise the bound deliberately and re-run that measurement, or split the
/// document upstream. The friction of the escalation is the designed cost of
/// the unscanned tail, not an accident.
public struct ScanInputBudget: Sendable, Equatable {
    /// Maximum UTF-8 bytes the scanning path will inspect. Clamped to `>= 0`;
    /// a smaller value is stricter (more inputs escalate), never weaker.
    public let maxUTF8Bytes: Int

    public init(maxUTF8Bytes: Int) {
        self.maxUTF8Bytes = max(0, maxUTF8Bytes)
    }

    /// The default bound (256 KiB). See the type docs for the justification.
    public static let `default` = ScanInputBudget(maxUTF8Bytes: 256 << 10)

    /// Cut `text` to at most ``maxUTF8Bytes`` UTF-8 bytes on a grapheme
    /// boundary. Returns the (possibly identical) bounded text and whether
    /// anything was cut. The common case — text within the bound — makes no
    /// copy.
    ///
    /// The cut lands on a grapheme (`Character`) boundary — see
    /// ``cutIndex(in:)``, which decides it. A grapheme boundary is also a
    /// scalar boundary, so the prefix is always valid Unicode: a mid-scalar
    /// cut would manufacture replacement characters in the text every later
    /// stage scans. Do not "simplify" this to a scalar walk; a String cannot
    /// be sliced at a scalar-but-not-grapheme index without trapping, and a
    /// trap inside the gate is an attacker-aimable crash.
    package func bounded(_ text: String) -> (text: String, truncated: Bool) {
        guard let cut = cutIndex(in: text) else { return (text, false) }
        return (String(text[..<cut]), true)
    }

    /// The index where the cut lands when `text` exceeds the bound, or `nil`
    /// when the whole text fits. Exposed (package) for consumers that must
    /// keep working in the ORIGINAL string's index space — e.g.
    /// `SensitiveDataDetector`, whose spans index the exact string the caller
    /// passed — where a truncated COPY would produce untransferable indices.
    ///
    /// The cut lands on a grapheme (`Character`) boundary: a scalar-aligned
    /// but mid-grapheme index is not safe to slice a `String` with. Dropping a
    /// partial grapheme can only SHRINK the scanned prefix — the strict
    /// direction — and what it drops is tail, which is already declared
    /// unscanned.
    ///
    /// ONE FORWARD PASS, bounded by the budget rather than by the input. The
    /// obvious implementation — index the byte limit, then walk backwards to a
    /// grapheme boundary — is quadratic on the input that matters most: a
    /// single adversarial mega-grapheme (`"a"` followed by 250 000 combining
    /// marks is ONE `Character`), where each boundary test re-segments from the
    /// start of that grapheme. The fuzzer hung on exactly that shape, which is
    /// the joke this control cannot afford: a denial-of-service inside the
    /// denial-of-service defence. Walking forward touches at most
    /// `maxUTF8Bytes` of graphemes, plus the segmentation of the one grapheme
    /// that straddles the limit — linear, once.
    package func cutIndex(in text: String) -> String.Index? {
        // O(1) on a native Swift string (UTF-8 is the storage form).
        guard text.utf8.count > maxUTF8Bytes else { return nil }
        var used = 0
        var index = text.startIndex
        while index < text.endIndex {
            let size = text[index].utf8.count
            // A single grapheme larger than the whole budget cuts at the
            // start: an empty scanned prefix, still marked truncated. Strict,
            // never weaker — and never a mid-grapheme index.
            if used + size > maxUTF8Bytes { break }
            used += size
            index = text.index(after: index)
        }
        return index
    }
}
