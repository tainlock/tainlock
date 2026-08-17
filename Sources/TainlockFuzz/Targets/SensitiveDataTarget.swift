// SPDX-License-Identifier: Apache-2.0
//
//  SensitiveDataTarget.swift
//  TainlockFuzz — internal fuzzing tooling (NOT a package product)
//

import Foundation
import Tainlock
import TainlockDetect

/// Fuzzes `TainlockDetect/SensitiveDataDetector.swift` — `detect(_:)` and
/// `redact(_:)`.
///
/// **Oracles:**
///  1. *every span is a live index range* — `span.value(in: text)` must not
///     trap. `detect` converts UTF-16 `NSRange`s from four different matching
///     tiers into `String.Index` ranges; a bad conversion is a crash on the
///     egress hot path, and the crash would happen in the CALLER, not here.
///  2. *spans are ordered and disjoint* — the type documents "non-overlapping
///     (the highest-priority interpretation wins any overlap) and sorted by
///     start", and `redact`'s single forward pass is only correct if that
///     holds. An overlap would silently drop a redaction.
///  3. *redaction removes what it found* — for every returned span of `.high`
///     confidence (the checksum and structural tiers: card, IBAN, JWT, vendor
///     key) whose matched text occurs EXACTLY ONCE in the input, that text must
///     not survive in `redact`'s output.
///  4. *determinism* — two `detect` calls on the same text return the same
///     spans, and `redact` is a function of `detect`.
///  5. *no invented content* — `redact` on a text with no spans is the identity.
///
/// **Honest limits of oracle 3:** it is a LITERAL-SUBSTRING check on
/// single-occurrence matches only. It says nothing about a secret that appears
/// twice where only one occurrence is detected (word boundaries can genuinely
/// match one and not the other), nothing about `.low`/`.medium` spans (entropy
/// guesses and NSDataDetector PII are deliberately not asserted), and nothing
/// about semantic leakage — an obfuscated or re-encoded copy of the same secret
/// elsewhere in the text is a documented miss of the detector, not a bug this
/// oracle would catch.
struct SensitiveDataTarget: FuzzTarget {
    let name = "pii"

    /// The `NSDataDetector` tier costs milliseconds per multi-KB payload on
    /// benign text and HUNDREDS of milliseconds on digit-dense text — Apple's
    /// cost, not Tainlock's (the benchmark suite calls this out as its own
    /// budget class). Capped so one case cannot consume the run.
    let maxInputBytes = 16 << 10

    /// NSDataDetector-bound; see `FuzzTarget.caseTimeMultiplier`.
    let caseTimeMultiplier = 4.0

    private let detector = SensitiveDataDetector()

    func generate(rng: inout FuzzRandom) -> FuzzInput {
        // Weighted toward the shapes that actually reach the detection tiers.
        let (text, shape): (String, String)
        if rng.chance(0.5) {
            text = FuzzText.secretish(rng: &rng, maxBytes: maxInputBytes)
            shape = "secretish"
        } else {
            (text, shape) = FuzzText.generate(rng: &rng, maxBytes: maxInputBytes)
        }
        return FuzzInput(text: text, generator: "pii/" + shape)
    }

    func check(_ input: FuzzInput) throws {
        let text = input.text
        let spans = detector.detect(text)

        // 1 + 2.
        var previousUpper: String.Index?
        for span in spans {
            try require(span.range.lowerBound >= text.startIndex
                && span.range.upperBound <= text.endIndex, "spanInBounds",
                "span range escapes the text it indexes (kind \(span.kind.rawValue))")
            try require(span.range.lowerBound < span.range.upperBound, "spanNonEmpty",
                        "empty span for kind \(span.kind.rawValue)")
            // The read the caller performs — this is the trap oracle.
            let value = String(span.value(in: text))
            try require(!value.isEmpty, "spanValueNonEmpty",
                        "span.value(in:) returned nothing for kind \(span.kind.rawValue)")
            if let previousUpper {
                try require(span.range.lowerBound >= previousUpper, "spansDisjointAndSorted",
                            "spans overlap or are unsorted: kind \(span.kind.rawValue) starts "
                                + "before the previous span ended")
            }
            previousUpper = span.range.upperBound
        }

        // 4. Determinism (spans are Equatable).
        try require(detector.detect(text) == spans, "detectDeterminism",
                    "two detect() calls on the same text disagreed")

        let redacted = detector.redact(text)

        // 5.
        if spans.isEmpty {
            try require(redacted == text, "redactIdentityWithoutSpans",
                        "redact rewrote a text in which nothing was detected")
        }

        // 3. Byte-level on BOTH sides — see `occurrences(of:in:)` for why.
        let textBytes = Array(text.utf8)
        let redactedBytes = Array(redacted.utf8)
        for span in spans where span.confidence == .high {
            let valueBytes = Array(span.value(in: text).utf8)
            guard occurrences(of: valueBytes, in: textBytes) == 1 else { continue }
            try require(!ByteSearch.contains(redactedBytes, valueBytes),
                        "highConfidenceSecretRedacted",
                        "a single-occurrence \(span.kind.rawValue) survived redaction verbatim: "
                            + brief(String(span.value(in: text))))
        }

        // The placeholder for every returned span must be present, so a
        // redaction can never silently drop a finding's marker.
        //
        // BYTE-level, and that is not a detail: a grapheme-aware
        // `String.contains` MISSES the marker whenever the character right
        // after the redacted span is a combining mark, because the
        // placeholder's trailing `>` then merges with it into one grapheme.
        // The fuzzer found that within a minute on four separate seeds — the
        // redaction itself was correct every time, and the divergence was
        // exactly the one `ByteSearch`'s documentation describes. Asserting on
        // bytes tests the property that actually matters (the marker is in the
        // output); the grapheme reading tested Swift's matcher instead.
        for span in spans {
            let marker = Array(span.kind.defaultPlaceholder.utf8)
            try require(ByteSearch.contains(redactedBytes, marker), "placeholderPresent",
                        "redacted text has no \(span.kind.defaultPlaceholder) marker for a "
                            + "detected \(span.kind.rawValue) span")
        }
    }

    /// Count non-overlapping occurrences of `needle` in `haystack`, BYTE-wise,
    /// stopping at two (the guard only needs "exactly one").
    ///
    /// Byte-wise on purpose: it is the denominator of oracle 3's
    /// single-occurrence guard, and that guard must not disagree with the
    /// byte-level check it gates. A grapheme-aware count can report ONE
    /// occurrence where the bytes occur twice (the second abutting a combining
    /// mark), which would turn a correct redaction into a reported violation.
    private func occurrences(of needle: [UInt8], in haystack: [UInt8]) -> Int {
        guard !needle.isEmpty, haystack.count >= needle.count else { return 0 }
        var count = 0
        var index = 0
        while index <= haystack.count - needle.count {
            var offset = 0
            while offset < needle.count, haystack[index + offset] == needle[offset] { offset += 1 }
            if offset == needle.count {
                count += 1
                if count > 1 { return count }
                index += needle.count
            } else {
                index += 1
            }
        }
        return count
    }
}
