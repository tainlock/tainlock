// SPDX-License-Identifier: Apache-2.0
//
//  TextNormalizationTarget.swift
//  SentinelFuzz — internal fuzzing tooling (NOT a package product)
//

import Foundation
import Sentinel

/// Fuzzes `Sentinel/Core/TextNormalization.swift` — the presence-matching
/// canonicalizer (`TextNormalizer.canonical` / `canonicalCollapsed` /
/// `collapseSeparators` / `collapseFragmentation`) and `ByteSearch`.
///
/// **Oracles:**
///  1. *total* — every fold returns for any input, inside the per-case cap.
///  2. *ByteSearch never UNDER-matches* — the file's central claim is that any
///     divergence from grapheme-aware `String.contains` is an OVER-match ("a
///     signal fires MORE readily, never less"), which is the fail-closed
///     direction for detection. So for canonicalized haystacks and needles: if
///     `contains` says yes, `ByteSearch` must too. The needles are real
///     substrings of the haystack (sliced on `Character` boundaries, so the
///     grapheme-aware matcher genuinely matches) plus adversarial needles that
///     usually do not match at all.
///  3. *empty needles never match* — a vacuous "always present" signal would
///     make every canary and every needle family fire on every payload.
///  4. *collapse only removes* — `collapseSeparators` and
///     `collapseFragmentation` may only shrink the scalar count. Growth would
///     mean the matching view invented content.
///  5. *canonical strips what it says it strips* — no zero-width, bidi, or
///     tag-block scalar survives in the canonical form, and the form is
///     lowercased.
///
/// **What it does NOT assert:** that `canonical` is idempotent (never claimed —
/// it is a matching view, applied once), that the confusable map is complete,
/// or anything about over-matching, which is deliberately unconstrained. As in
/// `CanonicalizerTarget`, the `canonicalStripsInvisibles` check is
/// SELF-REFERENTIAL — it tests the same `isDefaultIgnorableCodePoint` predicate
/// the fold strips by, so it catches an ordering or partial-application bug but
/// never a narrowing of the predicate itself.
struct TextNormalizationTarget: FuzzTarget {
    let name = "textnorm"

    /// Capped below the pathological class: the reference oracle here is
    /// `String.contains`, whose grapheme-aware matching is the ~50× slower path
    /// `ByteSearch` exists to avoid. Running it over 256 KB per case would
    /// spend the whole budget proving the reference implementation is slow.
    let maxInputBytes = 64 << 10

    func generate(rng: inout FuzzRandom) -> FuzzInput {
        let (haystack, shape) = FuzzText.generate(rng: &rng, maxBytes: maxInputBytes)
        // A second part: an independently generated needle, kept small. Most
        // of the matching value comes from slices of the haystack (derived
        // deterministically in `check`), but an unrelated needle covers the
        // "no match anywhere" path.
        let (needle, _) = FuzzText.generate(rng: &rng, maxBytes: 64)
        return FuzzInput(texts: [haystack, needle], generator: "textnorm/" + shape)
    }

    func check(_ input: FuzzInput) throws {
        let raw = input.text
        let canonical = TextNormalizer.canonical(raw)
        let collapsed = TextNormalizer.canonicalCollapsed(raw)

        // 4. Collapsing may only remove scalars.
        try require(
            collapsed.unicodeScalars.count <= canonical.unicodeScalars.count,
            "collapseOnlyRemoves",
            "canonicalCollapsed grew the text: \(canonical.unicodeScalars.count) → "
                + "\(collapsed.unicodeScalars.count) scalars")
        let defragged = TextNormalizer.collapseFragmentation(canonical)
        try require(
            defragged.unicodeScalars.count <= canonical.unicodeScalars.count,
            "defragOnlyRemoves",
            "collapseFragmentation grew the text: \(canonical.unicodeScalars.count) → "
                + "\(defragged.unicodeScalars.count) scalars")

        // 5. The canonical form carries none of the evasion characters.
        for scalar in canonical.unicodeScalars {
            let isBidi = (0x202A...0x202E).contains(scalar.value)
                || (0x2066...0x2069).contains(scalar.value)
            try require(!isBidi, "canonicalStripsBidi",
                        "canonical form still carries bidi control U+\(hex(scalar))")
            try require(!(0xE0000...0xE007F).contains(scalar.value), "canonicalDecodesTags",
                        "canonical form still carries tag-block scalar U+\(hex(scalar))")
            try require(!scalar.properties.isDefaultIgnorableCodePoint, "canonicalStripsInvisibles",
                        "canonical form still carries default-ignorable U+\(hex(scalar))")
        }

        // 3. Empty needles never match, at any haystack.
        let haystackBytes = Array(canonical.utf8)
        try require(!ByteSearch.contains(haystackBytes, []), "emptyNeedleNeverMatches",
                    "ByteSearch matched an empty needle")
        try require(!ByteSearch.containsAny(haystackBytes, [[], []]), "emptyNeedleNeverMatches",
                    "ByteSearch.containsAny matched empty needles")

        // 2. The directional property, over slices of the canonical text (which
        //    genuinely occur) and an unrelated needle (which usually does not).
        var needles: [String] = []
        let characters = Array(canonical)
        if !characters.isEmpty {
            // Three deterministic slices derived from the input's own bytes, so
            // a replay picks the same ones.
            var picker = FuzzRandom(seed: sliceSeed(input.bytes))
            for _ in 0..<3 {
                let start = picker.below(characters.count)
                let end = picker.int(start, min(characters.count - 1, start + 48))
                needles.append(String(characters[start...end]))
            }
        }
        needles.append(TextNormalizer.canonical(input.text(at: 1)))

        for needle in needles where !needle.isEmpty {
            let needleBytes = Array(needle.utf8)
            let graphemeMatch = canonical.contains(needle)
            let byteMatch = ByteSearch.contains(haystackBytes, needleBytes)
            try require(!graphemeMatch || byteMatch, "byteSearchNeverUnderMatches",
                        "String.contains found a needle ByteSearch missed — the documented "
                            + "divergence direction is over-matching only. needle=\(brief(needle)) "
                            + "haystack=\(brief(canonical, limit: 240))")
            // `containsAny` must agree with `contains` for a single needle.
            try require(ByteSearch.containsAny(haystackBytes, [needleBytes]) == byteMatch,
                        "containsAnyAgrees",
                        "containsAny disagreed with contains for needle=\(brief(needle))")
        }

        // A whole haystack always contains itself, byte-wise.
        if !haystackBytes.isEmpty {
            try require(ByteSearch.contains(haystackBytes, haystackBytes), "selfMatch",
                        "ByteSearch failed to find a haystack inside itself")
        }

        // Determinism: the folds sit under every presence check on the security
        // path, so two calls must agree.
        try require(TextNormalizer.canonical(raw) == canonical, "determinism",
                    "canonical() disagreed with itself across two calls")
    }

    /// A stable sub-seed derived from the input bytes (FNV-1a), so the slices a
    /// case tests are a function of the INPUT, not of the run — which is what
    /// makes `replay` reproduce a slice-specific failure.
    private func sliceSeed(_ bytes: [UInt8]) -> UInt64 {
        var hash: UInt64 = 0xCBF2_9CE4_8422_2325
        for byte in bytes.prefix(4096) {
            hash ^= UInt64(byte)
            hash = hash &* 0x100_0000_01B3
        }
        return hash
    }
}
