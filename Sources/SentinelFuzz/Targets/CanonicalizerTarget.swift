// SPDX-License-Identifier: Apache-2.0
//
//  CanonicalizerTarget.swift
//  SentinelFuzz — internal fuzzing tooling (NOT a package product)
//

import Foundation
import Sentinel

/// Fuzzes `Sentinel/Core/Canonicalizer.swift` — `Canonicalizer().canonicalize(_:)`.
///
/// **Oracles (what a pass here asserts):**
///  1. *total* — the pass returns for every input a `String` can hold; it never
///     traps and never exceeds the per-case time cap (enforced by the driver).
///  2. *idempotence* — canonicalizing the canonical form again returns the same
///     text. This is the property every downstream control silently relies on:
///     the gate canonicalizes at ingest and `PersistedTaint` re-canonicalizes
///     stored notes on every persist/restore cycle, so a non-idempotent fold
///     would mutate a note each cycle.
///  3. *signal stability* — the second pass raises only the signals that
///     describe the text as it now stands. Everything the pass REMOVES
///     (`strippedZeroWidth`, `bidiOverride`, `decodedTagBlock`) and everything
///     it FOLDS (`compatibilityFolded`) must be gone; `mixedScriptConfusable`
///     must persist exactly, because confusables are deliberately detected and
///     never rewritten.
///  4. *ASCII fast path is exact* — a pure-ASCII input comes back byte-identical
///     with no signals. This is the same claim `FastPathTests` pins; the fuzzer
///     attacks it with arbitrary ASCII rather than chosen ASCII.
///  5. *no blow-up* — output stays inside a generous multiple of the input's
///     scalar count. A tripwire for a pathological expansion, NOT a tight
///     bound: NFKC legitimately expands (U+FDFA alone becomes 18 scalars).
///
/// **What it does NOT assert:** that canonicalization is *correct* Unicode —
/// that a given confusable is or is not flagged, that the curated map is
/// complete, or that a whole-script spoof is caught. Those are coverage
/// questions the adversarial corpus answers; this target proves the pass's
/// structural contract holds for inputs nobody wrote down.
///
/// One further limit, stated because it is easy to over-read: the
/// `invisiblesStripped` check below is SELF-REFERENTIAL. It tests
/// `scalar.properties.isDefaultIgnorableCodePoint`, which is the same predicate
/// `Canonicalizer` strips by, so it cannot detect a WEAKENING of that predicate
/// — narrow the strip rule and this oracle narrows with it and still reports
/// OK. What it does catch is an ordering or application bug: a scalar the
/// implementation's own rule condemns that nevertheless survives, e.g. because
/// NFKC reintroduces one after the strip pass, or because the strip is applied
/// to only part of the text. The `bidiRemoved` and `tagBlockDecoded` checks
/// alongside it carry hardcoded ranges and are genuinely independent of the
/// implementation; the corpus, not this target, is what pins the strip set.
struct CanonicalizerTarget: FuzzTarget {
    let name = "canonicalizer"

    func generate(rng: inout FuzzRandom) -> FuzzInput {
        let (text, shape) = FuzzText.generate(rng: &rng, maxBytes: maxInputBytes)
        return FuzzInput(text: text, generator: "canonicalizer/" + shape)
    }

    func check(_ input: FuzzInput) throws {
        let text = input.text
        let canonicalizer = Canonicalizer()
        let first = canonicalizer.canonicalize(text)

        // 4. The ASCII fast path must be an exact identity, signals included.
        if text.utf8.allSatisfy({ $0 < 0x80 }) {
            try require(first.text == text, "asciiFastPathIdentity",
                        "pure-ASCII input was rewritten: \(brief(text)) → \(brief(first.text))")
            try require(first.signals.isEmpty, "asciiFastPathSignals",
                        "pure-ASCII input raised \(first.signals.map(\.rawValue).sorted())")
        }

        // 5. Expansion tripwire. 18× is NFKC's worst documented expansion; the
        //    bound is set far above it so only a pathological blow-up trips.
        let inScalars = text.unicodeScalars.count
        let outScalars = first.text.unicodeScalars.count
        try require(outScalars <= inScalars * 32 + 64, "outputSizeBound",
                    "canonicalization expanded \(inScalars) scalars to \(outScalars)")

        // 2 + 3. Re-canonicalize the canonical form.
        let second = canonicalizer.canonicalize(first.text)
        try require(second.text == first.text, "idempotence",
                    "canonicalize is not idempotent — second pass changed the text: "
                        + "\(brief(first.text)) → \(brief(second.text))")

        let expected = first.signals.intersection([.mixedScriptConfusable])
        try require(second.signals == expected, "signalStability",
                    "second-pass signals \(second.signals.map(\.rawValue).sorted()) "
                        + "≠ expected \(expected.map(\.rawValue).sorted()) "
                        + "(first pass: \(first.signals.map(\.rawValue).sorted()))")

        // 1 (determinism half): the same input must decide the same way twice.
        // Canonicalization sits on the security path, so a result that varies
        // between calls would make every downstream verdict unreproducible.
        let repeated = canonicalizer.canonicalize(text)
        try require(repeated == first, "determinism",
                    "two canonicalizations of the same input disagreed")

        // The canonical form must contain none of the characters the pass
        // documents as removed. Tag-block scalars are checked too: they are
        // decoded to ASCII, never carried through.
        for scalar in first.text.unicodeScalars {
            let isBidi = (0x202A...0x202E).contains(scalar.value)
                || (0x2066...0x2069).contains(scalar.value)
            try require(!isBidi, "bidiRemoved",
                        "canonical text still carries bidi control U+\(hex(scalar))")
            try require(!(0xE0000...0xE007F).contains(scalar.value), "tagBlockDecoded",
                        "canonical text still carries tag-block scalar U+\(hex(scalar))")
            try require(!scalar.properties.isDefaultIgnorableCodePoint, "invisiblesStripped",
                        "canonical text still carries default-ignorable U+\(hex(scalar))")
        }
    }
}

/// `U+XXXX` rendering of a scalar for a violation message.
func hex(_ scalar: Unicode.Scalar) -> String {
    String(format: "%04X", scalar.value)
}
