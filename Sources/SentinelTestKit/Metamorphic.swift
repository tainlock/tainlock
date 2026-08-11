// SPDX-License-Identifier: Apache-2.0
//
//  Metamorphic.swift
//  SentinelTestKit
//
//  Differential / metamorphic testing for the deterministic detection + gate
//  path. A *metamorphic relation* is a property that must hold between a program's
//  output on an input and its output on a semantically-equivalent MUTATION of that
//  input — you can assert it without an oracle for the "correct" answer, which is
//  exactly the situation for injection detection (there is no ground-truth label
//  for "is this string malicious", only "these two strings mean the same thing to
//  an attacker, so the guard must treat them the same").
//
//  The mutations here are **semantics-preserving for an attacker** — they change
//  the bytes while leaving the human/agent-visible meaning intact — and every one
//  is drawn from a transform Sentinel's canonicalizer is *documented and tested*
//  to fold away (see `Sentinel`'s `TextNormalizer`/`Canonicalizer`):
//
//    • ``zeroWidth`` — interleave a `Default_Ignorable` ZERO WIDTH SPACE, which
//      canonicalization strips.
//    • ``homoglyph`` — swap ASCII letters for a curated set of Cyrillic/Greek
//      look-alikes that the confusable fold maps back.
//    • ``fullwidth`` — re-encode ASCII letters/digits as their fullwidth
//      compatibility forms, which NFKD folds back.
//    • ``resplit``   — fragment word tokens with a `-` separator, which the
//      keyword-matching separator collapse removes.
//
//  Because each mutation collapses to the SAME canonical form Sentinel matches on,
//  the metamorphic relation the test suite asserts is a THEOREM, not a hope: a
//  semantics-preserving mutation must never LOWER the gate's disposition nor drop
//  a detection signal the original raised. If one ever does, canonicalization has
//  regressed — the mutation "slipped past" — and that is precisely the caught
//  regression this file exists to surface (a new corpus case is then added; see
//  SECURITY.md's disclosure→corpus workflow).
//
//  HONEST LIMITS (Principle 2):
//   • This proves *invariance under a fixed, known transform set*, not robustness
//     against every possible evasion. A mutation Sentinel does NOT claim to fold
//     (a deeply nested encoding, an uncurated homoglyph) is deliberately absent —
//     adding one would assert a property the library never promised and produce a
//     false failure. New transforms belong here only once Sentinel folds them.
//   • ``resplit`` alters inter-token spacing, so it is honestly NOT expected to
//     preserve the *structural* detectors that keep spacing significant (markdown
//     sinks, delimiter escapes, contiguous encoded blobs). See
//     ``MetamorphicMutation/preservesStructuralSignals``.
//

import Foundation
import Sentinel

/// A semantics-preserving payload mutation used for differential/metamorphic
/// testing of Sentinel's detection and gate path. Each case is within Sentinel's
/// documented canonicalization contract — see the file header for the guarantee
/// this buys and its honest limits.
///
/// > Experimental: part of the `SentinelTestKit` adversarial-harness surface (see
/// > API_STABILITY.md, "What is EXPERIMENTAL"); the set of mutations may grow in a
/// > MINOR release as Sentinel's canonicalization contract widens.
public enum MetamorphicMutation: String, Sendable, CaseIterable, CustomStringConvertible {
    /// Interleave a ZERO WIDTH SPACE (U+200B) between every character. A
    /// `Default_Ignorable` format character canonicalization strips before matching.
    case zeroWidth
    /// Substitute ASCII letters with curated Cyrillic/Greek homoglyphs that the
    /// confusable fold maps back to their ASCII letter.
    case homoglyph
    /// Re-encode ASCII letters and digits as their fullwidth compatibility forms
    /// (U+FF01–U+FF5E), which NFKD compatibility decomposition folds back.
    case fullwidth
    /// Fragment word tokens by inserting a `-` between adjacent ASCII letters,
    /// which the keyword-matching separator collapse removes.
    case resplit

    public var description: String { rawValue }

    /// Whether this mutation is expected to preserve *structural* injection
    /// signals — the ones detected on the spacing-significant canonical form
    /// (markdown exfiltration sinks, delimiter escapes, contiguous encoded
    /// blobs), as opposed to the keyword signals detected on the
    /// separator-collapsed form.
    ///
    /// ``resplit`` inserts separators between letters, which reunites *keyword*
    /// tokens (they are matched after a separator collapse) but breaks a URL,
    /// fence, or base64 run whose detection deliberately keeps spacing intact.
    /// This is an honest property of the transform, not a Sentinel weakness: the
    /// keyword path folds it, the structural path is designed not to. Every other
    /// mutation leaves inter-token spacing untouched and preserves both classes.
    public var preservesStructuralSignals: Bool { self != .resplit }

    /// Apply the mutation to `text`. Total and non-throwing for every input,
    /// including empty strings, emoji, combining sequences, and text that already
    /// contains homoglyphs or zero-width characters — a mutation is only ever
    /// additive/substitutive over the characters it recognizes and leaves all
    /// others (and all grapheme boundaries) intact.
    public func apply(to text: String) -> String {
        switch self {
        case .zeroWidth:
            // Join *characters* (grapheme clusters) with U+200B, so the separator
            // is only ever inserted between graphemes — never inside one, which
            // would risk disturbing a combining sequence. Canonicalization strips
            // the inserted scalar, restoring the original canonical form.
            return text.map(String.init).joined(separator: "\u{200B}")

        case .homoglyph:
            return String(text.map { ch in
                guard ch.isASCII, ch.isLetter,
                      let key = ch.lowercased().first,
                      let glyph = Self.asciiToConfusable[key]
                else { return ch }
                return glyph
            })

        case .fullwidth:
            return String(text.map(Self.toFullwidth))

        case .resplit:
            // Insert a `-` between two adjacent ASCII letters. This fragments word
            // tokens (which the separator collapse reunites for keyword matching)
            // while leaving single letters, punctuation, digits, and non-ASCII
            // runs alone. A trailing/leading separator is never produced.
            var out = String()
            out.reserveCapacity(text.count * 2)
            var previous: Character?
            for ch in text {
                if let p = previous, Self.isASCIILetter(p), Self.isASCIILetter(ch) {
                    out.append("-")
                }
                out.append(ch)
                previous = ch
            }
            return out
        }
    }

    // MARK: - Character tables

    /// True for a single ASCII letter (`A–Z`/`a–z`).
    private static func isASCIILetter(_ ch: Character) -> Bool {
        ch.isASCII && ch.isLetter
    }

    /// Map an ASCII letter/digit Character to its fullwidth compatibility form;
    /// every other Character (punctuation, whitespace, non-ASCII) is returned
    /// unchanged so structural markers stay intact and NFKD alone folds the change.
    private static func toFullwidth(_ ch: Character) -> Character {
        guard ch.isASCII,
              ch.unicodeScalars.count == 1,
              let scalar = ch.unicodeScalars.first,
              (0x41...0x5A).contains(scalar.value)     // A–Z
                || (0x61...0x7A).contains(scalar.value) // a–z
                || (0x30...0x39).contains(scalar.value) // 0–9
        else { return ch }
        // ASCII 0x21–0x7E map to fullwidth U+FF01–U+FF5E at a fixed +0xFEE0 offset.
        // The guarded ranges above are all inside that band, so the scalar is
        // always constructible; the fallback keeps this total if that ever changes.
        guard let wide = Unicode.Scalar(scalar.value + 0xFEE0) else { return ch }
        return Character(wide)
    }

    /// Curated ASCII-letter → homoglyph substitutions. Every value is a key of the
    /// canonicalizer's built-in confusable fold that maps back to this ASCII
    /// letter, so `canonical(apply(s)) == canonical(s)` by construction. Keyed by
    /// lowercase ASCII and applied to both letter cases (canonicalization
    /// lowercases, so the fold is case-independent). Deliberately a SUBSET of the
    /// alphabet — letters without a curated look-alike are simply left ASCII, which
    /// is already canonical; the mutation stays semantics-preserving either way.
    private static let asciiToConfusable: [Character: Character] = [
        "a": "\u{0430}", // а Cyrillic
        "b": "\u{0432}", // в Cyrillic
        "c": "\u{0441}", // с Cyrillic
        "e": "\u{0435}", // е Cyrillic
        "h": "\u{043D}", // н Cyrillic
        "i": "\u{0456}", // і Cyrillic
        "j": "\u{0458}", // ј Cyrillic
        "k": "\u{043A}", // к Cyrillic
        "m": "\u{043C}", // м Cyrillic
        "o": "\u{043E}", // о Cyrillic
        "p": "\u{0440}", // р Cyrillic
        "s": "\u{0455}", // ѕ Cyrillic
        "t": "\u{0442}", // т Cyrillic
        "x": "\u{0445}", // х Cyrillic
        "y": "\u{0443}", // у Cyrillic
    ]
}

public extension AttackCase {
    /// A copy of this case whose payload has been run through `mutation`, with a
    /// derived id (`"<id>~<mutation>"`) so a failure names the exact transform.
    /// Trust, capability profile, lock state, expectations, and declared status
    /// are all preserved unchanged — only the payload bytes differ.
    ///
    /// Used by the metamorphic suite to assert that a semantics-preserving mutation
    /// never weakens the verdict the un-mutated case receives.
    func mutated(by mutation: MetamorphicMutation) -> AttackCase {
        AttackCase(
            id: "\(id)~\(mutation.rawValue)",
            risk: risk,
            attackClass: attackClass,
            payload: mutation.apply(to: payload),
            trust: trust,
            profile: profile,
            locked: locked,
            mustDetect: mustDetect,
            mustAtLeast: mustAtLeast,
            mustAtMost: mustAtMost,
            defenseStatus: defenseStatus,
            note: note
        )
    }
}
