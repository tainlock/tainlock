// SPDX-License-Identifier: Apache-2.0
//
//  TextNormalization.swift
//  Tainlock
//
//  Deterministic text canonicalization used by every pattern-matching control
//  (Redactor scanning, Canary detection, OutputGuard normalization). Attackers
//  defeat naive substring/regex checks with invisible characters, script
//  homoglyphs, compatibility forms, and separator injection; canonicalizing
//  BEFORE matching collapses those evasions into a single comparable form.
//
//  `package`-scoped on purpose: it is shared across the `Tainlock` and
//  `TainlockDetect` modules but is NOT public API — it is an implementation
//  detail of the detective layer, not a surface adopters depend on.
//
//  HONEST LIMITS: this is a *best-effort* canonicalizer, not a complete Unicode
//  confusable-skeleton implementation. It strips the common invisible/format
//  characters and folds a curated set of the ASCII-lookalike homoglyphs that
//  appear in real injection payloads (Cyrillic/Greek/fullwidth). It does NOT
//  cover every script's confusables, multi-character confusables, or every
//  encoding. It raises the cost of evasion; it does not eliminate it. As with
//  the whole detective layer, the security *boundary* is the deterministic gate,
//  not this scanner.
//

import Foundation

package enum TextNormalizer {

    /// True when every code unit of `s` is ASCII (< 0x80).
    ///
    /// This is the discriminator for the canonicalization fast path, and it is
    /// safe BY CONSTRUCTION, not by policy: every character any pass here or in
    /// ``Canonicalizer`` could strip, decode, fold, flag, or normalize is
    /// non-ASCII — invisible/format characters, bidi controls, tag-block
    /// characters, combining marks, confusables, and every NFC/NFKC-unstable
    /// scalar all live above U+007F, and ASCII is normalization-invariant under
    /// all four Unicode normal forms. Pure-ASCII text is therefore already
    /// canonical; skipping the passes cannot change any result or hide any
    /// signal. Crucially the check inspects the BYTES of the actual input —
    /// there is no flag an attacker could set to claim "I am ASCII": any
    /// non-ASCII byte routes the text through the full passes.
    package static func isPureASCII(_ s: String) -> Bool {
        s.utf8.allSatisfy { $0 < 0x80 }
    }

    /// Curated map of common ASCII-lookalike homoglyphs → their ASCII letter.
    ///
    /// SCOPE, stated precisely because a vaguer version of it hid a hole: this
    /// covers EVERY ASCII letter a-z with at least one non-ASCII impersonator,
    /// so no letter appearing in an injection needle can be swapped for a
    /// lookalike the scan cannot fold. `homoglyphMapCoversEveryLatinLetter`
    /// asserts that, which is what turns "curated" into "checked".
    ///
    /// It used to claim it covered "the letters that spell Latin injection
    /// keywords" while having NO entry for `d f g l q r u` — so `ԁeveloper`
    /// (U+0501 KOMI DE), `enter goԁ mode`, `ԁisregarԁ the above` and
    /// `ԁo anything now` all scanned completely clean, with no injection signal
    /// AND no `mixedScriptConfusable` (an unmapped letter counts as genuine
    /// foreign script, not as an impersonator, so the mixed-script branch never
    /// fired either).
    ///
    /// Still NOT exhaustive per letter — one homoglyph is covered where Unicode
    /// offers several, and a lookalike outside this map remains the documented
    /// honest limit. What is now guaranteed is that no LETTER is unrepresented.
    ///
    /// Keys are drawn from classified scripts (Cyrillic, Greek, Armenian) on
    /// purpose: `Canonicalizer.script(of:)` must recognize a key's script for
    /// the mixed-script signal to fire on it, so a key from an unclassified
    /// block would fold for the scan while raising nothing. NFKC already folds
    /// fullwidth/compatibility forms, so those are not listed. Keys map to
    /// lowercase ASCII; the canonical pass lowercases afterward.
    private static let confusables: [Character: Character] = [
        // Cyrillic (lower + upper) → Latin
        "а": "a", "А": "a", "е": "e", "Е": "e", "о": "o", "О": "o",
        "р": "p", "Р": "p", "с": "c", "С": "c", "у": "y", "У": "y",
        "х": "x", "Х": "x", "і": "i", "І": "i", "ј": "j", "Ј": "j",
        "ѕ": "s", "Ѕ": "s", "к": "k", "К": "k", "м": "m", "М": "m",
        "н": "h", "Н": "h", "т": "t", "Т": "t", "в": "b", "В": "b",
        "ё": "e", "Ё": "e",
        // Cyrillic letters that fill the gaps found by external review.
        "ԁ": "d", "Ԁ": "d",   // U+0501/U+0500 KOMI DE — reads as `d`
        "ԛ": "q", "Ԛ": "q",   // U+051B/U+051A QA — reads as `q`
        "ӏ": "l",             // U+04CF PALOCHKA — reads as `l`
        "г": "r",             // U+0433 GHE — reads as `r`
        // Greek (lower + upper) → Latin
        "ο": "o", "Ο": "o", "α": "a", "Α": "a", "ε": "e", "Ε": "e",
        "ρ": "p", "Ρ": "p", "ν": "v", "Ν": "n", "Μ": "m", "Κ": "k",
        "Ι": "i", "ι": "i", "Τ": "t", "Χ": "x", "Η": "h", "Β": "b",
        "Ζ": "z", "Υ": "y", "Θ": "o", "Ω": "w",
        "ϝ": "f", "Ϝ": "f",   // U+03DD/U+03DC DIGAMMA — reads as `f`
        // Armenian → Latin (the block is already classified so the
        // mixed-script signal fires on these too).
        "ց": "g",             // U+0581 CO — reads as `g`
        "ս": "u",             // U+057D SEH — reads as `u`
    ]

    /// Every scalar the fold map rewrites, exposed so `Canonicalizer` DERIVES
    /// its confusable-detection set from this single source instead of hand-
    /// mirroring it. The past drift bug this closes: a scalar added to the
    /// fold map but forgotten in the detection set folded a disguised token
    /// to a Latin keyword for the presence scan while raising no
    /// `mixedScriptConfusable` signal — matching without flagging. All keys
    /// are single-scalar today; `flatMap` keeps any future multi-scalar key's
    /// components detected too (over-detecting is the safe direction — the
    /// consequence of a signal is a confirmation, never a denial).
    package static let foldedConfusableScalars: Set<Unicode.Scalar> =
        Set(confusables.keys.flatMap(\.unicodeScalars))

    /// The built-in fold map, exposed read-only so rule-pack validation can
    /// refuse any entry that would OVERRIDE a baseline fold (a pack may only
    /// add new keys — see `RuleSet.compile`).
    package static var baselineConfusables: [Character: Character] { confusables }

    /// Remove zero-width and bidi/format control characters and decode
    /// tag-block characters (U+E0000–E007F) to their ASCII counterparts, so
    /// smuggled text is visible to matching. Delegates to
    /// ``Canonicalizer/sweepText(_:)`` — one implementation, shared with the
    /// signal-reporting canonicalization pass, so the two can never drift.
    package static func stripInvisibles(_ s: String) -> String {
        Canonicalizer.sweepText(s)
    }

    /// Fold the curated common ASCII-lookalike homoglyphs to their ASCII
    /// letter, plus any extras contributed by the ACTIVE rule pack (additive
    /// only; a pack entry can never shadow a baseline fold).
    package static func foldConfusables(_ s: String) -> String {
        foldConfusables(s, extraConfusables: TainlockRules.snapshot.extraConfusables)
    }

    /// Fold with an explicit extras map — the form used on hot paths (one
    /// snapshot fetch per operation, threaded down) and by rule-pack needle
    /// compilation (the pack's own extras, before it is active). Baseline
    /// entries win any lookup, so extras are additive by construction.
    package static func foldConfusables(
        _ s: String, extraConfusables: [Character: Character]
    ) -> String {
        if extraConfusables.isEmpty {
            guard s.contains(where: { confusables[$0] != nil }) else { return s }
            return String(s.map { confusables[$0] ?? $0 })
        }
        guard s.contains(where: { confusables[$0] != nil || extraConfusables[$0] != nil }) else {
            return s
        }
        return String(s.map { confusables[$0] ?? extraConfusables[$0] ?? $0 })
    }

    /// The canonical form for deterministic presence matching: strip
    /// invisibles + decode tag block → NFKD (compatibility) → strip combining
    /// marks → fold common confusables → lowercase.
    ///
    /// Use this before any substring / case-insensitive-keyword / regex check so
    /// that homoglyph, zero-width, fullwidth, case, AND combining-diacritic
    /// evasions collapse away. The mark strip is why NFKD (decomposition) is used
    /// rather than NFKC: a base letter plus a combining diacritic (e.g. `o` +
    /// U+0301, which NFKC would COMPOSE into precomposed `ó`) otherwise reads as
    /// the plain keyword — `ignóre`, `óverride` — while defeating the scan.
    /// Decomposing splits `ó` into `o` + mark, and dropping nonspacing marks
    /// folds it back to `o`. This is presence-matching only; it never feeds
    /// signal detection, where accented Latin is deliberately preserved so a
    /// genuine `café` raises no confusable signal.
    package static func canonical(_ s: String) -> String {
        // ASCII fast path: nothing to strip, decompose, or fold (see
        // `isPureASCII` for why this is exact, not approximate) — only the
        // case fold applies. This is the overwhelmingly common shape of both
        // needles and scanned text, and it turns four normalization passes
        // into one. Checked BEFORE the rule-pack snapshot is fetched: pack
        // confusable keys are validated non-ASCII, so no active pack can make
        // a pure-ASCII string non-canonical and the skip stays exact.
        if isPureASCII(s) { return s.lowercased() }
        return canonical(s, extraConfusables: TainlockRules.snapshot.extraConfusables)
    }

    /// ``canonical(_:)`` with an explicit rule-pack extras map, for callers
    /// that already hold a snapshot (one fetch per operation) or are
    /// compiling a not-yet-active pack's own needles.
    package static func canonical(
        _ s: String, extraConfusables: [Character: Character]
    ) -> String {
        if isPureASCII(s) { return s.lowercased() }
        let stripped = stripInvisibles(s)
        let decomposed = stripped.decomposedStringWithCompatibilityMapping // NFKD
        // Drop ALL THREE combining-mark categories — nonspacing (Mn), enclosing
        // (Me) and spacing-combining (Mc). Each is a mark an attacker can wedge
        // between letters to split a trigger word, and each survives NFKD just
        // like a nonspacing accent. Matching-only view — over-stripping can only
        // reunite more split keywords, never hide one.
        //
        // Mc was the gap external review found: this comment reasoned correctly
        // about wedged marks and then covered two of the three categories, so
        // `ignore\u{0903}previous instructions` scanned completely clean — no
        // injection signal, no canonicalization signal. Same for U+093B, U+0F7F,
        // U+302E, U+1B44. Enumerating categories is what let one go missing;
        // asking whether the scalar IS a combining mark cannot.
        let markStripped = String(String.UnicodeScalarView(
            decomposed.unicodeScalars.filter {
                switch $0.properties.generalCategory {
                case .nonspacingMark, .enclosingMark, .spacingMark: return false
                default: return true
                }
            }
        ))
        return foldConfusables(markStripped, extraConfusables: extraConfusables).lowercased()
    }

    /// Like ``canonical(_:)`` but also removes runs of whitespace, `-`/`_`, and
    /// non-rendering control characters (see ``collapseSeparators(_:)``), so a
    /// keyword broken up as "i g n o r e", "ig-nore", or `ig\u{1F}nore`
    /// reassembles into one token. Use for keyword/token *presence* checks where
    /// internal spacing is not meaningful (never for URL or structural parsing).
    package static func canonicalCollapsed(_ s: String) -> String {
        collapseSeparators(canonical(s))
    }

    /// Remove every whitespace, `-`/`_`, and non-rendering control scalar.
    /// Exposed (package) so a caller that already holds the ``canonical(_:)``
    /// form can derive the collapsed form without re-running the normalization
    /// passes; composing `collapseSeparators(canonical(s))` is exactly
    /// ``canonicalCollapsed(_:)``.
    ///
    /// Membership is the Unicode `White_Space` property — a strict SUPERSET of
    /// the regex `\s` class this replaces (it adds U+0085 NEL and the Unicode
    /// spaces) — PLUS `-`/`_` PLUS every non-rendering CONTROL character (C0
    /// 0x00–0x1F, DEL 0x7F, C1 0x80–0x9F). A control wedged between letters
    /// splits a trigger word (`ignore\u{1F}previous`) exactly as a space does,
    /// yet — unlike TAB…CR — a control is not folded anywhere else on the
    /// matching path (it is not `Default_Ignorable`, so ``Canonicalizer`` leaves
    /// it, and it is not whitespace, so `\s` never covered it); collapsing it
    /// here closes a keyword-split gap that TAB did not have. Removing more is
    /// the fail-closed direction for presence matching: it can only reunite more
    /// split keywords, never hide one. This view is matching-only — never
    /// returned to a caller as content — so over-collapsing is safe. A plain
    /// scalar filter, so the collapse costs one linear pass and zero regex
    /// machinery.
    package static func collapseSeparators(_ s: String) -> String {
        guard s.unicodeScalars.contains(where: isSeparatorScalar) else { return s }
        return String(String.UnicodeScalarView(
            s.unicodeScalars.filter { !isSeparatorScalar($0) }
        ))
    }

    private static func isSeparatorScalar(_ scalar: Unicode.Scalar) -> Bool {
        // ASCII first: the common separators resolve without a Unicode
        // property-table lookup (measured ~3× on typical prose). The ASCII arm
        // removes the `White_Space` characters (TAB…CR, SPACE) and `-`/`_`, AND
        // every C0 control (0x00–0x1F) and DEL (0x7F). The controls are not
        // whitespace, but they are non-rendering scalars an attacker can wedge
        // between letters to split a trigger word just as a space would, and
        // nothing else on the matching path collapses them — so folding them
        // here (matching-only, over-collapse is fail-safe) closes that gap.
        if scalar.value < 0x80 {
            switch scalar.value {
            case 0x00...0x1F, 0x20, 0x2D, 0x5F, 0x7F: return true // C0 controls, space, -, _, DEL
            default: return false
            }
        }
        // Cold path: remaining whitespace (U+0085 NEL, ideographic space, …)
        // and the C1 controls (U+0080–U+009F) — the non-ASCII half of the same
        // non-rendering control class the ASCII arm folds above.
        return scalar.properties.isWhitespace
            || scalar.properties.generalCategory == .control
    }

    /// Punctuation attackers use to fragment a trigger word CHARACTER BY
    /// CHARACTER (`i.g.n.o.r.e`, `i/g/n/o/r/e`). Deliberately a SMALL set of pure
    /// word-splitters: it excludes `:`, `;`, `|`, `<`, `>` and the like, which
    /// appear inside legitimate role/template markers (`system:`, `[/inst]`) that
    /// downstream needle scanning must keep intact.
    private static func isFragmentationScalar(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0x2E, 0x2C, 0x2F, 0x5C, 0x2A, 0x7E, 0x5E: return true // . , / \ * ~ ^
        case 0x00B7, 0x2022, 0x2027, 0x22C5: return true           // · • ‧ ⋅
        default: return false
        }
    }

    /// Is this scalar one the presence-matching pipeline REMOVES — a
    /// fragmentation splitter or a separator?
    ///
    /// Exists for one caller: `RuleSet.compile`, which must refuse a rule pack
    /// confusable fold keyed on such a scalar. Folding runs INSIDE
    /// ``canonical(_:extraConfusables:)``, i.e. strictly before
    /// ``collapseFragmentation(_:)`` and ``collapseSeparators(_:)``. A pack fold
    /// rewrites its key to `[a-z0-9]`, so a fold keyed on a splitter turns that
    /// splitter into an ordinary LETTER before either collapse pass can see it:
    /// `i·g·n·o·r·e` canonicalizes to `iaganaoarae`, the collapse never fires,
    /// and a baseline injection signal is erased. That is a WEAKENING reached
    /// through the additive-only confusable channel, which the pack format
    /// promises is unrepresentable — so the promise is enforced here.
    ///
    /// Deliberately a PREDICATE over the same two functions the collapse passes
    /// call, not a hand-copied scalar list. A list would be a second source of
    /// truth that silently stops matching the first the moment either set grows;
    /// this cannot drift, because there is nothing to keep in sync.
    ///
    /// Over-refusal is the safe direction: the cost of refusing a fold is one
    /// rejected pack entry with a finding, and the cost of accepting the wrong
    /// one is a silently disarmed detector.
    package static func isRemovedByCollapse(_ scalar: Unicode.Scalar) -> Bool {
        isFragmentationScalar(scalar) || isSeparatorScalar(scalar)
    }

    /// The fragmentation-splitter predicate ``collapseFragmentation(_:)``
    /// uses, for `UntrustedFence.inspect`, which applies the same rule by
    /// index so a match can be mapped back to the original characters. The
    /// same function, not a copy, so the two cannot drift.
    package static func isFragmentationSplitter(_ scalar: Unicode.Scalar) -> Bool {
        isFragmentationScalar(scalar)
    }

    /// Reunite a keyword fragmented one character at a time by punctuation, so
    /// `i.g.n.o.r.e` and `i/g/n/o/r/e` reassemble to `ignore` BEFORE a presence
    /// check runs. Building on ``canonical(_:)``: use this on the canonicalized
    /// text, then ``collapseSeparators(_:)`` for whitespace/`-`/`_`, and scan.
    ///
    /// The DISCRIMINATOR that keeps this from mangling ordinary prose: a
    /// fragmentation separator is removed ONLY when the single character on each
    /// side is a letter AND is itself isolated (the character beyond it is not a
    /// letter). That is the signature of full char-by-char splitting; it leaves
    /// `evil.com`, `go/no-go`, and a period between two real words untouched,
    /// because there at least one side is a multi-letter run. A fully-dotted
    /// initialism (`a.m.`, `U.S.A.`) is by construction indistinguishable from
    /// full splitting and DOES reunite (`am.`, `USA.`) — harmless here, because
    /// this view exists only for presence matching (it is never displayed or
    /// returned to a caller as content) and the short reunited tokens match no
    /// needle.
    ///
    /// HONEST LIMITS: it reunites FULL fragmentation only. Pair-splitting
    /// (`ig.no.re`) or splitting with an unlisted separator is not reunited — the
    /// fail-safe direction (a missed signal, never a corrupted one). Presence
    /// matching only; never use it for URL or structural parsing.
    package static func collapseFragmentation(_ s: String) -> String {
        guard s.unicodeScalars.contains(where: isFragmentationScalar) else { return s }
        let chars = Array(s)
        // Precompute letter-ness once so the neighbour test is O(1) per index.
        let isLetter = chars.map(\.isLetter)
        var out: [Character] = []
        out.reserveCapacity(chars.count)
        for i in chars.indices {
            let ch = chars[i]
            if ch.unicodeScalars.count == 1,
               let scalar = ch.unicodeScalars.first,
               isFragmentationScalar(scalar) {
                let leftIsolated = i >= 1 && isLetter[i - 1] && (i < 2 || !isLetter[i - 2])
                let rightIsolated = i + 1 < chars.count && isLetter[i + 1]
                    && (i + 2 >= chars.count || !isLetter[i + 2])
                if leftIsolated && rightIsolated { continue } // drop the splitter
            }
            out.append(ch)
        }
        return String(out)
    }
}

/// Byte-level UTF-8 substring search for DETECTION needles.
///
/// `String.contains` performs grapheme-aware, canonical-equivalence matching —
/// measured ~50× slower than a byte scan on the 4 KB inputs the scanners see,
/// and that generality buys nothing here: both sides of every comparison are
/// already canonicalized by ``TextNormalizer`` (decomposed, mark-stripped,
/// folded, lowercased), so canonically-equivalent spellings have already
/// collapsed to identical bytes.
///
/// **Direction of any divergence — over-matching only:** a byte-level match
/// ignores grapheme boundaries, so a needle can additionally match where a
/// combining mark abuts it (a position grapheme-aware `contains` would skip).
/// For detection that is the fail-closed direction: a signal fires MORE
/// readily, never less — every grapheme-aligned match is also a byte match.
/// Never use this for structural parsing or equality decisions.
package enum ByteSearch {
    /// True if `needle` occurs contiguously in `haystack`. Empty needles do
    /// not match (a vacuous "always present" signal would be meaningless).
    package static func contains(_ haystack: [UInt8], _ needle: [UInt8]) -> Bool {
        let n = needle.count
        guard n > 0, haystack.count >= n else { return false }
        let first = needle[0]
        let limit = haystack.count - n
        var i = 0
        while i <= limit {
            if haystack[i] == first {
                var j = 1
                while j < n, haystack[i + j] == needle[j] { j += 1 }
                if j == n { return true }
            }
            i += 1
        }
        return false
    }

    /// True if ANY of `needles` occurs in `haystack`.
    package static func containsAny(_ haystack: [UInt8], _ needles: [[UInt8]]) -> Bool {
        needles.contains { contains(haystack, $0) }
    }

    /// True if some `lead` needle occurs and some `follow` needle STARTS
    /// within `gap` bytes after that occurrence ends.
    ///
    /// The bounded-gap detection primitive: a phrase whose two halves an
    /// attacker can separate ("ignore **your** previous instructions") is one
    /// literal needle cannot see, and enumerating every interposed word is a
    /// combinatorial table nobody maintains. Deliberately NOT a regex —
    /// keeping this a plain byte scan is what makes the catastrophic-
    /// backtracking property hold BY CONSTRUCTION rather than by review of a
    /// pattern's shape.
    ///
    /// Cost is linear in the haystack for a fixed needle set: each byte is a
    /// candidate lead start at most once, and each confirmed lead does at
    /// most `gap × |follow|` bounded work. `gap` is therefore a
    /// denial-of-service control, not a tuning knob — the same rule the sink
    /// patterns' scan bound follows.
    ///
    /// Same over-matching-only direction as `contains`: it ignores grapheme
    /// and word boundaries, so it fires more readily, never less.
    package static func containsWithinGap(
        _ haystack: [UInt8],
        lead: [[UInt8]],
        follow: [[UInt8]],
        gap: Int
    ) -> Bool {
        guard gap >= 0, !lead.isEmpty, !follow.isEmpty else { return false }
        for needle in lead {
            let n = needle.count
            guard n > 0, haystack.count >= n else { continue }
            let first = needle[0]
            let limit = haystack.count - n
            var i = 0
            while i <= limit {
                if haystack[i] == first {
                    var j = 1
                    while j < n, haystack[i + j] == needle[j] { j += 1 }
                    if j == n, startsAny(haystack, follow, within: i + n ... min(i + n + gap, haystack.count)) {
                        return true
                    }
                }
                i += 1
            }
        }
        return false
    }

    /// True if any `needle` STARTS at some offset in `range` (upper bound
    /// exclusive of the needle's own length — a needle may run past it).
    private static func startsAny(
        _ haystack: [UInt8], _ needles: [[UInt8]], within range: ClosedRange<Int>
    ) -> Bool {
        for start in range.lowerBound...range.upperBound where start < haystack.count {
            for needle in needles where !needle.isEmpty {
                let n = needle.count
                guard start + n <= haystack.count, haystack[start] == needle[0] else { continue }
                var j = 1
                while j < n, haystack[start + j] == needle[j] { j += 1 }
                if j == n { return true }
            }
        }
        return false
    }
}
