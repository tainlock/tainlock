// SPDX-License-Identifier: Apache-2.0
//
//  Canonicalizer.swift
//  Tainlock
//
//  Deterministic Unicode canonicalization that runs BEFORE taint scanning and
//  redaction. Character-level evasions — zero-width splits, tag-block
//  smuggling, homoglyph substitution, bidi reordering, compatibility variants —
//  defeat keyword and classifier guards at very high rates in published
//  research; canonicalizing first raises the cost of that whole class for every
//  downstream pattern check. It is not a completeness claim — a confusable
//  outside the curated set or a whole-script spoof can still pass (see the
//  honest-limits note below).
//
//  Design rule (after the spirit of Unicode UTS #39): confusables are
//  DETECTED and surfaced as signals, never silently rewritten in untrusted
//  text. Silent remapping is itself an attack surface — a "correction" the
//  author never wrote can change meaning, and UTS #39 explicitly warns
//  against using confusable skeletons as a normalization form. What IS safe
//  to rewrite is the invisible layer (zero-width/format characters carry no
//  legitimate content here) and compatibility variants (NFKC), plus decoding
//  tag-block characters so smuggled text becomes visible to scanners.
//
//  HONEST LIMITS: NFKC folds COMPATIBILITY variants only (fullwidth forms,
//  ligatures, styled mathematical alphabets); it does not touch cross-script
//  homoglyphs. The confusable map here is a small curated subset of UTS #39,
//  covering the Latin-lookalikes seen in real payloads — not the full
//  confusable data, not multi-character confusables, and deliberately not
//  whole-script spoofs (a token written entirely in one non-Latin script is
//  indistinguishable from legitimate text without dictionary context). This
//  pass raises the cost of evasion and raises the policy's scrutiny; it is
//  not the security boundary — the deterministic gate is.
//

import Foundation

/// What the canonicalization pass observed while cleaning a piece of text.
///
/// `strippedZeroWidth` and `compatibilityFolded` are common in benign text
/// (copy-paste artifacts, styled documents). The ``highRisk`` subset —
/// ``decodedTagBlock``, ``mixedScriptConfusable``, ``bidiOverride`` — has
/// essentially no legitimate reason to appear in content an agent consumes,
/// and policy can escalate on it (see `Rule.confusableInputRequiresConfirmation()`).
public enum CanonicalizationSignal: String, Sendable, Codable, CaseIterable, Hashable {
    /// Zero-width / invisible format characters (U+200B/200C/200D, U+2060,
    /// U+FEFF, U+00AD, directional marks, …) were removed.
    case strippedZeroWidth
    /// Unicode Tag Block characters (U+E0000–E007F) were present and decoded
    /// to their ASCII counterparts. Tag characters are deprecated for their
    /// original purpose and are a known instruction-smuggling channel.
    case decodedTagBlock
    /// A token was disguised to read as Latin: it mixed genuine Latin with
    /// curated cross-script look-alikes (Cyrillic/Greek/Armenian), or consisted
    /// entirely of look-alikes inside otherwise-Latin text. Detected, never
    /// rewritten.
    case mixedScriptConfusable
    /// Bidirectional override/embedding/isolate controls (U+202A–202E,
    /// U+2066–2069) were present (and removed). These reorder rendered text
    /// so what a reviewer sees differs from what a scanner matches.
    case bidiOverride
    /// NFKC changed the text beyond canonical composition — a compatibility
    /// variant (fullwidth, ligature, styled math letters, …) was folded.
    case compatibilityFolded
    /// The input exceeded the ``ScanInputBudget`` and was cut to the bounded
    /// prefix BEFORE any pass ran. **Everything past the cut is UNSCANNED and
    /// DROPPED** — no canonicalization, injection scan, sink strip, or PII
    /// detection ever saw it, and it does not travel onward in the cleaned
    /// text. An attacker can therefore pad junk up to the bound and place a
    /// payload after it, which is why this signal escalates AT LEAST as
    /// severely as a detected injection signal: `Policy.strictDefault` ships
    /// `Rule.oversizedInputRequiresConfirmation`, and `Tainlock.guardAction`
    /// enforces the same confirmation as a MANDATORY floor even under a
    /// policy that omits that rule. Deliberately NOT in ``highRisk`` — that
    /// set means "the text was SHAPED to evade a scanner" and feeds
    /// Unicode-evasion semantics elsewhere (`SourceIdentity`,
    /// `PersistedTaint`); an oversized input may be entirely benign in
    /// origin, it is the unscanned tail that is dangerous in effect.
    ///
    /// NOT reproduced by re-canonicalizing the result: the returned text is
    /// within the budget, so a second pass cuts nothing and reports nothing —
    /// correctly, since it describes what happened to the input it was given.
    /// Every in-package consumer that re-canonicalizes therefore UNIONS the
    /// carried signals with the fresh ones (`ToolCallGate`,
    /// `TranscriptSanitizer`, `Redactor.redact`), which is the same fail-open
    /// those call sites already guard against for the Unicode signals. A host
    /// that re-canonicalizes and reads only the fresh set loses the evidence;
    /// carry `Tainted.canonicalizationSignals` forward instead of recomputing.
    case inputOversized

    /// The signals with essentially no benign explanation in agent-consumed
    /// content. Their presence should raise the effective risk of the input.
    ///
    /// ``inputOversized`` is deliberately not here (see its docs): it has its
    /// own escalation path — `Rule.oversizedInputRequiresConfirmation` plus
    /// the gate's mandatory floor — and folding it into the Unicode-evasion
    /// semantics of this set would misfire in `SourceIdentity` and
    /// `PersistedTaint`.
    public static let highRisk: Set<CanonicalizationSignal> = [
        .decodedTagBlock, .mixedScriptConfusable, .bidiOverride,
    ]

    /// Every signal that must REACH the gate's `canonicalization:` argument to
    /// do its job: ``highRisk`` (which
    /// `Rule.confusableInputRequiresConfirmation` escalates on) plus
    /// ``inputOversized`` (which the gate's mandatory floor escalates on).
    ///
    /// Use this — never `highRisk` alone — when filtering a signal set for
    /// forwarding into a policy decision. The distinction matters: `highRisk`
    /// answers "was this text shaped to evade a scanner", a question about
    /// Unicode; this set answers "must the policy see this", which is a
    /// superset. Filtering a forwarded set through `highRisk` alone silently
    /// dropped the oversized signal and with it the escalation.
    public static let policyRelevant: Set<CanonicalizationSignal> =
        highRisk.union([.inputOversized])
}

/// The outcome of ``Canonicalizer/canonicalize(_:)``.
public struct CanonicalizationResult: Sendable, Equatable {
    /// The cleaned text: invisibles and bidi controls stripped, tag-block
    /// characters decoded to ASCII, NFKC applied. Confusable letters are
    /// intentionally still present — they are reported, not rewritten.
    public let text: String
    /// Everything the pass observed. Empty means the text was already canonical.
    public let signals: Set<CanonicalizationSignal>

    /// Whether any ``CanonicalizationSignal/highRisk`` signal fired — i.e.
    /// whether the text was SHAPED to read differently to a human than to a
    /// scanner (tag-block smuggling, mixed-script confusables, bidi).
    ///
    /// **Deliberately excludes ``CanonicalizationSignal/inputOversized``**, and
    /// the exclusion is easy to misread as an oversight, so: an oversized input
    /// need not be shaped at all — it is dangerous because part of it went
    /// UNSCANNED, which is a different question from the one this property
    /// asks. Reading this as "is this input dangerous" therefore answers `false`
    /// for a padded input whose payload sits past the bound. Use
    /// ``needsEscalation`` for that question, or forward the whole signal set
    /// into `guardAction`'s `canonicalization:` argument, where the gate
    /// applies the mandatory oversized floor regardless of what any convenience
    /// property said.
    public var isHighRisk: Bool {
        !signals.isDisjoint(with: CanonicalizationSignal.highRisk)
    }

    /// Whether any signal here should raise the action's disposition — the
    /// union of ``isHighRisk`` and the oversized-input signal (i.e.
    /// ``CanonicalizationSignal/policyRelevant``).
    ///
    /// This is the property a host wants for "does this input warrant more
    /// friction". It is a CONVENIENCE, not the enforcement: `guardAction`
    /// escalates on the signals it is handed whether or not anyone consulted
    /// this. Not consulting it can only lose friction a host would have added
    /// itself — never the gate's own floor.
    public var needsEscalation: Bool {
        !signals.isDisjoint(with: CanonicalizationSignal.policyRelevant)
    }
}

/// Deterministic Unicode canonicalization + confusable detection. Plain Swift,
/// on-device, no dependencies, no model call — safe to sit on the security path.
///
/// **Guarantees:** the returned text contains none of the listed invisible /
/// bidi / tag-block characters; compatibility variants are folded via NFKC;
/// the listed confusable patterns are reported as signals. The same input
/// always produces the same output.
///
/// **Does not guarantee:** detection of confusables outside the curated map,
/// whole-script spoofs, multi-character confusables, or novel invisible
/// characters added in future Unicode versions. See the file header for the
/// full honest-limits statement.
public struct Canonicalizer: Sendable {
    /// The input-size bound applied before ANY pass runs (the fast path
    /// included). See ``ScanInputBudget`` for the default and its rationale.
    public let inputBudget: ScanInputBudget

    public init(inputBudget: ScanInputBudget = .default) {
        self.inputBudget = inputBudget
    }

    /// Clean `raw` and report what was found. Run this on untrusted text
    /// BEFORE any scanning, redaction, or keyword matching.
    ///
    /// Input larger than ``inputBudget`` is cut to the bounded prefix FIRST
    /// and ``CanonicalizationSignal/inputOversized`` is raised: the tail past
    /// the bound is UNSCANNED and does not appear in the returned text (a
    /// silently-truncated-and-passed tail would be a scan bypass — see
    /// ``ScanInputBudget``). The bound check precedes the ASCII fast path on
    /// purpose: an oversized pure-ASCII input needs the cut, so it must not
    /// take the identity skip.
    public func canonicalize(_ raw: String) -> CanonicalizationResult {
        let (bounded, truncated) = inputBudget.bounded(raw)
        var signals: Set<CanonicalizationSignal> = []
        if truncated { signals.insert(.inputOversized) }

        // ASCII fast path — exact, not approximate: every character this pass
        // could strip (default-ignorables, bidi controls, U+2800), decode
        // (tag block), fold (NFKC compatibility variants), or flag (curated
        // confusables) is non-ASCII, and ASCII is NFKC-invariant. The check
        // reads the input's actual bytes, so no input that NEEDS the passes
        // can take the skip — and it runs on the BOUNDED text, so an
        // oversized input cannot ride the skip past the budget cut above.
        // See `TextNormalizer.isPureASCII`.
        if TextNormalizer.isPureASCII(bounded) {
            return CanonicalizationResult(text: bounded, signals: signals)
        }

        // One rule-pack snapshot per canonicalization (fetched only on the
        // non-ASCII path — pack confusable keys are validated non-ASCII, so
        // the fast path above needs no snapshot to stay exact). Pack folds
        // extend confusable DETECTION here via the same derivation rule as
        // the baseline: every fold-map scalar is detected automatically.
        let extraLookalikes = TainlockRules.snapshot.extraLookalikeScalars

        // 1. Scalar sweep: strip invisibles, strip+flag bidi controls,
        //    decode+flag tag-block characters.
        let swept = Self.sweep(bounded, reporting: &signals)

        // 2. NFKC folds compatibility variants ONLY (fullwidth, ligatures,
        //    styled math). If it changed the text, compare against NFC to be
        //    sure the change was a genuine compatibility fold and not mere
        //    canonical recomposition of accents — so "café" typed with a
        //    combining accent is not flagged. (Skipping the second normalization
        //    when nothing changed keeps the common ASCII path to one pass.)
        let folded = swept.precomposedStringWithCompatibilityMapping
        if folded != swept, folded != swept.precomposedStringWithCanonicalMapping {
            signals.insert(.compatibilityFolded)
        }

        // 2b. RE-BOUND after the fold, and this is not belt-and-braces: NFKC
        //     EXPANDS. U+FDFA alone becomes 18 scalars, so a prefix cut to the
        //     budget in step 0 can come back OVER it — and then the next
        //     canonicalization of this same text would cut it again, at a
        //     different place, producing different bytes.
        //
        //     That breaks IDEMPOTENCE, which is not a tidiness property here:
        //     `PersistedTaint` re-canonicalizes stored notes on every
        //     persist/restore cycle, so a fold that is not a fixpoint mutates
        //     a note a little more each cycle. Cutting here restores the
        //     fixpoint — the returned text is always within the budget, so a
        //     second pass finds nothing to cut, and NFKC of already-NFKC text
        //     (prefix taken on a grapheme boundary, which normalization never
        //     crosses) is itself. Found by the fuzzer's idempotence oracle,
        //     which is exactly the bug it exists to catch.
        //
        //     The signal is raised on this path too: some content was dropped
        //     and did not reach the confusable detection below, which is what
        //     `inputOversized` means to every consumer of it.
        let (text, foldTruncated) = inputBudget.bounded(folded)
        if foldTruncated { signals.insert(.inputOversized) }

        // 3. Confusable detection on the folded text — detect, never rewrite.
        if Self.containsMixedScriptConfusable(text, extraLookalikes: extraLookalikes) {
            signals.insert(.mixedScriptConfusable)
        }

        return CanonicalizationResult(text: text, signals: signals)
    }

    // MARK: - Scalar sweep

    /// Bidirectional embeddings/overrides (U+202A–202E) and isolates
    /// (U+2066–2069). Flagged as ``CanonicalizationSignal/bidiOverride``.
    /// These are also `Default_Ignorable`, so they are checked *before* the
    /// generic invisible strip below to route them to the high-risk signal
    /// rather than being silently swallowed as a plain zero-width character.
    ///
    /// HONEST LIMIT: the directional *marks* — U+200E/200F (LRM/RLM) and U+061C
    /// (ALM) — are deliberately NOT in this set. They are `Default_Ignorable`,
    /// so they are stripped and raise the benign `strippedZeroWidth` signal, not
    /// the high-risk `bidiOverride`. They still influence the bidi resolution of
    /// surrounding neutrals and can make rendered text diverge from scanned
    /// text; the asymmetry with the overrides is a conscious false-positive
    /// tradeoff (marks are common in benign RTL prose), not an oversight.
    ///
    /// KNOWN FALSE POSITIVE (the other side of that tradeoff): the isolates
    /// U+2066–2069 are UAX #9's *recommended* mechanism for benign direction
    /// wrapping, and i18n tooling (BidiFormatter-style `unicodeWrap`, some
    /// translation pipelines) machine-inserts them around embedded opposite-
    /// direction fragments — so legitimately localized RTL strings can carry
    /// them and will flag high-risk. They stay in the set deliberately:
    /// balanced isolates still reorder rendered text (that is their purpose),
    /// which is exactly the display-vs-scan divergence the signal exists to
    /// surface, and the consequence is a confirmation, never a denial. Since
    /// detection is label-independent, this applies to first-party `.trusted`
    /// localized strings too. Pinned in `ConfusableFalsePositiveTests`.
    private static let bidiControls: Set<Unicode.Scalar> = [
        "\u{202A}", "\u{202B}", "\u{202C}", "\u{202D}", "\u{202E}",
        "\u{2066}", "\u{2067}", "\u{2068}", "\u{2069}",
    ]

    private static let tagBlock: ClosedRange<UInt32> = 0xE0000...0xE007F

    /// A scalar to remove before matching: anything Unicode marks
    /// `Default_Ignorable` (zero-width space/joiner, word joiner, BOM, soft
    /// hyphen, invisible operators, Hangul fillers, variation selectors,
    /// directional marks, …) plus the Braille blank pattern, which renders blank
    /// but is NOT default-ignorable. Stripping by *property* rather than a hand
    /// list means a new default-ignorable scalar cannot silently reintroduce the
    /// split-keyword evasion. Bidi controls and tag-block characters are handled
    /// by their own branches first and are deliberately excluded here.
    ///
    /// TRADEOFF (honest limits): a few of these — U+200C/200D (ZWNJ/ZWJ) — DO
    /// carry orthographic meaning in Persian/Arabic and Indic scripts and glue
    /// emoji ZWJ sequences. Removing them can alter legitimate multilingual text
    /// in the scanned/shaped copy. For a security canonicalizer that is the
    /// accepted cost: the signal raised is only the benign `strippedZeroWidth`
    /// (it never escalates), and the alternative — leaving a zero-width joiner in
    /// place — is a documented keyword-splitting evasion channel.
    private static func isStrippableInvisible(_ scalar: Unicode.Scalar) -> Bool {
        // Same exact-by-construction ASCII early-out as `needsSweep`, repeated
        // here because `sweep`'s own scalar loop reaches this function without
        // going through that guard — an input that DOES need sweeping still
        // walks every one of its (mostly ASCII) scalars through the Unicode
        // property lookups below.
        if scalar.isASCII { return false }
        if bidiControls.contains(scalar) || tagBlock.contains(scalar.value) { return false }
        return scalar.properties.isDefaultIgnorableCodePoint
            || scalar.properties.generalCategory == .format // Cf
            || scalar == "\u{2800}" // BRAILLE PATTERN BLANK
    }

    /// Whether the sweep would touch `scalar` at all — the discriminator the
    /// `sweep` guard runs over every scalar of every input.
    ///
    /// The ASCII early-out is EXACT BY CONSTRUCTION, not an approximation, and
    /// it is the same argument `TextNormalizer.isPureASCII` rests on: every
    /// scalar this pass removes or decodes lives above U+007F. `bidiControls`
    /// is U+202A–E and U+2066–9; `tagBlock` is U+E0000–E007F; and
    /// `isStrippableInvisible` keys on `Default_Ignorable_Code_Point`,
    /// general category `Cf`, and U+2800 — Unicode assigns none of those to
    /// any scalar below U+0080 (`asciiIsNeverSwept` enumerates all 128 and
    /// asserts it, so "by construction" is checked rather than claimed).
    /// It is also unclaimable: the check reads the scalar's own value, so a
    /// non-ASCII scalar always takes the full path and no label or flag can
    /// route hostile text around it.
    ///
    /// It is here because it is load-bearing for latency, not tidiness. The
    /// property lookups below go through Unicode tables and cost far more than
    /// the comparisons around them; on a 4 KB clean-ASCII input this guard ran
    /// two of them per scalar and made `EncodingChain.decode`'s marker gate —
    /// which the Redactor calls on every scan — 30% of the whole injection
    /// scan while decoding nothing. See F-27.
    private static func needsSweep(_ scalar: Unicode.Scalar) -> Bool {
        if scalar.isASCII { return false }
        return bidiControls.contains(scalar) || tagBlock.contains(scalar.value)
            || isStrippableInvisible(scalar)
    }

    private static func sweep(
        _ s: String, reporting signals: inout Set<CanonicalizationSignal>
    ) -> String {
        guard s.unicodeScalars.contains(where: needsSweep) else { return s }
        var out = String.UnicodeScalarView()
        out.reserveCapacity(s.unicodeScalars.count)
        for scalar in s.unicodeScalars {
            if bidiControls.contains(scalar) {
                signals.insert(.bidiOverride)
            } else if tagBlock.contains(scalar.value) {
                signals.insert(.decodedTagBlock)
                // TAG characters mirror ASCII 0x20–0x7E at +0xE0000; decode
                // those so the smuggled text is visible to every downstream
                // scanner. The language-tag prefix (U+E0001) and CANCEL TAG
                // (U+E007F) have no ASCII counterpart and are dropped.
                if let ascii = Unicode.Scalar(scalar.value - 0xE0000),
                   (0x20...0x7E).contains(ascii.value) {
                    out.append(ascii)
                }
            } else if isStrippableInvisible(scalar) {
                signals.insert(.strippedZeroWidth)
            } else {
                out.append(scalar)
            }
        }
        return String(out)
    }

    /// Strip invisibles/bidi controls and decode tag-block characters without
    /// collecting signals. Shared with `TextNormalizer` so matching-side
    /// canonicalization and this pass can never drift apart.
    package static func sweepText(_ s: String) -> String {
        var ignored: Set<CanonicalizationSignal> = []
        return sweep(s, reporting: &ignored)
    }

    /// Whether the sweep would remove or decode `scalar` (bidi control,
    /// tag-block, or strippable invisible). Exposed so rule-pack validation
    /// can refuse a confusable entry keyed on a scalar that folding could
    /// never see — one membership rule, shared, no drift.
    package static func isSweptScalar(_ scalar: Unicode.Scalar) -> Bool {
        needsSweep(scalar)
    }

    // MARK: - Confusable detection (detect, never rewrite)

    private enum Script { case latin, cyrillic, greek, armenian }

    /// Curated Latin-lookalikes: letters visually identical (not merely
    /// similar) to a Latin letter in ordinary rendering. A small subset of the
    /// Unicode UTS #39 confusable data, chosen for the characters that appear
    /// in real spoofing payloads — NOT the full confusable table.
    ///
    /// Membership is the DISCRIMINATOR that keeps this from over-blocking: a
    /// non-Latin letter that is genuinely used as itself (Greek α/β/γ, the µ
    /// micro sign, the Ω ohm sign in "25kΩ") is NOT here, so a token that mixes
    /// Latin with such a letter is treated as legitimate technical notation, not
    /// a spoof. Only letters that actually impersonate a Latin one are listed.
    ///
    /// DERIVED, not hand-maintained: the set is the fold map's own scalars
    /// (`TextNormalizer.foldedConfusableScalars`) minus the science-letter
    /// exceptions below, plus the detect-only extras. A scalar added to the
    /// fold map is therefore detected automatically — the historical drift
    /// bug (folded to a Latin keyword for the presence scan, yet raising no
    /// `mixedScriptConfusable` signal) can no longer be reintroduced by
    /// forgetting to mirror an entry here.
    private static let latinLookalikes: Set<Unicode.Scalar> =
        TextNormalizer.foldedConfusableScalars
            .subtracting(scienceLetterExceptions)
            .union(detectOnlyLookalikes)

    /// Folded for presence-matching but deliberately NOT detected as spoofs:
    /// the lowercase Greek science letters α ε ρ ι and the Ω ohm sign, so
    /// "TNFα", "5μA", "25kΩ" read as legitimate technical notation. Every
    /// exception here is a conscious false-negative trade — a keyword spelled
    /// with one of these still folds to its Latin form for the scan, it just
    /// raises no signal.
    private static let scienceLetterExceptions: Set<Unicode.Scalar> = [
        "\u{03B1}", "\u{03B5}", "\u{03C1}", "\u{03B9}", "\u{03A9}", // α ε ρ ι Ω
    ]

    /// Detected as impersonators although the fold map does not rewrite them:
    /// Armenian small oh (օ→o look-alike). Detection without folding is safe —
    /// the disguised token won't match a keyword needle, but the signal still
    /// escalates the policy to a confirmation.
    private static let detectOnlyLookalikes: Set<Unicode.Scalar> = [
        "\u{0585}", // Armenian small oh
    ]

    private static func script(of scalar: Unicode.Scalar) -> Script? {
        switch scalar.value {
        case 0x0041...0x024F, 0x1E00...0x1EFF: return .latin
        case 0x0370...0x03FF, 0x1F00...0x1FFF: return .greek
        case 0x0400...0x052F: return .cyrillic
        // Armenian is classified so its look-alike (U+0585, in the set above)
        // cannot act as a silent token *separator* that hides a spoof.
        // Ideographic/syllabic scripts (CJK, Kana, Hangul) are deliberately
        // NOT classified: they legitimately abut Latin inside one token
        // ("iPhone版"), so treating them as confusables would over-block.
        case 0x0531...0x058F: return .armenian
        default: return nil
        }
    }

    /// Flags a token that is disguised to READ as Latin while smuggling
    /// characters from another script. Two shapes:
    ///
    /// - **(a) mixed:** the token has genuine Latin letters *and* at least one
    ///   non-Latin letter that is a curated ``latinLookalikes`` impersonator
    ///   (e.g. "ignоre" with a Cyrillic о). Presence — not purity — is the
    ///   trigger, so an attacker cannot cloak the spoof by padding the token
    ///   with a junk foreign letter ("pаypаӏ" still flags). Legitimate technical
    ///   tokens ("TNFα", "5µs", "25kΩ", "5μA") stay clean because their Greek/
    ///   symbol letters are deliberately NOT curated look-alikes — a token that
    ///   mixes Latin with only genuine notation reads as notation, not a spoof.
    /// - **(b) whole-lookalike:** a token with no genuine Latin whose letters are
    ///   all look-alikes, appearing in text that IS otherwise Latin (e.g. "сору"
    ///   planted in an English sentence).
    ///
    /// HONEST LIMITS (a heuristic, not UTS #39): branch (b) only fires when real
    /// Latin appears elsewhere — an attacker controlling the WHOLE payload can
    /// write it with no genuine Latin (a label spelled entirely in Cyrillic) and
    /// defeat it; such a whole-script spoof is indistinguishable from legitimate
    /// single-script text without dictionary context. Branch (b) also requires
    /// the token be PURELY look-alikes (`tokenOtherScript == 0`): padding a
    /// look-alike token with a genuine non-look-alike letter of the same script
    /// ("соруж") evades it. That guard is deliberate — without it every ordinary
    /// mixed word (most Russian/Greek text carries ≥2 Latin-look-alike letters)
    /// would flag, drowning the signal — and the padding letter renders as a
    /// visibly foreign glyph, so the token no longer reads as a clean Latin
    /// spoof. A look-alike from a script outside the curated set is likewise not
    /// detected. This raises the cost of homoglyph evasion; it does not close it.
    ///
    /// Deliberately NOT flagged (over-blocking guard): accented Latin (café,
    /// naïve), scientific/medical notation mixing a genuine Greek or symbol
    /// letter with Latin, CJK/Kana/Hangul, and single-script non-Latin text.
    /// Known false positive — and it is COMMON, not incidental: a real
    /// Cyrillic word composed only of look-alike letters flags whenever
    /// genuine Latin appears anywhere in the text, and the look-alike set
    /// (а в е ё к м н о р с т у х …) covers many short Russian function
    /// words ("на", "не", "но", "он", "все") outright, while ordinary
    /// declension glues all-look-alike Cyrillic suffixes onto Latin brand
    /// names ("Slackом" — branch (a)). Ordinary Russian prose that mentions
    /// a Latin product name should therefore be EXPECTED to flag; the
    /// consequence is a confirmation prompt, not a denial, and since
    /// detection is label-independent this applies to first-party `.trusted`
    /// text too (see `TranscriptSanitizer`'s honest-limits note). Pinned in
    /// both directions by `ConfusableFalsePositiveTests`.
    /// `extraLookalikes` extends the curated impersonator set with the active
    /// rule pack's fold-map scalars — detection only ever WIDENS under a pack
    /// (the fail-safe direction: a signal's consequence is a confirmation,
    /// never a denial). A pack scalar from a script outside the classified
    /// ranges is still counted as an impersonator when it is alphabetic;
    /// unclassified scripts NOT named by a pack keep the deliberate
    /// CJK/Kana/Hangul over-blocking guard (they split the token, as before).
    private static func containsMixedScriptConfusable(
        _ text: String, extraLookalikes: Set<Unicode.Scalar>
    ) -> Bool {
        var textHasLatin = false
        var mixedToken = false        // branch (a)
        var lookalikeOnlyToken = false // branch (b) candidate (needs textHasLatin)

        var tokenLatin = 0
        var tokenLookalike = 0   // non-Latin letters that impersonate a Latin one
        var tokenOtherScript = 0 // non-Latin letters that do not (genuine foreign)

        func closeToken() {
            // (a) A Latin word carrying at least one disguised look-alike. The
            //     presence of the impersonator is enough — a junk foreign letter
            //     elsewhere in the token cannot cloak it.
            if tokenLatin > 0, tokenLookalike > 0 {
                mixedToken = true
            }
            // (b) A token of ≥2 look-alikes with no genuine Latin and no other
            //     script — i.e. it reads as an all-Latin word but is entirely
            //     impersonators (checked against `textHasLatin` at the end).
            if tokenLatin == 0, tokenLookalike >= 2, tokenOtherScript == 0 {
                lookalikeOnlyToken = true
            }
            tokenLatin = 0
            tokenLookalike = 0
            tokenOtherScript = 0
        }

        for scalar in text.unicodeScalars {
            // Combining marks ride along with their base letter: they neither
            // split a token nor carry a script of their own.
            //
            // ALL THREE categories, matching `TextNormalizer.canonical`'s mark
            // strip. Only `Mn` used to be carried along, so an enclosing mark
            // CLOSED the token — and isolating each confusable letter with
            // U+20DD removed `mixedScriptConfusable` entirely:
            // `p\u{20DD}\u{0430}\u{20DD}yp\u{20DD}\u{0430}\u{20DD}l` scanned
            // clean where `p\u{0430}yp\u{0430}l` did not. That deletes a
            // high-risk signal, i.e. deletes a `.confirm` from
            // `confusableInputRequiresConfirmation` — losing protection, not
            // merely losing escalation. The two passes disagreeing about what a
            // combining mark is was the whole defect.
            switch scalar.properties.generalCategory {
            case .nonspacingMark, .enclosingMark, .spacingMark: continue
            default: break
            }
            guard scalar.properties.isAlphabetic else {
                closeToken()
                continue
            }
            if let s = script(of: scalar) {
                if s == .latin {
                    tokenLatin += 1
                    textHasLatin = true
                } else if latinLookalikes.contains(scalar) || extraLookalikes.contains(scalar) {
                    tokenLookalike += 1
                } else {
                    tokenOtherScript += 1
                }
            } else if extraLookalikes.contains(scalar) {
                // A pack-declared impersonator from an unclassified script.
                tokenLookalike += 1
            } else {
                // Unclassified script (CJK, Kana, Hangul, …): same behavior
                // as before packs existed — the token splits.
                closeToken()
            }
        }
        closeToken()

        return mixedToken || (lookalikeOnlyToken && textHasLatin)
    }
}
