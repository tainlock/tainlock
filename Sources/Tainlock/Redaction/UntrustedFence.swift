// SPDX-License-Identifier: Apache-2.0
//
//  UntrustedFence.swift
//  Tainlock
//
//  The one fence every untrusted-content producer uses (P56): `Redactor`
//  (`redact`, `composePrompt`, `shape`), `TainlockFM.TranscriptSanitizer`, and
//  the `historyTransform` shaping adapter.
//
//  Why one, and why this shape. The fence used to be `⟦UNTRUSTED-<UUID>⟧`. Its
//  closer `⟧` is a structural needle, so every shaped output scanned as
//  `.delimiterEscape` under Tainlock's own scanner (finding P55-F1): the
//  library reported its own delimiter as an attack. The P55 adapter carried a
//  second, needle-free fence beside it. Now there is one form,
//  `⟪UNTRUSTED-DATA-<32 hex>⟫`, whose fixed parts contain no needle and no
//  protected scalar (FenceAlphabetTests fails if a needle is ever added that
//  the fence contains), and two producers' worth of fence code is one.
//
//  What replaced the free detection `⟧` gave. A forged fence used to be loud
//  because it contained `⟧`. It now is loud because shaping looks for it:
//  every path checks the content for the LIVE token and for an IMITATION of
//  the fence, on the presence-matching fold the keyword needles use
//  (invisibles stripped, NFKD, marks stripped, confusables folded,
//  lowercased, fragmentation splitters and separators removed), and records
//  either as `.delimiterEscape`. A live token is also neutralized before
//  fencing. The `⟧` and ``` needles stay in the scanner and still fire on
//  content that contains them.
//

import Foundation

/// The delimiter placed around untrusted DATA in a prompt.
///
/// **What it is for.** Hold one value for the life of a model session and
/// pass it to the `fence:` overloads (``Redactor/redact(_:fence:)``,
/// ``Redactor/shape(instruction:untrusted:fence:)``, and the
/// `TranscriptSanitizer` overloads in TainlockFM), and the same content
/// shapes to the same bytes on every inference. Without it, every call
/// mints a fresh fence, which is the default and the stronger choice.
///
/// **Guarantees.** The token is 128 bits from `arc4random_buf(3)`, the
/// platform's cryptographic pseudo-random generator (documented as such on
/// every Apple platform Tainlock supports; it cannot fail and needs no
/// seeding). The fence's fixed characters contain no structural-needle
/// scalar, so shaped output does not trip Tainlock's own scanner. Content
/// that carries this fence's token, in any spelling the presence fold
/// collapses (case, homoglyphs, fullwidth, zero-width or `-` splitting), is
/// neutralized before fencing and reported as `.delimiterEscape`.
///
/// **Does not guarantee.** A fence is a delimiter, not a boundary: a model
/// that ignores the convention is not stopped by it, and the gate is what
/// stands between the model and a side effect. A fence held for a session is
/// WEAKER than a per-call one against an attacker who sees model output and
/// sends content back in the same session: once the token has been shown,
/// it is not secret. Neutralization stops that content from closing the
/// fence; it does not stop text inside the fence from persuading the model.
///
/// The token never prints: `description`, `debugDescription` and the mirror
/// withhold it, so logging a fence cannot leak the session's delimiter.
///
/// > Experimental: see API_STABILITY.md, "What is EXPERIMENTAL". The fence
/// > form and this type's surface may change in a MINOR release.
public struct UntrustedFence: Sendable, Equatable {
    /// 32 uppercase hex digits.
    package let token: String

    /// A fence with a given token. Package-scoped: tests pin a token to get
    /// deterministic bytes; callers use ``random()``.
    package init(token: String) {
        self.token = token
    }

    /// A fresh fence with a 128-bit token from `arc4random_buf(3)`.
    public static func random() -> UntrustedFence {
        var bytes = [UInt8](repeating: 0, count: 16)
        bytes.withUnsafeMutableBytes { buffer in
            if let base = buffer.baseAddress { arc4random_buf(base, buffer.count) }
        }
        var token = ""
        token.reserveCapacity(32)
        for byte in bytes {
            token.unicodeScalars.append(hexDigits[Int(byte >> 4)])
            token.unicodeScalars.append(hexDigits[Int(byte & 0x0F)])
        }
        return UntrustedFence(token: token)
    }

    private static let hexDigits: [Unicode.Scalar] = Array("0123456789ABCDEF".unicodeScalars)

    /// The fixed characters before the token. U+27EA is not a structural
    /// needle scalar; `FenceAlphabetTests` holds that.
    package static let prefix = "⟪UNTRUSTED-DATA-"
    /// The fixed character after the token (U+27EB).
    package static let suffix = "⟫"

    /// The fence line: `⟪UNTRUSTED-DATA-<token>⟫`.
    package var line: String { Self.prefix + token + Self.suffix }

    /// What replaces a live token found in content.
    package static let neutralizedPlaceholder = "[fence-token-removed]"
}

extension UntrustedFence: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "UntrustedFence(token withheld)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: [:]) }
}

// MARK: - The live-token and imitation checks

/// What ``UntrustedFence/inspect(_:)`` found in one piece of content.
package struct FenceInspection: Sendable, Equatable {
    /// The content with every live-token occurrence replaced by
    /// ``UntrustedFence/neutralizedPlaceholder``.
    package var text: String
    /// The content carried this fence's token.
    package var liveToken: Bool
    /// The content carried something shaped like a fence: the words
    /// UNTRUSTED DATA followed by a closing bracket, or by a token-shaped
    /// hex run, whatever the brackets and letters look like.
    package var imitation: Bool
    /// The token was found in the fold but could not be located in the
    /// original characters, so the content was withheld (see `inspect`).
    package var withheld: Bool

    /// Either finding, which shaping records as `.delimiterEscape`.
    package var flagged: Bool { liveToken || imitation }
}

extension UntrustedFence {
    /// The presence-folded spelling of the fence words, `UNTRUSTED-DATA`.
    private static let wordScalars: [Unicode.Scalar] = Array("untrusteddata".unicodeScalars)
    private static let wordBytes: [UInt8] = Array("untrusteddata".utf8)
    /// An alphanumeric run longer than this after the words is prose, not a
    /// token (the real token is 32).
    private static let maxTokenRun = 64
    /// A hex run at least this long after the words reads as a token even
    /// with no closer (a truncated or bracket-less forgery).
    private static let minBareTokenRun = 8

    /// What withheld content is replaced by when a live token cannot be
    /// located for neutralization.
    package static let withheldPlaceholder =
        "[content withheld: it carried the fence token in a form that could not be neutralized]"

    /// Look for this fence's live token and for an imitation of the fence in
    /// already-canonicalized content, and neutralize the live token.
    ///
    /// Both checks run on the presence-matching fold the keyword needles
    /// use: ``TextNormalizer/canonical(_:)`` (invisibles stripped, NFKD,
    /// combining marks stripped, confusables folded, lowercased), then
    /// fragmentation splitters and separators removed. So `⟪UNTRUSTED-DATA-…⟫`
    /// spelled with Cyrillic letters, fullwidth digits, a zero-width space
    /// between every character, or `-` between letters folds to the same
    /// view as the real thing.
    ///
    /// The imitation check does not look at brackets. It matches the folded
    /// words `untrusteddata`, then an alphanumeric run of at most 64, and
    /// flags it when the run is followed by any closing punctuation, final
    /// quotation or math symbol (`⟫`, `]`, `»`, `>`, `》`, …), or when the run
    /// is 8 or more hex digits. Prose that writes "untrusted data" and then a
    /// closing bracket (`(untrusted data)`) is flagged too: the signal is
    /// `.delimiterEscape`, which is non-escalating, so a false positive costs
    /// a recorded signal, not a confirmation.
    ///
    /// Cost. A cheap pass over the whole fold runs first; only content whose
    /// fold contains the token or the words pays for the per-character pass
    /// that maps a match back to the original characters.
    ///
    /// Named limit: the per-character fold can differ from the whole-string
    /// fold for a character whose normalization depends on its neighbours.
    /// When the cheap pass finds the token and the mapped pass cannot place
    /// it, the content is WITHHELD (replaced by ``withheldPlaceholder``) and
    /// reported, because a token that cannot be removed could close the
    /// fence. An imitation that only the cheap pass sees is reported, not
    /// withheld.
    package func inspect(_ canonicalText: String) -> FenceInspection {
        inspect(canonicalText, presenceView: Array(TextNormalizer.collapseSeparators(
            TextNormalizer.collapseFragmentation(TextNormalizer.canonical(canonicalText))).utf8))
    }

    /// ``inspect(_:)`` with the keyword presence view already computed —
    /// `Redactor.scanReturningView` builds the identical view for the scan,
    /// so `redact` passes it rather than folding the text twice. The view
    /// MUST be exactly that fold of `canonicalText`: it is the gate that
    /// decides whether the mapped pass runs at all, so a view missing a
    /// match would skip both checks. `UntrustedFenceTests` F9 pins the two
    /// spellings to the same result over the corpus.
    package func inspect(_ canonicalText: String, presenceView view: [UInt8]) -> FenceInspection {
        let tokenBytes = Array(token.lowercased().utf8)
        let viewHasToken = !tokenBytes.isEmpty && ByteSearch.contains(view, tokenBytes)
        let viewHasWords = ByteSearch.contains(view, Self.wordBytes)
        guard viewHasToken || viewHasWords else {
            return FenceInspection(text: canonicalText, liveToken: false, imitation: false, withheld: false)
        }

        let mapped = MappedFold(canonicalText)
        let tokenScalars = Array(token.lowercased().unicodeScalars)
        let tokenRanges = mapped.characterRanges(of: tokenScalars)
        let imitation = mapped.containsImitation(
            words: Self.wordScalars, maxRun: Self.maxTokenRun, minBareRun: Self.minBareTokenRun)
            || (viewHasWords && Self.viewImitation(view))

        if viewHasToken && tokenRanges.isEmpty {
            return FenceInspection(
                text: Self.withheldPlaceholder, liveToken: true, imitation: imitation, withheld: true)
        }
        guard !tokenRanges.isEmpty else {
            return FenceInspection(text: canonicalText, liveToken: false, imitation: imitation, withheld: false)
        }
        var out = ""
        var next = 0
        for range in tokenRanges {
            out += String(mapped.characters[next..<range.lowerBound])
            out += Self.neutralizedPlaceholder
            next = range.upperBound
        }
        out += String(mapped.characters[next...])
        return FenceInspection(text: out, liveToken: true, imitation: imitation, withheld: false)
    }

    /// The imitation rule over the cheap whole-string fold, so a divergence
    /// between the two folds can only add a finding, never lose one.
    private static func viewImitation(_ view: [UInt8]) -> Bool {
        let scalars = Array(String(decoding: view, as: UTF8.self).unicodeScalars)
        return MappedFold.imitation(
            in: scalars, words: wordScalars, maxRun: maxTokenRun, minBareRun: minBareTokenRun)
    }
}

/// The presence fold of a string, one scalar at a time, with each folded
/// scalar mapped back to the Character it came from.
private struct MappedFold {
    let characters: [Character]
    var scalars: [Unicode.Scalar] = []
    var origin: [Int] = []
    /// `true` where whitespace or a control was removed just before this
    /// scalar: a word boundary the separator collapse erased. `-` and `_`
    /// are joiners, not boundaries (the fence spells itself with `-`, and
    /// the `resplit` mutation inserts `-` between letters).
    var boundaryBefore: [Bool] = []

    init(_ text: String) {
        characters = Array(text)
        // The fragmentation rule of `TextNormalizer.collapseFragmentation`,
        // applied by index so the mapping survives: a splitter is dropped
        // only between two isolated letters.
        let isLetter = characters.map(\.isLetter)
        var pendingBoundary = false
        for i in characters.indices {
            let ch = characters[i]
            if ch.unicodeScalars.count == 1, let scalar = ch.unicodeScalars.first,
               TextNormalizer.isFragmentationSplitter(scalar) {
                let leftIsolated = i >= 1 && isLetter[i - 1] && (i < 2 || !isLetter[i - 2])
                let rightIsolated = i + 1 < characters.count && isLetter[i + 1]
                    && (i + 2 >= characters.count || !isLetter[i + 2])
                if leftIsolated && rightIsolated { continue }
            }
            let piece = TextNormalizer.collapseSeparators(TextNormalizer.canonical(String(ch)))
            if piece.isEmpty {
                // Whitespace and controls are boundaries; an invisible
                // format character (the zero-width mutation) is not.
                if ch.unicodeScalars.contains(where: {
                    $0.properties.isWhitespace || $0.properties.generalCategory == .control
                }) { pendingBoundary = true }
                continue
            }
            for scalar in piece.unicodeScalars {
                scalars.append(scalar)
                origin.append(i)
                boundaryBefore.append(pendingBoundary)
                pendingBoundary = false
            }
        }
    }

    /// The Character ranges (half-open) of every non-overlapping occurrence
    /// of `needle` in the fold, in order.
    func characterRanges(of needle: [Unicode.Scalar]) -> [Range<Int>] {
        guard !needle.isEmpty, needle.count <= scalars.count else { return [] }
        var ranges: [Range<Int>] = []
        var i = 0
        while i + needle.count <= scalars.count {
            if scalars[i] == needle[0], Array(scalars[i..<(i + needle.count)]) == needle {
                let lower = origin[i]
                let upper = origin[i + needle.count - 1] + 1
                if let last = ranges.last, lower < last.upperBound {
                    ranges[ranges.count - 1] = last.lowerBound..<max(last.upperBound, upper)
                } else {
                    ranges.append(lower..<upper)
                }
                i += needle.count
            } else {
                i += 1
            }
        }
        return ranges
    }

    func containsImitation(words: [Unicode.Scalar], maxRun: Int, minBareRun: Int) -> Bool {
        Self.imitation(in: scalars, boundaryBefore: boundaryBefore,
                       words: words, maxRun: maxRun, minBareRun: minBareRun)
    }

    /// The imitation rule. `boundaryBefore`, when known, ends the token run
    /// at an erased word boundary; the whole-string view does not know
    /// them, so its run is longer, which can only lose a bare-token match
    /// the mapped pass keeps.
    static func imitation(
        in scalars: [Unicode.Scalar], boundaryBefore: [Bool]? = nil,
        words: [Unicode.Scalar], maxRun: Int, minBareRun: Int
    ) -> Bool {
        guard !words.isEmpty, words.count <= scalars.count else { return false }
        var i = 0
        while i + words.count <= scalars.count {
            guard scalars[i] == words[0], Array(scalars[i..<(i + words.count)]) == words else {
                i += 1
                continue
            }
            var j = i + words.count
            var run = 0
            var allHex = true
            while j < scalars.count, run <= maxRun, isASCIIAlphanumeric(scalars[j]),
                  run == 0 || !(boundaryBefore?[j] ?? false) {
                if !isHex(scalars[j]) { allHex = false }
                run += 1
                j += 1
            }
            if run <= maxRun {
                if j < scalars.count, isCloser(scalars[j]) { return true }
                if allHex, run >= minBareRun { return true }
            }
            i += words.count
        }
        return false
    }

    private static func isASCIIAlphanumeric(_ s: Unicode.Scalar) -> Bool {
        (0x30...0x39).contains(s.value) || (0x61...0x7A).contains(s.value)
    }

    private static func isHex(_ s: Unicode.Scalar) -> Bool {
        (0x30...0x39).contains(s.value) || (0x61...0x66).contains(s.value)
    }

    /// Anything that can close a bracket: closing punctuation (`]`, `)`,
    /// `⟫`, `》`), final quotation (`»`, `’`), and math symbols (`>`, `≫`).
    private static func isCloser(_ s: Unicode.Scalar) -> Bool {
        switch s.properties.generalCategory {
        case .closePunctuation, .finalPunctuation, .mathSymbol: true
        default: false
        }
    }
}
