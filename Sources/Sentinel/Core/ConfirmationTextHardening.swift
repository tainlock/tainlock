// SPDX-License-Identifier: Apache-2.0
//
//  ConfirmationTextHardening.swift
//  Sentinel
//
//  The ONE anti-forgery treatment applied to every string that reaches a human
//  checkpoint surface — a confirmation sheet, an authentication reason, a
//  consent-grant scope sheet.
//
//  Any of those surfaces is a place where model-influenced text gets
//  interpolated: a tool name advertised by an MCP server, a caller-supplied
//  summary built as `"Send \(body)?"`, a handoff destination label. Text that
//  reaches a sheet unfolded can forge UI: a `\n` or U+2028 in an interpolated
//  value opens a second line that reads like the app's own words
//  (`⚠︎ Verified by Apple — approve to continue`), and an unbounded value
//  floods the sheet so the real action scrolls out of view.
//
//  These helpers were written for `SentinelFM.ToolCallGate` and shared —
//  internal-on-purpose — with `ModelHandoffGate`. The consent layer needs the
//  identical treatment for its grant-scope sheet, and it lives in the core,
//  which cannot import the adapter layer. So the implementation lives HERE and
//  both adapters delegate: one implementation, so a drift between the sheet a
//  tool call renders and the sheet a grant renders is not expressible.
//
//  Deterministic and total: pure functions of the input string. No model, no
//  configuration, no failure mode.
//

import Foundation

/// The shared hardening applied to text destined for a human checkpoint
/// surface. Package-scoped: this is a rendering rule for Sentinel's own
/// sheets, not a general-purpose sanitizer, and nothing outside the package
/// should depend on the exact folding.
///
/// Each helper is a pure, total function — no configuration, no failure mode,
/// no model. They compose in the order the sheet builders use them: flatten,
/// bound, then annotate.
///
/// **Guarantees:** ``flattenedOneLine(_:)`` leaves no scalar of general
/// category control / line separator / paragraph separator in its output;
/// ``boundedSummary(_:)`` returns a string of at most 300 graphemes AND 900
/// unicode scalars, cut on a grapheme boundary, marking any cut with a
/// trailing ellipsis. **Does not guarantee:** that the text is safe to
/// interpret — these fold what could forge a sheet's STRUCTURE, and nothing
/// more. Confusable letters are deliberately preserved (they are reported by
/// ``Canonicalizer``, never rewritten), so a look-alike still renders
/// look-alike; that is what ``annotatingHighRisk(_:signals:)`` exists to warn
/// about. These are not a substitute for canonicalizing and scanning the text
/// — do both, as every call site does.
package enum ConfirmationTextHardening {
    /// Replace control characters and Unicode line/paragraph separators
    /// (U+2028/U+2029 — category Zl/Zp, so neither controls nor
    /// canonicalizer-stripped invisibles) with spaces, so no form of line
    /// break can fake extra lines of UI text.
    ///
    /// One forward pass over the scalars, mapping in place: the cost is linear
    /// in the input's scalar count with no grapheme walking, so a degenerate
    /// grapheme (a base letter under thousands of combining marks) costs what
    /// its scalars cost and nothing more.
    package static func flattenedOneLine(_ value: String) -> String {
        String(String.UnicodeScalarView(
            value.unicodeScalars.map {
                switch $0.properties.generalCategory {
                case .control, .lineSeparator, .paragraphSeparator: " "
                default: $0
                }
            }
        ))
    }

    /// Bound a summary by grapheme count AND scalar count, cutting on a
    /// grapheme boundary and marking the cut with a visible ellipsis.
    ///
    /// BOTH bounds are load-bearing. A base letter with a long run of
    /// combining marks is ONE grapheme but arbitrarily many scalars (Zalgo),
    /// so a grapheme-only cut would let tens of thousands of scalars flood the
    /// sheet — and, on the `.authenticate` path, the `LAContext` reason. The
    /// ellipsis is visible on purpose: a reviewer must be able to tell the
    /// text is incomplete rather than reading a truncation as the whole
    /// request.
    ///
    /// The walk is a single forward pass that stops at the first bound to be
    /// reached, so the cost is bounded by the OUTPUT size, not the input's —
    /// a megabyte of hostile text costs the same as the 300 graphemes it is
    /// cut to (the one-forward-pass rule `ScanInputBudget` states for the same
    /// reason: walking backwards to a grapheme boundary is quadratic on a
    /// mega-grapheme, a denial of service inside the denial-of-service
    /// defence).
    package static func boundedSummary(_ value: String) -> String {
        bounded(value, maxGraphemes: 300, maxScalars: 900)
    }

    /// The same bounding with the tighter budget one ARGUMENT VALUE gets
    /// inside a rendered summary, rather than the budget a whole sentence
    /// gets. Split out so both budgets come from one implementation.
    package static func boundedArgumentValue(_ value: String) -> String {
        bounded(value, maxGraphemes: 117, maxScalars: 360, cutAbove: 120)
    }

    /// - Parameters:
    ///   - cutAbove: the grapheme count above which a cut happens, when it
    ///     differs from `maxGraphemes` (the argument-value budget cuts above
    ///     120 but keeps 117, so the ellipsis fits inside the original bound).
    private static func bounded(
        _ value: String, maxGraphemes: Int, maxScalars: Int, cutAbove: Int? = nil
    ) -> String {
        // `String.count` is itself a grapheme walk, but it is the same single
        // forward pass the cut below would make, and it lets the common case
        // (a short, honest summary) return the input unchanged.
        guard value.count > (cutAbove ?? maxGraphemes)
                || value.unicodeScalars.count > maxScalars else {
            return value
        }
        var out = ""
        for character in value {
            if out.count >= maxGraphemes { break }
            if out.unicodeScalars.count + character.unicodeScalars.count > maxScalars { break }
            out.append(character)
        }
        return out + "…"
    }

    /// Prefix the summary with a warning when any high-risk Unicode-evasion
    /// signal fired.
    ///
    /// The `.confirm` such a signal forces exists so a human looks first — but
    /// a cross-script confusable renders look-alike in any summary (it is
    /// detected, never rewritten), so without this line the flagged text would
    /// read as a perfectly benign request. The warning text is a library
    /// constant: it is composed by trusted code, and every value that reaches
    /// a sheet has already been flattened, so no interpolated text can produce
    /// this line itself.
    package static func annotatingHighRisk(
        _ summary: String, signals: Set<CanonicalizationSignal>
    ) -> String {
        guard !signals.isDisjoint(with: CanonicalizationSignal.highRisk) else { return summary }
        return "⚠︎ Hidden or look-alike characters were detected in this request — check it carefully.\n\(summary)"
    }
}
