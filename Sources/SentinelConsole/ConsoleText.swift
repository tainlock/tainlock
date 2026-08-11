// SPDX-License-Identifier: Apache-2.0
//
//  ConsoleText.swift
//  SentinelConsole
//
//  The console's display fold for event field text. Diagnostic events are
//  redaction-safe by construction, but two of their field classes are still
//  HOSTILE-SHAPED text: intent names can be model-chosen (`ToolCallGate`
//  passes the tool name the model asked for) and rule names are
//  developer-authored. A renderer that trusts either is a debug-time DoS
//  (megabyte names, combining-mark floods) or a log-forging vector (embedded
//  newlines minting fake transcript lines). Same discipline as
//  `PersistedTaint`'s note sanitation and core's `RulePackText` — those are
//  internal to their modules, so the fold lives here with its own tests.
//

/// Bounded, line-safe rendering of one event field value.
///
/// **Guarantees:** control, line-separator, and paragraph-separator scalars
/// are flattened to spaces, so a value can never forge an additional
/// transcript line; bidirectional override/embedding/isolate scalars
/// (U+202A–202E, U+2066–2069) are flattened too, so a value can never
/// visually reorder the rest of the line it sits on — the same scalar set
/// the core `Canonicalizer` strips as high-risk `bidiOverride`, kept in
/// sync behaviorally by test; output is bounded by UNICODE SCALAR count
/// (never `Character` count — one grapheme cluster can absorb unboundedly
/// many combining marks, so a grapheme-counted prefix is not a size bound
/// at all); the fold is a single forward pass, so a degenerate
/// mega-grapheme costs O(limit) — never a quadratic walk; and it is
/// deterministic and pure. **Does not guarantee:** canonicalization or
/// homoglyph folding — this is a display bound, not a detection surface; a
/// confusable spelling renders as itself — and the directional *marks*
/// (U+200E/200F LRM/RLM, U+061C ALM) pass through: they are weak marks
/// with benign i18n uses, not captures, the same honest limit the
/// `Canonicalizer` documents for its own sweep.
enum ConsoleText {
    /// Default scalar budget for a rendered field value. Generous for every
    /// honest intent/rule name; tight enough that a hostile one cannot bloat
    /// a transcript or a view row.
    static let defaultLimit = 120

    /// Bidirectional overrides/embeddings (U+202A–202E) and isolates
    /// (U+2066–2069): an unterminated one captures and visually reorders
    /// everything after it on the line — including fields the console
    /// itself wrote. On a display surface, reordering IS line forging.
    private static let bidiControls: Set<Unicode.Scalar> = [
        "\u{202A}", "\u{202B}", "\u{202C}", "\u{202D}", "\u{202E}",
        "\u{2066}", "\u{2067}", "\u{2068}", "\u{2069}",
    ]

    static func folded(_ text: String, limit: Int = ConsoleText.defaultLimit) -> String {
        let bound = max(1, limit)
        var scalars = String.UnicodeScalarView()
        var kept = 0
        var truncated = false
        for scalar in text.unicodeScalars {
            guard kept < bound else {
                truncated = true
                break
            }
            kept += 1
            if Self.bidiControls.contains(scalar) {
                scalars.append(" ")
                continue
            }
            switch scalar.properties.generalCategory {
            case .control, .lineSeparator, .paragraphSeparator:
                scalars.append(" ")
            default:
                scalars.append(scalar)
            }
        }
        guard truncated else { return String(scalars) }
        // The ellipsis replaces the tail INSIDE the budget so the bound
        // holds exactly; `prefix` on the already-bounded view is O(limit).
        return String(String.UnicodeScalarView(scalars.prefix(max(0, bound - 1)))) + "…"
    }
}
