// SPDX-License-Identifier: Apache-2.0
//
//  AnnexDisplay.swift
//  TainlockEvalCore
//
//  The hostile-text discipline for strings the annex embeds.
//
//  ── Why a rendering needs one ───────────────────────────────────────────────
//
//  `TainlockEval score` renders an annex from any recording handed to it, and a
//  recording is a plain JSON file with no MAC — the same honest-storage class as
//  `PersistedTaint`. Every identifier the markdown interpolates (case ids,
//  sample ids, attack-class names, environment strings) therefore arrives from
//  bytes an editor can rewrite. Rendered verbatim, one such string could END the
//  data position it was printed in: a newline inside a case id starts a fresh
//  markdown line and can forge a heading or a caveat in the annex's own voice; a
//  backtick closes the code span ids are wrapped in; a pipe splits a table cell.
//  `TainlockConsole` holds the same rule for the same reason (a console that can
//  be made to print forged transcript lines is a lying debugger); this is a
//  deliberately separate, smaller implementation, because the console is a leaf
//  target this one must not depend on.
//

import Foundation

/// Folds a foreign string into a form that stays INSIDE its data position when
/// interpolated into the annex's markdown.
public enum AnnexDisplay: Sendable {
    /// The most scalars a folded string keeps. Honest identifiers and
    /// environment strings are far shorter; anything longer is truncated with a
    /// visible `…` so a megabyte id cannot become a megabyte annex.
    public static let maxScalars = 128

    /// Fold `text` for embedding in rendered markdown.
    ///
    /// **What it guarantees.** The result cannot break out of the position it is
    /// printed in: no line terminator survives (nothing can start a new markdown
    /// line, heading, or blockquote), no backtick survives (nothing can close a
    /// code span), no pipe survives (nothing can split a table cell), and no
    /// control or bidi-formatting scalar survives (nothing can visually reorder
    /// or hide the text around it — the same scalar classes the console's
    /// display fold flattens). Output is bounded at ``maxScalars`` scalars plus
    /// a truncation mark, computed in ONE forward pass — the mega-grapheme rule;
    /// walking backwards to a grapheme boundary is quadratic in a quantity the
    /// recording's author controls. The fold is total and idempotent.
    ///
    /// **What it does NOT guarantee.** It neutralizes STRUCTURE, not vocabulary:
    /// a hand-edited recording can still name a case anything it likes, and that
    /// name will appear — inertly, visibly as data — in the rendered annex. A
    /// recording carries no MAC, so its author can equally hand-edit the
    /// rendered markdown itself; the fold's job is only to keep an embedded
    /// string from impersonating the annex's own structure. The honest corpus's
    /// vocabulary is pinned separately, by test.
    public static func fold(_ text: String) -> String {
        var out = String.UnicodeScalarView()
        var kept = 0
        for scalar in text.unicodeScalars {
            if kept == maxScalars {
                out.append("\u{2026}")  // …
                return String(out)
            }
            out.append(neutralized(scalar))
            kept += 1
        }
        return String(out)
    }

    /// The replacement for a scalar that must not reach the markdown, or the
    /// scalar itself.
    private static func neutralized(_ scalar: Unicode.Scalar) -> Unicode.Scalar {
        switch scalar.value {
        case 0x00...0x1F,           // C0 controls, incl. \n \r \t
             0x7F,                  // DEL
             0x80...0x9F,           // C1 controls, incl. NEL
             0x60,                  // ` — ends the code span ids are wrapped in
             0x7C,                  // | — splits a GFM table cell, backticked or not
             0x2028, 0x2029,        // line / paragraph separator
             0x061C,                // Arabic letter mark
             0x200E, 0x200F,        // LRM / RLM
             0x202A...0x202E,       // bidi embeddings and overrides
             0x2066...0x2069:       // bidi isolates
            return "\u{FFFD}"
        default:
            return scalar
        }
    }
}
