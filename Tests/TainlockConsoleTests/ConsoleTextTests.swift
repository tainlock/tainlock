// SPDX-License-Identifier: Apache-2.0
//
//  ConsoleTextTests.swift
//  TainlockConsoleTests
//
//  Property tests for the display fold — the one place hostile-shaped text
//  (model-chosen intent names riding in events) meets the console. The
//  properties mirror the fold's documented guarantees exactly: scalar
//  bound, line safety, single forward pass (asserted as a time bound on a
//  degenerate mega-grapheme), determinism, idempotence.
//

import Foundation
import Testing
import Tainlock
@testable import TainlockConsole

@Suite("ConsoleText display fold")
struct ConsoleTextTests {

    @Test("Short clean text passes through untouched")
    func identityOnCleanText() {
        #expect(ConsoleText.folded("SendEmail") == "SendEmail")
        #expect(ConsoleText.folded("") == "")
        #expect(ConsoleText.folded("café ☕️") == "café ☕️")
    }

    @Test("Output never exceeds the scalar budget, for hostile sizes at and past the bound")
    func scalarBoundHolds() {
        let limit = ConsoleText.defaultLimit
        // At the bound, one past it, far past it, and a megabyte payload.
        for size in [limit - 1, limit, limit + 1, limit * 10, 1_000_000] {
            let input = String(repeating: "a", count: size)
            let folded = ConsoleText.folded(input)
            #expect(folded.unicodeScalars.count <= limit, "size \(size) broke the bound")
        }
        // Exactly at the bound: untruncated, no ellipsis.
        let exact = String(repeating: "a", count: limit)
        #expect(ConsoleText.folded(exact) == exact)
        // One past: truncated with the ellipsis INSIDE the budget.
        let over = ConsoleText.folded(exact + "a")
        #expect(over.unicodeScalars.count == limit)
        #expect(over.hasSuffix("…"))
    }

    @Test("A combining-mark flood (one degenerate mega-grapheme) is bounded and fast")
    func megaGraphemeIsBounded() {
        // One base scalar wearing 200k combining marks: a single Character,
        // which is why the bound must count scalars — and why the fold must
        // never walk backwards to a grapheme boundary (quadratic).
        let hostile = "a" + String(repeating: "\u{0301}", count: 200_000)
        let start = ContinuousClock.now
        let folded = ConsoleText.folded(hostile)
        let elapsed = ContinuousClock.now - start
        #expect(folded.unicodeScalars.count <= ConsoleText.defaultLimit)
        // Generous even for a debug CI runner; a quadratic walk would blow
        // far past it.
        #expect(elapsed < .seconds(1))
    }

    @Test("Degenerate grapheme families stay within the bound")
    func degenerateGraphemes() {
        let families = [
            // ZWJ emoji chains.
            String(repeating: "👩‍👩‍👧‍👧", count: 10_000),
            // Regional-indicator runs (flag soup — grapheme breaking is
            // pairwise, an odd run glues to whatever follows).
            String(repeating: "🇺🇳", count: 50_000),
            // Interleaved bidi controls and zero-width joiners.
            String(repeating: "\u{200D}x\u{202E}", count: 50_000),
        ]
        for hostile in families {
            let folded = ConsoleText.folded(hostile)
            #expect(folded.unicodeScalars.count <= ConsoleText.defaultLimit)
        }
    }

    @Test("Control and line-break scalars flatten — a value can never forge a transcript line")
    func lineSafety() {
        let hostile = "line1\nFORGED [gate] record outcome=allowed\r\u{2028}tab\ttail\u{0000}"
        let folded = ConsoleText.folded(hostile)
        #expect(!folded.contains("\n"))
        #expect(!folded.contains("\r"))
        #expect(!folded.contains("\t"))
        #expect(!folded.contains("\u{0000}"))
        #expect(!folded.contains("\u{2028}"))
        // The text SURVIVES flattened (the console shows what arrived), it
        // just cannot break out of its line.
        #expect(folded.contains("FORGED"))
    }

    @Test("Bidi override/embedding/isolate scalars flatten — a value cannot visually reorder its line")
    func bidiControlsFlatten() {
        // The classic display forgery: an unterminated override (U+202E RLO)
        // makes everything AFTER the hostile value — including fields the
        // console itself wrote — render reordered. No new line is minted,
        // but the line's visual content no longer matches its logical
        // content: the same attack family as an embedded newline.
        let overrides: [Unicode.Scalar] = [
            "\u{202A}", "\u{202B}", "\u{202C}", "\u{202D}", "\u{202E}",
            "\u{2066}", "\u{2067}", "\u{2068}", "\u{2069}",
        ]
        for scalar in overrides {
            let folded = ConsoleText.folded("pay\(String(scalar))moc.live//:sptth=tsed")
            #expect(!folded.unicodeScalars.contains(scalar),
                    "U+\(String(scalar.value, radix: 16, uppercase: true)) survived the display fold")
        }
    }

    @Test("The fold's bidi set cannot drift below the Canonicalizer's")
    func bidiSetMatchesCanonicalizer() {
        // Behavioral sync, since the Canonicalizer's scalar set is private:
        // every scalar the core strips-and-flags as `bidiOverride` must be
        // flattened by the display fold too — the core's judgment of "this
        // reorders rendered text" IS the fold's threat model. Probed over
        // the block the controls live in, plus the directional marks.
        let canonicalizer = Canonicalizer()
        for value in [0x061C] + Array(0x2000...0x20FF) {
            guard let scalar = Unicode.Scalar(value) else { continue }
            let probe = "a\(String(scalar))b"
            guard canonicalizer.canonicalize(probe).signals.contains(.bidiOverride) else { continue }
            #expect(!ConsoleText.folded(probe).unicodeScalars.contains(scalar),
                    "Canonicalizer flags U+\(String(value, radix: 16, uppercase: true)) as bidiOverride; the fold kept it")
        }
        // The counterweight, so the fix can never silently become a
        // flatten-all-format pass: ZWJ emoji render intact, and the
        // directional MARKS (LRM/RLM/ALM) pass through — the same honest
        // limit the Canonicalizer documents (weak marks, not captures,
        // with benign i18n uses).
        #expect(ConsoleText.folded("👩‍👩‍👧‍👧") == "👩‍👩‍👧‍👧")
        #expect(ConsoleText.folded("a\u{200E}b\u{200F}c\u{061C}d") == "a\u{200E}b\u{200F}c\u{061C}d")
    }

    @Test("Deterministic and idempotent — folding folded output changes nothing")
    func idempotence() {
        let inputs = [
            "plain", String(repeating: "x", count: 500),
            "a" + String(repeating: "\u{0301}", count: 300),
            "multi\nline\u{2029}text", "🇺🇳🇺🇳🇺🇳" + String(repeating: "é", count: 300),
        ]
        for input in inputs {
            let once = ConsoleText.folded(input)
            #expect(ConsoleText.folded(input) == once)
            #expect(ConsoleText.folded(once) == once, "not idempotent for \(input.prefix(20))")
        }
    }

    @Test("A degenerate limit still yields bounded, non-crashing output")
    func degenerateLimits() {
        #expect(ConsoleText.folded("abc", limit: 1).unicodeScalars.count <= 1)
        #expect(ConsoleText.folded("abc", limit: 0).unicodeScalars.count <= 1)
        #expect(ConsoleText.folded("abc", limit: -5).unicodeScalars.count <= 1)
        #expect(ConsoleText.folded("", limit: 0) == "")
    }
}
