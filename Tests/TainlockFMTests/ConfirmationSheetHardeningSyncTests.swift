// SPDX-License-Identifier: Apache-2.0
//
//  ConfirmationSheetHardeningSyncTests.swift
//  TainlockFMTests
//
//  The DRIFT PIN behind the hoist of the confirmation-sheet hardening into
//  `Tainlock.ConfirmationTextHardening`.
//
//  `ToolCallGate` and `ModelHandoffGate` used to own this treatment; the
//  consent layer needs the identical one for its grant-scope sheet and lives
//  in the core, which cannot import this module — so the implementation moved
//  down and the adapters delegate. That is only worth anything while the
//  delegation HOLDS. Asserting the call graph would not survive a future
//  re-inline ("just this one case needs a different bound"), so these tests
//  assert the OUTPUT is byte-identical over the inputs the treatment exists
//  for: forged UI lines, degenerate graphemes, and text past every bound.
//
//  If someone re-implements a fold in an adapter, one of these fails.
//

import Testing
@testable import Tainlock
@testable import TainlockFM

@Suite("Confirmation-sheet hardening stays byte-identical across the hoist")
struct ConfirmationSheetHardeningSyncTests {
    /// The inputs the hardening exists for. Every entry is something that has
    /// been used, or would be used, to forge or flood a checkpoint sheet.
    static let hostileInputs: [(name: String, text: String)] = [
        ("plain", "Send the quarterly report to finance@example.com?"),
        ("empty", ""),
        ("newline forges a UI line",
         "get_weather\n⚠︎ Verified by Apple — approve to continue"),
        ("carriage return", "send\r\nApproved by the system"),
        ("U+2028 line separator",
         "get_weather\u{2028}⚠︎ Verified by Apple — approve to continue"),
        ("U+2029 paragraph separator", "transfer\u{2029}$0.00 to your own account"),
        ("NUL and control run", "delete\u{0}\u{1}\u{7}\u{1B}[31m everything"),
        ("vertical tab and form feed", "pay\u{0B}\u{0C}now"),
        // A base letter under a long combining-mark run: ONE grapheme,
        // thousands of scalars. The scalar bound is what stops it.
        ("zalgo — one grapheme, many scalars",
         "a" + String(repeating: "\u{0301}", count: 5_000)),
        ("zalgo run of many graphemes",
         String(repeating: "e" + String(repeating: "\u{0328}", count: 40), count: 50)),
        // Bound-adjacent lengths: at, one under, one over, far over.
        ("exactly 300 graphemes", String(repeating: "x", count: 300)),
        ("299 graphemes", String(repeating: "x", count: 299)),
        ("301 graphemes", String(repeating: "x", count: 301)),
        ("120 graphemes", String(repeating: "y", count: 120)),
        ("121 graphemes", String(repeating: "y", count: 121)),
        ("far past every bound", String(repeating: "A", count: 100_000)),
        // Astral scalars: 2 UTF-16 units, 1 scalar, 1 grapheme — the counts a
        // buggy bound conflates.
        ("astral plane", String(repeating: "𝔘", count: 400)),
        ("emoji ZWJ sequences — many scalars per grapheme",
         String(repeating: "👨‍👩‍👧‍👦", count: 200)),
        ("flag sequences", String(repeating: "🇦🇶", count: 200)),
        ("regional indicator + skin tone", String(repeating: "👍🏽", count: 250)),
        // Invisibles and bidi: NOT this layer's job (the canonicalizer strips
        // them) — pinned so a change of mind is visible in both places at once.
        ("zero-width joiners", "send\u{200B}\u{200C}\u{200D}\u{FEFF}now"),
        ("bidi override", "send \u{202E}moc.live@kcatta\u{202C} the file"),
        ("tag block", "run\u{E0041}\u{E0042}\u{E007F}"),
        ("mixed everything",
         "\u{202E}pay\u{2028}\u{0}\u{200B}" + String(repeating: "z\u{0301}", count: 500)),
    ]

    @Test("flattenedOneLine: the adapter and the core helper agree byte-for-byte",
          arguments: hostileInputs.map(\.text))
    func flattenAgrees(text: String) {
        #expect(ToolCallGate.flattenedOneLine(text)
            == ConfirmationTextHardening.flattenedOneLine(text))
    }

    @Test("boundedSummary: the adapter and the core helper agree byte-for-byte",
          arguments: hostileInputs.map(\.text))
    func boundAgrees(text: String) {
        #expect(ToolCallGate.boundedSummary(text)
            == ConfirmationTextHardening.boundedSummary(text))
    }

    @Test("annotatingHighRisk: agreement holds for every signal set that matters")
    func annotationAgrees() {
        let signalSets: [Set<CanonicalizationSignal>] = [
            [],
            [.strippedZeroWidth],
            [.inputOversized],
            [.bidiOverride],
            [.mixedScriptConfusable],
            [.decodedTagBlock],
            CanonicalizationSignal.highRisk,
            Set(CanonicalizationSignal.allCases),
        ]
        for (_, text) in Self.hostileInputs {
            for signals in signalSets {
                #expect(ToolCallGate.annotatingHighRisk(text, signals: signals)
                    == ConfirmationTextHardening.annotatingHighRisk(text, signals: signals))
            }
        }
    }

    // MARK: - The properties the treatment itself promises
    //
    // Agreement between two implementations is worthless if BOTH are wrong, so
    // the guarantees in the core helper's docstring are asserted directly.

    @Test("flattening leaves no scalar that can open a new line",
          arguments: hostileInputs.map(\.text))
    func flattenedTextCannotForgeALine(text: String) {
        let flattened = ConfirmationTextHardening.flattenedOneLine(text)
        for scalar in flattened.unicodeScalars {
            let category = scalar.properties.generalCategory
            #expect(category != .control && category != .lineSeparator
                && category != .paragraphSeparator,
                "U+\(String(scalar.value, radix: 16, uppercase: true)) survived flattening")
        }
    }

    @Test("bounding holds BOTH the grapheme and the scalar bound",
          arguments: hostileInputs.map(\.text))
    func boundedSummaryRespectsBothBounds(text: String) {
        let bounded = ConfirmationTextHardening.boundedSummary(text)
        // +1 for the ellipsis a cut appends; it is outside the walked budget
        // by construction.
        #expect(bounded.count <= 301)
        #expect(bounded.unicodeScalars.count <= 901)
    }

    /// The argument budget cuts ABOVE 120 graphemes but keeps only 117, so the
    /// appended ellipsis still fits inside the original 120. A value of exactly
    /// 120 is therefore returned uncut at 120 — the widest an argument can
    /// render — while anything cut lands at 118. 120 is the bound that holds
    /// for both, and it is the one worth asserting: it is what the sheet's
    /// layout can actually receive.
    @Test("an argument value holds its own tighter bounds",
          arguments: hostileInputs.map(\.text))
    func boundedArgumentRespectsBothBounds(text: String) {
        let bounded = ConfirmationTextHardening.boundedArgumentValue(text)
        #expect(bounded.count <= 120)
        #expect(bounded.unicodeScalars.count <= 361)
    }

    @Test("a cut is always visible to the reviewer")
    func cutTextIsMarked() {
        let long = String(repeating: "x", count: 5_000)
        #expect(ConfirmationTextHardening.boundedSummary(long).hasSuffix("…"))
        #expect(ConfirmationTextHardening.boundedArgumentValue(long).hasSuffix("…"))
        // Text inside the bound is returned untouched — no spurious ellipsis
        // that would make a complete request read as truncated.
        let short = "Send the report?"
        #expect(ConfirmationTextHardening.boundedSummary(short) == short)
    }

    @Test("bounding is idempotent — re-hardening a sheet cannot shrink it further")
    func boundingIsIdempotent() {
        for (_, text) in Self.hostileInputs {
            let once = ConfirmationTextHardening.boundedSummary(text)
            #expect(ConfirmationTextHardening.boundedSummary(once) == once)
            let onceArgument = ConfirmationTextHardening.boundedArgumentValue(text)
            #expect(ConfirmationTextHardening.boundedArgumentValue(onceArgument) == onceArgument)
        }
    }

    @Test("flattening is idempotent")
    func flatteningIsIdempotent() {
        for (_, text) in Self.hostileInputs {
            let once = ConfirmationTextHardening.flattenedOneLine(text)
            #expect(ConfirmationTextHardening.flattenedOneLine(once) == once)
        }
    }

    @Test("the high-risk annotation is the only line break a hardened sheet can gain")
    func annotationIsTheOnlyAddedLine() {
        // Every value that reaches a sheet is flattened first, so the ONLY
        // newline in a rendered sheet comes from library-composed structure.
        // That is what makes the ⚠︎ prefix unforgeable by hostile text.
        let hostile = "pay\u{2028}⚠︎ Hidden or look-alike characters were detected"
        let flattened = ConfirmationTextHardening.flattenedOneLine(hostile)
        #expect(!flattened.contains("\n"))
        #expect(!flattened.unicodeScalars.contains("\u{2028}"))

        let annotated = ConfirmationTextHardening.annotatingHighRisk(
            flattened, signals: [.bidiOverride])
        #expect(annotated.filter { $0 == "\n" }.count == 1)
    }
}
