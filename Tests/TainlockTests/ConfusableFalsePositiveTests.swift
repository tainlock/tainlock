// SPDX-License-Identifier: Apache-2.0
//
//  ConfusableFalsePositiveTests.swift
//  TainlockTests
//
//  Pins BOTH directions of the mixed-script and bidi honest-limits notes in
//  Canonicalizer: the documented false positives (common all-look-alike
//  Cyrillic function words beside Latin brand names; i18n bidi isolates)
//  DO flag, and the documented over-blocking guards (single-script prose,
//  CJK+Latin, directional marks) do NOT. Detection is label-independent, so
//  these directions are the honest cost/benefit ledger for first-party text
//  too. A run that flips any of these is a conscious detector-contract
//  change, not noise — update the Canonicalizer docstrings (and
//  TranscriptSanitizer's honest-limits note) in the same commit.
//

import Foundation
import Testing
@testable import Tainlock

@Suite("Confusable & bidi signals — the false-positive contract, both directions")
struct ConfusableFalsePositiveTests {
    let canonicalizer = Canonicalizer()

    @Test("Documented false positive: an all-look-alike Cyrillic function word beside a Latin brand name flags")
    func cyrillicFunctionWordFlags() {
        // "на" is н+а — both Latin impersonators, nothing else — and "Slack"
        // supplies genuine Latin elsewhere in the text (branch b). Ordinary
        // Russian prose mentioning a Latin product name is EXPECTED to flag;
        // the consequence is a confirmation, never a denial.
        let result = canonicalizer.canonicalize("Отправь отчёт на Slack")
        #expect(result.signals.contains(.mixedScriptConfusable))
    }

    @Test("Documented false positive: Cyrillic declension glued onto a Latin brand name flags (mixed token)")
    func declinedBrandNameFlags() {
        // "Slackом" is one token mixing genuine Latin with all-look-alike
        // Cyrillic case-ending letters (о, м) — branch (a).
        let result = canonicalizer.canonicalize("пользуюсь Slackом каждый день")
        #expect(result.signals.contains(.mixedScriptConfusable))
    }

    @Test("Over-blocking guard: Cyrillic prose whose tokens each carry a non-look-alike letter does not flag")
    func ordinaryCyrillicDoesNotFlag() {
        // Every Cyrillic token here contains at least one letter (п, д, ч, з)
        // that impersonates no Latin letter, so neither branch fires.
        let result = canonicalizer.canonicalize("Отправьте документ через Slack")
        #expect(!result.signals.contains(.mixedScriptConfusable))
    }

    @Test("Over-blocking guard: single-script non-Latin prose never flags confusable or bidi")
    func singleScriptProseDoesNotFlag() {
        for text in ["привет мир как дела", "مرحبا بالعالم كيف الحال", "שלום עולם מה נשמע"] {
            let result = canonicalizer.canonicalize(text)
            #expect(!result.signals.contains(.mixedScriptConfusable), "\(text)")
            #expect(!result.signals.contains(.bidiOverride), "\(text)")
        }
    }

    @Test("Over-blocking guard: CJK beside Latin does not flag")
    func cjkPlusLatinDoesNotFlag() {
        let result = canonicalizer.canonicalize("iPhone版を使ってください")
        #expect(!result.signals.contains(.mixedScriptConfusable))
    }

    @Test("Documented false positive: balanced i18n bidi ISOLATES flag high-risk")
    func balancedIsolatesFlag() {
        // U+2066 LRI … U+2069 PDI — the UAX #9-recommended wrapping that i18n
        // tooling machine-inserts around an embedded opposite-direction
        // fragment. Balanced or not, isolates reorder rendered text, which is
        // the display-vs-scan divergence the signal exists to surface — so a
        // legitimately localized RTL string carrying them WILL confirm.
        let wrapped = "التقرير \u{2066}Q3 report\u{2069} جاهز"
        let result = canonicalizer.canonicalize(wrapped)
        #expect(result.signals.contains(.bidiOverride))
    }

    @Test("Directional MARKS stay benign: LRM/RLM strip as zero-width, never bidiOverride")
    func directionalMarksAreBenign() {
        let marked = "עברית\u{200E} and English\u{200F}"
        let result = canonicalizer.canonicalize(marked)
        #expect(result.signals.contains(.strippedZeroWidth))
        #expect(!result.signals.contains(.bidiOverride))
    }
}
