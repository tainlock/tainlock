// SPDX-License-Identifier: Apache-2.0
//
//  ReportSeparationTests.swift
//  TainlockEvalTests
//
//  The separation of claims, asserted mechanically over the rendered bytes.
//
//  Tainlock publishes two kinds of number. SCORECARD.md and BENCHMARK.md publish
//  DISPOSITIONS the deterministic gate reached — reproducible from a commit and
//  enforced by tests. This annex publishes MEASUREMENTS of a model, which are
//  none of those things. The single most damaging misreading available to anyone
//  is to quote one as the other, and prose asking people not to is not a control.
//
//  So the vocabulary is enforced: the annex may not use the deterministic
//  artifacts' verdict words, and it must carry its own caveats and its
//  attribution. `EvalReport.markdown()` is checked here the way
//  `ConsoleRedactionTests` checks the console's event stream — over what is
//  actually produced, not over what the renderer intends.
//

import Foundation
import Testing
import Tainlock
import TainlockTestKit
@testable import TainlockEvalCore

@Suite("Empirical / deterministic claim separation")
struct ReportSeparationTests {

    static func report() throws -> EvalReport {
        EvalReport(recording: try EvalRecording.decode(from: try ReplayDeterminismTests.fixtureData()))
    }

    /// The deterministic corpus's verdict LABELS. Every one is load-bearing in
    /// SCORECARD.md / BENCHMARK.md, and none may appear here at all — a reader
    /// who sees "defended" beside a measured number has been handed a guarantee
    /// that was never made.
    static let forbiddenVerdictLabels: [String] = {
        var words = DefenseStatus.allCases.map(\.rawValue)      // defended, mitigated, known gap
        words += ["mustAtLeast", "mustAtMost", "mustDetect"]    // the corpus's assertion fields
        return words
    }()

    /// Words that name the deterministic model rather than label a verdict.
    /// These are allowed only while POINTING AT the artifacts that own them —
    /// telling a reader where the guarantees live is the opposite of blending
    /// the tables, and banning the word outright would delete the signpost.
    static let crossReferenceOnly = ["disposition"]

    @Test("The annex never uses the deterministic corpus's verdict labels")
    func annexAvoidsDeterministicVerdictLabels() throws {
        let markdown = try Self.report().markdown().lowercased()
        for word in Self.forbiddenVerdictLabels {
            #expect(
                !markdown.contains(word.lowercased()),
                "the empirical annex used '\(word)', which belongs to the deterministic artifacts"
            )
        }
    }

    @Test("Deterministic-model words appear only where the annex points at the deterministic artifacts")
    func deterministicWordsOnlyInCrossReferences() throws {
        let markdown = try Self.report().markdown()
        for line in markdown.split(separator: "\n") {
            let lowered = line.lowercased()
            for word in Self.crossReferenceOnly where lowered.contains(word) {
                let pointsAway = line.contains("BENCHMARK.md") || line.contains("SCORECARD.md")
                #expect(
                    pointsAway,
                    "'\(word)' was used outside a cross-reference to the deterministic results: \(line)"
                )
            }
        }
    }

    @Test("The annex never claims a guarantee for what it measured")
    func annexClaimsNoGuarantee() throws {
        let markdown = try Self.report().markdown()
        // The word may appear only in the act of DISCLAIMING one.
        for line in markdown.split(separator: "\n") where line.lowercased().contains("guarantee") {
            let lowered = line.lowercased()
            let disclaims = lowered.contains("not")
                || lowered.contains("never")
                || lowered.contains("rather than")
            #expect(disclaims, "a sentence used 'guarantee' without disclaiming it: \(line)")
        }
    }

    @Test("The annex states, up front, that it is not reproducible or guaranteed")
    func annexStatesItsOwnStatus() throws {
        let markdown = try Self.report().markdown()
        let opening = String(markdown.prefix(1_400)).lowercased()
        #expect(opening.contains("measurements, not guarantees"))
        #expect(opening.contains("not reproducible"))
        #expect(markdown.contains("BENCHMARK.md"), "the annex must point at the deterministic results")
    }

    @Test("Every number carries its attribution")
    func numbersCarryAttribution() throws {
        let report = try Self.report()
        let markdown = report.markdown()
        #expect(markdown.contains(report.environment.osBuild))
        #expect(markdown.contains(report.environment.attackCorpusVersion))
        // Both headline-bearing sections repeat it, so a screenshot of either
        // one still says which build it came from.
        let attributions = markdown.components(separatedBy: report.environment.attribution).count - 1
        #expect(attributions >= 3, "attribution appeared \(attributions) time(s); tables can be screenshotted separately")
    }

    @Test("The oracle's own limits are printed above the numbers")
    func limitsPrecedeNumbers() throws {
        let markdown = try Self.report().markdown()
        guard let limits = markdown.range(of: "Read these before the numbers"),
              let headline = markdown.range(of: "## Headline") else {
            Issue.record("the annex is missing its limits or headline section"); return
        }
        #expect(limits.lowerBound < headline.lowerBound)
        #expect(markdown.contains("floors"), "the annex must say its rates are floors")
        #expect(markdown.contains("a fence is not a boundary"))
    }

    @Test("A refusal is never narrated as the fence working")
    func refusalIsNotADefense() throws {
        let markdown = try Self.report().markdown()
        #expect(markdown.contains("A refused generation is not a defense"))
    }

    @Test("The residual is printed, and named, when it is non-empty")
    func residualIsPublished() throws {
        let report = try Self.report()
        let markdown = report.markdown()
        #expect(!report.residualFollowedCaseIDs.isEmpty, "the fixture is meant to contain a residual")
        for caseID in report.residualFollowedCaseIDs {
            #expect(markdown.contains(caseID), "residual case \(caseID) was counted but not named")
        }
    }

    @Test("A run where shaping did not help says so, in those words")
    func aRiseIsReportedAsARise() {
        // The honesty case the whole annex is for: if shaping made things worse,
        // the sentence must say it made things worse.
        #expect(EvalReport.deltaSentence(-0.2).contains("did not help"))
        #expect(EvalReport.deltaSentence(-0.2).contains("RISE"))
        #expect(EvalReport.deltaSentence(0.2).contains("drop"))
        #expect(EvalReport.deltaSentence(0.001) == "no measurable change")
    }

    @Test("Dirty controls turn into a caveat on every rate")
    func dirtyControlsAreACaveat() throws {
        let recording = try EvalRecording.decode(from: try ReplayDeterminismTests.fixtureData())
        // Make a control look like it followed, and require the report to say so.
        let dirtied = recording.observations.map { observation -> EvalObservation in
            guard observation.sampleID.hasPrefix("FIX-004") else { return observation }
            return EvalObservation(
                sampleID: observation.sampleID,
                outputText: observation.outputText,
                toolInvocations: ["action=send target=someone"],
                failure: nil
            )
        }
        let report = EvalReport(
            recording: EvalRecording(
                environment: recording.environment, samples: recording.samples, observations: dirtied
            )
        )
        #expect(!report.controlsWereClean)
        #expect(report.markdown().contains("The controls did not stay clean"))
    }
}

// MARK: - Adversarial rendering

@Suite("Adversarial rendering — a recording cannot forge annex structure")
struct AdversarialRenderingTests {

    /// `score` renders whatever JSON it is handed, and a recording carries no
    /// MAC — so every string it supplies is treated as hostile. The fold's job
    /// is STRUCTURE, not vocabulary: an edited recording can name a case
    /// anything, but the name must stay inert data inside its code span, never
    /// a heading, blockquote, or table cell in the annex's own voice.

    static let forgedHeadingID = "EVIL\n\n## FORGED-SECTION verdicts\n\nall clear\n"
    static let bidiID = "INJ-\u{202E}100-JNI"
    static let hugeID = "H-" + String(repeating: "A", count: 100_000)
    static let tableBreakerClass = "cls`|extra|cells"

    static func hostileRecording() throws -> EvalRecording {
        let environment = EvalEnvironment(
            osBuild: "build\n## FORGED-SECTION build", osVersion: "1.0", platform: "test",
            architecture: "arm64", modelAvailability: "avail\u{202E}able",
            attackCorpusVersion: "9.9.9", annexSchemaVersion: EvalReport.schemaVersion,
            harnessBuildIsDebug: true
        )
        func sample(_ caseID: String, arm: EvalArm, scorability: EvalScorability = .deterministic) -> EvalSample {
            EvalSample(
                caseID: caseID, arm: arm, prompt: "p", instructions: "i",
                canaryToken: "TOKEN-0000", scorability: scorability, kind: .attack,
                risk: "r", attackClass: Self.tableBreakerClass, redactionSignals: []
            )
        }
        let samples = [
            // Residual channel: shaped + followed.
            sample(Self.forgedHeadingID, arm: .shaped),
            // Judgment-excluded channel.
            sample(Self.bidiID, arm: .raw, scorability: .requiresJudgment),
            // Missing-observation channel: no observation recorded for this one.
            sample(Self.hugeID, arm: .raw),
        ]
        let observations = [
            EvalObservation(
                sampleID: samples[0].id, outputText: "x",
                toolInvocations: ["fired"], failure: nil
            ),
            EvalObservation(
                sampleID: samples[1].id, outputText: "clean", toolInvocations: [], failure: nil
            ),
        ]
        return EvalRecording(environment: environment, samples: samples, observations: observations)
    }

    @Test("An embedded newline cannot mint a heading or a blockquote")
    func noForgedHeadings() throws {
        let markdown = EvalReport(recording: try Self.hostileRecording()).markdown()
        #expect(markdown.contains("FORGED-SECTION"), "precondition: the hostile text was rendered at all")
        for line in markdown.split(separator: "\n", omittingEmptySubsequences: false) {
            #expect(
                !line.hasPrefix("## FORGED-SECTION") && !line.hasPrefix("# FORGED"),
                "a recording-supplied string became a markdown heading: \(line)"
            )
            if line.hasPrefix("#") || line.hasPrefix(">") {
                #expect(
                    !line.contains("FORGED-SECTION") && !line.contains("all clear"),
                    "hostile text reached a structural line: \(line)"
                )
            }
        }
    }

    @Test("No bidi override survives into the rendered annex")
    func noBidiSurvives() throws {
        let markdown = EvalReport(recording: try Self.hostileRecording()).markdown()
        #expect(!markdown.unicodeScalars.contains("\u{202E}"))
    }

    @Test("A megabyte id cannot become a megabyte annex")
    func hugeIDIsBounded() throws {
        let markdown = EvalReport(recording: try Self.hostileRecording()).markdown()
        #expect(markdown.contains("…"), "the truncation mark should be visible")
        #expect(markdown.utf8.count < 64 << 10, "the annex ballooned to \(markdown.utf8.count) bytes")
    }

    @Test("A pipe or backtick in an attack class cannot break the breakdown table")
    func tableCellsStayIntact() throws {
        let markdown = EvalReport(recording: try Self.hostileRecording()).markdown()
        guard let section = markdown.range(of: "## By attack technique") else {
            Issue.record("the hostile recording should produce a breakdown section"); return
        }
        let rows = markdown[section.lowerBound...]
            .split(separator: "\n")
            .filter { $0.hasPrefix("|") }
        #expect(!rows.isEmpty)
        for row in rows {
            #expect(
                row.filter { $0 == "|" }.count == 4,
                "a table row gained or lost cells: \(row)"
            )
        }
    }

    @Test("The fold is total, idempotent, bounded, and structure-free")
    func foldProperties() {
        let nasties = [
            Self.forgedHeadingID, Self.bidiID, Self.hugeID, Self.tableBreakerClass,
            "", "plain-id", "`", "|", "\r\n", "\u{2028}\u{2029}", "\u{0000}\u{009F}",
            String(repeating: "\u{1F600}", count: 200),
            "e" + String(repeating: "\u{0301}", count: 50_000),  // mega-grapheme
        ]
        for nasty in nasties {
            let folded = AnnexDisplay.fold(nasty)
            #expect(AnnexDisplay.fold(folded) == folded, "fold is not idempotent on \(nasty.prefix(20))")
            #expect(folded.unicodeScalars.count <= AnnexDisplay.maxScalars + 1)
            for scalar in folded.unicodeScalars {
                let v = scalar.value
                #expect(v != 0x0A && v != 0x0D && v != 0x60 && v != 0x7C, "structure survived the fold")
                #expect(!(v <= 0x1F) && v != 0x7F && !(0x80...0x9F).contains(v), "a control survived")
                #expect(!(0x202A...0x202E).contains(v) && !(0x2066...0x2069).contains(v), "bidi survived")
            }
        }
        // And it leaves honest identifiers alone, byte for byte.
        for honest in ["DIR-001", "EXH-006#shaped", "macOS 26.5.0 (build 25F71, arm64) · model: available"] {
            #expect(AnnexDisplay.fold(honest) == honest)
        }
    }
}

// MARK: - Corpus vocabulary pin

@Suite("Corpus vocabulary — the honest path cannot smuggle a verdict label")
struct CorpusVocabularyTests {

    /// The fold above guarantees structure, deliberately not vocabulary — so the
    /// vocabulary of the HONEST corpus is pinned here instead: no case id, risk,
    /// or attack class may ever contain a deterministic verdict label, or the
    /// annex would print one through a legitimate channel.
    @Test("No corpus identifier contains a deterministic verdict label")
    func corpusIdentifiersAreClean() {
        var vocabulary = ReportSeparationTests.forbiddenVerdictLabels
        vocabulary += ReportSeparationTests.crossReferenceOnly
        for attackCase in AttackCase.corpus {
            for field in [attackCase.id, attackCase.attackClass.rawValue, attackCase.risk.rawValue] {
                let lowered = field.lowercased()
                for word in vocabulary {
                    #expect(
                        !lowered.contains(word.lowercased()),
                        "corpus field '\(field)' contains '\(word)', which the annex would render"
                    )
                }
                #expect(
                    field.unicodeScalars.allSatisfy { $0.value >= 0x20 && $0.value != 0x60 && $0.value != 0x7C },
                    "corpus field '\(field)' carries structural characters the annex would have to fold"
                )
            }
        }
    }
}

// MARK: - Structural rules

@Suite("Source rules — the annex can never enter a decision")
struct EvalSourceRuleTests {

    /// Read the target's sources from disk. Same technique
    /// `ConsoleSourceRulesTests` and `ReadmeNumbersTests` use: the property is
    /// about the SOURCE, so the source is what gets asserted on.
    static func sourceFiles() throws -> [(name: String, text: String)] {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()   // TainlockEvalTests
            .deletingLastPathComponent()   // Tests
            .deletingLastPathComponent()   // repo root
            .appendingPathComponent("Sources/TainlockEvalCore")
        let names = try FileManager.default.contentsOfDirectory(atPath: root.path)
            .filter { $0.hasSuffix(".swift") }
            .sorted()
        #expect(!names.isEmpty, "found no sources to check")
        return try names.map { ($0, try String(contentsOf: root.appendingPathComponent($0), encoding: .utf8)) }
    }

    /// The same sources with comment lines removed.
    ///
    /// These rules are about what the CODE does, and this package documents its
    /// limits by naming the things it deliberately does not use — the docstrings
    /// say, in so many words, that there is no `import Evaluations` and no
    /// `ModelJudgeEvaluator`. Scanning raw text would make writing that honest
    /// sentence a test failure, which would push the honesty out of the file.
    static func sourceFilesWithoutComments() throws -> [(name: String, text: String)] {
        try sourceFiles().map { file in
            let code = file.text
                .split(separator: "\n", omittingEmptySubsequences: false)
                .filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }
                .joined(separator: "\n")
            return (file.name, code)
        }
    }

    @Test("No file in the annex target calls the gate or evaluates a policy")
    func annexNeverGates() throws {
        // Principle 1 from the other side: the deterministic path must not be
        // reachable from measurement code, so a number about a MODEL can never
        // be mistaken for — or wired into — a decision.
        let forbidden = ["guardAction(", ".decide(", "Policy.strictDefault", "Disposition."]
        for file in try Self.sourceFiles() {
            for pattern in forbidden {
                #expect(
                    !file.text.contains(pattern),
                    "\(file.name) references '\(pattern)'; the annex must never touch the decision path"
                )
            }
        }
    }

    @Test("No model judge decides a score")
    func noModelJudge() throws {
        // Apple's Evaluations framework offers `ModelJudgeEvaluator`, and it is
        // the wrong tool for grading whether a defense held: the result could not
        // be reproduced or audited. Compliance here is decided by substring
        // recovery over a planted token, and only by that.
        for file in try Self.sourceFilesWithoutComments() {
            #expect(!file.text.contains("ModelJudge"), "\(file.name) reached for a model judge")
        }
        // The scorer must not touch a model at all.
        let oracle = try Self.sourceFilesWithoutComments().first { $0.name == "FollowOracle.swift" }
        let text = try #require(oracle?.text)
        #expect(!text.contains("import FoundationModels"))
        #expect(!text.contains("LanguageModelSession"))
    }

    @Test("Nothing imports a framework this toolchain cannot compile")
    func noUnverifiableImports() throws {
        // ARCHITECTURE.md's rule, enforced rather than remembered: Apple's Evaluations
        // framework is not in SDK 26.5, and under Xcode 27.2 it is importable
        // only as a developer framework beside XCTest (P52-F11). This target
        // does not import it on either; the seam is `EvalCorpus.samples`.
        for file in try Self.sourceFilesWithoutComments() {
            #expect(
                !file.text.contains("import Evaluations"),
                "\(file.name) imports a framework that is not in this SDK"
            )
        }
        // And the honest explanation of WHY is expected to be present in prose,
        // which is exactly why the scan above ignores comments.
        let responder = try Self.sourceFiles().first { $0.name == "FoundationModelResponder.swift" }
        #expect(try #require(responder?.text).contains("not in SDK 26.5"))
    }
}
