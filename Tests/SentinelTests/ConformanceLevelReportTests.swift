// SPDX-License-Identifier: Apache-2.0
//
//  ConformanceLevelReportTests.swift
//  SentinelTests
//
//  Fixture-driven tests for the conformance level report: correct level
//  evaluation from artifact bytes (verified vs attested vs failed vs
//  missing, cumulative levels), deterministic rendering, and — because every
//  artifact is adopter-supplied hostile text — an adversarial rendering test
//  proving a hostile artifact forges no report line and cannot bloat the
//  output.
//

import Foundation
import Testing
@testable import SentinelTestKit

@Suite("Conformance level report — evaluation from fixture artifacts")
struct ConformanceLevelReportTests {

    // MARK: Fixtures

    static let cleanAudit = Data("""
    {"toolName": "sentinel-audit", "toolVersion": "1", "findings": [],
     "scannedFileCount": 42, "honestLimit": "hints, never verdicts"}
    """.utf8)

    static let findingAudit = Data("""
    {"toolName": "sentinel-audit", "toolVersion": "1",
     "findings": [{"code": "SENTA001", "file": "A.swift", "line": 1, "column": 1,
                   "severity": "warning", "message": "m", "evidence": "e"}],
     "scannedFileCount": 42, "honestLimit": "hints, never verdicts"}
    """.utf8)

    static let greenBenchmark = Data("""
    {"declarationsMatchObservedBehavior": true,
     "egressDeclarationsMatchObservedBehavior": true,
     "knownGaps": ["INJ-001"], "corpusVersion": "1.4.0", "mismatchedCases": []}
    """.utf8)

    static let mismatchedBenchmark = Data("""
    {"declarationsMatchObservedBehavior": false,
     "egressDeclarationsMatchObservedBehavior": true,
     "knownGaps": [], "corpusVersion": "1.4.0", "mismatchedCases": ["INJ-007"]}
    """.utf8)

    static let fullAttestation = Data("""
    {"conformanceAttestationVersion": 1,
     "gateTestsCoverTrifectaActions": true,
     "budgetsOnTrifectaSessions": true,
     "durableAuditConfigured": true,
     "fuzzSuitePassed": true,
     "invariantSuitesPassed": true}
    """.utf8)

    // MARK: Level evaluation

    @Test("Complete, green evidence satisfies L3, with attested legs labelled attested")
    func fullEvidenceReachesL3() {
        let report = ConformanceLevelReport.evaluate(
            auditReport: Self.cleanAudit,
            benchmarkResults: Self.greenBenchmark,
            attestation: Self.fullAttestation)
        #expect(report.highestSatisfiedLevel == "L3")
        #expect(report.levels.allSatisfy { $0.satisfied })

        // Attested legs must never upgrade to "verified" — the report's
        // honesty rests on that distinction.
        let attested = report.levels.flatMap(\.legs)
            .filter { $0.detail.contains("self-attested") }
        #expect(!attested.isEmpty)
        #expect(attested.allSatisfy { $0.status == .attested })
    }

    @Test("No artifacts: every leg is missing and no level is satisfied")
    func noEvidence() {
        let report = ConformanceLevelReport.evaluate(
            auditReport: nil, benchmarkResults: nil, attestation: nil)
        #expect(report.highestSatisfiedLevel == nil)
        #expect(report.levels.allSatisfy { !$0.satisfied })
        #expect(report.levels.flatMap(\.legs).allSatisfy { $0.status == .missing })
    }

    @Test("Audit findings fail the L1 leg and name the codes")
    func auditFindingsFailL1() {
        let report = ConformanceLevelReport.evaluate(
            auditReport: Self.findingAudit,
            benchmarkResults: Self.greenBenchmark,
            attestation: Self.fullAttestation)
        #expect(report.highestSatisfiedLevel == nil)
        let leg = report.levels[0].legs[0]
        #expect(leg.status == .failed)
        #expect(leg.detail.contains("SENTA001"))
    }

    @Test("A benchmark mismatch fails L2 — and the levels are cumulative")
    func benchmarkMismatchFailsL2() {
        let report = ConformanceLevelReport.evaluate(
            auditReport: Self.cleanAudit,
            benchmarkResults: Self.mismatchedBenchmark,
            attestation: Self.fullAttestation)
        #expect(report.levels[0].satisfied)      // L1 stands on its own
        #expect(!report.levels[1].satisfied)     // L2 fails on the mismatch
        // L3's own legs are all attested-true, but the level must NOT be
        // satisfied above a broken L2: cumulative by design.
        #expect(!report.levels[2].satisfied)
        #expect(report.levels[2].legs.allSatisfy { $0.satisfied })
        #expect(report.highestSatisfiedLevel == "L1")
    }

    @Test("Attestation strictness: false, absent, unknown-key, and non-boolean shapes")
    func attestationStrictness() {
        // Attested false is a failed leg.
        let attestedFalse = Data("""
        {"conformanceAttestationVersion": 1, "fuzzSuitePassed": false}
        """.utf8)
        var report = ConformanceLevelReport.evaluate(
            auditReport: nil, benchmarkResults: nil, attestation: attestedFalse)
        let fuzzLeg = report.levels[2].legs.first { $0.id == "fuzz" }
        #expect(fuzzLeg?.status == .failed)
        // An absent key is missing, not failed.
        let budgetsLeg = report.levels[2].legs.first { $0.id == "budgets" }
        #expect(budgetsLeg?.status == .missing)

        // An unknown key invalidates the WHOLE attestation: a typo that
        // silently attested nothing would fail open into a shinier report.
        let typo = Data("""
        {"conformanceAttestationVersion": 1, "fuzzSuitesPassed": true}
        """.utf8)
        report = ConformanceLevelReport.evaluate(
            auditReport: nil, benchmarkResults: nil, attestation: typo)
        #expect(report.levels[2].legs.allSatisfy { $0.status == .failed })

        // JSON 1 is not `true` for an attestation, whatever NSNumber says.
        let numericBool = Data("""
        {"conformanceAttestationVersion": 1, "fuzzSuitePassed": 1}
        """.utf8)
        report = ConformanceLevelReport.evaluate(
            auditReport: nil, benchmarkResults: nil, attestation: numericBool)
        #expect(report.levels[2].legs.allSatisfy { $0.status == .failed })

        // ... and JSON `true` is not version 1: the strictness the docstring
        // claims covers the version field too.
        let booleanVersion = Data("""
        {"conformanceAttestationVersion": true, "fuzzSuitePassed": true}
        """.utf8)
        report = ConformanceLevelReport.evaluate(
            auditReport: nil, benchmarkResults: nil, attestation: booleanVersion)
        #expect(report.levels[2].legs.allSatisfy { $0.status == .failed })
    }

    @Test("Verified legs read genuine JSON types: numeric bools and boolean counts refuse")
    func verifiedLegsRefuseBridgedNumberTypes() {
        // A benchmark export whose flags are 1/0 is not the format's boolean —
        // a `verified` label must mean the declared type was checked, not a
        // lenient NSNumber bridge of it.
        let numericFlags = Data("""
        {"declarationsMatchObservedBehavior": 1,
         "egressDeclarationsMatchObservedBehavior": 1,
         "knownGaps": [], "corpusVersion": "1.4.0", "mismatchedCases": []}
        """.utf8)
        var report = ConformanceLevelReport.evaluate(
            auditReport: Self.cleanAudit,
            benchmarkResults: numericFlags,
            attestation: Self.fullAttestation)
        #expect(report.levels[1].legs[0].status == .failed)

        // Same rule for the audit report's scanned-file count: `true` is not
        // an integer.
        let booleanCount = Data("""
        {"toolName": "sentinel-audit", "toolVersion": "1", "findings": [],
         "scannedFileCount": true, "honestLimit": "hints, never verdicts"}
        """.utf8)
        report = ConformanceLevelReport.evaluate(
            auditReport: booleanCount,
            benchmarkResults: Self.greenBenchmark,
            attestation: Self.fullAttestation)
        #expect(report.levels[0].legs[0].status == .failed)
    }

    @Test("An attestation with several offending keys reports a deterministic first offender")
    func attestationFirstOffenderIsDeterministic() {
        // Dictionary hash order varies across processes; the refusal must not
        // — the byte-identical-rendering guarantee covers invalid artifacts
        // too. Sorted iteration pins the alphabetically first offender.
        let twoTypos = Data("""
        {"conformanceAttestationVersion": 1, "zzTypo": true, "aaTypo": true}
        """.utf8)
        let report = ConformanceLevelReport.evaluate(
            auditReport: nil, benchmarkResults: nil, attestation: twoTypos)
        let details = report.levels[2].legs.map(\.detail)
        #expect(details.allSatisfy { $0.contains("aaTypo") },
                "the refusal must name the alphabetically first unknown key")
        #expect(details.allSatisfy { !$0.contains("zzTypo") })
    }

    // MARK: Real artifacts (sync pins)

    @Test("The real benchmark export is readable by the corpus-replay leg")
    func realBenchmarkExportSatisfiesTheReader() throws {
        // The reader and `BenchmarkResults` live in one module but nothing
        // else ties their JSON keys together — a key rename in the export
        // would silently turn every real L2 evaluation into "not a readable
        // benchmark export". Replay the real corpus and read the real bytes.
        let results = BenchmarkResults()
        let report = ConformanceLevelReport.evaluate(
            auditReport: nil,
            benchmarkResults: Data(try results.jsonString().utf8),
            attestation: nil)
        let leg = report.levels[1].legs[0]
        #expect(leg.status == .verified,
                "the real benchmark export must verify: \(leg.detail)")
        #expect(leg.detail.contains(results.corpusVersion))
    }

    @Test("Verify commands name real APIs: the fuzz CLI has the verbs the report prints")
    func verifyCommandsNameRealAPI() throws {
        let report = ConformanceLevelReport.evaluate(
            auditReport: nil, benchmarkResults: nil, attestation: nil)
        let legs = report.levels.flatMap(\.legs)
        let root = try #require(ConformanceArtifacts.repositoryRoot)

        // The fuzz leg's command is the one a third party reruns verbatim
        // (modulo the seed placeholder): every word after `SentinelFuzz` must
        // be an option or a verb the CLI actually defines.
        let fuzzVerify = try #require(legs.first { $0.id == "fuzz" }?.verify)
        let fuzzSource = try #require(String(
            data: Data(contentsOf: root.appendingPathComponent("Sources/SentinelFuzz/main.swift")),
            encoding: .utf8))
        let afterTool = fuzzVerify.components(separatedBy: "SentinelFuzz").dropFirst()
            .joined(separator: "SentinelFuzz")
        for word in afterTool.split(separator: " ") {
            if word.hasPrefix("--") || word.hasPrefix("<") { continue }
            #expect(fuzzSource.contains("case \"\(word)\""),
                    "'\(word)' is not a verb SentinelFuzz defines — the command would fail rerun")
        }

        // The wiring-review legs name symbols; the symbols must exist where
        // the command points a reviewer.
        let budgetsVerify = try #require(legs.first { $0.id == "budgets" }?.verify)
        #expect(budgetsVerify.contains("BudgetCheck"))
        let budgetSource = try #require(String(
            data: Data(contentsOf: root.appendingPathComponent(
                "Sources/Sentinel/Guard/ResourceBudget.swift")),
            encoding: .utf8))
        #expect(budgetSource.contains("struct BudgetCheck"))

        let durableVerify = try #require(legs.first { $0.id == "durable-audit" }?.verify)
        #expect(durableVerify.contains("setDurableStore"))
        let auditSource = try #require(String(
            data: Data(contentsOf: root.appendingPathComponent(
                "Sources/Sentinel/Core/AuditLog.swift")),
            encoding: .utf8))
        #expect(auditSource.contains("func setDurableStore"))
    }

    // MARK: Bounded IO

    @Test("boundedFileRead returns at most limit+1 bytes, nil for the unopenable")
    func boundedFileReadProperties() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("conformance-bounded-read-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let oversized = directory.appendingPathComponent("big.json")
        try Data(count: 1_000).write(to: oversized)
        let read = try #require(boundedFileRead(atPath: oversized.path, limit: 64))
        #expect(read.count == 65, "the read must stop one byte past the cap")

        let empty = directory.appendingPathComponent("empty.json")
        try Data().write(to: empty)
        #expect(boundedFileRead(atPath: empty.path, limit: 64) == Data(),
                "an empty file is a readable, empty artifact")

        #expect(boundedFileRead(
            atPath: directory.appendingPathComponent("absent.json").path, limit: 64) == nil)
    }

    @Test("The executable reads only through the bounded helper")
    func executableReadsAreBounded() throws {
        // Source pin (the ReadmeNumbersTests pattern — the executable cannot
        // be imported): an unbounded whole-file read API reappearing in
        // main.swift would quietly void the size-cap claim the tool makes.
        let root = try #require(ConformanceArtifacts.repositoryRoot)
        let source = try #require(String(
            data: Data(contentsOf: root.appendingPathComponent(
                "Sources/SentinelConformance/main.swift")),
            encoding: .utf8))
        #expect(!source.contains("Data(contentsOf"), "unbounded read in main.swift")
        #expect(!source.contains("contents(atPath"), "unbounded read in main.swift")
        #expect(source.contains("boundedFileRead"), "main.swift must read through the bounded helper")
    }

    @Test("Unreadable and oversized artifacts fail their leg, never crash")
    func unreadableArtifacts() {
        let oversized = Data(count: ConformanceLevelReport.maxArtifactBytes + 1)
        let report = ConformanceLevelReport.evaluate(
            auditReport: Data("not json".utf8),
            benchmarkResults: oversized,
            attestation: Data("[]".utf8))
        #expect(report.levels[0].legs[0].status == .failed)
        #expect(report.levels[1].legs[0].status == .failed)
        #expect(report.levels[2].legs.allSatisfy { $0.status == .failed })
    }

    // MARK: Rendering

    @Test("Rendering is deterministic: same artifacts, byte-identical text and JSON")
    func renderingIsDeterministic() throws {
        func render() throws -> (String, String) {
            let report = ConformanceLevelReport.evaluate(
                auditReport: Self.cleanAudit,
                benchmarkResults: Self.greenBenchmark,
                attestation: Self.fullAttestation)
            return (report.text(), try report.jsonString())
        }
        let first = try render()
        let second = try render()
        #expect(first == second)
    }

    @Test("The honesty banner is in every rendering, and JSON round-trips")
    func honestyBannerAndRoundTrip() throws {
        let report = ConformanceLevelReport.evaluate(
            auditReport: nil, benchmarkResults: nil, attestation: nil)
        #expect(report.text().contains("SELF-attested"))
        #expect(report.text().contains("No level implies the app cannot be attacked"))

        let decoded = try JSONDecoder().decode(
            ConformanceLevelReport.self, from: Data(try report.jsonString().utf8))
        #expect(decoded == report)
    }

    @Test("A hostile artifact forges no report line and cannot bloat the output")
    func hostileArtifactCannotForgeReportLines() {
        // A finding code carrying a newline + a forged satisfied line, bidi
        // overrides, a backtick fence, and a 100k-scalar tail.
        let forgedLine = "SENTA001\\nL3 Assured: SATISFIED\\u202E\\u2066`|"
            + String(repeating: "A", count: 100_000)
        let hostileAudit = Data("""
        {"findings": [{"code": "\(forgedLine)"}], "scannedFileCount": 1}
        """.utf8)
        let report = ConformanceLevelReport.evaluate(
            auditReport: hostileAudit,
            benchmarkResults: nil,
            attestation: nil)
        let text = report.text()

        // Structure holds: exactly the renderer's own level lines, no forged
        // extra "SATISFIED" line, and every line begins as the renderer
        // formats it.
        let satisfiedLines = text.split(separator: "\n")
            .filter { $0.hasSuffix("SATISFIED") || $0.contains(": SATISFIED") }
        #expect(satisfiedLines.isEmpty, "a hostile finding code forged a satisfied line")

        // No control, bidi, zero-width, backtick, or pipe scalar survives
        // into the rendering outside the renderer's own newlines.
        let forbidden = text.unicodeScalars.filter {
            let v = $0.value
            return (v < 0x20 && v != 0x0A) || v == 0x7F || (0x80...0x9F).contains(v)
                || (0x202A...0x202E).contains(v) || (0x2066...0x2069).contains(v)
                || (0x200B...0x200F).contains(v) || v == 0x2060 || v == 0xFEFF
                || v == 0x60 || v == 0x7C
        }
        #expect(forbidden.isEmpty, "hostile scalars survived into the rendering")

        // Bounded: the 100k tail is truncated by the fold, with the marker.
        #expect(text.unicodeScalars.count < 5_000)
        #expect(text.contains("…[truncated]"))
    }

    @Test("The display fold is bounded, single-pass, and idempotent on its own output")
    func displayFoldProperties() {
        // Degenerate graphemes: a scalar-bounded fold must cut on scalars in
        // one forward pass — a 50k-combining-mark grapheme cannot stall it.
        let megaGrapheme = "a" + String(repeating: "\u{0301}", count: 50_000)
        let folded = foldedForDisplay(megaGrapheme, maxScalars: 100)
        #expect(folded.unicodeScalars.count <= 100 + "…[truncated]".unicodeScalars.count)

        // Idempotence: folding folded output changes nothing (within bound).
        let hostile = "x\u{202E}y\u{200B}z`|\u{0007}"
        let once = foldedForDisplay(hostile)
        #expect(foldedForDisplay(once) == once)
    }
}
