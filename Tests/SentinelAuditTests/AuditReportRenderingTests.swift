// SPDX-License-Identifier: Apache-2.0
//
//  AuditReportRenderingTests.swift
//  SentinelAuditTests
//
//  The three renderings: byte-deterministic (invariant I1), structurally
//  valid (JSON round-trips; SARIF carries the fields GitHub code scanning
//  requires), and honest (the limit text is in the artifact itself, so a
//  report read in isolation still says what its silence does not mean).
//

import Foundation
import SentinelAuditCore
import Testing

private func sampleReport() -> AuditReport {
    let findings = auditFixture("Misuse/IdentityDeclassify.swift")
        + auditFixture("Misuse/UndeclaredCapability.swift")
    return AuditReport(findings: findings, scannedFileCount: 2)
}

@Suite("Report renderings")
struct AuditReportRenderingTests {

    @Test("JSON round-trips to an equal report and renders byte-identically")
    func jsonRoundTripAndDeterminism() throws {
        let report = sampleReport()
        let data = try report.jsonData()
        let decoded = try JSONDecoder().decode(AuditReport.self, from: data)
        #expect(decoded == report)
        #expect(try report.jsonData() == data)
        #expect(try sampleReport().jsonData() == data)
    }

    @Test("JSON carries every schema field with the right shape")
    func jsonStructure() throws {
        // "findings" and "scannedFileCount" are also read by SentinelTestKit's
        // ConformanceLevelReport (the L1 audit-clean leg) — that module cannot
        // be imported here, so these key literals are the coupling's pin:
        // renaming either field must fail THIS test before it silently turns
        // every adopter's L1 evaluation into "not a readable audit report".
        let object = try JSONSerialization.jsonObject(with: sampleReport().jsonData())
        let top = try #require(object as? [String: Any])
        #expect(top["toolName"] as? String == "sentinel-audit")
        #expect(top["toolVersion"] as? String == AuditReport.toolVersion)
        #expect(top["scannedFileCount"] as? Int == 2)
        #expect((top["honestLimit"] as? String)?.contains("NOT a safety proof") == true)
        let findings = try #require(top["findings"] as? [[String: Any]])
        #expect(!findings.isEmpty)
        for finding in findings {
            #expect(finding["code"] is String)
            #expect(finding["severity"] is String)
            #expect(finding["message"] is String)
            #expect(finding["file"] is String)
            #expect((finding["line"] as? Int).map { $0 >= 1 } == true)
            #expect((finding["column"] as? Int).map { $0 >= 1 } == true)
            #expect(finding["evidence"] is String)
        }
    }

    @Test("SARIF is a 2.1.0 log with the driver, rule catalog, and located results")
    func sarifStructure() throws {
        let report = sampleReport()
        let object = try JSONSerialization.jsonObject(with: report.sarifData())
        let top = try #require(object as? [String: Any])
        #expect(top["version"] as? String == "2.1.0")
        #expect((top["$schema"] as? String)?.contains("sarif-2.1.0") == true)

        let runs = try #require(top["runs"] as? [[String: Any]])
        #expect(runs.count == 1)
        let run = runs[0]
        let driver = try #require(
            (run["tool"] as? [String: Any])?["driver"] as? [String: Any])
        #expect(driver["name"] as? String == "sentinel-audit")
        #expect(driver["version"] as? String == AuditReport.toolVersion)

        let rules = try #require(driver["rules"] as? [[String: Any]])
        let ruleIDs = Set(rules.compactMap { $0["id"] as? String })
        #expect(ruleIDs == Set(AuditRule.allCases.map(\.rawValue)))
        for rule in rules {
            #expect(rule["name"] is String)
            #expect((rule["shortDescription"] as? [String: Any])?["text"] is String)
            let level = ((rule["defaultConfiguration"] as? [String: Any])?["level"]) as? String
            #expect(level == "warning" || level == "error")
        }

        let results = try #require(run["results"] as? [[String: Any]])
        #expect(results.count == report.findings.count)
        for (result, finding) in zip(results, report.findings) {
            #expect(result["ruleId"] as? String == finding.code)
            let level = result["level"] as? String
            #expect(level == "warning" || level == "error")
            #expect((result["message"] as? [String: Any])?["text"] as? String == finding.message)
            let locations = try #require(result["locations"] as? [[String: Any]])
            let physical = try #require(
                locations.first?["physicalLocation"] as? [String: Any])
            let artifact = try #require(physical["artifactLocation"] as? [String: Any])
            #expect(artifact["uri"] as? String == finding.file)
            let region = try #require(physical["region"] as? [String: Any])
            #expect(region["startLine"] as? Int == finding.line)
            #expect(region["startColumn"] as? Int == finding.column)
        }
    }

    @Test("SARIF renders byte-identically across runs")
    func sarifDeterminism() throws {
        #expect(try sampleReport().sarifData() == sampleReport().sarifData())
    }

    @Test("human text: compiler-style lines plus the honest footer, even when empty")
    func humanText() {
        let report = sampleReport()
        let text = report.humanText()
        for finding in report.findings {
            #expect(text.contains("\(finding.file):\(finding.line):\(finding.column):"))
            #expect(text.contains(finding.code))
        }
        #expect(text.contains("NOTE:"))
        #expect(text.contains("NOT a safety proof"))

        let empty = AuditReport(findings: [], scannedFileCount: 3).humanText()
        #expect(empty.contains("no known misuse shape found"))
        #expect(empty.contains("NOT a safety proof"),
                "an empty report must still state what its silence does not mean")
    }

    @Test("severity ordering backs the --fail-on threshold")
    func severityOrdering() {
        #expect(AuditSeverity.warning < AuditSeverity.error)
        #expect(!(AuditSeverity.error < AuditSeverity.warning))
        #expect(sampleReport().maximumSeverity == .error)
        #expect(AuditReport(findings: [], scannedFileCount: 0).maximumSeverity == nil)
    }
}
