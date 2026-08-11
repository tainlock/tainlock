// SPDX-License-Identifier: Apache-2.0
//
//  AuditReportRendering.swift
//  SentinelAuditCore
//
//  The three renderings of an AuditReport: human text, machine JSON, and a
//  SARIF 2.1.0 log for GitHub code scanning. All three are DETERMINISTIC —
//  the same report renders byte-identical output, which is what makes
//  diffing two CI runs meaningful. No clock, locale, or host name enters any
//  of them; file keys are what the caller supplied, which the CLI makes
//  root-relative for files under `--root` and leaves ABSOLUTE for files
//  outside it (see `AuditFileList.fileKey`) — so byte-identity across
//  machines holds when the audited files sit under the root, the way the
//  plugin and CI invoke it. All three repeat the honest limit: renderings of
//  hints, never of verdicts.
//

import Foundation

extension AuditReport {
    // MARK: - Human

    /// Compiler-style lines (`file:line:column: severity: [CODE] message`),
    /// followed by a summary and the honest-limit footer. The footer is not
    /// optional output: a report that shows only findings invites reading
    /// their absence as a verdict.
    public func humanText() -> String {
        var lines: [String] = []
        for finding in findings {
            lines.append("\(finding.file):\(finding.line):\(finding.column): "
                + "\(finding.severity.rawValue): [\(finding.code)] \(finding.message)")
        }
        if findings.isEmpty {
            lines.append("sentinel-audit: no known misuse shape found in "
                + "\(scannedFileCount) scanned file(s).")
        } else {
            let errors = findings.filter { $0.severity == .error }.count
            lines.append("sentinel-audit: \(findings.count) finding(s) "
                + "(\(errors) error(s)) across \(scannedFileCount) scanned file(s).")
        }
        lines.append("")
        lines.append("NOTE: " + Self.honestLimitText)
        return lines.joined(separator: "\n") + "\n"
    }

    // MARK: - JSON

    /// The machine-readable report: this type, encoded with sorted keys and
    /// stable formatting. Decodes back to an equal `AuditReport`.
    public func jsonData() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }

    // MARK: - SARIF

    /// A SARIF 2.1.0 log with one run: driver metadata, the full SENTA rule
    /// catalog, and one result per finding. Shaped for GitHub code scanning
    /// (`upload-sarif`); artifact URIs are the finding's file keys verbatim,
    /// so pass package-relative paths to the audit if the consumer needs
    /// repository-relative URIs.
    public func sarifData() throws -> Data {
        let rules = AuditRule.allCases
            .sorted { $0.rawValue < $1.rawValue }
            .map { rule in
                SARIF.Rule(
                    id: rule.rawValue,
                    name: rule.shortName,
                    shortDescription: SARIF.Text(text: rule.summary),
                    fullDescription: SARIF.Text(
                        text: rule.summary + " " + Self.honestLimitText),
                    defaultConfiguration: SARIF.Level(
                        level: rule.defaultSeverity.sarifLevel))
            }
        let results = findings.map { finding in
            SARIF.Result(
                ruleId: finding.code,
                level: finding.severity.sarifLevel,
                message: SARIF.Text(text: finding.message),
                locations: [SARIF.Location(
                    physicalLocation: SARIF.PhysicalLocation(
                        artifactLocation: SARIF.ArtifactLocation(uri: finding.file),
                        region: SARIF.Region(
                            startLine: finding.line,
                            startColumn: finding.column)))])
        }
        let log = SARIF.Log(runs: [SARIF.Run(
            tool: SARIF.Tool(driver: SARIF.Driver(
                name: Self.toolName,
                version: Self.toolVersion,
                rules: rules)),
            results: results)])
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(log)
    }
}

extension AuditSeverity {
    /// SARIF `level` values; both audit severities map onto SARIF's own.
    var sarifLevel: String {
        switch self {
        case .warning: return "warning"
        case .error: return "error"
        }
    }
}

/// Minimal SARIF 2.1.0 model — exactly the subset this tool emits, no more.
/// Field names follow the SARIF property names so Codable produces the
/// on-wire shape directly.
enum SARIF {
    struct Log: Codable {
        var version = "2.1.0"
        var schema = "https://json.schemastore.org/sarif-2.1.0.json"
        let runs: [Run]

        enum CodingKeys: String, CodingKey {
            case version
            case schema = "$schema"
            case runs
        }
    }

    struct Run: Codable {
        let tool: Tool
        let results: [Result]
    }

    struct Tool: Codable {
        let driver: Driver
    }

    struct Driver: Codable {
        let name: String
        let version: String
        let rules: [Rule]
    }

    struct Rule: Codable {
        let id: String
        let name: String
        let shortDescription: Text
        let fullDescription: Text
        let defaultConfiguration: Level
    }

    struct Level: Codable {
        let level: String
    }

    struct Text: Codable {
        let text: String
    }

    struct Result: Codable {
        let ruleId: String
        let level: String
        let message: Text
        let locations: [Location]
    }

    struct Location: Codable {
        let physicalLocation: PhysicalLocation
    }

    struct PhysicalLocation: Codable {
        let artifactLocation: ArtifactLocation
        let region: Region
    }

    struct ArtifactLocation: Codable {
        let uri: String
    }

    struct Region: Codable {
        let startLine: Int
        /// SwiftSyntax columns are 1-based UTF-8 BYTE offsets; SARIF's
        /// default column unit is Unicode code points, so a consumer's
        /// annotation can sit a few columns off on a line containing
        /// non-ASCII before the finding. Lines are exact; recomputing
        /// per-line code-point columns is not worth carrying source text
        /// into the renderer for a hint-grade tool.
        let startColumn: Int
    }
}
