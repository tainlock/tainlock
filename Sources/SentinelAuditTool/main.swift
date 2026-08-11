// SPDX-License-Identifier: Apache-2.0
//
//  main.swift
//  SentinelAuditTool
//
//  The CLI behind `swift package sentinel-audit` (and directly runnable as
//  `swift run SentinelAuditTool <paths>` for CI and local use). All scanning
//  logic lives in SentinelAuditCore; this file only resolves inputs, picks a
//  renderer, and maps findings to an exit code.
//
//  Exit codes:
//    0  no finding at or above the --fail-on threshold
//    1  at least one finding at or above the threshold (the report was
//       still fully rendered — gating never truncates evidence)
//    2  usage or I/O error — including an audit in which NO file was
//       actually scanned (every input refused as SENTA100): a run that
//       learned nothing must not hand CI the same exit code as a clean one
//
//  Read-only by construction: sources are opened for reading only; the only
//  write this process performs is the report to --output (or stdout).
//

import Foundation
import SentinelAuditCore

struct Invocation {
    enum Format: String { case human, json, sarif }
    enum FailOn: String { case error, warning, never }

    var format: Format = .human
    var failOn: FailOn = .error
    var root: URL = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
    var output: String?
    var inputs: [String] = []
    var filesFrom: [String] = []
}

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data(("error: " + message + "\n").utf8))
    exit(2)
}

func parseArguments(_ arguments: [String]) -> Invocation {
    var invocation = Invocation()
    var iterator = arguments.makeIterator()

    func value(for option: String) -> String {
        guard let next = iterator.next() else { fail("\(option) needs a value") }
        return next
    }

    while let argument = iterator.next() {
        switch argument {
        case "--format":
            let raw = value(for: argument)
            guard let format = Invocation.Format(rawValue: raw) else {
                fail("--format must be human, json, or sarif (got '\(raw)')")
            }
            invocation.format = format
        case "--fail-on":
            let raw = value(for: argument)
            guard let failOn = Invocation.FailOn(rawValue: raw) else {
                fail("--fail-on must be error, warning, or never (got '\(raw)')")
            }
            invocation.failOn = failOn
        case "--root":
            invocation.root = URL(fileURLWithPath: value(for: argument))
        case "--output":
            invocation.output = value(for: argument)
        case "--files-from":
            invocation.filesFrom.append(value(for: argument))
        case "--help", "-h":
            print("""
                USAGE: SentinelAuditTool [--format human|json|sarif] \
                [--fail-on error|warning|never] [--root <dir>] \
                [--files-from <list>] [--output <path>] [paths ...]

                Statically scans Swift sources for Sentinel misuse patterns
                (SENTA rules). Findings are hints to verify — an empty report
                is NOT a safety proof.
                """)
            exit(0)
        default:
            if argument.hasPrefix("--") {
                fail("unknown option '\(argument)'")
            }
            invocation.inputs.append(argument)
        }
    }
    return invocation
}

/// Expand the CLI inputs into a sorted, deduplicated list of Swift files.
/// Directories are walked recursively; hidden entries and `.build` are
/// skipped. A path the caller named EXPLICITLY that does not resolve to a
/// scannable file still reaches the audit, which reports it as
/// SENTA100 — a file the user asked about is never silently dropped.
func collectFiles(_ invocation: Invocation) -> [String] {
    let fileManager = FileManager.default
    var collected: Set<String> = []

    func addDirectory(_ directory: URL) {
        let enumerator = fileManager.enumerator(
            at: directory,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles])
        while let entry = enumerator?.nextObject() as? URL {
            if entry.lastPathComponent == ".build" {
                enumerator?.skipDescendants()
                continue
            }
            if entry.pathExtension == "swift" {
                collected.insert(entry.standardizedFileURL.path)
            }
        }
    }

    for listPath in invocation.filesFrom {
        guard let list = try? String(contentsOfFile: listPath, encoding: .utf8) else {
            fail("--files-from list '\(listPath)' is unreadable")
        }
        // AuditFileList.parse trims CR/whitespace — a Windows-authored list
        // must not turn every entry into an unreadable-file finding.
        for path in AuditFileList.parse(list) {
            collected.insert(URL(fileURLWithPath: path).standardizedFileURL.path)
        }
    }
    for input in invocation.inputs {
        let url = URL(fileURLWithPath: input).standardizedFileURL
        var isDirectory: ObjCBool = false
        if fileManager.fileExists(atPath: url.path, isDirectory: &isDirectory),
           isDirectory.boolValue {
            addDirectory(url)
        } else {
            // A named file — existing or not, Swift or not — goes to the
            // audit as-is; unreadable ones surface as SENTA100 findings.
            collected.insert(url.path)
        }
    }
    return collected.sorted()
}

/// The finding key for a file: relative to --root when under it, otherwise
/// the absolute path (see `AuditFileList.fileKey` for why).
func fileKey(for absolutePath: String, root: URL) -> String {
    AuditFileList.fileKey(
        forAbsolutePath: absolutePath,
        rootPath: root.standardizedFileURL.path)
}

// MARK: - Run

let invocation = parseArguments(Array(CommandLine.arguments.dropFirst()))
let files = collectFiles(invocation)
if files.isEmpty {
    fail("no Swift files to audit — pass file or directory paths, or --files-from")
}

var findings: [AuditFinding] = []
var scannedCount = 0
for absolutePath in files {
    let key = fileKey(for: absolutePath, root: invocation.root)
    let fileFindings = SourceAudit.audit(
        fileAt: URL(fileURLWithPath: absolutePath), relativePath: key)
    if !fileFindings.contains(where: { $0.code == AuditRule.fileNotScanned.rawValue }) {
        scannedCount += 1
    }
    findings.append(contentsOf: fileFindings)
}

let report = AuditReport(findings: findings, scannedFileCount: scannedCount)

let rendered: Data
do {
    switch invocation.format {
    case .human: rendered = Data(report.humanText().utf8)
    case .json: rendered = try report.jsonData()
    case .sarif: rendered = try report.sarifData()
    }
} catch {
    fail("could not render the report: \(error.localizedDescription)")
}

if let output = invocation.output {
    do {
        try rendered.write(to: URL(fileURLWithPath: output))
    } catch {
        fail("could not write the report to '\(output)': \(error.localizedDescription)")
    }
} else {
    FileHandle.standardOutput.write(rendered)
}

// An audit that scanned NOTHING must not exit clean, whatever the threshold:
// with every input refused (a rotted --files-from list, all files over-bound)
// the report holds only SENTA100 warnings, which the default `--fail-on
// error` would wave through — a CI gate reads the exit code, not the report
// prose (found by adversarial review). Same class as the empty-input refusal
// above, and the report was already rendered, so the evidence is not lost.
if report.scannedFileCount == 0 {
    fail("no file was scanned — every input was refused (see the SENTA100 "
        + "findings in the report); an audit of nothing must not read as clean")
}

let threshold: AuditSeverity? = switch invocation.failOn {
case .never: nil
case .warning: .warning
case .error: .error
}
if let threshold, let worst = report.maximumSeverity, worst >= threshold {
    exit(1)
}
exit(0)
