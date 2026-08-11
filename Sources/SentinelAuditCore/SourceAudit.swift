// SPDX-License-Identifier: Apache-2.0
//
//  SourceAudit.swift
//  SentinelAuditCore
//
//  Entry points for auditing Swift source: bound the input, parse, run the
//  SENTA rule visitor, return findings.
//
//  The INPUT BOUND is a denial-of-service defence with a fail-visible shape:
//  a tool that parses an unbounded hostile file can be stalled or
//  memory-exhausted, but a bound that silently skipped the file would let an
//  oversized file read as scanned-and-clean. So an over-bound (or
//  undecodable) file is never partially scanned and never silently dropped —
//  it becomes a SENTA100 finding that says, in words, that the audit knows
//  nothing about that file. No truncated scan exists, so no truncation
//  boundary can be gamed.
//

import Foundation
import SwiftParser
import SwiftSyntax

/// The audit's per-file input bound.
public enum AuditInputBudget {
    /// Maximum UTF-8 size of a source file the audit will parse: 4 MiB.
    /// Generous for real source (the largest file in this repository is under
    /// 200 KiB); small enough that a hostile "source file" cannot turn the
    /// audit into the denial of service it is meant to be free of.
    public static let maxUTF8Bytes = 4 * 1024 * 1024
}

/// Static SENTA misuse-pattern audit over Swift source.
///
/// Deterministic: the same source and path always produce the same findings
/// in the same order. Read-only: nothing in this module opens a file for
/// writing. Heuristic: see ``AuditReport/honestLimitText`` for what a scan
/// cannot see and what its silence does not mean.
public enum SourceAudit {
    /// Audit one source string. `path` is echoed into findings verbatim as
    /// the file key.
    ///
    /// Over-bound or otherwise unscannable input yields exactly one
    /// ``AuditRule/fileNotScanned`` finding and no rule findings — never a
    /// partial scan.
    public static func audit(source: String, path: String) -> [AuditFinding] {
        let byteCount = source.utf8.count
        guard byteCount <= AuditInputBudget.maxUTF8Bytes else {
            return [notScanned(
                path: path,
                reason: "\(byteCount) bytes exceeds the "
                    + "\(AuditInputBudget.maxUTF8Bytes)-byte audit bound")]
        }
        let tree = Parser.parse(source: source)
        let converter = SourceLocationConverter(fileName: path, tree: tree)
        let visitor = AuditRuleVisitor(path: path, converter: converter)
        visitor.walk(tree)
        // The locked-device rules (SENTA006/007) decide over the WHOLE file
        // — a same-file extension can carry the suppressing declaration — so
        // they emit only after the walk.
        visitor.finalizeTypeScopedFindings()
        var findings = visitor.findings
        // A file that did not parse cleanly was only PARTIALLY scanned
        // (pathological nesting past the parser's cap is the adversarial
        // spelling; a stray syntax error is the innocent one). Either way,
        // whatever sits in the unparsed remainder was never seen — say so,
        // rather than let a degraded scan read as clean. Compiling adopter
        // code never trips this: it parses by definition.
        if tree.hasError {
            findings.append(AuditFinding(
                code: AuditRule.parseDegraded.rawValue,
                severity: AuditRule.parseDegraded.defaultSeverity,
                message: "File parsed with syntax errors — the scan covered "
                    + "only what parsed, so findings in the unparsed "
                    + "remainder are missing. Fix the syntax (or drop the "
                    + "file from the audit) to restore full coverage.",
                file: path, line: 1, column: 1))
        }
        return findings
    }

    /// Audit one file on disk. `relativePath` is the file key used in
    /// findings (the tool passes package-relative paths so reports are
    /// machine-portable); the URL is only ever opened for reading.
    ///
    /// An unreadable, over-bound, or non-UTF-8 file yields one
    /// ``AuditRule/fileNotScanned`` finding — the audit never silently
    /// skips a file it was asked about.
    public static func audit(fileAt url: URL, relativePath: String) -> [AuditFinding] {
        let data: Data
        do {
            // A plain read, deliberately not `.mappedIfSafe`: a mapped file
            // truncated concurrently by whoever owns the checkout faults the
            // process instead of throwing, and a crashed audit renders no
            // report at all.
            data = try Data(contentsOf: url)
        } catch {
            // The reason is built from the error's stable domain and code,
            // NOT `localizedDescription`: that string is contractually
            // locale-dependent, and report determinism must hold by
            // construction, not by how Foundation happens to behave in a
            // CLI process.
            let nsError = error as NSError
            return [notScanned(
                path: relativePath,
                reason: "unreadable (\(nsError.domain) code \(nsError.code))")]
        }
        // Bound BEFORE decoding: the bound is the DoS defence, so nothing —
        // not even UTF-8 validation — may run over unbounded bytes.
        guard data.count <= AuditInputBudget.maxUTF8Bytes else {
            return [notScanned(
                path: relativePath,
                reason: "\(data.count) bytes exceeds the "
                    + "\(AuditInputBudget.maxUTF8Bytes)-byte audit bound")]
        }
        // Strict decode, not lossy replacement: a file that is not valid
        // UTF-8 is not the file the compiler would build, and scanning a
        // repaired lookalike could mis-locate or miss findings.
        guard let source = String(bytes: data, encoding: .utf8) else {
            return [notScanned(path: relativePath, reason: "not valid UTF-8")]
        }
        return audit(source: source, path: relativePath)
    }

    private static func notScanned(path: String, reason: String) -> AuditFinding {
        AuditFinding(
            code: AuditRule.fileNotScanned.rawValue,
            severity: AuditRule.fileNotScanned.defaultSeverity,
            message: "File was NOT scanned: \(reason). The audit knows "
                + "nothing about this file, so its silence here is "
                + "meaningless — reduce the file or audit it another way.",
            file: path, line: 1, column: 1)
    }
}
