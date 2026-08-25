// SPDX-License-Identifier: Apache-2.0
//
//  AuditFinding.swift
//  TainlockAuditCore
//
//  The finding and report types behind `swift package tainlock-audit`.
//
//  HONESTY RULE (load-bearing, mirrored in every renderer): a finding is a
//  HINT that a known misuse shape appears in syntax — phrased "appears to…,
//  verify" — never a proof of misuse; and an empty report is never a proof
//  of safety. Static heuristics cannot see dynamic dispatch, helpers defined
//  in other files, or any effect behind an abstraction. Runtime `Assurance`
//  (TLK001–TLK012) remains the backstop.
//

import Foundation

/// How strongly a finding should gate a build.
///
/// Guarantees an ordering (`warning < error`) so a caller can pick a gating
/// threshold; guarantees nothing about the finding being CORRECT — every
/// TLKA rule is a syntactic heuristic.
public enum AuditSeverity: String, Codable, Equatable, Hashable, Comparable, Sendable, CaseIterable {
    case warning
    case error

    public static func < (lhs: AuditSeverity, rhs: AuditSeverity) -> Bool {
        lhs == .warning && rhs == .error
    }
}

/// One misuse-shape hit (a `TLKAxxx` rule) at a source location.
///
/// `evidence` carries identifier names only (bounded and control-stripped by
/// the scanner) — never source payload text — so a report is safe to publish
/// in CI logs.
public struct AuditFinding: Codable, Equatable, Hashable, Sendable {
    /// Stable rule code, e.g. `"TLKA001"`.
    public let code: String
    public let severity: AuditSeverity
    /// The hint, phrased as something to verify — never as a verdict.
    public let message: String
    /// Path of the offending file, as the caller supplied it (the tool passes
    /// package-relative paths with `/` separators).
    public let file: String
    /// 1-based line of the triggering syntax node.
    public let line: Int
    /// 1-based column of the triggering syntax node.
    public let column: Int
    /// The identifier(s) that triggered the rule, e.g. `"URLSession"`;
    /// empty when the rule keys on a shape rather than a name.
    public let evidence: String

    public init(
        code: String, severity: AuditSeverity, message: String,
        file: String, line: Int, column: Int, evidence: String = ""
    ) {
        self.code = code
        self.severity = severity
        // Sanitized at construction, whatever the caller passed: `file`
        // comes from the (possibly hostile) filesystem and `message` can
        // embed it (an unreadable-file reason quotes the path), so a
        // filename carrying terminal escape sequences must not reach a CI
        // log through the human rendering. Control/format scalars are
        // stripped and lengths capped; JSON/SARIF escape anyway, this makes
        // the plain-text rendering safe too.
        self.message = Self.sanitized(message, cap: 2000)
        self.file = Self.sanitized(file, cap: 1024)
        self.line = line
        self.column = column
        self.evidence = Self.sanitized(evidence, cap: 160)
    }

    /// Strip control and format scalars and cap the length. Guarantees the
    /// value is safe to print into a terminal or log; guarantees nothing
    /// about it staying a valid path — the sanitized text is display and
    /// report data, never used to reopen the file.
    static func sanitized(_ text: String, cap: Int) -> String {
        let cleaned = text.unicodeScalars.filter { scalar in
            !(scalar.properties.generalCategory == .control
                || scalar.properties.generalCategory == .format)
        }
        var out = String(String.UnicodeScalarView(cleaned))
        if out.count > cap {
            out = String(out.prefix(cap)) + "…[truncated]"
        }
        return out
    }
}

/// The assembled result of auditing a set of files.
///
/// Deterministic by construction: findings are sorted by
/// (file, line, column, code, evidence) and exact duplicates are removed, so
/// the same sources always render byte-identical reports — which is what
/// makes diffing two CI runs meaningful.
public struct AuditReport: Codable, Equatable, Sendable {
    /// The tool's own version. Independent of the Tainlock library version:
    /// this surface is EXPERIMENTAL (see API_STABILITY.md).
    public static let toolVersion = "0.1.0"
    public static let toolName = "tainlock-audit"

    public let toolName: String
    public let toolVersion: String
    /// Sorted, deduplicated findings across every scanned file.
    public let findings: [AuditFinding]
    /// Files actually parsed and scanned. A file refused by the input bound
    /// is NOT counted here — it appears as a TLKA100 finding instead, so an
    /// unscanned file can never look like a scanned-and-clean one.
    public let scannedFileCount: Int
    /// The honest limit, embedded in the artifact itself so a report read in
    /// isolation still states what its silence does not mean.
    public let honestLimit: String

    /// The one honest-limit sentence every renderer repeats.
    public static let honestLimitText = """
        tainlock-audit matches known misuse shapes in syntax. It cannot see \
        dynamic dispatch, helpers defined elsewhere, or effects behind an \
        abstraction. Findings are hints to verify, never verdicts, and an \
        empty report is NOT a safety proof. Runtime Assurance \
        (TLK001-TLK017) remains the backstop.
        """

    /// Assemble a report from per-file findings: sort, deduplicate, stamp
    /// the tool identity and the honest limit.
    public init(findings: [AuditFinding], scannedFileCount: Int) {
        var seen = Set<AuditFinding>()
        self.findings = findings
            .filter { seen.insert($0).inserted }
            .sorted { lhs, rhs in
                (lhs.file, lhs.line, lhs.column, lhs.code, lhs.evidence)
                    < (rhs.file, rhs.line, rhs.column, rhs.code, rhs.evidence)
            }
        self.scannedFileCount = scannedFileCount
        self.toolName = Self.toolName
        self.toolVersion = Self.toolVersion
        self.honestLimit = Self.honestLimitText
    }

    /// The most severe finding present, or nil for an empty report.
    public var maximumSeverity: AuditSeverity? {
        findings.map(\.severity).max()
    }
}

/// The TLKA rule catalog: stable codes with the metadata the renderers
/// (human header, SARIF `rules` array) publish. Adding a rule here is what
/// makes it exist; the catalog is the single source of truth for id, default
/// severity, and description.
public enum AuditRule: String, CaseIterable, Sendable {
    case undeclaredCapability = "TLKA001"
    case identityDeclassify = "TLKA002"
    case trifectaWithoutBudget = "TLKA003"
    case rawTaintedPersistence = "TLKA004"
    case unguardedIntentPerform = "TLKA005"
    case lockedDeviceInvocation = "TLKA006"
    case crossDeviceAuthentication = "TLKA007"
    // TLKA008 is RESERVED, not missing: a proposed rule for a `TainlockHost`
    // conformer that traps or blocks in a synchronous member (F-19). The
    // design, the discovery move, the false positives it would have, and why
    // a RUNTIME probe cannot work in principle — the probe that trips the
    // trap is the crash it was meant to warn about — are written up in
    // TLKA008-PROPOSAL.md beside this file. The contract it would enforce is
    // documented on `TainlockHost` itself; ASSUMPTIONS B20 records the gap.
    case fileNotScanned = "TLKA100"
    case parseDegraded = "TLKA101"

    public var defaultSeverity: AuditSeverity {
        switch self {
        // The one rule that keys on an exact shape (a closure returning its
        // input unchanged) rather than an identifier table — precise enough
        // to gate on by default. Everything else stays a warning: a wrong
        // error teaches developers to ignore right ones.
        case .identityDeclassify: return .error
        case .undeclaredCapability, .trifectaWithoutBudget,
             .rawTaintedPersistence, .unguardedIntentPerform,
             .lockedDeviceInvocation, .crossDeviceAuthentication,
             .fileNotScanned, .parseDegraded:
            return .warning
        }
    }

    /// Short name for SARIF `rules[].name` (PascalCase, no spaces).
    public var shortName: String {
        switch self {
        case .undeclaredCapability: return "UndeclaredCapability"
        case .identityDeclassify: return "IdentityDeclassify"
        case .trifectaWithoutBudget: return "TrifectaWithoutBudget"
        case .rawTaintedPersistence: return "RawTaintedPersistence"
        case .unguardedIntentPerform: return "UnguardedIntentPerform"
        case .lockedDeviceInvocation: return "LockedDeviceInvocation"
        case .crossDeviceAuthentication: return "CrossDeviceAuthentication"
        case .fileNotScanned: return "FileNotScanned"
        case .parseDegraded: return "ParseDegraded"
        }
    }

    /// One-sentence description for rule metadata. Hint-phrased, like the
    /// findings themselves.
    public var summary: String {
        switch self {
        case .undeclaredCapability:
            return "A guarded action appears to touch a side-effect API its "
                + "declared capabilities do not cover (runtime cousin: TLK001)."
        case .identityDeclassify:
            return "declassify(...) with a transform that returns its input "
                + "unchanged — taint laundered without sanitisation (runtime "
                + "cousin: TLK004)."
        case .trifectaWithoutBudget:
            return "A guarded action declares the lethal trifecta but attaches "
                + "no budget: check (runtime cousin: TLK006)."
        case .rawTaintedPersistence:
            return "A Tainted value's unsafeValue appears to flow into a "
                + "persistence sink without the PersistedTaint envelope "
                + "(runtime cousin: TLK009)."
        case .unguardedIntentPerform:
            return "An AppIntent perform() appears to use side-effect APIs "
                + "with no guardAction/@Guarded in its body (runtime cousins: "
                + "TLK001/TLK002)."
        case .lockedDeviceInvocation:
            return "A destructive-capability intent appears to permit "
                + "locked-device invocation: no authenticationPolicy (the "
                + "platform default is .alwaysAllowed, which runs on a locked "
                + "device) or an explicit .alwaysAllowed. Static twin of "
                + "runtime TLK016, not a duplicate: this scan sees "
                + "declarations on code paths that never execute, and misses "
                + "any declared in another file — each catches what the other "
                + "cannot."
        case .crossDeviceAuthentication:
            return "A destructive-capability intent relies on "
                + ".requiresAuthentication, which ANY unlocked device can "
                + "satisfy in a cross-device invocation — verify whether "
                + ".requiresLocalDeviceAuthentication is the intended policy."
        case .fileNotScanned:
            return "A file was NOT scanned (over the input bound, or not "
                + "valid UTF-8) — the audit's silence about it is meaningless."
        case .parseDegraded:
            return "A file parsed with syntax errors, so the scan covered "
                + "only what parsed — findings in the unparsed remainder are "
                + "missing, and silence about this file is weaker than usual."
        }
    }
}
