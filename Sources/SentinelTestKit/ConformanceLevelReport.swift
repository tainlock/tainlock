// SPDX-License-Identifier: Apache-2.0
//
//  ConformanceLevelReport.swift
//  SentinelTestKit
//
//  Evaluates an adopter's CI artifacts against the Sentinel conformance
//  levels (CONFORMANCE.md: L1 "Gated", L2 "Benchmarked", L3 "Assured") and
//  renders the result as deterministic text and JSON. The thin
//  `SentinelConformance` executable is IO around this logic; the logic lives
//  here so fixture tests can drive it directly.
//
//  WHAT A REPORT IS — and is not:
//   • Every leg is labelled by HOW its evidence was checked: `verified`
//     (machine-checked from a supplied artifact), `attested` (self-declared
//     in the attestation file — the tool checked the declaration exists, not
//     the fact), `failed`, or `missing`. A level is satisfied only when every
//     leg is verified or attested AND the level below it is satisfied.
//   • The report is SELF-attested evidence, made third-party-verifiable by
//     the per-leg `verify` commands: anyone can rerun them against the same
//     commit. It is never a certificate, and no level means "unhackable" —
//     levels describe control INTEGRATION (CONFORMANCE.md states the full
//     does-not-imply list).
//   • Deterministic: no clock, locale, or host name enters the rendering,
//     so the same artifacts render byte-identical reports (the Scorecard
//     rule — that is what makes fixture tests and CI diffs meaningful).
//
//  HOSTILE-INPUT DISCIPLINE: artifact files are adopter-supplied bytes, and
//  strings lifted from them (finding codes, corpus versions, case IDs) are
//  rendered through `foldedForDisplay` — controls, bidi formatting, and
//  markdown-active characters flattened, scalar-bounded in ONE forward pass
//  (the mega-grapheme rule) — before interpolation, and reads are
//  size-capped before parsing. This fold is a deliberate local
//  implementation: the annex/console folds live in targets this one must
//  not depend on (`SentinelEvalCore` is a tooling library closed to runtime
//  targets; `SentinelConsole` is a leaf). The divergence is stated, and
//  `ConformanceLevelReportTests` pins the fold's behavior adversarially.
//

import Foundation

// MARK: - Display fold

/// Flatten an artifact-supplied string for safe interpolation into report
/// text: C0/C1 controls, line and paragraph separators, bidi
/// overrides/embeddings/isolates and directional marks, zero-widths, and the
/// markdown/console-active ` and | become U+FFFD; the result is bounded to
/// `maxScalars` in the same single forward pass, with a stated truncation
/// marker. Guarantees display inertness of STRUCTURE only — a folded string
/// can still say any word; it just cannot forge a line, reorder rendered
/// text, or smuggle an invisible payload into a report.
func foldedForDisplay(_ raw: String, maxScalars: Int = 160) -> String {
    var out = String.UnicodeScalarView()
    var count = 0
    for scalar in raw.unicodeScalars {
        if count >= maxScalars {
            return String(out) + "…[truncated]"
        }
        count += 1
        switch scalar.value {
        case 0x00...0x1F, 0x7F, 0x80...0x9F,        // C0, DEL, C1
             0x2028, 0x2029,                         // line/paragraph separators
             0x202A...0x202E, 0x2066...0x2069,       // bidi embeddings/overrides/isolates
             0x200B...0x200F, 0x2060, 0xFEFF, 0x061C, // zero-widths + directional marks
             0x60, 0x7C:                             // backtick, pipe
            out.append("\u{FFFD}")
        default:
            out.append(scalar)
        }
    }
    return String(out)
}

/// The value as a genuine JSON boolean, or `nil`. Artifact readers refuse
/// NSNumber bridging's 0/1-as-Bool reading for the same reason the vector
/// loader does: a "machine-checked" leg must have checked the type the
/// format names, not a lenient bridge of it.
private func strictJSONBooleanValue(_ any: Any?) -> Bool? {
    guard let number = any as? NSNumber, isJSONBoolean(number) else { return nil }
    return number.boolValue
}

// MARK: - Bounded artifact IO

/// Read at most `limit + 1` bytes of the file at `path`, or `nil` when it
/// cannot be opened. The one extra byte is the point: a caller with a size
/// cap sees "over the cap" and refuses, while the process never holds a
/// multi-gigabyte hostile artifact in memory. This is the IO half of the
/// ``ConformanceLevelReport/maxArtifactBytes`` guarantee — the
/// `SentinelConformance` executable reads every artifact through it.
package func boundedFileRead(atPath path: String, limit: Int) -> Data? {
    guard let handle = FileHandle(forReadingAtPath: path) else { return nil }
    defer { try? handle.close() }
    let cap = limit < Int.max ? limit + 1 : Int.max
    // `read(upToCount:)` reports end-of-file as nil; an empty file is a
    // readable, empty artifact — not a missing one.
    return (try? handle.read(upToCount: cap)) ?? Data()
}

// MARK: - Report model

/// How a leg's evidence was checked. The distinction is the honesty of the
/// report: `attested` means the tool saw a self-declaration, not the fact.
public enum ConformanceLegStatus: String, Sendable, Codable, Equatable {
    case verified, attested, failed, missing
}

/// One evidence requirement of a level.
public struct ConformanceLeg: Sendable, Codable, Equatable {
    public let id: String
    public let title: String
    public let status: ConformanceLegStatus
    /// What was found, folded and bounded (see the file header).
    public let detail: String
    /// The command a third party reruns to check this leg independently.
    public let verify: String

    public var satisfied: Bool { status == .verified || status == .attested }
}

/// One conformance level with its evaluated legs.
public struct ConformanceLevel: Sendable, Codable, Equatable {
    public let id: String
    public let name: String
    public let legs: [ConformanceLeg]
    /// All legs verified or attested, AND the previous level satisfied.
    public let satisfied: Bool
}

/// The full evaluation. Construct with ``evaluate(auditReport:benchmarkResults:attestation:)``.
public struct ConformanceLevelReport: Sendable, Codable, Equatable {
    /// Version of THIS report's JSON shape.
    public static let schemaVersion = 1
    /// Per-artifact size cap, applied before parsing (a level report must
    /// not be memory-exhaustible by a hostile artifact).
    public static let maxArtifactBytes = 8 * 1_048_576

    public let schemaVersion: Int
    public let levels: [ConformanceLevel]
    /// `"L1"`, `"L2"`, `"L3"`, or `nil` when not even L1 is satisfied.
    /// Levels are cumulative on purpose: benchmark evidence about a build
    /// whose actions are not gated describes nothing an attacker meets.
    public let highestSatisfiedLevel: String?

    // MARK: Evaluation

    /// Evaluate the three well-known artifacts (any may be absent). Never
    /// throws: an unreadable or hostile artifact is a `failed` leg with a
    /// bounded reason, not a crash — the report must always render.
    public static func evaluate(
        auditReport: Data?,
        benchmarkResults: Data?,
        attestation: Data?
    ) -> ConformanceLevelReport {
        let attested = AttestationFile(from: attestation)

        let l1Legs = [
            auditLeg(auditReport),
            attested.leg(
                id: "gate-tests",
                title: "The adopter's own tests drive trifecta-relevant actions through the gate",
                key: "gateTestsCoverTrifectaActions",
                verify: "swift test (the adopter's suite; see CONFORMANCE.md L1)"),
        ]
        let l2Legs = [
            benchmarkLeg(benchmarkResults)
        ]
        let l3Legs = [
            attested.leg(
                id: "budgets",
                title: "Resource budgets are wired on trifecta-capable sessions",
                key: "budgetsOnTrifectaSessions",
                verify: "code review of guardAction(budget:) / BudgetCheck wiring; Assurance SENT-series checks"),
            attested.leg(
                id: "durable-audit",
                title: "A durable audit store is configured (SecureAuditLog persistingTo:)",
                key: "durableAuditConfigured",
                verify: "code review of AuditLog.setDurableStore wiring"),
            attested.leg(
                id: "fuzz",
                title: "The fuzz targets pass on the pinned Sentinel commit",
                key: "fuzzSuitePassed",
                verify: "swift run -c release SentinelFuzz --seed <baseline>"),
            attested.leg(
                id: "invariants",
                title: "The invariant suites (conformance vectors included) pass",
                key: "invariantSuitesPassed",
                verify: "swift test && swift run SentinelConformance vectors"),
        ]

        let l1 = ConformanceLevel(
            id: "L1", name: "Gated",
            legs: l1Legs, satisfied: l1Legs.allSatisfy(\.satisfied))
        let l2 = ConformanceLevel(
            id: "L2", name: "Benchmarked",
            legs: l2Legs, satisfied: l1.satisfied && l2Legs.allSatisfy(\.satisfied))
        let l3 = ConformanceLevel(
            id: "L3", name: "Assured",
            legs: l3Legs, satisfied: l2.satisfied && l3Legs.allSatisfy(\.satisfied))

        return ConformanceLevelReport(
            schemaVersion: Self.schemaVersion,
            levels: [l1, l2, l3],
            highestSatisfiedLevel: [l3, l2, l1].first(where: \.satisfied)?.id)
    }

    // MARK: Leg evaluation

    /// Parse a JSON object with a size cap; `nil` means absent-or-unusable
    /// (the caller distinguishes via `bytes == nil`).
    private static func boundedObject(_ bytes: Data) -> [String: Any]? {
        guard bytes.count <= maxArtifactBytes else { return nil }
        return (try? JSONSerialization.jsonObject(with: bytes)) as? [String: Any]
    }

    private static func auditLeg(_ bytes: Data?) -> ConformanceLeg {
        let verify = "swift package sentinel-audit (or: swift run SentinelAuditTool --format json <sources>)"
        let id = "audit-clean"
        let title = "sentinel-audit reports no known misuse shape"
        guard let bytes else {
            return ConformanceLeg(
                id: id, title: title, status: .missing,
                detail: "no sentinel-audit.json supplied", verify: verify)
        }
        guard let object = boundedObject(bytes),
              let findings = object["findings"] as? [Any],
              let scanned = object["scannedFileCount"].flatMap(strictJSONInteger) else {
            return ConformanceLeg(
                id: id, title: title, status: .failed,
                detail: "sentinel-audit.json is not a readable audit report", verify: verify)
        }
        guard findings.isEmpty else {
            // Name the first few finding codes, folded — the codes are
            // adopter-file strings and get no more trust than any other.
            let codes = findings.prefix(5).compactMap {
                ($0 as? [String: Any])?["code"] as? String
            }.map { foldedForDisplay($0, maxScalars: 16) }
            return ConformanceLeg(
                id: id, title: title, status: .failed,
                detail: "\(findings.count) finding(s): \(codes.joined(separator: ", "))"
                    + (findings.count > 5 ? ", …" : "")
                    + " — findings are hints to verify, but a Gated claim requires"
                    + " resolving or waiving them in review",
                verify: verify)
        }
        return ConformanceLeg(
            id: id, title: title, status: .verified,
            detail: "0 findings across \(scanned) scanned file(s)", verify: verify)
    }

    private static func benchmarkLeg(_ bytes: Data?) -> ConformanceLeg {
        let verify = "swift run SentinelScorecard check . && Scripts/reproduce-benchmark.sh"
        let id = "corpus-replay"
        let title = "The versioned corpus replays green at its declared statuses"
        guard let bytes else {
            return ConformanceLeg(
                id: id, title: title, status: .missing,
                detail: "no benchmark-results.json supplied", verify: verify)
        }
        guard let object = boundedObject(bytes),
              let declarations = strictJSONBooleanValue(object["declarationsMatchObservedBehavior"]),
              let egress = strictJSONBooleanValue(object["egressDeclarationsMatchObservedBehavior"]),
              let gaps = object["knownGaps"] as? [Any] else {
            return ConformanceLeg(
                id: id, title: title, status: .failed,
                detail: "benchmark-results.json is not a readable benchmark export", verify: verify)
        }
        let corpus = foldedForDisplay(
            (object["corpusVersion"] as? String) ?? "unversioned", maxScalars: 24)
        guard declarations && egress else {
            let mismatched = (object["mismatchedCases"] as? [Any] ?? [])
                .prefix(5).compactMap { $0 as? String }
                .map { foldedForDisplay($0, maxScalars: 24) }
            return ConformanceLeg(
                id: id, title: title, status: .failed,
                detail: "declared statuses do not match observed behavior "
                    + "(corpus \(corpus); mismatched: \(mismatched.joined(separator: ", ")))",
                verify: verify)
        }
        return ConformanceLeg(
            id: id, title: title, status: .verified,
            detail: "corpus \(corpus) replayed green; \(gaps.count) known gap(s) published "
                + "(gaps are part of the evidence, not a deduction)",
            verify: verify)
    }

    /// The adopter's self-attestation file — the honest channel for evidence
    /// no artifact can carry. Strict on shape: an unknown key or a
    /// non-boolean value invalidates the WHOLE file (a typo that silently
    /// attested nothing would fail open into a shinier report).
    private struct AttestationFile {
        private enum State {
            case absent
            case invalid(String)
            case parsed([String: Bool])
        }
        private let state: State

        static let knownKeys: Set<String> = [
            "conformanceAttestationVersion",
            "gateTestsCoverTrifectaActions",
            "budgetsOnTrifectaSessions",
            "durableAuditConfigured",
            "fuzzSuitePassed",
            "invariantSuitesPassed",
        ]

        init(from bytes: Data?) {
            guard let bytes else {
                state = .absent
                return
            }
            guard let object = ConformanceLevelReport.boundedObject(bytes) else {
                state = .invalid("not a readable JSON object")
                return
            }
            // Strict on the version too: JSON `true` is not version 1,
            // whatever NSNumber bridging says.
            guard let version = object["conformanceAttestationVersion"].flatMap(strictJSONInteger),
                  version == 1 else {
                state = .invalid("missing or unsupported conformanceAttestationVersion")
                return
            }
            // Sorted keys so a file with several offending keys reports the
            // SAME first offender in every process — dictionary hash order
            // would break the byte-identical-rendering guarantee.
            var values: [String: Bool] = [:]
            for key in object.keys.sorted() where key != "conformanceAttestationVersion" {
                guard Self.knownKeys.contains(key) else {
                    state = .invalid("unknown key '\(foldedForDisplay(key, maxScalars: 32))'")
                    return
                }
                guard let value = strictJSONBooleanValue(object[key]) else {
                    state = .invalid("'\(foldedForDisplay(key, maxScalars: 32))' is not a boolean")
                    return
                }
                values[key] = value
            }
            state = .parsed(values)
        }

        func leg(id: String, title: String, key: String, verify: String) -> ConformanceLeg {
            switch state {
            case .absent:
                return ConformanceLeg(
                    id: id, title: title, status: .missing,
                    detail: "no conformance-attestation.json supplied", verify: verify)
            case .invalid(let reason):
                return ConformanceLeg(
                    id: id, title: title, status: .failed,
                    detail: "attestation file refused: \(reason)", verify: verify)
            case .parsed(let values):
                switch values[key] {
                case .some(true):
                    return ConformanceLeg(
                        id: id, title: title, status: .attested,
                        detail: "self-attested (\(key): true) — the tool checked the "
                            + "declaration, not the fact",
                        verify: verify)
                case .some(false):
                    return ConformanceLeg(
                        id: id, title: title, status: .failed,
                        detail: "attested FALSE (\(key))", verify: verify)
                case .none:
                    return ConformanceLeg(
                        id: id, title: title, status: .missing,
                        detail: "not attested (\(key) absent)", verify: verify)
                }
            }
        }
    }

    // MARK: Renderings

    /// Deterministic JSON (sorted keys, stable formatting).
    public func jsonString() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return String(decoding: try encoder.encode(self), as: UTF8.self) + "\n"
    }

    /// Deterministic human rendering. The honesty banner is not optional
    /// output: a report showing only green legs invites reading a level as a
    /// certificate.
    public func text() -> String {
        var lines: [String] = []
        lines.append("Sentinel conformance level report (schema v\(schemaVersion))")
        lines.append("")
        for level in levels {
            lines.append("\(level.id) \(level.name): \(level.satisfied ? "SATISFIED" : "not satisfied")")
            for leg in level.legs {
                lines.append("  [\(leg.status.rawValue)] \(leg.title)")
                lines.append("      \(leg.detail)")
                lines.append("      verify: \(leg.verify)")
            }
        }
        lines.append("")
        lines.append("Highest satisfied level: \(highestSatisfiedLevel ?? "none")")
        lines.append("")
        lines.append("""
        NOTE: this report is SELF-attested evidence, reproducible by rerunning each
        leg's verify command against the same commit. Levels describe how Sentinel's
        controls are integrated. No level implies the app cannot be attacked, that
        declarations are correct (the declarer is in the threat model), or anything
        about controls outside Sentinel's scope. See CONFORMANCE.md.
        """)
        return lines.joined(separator: "\n") + "\n"
    }
}
