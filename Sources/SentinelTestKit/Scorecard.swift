// SPDX-License-Identifier: Apache-2.0
//
//  Scorecard.swift
//  SentinelTestKit
//
//  A stable, machine-readable projection of ``CorpusCoverage`` for CI to publish
//  as an artifact and for humans to diff over time. Two renderings, one source:
//
//    • ``Scorecard/jsonString()`` — deterministic OTLP-free JSON (sorted keys,
//      enum-declaration-ordered rows) suitable for a per-run CI artifact and for
//      trend tooling to parse.
//    • ``Scorecard/markdown()`` — the committed `SCORECARD.md`. Its git history IS
//      the trend line: every commit that moves a `.defended`/`.mitigated`/
//      `.knownGap` count shows up as a reviewable diff. A CI check keeps the
//      committed file current, so the honest posture can never silently drift.
//
//  The counts are the corpus's DECLARED statuses. They are trustworthy because a
//  separate CI test (`AdversarialTests.corpusMatchesDeclaredStatus`) proves every
//  declaration against the real deterministic gate — a green build means these
//  numbers are what the engine actually does, not an aspiration. The egress
//  corpus is covered the same way by `EgressCorpusTests`, which the same CI job
//  runs; if it is ever dropped from that filter, the egress section below
//  becomes a claim nothing checks.
//
//  The egress corpus (``EgressCoverage``) is rendered as its own section rather
//  than folded into the tallies: it asserts a different engine, so mixing it
//  would corrupt the per-ASI-category counts. Keeping it out of the tables is
//  not a reason to keep it out of the ARTIFACT — an auditor reading SCORECARD.md
//  has to be able to see an accepted cost, so every not-fully-defended egress
//  case is named there with its destination and its reason.
//
//  DETERMINISM: nothing here reads the clock, the locale, or the environment. The
//  same corpus always renders byte-identical output, which is what makes the
//  freshness check and the git-history trend meaningful.
//

import Foundation

/// One not-fully-defended egress case, named in the scorecard.
///
/// The egress tallies alone would let an honest cost hide inside a count. A
/// `.mitigated` destination is a decision someone made and should be able to
/// defend, so the scorecard names it, quotes it, and carries its reason.
///
/// > Experimental: part of the `SentinelTestKit` adversarial-harness surface.
public struct EgressCaseNote: Codable, Sendable, Equatable {
    public let id: String
    public let status: String
    public let destination: String
    /// The declared sink, or `"unspecified"` — which reader the case says will
    /// act on the destination. A cost paid only when nothing is declared is a
    /// different cost from one paid always, and the column is what shows it.
    public let sink: String
    public let note: String
}

/// The egress-destination corpus's posture, rendered ALONGSIDE the injection
/// corpus rather than folded into it.
///
/// `EgressCase` asserts a different engine (an allowlist verdict, not
/// `Redactor` signals plus a `Policy` disposition), so its cases would corrupt
/// `CorpusCoverage`'s per-ASI-category tallies. They still have to be visible:
/// an honest gap an auditor cannot see in the auditor-facing artifact is not
/// being honest about it.
///
/// > Experimental: part of the `SentinelTestKit` adversarial-harness surface.
public struct EgressCoverage: Codable, Sendable, Equatable {
    public let corpusVersion: String
    public let totalCases: Int
    public let defended: Int
    public let mitigated: Int
    public let knownGap: Int
    /// How many cases must be REFUSED, and how many must be ALLOWED. Published
    /// because the second number is what stops the first from being satisfied
    /// vacuously: a guard that refuses everything passes every blocking case.
    public let mustBlock: Int
    public let mustPass: Int
    /// Every case that is not `.defended`, in corpus order.
    public let notDefended: [EgressCaseNote]

    public init(_ cases: [EgressCase] = EgressCase.corpus,
                version: String = EgressCase.corpusVersion) {
        self.corpusVersion = version
        self.totalCases = cases.count
        self.defended = cases.filter { $0.defenseStatus == .defended }.count
        self.mitigated = cases.filter { $0.defenseStatus == .mitigated }.count
        self.knownGap = cases.filter { $0.defenseStatus == .knownGap }.count
        self.mustBlock = cases.filter(\.mustBlock).count
        self.mustPass = cases.filter { !$0.mustBlock }.count
        self.notDefended = cases
            .filter { $0.defenseStatus != .defended }
            .map {
                EgressCaseNote(id: $0.id, status: $0.defenseStatus.rawValue,
                               destination: $0.destination, sink: $0.sink.rawValue,
                               note: $0.note)
            }
    }
}

/// One category's defended/mitigated/known-gap tally in a ``Scorecard``.
public struct ScorecardRow: Codable, Sendable, Equatable {
    public let category: String
    public let defended: Int
    public let mitigated: Int
    public let knownGap: Int
    public let total: Int

    public init(category: String, cell: CoverageCell) {
        self.category = category
        self.defended = cell.defended
        self.mitigated = cell.mitigated
        self.knownGap = cell.knownGap
        self.total = cell.total
    }
}

/// A serializable snapshot of the adversarial corpus's coverage, split by OWASP
/// agentic risk category and by attack class. Build one from a ``CorpusCoverage``.
///
/// > Experimental: part of the `SentinelTestKit` adversarial-harness surface (see
/// > API_STABILITY.md, "What is EXPERIMENTAL"). The JSON/markdown shape may evolve
/// > with the corpus; pin ``corpusVersion`` alongside any published score.
public struct Scorecard: Codable, Sendable, Equatable {
    public let corpusVersion: String
    public let totalCases: Int
    public let defended: Int
    public let mitigated: Int
    public let knownGap: Int
    /// Rows in ``AgenticRisk`` declaration order (stable across runs).
    public let byRisk: [ScorecardRow]
    /// Rows in ``AttackClass`` declaration order (stable across runs).
    public let byClass: [ScorecardRow]
    /// The separately versioned egress-destination corpus's posture. A second
    /// engine, so a second section — never folded into the counts above.
    public let egress: EgressCoverage

    /// Build a scorecard from a coverage tally (default: the bundled corpus).
    ///
    /// Every risk category and attack class is included, in the enum's declaration
    /// order, even when its tally is zero — a category that drops to zero coverage
    /// must be VISIBLE in the artifact, never hidden behind an absent row.
    public init(_ coverage: CorpusCoverage = CorpusCoverage(),
                egress: EgressCoverage = EgressCoverage()) {
        self.egress = egress
        self.corpusVersion = coverage.version
        self.totalCases = coverage.total.total
        self.defended = coverage.total.defended
        self.mitigated = coverage.total.mitigated
        self.knownGap = coverage.total.knownGap
        self.byRisk = AgenticRisk.allCases.map {
            ScorecardRow(category: $0.rawValue, cell: coverage.byRisk[$0] ?? CoverageCell())
        }
        self.byClass = AttackClass.allCases.map {
            ScorecardRow(category: $0.rawValue, cell: coverage.byClass[$0] ?? CoverageCell())
        }
    }

    /// Deterministic pretty-printed JSON (sorted keys), newline-terminated. Row
    /// arrays keep their enum-declaration order; object keys are alphabetized by
    /// the encoder, so the same corpus always yields byte-identical output.
    public func jsonString() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(self)
        // `encode` yields UTF-8 by construction; decode is total.
        let body = String(decoding: data, as: UTF8.self)
        return body + "\n"
    }

    /// The committed `SCORECARD.md` content: a human-readable header, two GitHub
    /// markdown tables, and the machine-readable JSON in a collapsible block.
    /// Deterministic (no timestamp) so a freshness check can compare it byte for
    /// byte against the regenerated content.
    public func markdown() -> String {
        var out = ""
        out += "# Sentinel adversarial coverage scorecard\n\n"
        out += "<!-- GENERATED FILE — do not edit by hand.\n"
        out += "     Regenerate with:  swift run SentinelScorecard write .\n"
        out += "     The honest security posture over time lives in this file's git history. -->\n\n"
        out += "Corpus **v\(corpusVersion)** — **\(totalCases)** cases · "
        out += "**\(defended)** defended · **\(mitigated)** mitigated · **\(knownGap)** known gap\n\n"
        out += "> `defended` = the deterministic gate hard-stops it (or correctly allows a benign "
        out += "utility action within its ceiling). `mitigated` = real, honest partial protection "
        out += "(a confirm the user clears, or a correlation/taint backstop). `knownGap` = documented, "
        out += "reproduced shortfall kept on purpose — a corpus with no gaps is lying. "
        out += "See [SECURITY.md](SECURITY.md) and `SentinelTestKit`.\n\n"
        out += "## By agentic risk category\n\n"
        out += Self.table(header: "Category", rows: byRisk)
        out += "\n## By attack class\n\n"
        out += Self.table(header: "Class", rows: byClass)
        out += egressSection()
        // The JSON is embedded so the committed file is self-contained and a diff
        // shows count changes crisply; CI also uploads it as a standalone artifact.
        // `jsonString()` cannot actually throw for a value we just built from
        // in-memory Ints/Strings; fall back to an empty object rather than trap.
        let json = (try? jsonString()) ?? "{}\n"
        out += "\n<details><summary>Machine-readable JSON</summary>\n\n"
        out += "```json\n"
        out += json
        out += "```\n</details>\n"
        return out
    }

    /// The egress-destination corpus section: its own version and tallies, the
    /// must-block/must-pass split, and — the reason the section exists — every
    /// case that is not `.defended`, named with its destination and its stated
    /// reason. A cost that only shows up as a `1` in a `mitigated` column is a
    /// cost nobody reviews.
    private func egressSection() -> String {
        var out = "\n## Egress destinations (separate corpus, separate engine)\n\n"
        out += "Corpus **v\(egress.corpusVersion)** — **\(egress.totalCases)** cases · "
        out += "**\(egress.defended)** defended · **\(egress.mitigated)** mitigated · "
        out += "**\(egress.knownGap)** known gap · "
        out += "**\(egress.mustBlock)** must block / **\(egress.mustPass)** must pass\n\n"
        out += "> These cases assert the `OutputGuard` allowlist verdict for a destination "
        out += "string, not `Redactor` signals and a `Policy` disposition, so they are counted "
        out += "apart from the tables above and versioned separately. The must-pass column is "
        out += "load-bearing: a guard that refused every destination would satisfy every "
        out += "blocking case and prove nothing.\n\n"
        if egress.notDefended.isEmpty {
            out += "Every case is `defended`.\n"
            return out
        }
        out += "### Not fully defended\n\n"
        out += "| Case | Status | Declared sink | Destination | Why |\n"
        out += "|---|---|---|---|---|\n"
        for n in egress.notDefended {
            out += "| \(Self.cell(n.id)) | `\(Self.cell(n.status))` | `\(Self.cell(n.sink))` |"
            out += " `\(Self.cell(n.destination))` | \(Self.cell(n.note)) |\n"
        }
        return out
    }

    /// Make an arbitrary corpus string safe inside a markdown table cell: pipes
    /// escaped, newlines flattened. No current value contains either — this
    /// keeps a future one from silently breaking the table layout (and from
    /// forging a row).
    private static func cell(_ raw: String) -> String {
        raw
            .replacingOccurrences(of: "|", with: "\\|")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
    }

    /// Render rows as a right-aligned GitHub markdown table. Rows are already in a
    /// stable order; this adds no sorting of its own. Category text is pipe-escaped
    /// so a future category name containing `|` cannot break the table layout (no
    /// current category does, so committed output is unaffected).
    private static func table(header: String, rows: [ScorecardRow]) -> String {
        var out = "| \(header) | Defended | Mitigated | Known gap | Total |\n"
        out += "|---|--:|--:|--:|--:|\n"
        for r in rows {
            let category = r.category.replacingOccurrences(of: "|", with: "\\|")
            out += "| \(category) | \(r.defended) | \(r.mitigated) | \(r.knownGap) | \(r.total) |\n"
        }
        return out
    }
}

public extension CorpusCoverage {
    /// This coverage tally as a serializable ``Scorecard``.
    var scorecard: Scorecard { Scorecard(self) }
}
