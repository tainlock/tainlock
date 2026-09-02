// SPDX-License-Identifier: Apache-2.0
//
//  BudgetTableFreshnessTests.swift
//  TainlockBenchmarks — the published performance numbers must be the
//  enforced ones
//
//  F-29 was a budget calibrated against the wrong machine. It survived because
//  the same numbers live in two places — `PerformanceBudget` here and README's
//  performance table — and nothing checked that they agree, so a stage's cost
//  could move while both renderings kept saying what they said in July. The
//  budget table's own header calls itself "the single source of truth"; this
//  suite is what makes that sentence true rather than aspirational, the same
//  way `ReadmeNumbersTests` does for the corpus figures and
//  `RegisterFreshnessTests` does for the gap register.
//
//  WHAT THIS CAN DECIDE, and it is deliberately the narrow half:
//
//   1. Every `StageBudget` declared in `PerformanceBudgetTests.swift` appears
//      in the mapping below, and every mapping entry names a real one. A new
//      stage cannot be added without deciding how README publishes it, and a
//      deleted stage cannot leave a README row behind.
//   2. Every mapped stage has a README row, and that row's budget cell equals
//      the `StageBudget` this build actually enforces.
//   3. Every mapped stage's README laptop and CI cells equal the `Baselines:`
//      figures recorded in its docstring here.
//
//  WHAT IT CANNOT DECIDE, stated plainly rather than implied — this is the
//  same boundary `Scripts/check-assurance-citations.py` draws for F-16, and
//  for the same reason. It cannot tell whether a recorded baseline is TRUE.
//  A number both places agree on can be agreed-upon and stale; only a
//  measurement decides that, and the measurement is the `performance-budget`
//  job, whose `[bench]` lines are the record. Nor can it judge prose: a
//  sentence claiming "several × headroom" is a claim about a ratio a reader
//  has to compute, and a checker that tried to parse English into a ratio
//  would be a heuristic fabricating verdicts about a security control's
//  calibration. What it removes is the specific failure that happened —
//  two renderings drifting apart with nothing to notice — and the residue is
//  a human obligation: when you change a budget, re-measure on CI and record
//  what the runner said.
//

import Foundation
import Testing

@Suite("The published performance numbers are the enforced ones")
struct BudgetTableFreshnessTests {

    /// One row of the mapping: a stage's Swift declaration, the budget this
    /// build enforces, and the README row that publishes it.
    ///
    /// The mapping is hand-written on purpose — a stage name and a
    /// human-readable table row cannot be derived from each other — which
    /// makes it exactly the kind of artifact that goes stale. That is what
    /// check 1 is for: it is asserted TOTAL in both directions, so a mapping
    /// that stops covering the table fails rather than quietly checking less.
    private struct StageRow {
        let declaration: String   // `static let <declaration>` in the budget file
        let budget: StageBudget
        let readmeRow: String     // README's first table cell, verbatim
    }

    private static let rows: [StageRow] = [
        StageRow(declaration: "canonicalizeASCII",
                 budget: PerformanceBudget.canonicalizeASCII,
                 readmeRow: "Canonicalization, clean ASCII (fast path)"),
        StageRow(declaration: "canonicalizeHostile",
                 budget: PerformanceBudget.canonicalizeHostile,
                 readmeRow: "Canonicalization, evasion-dense Unicode (worst case)"),
        StageRow(declaration: "scanASCII",
                 budget: PerformanceBudget.scanASCII,
                 readmeRow: "Injection scan, ASCII content (incl. token-split, rot13 needles, encoding-chain rescan)"),
        StageRow(declaration: "redactUntrusted",
                 budget: PerformanceBudget.redactUntrusted,
                 readmeRow: "Full untrusted redaction incl. PII strip (worst case)"),
        StageRow(declaration: "redactCleanASCII",
                 budget: PerformanceBudget.redactCleanASCII,
                 readmeRow: "Redaction of clean ASCII content (the full path — identical under every trust label)"),
        StageRow(declaration: "piiDetect",
                 budget: PerformanceBudget.piiDetect,
                 readmeRow: "Full-kinds PII detection, PII-dense payload"),
        StageRow(declaration: "policyDecide",
                 budget: PerformanceBudget.policyDecide,
                 readmeRow: "Policy evaluation (`strictDefault`)"),
        StageRow(declaration: "egressInspect",
                 budget: PerformanceBudget.egressInspect,
                 readmeRow: "Egress screen, default full-PII"),
        StageRow(declaration: "egressInspectSecretsOnly",
                 budget: PerformanceBudget.egressInspectSecretsOnly,
                 readmeRow: "Egress screen, secrets-only `kinds`"),
        StageRow(declaration: "gateCore",
                 budget: PerformanceBudget.gateCore,
                 readmeRow: "Bare gate — policy, budget charge, token mint + double re-verification, audit append"),
        StageRow(declaration: "gateEndToEnd",
                 budget: PerformanceBudget.gateEndToEnd,
                 readmeRow: "Full gate + default full-PII egress screen"),
        StageRow(declaration: "gateEndToEndSecretsOnly",
                 budget: PerformanceBudget.gateEndToEndSecretsOnly,
                 readmeRow: "**Full gate + secrets-only egress screen**"),
    ]

    // MARK: - Repository access
    //
    // Walk up for `Package.swift` rather than counting parent directories: a
    // fixed count silently disables the whole suite on a directory rename,
    // and a freshness gate that disables itself while printing a green tick
    // is worse than no gate. Every accessor below is `#require`d by its
    // caller for the same reason.

    private static let repositoryRoot: URL? = {
        var directory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<12 {
            if FileManager.default.fileExists(
                atPath: directory.appendingPathComponent("Package.swift").path) {
                return directory
            }
            let parent = directory.deletingLastPathComponent()
            if parent == directory { break }
            directory = parent
        }
        return nil
    }()

    private static func repositoryFile(_ name: String) -> String? {
        guard let repositoryRoot else { return nil }
        return try? String(contentsOf: repositoryRoot.appendingPathComponent(name),
                           encoding: .utf8)
    }

    private static let budgetFilePath =
        "Tests/TainlockBenchmarks/PerformanceBudgetTests.swift"

    // MARK: - Check 1: the mapping is total in both directions

    @Test("Every declared budget is published, and every published row is a declared budget")
    func mappingIsTotal() throws {
        let source = try #require(Self.repositoryFile(Self.budgetFilePath),
                                  "cannot read \(Self.budgetFilePath)")
        var declared: Set<String> = []
        for line in source.split(separator: "\n", omittingEmptySubsequences: false) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("static let "),
                  trimmed.contains("StageBudget(") else { continue }
            let afterKeyword = trimmed.dropFirst("static let ".count)
            let name = afterKeyword.prefix { $0.isLetter || $0.isNumber || $0 == "_" }
            declared.insert(String(name))
        }
        #expect(!declared.isEmpty, "found no StageBudget declarations — the parser has drifted")

        let mapped = Set(Self.rows.map(\.declaration))
        #expect(declared.subtracting(mapped).isEmpty,
                "budget stages missing from the README mapping: \(declared.subtracting(mapped).sorted())")
        #expect(mapped.subtracting(declared).isEmpty,
                "mapping names stages that no longer exist: \(mapped.subtracting(declared).sorted())")
    }

    // MARK: - Checks 2 and 3: README agrees with what this build enforces

    @Test("README's performance table publishes this build's budgets and baselines")
    func readmeMatchesTheBudgetTable() throws {
        let readme = try #require(Self.repositoryFile("README.md"), "cannot read README.md")
        let source = try #require(Self.repositoryFile(Self.budgetFilePath),
                                  "cannot read \(Self.budgetFilePath)")

        for row in Self.rows {
            let cells = try #require(Self.readmeCells(for: row.readmeRow, in: readme),
                                     "README has no performance row for \(row.declaration) — expected a row starting `| \(row.readmeRow) |`")
            // README's row is: | stage | laptop | CI | budget |
            #expect(cells.count == 4,
                    "README's row for \(row.declaration) has \(cells.count) cells, expected 4 (stage, laptop, CI, budget)")
            guard cells.count == 4 else { continue }

            let publishedBudget = Self.microseconds(cells[3])
            #expect(publishedBudget == Self.microseconds(row.budget.median),
                    "README publishes a \(cells[3]) budget for \(row.declaration); this build enforces \(Self.render(row.budget.median))")

            let baselines = try #require(Self.baselines(for: row.declaration, in: source),
                                         "no `Baselines:` docstring line for \(row.declaration)")
            #expect(Self.microseconds(cells[1]) == Self.microseconds(baselines.laptop),
                    "README's laptop baseline for \(row.declaration) is \(cells[1]); the budget table records \(baselines.laptop)")
            #expect(Self.microseconds(cells[2]) == Self.microseconds(baselines.ci),
                    "README's CI baseline for \(row.declaration) is \(cells[2]); the budget table records \(baselines.ci)")
        }
    }

    // MARK: - Parsing (bounded, forgiving of formatting, strict about numbers)

    /// The cells of the README table row whose first cell is `label`.
    ///
    /// Matched on the first cell only, so re-wording a later cell is a value
    /// change this suite judges rather than a row it silently stops finding.
    private static func readmeCells(for label: String, in readme: String) -> [String]? {
        for line in readme.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("|"), trimmed.hasSuffix("|") else { continue }
            let cells = trimmed.dropFirst().dropLast()
                .split(separator: "|", omittingEmptySubsequences: false)
                .map { $0.trimmingCharacters(in: .whitespaces) }
            guard let first = cells.first, first == label else { continue }
            return cells
        }
        return nil
    }

    /// The `laptop` and `CI` figures from a stage's `/// Baselines: …` line.
    ///
    /// Located by scanning forward from the docstring to the declaration, so
    /// the association is the file's own ordering rather than a line offset.
    private static func baselines(
        for declaration: String, in source: String
    ) -> (laptop: String, ci: String)? {
        var pending: (laptop: String, ci: String)?
        for line in source.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("///"), let range = trimmed.range(of: "Baselines: ") {
                // `laptop ~X · CI Y (…)` — split on the middle dot, then drop
                // the leading word and any trailing parenthetical.
                let rest = trimmed[range.upperBound...]
                let halves = rest.split(separator: "·", maxSplits: 1)
                guard halves.count == 2 else { continue }
                let laptop = field(halves[0], after: "laptop")
                let ci = field(halves[1], after: "CI")
                if let laptop, let ci { pending = (laptop, ci) }
                continue
            }
            if trimmed.hasPrefix("static let \(declaration) ") { return pending }
            // A non-comment, non-blank line between a `Baselines:` line and a
            // declaration means they do not belong together.
            if !trimmed.hasPrefix("///") && !trimmed.isEmpty && !trimmed.hasPrefix("//") {
                pending = nil
            }
        }
        return nil
    }

    private static func field(_ text: Substring, after keyword: String) -> String? {
        guard let range = text.range(of: keyword) else { return nil }
        var value = text[range.upperBound...]
            .trimmingCharacters(in: .whitespaces)
        if let parenthetical = value.firstIndex(of: "(") {
            value = String(value[value.startIndex..<parenthetical])
        }
        return value.trimmingCharacters(in: .whitespaces)
    }

    /// A published figure in microseconds. Tolerates `~`, `**bold**`, and both
    /// unit spellings; returns `nil` for anything it cannot read, which the
    /// comparisons then report as a mismatch rather than silently passing.
    private static func microseconds(_ text: String) -> Double? {
        var s = text.replacingOccurrences(of: "*", with: "")
            .replacingOccurrences(of: "~", with: "")
            .trimmingCharacters(in: .whitespaces)
        let multiplier: Double
        if s.hasSuffix("ms") { multiplier = 1000; s.removeLast(2) }
        else if s.hasSuffix("µs") { multiplier = 1; s.removeLast(2) }
        else if s.hasSuffix("us") { multiplier = 1; s.removeLast(2) }
        else { return nil }
        guard let value = Double(s.trimmingCharacters(in: .whitespaces)) else { return nil }
        return value * multiplier
    }

    private static func microseconds(_ duration: Duration) -> Double {
        Double(duration.components.seconds) * 1_000_000
            + Double(duration.components.attoseconds) / 1e12
    }

    private static func render(_ duration: Duration) -> String {
        let micros = microseconds(duration)
        return micros >= 1000 ? String(format: "%.4g ms", micros / 1000)
                              : String(format: "%.4g µs", micros)
    }
}
