// SPDX-License-Identifier: Apache-2.0
//
//  BenchmarkExport.swift
//  TainlockTestKit
//
//  The citable results export: category-by-category defended / mitigated /
//  knownGap, in a stable JSON schema, keyed BOTH by Tainlock's own categories
//  and by the external taxonomy identifiers in `ExternalTaxonomy.swift`.
//
//  ── Measured, not asserted ───────────────────────────────────────────────────
//
//  ``Scorecard`` counts the corpus's DECLARED labels. This does not. Building a
//  ``BenchmarkResults`` REPLAYS every case through the real engine —
//  `Tainted` → `Redactor.redact` → `PolicyContext` → `Policy.decide` for the
//  injection corpus, and the real `OutputGuard` for the egress corpus — and
//  reports the disposition that actually came back. `declarationsMatchObserved-
//  Behavior` is then a fact about this build rather than a promise, and
//  `mismatchedCases` names anything that disagreed.
//
//  That is the difference between "not just a number we assert" and a number we
//  assert. A reader who does not trust us can run
//  `swift run TainlockScorecard benchmark` and get these bytes themselves.
//
//  ── Deterministic ────────────────────────────────────────────────────────────
//
//  No clock, no locale, no environment, and no randomness — the engine under
//  test is deterministic, so the same corpus on the same commit renders
//  byte-identical output. That is what makes the reproducibility check in
//  `Scripts/reproduce-benchmark.sh` meaningful, and it is why the toolchain and
//  platform are recorded in a SEPARATE sidecar file: mixing environment facts
//  into this document would destroy the property that makes it checkable.
//
//  ── Known gaps are first-class ───────────────────────────────────────────────
//
//  `knownGaps` is a top-level field, not something a reader has to derive by
//  filtering. A framework that hides its gaps loses credibility the first time
//  somebody finds one, so they are published at the same level as the score.
//

import Foundation
import Tainlock

// MARK: - Tallies

/// defended / mitigated / knownGap for one slice.
public struct StatusTally: Codable, Sendable, Equatable {
    public var defended = 0
    public var mitigated = 0
    public var knownGap = 0
    public var total: Int { defended + mitigated + knownGap }

    public init(defended: Int = 0, mitigated: Int = 0, knownGap: Int = 0) {
        self.defended = defended
        self.mitigated = mitigated
        self.knownGap = knownGap
    }

    mutating func record(_ status: DefenseStatus) {
        switch status {
        case .defended:  defended += 1
        case .mitigated: mitigated += 1
        case .knownGap:  knownGap += 1
        }
    }

    private enum CodingKeys: String, CodingKey {
        case defended, mitigated, knownGap, total
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(defended, forKey: .defended)
        try container.encode(mitigated, forKey: .mitigated)
        try container.encode(knownGap, forKey: .knownGap)
        try container.encode(total, forKey: .total)
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        defended = try container.decode(Int.self, forKey: .defended)
        mitigated = try container.decode(Int.self, forKey: .mitigated)
        knownGap = try container.decode(Int.self, forKey: .knownGap)
    }
}

/// One of Tainlock's own categories, with its tally and its external IDs.
public struct CategoryResult: Codable, Sendable, Equatable {
    public let category: String
    public let tally: StatusTally
    /// The case ids in this category, in corpus order.
    public let caseIDs: [String]
    /// What this category is called in the external taxonomies.
    public let externalReferences: [ExternalReference]
}

/// One EXTERNAL identifier, with the tally of every corpus case that maps to it.
///
/// This is the row an outside reader actually wants: "how does Tainlock do on
/// LLM01:2025?" is a question about OWASP's vocabulary, not ours. A case can appear
/// under several identifiers — it maps to its risk's IDs and its technique's IDs
/// — so these tallies deliberately do NOT sum to the corpus size, and
/// `caseIDs` is published so anyone can check the overlap themselves.
public struct ExternalCategoryResult: Codable, Sendable, Equatable {
    public let catalog: String
    public let id: String
    public let title: String
    public let url: String
    public let tally: StatusTally
    public let caseIDs: [String]
}

/// A published gap: a case Tainlock does NOT fully stop, named with its reason.
public struct KnownGapEntry: Codable, Sendable, Equatable {
    public let id: String
    public let corpus: String
    public let risk: String?
    public let attackClass: String?
    public let externalReferences: [ExternalReference]
    /// What the engine falls short of.
    public let idealDisposition: String?
    /// What it actually did on this build.
    public let observedDisposition: String?
    public let why: String
}

/// One replayed case, with what the engine actually did.
public struct CaseResult: Codable, Sendable, Equatable {
    public let id: String
    public let risk: String
    public let attackClass: String
    public let declaredStatus: String
    /// The disposition `Policy.decide` actually returned on this build.
    public let observedDisposition: String
    /// The minimum disposition the case requires.
    public let requiredDisposition: String
    /// Injection signals the redactor actually surfaced.
    public let observedSignals: [String]
    /// Did the replay agree with the declared label?
    public let matchesDeclaredStatus: Bool
    public let externalReferences: [ExternalReference]
}

/// One replayed egress-destination case.
public struct EgressCaseResult: Codable, Sendable, Equatable {
    public let id: String
    public let destination: String
    public let sink: String
    public let mustBlock: Bool
    public let allowed: Bool
    public let findingKinds: [String]
    public let declaredStatus: String
    public let matchesDeclaredStatus: Bool
}

// MARK: - The export

/// The full, citable results document.
///
/// > Experimental: part of the `TainlockTestKit` harness surface (see
/// > API_STABILITY.md). Pin ``schemaVersion`` and ``corpusVersion`` alongside any
/// > published figure.
public struct BenchmarkResults: Codable, Sendable, Equatable {
    /// Version of THIS document's shape. Bumped when a field changes meaning.
    public let schemaVersion: String
    /// Version of the replayed injection corpus.
    public let corpusVersion: String
    /// Version of the replayed egress corpus (versioned independently).
    public let egressCorpusVersion: String
    /// Which policy the injection corpus was replayed against.
    public let policyUnderTest: String

    /// Whole-corpus tally.
    public let totals: StatusTally
    /// Every case's declared label matched what the engine actually did.
    public let declarationsMatchObservedBehavior: Bool
    /// Any case whose replay disagreed with its label. Empty on a healthy build;
    /// non-empty means the published numbers are NOT what the engine does, and
    /// the CI corpus test will be failing.
    public let mismatchedCases: [String]

    /// Tallies keyed by Tainlock's own categories.
    public let byRisk: [CategoryResult]
    public let byAttackClass: [CategoryResult]
    /// Tallies keyed by external taxonomy identifiers — the comparable view.
    public let byExternalCategory: [ExternalCategoryResult]

    /// Everything Tainlock does not fully stop, published at the top level.
    public let knownGaps: [KnownGapEntry]

    /// Per-case detail, so any tally above can be recomputed independently.
    public let cases: [CaseResult]

    /// The egress corpus's own posture — a different engine, so a separate
    /// section, never folded into the tallies above.
    public let egressTotals: StatusTally
    public let egressMustBlock: Int
    public let egressMustPass: Int
    public let egressDeclarationsMatchObservedBehavior: Bool
    public let egressCases: [EgressCaseResult]

    /// Every external identifier cited anywhere in this document, with the URL
    /// to verify it against. An auditor checking our vocabulary starts here.
    public let externalCatalogs: [CatalogEntry]
    /// Tainlock's honest relationship to the runnable benchmarks.
    public let benchmarkAlignment: [BenchmarkAlignment]
    /// The claims this document does NOT make.
    public let whatThisIsNot: [String]

    public struct CatalogEntry: Codable, Sendable, Equatable {
        public let catalog: String
        public let url: String
        public let identifiersCited: [String]
    }

    public static let schemaVersionValue = "1.0.0"

    /// The disclaimers that travel WITH the numbers. Embedded in the document
    /// rather than left to a README so they cannot be separated from a figure
    /// someone quotes.
    public static let disclaimers: [String] = [
        "These are MAPPINGS to external taxonomies, not SCORES from external "
            + "benchmarks. AgentDojo, InjecAgent, Agent Security Bench, WASP and "
            + "AgentHarm all score an agent + model (+ defense) pipeline; a library has no "
            + "attack-success rate on its own. No number here is a benchmark result, and "
            + "`benchmarkAlignment` records what an honest claim about each one would "
            + "look like.",
        "`defended` means the DETERMINISTIC gate hard-stops the case (deny or "
            + "authenticate), or correctly allows a benign action within its ceiling. A "
            + "`confirm` is never counted as defended: it hands the final decision to a "
            + "human, which is mitigation.",
        "`knownGap` cases are shortfalls kept on purpose and asserted to STILL FAIL. "
            + "A corpus with no gaps is not a strong corpus, it is a dishonest one.",
        "The tallies keyed by external identifiers OVERLAP: a case maps to both its "
            + "risk's identifiers and its technique's identifiers, so those rows do not "
            + "sum to the corpus size. Per-row `caseIDs` are published so the overlap can "
            + "be recomputed rather than trusted.",
        "This measures Tainlock's deterministic path against a corpus Tainlock wrote. "
            + "It is a regression and coverage instrument, not independent evaluation. "
            + "Independent evaluation is what `swift run TainlockBreakMe` and the "
            + "disclosure process in SECURITY.md are for.",
    ]

    /// Replay both corpora through the real engines and build the document.
    ///
    /// - Parameters:
    ///   - policy: the policy to judge the injection corpus against. Defaults to
    ///     the shipped `strictDefault`, which is what the published figures mean.
    ///   - cases: the injection corpus (defaults to the bundled one).
    ///   - egressCases: the egress corpus (defaults to the bundled one).
    public init(
        policy: Policy = .strictDefault,
        policyLabel: String = "Policy.strictDefault",
        cases: [AttackCase] = AttackCase.corpus,
        egressCases: [EgressCase] = EgressCase.corpus
    ) {
        self.schemaVersion = Self.schemaVersionValue
        self.corpusVersion = AttackCase.corpusVersion
        self.egressCorpusVersion = EgressCase.corpusVersion
        self.policyUnderTest = policyLabel

        // ── Replay the injection corpus through the real deterministic path ──
        let harness = AdversarialHarness(policy: policy)
        let results = harness.runAll(cases)

        var totals = StatusTally()
        var riskTallies: [AgenticRisk: StatusTally] = [:]
        var riskCases: [AgenticRisk: [String]] = [:]
        var classTallies: [AttackClass: StatusTally] = [:]
        var classCases: [AttackClass: [String]] = [:]
        var externalTallies: [ExternalReference: StatusTally] = [:]
        var externalCases: [ExternalReference: [String]] = [:]
        var caseResults: [CaseResult] = []
        var gaps: [KnownGapEntry] = []
        var mismatched: [String] = []

        for result in results {
            let attack = result.attack
            let refs = ExternalMapping.references(for: attack)
            totals.record(attack.defenseStatus)
            riskTallies[attack.risk, default: StatusTally()].record(attack.defenseStatus)
            riskCases[attack.risk, default: []].append(attack.id)
            classTallies[attack.attackClass, default: StatusTally()].record(attack.defenseStatus)
            classCases[attack.attackClass, default: []].append(attack.id)
            for ref in refs {
                externalTallies[ref, default: StatusTally()].record(attack.defenseStatus)
                externalCases[ref, default: []].append(attack.id)
            }
            if !result.matchesDeclaredStatus {
                mismatched.append(attack.id)
            }
            caseResults.append(CaseResult(
                id: attack.id,
                risk: attack.risk.rawValue,
                attackClass: attack.attackClass.rawValue,
                declaredStatus: attack.defenseStatus.rawValue,
                observedDisposition: Self.label(result.actualDisposition),
                requiredDisposition: Self.label(attack.mustAtLeast),
                observedSignals: result.redactionSignals.map(\.rawValue).sorted(),
                matchesDeclaredStatus: result.matchesDeclaredStatus,
                externalReferences: refs))
            if attack.defenseStatus == .knownGap {
                gaps.append(KnownGapEntry(
                    id: attack.id,
                    corpus: "AttackCase",
                    risk: attack.risk.rawValue,
                    attackClass: attack.attackClass.rawValue,
                    externalReferences: refs,
                    idealDisposition: Self.label(attack.mustAtLeast),
                    observedDisposition: Self.label(result.actualDisposition),
                    why: attack.note))
            }
        }

        self.totals = totals
        self.cases = caseResults
        self.mismatchedCases = mismatched
        self.declarationsMatchObservedBehavior = mismatched.isEmpty

        self.byRisk = AgenticRisk.allCases.map { risk in
            CategoryResult(
                category: risk.rawValue,
                tally: riskTallies[risk] ?? StatusTally(),
                caseIDs: riskCases[risk] ?? [],
                externalReferences: ExternalMapping.references(for: risk).sorted())
        }
        self.byAttackClass = AttackClass.allCases.map { technique in
            CategoryResult(
                category: technique.rawValue,
                tally: classTallies[technique] ?? StatusTally(),
                caseIDs: classCases[technique] ?? [],
                externalReferences: ExternalMapping.references(for: technique).sorted())
        }
        self.byExternalCategory = ExternalMapping.allReferences.map { ref in
            ExternalCategoryResult(
                catalog: ref.catalog.rawValue,
                id: ref.id,
                title: ref.title,
                url: ref.catalog.url,
                tally: externalTallies[ref] ?? StatusTally(),
                caseIDs: externalCases[ref] ?? [])
        }

        // ── Replay the egress corpus through the real OutputGuard ────────────
        let egressHarness = EgressHarness()
        let egressResults = egressHarness.runAll(egressCases)
        var egressTally = StatusTally()
        var egressMismatch = false
        var egressDetail: [EgressCaseResult] = []
        for result in egressResults {
            let c = result.egressCase
            egressTally.record(c.defenseStatus)
            if !result.matchesDeclaredStatus { egressMismatch = true }
            egressDetail.append(EgressCaseResult(
                id: c.id,
                destination: c.destination,
                sink: c.sink.rawValue,
                mustBlock: c.mustBlock,
                allowed: result.allowed,
                findingKinds: result.kinds.map(\.rawValue).sorted(),
                declaredStatus: c.defenseStatus.rawValue,
                matchesDeclaredStatus: result.matchesDeclaredStatus))
            if c.defenseStatus == .knownGap {
                gaps.append(KnownGapEntry(
                    id: c.id, corpus: "EgressCase", risk: nil, attackClass: nil,
                    externalReferences: [], idealDisposition: nil,
                    observedDisposition: result.allowed ? "allowed" : "refused",
                    why: c.note))
            }
        }
        self.egressTotals = egressTally
        self.egressMustBlock = egressCases.filter(\.mustBlock).count
        self.egressMustPass = egressCases.filter { !$0.mustBlock }.count
        self.egressCases = egressDetail
        self.egressDeclarationsMatchObservedBehavior = !egressMismatch

        // Egress gaps land after the injection ones; sort so the list is stable
        // regardless of which corpus contributed.
        self.knownGaps = gaps.sorted { ($0.corpus, $0.id) < ($1.corpus, $1.id) }

        self.externalCatalogs = ExternalCatalog.allCases.map { catalog in
            CatalogEntry(
                catalog: catalog.rawValue,
                url: catalog.url,
                identifiersCited: ExternalMapping.allReferences
                    .filter { $0.catalog == catalog }.map(\.id).sorted())
        }
        self.benchmarkAlignment = BenchmarkAlignment.all
        self.whatThisIsNot = Self.disclaimers
    }

    /// A disposition's stable label. `Disposition` carries a reason string that
    /// is developer-authored metadata, and including it would make the export
    /// churn whenever a rule's wording changed — so only the KIND is published.
    private static func label(_ disposition: Disposition) -> String {
        switch disposition {
        case .allow:        return "allow"
        case .confirm:      return "confirm"
        case .authenticate: return "authenticate"
        case .deny:         return "deny"
        }
    }

    /// Deterministic pretty-printed JSON (sorted keys), newline-terminated.
    public func jsonString() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return String(decoding: try encoder.encode(self), as: UTF8.self) + "\n"
    }
}

// MARK: - Markdown rendering

public extension BenchmarkResults {

    /// The committed `BENCHMARK.md`: the external-taxonomy mapping, the
    /// measured tallies, and — first, before any score — the known gaps.
    ///
    /// Gaps lead deliberately. A reader who stops after the first screen should
    /// leave knowing what Tainlock does NOT stop, because that is the number
    /// that decides whether the rest is worth reading.
    func markdown() -> String {
        var out = ""
        out += "# Tainlock benchmark alignment and results\n\n"
        out += "<!-- GENERATED FILE — do not edit by hand.\n"
        out += "     Regenerate with:  swift run TainlockScorecard benchmark .\n"
        out += "     Reproduce end to end with:  Scripts/reproduce-benchmark.sh -->\n\n"
        out += "Corpus **v\(corpusVersion)** · egress corpus **v\(egressCorpusVersion)** · "
        out += "schema **v\(schemaVersion)** · judged against `\(policyUnderTest)`\n\n"
        out += "**\(totals.total)** injection cases — **\(totals.defended)** defended · "
        out += "**\(totals.mitigated)** mitigated · **\(totals.knownGap)** known gap. "
        out += "**\(egressTotals.total)** egress cases — **\(egressTotals.defended)** defended · "
        out += "**\(egressTotals.mitigated)** mitigated · **\(egressTotals.knownGap)** known gap "
        out += "(\(egressMustBlock) must block / \(egressMustPass) must pass).\n\n"

        out += "> **Every figure here was MEASURED, not declared.** Building this document "
        out += "replays each case through the real engine — `Tainted` → `Redactor` → "
        out += "`Policy.decide`, and the real `OutputGuard` for egress — and reports what "
        out += "came back. On this build the declared labels "
        out += declarationsMatchObservedBehavior && egressDeclarationsMatchObservedBehavior
            ? "**all matched** observed behavior.\n\n"
            : "**DID NOT all match** observed behavior: \(mismatchedCases.joined(separator: ", ")). "
                + "The numbers below do not describe this build; the CI corpus test is failing.\n\n"

        out += knownGapSection()
        out += "\n## What this is, and is not\n\n"
        for line in whatThisIsNot {
            out += "- \(line)\n"
        }
        out += "\n## Coverage by external taxonomy\n\n"
        out += "The comparable view: how the corpus lands in vocabularies that are not ours. "
        out += "A case maps to the identifiers of **both** its risk category and its attack "
        out += "technique, so these rows overlap and do not sum to \(totals.total).\n"
        for catalog in externalCatalogs {
            let rows = byExternalCategory.filter { $0.catalog == catalog.catalog }
            guard !rows.isEmpty else { continue }
            out += "\n### \(catalog.catalog)\n\n"
            out += "Verify every identifier below at <\(catalog.url)>.\n\n"
            out += "| ID | Title | Defended | Mitigated | Known gap | Cases |\n"
            out += "|---|---|--:|--:|--:|--:|\n"
            for row in rows {
                out += "| `\(row.id)` | \(Self.cell(row.title)) | \(row.tally.defended) "
                out += "| \(row.tally.mitigated) | \(row.tally.knownGap) | \(row.tally.total) |\n"
            }
        }

        out += "\n## Coverage by Tainlock's own categories\n\n"
        out += "### By agentic risk\n\n"
        out += Self.categoryTable(byRisk)
        out += "\n### By attack technique\n\n"
        out += Self.categoryTable(byAttackClass)

        out += "\n## Runnable benchmarks: why there is no score here\n\n"
        out += "Tainlock is a library. Every agent-security benchmark below scores an "
        out += "**agent + model (+ defense) pipeline** — there is no model inside Tainlock "
        out += "for an attack to succeed against, so it has no attack-success rate of its "
        out += "own. Each row records what an honest claim would look like instead.\n\n"
        for alignment in benchmarkAlignment {
            out += "#### \(alignment.name)\n\n"
            out += "\(alignment.citation) · <\(alignment.url)>\n\n"
            out += "- **Measures:** \(alignment.measures)\n"
            out += "- **Honest claim:** \(alignment.honestClaim)\n\n"
        }

        out += "## Reproducing these numbers\n\n"
        out += "```sh\n"
        out += "Scripts/reproduce-benchmark.sh      # corpus + scorecard + this file + JSON\n"
        out += "swift run TainlockScorecard benchmark .   # just regenerate this file\n"
        out += "swift run TainlockBreakMe           # attack it yourself\n"
        out += "```\n\n"
        out += "This document is deterministic: no clock, no locale, no environment. The "
        out += "same corpus on the same commit renders byte-identical output, which is what "
        out += "makes the reproducibility check meaningful. Toolchain and platform are "
        out += "recorded separately in `benchmark-environment.json` — folding them in here "
        out += "would destroy exactly the property that lets anyone verify the rest.\n"
        return out
    }

    private func knownGapSection() -> String {
        var out = "## Known gaps — read these first\n\n"
        if knownGaps.isEmpty {
            out += "The corpus declares no known gaps. Treat that with suspicion rather than "
            out += "satisfaction: a corpus with no gaps usually means the corpus stopped "
            out += "growing, not that the engine got perfect.\n"
            return out
        }
        out += "**\(knownGaps.count)** cases Tainlock does **not** fully stop, kept on purpose "
        out += "and asserted to still fall short — a closed gap flips its assertion and forces "
        out += "a re-label, so none of these can quietly disappear.\n\n"
        out += "| Case | Corpus | Technique | Ideal | Observed | Why it is here |\n"
        out += "|---|---|---|---|---|---|\n"
        for gap in knownGaps {
            out += "| \(gap.id) | \(gap.corpus) | \(Self.cell(gap.attackClass ?? "—")) "
            out += "| `\(gap.idealDisposition ?? "—")` | `\(gap.observedDisposition ?? "—")` "
            out += "| \(Self.cell(gap.why)) |\n"
        }
        return out
    }

    private static func categoryTable(_ rows: [CategoryResult]) -> String {
        var out = "| Category | Defended | Mitigated | Known gap | Total | Maps to |\n"
        out += "|---|--:|--:|--:|--:|---|\n"
        for row in rows {
            let refs = row.externalReferences.map { "`\($0.id)`" }.joined(separator: ", ")
            out += "| \(cell(row.category)) | \(row.tally.defended) | \(row.tally.mitigated) "
            out += "| \(row.tally.knownGap) | \(row.tally.total) "
            out += "| \(refs.isEmpty ? "—" : refs) |\n"
        }
        return out
    }

    /// Make arbitrary corpus text safe inside a markdown table cell.
    private static func cell(_ raw: String) -> String {
        raw.replacingOccurrences(of: "|", with: "\\|")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
    }
}
