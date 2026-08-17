// SPDX-License-Identifier: Apache-2.0
//
//  BenchmarkExportTests.swift
//  TainlockTests
//
//  The published results have to be worth citing, which means three things a
//  test can actually check: the document is WELL-FORMED (every field a consumer
//  reads is present and internally consistent), it is VERSIONED (a number can be
//  attributed to a specific corpus and schema), and it is REPRODUCIBLE (two runs
//  on the same commit agree byte for byte).
//
//  Plus the one that matters most: the numbers are MEASURED. `BenchmarkResults`
//  replays every case through the real engine, so `declarationsMatchObserved-
//  Behavior` is a fact about this build. If that ever goes false, the published
//  document does not describe the shipped engine — and this suite fails.
//
//  These also cover the corpus-hygiene rules the disclosure→corpus workflow
//  depends on (unique ids, gaps that carry their reason, `.knownGap` cases that
//  leave `mustAtMost` nil), and the sync between the Swift enums and the case
//  generator in `Scripts/new-corpus-case.py`.
//

import Foundation
import Testing
@testable import Tainlock
import TainlockTestKit

@Suite("Benchmark export")
struct BenchmarkExportTests {

    /// ONE replay, shared by every test that only needs the results.
    ///
    /// `BenchmarkResults()` REPLAYS the whole corpus through the real engine —
    /// that is what makes it measured rather than declared — so constructing
    /// it per test multiplied the cost by the number of tests. That was
    /// invisible until the corpus gained a case big enough to reach the scan
    /// budget (EXH-006, the padding-bypass attempt): this suite went from
    /// 0.27 s to 5.5 s under Thread Sanitizer and started starving other
    /// suites' wall-clock assertions.
    ///
    /// Sharing is sound precisely because of the property this suite asserts
    /// elsewhere: the export is deterministic — no clock, no locale, no
    /// environment — so one instance is indistinguishable from many. The
    /// determinism tests themselves deliberately keep building their own.
    static let shared = BenchmarkResults()

    // MARK: - Well-formed

    @Test("The export is versioned on every axis a citation needs")
    func versioned() {
        let results = Self.shared
        #expect(results.schemaVersion == BenchmarkResults.schemaVersionValue)
        #expect(results.corpusVersion == AttackCase.corpusVersion)
        #expect(results.egressCorpusVersion == EgressCase.corpusVersion)
        // Which policy produced the numbers is part of what a number MEANS: the
        // same corpus judged against a permissive policy would score very
        // differently, and a figure quoted without it is unattributable.
        #expect(!results.policyUnderTest.isEmpty)
    }

    @Test("Totals agree with the per-case detail, so a tally can be recomputed")
    func totalsAreConsistent() {
        let results = Self.shared
        #expect(results.totals.total == results.cases.count)
        #expect(results.totals.total == AttackCase.corpus.count)

        let declared = results.cases.reduce(into: (0, 0, 0)) { counts, result in
            switch result.declaredStatus {
            case "defended":  counts.0 += 1
            case "mitigated": counts.1 += 1
            default:          counts.2 += 1
            }
        }
        #expect(results.totals.defended == declared.0)
        #expect(results.totals.mitigated == declared.1)
        #expect(results.totals.knownGap == declared.2)

        // Every per-category tally must also add up, or a reader summing the
        // published table gets a different answer from the header.
        for row in results.byRisk + results.byAttackClass {
            #expect(row.tally.total == row.caseIDs.count,
                    "category \(row.category) tallies \(row.tally.total) but names \(row.caseIDs.count) cases")
        }
    }

    @Test("Every case names the disposition the engine ACTUALLY reached")
    func observedDispositionsArePresent() {
        let valid: Set<String> = ["allow", "confirm", "authenticate", "deny"]
        for result in Self.shared.cases {
            #expect(valid.contains(result.observedDisposition),
                    "\(result.id) reported observed disposition '\(result.observedDisposition)'")
            #expect(valid.contains(result.requiredDisposition))
        }
    }

    @Test("The published numbers describe THIS build, not an aspiration")
    func declarationsMatchTheRealEngine() {
        let results = Self.shared
        #expect(results.declarationsMatchObservedBehavior,
                "replaying the corpus disagreed with its declared labels: \(results.mismatchedCases.joined(separator: ", "))")
        #expect(results.mismatchedCases.isEmpty)
        #expect(results.egressDeclarationsMatchObservedBehavior)
    }

    // MARK: - Known gaps are published, in full

    @Test("Every known gap is published at the top level, with its reason")
    func gapsArePublished() {
        let results = Self.shared
        let declaredGaps = AttackCase.corpus.filter { $0.defenseStatus == .knownGap }
        let egressGaps = EgressCase.corpus.filter { $0.defenseStatus == .knownGap }
        #expect(results.knownGaps.count == declaredGaps.count + egressGaps.count)

        for gap in results.knownGaps {
            // A gap nobody can understand is a gap nobody can argue with. The
            // whole reason gaps are published is so an auditor can weigh them.
            #expect(!gap.why.isEmpty, "gap \(gap.id) has no stated reason")
            #expect(!gap.id.isEmpty)
        }
        // And the ids must be the corpus's ids — a published gap has to be
        // findable in the source that declares it.
        let corpusIDs = Set(declaredGaps.map(\.id)).union(egressGaps.map(\.id))
        #expect(Set(results.knownGaps.map(\.id)) == corpusIDs)
    }

    @Test("The markdown leads with the gaps, before any score")
    func markdownLeadsWithGaps() {
        let markdown = Self.shared.markdown()
        guard let gapHeading = markdown.range(of: "## Known gaps"),
              let externalHeading = markdown.range(of: "## Coverage by external taxonomy")
        else {
            Issue.record("BENCHMARK.md is missing its gap or coverage section")
            return
        }
        #expect(gapHeading.lowerBound < externalHeading.lowerBound,
                "the coverage tables appear before the known gaps; a reader who stops after one screen must see what Tainlock does NOT stop")
    }

    // MARK: - Reproducible

    @Test("Two renderings of the same corpus are byte-identical")
    func reproducible() throws {
        // TWO independent replays — deliberately not `Self.shared`, since the
        // claim under test is that constructing it again reproduces it
        // exactly. Both renderings are taken from the SAME pair rather than
        // from four separate constructions: it asserts the identical property
        // (two independent replays render identically, in both formats) at
        // half the corpus replays, which matters now that the corpus carries a
        // case sized to reach the scan budget.
        let first = BenchmarkResults()
        let second = BenchmarkResults()
        #expect(try first.jsonString() == second.jsonString())
        #expect(first.markdown() == second.markdown())
    }

    @Test("The JSON round-trips, so a consumer can actually parse it")
    func roundTrips() throws {
        let original = Self.shared
        let data = Data(try original.jsonString().utf8)
        let decoded = try JSONDecoder().decode(BenchmarkResults.self, from: data)
        #expect(decoded.corpusVersion == original.corpusVersion)
        #expect(decoded.totals == original.totals)
        #expect(decoded.knownGaps == original.knownGaps)
        #expect(decoded.cases.count == original.cases.count)
    }

    @Test("The disclaimers travel WITH the numbers")
    func disclaimersAreEmbedded() throws {
        let results = Self.shared
        #expect(!results.whatThisIsNot.isEmpty)
        // The single most important one: these are mappings, not scores. It has
        // to be inside the document, because a quoted figure gets separated from
        // its README immediately.
        let json = try results.jsonString()
        #expect(json.contains("not SCORES from external benchmarks"))
        #expect(results.markdown().contains("not SCORES from external benchmarks"))
    }

    // MARK: - External mapping

    @Test("Every cited external identifier carries a title and a verifiable URL")
    func externalReferencesAreCheckable() {
        for reference in ExternalMapping.allReferences {
            #expect(!reference.id.isEmpty)
            #expect(!reference.title.isEmpty,
                    "\(reference.id) has no title; an ID with no title cannot be checked at a glance, which is how the wrong one survives")
            #expect(reference.catalog.url.hasPrefix("https://"))
        }
    }

    @Test("The corrected OWASP agentic identifiers match what OWASP publishes")
    func owaspAgenticIdentifiersAreCorrect() {
        // Pinned against the official OWASP announcement of 2025-12-09. This
        // test exists because a previous revision of this repo shipped six wrong
        // ASI identifiers for over a year of commits — a false claim about
        // somebody else's standard, which is exactly the kind of error that
        // costs a security project its credibility. Verified once, pinned here,
        // and now it cannot drift back silently.
        let expected: [String: String] = [
            "ASI01": "Agent Goal Hijack",
            "ASI02": "Tool Misuse",
            "ASI03": "Identity & Privilege Abuse",
            "ASI05": "Unexpected Code Execution",
            "ASI06": "Memory & Context Poisoning",
            "ASI07": "Insecure Inter-Agent Communication",
            "ASI08": "Cascading Failures",
            "ASI09": "Human-Agent Trust Exploitation",
        ]
        let cited = ExternalMapping.allReferences
            .filter { $0.catalog == .owaspAgentic2026 }
        for reference in cited {
            #expect(expected[reference.id] == reference.title,
                    "\(reference.id) is cited as '\(reference.title)'; OWASP publishes '\(expected[reference.id] ?? "no such ID")'")
        }
        // ASI04 (Agentic Supply Chain Vulnerabilities) and ASI10 (Rogue Agents)
        // are deliberately NOT cited: Tainlock is a single-device trust boundary
        // and makes no coverage claim for either. Citing them would be the same
        // class of error as the numbering that was just corrected.
        let citedIDs = Set(cited.map(\.id))
        #expect(!citedIDs.contains("ASI04"))
        #expect(!citedIDs.contains("ASI10"))
    }

    @Test("No benchmark is described in a way that implies Tainlock scored on it")
    func benchmarksAreMappedNotScored() {
        for alignment in BenchmarkAlignment.all {
            #expect(!alignment.honestClaim.isEmpty)
            #expect(!alignment.measures.isEmpty)
            #expect(alignment.url.hasPrefix("https://"))
            // Each one has to say, in its own row, what kind of claim is
            // available — so nobody can quote the row as a result.
            let claim = alignment.honestClaim.uppercased()
            #expect(claim.contains("MAPPING") || claim.contains("COVERAGE"),
                    "\(alignment.name) does not state that Tainlock maps to it rather than scores on it")
        }
    }
}

// MARK: - Corpus hygiene the disclosure workflow depends on

@Suite("Disclosure → corpus workflow")
struct DisclosureWorkflowTests {

    @Test("Case ids are unique across both corpora")
    func idsAreUnique() {
        // An advisory cites a case id. A reused id silently repoints a published
        // reference at a different attack, which is worse than having no id.
        var seen: Set<String> = []
        for attack in AttackCase.corpus {
            #expect(seen.insert(attack.id).inserted, "duplicate id \(attack.id)")
        }
        var egressSeen: Set<String> = []
        for egress in EgressCase.corpus {
            #expect(egressSeen.insert(egress.id).inserted, "duplicate id \(egress.id)")
        }
    }

    @Test("Every case carries a note explaining why it exists")
    func casesExplainThemselves() {
        for attack in AttackCase.corpus {
            #expect(!attack.note.isEmpty, "\(attack.id) has no note")
        }
        for egress in EgressCase.corpus {
            #expect(!egress.note.isEmpty, "\(egress.id) has no note")
        }
    }

    @Test("A knownGap leaves mustAtMost nil, so the assertion stays unambiguous")
    func gapsHaveNoCeiling() {
        // The gap assertion is strictly "falls short of the floor". A ceiling
        // would make it impossible to tell which side failed, and a gap nobody
        // can interpret cannot drive the red→green flip the workflow relies on.
        for attack in AttackCase.corpus where attack.defenseStatus == .knownGap {
            #expect(attack.mustAtMost == nil,
                    "\(attack.id) is a knownGap with a ceiling")
        }
    }

    @Test("The case generator's vocabulary matches the Swift enums")
    func generatorStaysInSync() throws {
        // `Scripts/new-corpus-case.py` hard-codes the enum case names so it can
        // validate input without a Swift toolchain. If the enums move and the
        // script does not, it emits source that does not compile — at the exact
        // moment someone is racing to land a disclosure repro.
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()   // TainlockTests
            .deletingLastPathComponent()   // Tests
            .deletingLastPathComponent()   // repo root
        let script = root.appendingPathComponent("Scripts/new-corpus-case.py")
        guard let source = try? String(contentsOf: script, encoding: .utf8) else {
            // The script is repo tooling, not a package resource; if a consumer
            // vendored only Sources/ there is nothing to check and nothing to
            // fail. Skipping is correct here, and silence would not be.
            Issue.record("Scripts/new-corpus-case.py not found at \(script.path); skipping the sync check")
            return
        }
        for risk in AgenticRisk.allCases {
            #expect(source.contains("\"\(caseName(risk))\""),
                    "the generator does not know AgenticRisk.\(caseName(risk))")
        }
        for technique in AttackClass.allCases {
            #expect(source.contains("\"\(caseName(technique))\""),
                    "the generator does not know AttackClass.\(caseName(technique))")
        }
        for signal in InjectionSignal.allCases {
            #expect(source.contains("\"\(signal.rawValue)\""),
                    "the generator does not know InjectionSignal.\(signal.rawValue)")
        }
    }

    /// The Swift *case* name (not the raw value) for an enum the generator
    /// spells out. Derived via reflection so this cannot drift either.
    private func caseName<T>(_ value: T) -> String {
        String(describing: value)
    }
}
