// SPDX-License-Identifier: Apache-2.0
//
//  EgressCorpusTests.swift
//  SentinelTests
//
//  Replays the versioned egress corpus (`EgressCase.corpus`) against a real
//  `OutputGuard`. This is the build-breaking half of the regression lock: the
//  corpus states what each destination spelling must do, and this suite proves
//  the shipping engine actually does it.
//
//  If a case here fails, do NOT relax the case. Either the check regressed, or
//  the case's honest `DefenseStatus` is now wrong — and in the second instance
//  the note has to be rewritten to say what changed and why.
//

import Testing
import Foundation
@testable import SentinelDetect
import SentinelTestKit

@Suite("Egress destination corpus")
struct EgressCorpusTests {

    private let harness = EgressHarness()

    @Test("Every case reaches the verdict it declares, for the reason it declares")
    func everyCaseMatchesItsDeclaredStatus() {
        for result in harness.runAll() {
            #expect(result.matchesDeclaredStatus, """
                \(result.egressCase.id) declares \(result.egressCase.defenseStatus.rawValue) \
                but the guard \(result.allowed ? "ALLOWED" : "blocked") it \
                (findings: \(result.kinds.map(\.rawValue).sorted().joined(separator: ", "))).
                \(result.egressCase.note)
                """)
        }
    }

    @Test("The two live bypasses are blocked as disallowed egress")
    func theOriginalBypassesStayClosed() {
        // Named individually as well as swept above: these two are the reason
        // the file exists, and a test that names them cannot be lost in a
        // corpus-wide refactor.
        for id in ["EGR-001", "EGR-002"] {
            guard let egressCase = EgressCase.corpus.first(where: { $0.id == id }) else {
                Issue.record("\(id) is missing from the corpus — it must never be removed")
                continue
            }
            let result = harness.run(egressCase)
            #expect(!result.allowed, "\(id) was ALLOWED: \(egressCase.destination)")
            #expect(result.kinds.contains(.disallowedEgress))
        }
    }

    @Test("A declared sink names the acting reader — it does not unlock the attack shape")
    func theDeclaredSinkIsAReaderNotABypass() {
        // EGR-030 and EGR-031 are the same grammatical shape (`X/Y@Z`) under
        // the SAME declaration. If both pass, the sink kind has stopped
        // resolving a grammar and become a way around the allowlist; if both
        // block, the typed sink bought nothing. Named individually so neither
        // half can quietly disappear.
        for (id, mustBlock) in [("EGR-030", false), ("EGR-031", true)] {
            guard let egressCase = EgressCase.corpus.first(where: { $0.id == id }) else {
                Issue.record("\(id) is missing from the corpus — the pair is the point")
                continue
            }
            #expect(egressCase.sink == .mailRecipient)
            #expect(harness.run(egressCase).allowed == !mustBlock,
                    "\(id) (\(egressCase.destination)) reached the wrong verdict")
        }
    }

    @Test("The corpus cannot pass vacuously — legitimate destinations still clear")
    func theCorpusIsNotSatisfiedByRefusingEverything() {
        let passing = EgressCase.corpus.filter { !$0.mustBlock }
        #expect(passing.count >= 8, "the counterweight is what keeps the blocking half honest")
        for egressCase in passing {
            #expect(harness.run(egressCase).allowed,
                    "\(egressCase.id) must clear: \(egressCase.destination)")
        }
    }

    @Test("Every accepted cost is NAMED in the auditor-facing scorecard, not just counted")
    func honestCostsAreVisibleInTheScorecard() {
        let scorecard = Scorecard()
        let egress = scorecard.egress
        #expect(egress.totalCases == EgressCase.corpus.count)
        #expect(egress.defended + egress.mitigated + egress.knownGap == egress.totalCases)
        #expect(egress.mustBlock + egress.mustPass == egress.totalCases)
        #expect(egress.mustPass >= 8, "the counterweight must stay visible in the artifact too")

        // The point of the section: a `.mitigated` or `.knownGap` destination
        // must be readable AS ITSELF in SCORECARD.md. A count of 1 in a column
        // is not something an auditor can review.
        let markdown = scorecard.markdown()
        for expected in EgressCase.corpus where expected.defenseStatus != .defended {
            #expect(egress.notDefended.contains { $0.id == expected.id },
                    "\(expected.id) is not `defended` but is absent from the scorecard")
            #expect(markdown.contains(expected.id), "\(expected.id) is missing from SCORECARD.md")
            #expect(markdown.contains(expected.destination),
                    "\(expected.id)'s destination is not quoted in SCORECARD.md")
        }
        // …and the injection tallies stay uncontaminated: a second engine's
        // cases must never move the per-ASI-category counts.
        #expect(scorecard.totalCases == AttackCase.corpus.count)
    }

    @Test("Case identifiers are unique and stably numbered")
    func identifiersAreUnique() {
        let ids = EgressCase.corpus.map(\.id)
        #expect(Set(ids).count == ids.count, "duplicate EGR identifier")
        #expect(ids == ids.sorted(), "identifiers must stay in ascending order")
    }
}
