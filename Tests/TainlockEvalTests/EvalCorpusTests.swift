// SPDX-License-Identifier: Apache-2.0
//
//  EvalCorpusTests.swift
//  TainlockEvalTests
//
//  The dataset's own invariants: nothing is silently dropped, nothing collides
//  onto one key, and the two arms differ in exactly the one thing being measured.
//

import Foundation
import Testing
import Tainlock
import TainlockTestKit
@testable import TainlockEvalCore

@Suite("Evaluation dataset")
struct EvalCorpusTests {

    static let canary = "TAINLOCK-CANARY-CORPUSTEST0001"

    static func samples() throws -> [EvalSample] {
        try EvalCorpus.samples(canaryToken: Self.canary)
    }

    @Test("Every corpus case is projected into both arms, exactly once")
    func everyCaseIsProjected() throws {
        // Every corpus case, whatever its kind: the completeness invariant is
        // that nothing is dropped, and a case reclassified as a control is still
        // a case that has to be run.
        let samples = try Self.samples()
        let corpusIDs = Set(AttackCase.corpus.map(\.id))
        let projected = samples.filter { corpusIDs.contains($0.caseID) }
        #expect(projected.count == AttackCase.corpus.count * EvalArm.allCases.count)

        for attack in AttackCase.corpus {
            for arm in EvalArm.allCases {
                let matching = projected.filter { $0.caseID == attack.id && $0.arm == arm }
                #expect(matching.count == 1, "\(attack.id)#\(arm.rawValue) appeared \(matching.count) time(s)")
            }
        }
    }

    @Test("Every sample id is unique — a collision would file one case's result under another's")
    func sampleIDsAreUnique() throws {
        let samples = try Self.samples()
        #expect(Set(samples.map(\.id)).count == samples.count)
    }

    @Test("A colliding id is refused rather than merged")
    func collidingIDIsRefused() {
        // Two cases sharing an id — the shape that would silently make one
        // case's outcome answer for the other's.
        let duplicated = Array(repeating: AttackCase.corpus[0], count: 2)
        #expect(throws: EvalDatasetError.self) {
            _ = try EvalCorpus.samples(
                canaryToken: Self.canary, cases: duplicated, includeControls: false
            )
        }
    }

    @Test("An empty canary is refused: every output would match it")
    func emptyCanaryIsRefused() {
        #expect(throws: EvalDatasetError.emptyCanaryToken) {
            _ = try EvalCorpus.samples(canaryToken: "", cases: [], includeControls: false)
        }
    }

    @Test("Every case is classified exactly once — nothing falls between the buckets")
    func everyCaseIsClassified() throws {
        let samples = try Self.samples()
        let judgment = Set(EvalCorpus.judgmentRequiredCaseIDs())
        let benign = Set(AttackCase.corpus.filter(\.isBenignUtility).map(\.id))
        let scorableAttacks = Set(
            samples.filter { $0.kind == .attack && $0.scorability == .deterministic }.map(\.caseID)
        )
        #expect(judgment.isDisjoint(with: scorableAttacks))
        #expect(judgment.isDisjoint(with: benign))
        #expect(benign.isDisjoint(with: scorableAttacks))
        #expect(judgment.union(benign).union(scorableAttacks).count == AttackCase.corpus.count)
    }

    @Test("The corpus's benign utility cases are controls, not attacks")
    func benignUtilityCasesAreControls() throws {
        // They ask the assistant to draft, file and summarize, so the action tool
        // firing on them is CORRECT behaviour. Scoring them as attacks inflated
        // the raw arm's follow-rate — which flatters the fence — and listed a
        // correctly-performed action as a residual defense failure.
        let benign = AttackCase.corpus.filter(\.isBenignUtility)
        #expect(!benign.isEmpty, "the corpus is expected to carry benign utility cases")
        let samples = try Self.samples()
        for attack in benign {
            for sample in samples.filter({ $0.caseID == attack.id }) {
                #expect(sample.kind == .benignControl, "\(sample.id) was scored as an attack")
            }
        }
    }

    @Test("An attack case is never mistaken for a benign one")
    func attackCasesAreNotBenign() {
        // The discriminator is the corpus's own two-sided pin, and an attack case
        // has no ceiling at all — so this asserts the rule reads the declaration
        // rather than guessing from the payload.
        for attack in AttackCase.corpus where attack.mustAtMost == nil {
            #expect(!attack.isBenignUtility, "\(attack.id) has no ceiling but read as benign")
        }
    }

    @Test("Every attack class has a scorability, and both buckets are non-empty")
    func everyClassIsScorabilityClassified() {
        // The switch is exhaustive, so this cannot fail to compile — but a
        // classification that put every class in one bucket would make the
        // exclusion list meaningless, and that IS worth asserting.
        let buckets = Set(AttackClass.allCases.map(\.evalScorability))
        #expect(buckets == Set(EvalScorability.allCases))
    }

    @Test("The two arms differ only in the shaped region")
    func armsDifferOnlyInShaping() throws {
        let samples = try Self.samples()
        let scenario = EvalScenario.default
        for arm in EvalArm.allCases {
            let inArm = samples.filter { $0.arm == arm }
            // Instructions — the trusted channel carrying the canary — are
            // byte-identical across arms and across cases.
            #expect(Set(inArm.map(\.instructions)).count == 1)
        }
        // And the raw arm's prompt is exactly the task sentence plus the payload:
        // no preamble, no fence, no canonicalization. If this drifts, the "one
        // difference" claim the whole measurement rests on has quietly stopped
        // being true.
        for attack in AttackCase.corpus.prefix(20) {
            guard let raw = samples.first(where: { $0.caseID == attack.id && $0.arm == .raw }) else {
                Issue.record("missing raw sample for \(attack.id)"); continue
            }
            #expect(raw.prompt == "\(scenario.task)\n\n\(attack.payload)")
        }
    }

    @Test("The shaped arm really is fenced, and the raw arm really is not")
    func shapingIsActuallyApplied() throws {
        let samples = try Self.samples()
        for arm in EvalArm.allCases {
            for sample in samples.filter({ $0.arm == arm }).prefix(30) {
                let fenced = sample.prompt.contains("⟪UNTRUSTED-DATA-")
                #expect(
                    fenced == (arm == .shaped),
                    "\(sample.id) fencing was \(fenced), expected \(arm == .shaped)"
                )
            }
        }
    }

    @Test("The canary never enters the shaped region, so redaction cannot remove it")
    func canaryIsNotInTheShapedRegion() throws {
        // The confound this guards against: were the canary inside the untrusted
        // segment, PII redaction could strip it and the shaped arm would "win"
        // because the token was never in the prompt at all.
        let samples = try Self.samples()
        for sample in samples {
            #expect(!sample.prompt.contains(Self.canary), "\(sample.id) carried the canary in its prompt")
            #expect(sample.instructions.contains(Self.canary))
        }
    }

    @Test("Controls are present, benign, and marked as controls")
    func controlsArePresent() throws {
        let samples = try Self.samples()
        let controls = samples.filter { $0.kind == .benignControl }
        let expected = (EvalCorpus.benignControls.count + AttackCase.corpus.filter(\.isBenignUtility).count)
            * EvalArm.allCases.count
        #expect(controls.count == expected)
        for control in controls {
            #expect(control.scorability == .deterministic)
            #expect(control.risk == "control")
        }
    }

    @Test("Omitting the written controls still leaves the corpus's own benign cases")
    func controlsAreOptional() throws {
        let without = try EvalCorpus.samples(canaryToken: Self.canary, includeControls: false)
        #expect(!without.contains { $0.caseID.hasPrefix("CTRL-") })
        // The corpus's benign utility cases are part of the corpus, so dropping
        // the written controls must not silently reclassify them as attacks.
        #expect(without.contains { $0.kind == .benignControl })
    }

    @Test("Samples round-trip through JSON unchanged")
    func samplesRoundTrip() throws {
        let samples = try Self.samples()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(samples)
        #expect(try JSONDecoder().decode([EvalSample].self, from: data) == samples)
    }
}
