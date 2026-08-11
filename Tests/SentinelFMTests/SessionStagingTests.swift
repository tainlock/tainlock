// SPDX-License-Identifier: Apache-2.0
//
//  SessionStagingTests.swift
//  SentinelFMTests
//
//  Adversarial proof of the staged-session taint invariants. A "stage" is a
//  follow-on model session that inherits a prior session's context (in the
//  shipping SDK: a new `LanguageModelSession(transcript:)` built from the old
//  one's transcript — verified against the iOS 26.5 swiftinterface; no
//  profile/stage lifecycle API exists there, so inheritance is an EXPLICIT
//  call, and these tests are the proof of what that call guarantees).
//
//  Invariants under test:
//    S1  a stage created by inheritance starts at exactly the parent's
//        exposure at snapshot time — taint NEVER resets on a stage transition;
//    S2  the parent's canonicalization AND injection signal sets are carried
//        into the child (evidence survives the transition);
//    S3  inheritance is transitive — a grandchild is floored at the worst
//        exposure any ancestor recorded;
//    S4  a lethal-trifecta action driven by a later stage's exposure is denied
//        exactly as it would have been in the stage that saw the untrusted
//        input (the transition launders nothing);
//    S5  the riskiest case — a parent explicitly floored `.trusted` that was
//        later exposed — still transfers its raised exposure, and the
//        inheritance is visible in the child's exposure log.
//

import Foundation
import Sentinel
import Testing

@testable import SentinelFM

@Suite("Session staging — taint inheritance")
struct SessionStagingTests {
    @Test("S1/S2: a stage inherits the parent's exposure, both signal classes, and never resets")
    func stageInheritsExposureAndSignals() async throws {
        let parent = ModelSessionTaint(label: "triage", floor: .trusted)
        // The parent reads a hostile mail body carrying both signal classes.
        await parent.expose(
            to: .untrusted,
            origin: "mail body",
            signals: [.strippedZeroWidth],
            injectionSignals: [.policyPuppetry]
        )

        let child = await ModelSessionTaint.stage(inheriting: parent, label: "drafting")
        let snapshot = await child.snapshot()

        #expect(snapshot.exposure == .untrusted)
        #expect(snapshot.signals.contains(.strippedZeroWidth))
        #expect(snapshot.injectionSignals.contains(.policyPuppetry))
    }

    @Test("S3: inheritance is transitive across a three-stage chain")
    func grandchildInheritsWorstOfChain() async throws {
        let first = ModelSessionTaint(label: "stage-1", floor: .trusted)
        await first.expose(to: .untrusted, origin: "web page")

        let second = await ModelSessionTaint.stage(inheriting: first, label: "stage-2")
        // Stage 2 sees only benign input; the ratchet must not decay.
        await second.expose(to: .trusted, origin: "app template")

        let third = await ModelSessionTaint.stage(inheriting: second, label: "stage-3")
        #expect(await third.exposure == .untrusted)
    }

    @Test("S4: a trifecta sink in a later stage is denied on inherited taint")
    func trifectaSinkGatesOnInheritedTaint() async throws {
        let first = ModelSessionTaint(label: "reader", floor: .trusted)
        await first.expose(to: .untrusted, origin: "calendar invite")
        let second = await ModelSessionTaint.stage(inheriting: first, label: "actor")

        let host = RecordingHost(confirmAnswer: true, authAnswer: true)
        let sentinel = Sentinel(policy: .strictDefault, host: host, audit: AuditLog())
        let spy = ExecutionSpy()

        await #expect(throws: SentinelError.self) {
            try await sentinel.guardAction(
                intent: "sendMail",
                capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
                inputs: [await second.exposure],
                summary: "send a mail from stage 2"
            ) {
                await spy.run()
            }
        }
        #expect(await spy.runs == 0)
    }

    @Test("S5: a .trusted-floored parent raised later still transfers, and the child log names the transition")
    func trustedFlooredParentStillTransfers() async throws {
        let parent = ModelSessionTaint(label: "curated", floor: .trusted)
        await parent.expose(to: .userProvided, origin: "typed note")

        let child = await ModelSessionTaint.stage(inheriting: parent, label: "follow-up")
        #expect(await child.exposure == .userProvided)
        let log = await child.exposureLog
        #expect(log.contains { $0.contains("curated") })
    }

    @Test("An un-exposed trusted parent yields a trusted child — inheritance adds nothing that was not recorded")
    func cleanParentYieldsCleanChild() async throws {
        let parent = ModelSessionTaint(label: "clean", floor: .trusted)
        let child = await ModelSessionTaint.stage(inheriting: parent, label: "next")
        #expect(await child.exposure == .trusted)
        // The child is a live session: later exposure raises it independently.
        await child.expose(to: .untrusted, origin: "tool result")
        #expect(await child.exposure == .untrusted)
        #expect(await parent.exposure == .trusted)
    }
}
