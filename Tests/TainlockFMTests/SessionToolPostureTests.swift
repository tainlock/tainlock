// SPDX-License-Identifier: Apache-2.0
//
//  SessionToolPostureTests.swift
//  TainlockFMTests
//
//  The coarse tool-calling kill-switch for iOS 27's
//  `GenerationOptions.ToolCallingMode`. The mode is a per-REQUEST posture
//  with exactly three values (allowed / required / disallowed — verified
//  against the 27.2 swiftinterface, machine-checked by
//  `fm-tool-calling-mode-exactly-three-modes`), NOT a per-call decision;
//  the per-call gate Tainlock implements remains `GuardedTool`. These tests pin the
//  posture rule's shape:
//
//    T1  the verdict vocabulary has exactly two members — `.required`
//        (which would FORCE the model to call a tool) is unrepresentable
//        by construction, so no configuration or code path can emit it;
//    T2  the derivation is a pure function: disallow on any ESCALATING
//        injection marker unconditionally, and on session exposure at or
//        past the configured threshold when one is set;
//    T3  tighten-only: NO configuration makes a session carrying an
//        escalating marker `.allowed` — the marker rule is not a knob;
//    T4  a non-escalating marker alone does not trip the kill-switch
//        (the counterweight: the posture must not be vacuously strict,
//        or hosts would stop consulting it).
//

import Tainlock
import Testing

@testable import TainlockFM

@Suite("SessionToolPosture — the ToolCallingMode kill-switch rule")
struct SessionToolPostureTests {
    @Test("T1: exactly two verdicts — .required is unrepresentable")
    func verdictVocabularyIsClosed() {
        #expect(SessionToolPosture.Verdict.allCases.count == 2)
        #expect(SessionToolPosture.Verdict.allCases.contains(.allowed))
        #expect(SessionToolPosture.Verdict.allCases.contains(.disallowed))
    }

    @Test("T2: escalating markers disallow unconditionally")
    func escalatingMarkersDisallow() {
        let posture = SessionToolPosture()
        for marker in InjectionSignal.escalating {
            #expect(
                posture.verdict(exposure: .trusted, injectionSignals: [marker]) == .disallowed,
                "\(marker) is escalating and must trip the kill-switch")
        }
    }

    @Test("T2: the exposure threshold is honored exactly")
    func exposureThresholdExact() {
        let posture = SessionToolPosture(disallowWhenExposureAtLeast: .untrusted)
        #expect(posture.verdict(exposure: .trusted, injectionSignals: []) == .allowed)
        #expect(posture.verdict(exposure: .userProvided, injectionSignals: []) == .allowed)
        #expect(posture.verdict(exposure: .untrusted, injectionSignals: []) == .disallowed)

        let stricter = SessionToolPosture(disallowWhenExposureAtLeast: .userProvided)
        #expect(stricter.verdict(exposure: .userProvided, injectionSignals: []) == .disallowed)
        #expect(stricter.verdict(exposure: .untrusted, injectionSignals: []) == .disallowed)
    }

    @Test("T2: no threshold set means exposure alone never disallows")
    func noThresholdMeansExposureAloneNeverDisallows() {
        let posture = SessionToolPosture()
        for exposure in [TrustLevel.trusted, .userProvided, .untrusted] {
            #expect(posture.verdict(exposure: exposure, injectionSignals: []) == .allowed)
        }
    }

    @Test("T3: no configuration allows a session with an escalating marker")
    func markerRuleIsNotAKnob() {
        let configurations: [SessionToolPosture] = [
            SessionToolPosture(),
            SessionToolPosture(disallowWhenExposureAtLeast: .trusted),
            SessionToolPosture(disallowWhenExposureAtLeast: .userProvided),
            SessionToolPosture(disallowWhenExposureAtLeast: .untrusted),
        ]
        for posture in configurations {
            for exposure in [TrustLevel.trusted, .userProvided, .untrusted] {
                for marker in InjectionSignal.escalating {
                    #expect(
                        posture.verdict(
                            exposure: exposure,
                            injectionSignals: [marker]) == .disallowed,
                        "\(marker) must disallow under every configuration")
                }
            }
        }
    }

    @Test("T4: a non-escalating marker alone does not trip the kill-switch")
    func nonEscalatingMarkerAloneAllows() {
        let posture = SessionToolPosture()
        let nonEscalating = Set(InjectionSignal.allCases).subtracting(InjectionSignal.escalating)
        for marker in nonEscalating {
            #expect(
                posture.verdict(exposure: .trusted, injectionSignals: [marker]) == .allowed,
                "\(marker) is not escalating; the kill-switch must not be vacuous")
        }
    }

    @Test("T2: live-session convenience reads the same state the pure rule reads")
    func sessionConvenienceMatchesPureRule() async {
        let posture = SessionToolPosture()
        let session = ModelSessionTaint(label: "posture", floor: .trusted)
        #expect(await posture.verdict(for: session) == .allowed)

        await session.expose(
            to: .untrusted, origin: "hostile tool result",
            injectionSignals: [.policyPuppetry])
        #expect(await posture.verdict(for: session) == .disallowed)
    }
}
