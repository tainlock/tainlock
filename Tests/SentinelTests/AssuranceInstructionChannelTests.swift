// SPDX-License-Identifier: Apache-2.0
//
//  AssuranceInstructionChannelTests.swift
//  SentinelTests
//
//  SENT013/SENT014 — the instruction-channel misuse heuristics. Both are
//  warnings and both say "heuristic" in their message: they see the declared
//  profile, never the actual install or deactivation path.
//

import Testing
import Sentinel
import SentinelDetect

@Suite("Assurance — instruction channel (SENT013/SENT014)")
struct AssuranceInstructionChannelTests {

    @Test("SENT013: runtime-composed instructions with no declared provenance warns")
    func sent013Fires() {
        let p = IntentProfile(
            name: "Composer", declaredCapabilities: [.externalSideEffect],
            inputTrust: [.userProvided], hasActivePolicy: true, performsNetworkIO: false,
            installsRuntimeComposedInstructions: true)
        let findings = Assurance.audit([p])
        let hit = findings.first { $0.code == "SENT013" }
        #expect(hit?.severity == .warning)
        #expect(hit?.message.contains("Heuristic") == true)
    }

    @Test("SENT013: quiet when provenance is declared, and for static-only instruction use")
    func sent013Quiet() {
        let declared = IntentProfile(
            name: "Composer", declaredCapabilities: [.externalSideEffect],
            inputTrust: [.userProvided], hasActivePolicy: true, performsNetworkIO: false,
            installsRuntimeComposedInstructions: true,
            declaresInstructionProvenance: true)
        let staticOnly = IntentProfile(
            name: "Fixed", declaredCapabilities: [.externalSideEffect],
            inputTrust: [.userProvided], hasActivePolicy: true, performsNetworkIO: false)
        #expect(!Assurance.audit([declared, staticOnly]).contains { $0.code == "SENT013" })
    }

    @Test("SENT014: deactivation in use with no security-relevant set warns")
    func sent014Fires() {
        let p = IntentProfile(
            name: "Switcher", declaredCapabilities: [.externalSideEffect],
            inputTrust: [.userProvided], hasActivePolicy: true, performsNetworkIO: false,
            usesInstructionDeactivation: true)
        let findings = Assurance.audit([p])
        let hit = findings.first { $0.code == "SENT014" }
        #expect(hit?.severity == .warning)
        #expect(hit?.message.contains("Heuristic") == true)
    }

    @Test("SENT014: quiet once a set is marked security-relevant, and when nothing deactivates")
    func sent014Quiet() {
        let marked = IntentProfile(
            name: "Switcher", declaredCapabilities: [.externalSideEffect],
            inputTrust: [.userProvided], hasActivePolicy: true, performsNetworkIO: false,
            usesInstructionDeactivation: true,
            marksAnyInstructionSetSecurityRelevant: true)
        let noDeactivation = IntentProfile(
            name: "Stable", declaredCapabilities: [.externalSideEffect],
            inputTrust: [.userProvided], hasActivePolicy: true, performsNetworkIO: false)
        #expect(!Assurance.audit([marked, noDeactivation]).contains { $0.code == "SENT014" })
    }
}
