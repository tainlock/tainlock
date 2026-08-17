// SPDX-License-Identifier: Apache-2.0
//
//  AssuranceCompactionTests.swift
//  TainlockTests
//
//  TLK017 — the compaction carry-forward heuristic. A warning that says
//  "heuristic" in its message: it sees the declared profile, never the actual
//  compaction path. It exists because compaction laundering is invisible at
//  the gate when the host rebuilds a session from a compacted transcript
//  with a fresh taint — the one escape hatch from the session-scoped ratchet.
//

import Testing
import Tainlock
import TainlockDetect

@Suite("Assurance — compaction carry-forward (TLK017)")
struct AssuranceCompactionTests {

    @Test("TLK017: compacted history with no declared carry-forward warns")
    func sent017Fires() {
        let p = IntentProfile(
            name: "Compactor", declaredCapabilities: [.externalSideEffect],
            inputTrust: [.untrusted, .userProvided],
            hasActivePolicy: true, performsNetworkIO: false,
            compactsSessionHistory: true)
        let findings = Assurance.audit([p])
        let hit = findings.first { $0.code == "TLK017" }
        #expect(hit?.severity == .warning)
        #expect(hit?.message.contains("Heuristic") == true)
        // The message must point at the carry-forward APIs, not just complain.
        #expect(hit?.message.contains("recordCompaction") == true)
        #expect(hit?.message.contains("ingestSummary") == true)
        #expect(hit?.message.contains("stage(inheriting:)") == true)
    }

    @Test("TLK017: quiet when carry-forward is declared, and when nothing compacts")
    func sent017Quiet() {
        let carried = IntentProfile(
            name: "Compactor", declaredCapabilities: [.externalSideEffect],
            inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: false,
            compactsSessionHistory: true,
            carriesTaintAcrossCompaction: true)
        let noCompaction = IntentProfile(
            name: "Plain", declaredCapabilities: [.externalSideEffect],
            inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: false)
        #expect(!Assurance.audit([carried, noCompaction]).contains { $0.code == "TLK017" })
    }

    @Test("TLK017: carry-forward declared WITHOUT compaction is not a finding — the flag is not a trap")
    func sent017CarryWithoutCompactionIsQuiet() {
        let p = IntentProfile(
            name: "Cautious", declaredCapabilities: [.externalSideEffect],
            inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: false,
            carriesTaintAcrossCompaction: true)
        #expect(!Assurance.audit([p]).contains { $0.code == "TLK017" })
    }
}
