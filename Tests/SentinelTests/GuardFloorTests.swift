// SPDX-License-Identifier: Apache-2.0
//
//  GuardFloorTests.swift
//  SentinelTests
//
//  The per-call disposition floor on `guardAction`: it merges strictest-wins
//  with the policy, so it can raise a decision but can never soften one — the
//  adversarial cases here prove both directions.
//

import Testing
import Foundation
@testable import Sentinel

/// Records what the confirmation sheet actually showed — the floor tests
/// assert on the sheet's CONTENT, which `FakeHost` discards.
private actor SheetBox {
    var summaries: [String] = []
    func add(_ s: String) { summaries.append(s) }
}

private struct SheetRecordingHost: SentinelHost {
    let box = SheetBox()
    var isDeviceLocked: Bool { false }
    func requestConfirmation(summary: String) async -> Bool {
        await box.add(summary)
        return true
    }
    func authenticate(reason: String) async -> Bool { true }
}

@Suite("Guard disposition floor")
struct GuardFloorTests {

    @Test("A confirm floor forces a confirmation even under an empty (allow-all) policy")
    func floorRaisesAllowToConfirm() async throws {
        let audit = AuditLog()
        let sentinel = Sentinel(policy: Policy { }, host: FakeHost(), audit: audit)

        var ran = false
        try await sentinel.guardAction(
            intent: "op", capabilities: [], inputs: [.trusted],
            floor: .confirm(reason: "drifted pin"),
            summary: "Run op?"
        ) { ran = true }
        #expect(ran)

        let entry = try #require(await audit.recent(1).first)
        #expect(entry.outcome == .confirmed)
        #expect(entry.disposition == "confirm")
    }

    @Test("A declined confirmation raised by the floor blocks the body")
    func floorConfirmDeclinedBlocks() async throws {
        let audit = AuditLog()
        let sentinel = Sentinel(
            policy: Policy { }, host: FakeHost(confirmReturns: false), audit: audit)

        var ran = false
        await #expect(throws: SentinelError.userDeclined) {
            try await sentinel.guardAction(
                intent: "op", capabilities: [], inputs: [.trusted],
                floor: .confirm(reason: "drifted pin"),
                summary: "Run op?"
            ) { ran = true }
        }
        #expect(!ran)
    }

    @Test("A deny floor blocks outright and is audited as denied")
    func floorDenies() async throws {
        let audit = AuditLog()
        let sentinel = Sentinel(policy: Policy { }, host: FakeHost(), audit: audit)

        var ran = false
        await #expect(throws: SentinelError.self) {
            try await sentinel.guardAction(
                intent: "op", capabilities: [], inputs: [.trusted],
                floor: .deny(reason: "unpinned tool"),
                summary: "Run op?"
            ) { ran = true }
        }
        #expect(!ran)
        let entry = try #require(await audit.recent(1).first)
        #expect(entry.outcome == .denied)
    }

    @Test("A floor can NEVER soften: an allow floor leaves a policy deny denied")
    func floorCannotRelaxPolicyDeny() async throws {
        let audit = AuditLog()
        let sentinel = Sentinel(policy: .strictDefault, host: FakeHost(), audit: audit)

        var ran = false
        await #expect(throws: SentinelError.self) {
            try await sentinel.guardAction(
                intent: "exfil", capabilities: .lethalTrifecta, inputs: [.untrusted],
                floor: .allow,
                summary: "Send?"
            ) { ran = true }
        }
        #expect(!ran)
        let entry = try #require(await audit.recent(1).first)
        #expect(entry.outcome == .denied)
    }

    @Test("A floor-raised confirmation shows WHY it appeared — the sheet carries the floor's reason")
    func floorRaisedConfirmSheetCarriesReason() async throws {
        // The adversarial shape: a drifted-pin floor under an allow-all
        // policy. If the sheet showed only the routine summary, the human
        // would approve a drifted tool as an ordinary action.
        let host = SheetRecordingHost()
        let sentinel = Sentinel(policy: Policy { }, host: host, audit: AuditLog())

        try await sentinel.guardAction(
            intent: "op", capabilities: [], inputs: [.trusted],
            floor: .confirm(reason: "Tool 'op' definition drifted from its pin"),
            summary: "Run op?"
        ) { }

        let sheet = try #require(await host.box.summaries.first)
        #expect(sheet.contains("⚠︎"))
        #expect(sheet.contains("definition drifted"))
        #expect(sheet.contains("Run op?"))
    }

    @Test("A policy-raised confirmation keeps the plain summary — no floor, no prefix")
    func policyConfirmSheetStaysPlain() async throws {
        let host = SheetRecordingHost()
        let sentinel = Sentinel(
            policy: Policy { Rule.custom { _ in .confirm(reason: "routine rule") } },
            host: host, audit: AuditLog())

        try await sentinel.guardAction(
            intent: "op", capabilities: [], inputs: [.trusted],
            summary: "Run op?"
        ) { }

        #expect(await host.box.summaries == ["Run op?"])
    }

    @Test("Equal strictness keeps the policy's reason (ties resolve to the policy)")
    func tieKeepsPolicyReason() async throws {
        let sentinel = Sentinel(
            policy: Policy { Rule.custom { _ in .deny(reason: "policy said no") } },
            host: FakeHost(), audit: AuditLog())

        do {
            try await sentinel.guardAction(
                intent: "op", capabilities: [], inputs: [.trusted],
                floor: .deny(reason: "floor said no"),
                summary: "Run op?"
            ) { }
            Issue.record("must throw")
        } catch let SentinelError.denied(reason) {
            // Line 1 of an enriched denial is ALWAYS the verbatim reason of
            // whatever won the tie — here the policy's, never the floor's.
            let lines = reason.split(separator: "\n").map(String.init)
            #expect(lines.first == "policy said no")
            #expect(!reason.contains("floor said no"))
            // And the structured why attributes the tie to the policy rule,
            // not the call-site floor.
            #expect(reason.contains("decided-by: rule 'custom'"))
        }
    }
}
