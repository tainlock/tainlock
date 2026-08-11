// SPDX-License-Identifier: Apache-2.0
//
//  ToolCallAttributionTests.swift
//  SentinelFMTests
//
//  Cross-agent action attribution through the tool-call gate: when a request
//  names the external party that set it in motion, every audit record of the
//  decision — refusals included — carries the `initiated-by:` note, so
//  forensics can reconstruct multi-agent flows. Attribution is metadata only:
//  the verdict never reads it, and trust stays with `initiatorTrust`.
//

import Testing
import Foundation
import Sentinel
@testable import SentinelFM

@Suite("Cross-agent attribution")
struct ToolCallAttributionTests {

    private let agent = SourceIdentity(kind: .externalAgent, identifier: "planner.assistant")

    @Test("An admitted call's audit record names the initiating agent")
    func initiatorRecordedOnAdmission() async throws {
        let audit = AuditLog()
        let gate = ToolCallGate(
            sentinel: Sentinel(host: RecordingHost(), audit: audit),
            capabilities: ["echo": []])

        let request = ToolCallRequest(toolName: "echo", initiatedBy: agent)
        try await gate.run(request) { }

        let entry = try #require(await audit.recent(1).first)
        #expect(entry.provenance.contains(agent.initiatorNote))
    }

    @Test("An undeclared-tool refusal still records who initiated it")
    func initiatorRecordedOnRefusal() async throws {
        let audit = AuditLog()
        let gate = ToolCallGate(
            sentinel: Sentinel(host: RecordingHost(), audit: audit),
            capabilities: [:])

        let request = ToolCallRequest(toolName: "mystery", initiatedBy: agent)
        await #expect(throws: SentinelError.self) {
            try await gate.run(request) { }
        }

        let entry = try #require(await audit.recent(1).first)
        #expect(entry.outcome == .denied)
        #expect(entry.provenance.contains(agent.initiatorNote))
    }

    @Test("Attribution never softens the verdict: an initiator label does not change initiatorTrust's fail-closed default")
    func attributionDoesNotAffectTrust() {
        let request = ToolCallRequest(toolName: "echo", initiatedBy: agent)
        #expect(request.initiatorTrust == .untrusted)
    }
}
