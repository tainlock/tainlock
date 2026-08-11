// SPDX-License-Identifier: Apache-2.0
//
//  PlatformAssumptionTests.swift
//  SentinelTests
//
//  PLATFORM_ASSUMPTIONS.md's enforcement arm: every place the code touches a
//  platform behavior that is not fully backed by Apple reference
//  documentation, these tests prove the failure path is correct under a
//  GENERIC failure — an arbitrary/unknown error value the code has never
//  heard of — not just under the specific error the folklore predicts.
//  If Apple ships an OS where the exact error code differs, nothing here may
//  change behavior: the reductions are total, never error-code-matched.
//
//  The LocalAuthentication half of this contract lives in
//  SentinelFMTests/DeviceAuthenticatorTests (the authenticator's total
//  reduction to `false`); the signer half in SignerFailoverTests (failover on
//  an arbitrary error type). This file covers the core gate and the audit
//  ladder.
//

import Testing
import Foundation
import Darwin
@testable import Sentinel
@testable import SentinelDetect

// MARK: - Checkpoint presentation: a wrong `.available` still cannot mint consent

/// The assumption under test (INFERRED, not documented): a confirmation or
/// authentication prompt that cannot actually present — backgrounded app,
/// extension process — fails rather than silently succeeding. Sentinel does
/// NOT depend on which error the platform produces: the host contract reduces
/// every non-`true` outcome to a refusal. These tests pin that reduction for
/// a host that WRONGLY reports `.available` and then fails generically.
@Suite("Platform assumptions — presentation failure under a wrong `.available` flag")
struct WrongAvailabilityPresentationTests {

    /// A host that claims a checkpoint can present, then fails to present in
    /// an unspecified way (the closest a fake can get to "the platform
    /// refused for a reason this code has never heard of").
    private struct LyingAvailabilityHost: SentinelHost {
        var isDeviceLocked: Bool { false }
        var checkpointAvailability: CheckpointAvailability { .available }
        // Whatever went wrong — API threw internally, UI never appeared,
        // request timed out — the host contract forces it into `false`.
        func requestConfirmation(summary: String) async -> Bool { false }
        func authenticate(reason: String) async -> Bool { false }
    }

    @Test("Confirm: presentation failing generically denies — never assumed consent, body never runs")
    func confirmPresentationFailureDenies() async throws {
        let audit = AuditLog()
        let gate = Sentinel(
            policy: Policy { Rule.confirmExternalEffects() },
            host: LyingAvailabilityHost(),
            audit: audit)
        var bodyRan = false
        await #expect(throws: SentinelError.userDeclined) {
            try await gate.guardAction(
                intent: "SendReport", capabilities: [.externalSideEffect],
                inputs: [.userProvided], summary: "Send the report") { bodyRan = true }
        }
        #expect(!bodyRan)
        let entry = try #require(await audit.recent().last)
        #expect(entry.outcome == .blockedByUser)
    }

    @Test("Authenticate: presentation failing generically denies — never assumed consent, body never runs")
    func authPresentationFailureDenies() async throws {
        let audit = AuditLog()
        let gate = Sentinel(
            policy: Policy { Rule.authenticateHighStakes() },
            host: LyingAvailabilityHost(),
            audit: audit)
        var bodyRan = false
        await #expect(throws: SentinelError.authenticationFailed) {
            try await gate.guardAction(
                intent: "PayInvoice", capabilities: [.financialTransaction],
                inputs: [.trusted], summary: "Pay invoice #42") { bodyRan = true }
        }
        #expect(!bodyRan)
        let entry = try #require(await audit.recent().last)
        #expect(entry.outcome == .failed)
    }
}

// MARK: - Audit ladder: an errno nobody has ever seen changes nothing

/// The assumption under test (INFERRED evidence-coloring): EPERM is "the
/// signature of a Data-Protection-blocked file". The classifier may color
/// evidence with that folklore, but ladder BEHAVIOR must be identical for an
/// errno that matches no known case — including one that does not exist.
@Suite("Platform assumptions — the durability ladder under an unknown errno")
struct UnknownErrnoLadderTests {

    @Test("Classifier: unknown and absent errnos both resolve to .persistent — the stricter evidence class")
    func unknownErrnoClassifiesPersistent() {
        #expect(AuditWriteFailureClassifier.classify(errnoValue: 4242) == .persistent)
        #expect(AuditWriteFailureClassifier.classify(errnoValue: -1) == .persistent)
        #expect(AuditWriteFailureClassifier.classify(errnoValue: nil) == .persistent)
    }

    @Test("A primary outage with a never-seen errno degrades exactly like a documented one: appends continue, marked, chain verifies")
    func unknownErrnoDegradesIdentically() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-platform-assumption-tests", isDirectory: true)
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let log = try SecureAuditLog(persistingTo: dir)
        try await log.append(sampleAuditEntry("before-outage"))
        // 4242 matches no errno this code (or Darwin) defines.
        await log.failPrimaryAppendsForTesting(count: 2, errnoValue: 4242)
        try await log.append(sampleAuditEntry("during-outage"))

        guard case .degraded(let degradation) = await log.durabilityStatus() else {
            Issue.record("expected degraded status under an unknown errno")
            return
        }
        // Colored with the stricter class, behavior unchanged: the entry
        // reserved, the episode announced, the chain still one piece.
        #expect(degradation.failureClass == .persistent)
        #expect(degradation.reservedEntries == 2) // start event + 1 entry
        #expect(degradation.unreservedEntries == 0)
        let chain = await log.snapshot()
        #expect(chain.map(\.payload.intentName) == [
            "before-outage", "sentinel.audit.durability-degradation", "during-outage",
        ])
        #expect(await log.verify() == .valid(entries: 3))
    }
}

// MARK: - F_FULLFSYNC: an unknown failure fails the sync, never downgrades it

/// The assumption under test (PARTIALLY DOCUMENTED): filesystems that cannot
/// honor `F_FULLFSYNC` reject it with a specific small errno set, and only
/// those may fall back to `fsync`. The defensive direction: any OTHER
/// failure must fail the sync loudly — a future OS returning a different
/// errno must never silently downgrade durability to drive-cache strength.
@Suite("Platform assumptions — synchronize() under an unrecognized fcntl failure")
struct SynchronizeUnknownFailureTests {

    @Test("An fcntl failure outside the documented not-supported set throws — no silent fsync downgrade")
    func unknownFcntlFailureThrows() {
        // A closed fd makes fcntl fail with EBADF — an errno deliberately NOT
        // in the fallback set. If synchronize ever treated "some failure"
        // as "fall back to fsync", this would return instead of throwing
        // (and fsync(-1) failing would surface as the WRONG call's error).
        #expect(throws: SyscallError.self) {
            try AuditChainStore.synchronize(-1)
        }
        do {
            try AuditChainStore.synchronize(-1)
            Issue.record("synchronize accepted an invalid fd")
        } catch let error as SyscallError {
            #expect(error.call == "F_FULLFSYNC")
        } catch {
            Issue.record("unexpected error type: \(error)")
        }
    }
}
