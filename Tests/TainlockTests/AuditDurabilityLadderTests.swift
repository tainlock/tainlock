// SPDX-License-Identifier: Apache-2.0
//
//  AuditDurabilityLadderTests.swift
//  TainlockTests
//
//  The durability DEGRADATION LADDER, proven the adversarial way: a primary
//  store outage (Data-Protection-locked file, disk full) must degrade to the
//  pre-allocated emergency reserve with actions continuing and a loud event —
//  and fail closed ONLY at the last rung (reserve exhausted/unwritable).
//  Recovery must flush the reserve in order, preserve chain continuity, and
//  record the episode as first-class evidence. The outages are simulated
//  through the store's forced-failure test seam because a real disk-full or
//  pre-first-unlock Data Protection block cannot be produced deterministically
//  in a unit test; the errnos used (EPERM, ENOSPC) are exactly the ones those
//  outages surface.
//

import Testing
import Foundation
import Darwin
import CryptoKit
@testable import Tainlock
@testable import TainlockDetect

// MARK: - Fixtures

private func freshDirectory() -> URL {
    FileManager.default.temporaryDirectory
        .appendingPathComponent("tainlock-durability-ladder-tests", isDirectory: true)
        .appendingPathComponent(UUID().uuidString, isDirectory: true)
}

private func reserveFile(in directory: URL) -> URL {
    directory.appendingPathComponent(EmergencyAuditReserve.fileName)
}

private struct PermissiveHost: TainlockHost {
    var isDeviceLocked: Bool { false }
    func requestConfirmation(summary: String) async -> Bool { true }
    func authenticate(reason: String) async -> Bool { true }
}

/// Collects durability events across the actor boundary.
private final class EventBox: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [AuditDurabilityEvent] = []
    func record(_ event: AuditDurabilityEvent) {
        lock.lock(); defer { lock.unlock() }
        events.append(event)
    }
    var all: [AuditDurabilityEvent] {
        lock.lock(); defer { lock.unlock() }
        return events
    }
}

// MARK: - Tier 2: degradation keeps actions flowing

@Suite("Durability ladder — Tier 2: the emergency reserve absorbs primary outages")
struct DurabilityLadderTier2Tests {

    @Test("The reserve region is created and pre-allocated at construction, before any outage")
    func reserveExistsAtStartup() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        _ = try SecureAuditLog(persistingTo: dir)
        #expect(FileManager.default.fileExists(atPath: reserveFile(in: dir).path))
    }

    @Test("A Data-Protection-locked primary (EPERM) degrades: appends continue via the reserve, marked and announced")
    func lockedFileDegradesTransient() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let events = EventBox()
        let log = try SecureAuditLog(persistingTo: dir)
        await log.configure(onDurabilityEvent: { events.record($0) })
        try await log.append(sampleAuditEntry("before-outage"))

        await log.failPrimaryAppendsForTesting(count: 2, errnoValue: EPERM)
        // Appends do NOT throw: the ladder absorbs the outage.
        try await log.append(sampleAuditEntry("during-outage-1"))
        try await log.append(sampleAuditEntry("during-outage-2"))

        // The transition was loud…
        #expect(events.all.map(\.kind) == [.degradationBegan])
        // …the status names the outage and classifies EPERM as transient…
        guard case .degraded(let degradation) = await log.durabilityStatus() else {
            Issue.record("expected degraded status")
            return
        }
        #expect(degradation.failureClass == .transient)
        // (start event + 2 entries — during-outage-2's probe consumed the
        // second forced failure, so it reserved without its own probe failure)
        #expect(degradation.reservedEntries == 3)
        #expect(degradation.unreservedEntries == 0)

        // …the chain carries the episode-start record at the exact position
        // the degradation began, and every degraded entry is MARKED in its
        // own hash-covered provenance…
        let chain = await log.snapshot()
        #expect(chain.map(\.payload.intentName) == [
            "before-outage", "tainlock.audit.durability-degradation",
            "during-outage-1", "during-outage-2",
        ])
        #expect(chain[1].payload.outcome == .securityEvent)
        for degraded in chain[2...] {
            #expect(degraded.payload.provenance.contains {
                $0.hasPrefix("audit-durability: degraded")
            })
        }
        // …continuity was never broken: the chain verifies as one piece.
        #expect(await log.verify() == .valid(entries: 4))
        // The reserve region actually holds the degraded entries on disk.
        #expect(try Data(contentsOf: reserveFile(in: dir)).count > 0)
    }

    @Test("Disk-full (ENOSPC) degrades persistent-class and the PRE-ALLOCATED reserve still accepts entries")
    func diskFullReserveStillAccepts() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(persistingTo: dir)
        await log.failPrimaryAppendsForTesting(count: 100, errnoValue: ENOSPC)
        for i in 0..<5 { try await log.append(sampleAuditEntry("full-disk-\(i)")) }
        guard case .degraded(let degradation) = await log.durabilityStatus() else {
            Issue.record("expected degraded status")
            return
        }
        #expect(degradation.failureClass == .persistent)
        #expect(degradation.reservedEntries == 6) // start event + 5 entries
        #expect(degradation.triggerDetail.contains("errno \(ENOSPC)"))
        #expect(await log.verify() == .valid(entries: 6))
    }

    @Test("Gate end-to-end: a lethal-trifecta action CONTINUES during a primary outage — the DoS is repaired")
    func trifectaActionContinuesDegraded() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(persistingTo: dir)
        await log.failPrimaryAppendsForTesting(count: 100, errnoValue: ENOSPC)
        let audit = AuditLog()
        await audit.setDurableStore(log)
        let tainlock = Tainlock(policy: Policy(rules: []), host: PermissiveHost(), audit: audit)
        var bodyRan = false
        try await tainlock.guardAction(
            intent: "SummarizeAndSend",
            capabilities: .lethalTrifecta,
            inputs: [.trusted],
            summary: "summarize inbox and send"
        ) { bodyRan = true }
        #expect(bodyRan)
        // The admission record IS durably committed — to the reserve, marked.
        let chain = await log.snapshot()
        let admission = chain.last
        #expect(admission?.payload.intentName == "SummarizeAndSend")
        #expect(admission?.payload.outcome == .allowed)
        #expect(admission?.payload.provenance.contains {
            $0.hasPrefix("audit-durability: degraded")
        } == true)
    }
}

// MARK: - Tier 3: the last rung stays fail-closed

@Suite("Durability ladder — Tier 3: fail-closed only when the reserve is exhausted")
struct DurabilityLadderTier3Tests {

    @Test("Exhausting the entry cap throws the specific durabilityExhausted error, and the episode counts the refusals")
    func entryCapExhaustionIsSpecific() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(
            persistingTo: dir, reserve: AuditReservePolicy(maxEntries: 2, maxBytes: 512 << 10))
        await log.failPrimaryAppendsForTesting(count: 100, errnoValue: ENOSPC)
        // Slot 1: the episode-start record. Slot 2: this entry.
        try await log.append(sampleAuditEntry("fits"))
        // The reserve is now full — the next append is the LAST rung.
        do {
            try await log.append(sampleAuditEntry("does-not-fit"))
            Issue.record("expected durabilityExhausted")
        } catch AuditStoreError.durabilityExhausted(let reason) {
            // Specific and actionable, not generic: outage, duration anchor,
            // classification, reserve state, remediation.
            #expect(reason.contains("emergency audit reserve exhausted"))
            #expect(reason.contains("2/2 entries"))
            #expect(reason.contains("unwritable since"))
            #expect(reason.contains("classified persistent"))
            #expect(reason.contains("Remediation:"))
        }
        guard case .degraded(let degradation) = await log.durabilityStatus() else {
            Issue.record("expected degraded status")
            return
        }
        #expect(degradation.unreservedEntries == 1)
        // The chain never adopted the refused entry — nothing unverifiable.
        #expect(await log.verify() == .valid(entries: 2))
    }

    @Test("A byte cap too small for even the episode-start record is the last rung immediately — and the alert still fires")
    func byteCapExhaustionIsSpecific() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let events = EventBox()
        let log = try SecureAuditLog(
            persistingTo: dir, reserve: AuditReservePolicy(maxEntries: 100, maxBytes: 1))
        await log.configure(onDurabilityEvent: { events.record($0) })
        await log.failPrimaryAppendsForTesting(count: 100, errnoValue: ENOSPC)
        do {
            try await log.append(sampleAuditEntry("anything"))
            Issue.record("expected durabilityExhausted")
        } catch AuditStoreError.durabilityExhausted(let reason) {
            #expect(reason.contains("emergency audit reserve exhausted"))
        }
        // A reserve dead on arrival is exactly the case that most needs the
        // loud alert — it must not be skipped just because the start record
        // could not be reserved.
        #expect(events.all.map(\.kind) == [.degradationBegan])
    }

    @Test("Gate end-to-end: with the reserve exhausted, a trifecta action denies with the actionable reason — a non-trifecta action continues")
    func exhaustedReserveDeniesTrifectaOnly() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(
            persistingTo: dir, reserve: AuditReservePolicy(maxEntries: 2, maxBytes: 512 << 10))
        await log.failPrimaryAppendsForTesting(count: 100, errnoValue: ENOSPC)
        let audit = AuditLog()
        await audit.setDurableStore(log)
        let tainlock = Tainlock(policy: Policy(rules: []), host: PermissiveHost(), audit: audit)

        // Fills the reserve (episode-start record + this admission).
        try await tainlock.guardAction(
            intent: "FirstSend", capabilities: .lethalTrifecta, inputs: [.trusted],
            summary: "first send"
        ) { }

        var bodyRan = false
        do {
            try await tainlock.guardAction(
                intent: "SecondSend", capabilities: .lethalTrifecta, inputs: [.trusted],
                summary: "second send"
            ) { bodyRan = true }
            Issue.record("expected auditUnavailable")
        } catch TainlockError.auditUnavailable(let reason) {
            #expect(reason.contains("emergency audit reserve exhausted"))
            #expect(reason.contains("Remediation:"))
        }
        #expect(!bodyRan)

        // Below the trifecta line, availability still wins at the last rung.
        var nonTrifectaRan = false
        try await tainlock.guardAction(
            intent: "OpenNote", capabilities: [.mutatesLocalState], inputs: [.trusted],
            summary: "open the note"
        ) { nonTrifectaRan = true }
        #expect(nonTrifectaRan)
    }

    @Test("AuditReservePolicy.disabled restores the binary behavior: the FIRST primary failure already refuses")
    func disabledReserveIsBinary() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(persistingTo: dir, reserve: .disabled)
        await log.failPrimaryAppendsForTesting(count: 1, errnoValue: ENOSPC)
        do {
            try await log.append(sampleAuditEntry("refused"))
            Issue.record("expected a throw with the reserve disabled")
        } catch AuditStoreError.io(let detail) {
            #expect(detail.contains("errno \(ENOSPC)"))
        }
        #expect(!FileManager.default.fileExists(atPath: reserveFile(in: dir).path))
    }
}

// MARK: - Recovery: flush in order, continuity intact, episode recorded

@Suite("Durability ladder — recovery flushes in order and records the episode")
struct DurabilityLadderRecoveryTests {

    @Test("When the primary recovers, the reserve flushes in order, the episode is recorded, and the region is reclaimed")
    func recoveryFlushesInOrderAndRecordsEpisode() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let events = EventBox()
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            await log.configure(onDurabilityEvent: { events.record($0) })
            try await log.append(sampleAuditEntry("healthy"))
            // Outage window: the first append's commit plus one recovery
            // probe fail; the probe on the THIRD append succeeds.
            await log.failPrimaryAppendsForTesting(count: 2, errnoValue: EPERM)
            try await log.append(sampleAuditEntry("degraded-1"))
            try await log.append(sampleAuditEntry("degraded-2"))
            try await log.append(sampleAuditEntry("after-recovery"))

            #expect(await log.durabilityStatus() == .normal)
            #expect(events.all.map(\.kind) == [.degradationBegan, .degradationEnded])

            let chain = await log.snapshot()
            #expect(chain.map(\.payload.intentName) == [
                "healthy",
                "tainlock.audit.durability-degradation",   // began
                "degraded-1", "degraded-2",
                "tainlock.audit.durability-degradation",   // ended
                "after-recovery",
            ])
            // IN ORDER, with continuity: contiguous sequences, verifying chain.
            #expect(chain.map(\.sequence) == Array(UInt64(0)...5))
            #expect(await log.verify() == .valid(entries: 6))
            // The episode record is first-class evidence: start, end, count.
            let ended = chain[4].payload
            #expect(ended.outcome == .securityEvent)
            #expect(ended.provenance.contains {
                $0.contains("3 reserve-committed entries flushed in order")
            })
            #expect(ended.provenance.contains { $0.contains("episode began") })
            // The reserve region was reclaimed for the next outage.
            #expect(try Data(contentsOf: reserveFile(in: dir)).isEmpty)
        }
        // A restart re-verifies the WHOLE story from disk — the degradation
        // gap is visible and explainable, not a hole.
        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(reopened.recovery?.state == .clean)
        #expect(reopened.recovery?.recoveredEntries == 6)
        #expect(await reopened.verify() == .valid(entries: 6))
    }

    @Test("A rejected entry mid-flush STOPS the flush: nothing pending is discarded and the episode stays degraded (F-15)")
    func rejectedEntryStopsTheFlushWithoutDiscarding() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let events = EventBox()
        do {
        let log = try SecureAuditLog(persistingTo: dir)
        await log.configure(onDurabilityEvent: { events.record($0) })
        try await log.append(sampleAuditEntry("healthy"))

        // Three commits into the reserve. The outage budget covers the first
        // commit and the two recovery probes that follow it, so the reserve
        // holds the episode-start record plus three entries.
        await log.failPrimaryAppendsForTesting(count: 3, errnoValue: EPERM)
        for name in ["reserved-1", "reserved-2", "reserved-3"] {
            try await log.append(sampleAuditEntry(name))
        }
        guard case .degraded(let beforeFlush) = await log.durabilityStatus() else {
            Issue.record("expected a degraded status with a populated reserve")
            return
        }
        #expect(beforeFlush.reservedEntries == 4)   // start record + three entries

        // The primary is writable again but rejects the FIRST pending entry
        // on its own terms — the branch the flush loop exists for, and the
        // one no test could reach before `rejectAppendsForTesting`.
        await log.rejectPrimaryAppendsForTesting(count: 1)
        try await log.append(sampleAuditEntry("blocked-probe"))

        // THE REGRESSION. The old code dropped the rejected entry and
        // continued. Because `AuditChainStore.append` refuses unless
        // `entry.sequence == nextSequence`, and `nextSequence` advances only
        // on a SUCCESSFUL append, every following pending entry then failed
        // the same guard and was dropped too: the whole reserve drained into
        // nothing, the episode never closed, and `append` went on returning
        // success to the caller while writing nothing durable. So: the
        // episode must still be open, and the reserve must not have shrunk.
        guard case .degraded(let afterReject) = await log.durabilityStatus() else {
            Issue.record("expected to STAY degraded after a mid-flush rejection")
            return
        }
        #expect(afterReject.reservedEntries == beforeFlush.reservedEntries + 1)
        #expect(afterReject.unreservedEntries == 0)
        #expect(events.all.map(\.kind) == [.degradationBegan])

        // The rejection was transient, so the next probe drains the WHOLE
        // reserve in order and closes the episode. Every entry that was
        // pending when the flush stopped is still here — which is the point
        // of stopping rather than dropping.
        try await log.append(sampleAuditEntry("after-recovery"))
        #expect(await log.durabilityStatus() == .normal)
        #expect(events.all.map(\.kind) == [.degradationBegan, .degradationEnded])

        let chain = await log.snapshot()
        #expect(chain.map(\.payload.intentName) == [
            "healthy",
            "tainlock.audit.durability-degradation",   // began
            "reserved-1", "reserved-2", "reserved-3", "blocked-probe",
            "tainlock.audit.durability-degradation",   // ended
            "after-recovery",
        ])
        #expect(chain.map(\.sequence) == Array(UInt64(0)...7))
        #expect(await log.verify() == .valid(entries: 8))

        }
        // And it is all on DISK, not merely in the in-memory chain: the
        // snapshot above would look identical in the broken build right up
        // until a relaunch found the entries gone.
        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(reopened.recovery?.recoveredEntries == 8)
        #expect(await reopened.verify() == .valid(entries: 8))
    }

    @Test("A flush stopped by a rejection names itself in the Tier-3 reason, rather than a reserve that just stops draining")
    func blockedFlushIsVisibleInTheTierThreeReason() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(
            persistingTo: dir, reserve: AuditReservePolicy(maxEntries: 3, maxBytes: 512 << 10))
        try await log.append(sampleAuditEntry("healthy"))
        // Slots: the episode-start record plus two entries fills the reserve.
        await log.failPrimaryAppendsForTesting(count: 2, errnoValue: ENOSPC)
        try await log.append(sampleAuditEntry("reserved-1"))
        try await log.append(sampleAuditEntry("reserved-2"))

        // The primary is writable but rejects every pending entry, so the
        // flush stops on each probe and the reserve can only fill.
        await log.rejectPrimaryAppendsForTesting(count: 100)
        do {
            try await log.append(sampleAuditEntry("overflows"))
            Issue.record("expected durabilityExhausted once the reserve filled")
        } catch AuditStoreError.durabilityExhausted(let reason) {
            // The ladder ends where it was designed to end — loudly, with a
            // specific cause — instead of reporting success while writing
            // nothing. The reason names the mid-flush stop, so an operator
            // is not left inferring it from a reserve that will not drain.
            #expect(reason.contains("emergency audit reserve exhausted"))
            #expect(reason.contains("The last recovery probe stopped mid-flush"))
            #expect(reason.contains("nothing pending was discarded"))
            #expect(reason.contains("Remediation:"))
        }
        // Still degraded, still holding everything it was given.
        guard case .degraded(let degradation) = await log.durabilityStatus() else {
            Issue.record("expected degraded status")
            return
        }
        #expect(degradation.reservedEntries == 3)
        #expect(degradation.unreservedEntries == 1)
    }

    @Test("A crash mid-episode loses nothing the reserve held: relaunch adopts, flushes on first append, and records the episode as resumed")
    func crashMidEpisodeAdoptsAndFlushes() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            try await log.append(sampleAuditEntry("healthy"))
            // The outage outlives the process: every probe fails too.
            await log.failPrimaryAppendsForTesting(count: 1000, errnoValue: ENOSPC)
            try await log.append(sampleAuditEntry("degraded-1"))
            try await log.append(sampleAuditEntry("degraded-2"))
            guard case .degraded = await log.durabilityStatus() else {
                Issue.record("expected degraded status")
                return
            }
        }   // "crash": the process's in-memory state is gone; the reserve is not.

        let reopened = try SecureAuditLog(persistingTo: dir)
        // The adopted entries are already back in the chain before any flush…
        #expect(await reopened.count() == 4)
        #expect(await reopened.verify() == .valid(entries: 4))
        guard case .degraded(let resumed) = await reopened.durabilityStatus() else {
            Issue.record("expected the episode to resume after relaunch")
            return
        }
        #expect(resumed.reservedEntries == 3)
        #expect(resumed.triggerDetail.contains("resumed after relaunch"))

        // …and the first append probes the (now healthy) primary, flushes in
        // order, and closes the episode.
        try await reopened.append(sampleAuditEntry("post-crash"))
        #expect(await reopened.durabilityStatus() == .normal)
        let chain = await reopened.snapshot()
        #expect(chain.map(\.payload.intentName) == [
            "healthy",
            "tainlock.audit.durability-degradation",   // began (pre-crash)
            "degraded-1", "degraded-2",
            "tainlock.audit.durability-degradation",   // ended (post-crash)
            "post-crash",
        ])
        #expect(chain.map(\.sequence) == Array(UInt64(0)...5))
        #expect(chain[4].payload.provenance.contains { $0.contains("resumed after relaunch") })
        #expect(await reopened.verify() == .valid(entries: 6))
        #expect(try Data(contentsOf: reserveFile(in: dir)).isEmpty)
    }

    @Test("A crash between flush and reclamation deduplicates: already-flushed reserve entries are not re-adopted")
    func crashAfterFlushDeduplicates() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        var reserveBytes = Data()
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            await log.failPrimaryAppendsForTesting(count: 2, errnoValue: EPERM)
            try await log.append(sampleAuditEntry("degraded-1"))
            try await log.append(sampleAuditEntry("degraded-2"))
            // Capture the reserve as it stands mid-episode…
            reserveBytes = try Data(contentsOf: reserveFile(in: dir))
            // …let recovery flush and reclaim…
            try await log.append(sampleAuditEntry("after-recovery"))
            #expect(await log.durabilityStatus() == .normal)
        }
        // …then simulate the crash-between-flush-and-reset by restoring the
        // stale reserve content: everything in it is ALREADY in the primary.
        try reserveBytes.write(to: reserveFile(in: dir))

        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(await reopened.durabilityStatus() == .normal)
        #expect(reopened.recovery?.state == .clean)
        // No duplicate adoption: the chain is exactly the persisted one.
        #expect(await reopened.count() == 5)
        #expect(await reopened.verify() == .valid(entries: 5))
        // The stale content was reclaimed, not re-adopted.
        #expect(try Data(contentsOf: reserveFile(in: dir)).isEmpty)
    }
}

// MARK: - Hostile / foreign reserve content

@Suite("Durability ladder — the reserve is adopted fail-closed")
struct DurabilityLadderAdoptionTests {

    @Test("Garbage in the reserve region is quarantined, never adopted, and the log is unaffected")
    func garbageReserveQuarantined() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            try await log.append(sampleAuditEntry("real"))
        }
        try Data([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01]).write(to: reserveFile(in: dir))

        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(await reopened.durabilityStatus() == .normal)
        #expect(await reopened.count() == 1)
        // Quarantined to a sidecar — never silently destroyed.
        let sidecar = reserveFile(in: dir).appendingPathExtension("torn-0")
        #expect(try Data(contentsOf: sidecar) == Data([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01]))
        #expect(try Data(contentsOf: reserveFile(in: dir)).isEmpty)
    }

    @Test("A planted, well-framed reserve entry that does not extend the chain is quarantined whole")
    func foreignReserveEntryQuarantined() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            try await log.append(sampleAuditEntry("real-0"))
            try await log.append(sampleAuditEntry("real-1"))
        }
        // A validly-framed ChainedEntry claiming sequence 7 — a gap no honest
        // reserve can contain (the reserve only ever extends the head).
        let foreign = ChainedEntry(
            sequence: 7, timestamp: Date(timeIntervalSince1970: 1000),
            payload: sampleAuditEntry("planted"), prevHash: String(repeating: "a", count: 64),
            hash: String(repeating: "b", count: 64))
        let encoder = SecureAuditLog.makeEncoder()
        let payload = try encoder.encode(foreign)
        var record = Data()
        withUnsafeBytes(of: UInt32(payload.count).bigEndian) { record.append(contentsOf: $0) }
        record.append(payload)
        record.append(contentsOf: Data(SHA256.hash(data: payload)))
        try record.write(to: reserveFile(in: dir))

        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(await reopened.durabilityStatus() == .normal)
        #expect(await reopened.count() == 2)
        #expect(await reopened.verify() == .valid(entries: 2))
        // Quarantined whole (sidecar at offset 0), region reclaimed.
        let sidecar = reserveFile(in: dir).appendingPathExtension("torn-0")
        #expect(FileManager.default.fileExists(atPath: sidecar.path))
        #expect(try Data(contentsOf: reserveFile(in: dir)).isEmpty)
    }
}

// MARK: - Forged / hostile reserve extensions (the linkage check is not authentication,
// but it MUST reject anything mis-numbered or diverged — fail closed, no traps)

/// Build a self-consistent chained entry (hash computed over its own claimed
/// coordinates with the canonical encoder), as a reserve-writing adversary
/// trivially can — the chain has no key.
private func craftedEntry(
    _ payload: AuditEntry, sequence: UInt64, prev: String
) throws -> ChainedEntry {
    let ts = Date(timeIntervalSince1970: 1000)
    let payloadData = try SecureAuditLog.makeEncoder().encode(payload)
    let hash = ChainedEntry.computeHash(
        sequence: sequence, timestamp: ts, payloadData: payloadData, prevHash: prev)
    return ChainedEntry(
        sequence: sequence, timestamp: ts, payload: payload, prevHash: prev, hash: hash)
}

private func writeReserveRecords(_ entries: [ChainedEntry], to url: URL) throws {
    var data = Data()
    let encoder = SecureAuditLog.makeEncoder()
    for entry in entries {
        let payload = try encoder.encode(entry)
        withUnsafeBytes(of: UInt32(payload.count).bigEndian) { data.append(contentsOf: $0) }
        data.append(payload)
        data.append(contentsOf: Data(SHA256.hash(data: payload)))
    }
    try data.write(to: url)
}

@Suite("Durability ladder — hostile reserve extensions and episode lifecycle")
struct DurabilityLadderHardeningTests {

    @Test("A correctly-LINKED reserve extension with a non-contiguous (near-max) sequence is quarantined — no trap, no manufactured tamper")
    func linkedButMisnumberedExtensionQuarantined() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        var head = ""
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            try await log.append(sampleAuditEntry("real-0"))
            head = try await log.append(sampleAuditEntry("real-1")).hash
        }
        // The plant links perfectly (correct prevHash chain, self-consistent
        // hashes) — only the sequence numbering betrays it. Pre-fix, the
        // second entry's near-max sequence was adopted, flushed, and the
        // store's `sequence + 1` bookkeeping trapped the process; a merely
        // non-contiguous one bricked the NEXT launch as tamper.
        let first = try craftedEntry(sampleAuditEntry("planted-0"), sequence: 2, prev: head)
        let second = try craftedEntry(
            sampleAuditEntry("planted-1"), sequence: UInt64.max - 1, prev: first.hash)
        try writeReserveRecords([first, second], to: reserveFile(in: dir))

        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(await reopened.durabilityStatus() == .normal)
        #expect(await reopened.count() == 2)
        // The plant was quarantined whole, never adopted, never flushed…
        let sidecar = reserveFile(in: dir).appendingPathExtension("torn-0")
        #expect(FileManager.default.fileExists(atPath: sidecar.path))
        // …and the log keeps working: append + a THIRD clean open.
        try await reopened.append(sampleAuditEntry("after-plant"))
        // The quarantine is not merely a sidecar file nobody is told about:
        // the next append records it in the chain as a security event, so it
        // reaches the auditor (and the anchor) rather than dying on disk.
        let chain = await reopened.snapshot()
        #expect(chain.count == 4)
        #expect(chain[2].payload.intentName == "tainlock.audit.durability-reserve")
        #expect(chain[2].payload.outcome == .securityEvent)
        #expect(chain[2].payload.provenance.contains { $0.contains("set aside at launch") })
        #expect(await reopened.verify() == .valid(entries: 4))
    }

    @Test("Defense-in-depth: the store itself refuses a mis-numbered entry instead of trusting its sequence")
    func storeRefusesMisnumberedEntry() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(persistingTo: dir)
        let head = try await log.append(sampleAuditEntry("real")).hash
        // Reach past the log's `link` bookkeeping and hand the STORE an entry
        // claiming a wild sequence: it must refuse (entry-specific, no
        // degradation episode), never write it durably.
        let forged = try craftedEntry(
            sampleAuditEntry("forged"), sequence: UInt64.max - 1, prev: head)
        do {
            try await log.forcePrimaryStoreAppendForTesting(forged)
            Issue.record("expected the store to refuse the mis-numbered entry")
        } catch AuditStoreError.io(let detail) {
            #expect(detail.contains("does not continue the store"))
        }
        #expect(await log.durabilityStatus() == .normal)
        // Nothing durable was corrupted: a fresh open verifies one entry.
        try await log.append(sampleAuditEntry("still-fine"))
        #expect(await log.verify() == .valid(entries: 2))
    }

    @Test("A stale reserve mixing already-flushed copies with a genuine unflushed suffix dedupes the prefix and adopts the suffix")
    func mixedStaleAndFreshReserveAdoptsOnlyTheSuffix() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        var primary: [ChainedEntry] = []
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            for i in 0..<3 { primary.append(try await log.append(sampleAuditEntry("real-\(i)"))) }
        }
        // The crash-between-flush-and-reset shape, mid-file: the reserve still
        // holds a byte-exact copy of the last flushed entry PLUS two genuine
        // entries that never made it to the primary.
        let ext3 = try craftedEntry(sampleAuditEntry("unflushed-3"), sequence: 3, prev: primary[2].hash)
        let ext4 = try craftedEntry(sampleAuditEntry("unflushed-4"), sequence: 4, prev: ext3.hash)
        try writeReserveRecords([primary[2], ext3, ext4], to: reserveFile(in: dir))

        let reopened = try SecureAuditLog(persistingTo: dir)
        // Prefix deduped (2 not re-adopted), suffix adopted: 3 + 2.
        #expect(await reopened.count() == 5)
        #expect(await reopened.verify() == .valid(entries: 5))
        guard case .degraded(let resumed) = await reopened.durabilityStatus() else {
            Issue.record("expected a resumed episode for the unflushed suffix")
            return
        }
        #expect(resumed.reservedEntries == 2)
        // First append flushes the suffix and closes the episode.
        try await reopened.append(sampleAuditEntry("post"))
        #expect(await reopened.durabilityStatus() == .normal)
        #expect(await reopened.verify() == .valid(entries: 7))
        #expect(await reopened.snapshot().map(\.sequence) == Array(UInt64(0)...6))
    }

    @Test("A reserve copy that CONTRADICTS the primary's retained window is quarantined whole")
    func divergedWindowCopyQuarantined() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        var primary: [ChainedEntry] = []
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            for i in 0..<3 { primary.append(try await log.append(sampleAuditEntry("real-\(i)"))) }
        }
        // Same sequence coordinate as the primary's entry 2, different content
        // — this reserve does not belong to this chain's history.
        let impostor = try craftedEntry(
            sampleAuditEntry("impostor"), sequence: 2, prev: primary[1].hash)
        try writeReserveRecords([impostor], to: reserveFile(in: dir))

        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(await reopened.durabilityStatus() == .normal)
        #expect(await reopened.count() == 3)
        #expect(FileManager.default.fileExists(
            atPath: reserveFile(in: dir).appendingPathExtension("torn-0").path))
    }

    @Test("An oversized reserve FILE is moved aside unread, never loaded into memory")
    func oversizedReserveFileQuarantinedUnread() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            try await log.append(sampleAuditEntry("real"))
        }
        let policy = AuditReservePolicy(maxEntries: 8, maxBytes: 1 << 10)
        try Data(repeating: 0x41, count: (1 << 10) + 1).write(to: reserveFile(in: dir))
        let reopened = try SecureAuditLog(persistingTo: dir, reserve: policy)
        #expect(await reopened.durabilityStatus() == .normal)
        #expect(await reopened.count() == 1)
        #expect(FileManager.default.fileExists(
            atPath: reserveFile(in: dir).appendingPathExtension("torn-0").path))
        // A fresh, working region took its place.
        #expect(try Data(contentsOf: reserveFile(in: dir)).isEmpty)
    }

    @Test("During degradation, an entry the record-size cap rejects is an entry-specific refusal — not Tier 3, not an outage casualty")
    func oversizedEntryDuringDegradationIsEntrySpecific() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(persistingTo: dir)
        await log.failPrimaryAppendsForTesting(count: 100, errnoValue: ENOSPC)
        try await log.append(sampleAuditEntry("degraded-ok"))
        let oversized = AuditEntry(
            timestamp: Date(timeIntervalSince1970: 1000), intentName: "huge", capabilities: 0,
            incomingTrust: .untrusted, disposition: "deny",
            injectionSignals: [], provenance: [String(repeating: "x", count: (4 << 20) + 1)],
            outcome: .denied)
        do {
            try await log.append(oversized)
            Issue.record("expected the record-size cap to refuse")
        } catch AuditStoreError.io(let detail) {
            #expect(detail.contains("record size cap"))
        } catch {
            Issue.record("expected an entry-specific .io refusal, got \(error)")
        }
        // Still degraded, still counting honestly: the oversized entry was
        // never storable on ANY medium, so it is not an outage casualty.
        guard case .degraded(let degradation) = await log.durabilityStatus() else {
            Issue.record("expected degraded status")
            return
        }
        #expect(degradation.unreservedEntries == 0)
        // The reserve keeps working after the refusal.
        try await log.append(sampleAuditEntry("degraded-still-ok"))
        #expect(await log.verify() == .valid(entries: 3))
    }

    @Test("The reclaimed reserve absorbs a SECOND outage after recovery — two complete episodes, one verifiable chain")
    func secondEpisodeAfterRecovery() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(persistingTo: dir)
        await log.failPrimaryAppendsForTesting(count: 1, errnoValue: EPERM)
        try await log.append(sampleAuditEntry("outage-1"))
        try await log.append(sampleAuditEntry("healthy-1"))   // probe succeeds → flush
        #expect(await log.durabilityStatus() == .normal)
        await log.failPrimaryAppendsForTesting(count: 1, errnoValue: ENOSPC)
        try await log.append(sampleAuditEntry("outage-2"))
        try await log.append(sampleAuditEntry("healthy-2"))
        #expect(await log.durabilityStatus() == .normal)

        let chain = await log.snapshot()
        #expect(chain.map(\.payload.intentName) == [
            "tainlock.audit.durability-degradation", "outage-1",
            "tainlock.audit.durability-degradation", "healthy-1",
            "tainlock.audit.durability-degradation", "outage-2",
            "tainlock.audit.durability-degradation", "healthy-2",
        ])
        #expect(await log.verify() == .valid(entries: 8))
        #expect(try Data(contentsOf: reserveFile(in: dir)).isEmpty)
        let reopened = try? SecureAuditLog(persistingTo: dir)
        #expect(reopened == nil)   // still locked by `log` — single writer holds
    }

    @Test("Evidence exported MID-episode verifies: degraded entries are real chain history, not a side channel")
    func exportMidEpisodeVerifies() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(persistingTo: dir)
        try await log.append(sampleAuditEntry("healthy"))
        await log.failPrimaryAppendsForTesting(count: 100, errnoValue: ENOSPC)
        try await log.append(sampleAuditEntry("degraded"))
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        #expect(packet.verifyChain() == .valid(entries: 3))
        #expect(packet.entries.last?.payload.provenance.contains {
            $0.hasPrefix("audit-durability: degraded")
        } == true)
    }
}

// MARK: - The reserve region as a hostile OBJECT
//
// The reserve file is the one deliberately unprotected file in the audit
// directory: it must accept entries before first unlock, so it is writable in
// device states the class-C segments are not. Everything here attacks the
// FILE ITSELF rather than its content — the path is judged through the fd we
// actually hold, never by its name.

@Suite("Durability ladder — the reserve path is judged through the fd, not the name")
struct DurabilityReservePathHardeningTests {

    @Test("A symlink at the reserve path never reaches the target: the live segment is not truncated and the chain survives")
    func symlinkAtReservePathCannotTruncateASegment() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let segment = dir.appendingPathComponent("segment-00000001.tainlockaudit")
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            try await log.append(sampleAuditEntry("real-0"))
            try await log.append(sampleAuditEntry("real-1"))
        }
        let segmentBytesBefore = try Data(contentsOf: segment).count
        #expect(segmentBytesBefore > 0)

        // Point the reserve path at the live segment. Path-based handling
        // would stat the LINK (tiny, passes the cap), then open/read/truncate
        // the TARGET — zeroing the segment and bricking the log as
        // tamperEvident on the following launch.
        try FileManager.default.removeItem(at: reserveFile(in: dir))
        try FileManager.default.createSymbolicLink(
            at: reserveFile(in: dir), withDestinationURL: segment)

        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(try Data(contentsOf: segment).count == segmentBytesBefore)
        #expect(await reopened.count() == 2)
        #expect(await reopened.verify() == .valid(entries: 2))
        // The link was moved aside (never followed, never read) and a fresh
        // regular region took its place — so the ladder is still armed.
        var sidecarStatus = stat()
        #expect(lstat(reserveFile(in: dir).appendingPathExtension("torn-0").path,
                      &sidecarStatus) == 0)
        var reserveStatus = stat()
        #expect(lstat(reserveFile(in: dir).path, &reserveStatus) == 0)
        #expect((reserveStatus.st_mode & S_IFMT) == S_IFREG)
        // And it works: an outage still degrades rather than denying.
        await reopened.failPrimaryAppendsForTesting(count: 100, errnoValue: EPERM)
        try await reopened.append(sampleAuditEntry("degraded"))
        if case .degraded = await reopened.durabilityStatus() {} else {
            Issue.record("expected the replacement reserve to absorb the outage")
        }
    }

    @Test("A directory squatting on the reserve path is moved aside, not opened")
    func directoryAtReservePathIsQuarantined() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do { _ = try SecureAuditLog(persistingTo: dir) }
        try FileManager.default.removeItem(at: reserveFile(in: dir))
        try FileManager.default.createDirectory(
            at: reserveFile(in: dir), withIntermediateDirectories: false)

        let log = try SecureAuditLog(persistingTo: dir)
        var status = stat()
        #expect(lstat(reserveFile(in: dir).path, &status) == 0)
        #expect((status.st_mode & S_IFMT) == S_IFREG)
        // The replacement region is live.
        await log.failPrimaryAppendsForTesting(count: 100, errnoValue: ENOSPC)
        try await log.append(sampleAuditEntry("degraded"))
        if case .degraded = await log.durabilityStatus() {} else {
            Issue.record("expected the replacement reserve to absorb the outage")
        }
    }

    @Test("An oversized reserve region is moved aside UNREAD — the cap is measured on the fd, not on a symlink")
    func oversizedRegionIsMovedAsideUnread() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do { _ = try SecureAuditLog(persistingTo: dir) }
        // Well past the 4 KiB cap this policy sets.
        try Data(repeating: 0x41, count: 64 << 10).write(to: reserveFile(in: dir))

        let log = try SecureAuditLog(
            persistingTo: dir, reserve: AuditReservePolicy(maxEntries: 8, maxBytes: 4 << 10))
        #expect(try Data(contentsOf: reserveFile(in: dir)).isEmpty)
        let sidecar = reserveFile(in: dir).appendingPathExtension("torn-0")
        #expect(try Data(contentsOf: sidecar).count == 64 << 10)
        // …and it is reported as evidence, not just left on disk.
        try await log.append(sampleAuditEntry("after"))
        let chain = await log.snapshot()
        #expect(chain.first?.payload.intentName == "tainlock.audit.durability-reserve")
        #expect(chain.first?.payload.provenance.contains { $0.contains("not a regular file")
            || $0.contains("bytes (cap") } == true)
    }

    @Test("Reserve budgeting follows the file's REAL extent, so a stale counter can never extend the region")
    func budgetFollowsTheRealExtent() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        // A byte cap that only a few framed records fit inside.
        let policy = AuditReservePolicy(maxEntries: 64, maxBytes: 3000)
        let log = try SecureAuditLog(persistingTo: dir, reserve: policy)
        await log.failPrimaryAppendsForTesting(count: 500, errnoValue: ENOSPC)
        try await log.append(sampleAuditEntry("degraded-0"))
        // Fill the region until the byte cap refuses.
        var refused = false
        for index in 1...40 where !refused {
            do { try await log.append(sampleAuditEntry("degraded-\(index)")) }
            catch { refused = true }
        }
        #expect(refused)
        let extentAtCap = try Data(contentsOf: reserveFile(in: dir)).count
        #expect(extentAtCap > 0)

        // Now shrink the region under the log (the shape a `reset` whose
        // truncate landed but whose sync threw leaves behind). Budgeting from
        // a cached counter would keep refusing — and, worse, a rollback would
        // target a size larger than the file, EXTENDING it with a zero hole
        // under later acknowledged records. Budgeting from the fd recovers.
        let fd = open(reserveFile(in: dir).path, O_WRONLY)
        #expect(fd >= 0)
        #expect(ftruncate(fd, 0) == 0)
        close(fd)
        try await log.append(sampleAuditEntry("after-external-truncate"))
        #expect(try Data(contentsOf: reserveFile(in: dir)).count < extentAtCap)
    }

    @Test("When even quarantine is exhausted the log still constructs, the ladder collapses honestly, and it says so in the chain")
    func unpreservableRegionCollapsesToBinaryBehaviorAndSaysSo() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do { _ = try SecureAuditLog(persistingTo: dir) }
        // Squat the path with a directory AND take every sidecar name, so the
        // region can be neither used nor moved aside.
        try FileManager.default.removeItem(at: reserveFile(in: dir))
        try FileManager.default.createDirectory(
            at: reserveFile(in: dir), withIntermediateDirectories: false)
        try Data("x".utf8).write(to: reserveFile(in: dir).appendingPathExtension("torn-0"))
        for attempt in 2...AuditChainStore.maxSidecarsPerRegion {
            try Data("x".utf8).write(
                to: reserveFile(in: dir).appendingPathExtension("torn-0-\(attempt)"))
        }

        // Construction still succeeds — a missing reserve is not a reason to
        // lose the audit log itself.
        let log = try SecureAuditLog(persistingTo: dir)
        try await log.append(sampleAuditEntry("healthy"))
        let chain = await log.snapshot()
        #expect(chain.first?.payload.intentName == "tainlock.audit.durability-reserve")
        #expect(chain.first?.payload.provenance.contains {
            $0.contains("collapsed to its binary form")
        } == true)

        // And the collapse is honest: the FIRST primary failure is now the
        // fail-closed rung, with the absent reserve named in the reason.
        await log.failPrimaryAppendsForTesting(count: 1, errnoValue: ENOSPC)
        do {
            try await log.append(sampleAuditEntry("during-outage"))
            Issue.record("expected the binary fail-closed rung")
        } catch let error as AuditStoreError {
            guard case .durabilityExhausted(let reason) = error else {
                Issue.record("expected .durabilityExhausted, got \(error)")
                return
            }
            #expect(reason.contains("no emergency reserve is available"))
            #expect(reason.contains("Remediation:"))
        }
    }
}

// MARK: - Adoption bounds and forensic preservation

@Suite("Durability ladder — adoption honors the caps it advertises")
struct DurabilityAdoptionBoundsTests {

    @Test("A reserve holding more entries than the cap is quarantined whole, never adopted")
    func overCapRegionIsQuarantinedNotAdopted() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let policy = AuditReservePolicy(maxEntries: 4, maxBytes: 512 << 10)
        var head = ""
        do {
            let log = try SecureAuditLog(persistingTo: dir, reserve: policy)
            head = try await log.append(sampleAuditEntry("real-0")).hash
        }
        // A correctly LINKED extension — the documented honest limit says a
        // reserve-writing adversary can forge that — but far beyond the entry
        // cap `append` enforces, so no honest region can look like this.
        // Adopting it would blow the advertised bound, grow the in-memory
        // chain past any retention policy, and make the first append after
        // launch fsync the whole plant into the primary.
        var planted: [ChainedEntry] = []
        var prev = head
        for index in 0..<40 {
            let entry = try craftedEntry(
                sampleAuditEntry("planted-\(index)"), sequence: UInt64(1 + index), prev: prev)
            planted.append(entry)
            prev = entry.hash
        }
        try writeReserveRecords(planted, to: reserveFile(in: dir))

        let reopened = try SecureAuditLog(persistingTo: dir, reserve: policy)
        #expect(await reopened.durabilityStatus() == .normal)
        #expect(await reopened.count() == 1)
        #expect(await reopened.verify() == .valid(entries: 1))
        #expect(try Data(contentsOf: reserveFile(in: dir)).isEmpty)
        let sidecar = reserveFile(in: dir).appendingPathExtension("torn-0")
        #expect(FileManager.default.fileExists(atPath: sidecar.path))
        // Reported in the chain, with the cap named.
        try await reopened.append(sampleAuditEntry("after"))
        let chain = await reopened.snapshot()
        #expect(chain[1].payload.provenance.contains { $0.contains("beyond the 4-entry cap") })
    }

    @Test("Content dropped below the retained window is preserved before the region is reclaimed")
    func belowWindowContentIsPreservedNotDestroyed() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        // Rotate aggressively so the retained window starts above sequence 0.
        let retention = AuditRetentionPolicy(entriesPerSegment: 2, maxSegments: 1)
        do {
            let log = try SecureAuditLog(persistingTo: dir, retention: retention)
            for index in 0..<6 { try await log.append(sampleAuditEntry("real-\(index)")) }
        }
        // Entries numbered below the retained window: nothing survives to
        // compare them against, so they are PRESUMED long-flushed and
        // dropped — but they must not be destroyed unexamined.
        let stale = try craftedEntry(sampleAuditEntry("stale-0"), sequence: 0, prev: "")
        try writeReserveRecords([stale], to: reserveFile(in: dir))

        let reopened = try SecureAuditLog(persistingTo: dir, retention: retention)
        #expect(await reopened.durabilityStatus() == .normal)
        let sidecar = reserveFile(in: dir).appendingPathExtension("torn-0")
        #expect(FileManager.default.fileExists(atPath: sidecar.path))
        #expect(try Data(contentsOf: sidecar).isEmpty == false)
        try await reopened.append(sampleAuditEntry("after"))
        let chain = await reopened.snapshot()
        #expect(chain.contains { entry in
            entry.payload.provenance.contains { $0.contains("below the primary's retained window") }
        })
    }
}

// MARK: - A planted header must not silently disable the ladder

@Suite("Durability ladder — a planted sequence ceiling is tamper, not a silent denial")
struct DurabilitySequenceCeilingTests {

    @Test("A header numbering its first entry at the ceiling is refused as tamper at launch")
    func nearMaxHeaderIsTamperNotASilentBrick() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do { _ = try SecureAuditLog(persistingTo: dir) }
        // ~120 bytes of planted header. Accepted, it poisons `baseSequence`,
        // and EVERY later append fails the writer's own sequence guard with a
        // bare `.io` — a silent, permanent denial of every lethal-trifecta
        // action that never reaches the durability ladder at all (nothing is
        // wrong with the medium), which recovery would report as `.clean`.
        let header = """
            {"formatVersion":1,"firstSequence":\(UInt64(Int64.max)),\
            "priorHead":"","segmentIndex":1}
            """
        let payload = Data(header.utf8)
        var record = Data()
        withUnsafeBytes(of: UInt32(payload.count).bigEndian) { record.append(contentsOf: $0) }
        record.append(payload)
        record.append(contentsOf: Data(SHA256.hash(data: payload)))
        try record.write(to: dir.appendingPathComponent("segment-00000001.tainlockaudit"))

        do {
            _ = try SecureAuditLog(persistingTo: dir)
            Issue.record("expected a tamper-evident refusal, not a silently bricked log")
        } catch let error as AuditStoreError {
            guard case .tamperEvident(let detail) = error else {
                Issue.record("expected .tamperEvident, got \(error)")
                return
            }
            #expect(detail.contains("beyond any honest chain"))
        }
    }
}

// MARK: - Blocking forensics must not become a way to disable the ladder

@Suite("Durability ladder — preservation is best effort, the adoption verdict is not")
struct DurabilityPreservationIsBestEffortTests {

    @Test("With every sidecar name taken, hostile content is still refused — and the ladder stays armed")
    func blockedArchivingCannotDisableTheLadder() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        var head = ""
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            head = try await log.append(sampleAuditEntry("real-0")).hash
        }
        // Content that does not extend the chain (wrong back-hash)…
        let plant = try craftedEntry(
            sampleAuditEntry("planted"), sequence: 1, prev: String(repeating: "f", count: 64))
        try writeReserveRecords([plant], to: reserveFile(in: dir))
        // …and every archive name already occupied by a DIRECTORY, so the
        // sidecar write cannot succeed. If archiving were fatal, this would be
        // a two-file recipe for turning the ladder off and forcing every
        // lethal-trifecta action to deny on the next outage.
        for name in ["torn-0"] + (2...AuditChainStore.maxSidecarsPerRegion).map({ "torn-0-\($0)" }) {
            try FileManager.default.createDirectory(
                at: reserveFile(in: dir).appendingPathExtension(name),
                withIntermediateDirectories: false)
        }

        let reopened = try SecureAuditLog(persistingTo: dir, reserve: .default)
        // The verdict stands: nothing unverifiable was adopted.
        #expect(await reopened.count() == 1)
        #expect(await reopened.verify() == .valid(entries: 1))
        #expect(head.isEmpty == false)
        // The failure to preserve is announced rather than swallowed…
        try await reopened.append(sampleAuditEntry("after"))
        let chain = await reopened.snapshot()
        #expect(chain.contains { entry in
            entry.payload.provenance.contains { $0.contains("could not be preserved") }
        })
        // …and, crucially, the ladder still absorbs an outage.
        await reopened.failPrimaryAppendsForTesting(count: 100, errnoValue: EPERM)
        try await reopened.append(sampleAuditEntry("during-outage"))
        if case .degraded = await reopened.durabilityStatus() {} else {
            Issue.record("archiving failure must not disarm the reserve")
        }
    }
}

// MARK: - Regressions caught in review of the hardening itself

@Suite("Durability ladder — the hardening's own edges")
struct DurabilityHardeningRegressionTests {

    @Test("The sequence headroom is a UInt64 constant: as an inferred Int it is silently 0 on 32-bit-Int targets")
    func sequenceHeadroomSurvivesA32BitInt() {
        // watchOS arm64_32 is a declared target and has a 32-bit `Int`, where
        // `1 << 32` typed as `Int` is a smart shift evaluating to 0 with no
        // diagnostic — which would collapse the planted-header guard back to
        // its pre-hardening bound on the one platform nobody builds first.
        // Drift-lock the type and the value.
        #expect(AuditChainStore.maxSequenceHeadroom == UInt64(4_294_967_296))
        #expect(AuditChainStore.maxSequenceHeadroom > 0)
        #expect(AuditChainStore.maxHonestValue - AuditChainStore.maxSequenceHeadroom
                < AuditChainStore.maxHonestValue)
    }

    @Test("With every sidecar name taken, a planted symlink is still displaced — quarantine cannot be starved into disabling the ladder")
    func sidecarExhaustionCannotStarveTheQuarantine() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let segment = dir.appendingPathComponent("segment-00000001.tainlockaudit")
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            try await log.append(sampleAuditEntry("real-0"))
        }
        // Occupy every sidecar name the bounded probe can hand back…
        try Data("x".utf8).write(to: reserveFile(in: dir).appendingPathExtension("torn-0"))
        for attempt in 2...AuditChainStore.maxSidecarsPerRegion {
            try Data("x".utf8).write(
                to: reserveFile(in: dir).appendingPathExtension("torn-0-\(attempt)"))
        }
        // …then plant a symlink at the reserve path. A displacement that
        // refused an occupied destination would leave the reserve unopenable
        // on EVERY launch — a two-file recipe for permanent trifecta denial.
        try FileManager.default.removeItem(at: reserveFile(in: dir))
        try FileManager.default.createSymbolicLink(
            at: reserveFile(in: dir), withDestinationURL: segment)

        let log = try SecureAuditLog(persistingTo: dir)
        // The link was displaced and a real region took its place…
        var status = stat()
        #expect(lstat(reserveFile(in: dir).path, &status) == 0)
        #expect((status.st_mode & S_IFMT) == S_IFREG)
        // …the symlink never got followed (the segment is intact)…
        #expect(try Data(contentsOf: segment).isEmpty == false)
        #expect(await log.verify() == .valid(entries: 1))
        // …and the ladder is armed rather than permanently disabled.
        await log.failPrimaryAppendsForTesting(count: 100, errnoValue: EPERM)
        try await log.append(sampleAuditEntry("during-outage"))
        if case .degraded = await log.durabilityStatus() {} else {
            Issue.record("sidecar exhaustion must not disable the reserve")
        }
    }

    @Test("A refused startup NOTE is not counted as a denied action in the episode's evidence")
    func housekeepingRefusalsDoNotInflateTheDenialCount() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        // Leave content that will be quarantined, so a startup note is queued.
        do { _ = try SecureAuditLog(persistingTo: dir) }
        try Data(repeating: 0x41, count: 4096).write(to: reserveFile(in: dir))

        // A reserve too small to hold even one record: the queued note cannot
        // be committed, and neither can anything else.
        let log = try SecureAuditLog(
            persistingTo: dir, reserve: AuditReservePolicy(maxEntries: 1, maxBytes: 24))
        await log.failPrimaryAppendsForTesting(count: 100, errnoValue: ENOSPC)
        _ = try? await log.append(sampleAuditEntry("decision"))
        guard case .degraded(let degradation) = await log.durabilityStatus() else {
            Issue.record("expected a degraded episode")
            return
        }
        // Exactly ONE refusal — the decision. The note's own refusal is
        // housekeeping and must not be reported as a denied action, because
        // the episode-end record describes that count as trifecta denials.
        #expect(degradation.unreservedEntries == 1)
    }
}

// MARK: - Round-2 attacks: below the ladder, and at launch-time memory

/// Frame one record exactly as the store does.
private func framedRecord(_ payload: Data) -> Data {
    var record = Data()
    withUnsafeBytes(of: UInt32(payload.count).bigEndian) { record.append(contentsOf: $0) }
    record.append(payload)
    record.append(contentsOf: Data(SHA256.hash(data: payload)))
    return record
}

private func plantedSegment(
    firstSequence: UInt64, entries: Int, in dir: URL
) throws {
    let header = """
        {"formatVersion":1,"firstSequence":\(firstSequence),\
        "priorHead":"","segmentIndex":1}
        """
    var data = framedRecord(Data(header.utf8))
    var prev = ""
    for index in 0..<entries {
        let entry = try craftedEntry(
            sampleAuditEntry("planted-\(index)"),
            sequence: firstSequence + UInt64(index), prev: prev)
        prev = entry.hash
        data.append(framedRecord(try SecureAuditLog.makeEncoder().encode(entry)))
    }
    try data.write(to: dir.appendingPathComponent("segment-00000001.tainlockaudit"))
}

@Suite("Durability ladder — attacks that bypass the ladder entirely")
struct DurabilityBelowTheLadderTests {

    @Test("A planted segment whose ENTRIES push the sequence onto the ceiling is tamper, not a silent permanent denial")
    func entriesPushingTheCeilingAreTamper() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let retention = AuditRetentionPolicy(entriesPerSegment: 8, maxSegments: 2)
        do { _ = try SecureAuditLog(persistingTo: dir, retention: retention) }
        // The header alone clears the ceiling guard — by exactly one. The
        // ENTRIES are what carry the recovered next sequence onto the
        // ceiling, and nothing on the read path caps a segment at
        // `entriesPerSegment` (that is a write-side rotation rule). Pre-fix:
        // recovery reported `.clean`, durabilityStatus() reported `.normal`,
        // and every append then failed with a bare `.io` below Tier 1 — a
        // permanent, invisible denial of every lethal-trifecta action.
        let headroom = UInt64(8 * 2)
        try plantedSegment(
            firstSequence: AuditChainStore.maxHonestValue - headroom - 1,
            entries: Int(headroom) + 1, in: dir)

        do {
            _ = try SecureAuditLog(persistingTo: dir, retention: retention)
            Issue.record("expected tamper-evident, not a silently bricked log")
        } catch let error as AuditStoreError {
            guard case .tamperEvident(let detail) = error else {
                Issue.record("expected .tamperEvident, got \(error)")
                return
            }
            #expect(detail.contains("beyond any honest chain"))
        }
    }

    @Test("A planted over-budget segment is refused before it is read into memory, not after")
    func oversizedSegmentIsRefusedBeforeAllocation() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        // Tiny retention ⇒ the absolute floor is the budget. Plant a file
        // past it: recovery loads EVERY retained segment to re-verify, so an
        // unbounded read here is an attacker-aimable jetsam kill at every
        // launch — before recovery can render any verdict, so the app can
        // neither gate nor explain itself.
        let retention = AuditRetentionPolicy(entriesPerSegment: 1, maxSegments: 1)
        let budget = AuditChainStore.recoveryBudget(for: retention)
        #expect(budget == AuditChainStore.minRecoverableBytes)
        do { _ = try SecureAuditLog(persistingTo: dir, retention: retention) }
        try Data(repeating: 0x41, count: budget + 1)
            .write(to: dir.appendingPathComponent("segment-00000001.tainlockaudit"))

        do {
            _ = try SecureAuditLog(persistingTo: dir, retention: retention)
            Issue.record("expected the recovery budget to refuse the read")
        } catch let error as AuditStoreError {
            // `.io`, deliberately NOT tamper: an over-large directory is a
            // resource condition, not evidence of an edit.
            guard case .io(let detail) = error else {
                Issue.record("expected .io, got \(error)")
                return
            }
            #expect(detail.contains("refusing to read it into memory"))
        }
    }

    @Test("The recovery budget scales with retention, so a host that retains more still loads it")
    func recoveryBudgetScalesWithRetention() {
        let big = AuditRetentionPolicy(entriesPerSegment: 100_000, maxSegments: 8)
        #expect(AuditChainStore.recoveryBudget(for: big)
                > AuditChainStore.minRecoverableBytes)
        // And it saturates rather than wrapping on an absurd configuration.
        let absurd = AuditRetentionPolicy(entriesPerSegment: .max, maxSegments: .max)
        #expect(AuditChainStore.recoveryBudget(for: absurd) == Int.max)
    }

    @Test("A zero-byte file with a non-canonical segment name cannot brand an honest chain tamper")
    func nonCanonicalSegmentNameIsIgnored() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            try await log.append(sampleAuditEntry("real-0"))
            try await log.append(sampleAuditEntry("real-1"))
        }
        // `UInt64` parses "1" and "+00000001" to the same index as the
        // canonical "00000001", so an alias name used to map two files onto
        // one index and trip the contiguity check against itself
        // ("gap: 1 → 1") — a zero-byte file permanently bricking a chain that
        // verifies perfectly, with a message that misdirects the response.
        for alias in ["segment-1.tainlockaudit", "segment-+00000001.tainlockaudit"] {
            try Data().write(to: dir.appendingPathComponent(alias))
        }
        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(await reopened.count() == 2)
        #expect(await reopened.verify() == .valid(entries: 2))
    }
}

@Suite("Durability ladder — a torn reserve tail is announced, never silently dropped")
struct DurabilityTornReserveTailTests {

    @Test("Trimming an unreadable reserve tail raises a security event: acknowledged Tier-2 entries never vanish quietly")
    func tornTailIsAnnounced() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        var head = ""
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            head = try await log.append(sampleAuditEntry("real-0")).hash
        }
        // A valid reserve record followed by a corrupted one: the tail is
        // trimmed, and anything in it — possibly entries the process already
        // ACKNOWLEDGED as durably committed — is dropped.
        let good = try craftedEntry(sampleAuditEntry("reserved-A"), sequence: 1, prev: head)
        let bad = try craftedEntry(sampleAuditEntry("reserved-B"), sequence: 2, prev: good.hash)
        var data = framedRecord(try SecureAuditLog.makeEncoder().encode(good))
        var tail = framedRecord(try SecureAuditLog.makeEncoder().encode(bad))
        tail[tail.count - 1] ^= 0xFF   // break the framing digest
        data.append(tail)
        try data.write(to: reserveFile(in: dir))

        let reopened = try SecureAuditLog(persistingTo: dir)
        // The good prefix is adopted…
        #expect(await reopened.count() == 2)
        // …and the discarded tail is announced in the chain, not just left
        // as a sidecar file nobody is told about.
        try await reopened.append(sampleAuditEntry("after"))
        let chain = await reopened.snapshot()
        #expect(chain.contains { entry in
            entry.payload.intentName == "tainlock.audit.durability-reserve"
                && entry.payload.provenance.contains { $0.contains("unreadable byte") }
        })
    }
}

// MARK: - Round-3 attacks: what the recovery path OPENS, and what it mints

/// Wait up to `seconds` for `body` to finish off-task, returning `nil` if it
/// never did.
///
/// A blocking `open(2)` cannot be cancelled, so the failure mode these tests
/// exist to catch — construction parking forever on a planted FIFO — can only
/// be asserted as a race against a clock. The detached task is deliberately
/// unstructured: a regression must fail the test, not wedge the whole suite
/// waiting for a child that will never return.
private actor CompletionBox {
    private var outcome: String?
    func record(_ value: String) { outcome = value }
    func read() -> String? { outcome }
}

private func completing(
    within seconds: Double, _ body: @escaping @Sendable () -> String
) async -> String? {
    let box = CompletionBox()
    Task.detached { await box.record(body()) }
    let deadline = Date().addingTimeInterval(seconds)
    repeat {
        if let outcome = await box.read() { return outcome }
        try? await Task.sleep(for: .milliseconds(5))
    } while Date() < deadline
    return await box.read()
}

private func constructionOutcome(at dir: URL, timeout: Double = 5) async -> String? {
    await completing(within: timeout) {
        do {
            _ = try SecureAuditLog(persistingTo: dir)
            return "constructed"
        } catch let error as AuditStoreError {
            return "refused: \(error)"
        } catch {
            return "refused: \(error)"
        }
    }
}

/// The audit directory is attacker-plantable, and every file recovery touches
/// is judged BEFORE the ladder can see it — a refusal here is invisible to the
/// degradation machinery, and a HANG here is worse still: it takes the audit
/// layer down at launch with no verdict, no error, and no way for the app to
/// explain why it can no longer gate.
@Suite("Audit store — planted non-regular files are refused, never followed and never waited on")
struct PlantedFileTypeTests {

    @Test("A FIFO at the lock path fails construction promptly — it never parks the launch in open(2)")
    func fifoAtLockPathRefusesInsteadOfHanging() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let lock = dir.appendingPathComponent("tainlock-audit.lock")
        try #require(mkfifo(lock.path, 0o600) == 0)

        // Pre-fix: `open(O_WRONLY)` on a reader-less FIFO blocks forever, so
        // this returned nil — construction never completed at all.
        let outcome = try #require(
            await constructionOutcome(at: dir),
            "construction never returned — it is blocked on the planted FIFO")
        // NARROWED GUARANTEE, deliberately. This used to assert
        // `outcome.hasPrefix("refused")`. Refusing was correct about the FIFO
        // and wrong about the consequence: the refusal was PERMANENT, and a
        // store that cannot open denies every lethal-trifecta action forever —
        // so `mkfifo tainlock-audit.lock` was a one-command, durable disabling
        // of the gate's highest-risk path. The lock file holds no evidence, so
        // it is now set aside and construction continues (see
        // `AuditStoreQuarantineTests`).
        //
        // What this test still owns, and what it was really written for: the
        // launch RETURNS. `O_NONBLOCK` is why the open does not park forever in
        // open(2) waiting for a reader. Not returning is still the bug.
        #expect(outcome.hasPrefix("constructed"))
    }

    @Test("A FIFO at a canonical segment name is refused as a plant, not read from")
    func fifoAtSegmentNameRefusesInsteadOfHanging() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do { _ = try SecureAuditLog(persistingTo: dir) }
        let segment = dir.appendingPathComponent("segment-00000002.tainlockaudit")
        try #require(mkfifo(segment.path, 0o600) == 0)

        // Pre-fix: `stat` sized the FIFO at 0 bytes (inside any budget) and
        // `Data(contentsOf:)` then opened it for reading — which blocks until
        // a writer appears, i.e. never.
        let outcome = try #require(
            await constructionOutcome(at: dir),
            "construction never returned — it is blocked reading the planted FIFO")
        // Same narrowing as the lock-path case: the FIFO is not read from and
        // not followed — it is quarantined — and construction completes rather
        // than refusing forever. The property under test is that the launch
        // never blocks on it.
        #expect(outcome.hasPrefix("constructed"))
        #expect(!FileManager.default.fileExists(atPath: segment.path),
                "the planted FIFO was left in place at a canonical segment name")
    }

    @Test("A symlink at a canonical segment name is refused, and its target is left untouched")
    func symlinkAtSegmentNameIsNeverFollowed() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do { _ = try SecureAuditLog(persistingTo: dir) }
        // The hazard a path-based size-then-read-then-truncate has: judge a
        // link's bytes, then trim whatever it points at.
        let victim = dir.appendingPathComponent("precious.bin")
        let victimBytes = Data(repeating: 0x5A, count: 4096)
        try victimBytes.write(to: victim)
        let segment = dir.appendingPathComponent("segment-00000002.tainlockaudit")
        try #require(symlink(victim.path, segment.path) == 0)

        let outcome = try #require(await constructionOutcome(at: dir))
        #expect(outcome.hasPrefix("constructed"))
        // THE assertion of this test, unchanged and non-negotiable: the
        // symlink's TARGET is never touched. Quarantine renames the LINK, so a
        // plant still cannot make the store size, read, or trim whatever it
        // points at.
        #expect(try Data(contentsOf: victim) == victimBytes)
    }
}

/// The segment INDEX has the same two-sided bound the sequence has: recovery
/// refuses to read one at or beyond `maxHonestValue`, and rotation refuses to
/// MINT one. Two drifting limits would let this build write a segment the next
/// launch is required to call tamper — a permanent, silent trifecta denial
/// manufactured by the writer itself.
@Suite("Audit store — the segment index bound holds on BOTH sides")
struct SegmentIndexBoundTests {

    /// Plant one valid single-entry segment at an arbitrary index.
    private func plantSegment(index: UInt64, in dir: URL) throws {
        let header = """
            {"formatVersion":1,"firstSequence":0,\
            "priorHead":"","segmentIndex":\(index)}
            """
        var data = framedRecord(Data(header.utf8))
        let entry = try craftedEntry(sampleAuditEntry("planted"), sequence: 0, prev: "")
        data.append(framedRecord(try SecureAuditLog.makeEncoder().encode(entry)))
        let name = "segment-" + String(format: "%08llu", index) + ".tainlockaudit"
        try data.write(to: dir.appendingPathComponent(name))
    }

    @Test("A segment index AT the honest bound is tamper on read — accepting it would seed a rotation the next launch rejects")
    func indexAtTheBoundIsRefused() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try plantSegment(index: AuditChainStore.maxHonestValue, in: dir)

        // The bound still holds — the segment is NOT adopted — but it is now
        // set aside rather than refusing the launch forever. Adopting it is
        // what must never happen: this launch would load it clean, rotate into
        // `maxHonestValue + 1`, and the next launch would brand a chain this
        // build wrote itself as tamper.
        let log = try SecureAuditLog(persistingTo: dir)
        #expect(await log.count() == 0, "a segment beyond the honest bound was adopted")
        let planted = dir.appendingPathComponent(
            "segment-" + String(format: "%08llu", AuditChainStore.maxHonestValue)
                + ".tainlockaudit")
        #expect(!FileManager.default.fileExists(atPath: planted.path),
                "the out-of-bound segment was left where recovery would find it again")
    }

    @Test("Rotation refuses to mint an index at the bound — it degrades instead of writing a segment the next launch calls tamper")
    func rotationNeverMintsAnUnreadableIndex() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // The highest index recovery accepts. One rotation from here lands
        // exactly on the bound.
        let planted = AuditChainStore.maxHonestValue - 1
        try plantSegment(index: planted, in: dir)

        let retention = AuditRetentionPolicy(entriesPerSegment: 1, maxSegments: 4)
        do {
            let log = try SecureAuditLog(persistingTo: dir, retention: retention)
            // The segment already holds its one entry, so this append rotates.
            try await log.append(sampleAuditEntry("forces-rotation"))

            // The exhaustion surfaced as a medium failure the ladder absorbed,
            // so the action continued with its record reserved rather than lost.
            guard case .degraded(let degradation) = await log.durabilityStatus() else {
                Issue.record("expected the index exhaustion to degrade, not to be silent")
                return
            }
            #expect(degradation.reservedEntries > 0)
        }
        // Nothing was minted at (or past) the bound…
        let names = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        let minted = "segment-" + String(format: "%08llu", AuditChainStore.maxHonestValue)
        #expect(!names.contains { $0.hasPrefix(minted) })
        // …and the store is still readable next launch, which is the whole
        // point: pre-fix this reopened as tamper-evident, forever.
        let reopened = try SecureAuditLog(persistingTo: dir)
        guard case .valid = await reopened.verify() else {
            Issue.record("the store did not survive its own rotation refusal")
            return
        }
    }
}

// MARK: - The state the policy knob reads

@Suite("Durability ladder — the state Rule.requiresDurableAudit reads is the real one")
struct DurabilityStateReportingTests {

    @Test("isDurabilityDegraded tracks a real episode from onset through recovery")
    func degradedFlagTracksTheRealLadder() async throws {
        // `DurableAuditPolicyTests` drives the policy rule through a fake at
        // the `DurableAuditing` seam, which proves the RULE but says nothing
        // about whether the real store ever reports `true`. This closes that:
        // the flag is asserted against an actual forced outage and an actual
        // recovery, so the knob cannot be enforcing on a state that never
        // occurs in production.
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(persistingTo: dir)
        try await log.append(sampleAuditEntry("healthy"))
        #expect(await log.isDurabilityDegraded == false)

        // ONE forced failure: the append below degrades, and the NEXT
        // append's recovery probe then finds a writable primary. (A larger
        // count would leave a failure for the probe itself to consume, so the
        // episode would still be open at the recovery assertion.)
        await log.failPrimaryAppendsForTesting(count: 1, errnoValue: EPERM)
        try await log.append(sampleAuditEntry("during-outage"))
        #expect(await log.isDurabilityDegraded)
        // The flag is exactly the `.degraded` case of the published status —
        // one state, two readings, which is what keeps a policy decision and
        // an operator dashboard from disagreeing.
        if case .degraded = await log.durabilityStatus() {} else {
            Issue.record("status and flag disagree about the episode")
        }

        // Recovery: the primary comes back, the reserve flushes, and the flag
        // clears — so the next decision re-opens the protected action.
        try await log.append(sampleAuditEntry("after-recovery"))
        #expect(await log.isDurabilityDegraded == false)
        // Continuity held across the whole episode: only the medium degraded.
        if case .valid = await log.verify() {} else {
            Issue.record("the chain did not verify after a degradation episode")
        }
    }

    @Test("A store with no persistence is not 'degraded' — it is not durable at all")
    func nonPersistentStoreIsNotDegraded() async throws {
        // The distinction matters to the rule: a non-persistent store THROWS
        // on commit (`.notPersistent`), which the gate already treats as the
        // last rung. Reporting it as `degraded` would be a second, softer
        // answer to a harder failure.
        let log = SecureAuditLog()
        #expect(await log.isDurabilityDegraded == false)
    }
}
