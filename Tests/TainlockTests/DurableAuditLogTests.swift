// SPDX-License-Identifier: Apache-2.0
//
//  DurableAuditLogTests.swift
//  TainlockTests
//
//  The durability contract of the persistent SecureAuditLog, proven the
//  adversarial way: kill-mid-write (torn records simulated at the byte
//  level), tampered records and headers, deleted segments, rotation across
//  segment boundaries, and the gate's fail-closed rule for lethal-trifecta
//  actions whose decision record cannot be durably committed.
//
//  The file-manipulation helpers walk the documented framing —
//  [4-byte BE length][payload][32-byte SHA-256(payload)] — directly, because
//  that byte layout IS the recovery contract: if the framing drifts, these
//  tests break loudly.
//

import Testing
import Foundation
import CryptoKit
@testable import Tainlock
@testable import TainlockDetect

// MARK: - Fixtures

private func freshDirectory() -> URL {
    FileManager.default.temporaryDirectory
        .appendingPathComponent("tainlock-durable-audit-tests", isDirectory: true)
        .appendingPathComponent(UUID().uuidString, isDirectory: true)
}

private func segmentFiles(in directory: URL) throws -> [URL] {
    try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        .filter { $0.pathExtension == "tainlockaudit" }
        .sorted { $0.lastPathComponent < $1.lastPathComponent }
}

private func newestSegment(in directory: URL) throws -> URL {
    let files = try segmentFiles(in: directory)
    guard let last = files.last else {
        Issue.record("no segment files in \(directory.path)")
        return directory
    }
    return last
}

/// Walk the record framing and return each record's PAYLOAD byte range.
/// Range 0 is the segment header; ranges 1... are entries.
private func recordPayloadRanges(in data: Data) -> [Range<Int>] {
    var ranges: [Range<Int>] = []
    var offset = 0
    while offset + 4 <= data.count {
        var length = 0
        for i in 0..<4 { length = (length << 8) | Int(data[offset + i]) }
        let start = offset + 4
        let end = start + length + 32
        guard length > 0, end <= data.count else { break }
        ranges.append(start..<(start + length))
        offset = end
    }
    return ranges
}

/// Rewrite the 32-byte framing digest that trails `payloadRange` so a
/// deliberately edited payload still frames as fully-written — the shape of
/// an attacker's edit, as opposed to a crash's tear.
private func fixFramingDigest(in data: inout Data, payloadRange: Range<Int>) {
    let digest = Data(SHA256.hash(data: data.subdata(in: payloadRange)))
    data.replaceSubrange(payloadRange.upperBound..<(payloadRange.upperBound + 32), with: digest)
}

/// Flip one hex digit inside the first `"<field>":"…"` string value of a JSON
/// payload, keeping length (and decodability) intact.
private func flipHexDigit(of field: String, in data: inout Data, payloadRange: Range<Int>) {
    guard var text = String(data: data.subdata(in: payloadRange), encoding: .utf8),
          let marker = text.range(of: "\"\(field)\":\"") else {
        Issue.record("payload did not contain field \(field)")
        return
    }
    let position = marker.upperBound
    let original = text[position]
    text.replaceSubrange(position...position, with: original == "0" ? "1" : "0")
    let mutated = Data(text.utf8)
    guard mutated.count == payloadRange.count else {
        Issue.record("mutation changed payload length")
        return
    }
    data.replaceSubrange(payloadRange, with: mutated)
}

// MARK: - Persistence & recovery

@Suite("Durable audit chain — persistence, crash recovery, rotation")
struct DurableAuditChainTests {

    @Test("A fresh directory starts a genesis chain and appends verify")
    func freshStart() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(persistingTo: dir)
        #expect(log.recovery == AuditRecovery(state: .freshStart, recoveredEntries: 0, segmentCount: 1))
        for i in 0..<3 { try await log.append(sampleAuditEntry("intent\(i)")) }
        #expect(await log.verify() == .valid(entries: 3))
        #expect(await log.head() != "")
    }

    @Test("A clean restart re-verifies the persisted chain and continues it")
    func cleanRestart() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let head: String
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            for i in 0..<3 { try await log.append(sampleAuditEntry("intent\(i)")) }
            head = await log.head()
        }
        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(reopened.recovery?.state == .clean)
        #expect(reopened.recovery?.recoveredEntries == 3)
        #expect(await reopened.head() == head)
        #expect(await reopened.verify() == .valid(entries: 3))
        // The chain CONTINUES — the next entry links to the recovered head.
        let next = try await reopened.append(sampleAuditEntry("after-restart"))
        #expect(next.sequence == 3)
        #expect(next.prevHash == head)
        #expect(await reopened.verify() == .valid(entries: 4))
    }

    @Test("A torn (partially written) tail record is reported as truncation, not tamper — and quarantined")
    func tornPartialTailRecord() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let head: String
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            for i in 0..<3 { try await log.append(sampleAuditEntry("intent\(i)")) }
            head = await log.head()
        }
        // Simulate a crash mid-append: a length prefix promising 1000 bytes
        // followed by only 10 — exactly what a torn write leaves behind.
        let segment = try newestSegment(in: dir)
        let intactSize = try Data(contentsOf: segment).count
        var torn = Data([0x00, 0x00, 0x03, 0xE8])
        torn.append(Data(repeating: 0xAB, count: 10))
        let handle = try FileHandle(forWritingTo: segment)
        try handle.seekToEnd()
        try handle.write(contentsOf: torn)
        try handle.close()

        do {
            let reopened = try SecureAuditLog(persistingTo: dir)
            #expect(reopened.recovery?.state == .truncatedTail(discardedBytes: torn.count))
            #expect(reopened.recovery?.recoveredEntries == 3)
            #expect(await reopened.head() == head)
            #expect(await reopened.verify() == .valid(entries: 3))
            // The torn bytes were quarantined, never silently destroyed, and
            // the segment was trimmed back to its last valid record. The
            // sidecar name carries the tear offset so later quarantines of
            // the same segment cannot overwrite this evidence.
            let sidecar = segment.appendingPathExtension("torn-\(intactSize)")
            #expect(try Data(contentsOf: sidecar) == torn)
            #expect(try Data(contentsOf: segment).count == intactSize)
            // The log is fully usable after recovery…
            try await reopened.append(sampleAuditEntry("post-recovery"))
        }
        // …and a THIRD open is clean.
        let third = try SecureAuditLog(persistingTo: dir)
        #expect(third.recovery?.state == .clean)
        #expect(third.recovery?.recoveredEntries == 4)
    }

    @Test("A tail record cut mid-payload recovers every entry before the tear")
    func tornMidRecordCut() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            for i in 0..<3 { try await log.append(sampleAuditEntry("intent\(i)")) }
        }
        let segment = try newestSegment(in: dir)
        let size = try Data(contentsOf: segment).count
        let handle = try FileHandle(forWritingTo: segment)
        try handle.truncate(atOffset: UInt64(size - 10))
        try handle.close()

        let reopened = try SecureAuditLog(persistingTo: dir)
        guard case .truncatedTail(let discarded) = reopened.recovery?.state else {
            Issue.record("expected truncation, got \(String(describing: reopened.recovery))")
            return
        }
        #expect(discarded > 0)
        #expect(reopened.recovery?.recoveredEntries == 2)
        #expect(await reopened.verify() == .valid(entries: 2))
    }

    @Test("A byte flipped mid-file — with intact records after it — is tamper, refused fail-closed")
    func midFileCorruptionIsTamper() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            for i in 0..<3 { try await log.append(sampleAuditEntry("intent\(i)")) }
        }
        let segment = try newestSegment(in: dir)
        var data = try Data(contentsOf: segment)
        let ranges = recordPayloadRanges(in: data)
        #expect(ranges.count == 4) // header + 3 entries
        data[ranges[1].lowerBound + 5] ^= 0xFF   // first ENTRY record, framing digest now stale
        try data.write(to: segment)

        #expect(throws: AuditStoreError.self) { try SecureAuditLog(persistingTo: dir) }
        do {
            _ = try SecureAuditLog(persistingTo: dir)
        } catch AuditStoreError.tamperEvident(let detail) {
            #expect(detail.contains("intact record following"))
        } catch {
            Issue.record("expected tamperEvident, got \(error)")
        }
    }

    @Test("Corrupting a RUN of adjacent records cannot launder an edit into truncation while intact records follow")
    func adjacentCorruptionRunIsStillTamper() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            for i in 0..<4 { try await log.append(sampleAuditEntry("intent\(i)")) }
        }
        let segment = try newestSegment(in: dir)
        var data = try Data(contentsOf: segment)
        let ranges = recordPayloadRanges(in: data)
        #expect(ranges.count == 5) // header + 4 entries
        // Flip a byte in records 1 AND 2 (a single-record lookahead would
        // stop at the second corrupt frame and call the whole suffix torn,
        // silently discarding the intact records 3 and 4).
        data[ranges[1].lowerBound + 5] ^= 0xFF
        data[ranges[2].lowerBound + 5] ^= 0xFF
        try data.write(to: segment)

        do {
            _ = try SecureAuditLog(persistingTo: dir)
            Issue.record("expected tamperEvident")
        } catch AuditStoreError.tamperEvident(let detail) {
            #expect(detail.contains("intact record following"))
        } catch {
            Issue.record("expected tamperEvident, got \(error)")
        }
    }

    @Test("An edit that repairs the framing digest still breaks the hash chain — tamper")
    func framingRepairedEditIsTamper() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            for i in 0..<3 { try await log.append(sampleAuditEntry("intent\(i)")) }
        }
        let segment = try newestSegment(in: dir)
        var data = try Data(contentsOf: segment)
        let ranges = recordPayloadRanges(in: data)
        // Rewrite one hex digit of the first entry's stored chain hash, then
        // recompute the framing digest so the record frames as fully written.
        flipHexDigit(of: "hash", in: &data, payloadRange: ranges[1])
        fixFramingDigest(in: &data, payloadRange: ranges[1])
        try data.write(to: segment)

        do {
            _ = try SecureAuditLog(persistingTo: dir)
            Issue.record("expected tamperEvident")
        } catch AuditStoreError.tamperEvident(let detail) {
            #expect(detail.contains("hash mismatch") || detail.contains("prevHash"))
        } catch {
            Issue.record("expected tamperEvident, got \(error)")
        }
    }

    @Test("HONEST LIMIT: corrupting only the very last record is indistinguishable from a crash — reported as truncation")
    func lastRecordEditReportsTruncation() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            for i in 0..<3 { try await log.append(sampleAuditEntry("intent\(i)")) }
        }
        let segment = try newestSegment(in: dir)
        var data = try Data(contentsOf: segment)
        let ranges = recordPayloadRanges(in: data)
        guard let lastRange = ranges.last else { return }
        data[lastRange.lowerBound + 5] ^= 0xFF   // no intact record follows
        try data.write(to: segment)

        // This is why the external anchor exists: local recovery cannot tell
        // this edit from a torn write, so it lands in the recoverable state
        // and the anchored head is what exposes the loss.
        let reopened = try SecureAuditLog(persistingTo: dir)
        guard case .truncatedTail = reopened.recovery?.state else {
            Issue.record("expected truncation, got \(String(describing: reopened.recovery))")
            return
        }
        #expect(reopened.recovery?.recoveredEntries == 2)
    }

    @Test("Rotation prunes oldest segments, keeps memory and disk in lockstep, and stays verifiable")
    func rotationPreservesVerifiability() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let retention = AuditRetentionPolicy(entriesPerSegment: 2, maxSegments: 2)
        var lastHash = ""
        do {
            let log = try SecureAuditLog(persistingTo: dir, retention: retention)
            for i in 0..<7 { lastHash = try await log.append(sampleAuditEntry("intent\(i)")).hash }
            // Segments: e0e1 | e2e3 | e4e5 | e6 → the two retained are (e4,e5),(e6).
            #expect(try segmentFiles(in: dir).count == 2)
            #expect(await log.count() == 3)
            #expect(await log.snapshot().first?.sequence == 4)
            #expect(await log.head() == lastHash)
            #expect(await log.verify() == .valid(entries: 3))
            // The anchor check still holds on a rotated chain.
            #expect(await log.verify(againstAnchorHead: lastHash) == .valid(entries: 3))
        }

        // A restart re-verifies across the segment boundary (segment 4's
        // header commits to segment 3's head) and continues the sequence.
        let reopened = try SecureAuditLog(persistingTo: dir, retention: retention)
        #expect(reopened.recovery?.state == .clean)
        #expect(reopened.recovery?.recoveredEntries == 3)
        #expect(await reopened.head() == lastHash)
        let next = try await reopened.append(sampleAuditEntry("intent7"))
        #expect(next.sequence == 7)
        #expect(next.prevHash == lastHash)
    }

    @Test("An evidence packet exported from a rotated chain re-verifies via its priorHead")
    func rotatedExportVerifies() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(
            persistingTo: dir, retention: AuditRetentionPolicy(entriesPerSegment: 2, maxSegments: 2))
        for i in 0..<7 { try await log.append(sampleAuditEntry("intent\(i)")) }
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        #expect(packet.priorHead?.isEmpty == false)  // rotation trimmed real history
        #expect(packet.entries.first?.sequence == 4)
        #expect(packet.verifyChain() == .valid(entries: 3))
    }

    @Test("Rewriting a segment header's prior-head commitment is tamper, even with a repaired framing digest")
    func crossSegmentHeaderTamper() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(
                persistingTo: dir, retention: AuditRetentionPolicy(entriesPerSegment: 2, maxSegments: 10))
            for i in 0..<3 { try await log.append(sampleAuditEntry("intent\(i)")) }
        }
        let segments = try segmentFiles(in: dir)
        #expect(segments.count == 2)
        guard let second = segments.last else { return }
        var data = try Data(contentsOf: second)
        let ranges = recordPayloadRanges(in: data)
        flipHexDigit(of: "priorHead", in: &data, payloadRange: ranges[0])
        fixFramingDigest(in: &data, payloadRange: ranges[0])
        try data.write(to: second)

        do {
            _ = try SecureAuditLog(persistingTo: dir)
            Issue.record("expected tamperEvident")
        } catch AuditStoreError.tamperEvident(let detail) {
            #expect(detail.contains("prior segment"))
        } catch {
            Issue.record("expected tamperEvident, got \(error)")
        }
    }

    @Test("A deleted middle segment is a detectable evidence gap, not silent loss")
    func deletedMiddleSegmentIsTamper() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(
                persistingTo: dir, retention: AuditRetentionPolicy(entriesPerSegment: 1, maxSegments: 10))
            for i in 0..<3 { try await log.append(sampleAuditEntry("intent\(i)")) }
        }
        let segments = try segmentFiles(in: dir)
        #expect(segments.count == 3)
        try FileManager.default.removeItem(at: segments[1])

        // NARROWED, and the test's own name still holds: the gap is DETECTED
        // and is not silent loss. What changed is the disposition. It used to
        // refuse construction forever — but an index gap is ambiguous by
        // construction (a deleted middle segment and a PLANTED high segment
        // look identical from here), and the planted reading made
        // `touch segment-00000009.tainlockaudit` a permanent denial of every
        // lethal-trifecta action. So the disconnected files are set aside and
        // the anomaly is recorded IN the chain instead of blocking it.
        //
        // Honest cost, stated because it is a real reduction: when the gap is a
        // genuine deletion, the newer history after the gap is quarantined
        // rather than recovered — its linkage to the surviving prefix cannot be
        // verified, so it could not have been safely adopted either way. Its
        // bytes are preserved for inspection.
        let log = try SecureAuditLog(persistingTo: dir)
        try await log.append(sampleAuditEntry("after-gap"))
        let packet = try SecureAuditLog.decodeEvidence(try await log.exportEvidence())
        let events = packet.entries.map(\.payload).filter { $0.outcome == .securityEvent }
        #expect(!events.isEmpty,
                "a segment gap was absorbed SILENTLY — the one outcome this test forbids")
        #expect(events.contains { entry in
            entry.provenance.contains { $0.contains("does not continue the recovered chain") }
        })
    }

    @Test("A failed append leaves the chain and the file untouched — the log stays usable")
    func failedAppendLeavesStoreConsistent() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let log = try SecureAuditLog(persistingTo: dir)
        try await log.append(sampleAuditEntry("first"))
        // An entry whose payload exceeds the record size cap fails the append…
        let oversized = AuditEntry(
            timestamp: Date(timeIntervalSince1970: 1000), intentName: "huge", capabilities: 0,
            incomingTrust: .untrusted, disposition: "deny",
            injectionSignals: [], provenance: [String(repeating: "x", count: (4 << 20) + 1)],
            outcome: .denied)
        await #expect(throws: AuditStoreError.self) { try await log.append(oversized) }
        // …and nothing about the chain moved: no phantom sequence, clean
        // continuation, and a restart re-verifies without complaint.
        #expect(await log.count() == 1)
        let next = try await log.append(sampleAuditEntry("second"))
        #expect(next.sequence == 1)
        #expect(await log.verify() == .valid(entries: 2))
        _ = await log.head()
        let reopened = try? SecureAuditLog(persistingTo: dir)
        #expect(reopened == nil)   // still locked by `log` — see the next test
    }

    @Test("One writer per directory: a second log on the same path fails construction loudly")
    func secondWriterIsRefused() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let first = try SecureAuditLog(persistingTo: dir)
        try await first.append(sampleAuditEntry("owned"))
        do {
            _ = try SecureAuditLog(persistingTo: dir)
            Issue.record("expected the advisory lock to refuse a second writer")
        } catch AuditStoreError.io(let detail) {
            #expect(detail.contains("another SecureAuditLog"))
        }
    }

    @Test("A rotation whose header write tore is quarantined; the chain resumes from the prior segment")
    func tornRotationHeaderQuarantined() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let head: String
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            for i in 0..<3 { try await log.append(sampleAuditEntry("intent\(i)")) }
            head = await log.head()
        }
        // A crash between "create segment 2" and "its header became durable"
        // leaves a fragment that never entered the chain.
        let fragment = dir.appendingPathComponent("segment-00000002.tainlockaudit")
        try Data([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]).write(to: fragment)

        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(reopened.recovery?.state == .truncatedTail(discardedBytes: 7))
        #expect(reopened.recovery?.recoveredEntries == 3)
        #expect(await reopened.head() == head)
        #expect(FileManager.default.fileExists(atPath: fragment.appendingPathExtension("torn-0").path))
        #expect(!FileManager.default.fileExists(atPath: fragment.path))
        try await reopened.append(sampleAuditEntry("resumed"))
        #expect(await reopened.verify() == .valid(entries: 4))
    }

    @Test("repeat tears at the same index preserve BOTH quarantined fragments")
    func repeatedQuarantineDoesNotClobberEvidence() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            try await log.append(sampleAuditEntry("first"))
        }
        // Two consecutive crashes tear a header at the SAME index across two
        // launches. Distinct crashes leave distinct fragments; the second
        // quarantine must not rename over the first one's evidence.
        let fragment = dir.appendingPathComponent("segment-00000002.tainlockaudit")
        let fragmentA = Data([0x01, 0x02, 0x03, 0x04, 0xAA, 0xAA, 0xAA])
        let fragmentB = Data([0x05, 0x06, 0x07, 0x08, 0xBB, 0xBB, 0xBB, 0xBB])

        try fragmentA.write(to: fragment)
        do {
            let reopened = try SecureAuditLog(persistingTo: dir)
            #expect(reopened.recovery?.state == .truncatedTail(discardedBytes: fragmentA.count))
        }
        try fragmentB.write(to: fragment)
        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(reopened.recovery?.state == .truncatedTail(discardedBytes: fragmentB.count))

        let sidecarA = fragment.appendingPathExtension("torn-0")
        let sidecarB = fragment.appendingPathExtension("torn-0-2")
        #expect(try Data(contentsOf: sidecarA) == fragmentA)
        #expect(try Data(contentsOf: sidecarB) == fragmentB)
        #expect(await reopened.verify() == .valid(entries: 1))
    }

    @Test("planted near-max segment filenames throw tamper, never trap")
    func hostileSegmentIndexFilenameIsTamperNotCrash() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            try await log.append(sampleAuditEntry("honest"))
        }
        // Two planted files whose digit runs BOTH parse to UInt64.max (one via
        // a leading zero) — no framing or crypto needed. Pre-guard, the
        // contiguity walk computed `UInt64.max + 1` and crashed the process in
        // a launch loop; the contract is a caller-catchable tamper verdict.
        let names = [
            "segment-18446744073709551615.tainlockaudit",
            "segment-018446744073709551615.tainlockaudit",
        ]
        for name in names {
            try Data([0x00]).write(to: dir.appendingPathComponent(name))
        }
        // The property this test is named for — NEVER TRAP — is unchanged: a
        // `UInt64.max` filename index must not reach the `+ 1` in the
        // contiguity walk. It is now quarantined instead of throwing (see
        // `AuditStoreQuarantineTests` for why refusing forever was itself a
        // denial-of-service), and it must still never be adopted.
        let log = try SecureAuditLog(persistingTo: dir)
        // The honest entry SURVIVES — which is the whole improvement. The old
        // behaviour threw, so one planted filename destroyed access to a
        // perfectly good chain forever.
        #expect(await log.count() == 1, "the honest chain was lost to a planted filename")
        #expect(await log.verify() == .valid(entries: 1))
        // The canonical plant is set aside so the next recovery does not find
        // it again...
        #expect(!FileManager.default.fileExists(
            atPath: dir.appendingPathComponent(names[0]).path))
        // ...while the leading-zero ALIAS is deliberately untouched: it is not
        // a name this store writes, `listSegmentFiles` never counts it, and
        // quarantining files the store does not recognize would let it rename
        // arbitrary neighbours out of a shared directory.
        #expect(FileManager.default.fileExists(
            atPath: dir.appendingPathComponent(names[1]).path))
    }

    @Test("authored near-max header sequence throws tamper, never traps append")
    func hostileMaxHeaderSequenceIsTamperNotCrash() throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        // A header-only sole segment claiming firstSequence = UInt64.max has
        // no entry to contradict it. Pre-guard, recovery ACCEPTED it, poisoned
        // baseSequence, and the first honest append trapped on `+ 1`; the
        // contract is a tamper verdict at open.
        let headerJSON = #"{"formatVersion":1,"segmentIndex":1,"# +
            #""firstSequence":18446744073709551615,"priorHead":""}"#
        let payload = Data(headerJSON.utf8)
        var record = Data()
        withUnsafeBytes(of: UInt32(payload.count).bigEndian) { record.append(contentsOf: $0) }
        record.append(payload)
        record.append(Data(SHA256.hash(data: payload)))
        try record.write(to: dir.appendingPathComponent("segment-00000001.tainlockaudit"))
        do {
            _ = try SecureAuditLog(persistingTo: dir)
            Issue.record("expected tamperEvident")
        } catch AuditStoreError.tamperEvident(let detail) {
            #expect(detail.contains("beyond any honest chain"))
        } catch {
            Issue.record("expected tamperEvident, got \(error)")
        }
    }
}

// MARK: - The gate's write-ahead / fail-closed contract

private struct PermissiveHost: TainlockHost {
    var isDeviceLocked: Bool { false }
    func requestConfirmation(summary: String) async -> Bool { true }
    func authenticate(reason: String) async -> Bool { true }
}

private struct FailingStore: DurableAuditing {
    struct DiskFull: Error {}
    func commit(_ entry: AuditEntry) async throws { throw DiskFull() }
}

private actor RecordingStore: DurableAuditing {
    var committed: [AuditEntry] = []
    func commit(_ entry: AuditEntry) async throws { committed.append(entry) }
}

@Suite("Gate durability — write-ahead commit and the trifecta fail-closed rule")
struct GateDurabilityTests {

    @Test("appendDurably reports notConfigured / committed / failed honestly")
    func appendDurablyOutcomes() async throws {
        let audit = AuditLog()
        #expect(await audit.appendDurably(sampleAuditEntry("a")) == .notConfigured)
        await audit.setDurableStore(RecordingStore())
        #expect(await audit.appendDurably(sampleAuditEntry("b")) == .committed)
        await audit.setDurableStore(FailingStore())
        guard case .failed = await audit.appendDurably(sampleAuditEntry("c")) else {
            Issue.record("expected .failed")
            return
        }
        #expect(await audit.failedDurableCommits == 1)
    }

    @Test("The admission record is durably committed BEFORE the body runs")
    func commitPrecedesBody() async throws {
        let store = RecordingStore()
        let audit = AuditLog()
        await audit.setDurableStore(store)
        let tainlock = Tainlock(policy: Policy(rules: []), host: PermissiveHost(), audit: audit)
        try await tainlock.guardAction(
            intent: "SendReport",
            capabilities: [.externalSideEffect],
            inputs: [.trusted],
            summary: "send the report"
        ) {
            // The decision is not "done" until it is logged: by the time the
            // body observes the world, its admission is already on the store.
            let committed = await store.committed
            #expect(committed.count == 1)
            #expect(committed.first?.intentName == "SendReport")
            #expect(committed.first?.outcome == .allowed)
        }
    }

    @Test("An admitted lethal-trifecta action is DENIED when its record cannot be durably committed")
    func unloggableTrifectaDeniedFailClosed() async throws {
        let audit = AuditLog()
        await audit.setDurableStore(FailingStore())
        let tainlock = Tainlock(policy: Policy(rules: []), host: PermissiveHost(), audit: audit)
        var bodyRan = false
        do {
            try await tainlock.guardAction(
                intent: "SummarizeAndSend",
                capabilities: .lethalTrifecta,
                inputs: [.trusted],
                summary: "summarize inbox and send"
            ) { bodyRan = true }
            Issue.record("expected auditUnavailable")
        } catch TainlockError.auditUnavailable {
            // expected: evidence outranks availability above the trifecta line
        }
        #expect(!bodyRan)
        // The in-memory stream still tells the story: the admission entry,
        // then the fail-closed denial with its audit-durability note.
        let recent = await audit.recent(10)
        #expect(recent.last?.outcome == .denied)
        #expect(recent.last?.provenance.contains { $0.hasPrefix("audit-durability:") } == true)
    }

    @Test("A NON-trifecta action proceeds on a failed commit — availability wins below the trifecta line")
    func nonTrifectaProceedsOnFailedCommit() async throws {
        let audit = AuditLog()
        await audit.setDurableStore(FailingStore())
        let tainlock = Tainlock(policy: Policy(rules: []), host: PermissiveHost(), audit: audit)
        var bodyRan = false
        try await tainlock.guardAction(
            intent: "OpenNote",
            capabilities: [.mutatesLocalState],
            inputs: [.trusted],
            summary: "open the note"
        ) { bodyRan = true }
        #expect(bodyRan)
        #expect(await audit.failedDurableCommits == 1)
    }

    @Test("Wiring an IN-MEMORY SecureAuditLog as the durable store fails loudly, not silently")
    func inMemoryLogRefusesToPlayDurable() async throws {
        let audit = AuditLog()
        await audit.setDurableStore(SecureAuditLog())   // misconfiguration
        let tainlock = Tainlock(policy: Policy(rules: []), host: PermissiveHost(), audit: audit)
        do {
            try await tainlock.guardAction(
                intent: "SummarizeAndSend",
                capabilities: .lethalTrifecta,
                inputs: [.trusted],
                summary: "summarize inbox and send"
            ) { }
            Issue.record("expected auditUnavailable — memory must not pass as durable")
        } catch TainlockError.auditUnavailable(let reason) {
            #expect(reason.contains("notPersistent"))
        }
    }

    @Test("End to end: a gated decision survives process 'death' and re-verifies from disk")
    func decisionSurvivesRestart() async throws {
        let dir = freshDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        do {
            let durable = try SecureAuditLog(persistingTo: dir)
            let audit = AuditLog()
            await audit.setDurableStore(durable)
            let tainlock = Tainlock(policy: Policy(rules: []), host: PermissiveHost(), audit: audit)
            try await tainlock.guardAction(
                intent: "SendEmail",
                capabilities: .lethalTrifecta,
                inputs: [.userProvided],
                summary: "send the email"
            ) { }
        }
        // "Restart": a brand-new log over the same directory.
        let reopened = try SecureAuditLog(persistingTo: dir)
        #expect(reopened.recovery?.state == .clean)
        #expect(await reopened.verify() == .valid(entries: 1))
        let entry = await reopened.snapshot().first
        #expect(entry?.payload.intentName == "SendEmail")
        #expect(entry?.payload.outcome == .allowed)
    }
}

// MARK: - Planted files must not be a permanent denial of service

@Suite("Audit store — an unlinkable file is quarantined, real tamper is not")
struct AuditStoreQuarantineTests {

    /// Build a real 3-entry chain, plant something, and relaunch.
    private func afterPlanting(
        _ plant: (URL) throws -> Void
    ) async throws -> (log: SecureAuditLog, dir: URL) {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("tainlock-plant-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            for i in 0..<3 { try await log.append(sampleAuditEntry("intent\(i)")) }
        }
        try plant(dir)
        return (try SecureAuditLog(persistingTo: dir), dir)
    }

    @Test(
        "A planted file cannot deny the store forever — it is set aside and announced",
        arguments: ["far-index segment", "symlink at a segment name", "FIFO at the writer lock"])
    func plantedFileIsQuarantinedNotFatal(plant: String) async throws {
        // Every one of these used to make `SecureAuditLog(persistingTo:)` throw
        // on EVERY subsequent launch. With no store, every lethal-trifecta
        // action is denied fail-closed — permanently — by anyone who can write
        // one file into the audit directory. That is a denial of service
        // wearing a fail-closed costume, and the emergency reserve already
        // refuses to be one ("blocking forensics must never become a way to
        // disable the ladder"); the segment store had no equivalent.
        let (log, _) = try await afterPlanting { dir in
            switch plant {
            case "far-index segment":
                FileManager.default.createFile(
                    atPath: dir.appendingPathComponent("segment-00000009.tainlockaudit").path,
                    contents: Data())
            case "symlink at a segment name":
                try FileManager.default.createSymbolicLink(
                    atPath: dir.appendingPathComponent("segment-00000009.tainlockaudit").path,
                    withDestinationPath: "/etc/hosts")
            default:
                let lock = dir.appendingPathComponent("tainlock-audit.lock")
                try? FileManager.default.removeItem(at: lock)
                #expect(mkfifo(lock.path, 0o600) == 0)
            }
        }
        // The store opened, the real history survived, and the chain verifies.
        try await log.append(sampleAuditEntry("after-plant"))
        #expect(await log.verify() == .valid(entries: 5))

        // And the anomaly is RECORDED — in the chain that continued, which is
        // more than a store that refuses to open can tell anyone.
        let packet = try SecureAuditLog.decodeEvidence(try await log.exportEvidence())
        let events = packet.entries.map(\.payload).filter { $0.outcome == .securityEvent }
        #expect(events.count == 1, "the quarantine was not announced exactly once")
        #expect(events.first?.provenance.contains { $0.hasPrefix("audit-store: ") } == true)
    }

    @Test("Real tamper INSIDE the recovered chain is still fatal")
    func tamperWithinTheChainStaysFatal() async throws {
        // The counterweight, and the reason this is not a blanket relaxation:
        // a fix that quarantined its way past a hash break would have converted
        // tamper-evidence into tamper-tolerance. Only files that cannot be
        // LINKED at all are set aside.
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("tainlock-tamper-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        do {
            let log = try SecureAuditLog(persistingTo: dir)
            for i in 0..<3 { try await log.append(sampleAuditEntry("intent\(i)")) }
        }
        let segment = try newestSegment(in: dir)
        var data = try Data(contentsOf: segment)
        let ranges = recordPayloadRanges(in: data)
        data[ranges[1].lowerBound + 5] ^= 0xFF
        try data.write(to: segment)

        #expect(throws: AuditStoreError.self) { try SecureAuditLog(persistingTo: dir) }
    }
}
