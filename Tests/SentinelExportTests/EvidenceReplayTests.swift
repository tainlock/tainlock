// SPDX-License-Identifier: Apache-2.0
//
//  EvidenceReplayTests.swift
//  SentinelExportTests
//
//  The replay contract: faithful reconstruction of an honest packet, and —
//  the adversarial half — correct SUSPECT labelling for tampered, truncated,
//  anchor-diverged, and mis-signed packets. Tampering is performed on the
//  exported JSON bytes, the exact surface an attacker who edits an evidence
//  file would touch.
//

import Foundation
import Testing
import Sentinel
import SentinelDetect
import SentinelExport

// MARK: - Fixtures

private func entry(
    _ name: String,
    at seconds: TimeInterval,
    capabilities: Capability = [.externalSideEffect],
    trust: TrustLevel = .untrusted,
    disposition: String = "deny",
    signals: [String] = [],
    provenance: [String] = [],
    outcome: AuditEntry.Outcome = .denied
) -> AuditEntry {
    AuditEntry(
        timestamp: Date(timeIntervalSince1970: seconds), intentName: name,
        capabilities: capabilities.rawValue, incomingTrust: trust,
        disposition: disposition, injectionSignals: signals, provenance: provenance,
        outcome: outcome)
}

/// allowed → denied-trifecta → confirmed → sink-overflow marker.
private func makeLog() async throws -> SecureAuditLog {
    let log = SecureAuditLog()
    try await log.append(entry("OpenNote", at: 1000, capabilities: [.mutatesLocalState],
                           trust: .trusted, disposition: "allow", outcome: .allowed))
    try await log.append(entry("SendEmail", at: 1010, capabilities: .lethalTrifecta,
                           outcome: .denied))
    try await log.append(entry("ShareFile", at: 1020, capabilities: [.externalSideEffect],
                           trust: .userProvided, disposition: "confirm", outcome: .confirmed))
    try await log.append(entry("sentinel.audit.sink-overflow", at: 1030, capabilities: [],
                           trust: .trusted, disposition: "sink-overflow",
                           outcome: .sinkOverflow))
    return log
}

private func exportPacketData(signer: (any AuditSigner)? = nil) async throws -> Data {
    let log = try await makeLog()
    if let signer { await log.configure(signer: signer) }
    return try await log.exportEvidence()
}

/// Edit the exported JSON in place — the attacker's-eye view of the packet.
private func mutatePacketJSON(
    _ data: Data, _ mutate: (inout [String: Any]) -> Void
) throws -> Data {
    var root = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    mutate(&root)
    return try JSONSerialization.data(withJSONObject: root)
}

// MARK: - Faithful reconstruction

@Suite("Evidence replay — honest packets")
struct EvidenceReplayFaithfulTests {

    @Test("round-trip reconstructs every event, in order, verified")
    func roundTrip() async throws {
        let data = try await exportPacketData()
        let timeline = try EvidenceReplay.replay(data)

        #expect(timeline.verification == .valid(entries: 4))
        #expect(timeline.signature == .absent)
        #expect(timeline.events.count == 4)
        #expect(timeline.events.map(\.intentName)
            == ["OpenNote", "SendEmail", "ShareFile", "sentinel.audit.sink-overflow"])
        #expect(timeline.events.map(\.sequence) == [0, 1, 2, 3])
        for event in timeline.events { #expect(event.integrity == .verified) }

        let denied = timeline.events[1]
        #expect(denied.isLethalTrifecta)
        #expect(denied.capabilities
            == ["readsPrivateData", "consumesUntrustedContent", "externalSideEffect"])
        #expect(denied.incomingTrust == .untrusted)
        #expect(denied.outcome == .denied)
        #expect(denied.timestamp == Date(timeIntervalSince1970: 1010))
        #expect(timeline.events[3].isEvidenceGap)
    }

    @Test("summary aggregates outcomes, trifecta refusals, and gaps")
    func summary() async throws {
        let timeline = try EvidenceReplay.replay(await exportPacketData())
        let summary = timeline.summary
        #expect(summary.totalEvents == 4)
        #expect(summary.byOutcome["denied"] == 1)
        #expect(summary.byOutcome["allowed"] == 1)
        #expect(summary.byDisposition["confirm"] == 1)
        #expect(summary.refusedLethalTrifecta == 1)
        #expect(summary.evidenceGaps == 1)
        #expect(summary.suspectEvents == 0)
        #expect(summary.distinctIntents
            == ["OpenNote", "SendEmail", "ShareFile", "sentinel.audit.sink-overflow"])
        #expect(summary.firstTimestamp == Date(timeIntervalSince1970: 1000))
        #expect(summary.lastTimestamp == Date(timeIntervalSince1970: 1030))
    }

    @Test("filters slice by intent and time window")
    func filters() async throws {
        let timeline = try EvidenceReplay.replay(await exportPacketData())
        #expect(timeline.events(forIntent: "SendEmail").count == 1)
        #expect(timeline.events(forIntent: "NoSuchIntent").isEmpty)
        let window = DateInterval(
            start: Date(timeIntervalSince1970: 1005), end: Date(timeIntervalSince1970: 1025))
        #expect(timeline.events(in: window).map(\.intentName) == ["SendEmail", "ShareFile"])
    }

    @Test("report renders status, summary, and timeline deterministically")
    func report() async throws {
        let data = try await exportPacketData()
        let timeline = try EvidenceReplay.replay(data)
        let report = timeline.report()
        #expect(report.contains("Chain verification: VALID (4 entries)"))
        #expect(report.contains("Head signature: absent"))
        #expect(report.contains("Refused lethal-trifecta attempts: 1"))
        #expect(report.contains("SendEmail"))
        #expect(report.contains("TRIFECTA"))
        #expect(report.contains("EVIDENCE-GAP"))
        #expect(report == timeline.report())

        let truncated = timeline.report(maxEvents: 2)
        #expect(truncated.contains("2 further events omitted"))
        #expect(!truncated.contains("ShareFile"))
    }

    @Test("matching external anchor keeps the chain valid")
    func matchingAnchor() async throws {
        let data = try await exportPacketData()
        let packet = try SecureAuditLog.decodeEvidence(data)
        let timeline = EvidenceReplay.replay(packet, anchorHead: packet.head)
        #expect(timeline.verification == .valid(entries: 4))
        #expect(timeline.summary.suspectEvents == 0)
    }
}

// MARK: - Adversarial packets

@Suite("Evidence replay — tampered and mis-signed packets")
struct EvidenceReplayAdversarialTests {

    @Test("edited entry breaks the chain there; the prefix stays verified")
    func tamperedEntry() async throws {
        let data = try await exportPacketData()
        let tampered = try mutatePacketJSON(data) { root in
            guard var entries = root["entries"] as? [[String: Any]],
                  var second = entries.indices.contains(1) ? entries[1] : nil,
                  var payload = second["payload"] as? [String: Any] else { return }
            payload["intentName"] = "SendEmail-INNOCUOUS"
            second["payload"] = payload
            entries[1] = second
            root["entries"] = entries
        }
        let timeline = try EvidenceReplay.replay(tampered)

        guard case .broken(let seq, _) = timeline.verification else {
            Issue.record("expected .broken, got \(timeline.verification)")
            return
        }
        #expect(seq == 1)
        #expect(timeline.events[0].integrity == .verified)
        for event in timeline.events[1...] {
            guard case .suspect = event.integrity else {
                Issue.record("event #\(event.sequence) should be suspect")
                return
            }
        }
        #expect(timeline.summary.suspectEvents == 3)
        #expect(timeline.report().contains("BROKEN at position 1"))
        #expect(timeline.report().contains("!! "))
    }

    @Test("truncating the newest entries is caught against the packet head")
    func truncatedTail() async throws {
        let data = try await exportPacketData()
        let truncated = try mutatePacketJSON(data) { root in
            guard var entries = root["entries"] as? [[String: Any]] else { return }
            entries.removeLast(2)
            root["entries"] = entries
        }
        let timeline = try EvidenceReplay.replay(truncated)
        // Internally consistent prefix, but it no longer terminates at the
        // packet's claimed head — every remaining event is suspect.
        guard case .divergedFromAnchor = timeline.verification else {
            Issue.record("expected .divergedFromAnchor, got \(timeline.verification)")
            return
        }
        #expect(timeline.summary.suspectEvents == timeline.events.count)
    }

    @Test("anchor mismatch marks the ENTIRE internally-consistent chain suspect")
    func anchorDivergence() async throws {
        let data = try await exportPacketData()
        let timeline = try EvidenceReplay.replay(
            data, anchorHead: String(repeating: "ab", count: 32))
        guard case .divergedFromAnchor = timeline.verification else {
            Issue.record("expected .divergedFromAnchor, got \(timeline.verification)")
            return
        }
        #expect(timeline.summary.suspectEvents == 4)
        #expect(timeline.report().contains("DIVERGED FROM ANCHORED HEAD"))
    }

    @Test("anchor divergence on a rotation-pruned packet names the ABSOLUTE sequence")
    func anchorDivergenceCoordinateIsAbsolute() async throws {
        let data = try await exportPacketData()
        // Shape the packet the way segment rotation does: the oldest entries
        // pruned, `priorHead` claiming the pruned predecessor's head, the
        // survivors keeping their original sequences.
        let pruned = try mutatePacketJSON(data) { root in
            guard var entries = root["entries"] as? [[String: Any]],
                  entries.count == 4,
                  let newStartingPrev = entries[2]["prevHash"] as? String else { return }
            entries.removeFirst(2)
            root["entries"] = entries
            root["priorHead"] = newStartingPrev
        }
        // The pruned packet is internally consistent…
        let packet = try SecureAuditLog.decodeEvidence(pruned)
        #expect(packet.verifyChain() == .valid(entries: 2))
        let firstSequence = try #require(packet.entries.first).sequence

        // …so a foreign anchor must report the divergence at the coordinate
        // one past the last entry's SEQUENCE — the convention every other
        // producer of this case uses — not at the bare array count.
        let timeline = try EvidenceReplay.replay(
            pruned, anchorHead: String(repeating: "ab", count: 32))
        guard case .divergedFromAnchor(let atSequence) = timeline.verification else {
            Issue.record("expected .divergedFromAnchor, got \(timeline.verification)")
            return
        }
        #expect(atSequence == firstSequence + UInt64(packet.entries.count))
        #expect(atSequence == 4)
        #expect(timeline.summary.suspectEvents == 2)
    }

    @Test("a broken chain with an anchor supplied marks EVERY event suspect")
    func brokenChainWithAnchorSuspectsEverything() async throws {
        let data = try await exportPacketData()
        let genuineHead = try SecureAuditLog.decodeEvidence(data).head
        // The rewrite-then-self-corrupt gambit: an attacker who fabricates
        // history and deliberately corrupts their own tail must not earn a
        // `verified` prefix that the intact rewrite (caught by the anchor
        // mismatch) would never get.
        let tampered = try mutatePacketJSON(data) { root in
            guard var entries = root["entries"] as? [[String: Any]],
                  var second = entries.indices.contains(1) ? entries[1] : nil,
                  var payload = second["payload"] as? [String: Any] else { return }
            payload["intentName"] = "SendEmail-INNOCUOUS"
            second["payload"] = payload
            entries[1] = second
            root["entries"] = entries
        }
        let timeline = try EvidenceReplay.replay(tampered, anchorHead: genuineHead)

        // The verdict stays .broken — the strictest observation about the
        // chain itself — but the anchor widens suspicion to the whole array.
        guard case .broken(let seq, _) = timeline.verification else {
            Issue.record("expected .broken, got \(timeline.verification)")
            return
        }
        #expect(seq == 1)
        #expect(timeline.summary.suspectEvents == timeline.events.count)
        for event in timeline.events {
            guard case .suspect(let reason) = event.integrity else {
                Issue.record("event #\(event.position) should be suspect")
                return
            }
            #expect(reason.contains("anchor"))
        }
        let report = timeline.report()
        #expect(report.contains("ALL events are SUSPECT"))
        #expect(!report.contains("Events from position 1 onward are SUSPECT"))
    }

    @Test("a gutted packet claiming a fully pruned window reads as evidence absence")
    func guttedPacketIsLabelledEvidenceAbsence() async throws {
        let data = try await exportPacketData()
        let genuineHead = try SecureAuditLog.decodeEvidence(data).head
        // Strip ALL entries and claim they were pruned: `priorHead` set to
        // the genuine head makes the empty chain verify AND match a genuine
        // external anchor. The verdict is honest — there is nothing left to
        // falsify — so the report is where the absence must be loud.
        let gutted = try mutatePacketJSON(data) { root in
            root["entries"] = [[String: Any]]()
            root["priorHead"] = genuineHead
        }
        let timeline = try EvidenceReplay.replay(gutted, anchorHead: genuineHead)
        #expect(timeline.verification == .valid(entries: 0))
        #expect(timeline.events.isEmpty)
        let report = timeline.report()
        #expect(report.contains("0 entries"))
        #expect(report.contains("evidence ABSENCE"))
        #expect(!report.contains("Chain verification: VALID (0 entries)\n"))
    }

    @Test("a prefix-stripped packet's report reveals the non-genesis start")
    func prefixStrippedPacketRevealsStartCoordinate() async throws {
        let data = try await exportPacketData()
        let genuineHead = try SecureAuditLog.decodeEvidence(data).head
        // Remove the oldest two entries (say, the `allowed` decisions an
        // attacker wants forgotten) and blame rotation. The survivors chain
        // correctly, the head is genuine, so verification AND a genuine
        // anchor both pass — the start coordinate is the only visible trace.
        let stripped = try mutatePacketJSON(data) { root in
            guard var entries = root["entries"] as? [[String: Any]],
                  entries.count == 4,
                  let newStartingPrev = entries[2]["prevHash"] as? String else { return }
            entries.removeFirst(2)
            root["entries"] = entries
            root["priorHead"] = newStartingPrev
        }
        let timeline = try EvidenceReplay.replay(stripped, anchorHead: genuineHead)
        #expect(timeline.verification == .valid(entries: 2))
        #expect(timeline.summary.suspectEvents == 0)
        let report = timeline.report()
        #expect(report.contains("Chain begins at sequence 2"))
        #expect(report.contains("self-asserted"))
        // A genesis packet must NOT carry the pruning line.
        let genesis = try EvidenceReplay.replay(data)
        #expect(!genesis.report().contains("Chain begins at sequence"))
    }

    @Test("signed packet self-verifies; a forged signature is invalid")
    func signatures() async throws {
        let signed = try await exportPacketData(signer: SoftwareSigner())
        let honest = try EvidenceReplay.replay(signed)
        #expect(honest.signature == .selfConsistent(backend: .software))

        // Swap in a signature the embedded key never produced.
        let forged = try mutatePacketJSON(signed) { root in
            root["signature"] = Data(repeating: 0x41, count: 64).base64EncodedString()
        }
        #expect(try EvidenceReplay.replay(forged).signature == .invalid)
    }

    @Test("pinned key verifies the honest signer and rejects everyone else")
    func pinnedKey() async throws {
        let signer = SoftwareSigner()
        let data = try await exportPacketData(signer: signer)

        let pinned = try EvidenceReplay.replay(
            data, trustedPublicKey: signer.publicKey, expectedBackend: .software)
        #expect(pinned.signature == .verifiedAgainstPinnedKey(backend: .software))

        // Wrong pinned key: fail closed even though the packet self-verifies.
        let wrongKey = SoftwareSigner().publicKey
        let mismatch = try EvidenceReplay.replay(
            data, trustedPublicKey: wrongKey, expectedBackend: .software)
        #expect(mismatch.signature == .invalid)

        // Wrong expected backend: a mislabelled packet must not pass.
        let wrongBackend = try EvidenceReplay.replay(
            data, trustedPublicKey: signer.publicKey, expectedBackend: .secureEnclave)
        #expect(wrongBackend.signature == .invalid)

        // Half a pin is not a pin.
        let halfPin = try EvidenceReplay.replay(data, trustedPublicKey: signer.publicKey)
        #expect(halfPin.signature == .invalid)

        // Pinning caller + unsigned packet: the expectation fails closed.
        let unsigned = try await exportPacketData()
        let unsignedPinned = try EvidenceReplay.replay(
            unsigned, trustedPublicKey: signer.publicKey, expectedBackend: .software)
        #expect(unsignedPinned.signature == .invalid)
    }

    @Test("garbage bytes throw instead of returning an empty timeline")
    func garbageInput() {
        #expect(throws: (any Error).self) {
            _ = try EvidenceReplay.replay(Data("not a packet".utf8))
        }
    }

    @Test("crafted intent names cannot forge report lines")
    func reportInjection() async throws {
        let log = SecureAuditLog()
        let forged = "Innocent\n!! #99 2026-01-01T00:00:00Z EvilIntent [] trust=trusted allow → allowed"
        try await log.append(entry(forged, at: 1000))
        try await log.append(entry("Real\u{202E}bidi", at: 1010, disposition: "deny\nfake-line"))
        let timeline = try EvidenceReplay.replay(try await log.exportEvidence())
        let report = timeline.report()
        // The payload string survives untouched in `events`; only the report
        // rendering neutralizes control/format characters.
        #expect(timeline.events[0].intentName == forged)
        #expect(!report.contains("\n!! #99"))
        #expect(!report.contains("\u{202E}"))
        #expect(!report.contains("\nfake-line"))
    }

    @Test("a crafted disposition cannot forge summary counts")
    func reportDelimiterInjection() async throws {
        let log = SecureAuditLog()
        // No control characters, so `safe(_:)` alone lets this through: the
        // forgery is built from the summary line's OWN delimiters.
        try await log.append(entry("SendEmail", at: 1000, disposition: "allow=500, deny"))
        let timeline = try EvidenceReplay.replay(try await log.exportEvidence())
        let report = timeline.report()

        // The packet is honest — nothing is suspect — so no `!!` warns the
        // analyst that this line is fiction.
        #expect(timeline.summary.suspectEvents == 0)
        #expect(!report.contains("Dispositions: allow=500, deny=1"))
        #expect(report.contains(#"Dispositions: "allow=500, deny"=1"#))
        // The raw value stays intact for programmatic analysis.
        #expect(timeline.events[0].disposition == "allow=500, deny")
    }

    @Test("a crafted injection signal cannot forge a timeline field")
    func signalDelimiterInjection() async throws {
        let log = SecureAuditLog()
        try await log.append(entry("SendEmail", at: 1000, signals: ["a],  forged=[b"]))
        let report = try EvidenceReplay.replay(try await log.exportEvidence()).report()
        #expect(!report.contains("forged=[b]"))
        #expect(report.contains(#"signals=["a],  forged=[b"]"#))
    }

    @Test("renumbered entries are cited by position, not by their own claim")
    func renumberedSequenceIsNotNavigable() async throws {
        let data = try await exportPacketData()
        // `sequence` is hash-covered, so editing it breaks the chain at that
        // entry — and simultaneously makes the entry lie about where it sits.
        let tampered = try mutatePacketJSON(data) { root in
            guard var entries = root["entries"] as? [[String: Any]],
                  var third = entries.indices.contains(2) ? entries[2] : nil else { return }
            third["sequence"] = 1
            entries[2] = third
            root["entries"] = entries
        }
        let timeline = try EvidenceReplay.replay(tampered)

        guard case .broken(let position, _) = timeline.verification else {
            Issue.record("expected .broken, got \(timeline.verification)")
            return
        }
        #expect(position == 2)
        #expect(timeline.events.map(\.position) == [0, 1, 2, 3])
        #expect(timeline.events.map(\.sequence) == [0, 1, 1, 3])
        #expect(timeline.events[2].sequenceIsInconsistent)
        #expect(!timeline.events[0].sequenceIsInconsistent)

        let report = timeline.report()
        // The analyst is sent to a position that exists exactly once...
        #expect(report.contains("BROKEN at position 2"))
        #expect(report.contains("Events from position 2 onward are SUSPECT"))
        // ...rather than to "sequence 2", which no line reports, while two
        // lines would have claimed to be #1.
        #expect(!report.contains("at sequence 2"))
        #expect(report.contains("SEQ-RENUMBERED(claims 1)"))
        #expect(timeline.events[2].integrity != .verified)
    }

    @Test("hostile near-max first sequence saturates instead of trapping")
    func hostileMaxFirstSequenceDoesNotTrap() async throws {
        let data = try await exportPacketData()
        // The coordinate base is self-asserted (entries[0].sequence). A crafted
        // near-max value must not crash the verifier or the replayer with a
        // UInt64 overflow trap — it must come back as an ordinary broken chain.
        let tampered = try mutatePacketJSON(data) { root in
            guard var entries = root["entries"] as? [[String: Any]],
                  var first = entries.first else { return }
            first["sequence"] = NSNumber(value: UInt64.max)
            entries[0] = first
            root["entries"] = entries
        }
        let timeline = try EvidenceReplay.replay(tampered)

        // `sequence` is hash-covered, so the edit breaks the chain at entry 0
        // and every event is suspect — reported, not trapped.
        guard case .broken = timeline.verification else {
            Issue.record("expected .broken, got \(timeline.verification)")
            return
        }
        #expect(timeline.events.allSatisfy { $0.integrity != .verified })
        // Expected sequences saturate at .max past the first entry, and the
        // saturated expectation still flags the later entries as inconsistent.
        #expect(timeline.events.first?.expectedSequence == UInt64.max)
        #expect(timeline.events.dropFirst().allSatisfy { $0.expectedSequence == UInt64.max })
        #expect(timeline.events.dropFirst().allSatisfy { $0.sequenceIsInconsistent })
        #expect(timeline.report().contains("BROKEN at position 0"))
    }

    @Test("report window sweeps min/max under non-monotonic payload clocks")
    func nonMonotonicWindow() async throws {
        // A clock adjustment between decisions: chain order 2000 → 1500.
        let log = SecureAuditLog()
        try await log.append(entry("Later", at: 2000))
        try await log.append(entry("Earlier", at: 1500))
        let timeline = try EvidenceReplay.replay(try await log.exportEvidence())
        // Summary keeps chain order (documented); the report window must not
        // run backwards.
        #expect(timeline.summary.firstTimestamp == Date(timeIntervalSince1970: 2000))
        #expect(timeline.summary.lastTimestamp == Date(timeIntervalSince1970: 1500))
        #expect(timeline.report().contains(
            "Window: 1970-01-01T00:25:00Z — 1970-01-01T00:33:20Z"))
    }

    @Test("non-positive maxEvents renders nothing and counts omissions correctly")
    func maxEventsClamp() async throws {
        let timeline = try EvidenceReplay.replay(await exportPacketData())
        let report = timeline.report(maxEvents: -3)
        #expect(report.contains("… 4 further events omitted"))
        #expect(!report.contains("#0"))
    }
}

// MARK: - A refused-after-admission decision must never replay as an execution

@Suite("Replay — superseded admissions are not executions")
struct SupersededAdmissionReplayTests {

    /// The exact chain shape the gate writes when it admits and then refuses:
    /// an admission entry, followed by a refusal carrying the SAME decision id
    /// and an explicit `supersedes-admission:` note.
    private func supersededChain() async throws -> SecureAuditLog {
        let log = SecureAuditLog()
        let decision = "decision: 6f1a2c4e-0000-4000-8000-000000000001"
        try await log.append(entry("SendMoney", at: 2000, capabilities: .lethalTrifecta,
                                   trust: .untrusted, disposition: "confirm",
                                   provenance: [decision], outcome: .confirmed))
        try await log.append(entry("SendMoney", at: 2001, capabilities: .lethalTrifecta,
                                   trust: .untrusted, disposition: "confirm",
                                   provenance: [decision,
                                                "supersedes-admission: confirmed — the gate "
                                                    + "admitted, then refused before the body ran"],
                                   outcome: .staleDecision))
        return log
    }

    @Test("A superseded admission does not read as an execution")
    func supersededAdmissionIsNotAnExecution() async throws {
        let packet = try await supersededChain().exportEvidence()
        let timeline = try EvidenceReplay.replay(packet)

        let admission = try #require(timeline.events.first { $0.outcome == .confirmed })
        #expect(admission.wasSuperseded)
        #expect(admission.didExecute == false,
                "a refused action replays as executed — the worst direction for an evidence layer")
        #expect(admission.effectiveOutcome == .invalidatedBeforeExecution)

        // And in the aggregate an incident report opens with.
        #expect(timeline.summary.byOutcome["confirmed"] == nil,
                "the superseded admission was still tallied as confirmed")
        #expect(timeline.summary.refusedLethalTrifecta == 2,
                "the refused trifecta action was not counted as refused")
    }

    @Test("An honest admission with no superseding entry still reads as an execution")
    func unsupersededAdmissionStillExecutes() async throws {
        // The counterweight. A fix that marked every admission superseded would
        // satisfy the test above and destroy the timeline's meaning.
        let packet = try await makeLog().exportEvidence()
        let timeline = try EvidenceReplay.replay(packet)
        let confirmed = try #require(timeline.events.first { $0.outcome == .confirmed })
        #expect(confirmed.wasSuperseded == false)
        #expect(confirmed.didExecute)
        #expect(timeline.summary.byOutcome["confirmed"] == 1)
    }

    @Test("Supersession is scoped to the decision that declared it")
    func supersessionDoesNotLeakAcrossDecisions() async throws {
        // Two decisions on ONE intent: only the one whose refusal names it is
        // superseded. Before the per-decision id existed this could not even be
        // expressed — every invocation of an intent shared one identifier.
        let log = SecureAuditLog()
        let refused = "decision: 6f1a2c4e-0000-4000-8000-00000000000a"
        let executed = "decision: 6f1a2c4e-0000-4000-8000-00000000000b"
        try await log.append(entry("SendMoney", at: 3000, disposition: "confirm",
                                   provenance: [refused], outcome: .confirmed))
        try await log.append(entry("SendMoney", at: 3001, disposition: "confirm",
                                   provenance: [executed], outcome: .confirmed))
        try await log.append(entry("SendMoney", at: 3002, disposition: "confirm",
                                   provenance: [refused, "supersedes-admission: confirmed"],
                                   outcome: .staleDecision))
        let timeline = try EvidenceReplay.replay(try await log.exportEvidence())
        let admissions = timeline.events.filter { $0.outcome == .confirmed }
        #expect(admissions.count == 2)
        #expect(admissions.filter { $0.wasSuperseded }.count == 1)
        #expect(admissions.filter { $0.didExecute }.count == 1)
    }
}
