// SPDX-License-Identifier: Apache-2.0
//
//  OTelExporterTests.swift
//  SentinelExportTests
//
//  The export contract: OTLP/JSON well-formedness (the parts a collector
//  actually validates — hex IDs, string-encoded int64s, enum numbers),
//  faithful field carriage, determinism, and honest loss markers.
//

import Foundation
import Testing
import Sentinel
import SentinelDetect
@testable import SentinelExport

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
        disposition: disposition, injectionSignals: signals,
        provenance: provenance, outcome: outcome)
}

/// A small mixed chain: an allowed action, a denied trifecta attempt, and a
/// sink-overflow loss marker.
private func makeChain() async throws -> SecureAuditLog {
    let log = SecureAuditLog()
    try await log.append(entry("OpenNote", at: 1000, capabilities: [.mutatesLocalState],
                           trust: .trusted, disposition: "allow", outcome: .allowed))
    try await log.append(entry("SendEmail", at: 1010, capabilities: .lethalTrifecta,
                           signals: ["bidi-controls"], provenance: ["origin: mail"],
                           outcome: .denied))
    try await log.append(entry("sentinel.audit.sink-overflow", at: 1020, capabilities: [],
                           trust: .trusted, disposition: "sink-overflow",
                           provenance: ["3 audit entries shed undelivered"],
                           outcome: .sinkOverflow))
    return log
}

// MARK: - JSON navigation helpers

private func decodeSpans(_ data: Data) throws -> (resource: [String: Any], scope: [String: Any], spans: [[String: Any]]) {
    let root = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    let resourceSpans = try #require(root["resourceSpans"] as? [[String: Any]])
    #expect(resourceSpans.count == 1)
    let first = try #require(resourceSpans.first)
    let resource = try #require(first["resource"] as? [String: Any])
    let scopeSpans = try #require(first["scopeSpans"] as? [[String: Any]])
    #expect(scopeSpans.count == 1)
    let scopeEntry = try #require(scopeSpans.first)
    let scope = try #require(scopeEntry["scope"] as? [String: Any])
    let spans = try #require(scopeEntry["spans"] as? [[String: Any]])
    return (resource, scope, spans)
}

private func attribute(_ key: String, in span: [String: Any]) -> [String: Any]? {
    guard let attributes = span["attributes"] as? [[String: Any]] else { return nil }
    guard let match = attributes.first(where: { $0["key"] as? String == key }) else { return nil }
    return match["value"] as? [String: Any]
}

private func stringAttribute(_ key: String, in span: [String: Any]) -> String? {
    attribute(key, in: span)?["stringValue"] as? String
}

private let hexDigits = Set("0123456789abcdef")
private func isLowercaseHex(_ s: String, length: Int) -> Bool {
    s.count == length && s.allSatisfy { hexDigits.contains($0) }
}

// MARK: - Tests

@Suite("OTel GenAI span export")
struct OTelExporterTests {

    @Test("envelope is well-formed OTLP/JSON with valid IDs and times")
    func wellFormedEnvelope() async throws {
        let log = try await makeChain()
        let data = try OTelGenAIExporter.spansJSON(for: await log.snapshot())
        let (resource, scope, spans) = try decodeSpans(data)

        // Resource + scope identity.
        let resourceAttrs = try #require(resource["attributes"] as? [[String: Any]])
        #expect(resourceAttrs.contains {
            $0["key"] as? String == "service.name"
                && ($0["value"] as? [String: Any])?["stringValue"] as? String == "sentinel"
        })
        #expect(scope["name"] as? String == "sentinel-export")

        // 3 entries ⇒ 1 root + 3 decision spans.
        #expect(spans.count == 4)

        // IDs: 32-hex trace, 16-hex span, one shared trace, unique span IDs.
        let traceIDs = Set(spans.compactMap { $0["traceId"] as? String })
        #expect(traceIDs.count == 1)
        for id in traceIDs { #expect(isLowercaseHex(id, length: 32)) }
        let spanIDs = spans.compactMap { $0["spanId"] as? String }
        #expect(Set(spanIDs).count == spans.count)
        for id in spanIDs { #expect(isLowercaseHex(id, length: 16)) }

        // Every decision span is a child of the root; the root has no parent.
        let root = try #require(spans.first { $0["name"] as? String == "sentinel.audit_chain" })
        let rootID = try #require(root["spanId"] as? String)
        #expect(root["parentSpanId"] == nil)
        for span in spans where span["name"] as? String != "sentinel.audit_chain" {
            #expect(span["parentSpanId"] as? String == rootID)
        }

        // Timestamps: OTLP encodes uint64 nanos as decimal strings.
        for span in spans {
            let start = try #require(span["startTimeUnixNano"] as? String)
            let end = try #require(span["endTimeUnixNano"] as? String)
            let startNanos = try #require(UInt64(start))
            let endNanos = try #require(UInt64(end))
            #expect(endNanos >= startNanos)
        }
        #expect(root["startTimeUnixNano"] as? String == String(UInt64(1000) * 1_000_000_000))
        #expect(root["endTimeUnixNano"] as? String == String(UInt64(1020) * 1_000_000_000))

        // Span kind is the INTERNAL enum number.
        for span in spans { #expect(span["kind"] as? Int == 1) }
    }

    @Test("decision spans carry every audit field and honest statuses")
    func fieldCarriage() async throws {
        let log = try await makeChain()
        let snapshot = await log.snapshot()
        let data = try OTelGenAIExporter.spansJSON(for: snapshot)
        let (_, _, spans) = try decodeSpans(data)

        let allowed = try #require(spans.first { $0["name"] as? String == "execute_tool OpenNote" })
        #expect(stringAttribute("gen_ai.operation.name", in: allowed) == "execute_tool")
        #expect(stringAttribute("gen_ai.tool.name", in: allowed) == "OpenNote")
        #expect(stringAttribute("sentinel.outcome", in: allowed) == "allowed")
        #expect((allowed["status"] as? [String: Any])?["code"] as? Int == 1)
        #expect(attribute("error.type", in: allowed) == nil)

        let denied = try #require(spans.first { $0["name"] as? String == "execute_tool SendEmail" })
        #expect(stringAttribute("sentinel.disposition", in: denied) == "deny")
        #expect(stringAttribute("sentinel.incoming_trust", in: denied) == "untrusted")
        #expect(stringAttribute("error.type", in: denied) == "denied")
        #expect((denied["status"] as? [String: Any])?["code"] as? Int == 2)
        #expect(attribute("sentinel.lethal_trifecta", in: denied)?["boolValue"] as? Bool == true)
        // int64 attributes are decimal strings per proto3 JSON.
        #expect(attribute("sentinel.capabilities.raw", in: denied)?["intValue"] as? String
            == String(Capability.lethalTrifecta.rawValue))
        let capsArray = try #require(
            attribute("sentinel.capabilities", in: denied)?["arrayValue"] as? [String: Any])
        let capValues = try #require(capsArray["values"] as? [[String: Any]])
        #expect(capValues.compactMap { $0["stringValue"] as? String }
            == ["readsPrivateData", "consumesUntrustedContent", "externalSideEffect"])
        let signals = try #require(
            attribute("sentinel.injection_signals", in: denied)?["arrayValue"] as? [String: Any])
        #expect((signals["values"] as? [[String: Any]])?.first?["stringValue"] as? String
            == "bidi-controls")

        // Chain position rides on every decision span.
        #expect(attribute("sentinel.chain.sequence", in: denied)?["intValue"] as? String == "1")
        #expect(stringAttribute("sentinel.chain.hash", in: denied) == snapshot[1].hash)
        #expect(stringAttribute("sentinel.chain.prev_hash", in: denied) == snapshot[0].hash)

        // The loss marker is flagged, not smoothed over.
        let gap = try #require(spans.first {
            ($0["name"] as? String)?.contains("sink-overflow") == true
        })
        #expect(attribute("sentinel.evidence_gap", in: gap)?["boolValue"] as? Bool == true)
        #expect((gap["status"] as? [String: Any])?["code"] as? Int == 2)
    }

    @Test("export is deterministic — same chain, identical bytes")
    func deterministic() async throws {
        let log = try await makeChain()
        let snapshot = await log.snapshot()
        let first = try OTelGenAIExporter.spansJSON(for: snapshot)
        let second = try OTelGenAIExporter.spansJSON(for: snapshot)
        #expect(first == second)
    }

    @Test("empty chain produces a valid envelope with no spans")
    func emptyChain() throws {
        let data = try OTelGenAIExporter.spansJSON(for: [])
        let (_, _, spans) = try decodeSpans(data)
        #expect(spans.isEmpty)
    }

    @Test("packet overload surfaces signing metadata on the root span")
    func packetSigningMetadata() async throws {
        let log = try await makeChain()
        await log.configure(signer: SoftwareSigner())
        let packet = try SecureAuditLog.decodeEvidence(try await log.exportEvidence())
        let data = try OTelGenAIExporter.spansJSON(for: packet)
        let (_, _, spans) = try decodeSpans(data)
        let root = try #require(spans.first { $0["name"] as? String == "sentinel.audit_chain" })
        #expect(attribute("sentinel.evidence.signed", in: root)?["boolValue"] as? Bool == true)
        #expect(stringAttribute("sentinel.evidence.signing_backend", in: root)
            == SigningBackend.software.rawValue)
        #expect(stringAttribute("sentinel.chain.head", in: root) == packet.head)
        #expect(attribute("sentinel.chain.length", in: root)?["intValue"] as? String == "3")
        // In an honest packet the claimed head equals the entry-derived head.
        #expect(stringAttribute("sentinel.evidence.claimed_head", in: root) == packet.head)
    }

    @Test("truncated packet's claimed head survives translation for backend alerts")
    func claimedHeadMismatchSurfaces() async throws {
        let log = try await makeChain()
        let exported = try await log.exportEvidence()
        var root = try #require(
            try JSONSerialization.jsonObject(with: exported) as? [String: Any])
        var entries = try #require(root["entries"] as? [[String: Any]])
        entries.removeLast() // truncate; the claimed head field is left as-is
        root["entries"] = entries
        let packet = try SecureAuditLog.decodeEvidence(
            try JSONSerialization.data(withJSONObject: root))

        let (_, _, spans) = try decodeSpans(try OTelGenAIExporter.spansJSON(for: packet))
        let rootSpan = try #require(spans.first { $0["name"] as? String == "sentinel.audit_chain" })
        let chainHead = try #require(stringAttribute("sentinel.chain.head", in: rootSpan))
        let claimedHead = try #require(stringAttribute("sentinel.evidence.claimed_head", in: rootSpan))
        // The discrepancy an exported-anyway tampered packet must not hide.
        #expect(claimedHead == packet.head)
        #expect(chainHead != claimedHead)
    }

    @Test("a packet gutted to zero entries still renders its claimed head")
    func fullyTruncatedPacketStillSurfacesClaimedHead() async throws {
        let log = try await makeChain()
        let exported = try await log.exportEvidence()
        var root = try #require(
            try JSONSerialization.jsonObject(with: exported) as? [String: Any])
        root["entries"] = [] // the maximal truncation; `head` left as signed
        let gutted = try SecureAuditLog.decodeEvidence(
            try JSONSerialization.data(withJSONObject: root))

        let (_, _, spans) = try decodeSpans(try OTelGenAIExporter.spansJSON(for: gutted))
        let rootSpan = try #require(spans.first { $0["name"] as? String == "sentinel.audit_chain" })
        // Rendering nothing here would make a gutted signed packet look exactly
        // like an honest empty chain — the one comparison left to alert on is
        // the head it still claims against the "" its (absent) entries derive.
        #expect(stringAttribute("sentinel.chain.head", in: rootSpan) == "")
        #expect(stringAttribute("sentinel.evidence.claimed_head", in: rootSpan) == gutted.head)
        #expect(gutted.head != "")
        #expect(spans.count == 1)
    }

    @Test("an honestly empty packet claims the empty head — no false alarm")
    func honestlyEmptyPacketMatchesItsOwnHead() async throws {
        let packet = try SecureAuditLog.decodeEvidence(
            try await SecureAuditLog().exportEvidence())

        let (_, _, spans) = try decodeSpans(try OTelGenAIExporter.spansJSON(for: packet))
        let rootSpan = try #require(spans.first { $0["name"] as? String == "sentinel.audit_chain" })
        #expect(stringAttribute("sentinel.chain.head", in: rootSpan)
            == stringAttribute("sentinel.evidence.claimed_head", in: rootSpan))
    }

    @Test("a growing chain re-exports a same-trace root that never collides")
    func rootSpanIDTracksChainExtent() async throws {
        let log = try await makeChain()
        let (_, _, early) = try decodeSpans(
            try OTelGenAIExporter.spansJSON(for: await log.snapshot()))
        try await log.append(entry("ShareFile", at: 1030, outcome: .blockedByEgress))
        let (_, _, grown) = try decodeSpans(
            try OTelGenAIExporter.spansJSON(for: await log.snapshot()))

        let earlyRoot = try #require(early.first { $0["name"] as? String == "sentinel.audit_chain" })
        let grownRoot = try #require(grown.first { $0["name"] as? String == "sentinel.audit_chain" })
        // Same genesis ⇒ same trace, so the two exports stitch together...
        #expect(earlyRoot["traceId"] as? String == grownRoot["traceId"] as? String)
        // ...but the roots disagree on chain.head/length, so they must not
        // share a span ID: (traceId, spanId) is the backend's uniqueness key,
        // and it would keep one arbitrarily — a stale "length = 3" sitting
        // above four children.
        #expect(earlyRoot["spanId"] as? String != grownRoot["spanId"] as? String)
        // The decision spans stay index-keyed, so re-ingesting is still idempotent.
        let earlyDecisions = early.filter { $0["name"] as? String != "sentinel.audit_chain" }
            .compactMap { $0["spanId"] as? String }
        let grownDecisions = grown.filter { $0["name"] as? String != "sentinel.audit_chain" }
            .compactMap { $0["spanId"] as? String }
        #expect(grownDecisions.starts(with: earlyDecisions))
    }

    @Test("unknown capability bits are preserved, never dropped")
    func unknownCapabilityBits() {
        let names = CapabilityNames.decode((1 << 0) | (1 << 11))
        #expect(names == ["readsPrivateData", "unknown(0x800)"])
        // Adversarial negative raw value renders as its bit pattern, not "0x-…".
        let negative = CapabilityNames.decode(-1).last
        #expect(negative?.hasPrefix("unknown(0x") == true)
        #expect(negative?.contains("-") == false)
    }

    @Test("live snapshot and decoded packet render identical spans")
    func snapshotPacketParity() async throws {
        // Fractional decision timestamps are the case that could drift: the
        // wire format truncates them to whole seconds, and the exporter must
        // apply the same truncation to a live snapshot.
        let log = SecureAuditLog()
        try await log.append(entry("FractionalA", at: 1000.7))
        try await log.append(entry("FractionalB", at: 1010.2, outcome: .allowed))
        let live = try OTelGenAIExporter.spansJSON(for: await log.snapshot())
        let packet = try SecureAuditLog.decodeEvidence(try await log.exportEvidence())
        let decoded = try OTelGenAIExporter.spansJSON(for: packet.entries)
        #expect(live == decoded)
    }

    @Test("duplicated entries in a tampered packet keep distinct span IDs")
    func duplicatedEntriesKeepDistinctSpans() async throws {
        let log = try await makeChain()
        let exported = try await log.exportEvidence()
        var root = try #require(
            try JSONSerialization.jsonObject(with: exported) as? [String: Any])
        var entries = try #require(root["entries"] as? [[String: Any]])
        entries.append(try #require(entries.last)) // duplicate the newest link
        root["entries"] = entries
        let packet = try SecureAuditLog.decodeEvidence(
            try JSONSerialization.data(withJSONObject: root))

        let (_, _, spans) = try decodeSpans(try OTelGenAIExporter.spansJSON(for: packet))
        // 4 entries ⇒ 1 root + 4 decision spans, ALL with unique IDs — a
        // deduplicating backend must not silently merge the forged pair.
        #expect(spans.count == 5)
        let ids = spans.compactMap { $0["spanId"] as? String }
        #expect(Set(ids).count == spans.count)
    }

    @Test("adversarial out-of-range sequence clamps instead of rendering negative")
    func hugeSequenceClamps() async throws {
        let log = SecureAuditLog()
        try await log.append(entry("Lone", at: 1000))
        let exported = try await log.exportEvidence()
        var root = try #require(
            try JSONSerialization.jsonObject(with: exported) as? [String: Any])
        var entries = try #require(root["entries"] as? [[String: Any]])
        entries[0]["sequence"] = UInt64.max
        root["entries"] = entries
        let packet = try SecureAuditLog.decodeEvidence(
            try JSONSerialization.data(withJSONObject: root))

        let (_, _, spans) = try decodeSpans(try OTelGenAIExporter.spansJSON(for: packet))
        let span = try #require(spans.first { $0["name"] as? String == "execute_tool Lone" })
        #expect(attribute("sentinel.chain.sequence", in: span)?["intValue"] as? String
            == String(Int64.max))
    }

    @Test("idNamespace separates fleets; the default stays deterministic")
    func idNamespace() async throws {
        let snapshot = try await makeChain().snapshot()
        func traceID(_ options: OTelGenAIExporter.Options) throws -> String {
            let (_, _, spans) = try decodeSpans(
                try OTelGenAIExporter.spansJSON(for: snapshot, options: options))
            return try #require(spans.first?["traceId"] as? String)
        }
        let deviceA = try traceID(.init(idNamespace: "device-A"))
        let deviceB = try traceID(.init(idNamespace: "device-B"))
        let defaulted = try traceID(.init())
        #expect(deviceA != deviceB)
        #expect(deviceA != defaulted)
        #expect(try traceID(.init(idNamespace: "device-A")) == deviceA)
    }

    @Test("extreme timestamps clamp instead of crashing the exporter")
    func extremeTimestamps() async throws {
        let log = SecureAuditLog()
        try await log.append(entry("PreEpoch", at: -5000))
        try await log.append(entry("FarFuture", at: 1e300))
        let data = try OTelGenAIExporter.spansJSON(for: await log.snapshot())
        let (_, _, spans) = try decodeSpans(data)
        let pre = try #require(spans.first { $0["name"] as? String == "execute_tool PreEpoch" })
        #expect(pre["startTimeUnixNano"] as? String == "0")
        let far = try #require(spans.first { $0["name"] as? String == "execute_tool FarFuture" })
        #expect(far["startTimeUnixNano"] as? String == String(UInt64.max))
    }

    @Test("custom service and scope names are honored")
    func customOptions() async throws {
        let log = try await makeChain()
        let options = OTelGenAIExporter.Options(serviceName: "my-app", scopeName: "my-scope")
        let data = try OTelGenAIExporter.spansJSON(for: await log.snapshot(), options: options)
        let (resource, scope, _) = try decodeSpans(data)
        let attrs = try #require(resource["attributes"] as? [[String: Any]])
        #expect(attrs.contains {
            $0["key"] as? String == "service.name"
                && ($0["value"] as? [String: Any])?["stringValue"] as? String == "my-app"
        })
        #expect(scope["name"] as? String == "my-scope")
    }
}
