// SPDX-License-Identifier: Apache-2.0
//
//  OTelGenAIExporter.swift
//  TainlockExport
//
//  Emits the tamper-evident audit chain as OpenTelemetry-conformant JSON —
//  the OTLP/JSON `resourceSpans` file format with `gen_ai.*` semantic-
//  convention attributes — using ZERO external dependencies. The real OTel
//  Swift SDK is deliberately not linked: this target produces the wire shape,
//  and any adapter (a collector sidecar, your backend, an OTLP/HTTP POST) can
//  forward the bytes unchanged.
//
//  Mapping, stated honestly: each `ChainedEntry` records a GATE DECISION, not
//  a completed tool execution. We render it as an `execute_tool` span (the
//  closest GenAI operation) whose status is OK when the gate dispatched the
//  body and ERROR when it refused — the `tainlock.*` attributes carry the
//  exact disposition/outcome so nothing is lost in translation. Spans are a
//  RENDERING of the evidence, not the evidence itself: the hash chain and the
//  signed head remain the authoritative record.
//
//  OTLP/JSON conformance notes (the parts that differ from naive proto3 JSON):
//   • `traceId`/`spanId` are lowercase hex strings, not base64.
//   • 64-bit integers (`startTimeUnixNano`, `intValue`) are JSON strings.
//   • enums (`kind`, status `code`) are JSON numbers.
//

import Foundation
import CryptoKit
import Tainlock
import TainlockDetect

/// Converts audit-chain evidence into OpenTelemetry GenAI-style spans.
///
/// **Guarantees:** the output is deterministic (same entries ⇒ byte-identical
/// JSON), well-formed OTLP/JSON (`resourceSpans` envelope), and carries every
/// field of every `AuditEntry` plus its chain position (`tainlock.chain.*`),
/// so a trace viewer shows the full decision timeline. Timestamps render at
/// whole-second precision — exactly what the evidence wire format preserves —
/// so a live snapshot and its decoded packet produce identical spans. Span
/// and trace IDs are derived from the chain hashes, so re-exporting the same
/// chain yields the same trace — idempotent ingestion.
///
/// **Does not guarantee:** delivery (this emits bytes; forwarding is the
/// caller's adapter), nor tamper-evidence of the SPANS themselves — a span
/// file is a plain rendering with no hash chain. Verify the `EvidencePacket`
/// (`verifyChain()` + head signature) first; export second. Exporting does
/// not verify.
///
/// > Experimental: the emitted OTLP/JSON span *shape* (attribute names, grouping)
/// > tracks the still-evolving OpenTelemetry GenAI semantic conventions and may
/// > change between MINOR releases without a MAJOR bump (see API_STABILITY.md).
/// > The evidence it renders — the verified `EvidencePacket` — is stable; only
/// > this rendering is experimental.
public enum OTelGenAIExporter {

    /// Version stamped into `telemetry.sdk.version`; tracks the package.
    public static let version = "0.2.0"

    /// Tuning for the emitted resource/scope. All fields have safe defaults.
    public struct Options: Sendable {
        /// `service.name` resource attribute.
        public var serviceName: String
        /// Instrumentation-scope name.
        public var scopeName: String
        /// Extra material mixed into the derived trace/span IDs. IDs are
        /// otherwise derived purely from the chain's genesis hash, so two
        /// DEVICES whose chains happen to open with an identical genesis entry
        /// (same intent, same whole-second timestamp) would collide on one
        /// trace in a shared backend. Set a per-device/per-install value here
        /// when exporting a fleet into one collector. Determinism is
        /// preserved: the same chain with the same namespace always yields
        /// the same IDs.
        public var idNamespace: String

        public init(
            serviceName: String = "tainlock",
            scopeName: String = "tainlock-export",
            idNamespace: String = ""
        ) {
            self.serviceName = serviceName
            self.scopeName = scopeName
            self.idNamespace = idNamespace
        }
    }

    /// Render a chain snapshot (e.g. `SecureAuditLog.snapshot()`) as an
    /// OTLP/JSON `resourceSpans` document. An empty chain produces a valid
    /// envelope with an empty span list.
    public static func spansJSON(
        for entries: [ChainedEntry], options: Options = Options()
    ) throws -> Data {
        try encode(document(for: entries, packet: nil, options: options))
    }

    /// Render a decoded evidence packet. Identical to the chain overload,
    /// plus packet-level attributes on the root span (`tainlock.evidence.*`:
    /// whether it was signed, by which self-asserted backend, and the head
    /// the packet CLAIMS — which a backend can compare against the
    /// entry-derived `tainlock.chain.head` to spot truncated/edited packets).
    /// The packet is NOT verified here — run `verifyChain()`/signature checks
    /// first.
    /// A packet whose entries are empty still renders its root span: stripping
    /// `entries` to nothing is the MAXIMAL truncation, and an honestly empty
    /// packet claims head `""` while a truncated one still claims the head it
    /// was signed over — a difference only the root span can show.
    public static func spansJSON(
        for packet: SecureAuditLog.EvidencePacket, options: Options = Options()
    ) throws -> Data {
        try encode(document(for: packet.entries, packet: packet, options: options))
    }

    // MARK: - Document assembly

    private static func encode(_ doc: TraceDocument) throws -> Data {
        let enc = JSONEncoder()
        // sortedKeys + no timestamps anywhere but the span fields ⇒ the same
        // chain always serializes to the same bytes (determinism is tested).
        enc.outputFormatting = [.sortedKeys, .prettyPrinted]
        return try enc.encode(doc)
    }

    private static func document(
        for entries: [ChainedEntry],
        packet: SecureAuditLog.EvidencePacket?,
        options: Options
    ) -> TraceDocument {
        let resource = OTelResource(attributes: [
            .string("service.name", options.serviceName),
            .string("telemetry.sdk.name", "tainlock-export"),
            .string("telemetry.sdk.language", "swift"),
            .string("telemetry.sdk.version", version),
        ])
        let scope = OTelScope(name: options.scopeName, version: version)
        let namespace = options.idNamespace
        var spans: [OTelSpan] = []
        if let first = entries.first, let last = entries.last {
            // The TRACE stays genesis-derived so successive exports of a
            // growing chain stitch together. The ROOT SPAN cannot: its head/
            // length attributes describe the chain's EXTENT, so keying it on
            // the genesis alone would give two different-content roots one
            // (traceId, spanId) — and a backend keeps whichever it saw last,
            // stranding a stale "chain.length = 3" above five children.
            let traceID = deriveID(
                bytes: 16, domain: "tainlock.otel.trace", namespace: namespace,
                material: first.hash)
            let rootID = deriveID(
                bytes: 8, domain: "tainlock.otel.root", namespace: namespace,
                material: "\(first.hash)|\(entries.count)|\(last.hash)")
            spans.reserveCapacity(entries.count + 1)
            // Root bounds come from the DECISION timestamps (see decisionSpan)
            // as a min/max sweep — payload clocks are not guaranteed monotonic
            // across a clock adjustment, and a root span must still contain
            // its children.
            let decisionTimes = entries.map { $0.payload.timestamp }
            spans.append(rootSpan(
                traceID: traceID, spanID: rootID,
                start: decisionTimes.min() ?? first.payload.timestamp,
                end: decisionTimes.max() ?? last.payload.timestamp,
                head: last.hash, count: entries.count, packet: packet))
            for (index, entry) in entries.enumerated() {
                spans.append(decisionSpan(
                    entry, atIndex: index, traceID: traceID, parentID: rootID,
                    namespace: namespace))
            }
        } else if let packet {
            // No entries, but a packet — render the root anyway. Stripping
            // `entries` to [] is the maximal truncation, and dropping the root
            // would render a gutted signed packet byte-identically to an honest
            // empty chain. The entry-derived head is "" (SecureAuditLog.verify
            // uses the same tainlock), so an honest packet shows claimed_head
            // == chain.head == "" while a gutted one still claims the head it
            // was signed over. `exportedAt` is the only clock left here — it
            // sits outside the head signature and is no freshness proof.
            let traceID = deriveID(
                bytes: 16, domain: "tainlock.otel.trace", namespace: namespace,
                material: packet.head)
            let rootID = deriveID(
                bytes: 8, domain: "tainlock.otel.root", namespace: namespace,
                material: "\(packet.head)|0|")
            spans.append(rootSpan(
                traceID: traceID, spanID: rootID,
                start: packet.exportedAt, end: packet.exportedAt,
                head: "", count: 0, packet: packet))
        }
        return TraceDocument(resourceSpans: [
            ResourceSpans(resource: resource, scopeSpans: [ScopeSpans(scope: scope, spans: spans)])
        ])
    }

    private static func rootSpan(
        traceID: String, spanID: String, start: Date, end: Date,
        head: String, count: Int, packet: SecureAuditLog.EvidencePacket?
    ) -> OTelSpan {
        var attributes: [OTelAttribute] = [
            .string("tainlock.chain.head", head),
            .int("tainlock.chain.length", Int64(count)),
        ]
        if let packet {
            attributes.append(.bool("tainlock.evidence.signed", packet.signature != nil))
            if let backend = packet.signingBackend {
                // Self-asserted by whoever built the packet — same caveat as
                // the EvidencePacket field it mirrors.
                attributes.append(.string("tainlock.evidence.signing_backend", backend.rawValue))
            }
            // The head the packet CLAIMS, alongside the head recomputed from
            // the rendered entries (`tainlock.chain.head`). Equal in every
            // honest packet; a difference means the packet was truncated or
            // edited after export — losing the claimed head in translation
            // would hide exactly that from a backend alert.
            attributes.append(.string("tainlock.evidence.claimed_head", packet.head))
        }
        return OTelSpan(
            traceId: traceID, spanId: spanID, parentSpanId: nil,
            name: "tainlock.audit_chain", kind: .internal,
            startTimeUnixNano: nanos(start), endTimeUnixNano: nanos(end),
            attributes: attributes, status: nil)
    }

    private static func decisionSpan(
        _ entry: ChainedEntry, atIndex index: Int, traceID: String, parentID: String,
        namespace: String
    ) -> OTelSpan {
        let payload = entry.payload
        let capabilities = CapabilityNames.decode(payload.capabilities)
        var attributes: [OTelAttribute] = [
            .string("gen_ai.operation.name", "execute_tool"),
            .string("gen_ai.tool.name", payload.intentName),
            .string("gen_ai.tool.call.id", entry.hash),
            .string("tainlock.disposition", payload.disposition),
            .string("tainlock.outcome", payload.outcome.rawValue),
            .string("tainlock.incoming_trust", payload.incomingTrust.description),
            .stringArray("tainlock.capabilities", capabilities),
            .int("tainlock.capabilities.raw", Int64(payload.capabilities)),
            .bool("tainlock.lethal_trifecta",
                  Capability(rawValue: payload.capabilities).isLethalTrifecta),
            // Clamped, not bit-cast: an adversarial packet can carry a
            // sequence above Int64.max, and rendering it as a negative number
            // would misstate the evidence. (Honest chains index from 0 and
            // can never get near the clamp.)
            .int("tainlock.chain.sequence", Int64(clamping: entry.sequence)),
            .string("tainlock.chain.hash", entry.hash),
            .string("tainlock.chain.prev_hash", entry.prevHash),
            // The link's APPEND time. Span times use the payload's DECISION
            // time; both are hash-covered, so both are carried.
            .string("tainlock.chain.appended_at_unix_nano", nanos(entry.timestamp)),
        ]
        if !payload.injectionSignals.isEmpty {
            attributes.append(.stringArray("tainlock.injection_signals", payload.injectionSignals))
        }
        if !payload.provenance.isEmpty {
            attributes.append(.stringArray("tainlock.provenance", payload.provenance))
        }
        if payload.outcome == .sinkOverflow {
            // Library-authored loss marker: evidence was shed upstream of this
            // record. Surfaced as its own attribute so a backend can alert on it.
            attributes.append(.bool("tainlock.evidence_gap", true))
        }
        let dispatched: Bool
        switch payload.outcome {
        // `.confirmedByGrant` dispatches exactly like `.confirmed`: the
        // confirmation was satisfied by standing consent instead of a fresh
        // prompt, and the action ran. The `tainlock.provenance` attribute
        // carries the tier and the satisfying grant's id.
        case .allowed, .confirmed, .authenticated, .confirmedByGrant: dispatched = true
        case .denied, .blockedByUser, .blockedByEgress, .deniedByBudget, .failed, .sinkOverflow,
             .invalidatedBeforeExecution, .staleDecision, .securityEvent:
            // `.securityEvent` (like `.sinkOverflow`) is library-authored, not
            // a dispatched action: rendered as an error-status instant so a
            // backend can alert on it.
            dispatched = false
        }
        if !dispatched {
            attributes.append(.string("error.type", payload.outcome.rawValue))
        }
        let ts = nanos(payload.timestamp)
        return OTelSpan(
            traceId: traceID,
            // The ARRAY INDEX (not the self-reported sequence) leads the
            // material: entries duplicated by tampering would otherwise share
            // a span ID and a deduplicating backend would silently render one
            // span where the packet holds two. Indices are stable for an
            // append-only chain, so re-exports stay idempotent.
            spanId: deriveID(bytes: 8, domain: "tainlock.otel.span", namespace: namespace,
                             material: "\(index)|\(entry.sequence)|\(entry.hash)"),
            parentSpanId: parentID,
            name: "execute_tool \(payload.intentName)",
            kind: .internal,
            // Gate decisions are recorded as instants; zero-duration spans are
            // legal OTLP and honest about what the evidence contains.
            startTimeUnixNano: ts, endTimeUnixNano: ts,
            attributes: attributes,
            status: dispatched
                ? OTelStatus(code: .ok, message: nil)
                : OTelStatus(code: .error, message: payload.disposition))
    }

    // MARK: - Deterministic IDs & time

    /// Hex ID of `bytes` length derived by domain-separated SHA-256 over chain
    /// material. Deterministic so re-exports are idempotent; the domain string
    /// keeps trace/root/span IDs from ever colliding with each other, and the
    /// caller-supplied namespace (see ``Options/idNamespace``) separates
    /// devices in a fleet. NUL separators keep the three fields from
    /// concatenation-aliasing into each other.
    private static func deriveID(
        bytes: Int, domain: String, namespace: String, material: String
    ) -> String {
        var hasher = SHA256()
        hasher.update(data: Data(domain.utf8))
        hasher.update(data: Data([0]))
        hasher.update(data: Data(namespace.utf8))
        hasher.update(data: Data([0]))
        hasher.update(data: Data(material.utf8))
        return hasher.finalize().prefix(bytes).map { String(format: "%02x", $0) }.joined()
    }

    /// Unix-epoch nanoseconds as the decimal string OTLP/JSON requires for
    /// 64-bit integers. Malformed extremes in an ADVERSARIAL packet must not
    /// crash the exporter: pre-1970 and NaN clamp to 0, out-of-range and
    /// overflowing dates clamp to UInt64.max — a clamped span, never a trap.
    private static func nanos(_ date: Date) -> String {
        let seconds = date.timeIntervalSince1970
        guard seconds > 0 else { return "0" } // also filters NaN
        // Floor to whole seconds — the same truncation the evidence wire
        // format applies (ISO-8601 dates carry no fraction), so rendering a
        // LIVE snapshot and rendering the DECODED packet of the same chain
        // produce identical span times (parity is tested). Multiply in the
        // integer domain to avoid Double precision loss near 2^63.
        guard let whole = UInt64(exactly: seconds.rounded(.down)) else {
            return String(UInt64.max)
        }
        let (result, overflow) = whole.multipliedReportingOverflow(by: 1_000_000_000)
        return overflow ? String(UInt64.max) : String(result)
    }
}

/// Decodes a `Capability` raw value into stable attribute-friendly names.
/// Unknown bits (from a future Tainlock version) are preserved, not dropped:
/// evidence must not silently lose information in translation.
enum CapabilityNames {
    private static let known: [(Capability, String)] = [
        (.readsPrivateData, "readsPrivateData"),
        (.consumesUntrustedContent, "consumesUntrustedContent"),
        (.externalSideEffect, "externalSideEffect"),
        (.mutatesLocalState, "mutatesLocalState"),
        (.financialTransaction, "financialTransaction"),
        (.crossUserAccess, "crossUserAccess"),
        (.irreversible, "irreversible"),
    ]

    static func decode(_ rawValue: Int) -> [String] {
        var names: [String] = []
        var remaining = Capability(rawValue: rawValue)
        for (capability, name) in known where remaining.contains(capability) {
            names.append(name)
            remaining.subtract(capability)
        }
        if remaining.rawValue != 0 {
            // Bit-pattern hex: an adversarial negative rawValue must render as
            // its bits ("0xffff…"), not as a sign-prefixed "0x-…" absurdity.
            names.append("unknown(0x\(String(UInt(bitPattern: remaining.rawValue), radix: 16)))")
        }
        return names
    }
}

// MARK: - OTLP/JSON wire types (private to the exporter)

private struct TraceDocument: Encodable {
    let resourceSpans: [ResourceSpans]
}

private struct ResourceSpans: Encodable {
    let resource: OTelResource
    let scopeSpans: [ScopeSpans]
}

private struct ScopeSpans: Encodable {
    let scope: OTelScope
    let spans: [OTelSpan]
}

private struct OTelResource: Encodable {
    let attributes: [OTelAttribute]
}

private struct OTelScope: Encodable {
    let name: String
    let version: String
}

private struct OTelSpan: Encodable {
    enum Kind: Int, Encodable {
        case `internal` = 1
    }
    let traceId: String
    let spanId: String
    let parentSpanId: String?
    let name: String
    let kind: Kind
    let startTimeUnixNano: String
    let endTimeUnixNano: String
    let attributes: [OTelAttribute]
    let status: OTelStatus?
}

private struct OTelStatus: Encodable {
    enum Code: Int, Encodable {
        case ok = 1
        case error = 2
    }
    let code: Code
    let message: String?
}

/// One OTLP attribute: `{"key": …, "value": {"stringValue": …}}` et al.
/// Only the value shapes the exporter actually emits are modelled.
private struct OTelAttribute: Encodable {
    enum Value: Encodable {
        case string(String)
        case int64(Int64)
        case bool(Bool)
        case stringArray([String])

        enum CodingKeys: String, CodingKey {
            case stringValue, intValue, boolValue, arrayValue
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            switch self {
            case .string(let s):
                try container.encode(s, forKey: .stringValue)
            case .int64(let i):
                // proto3 JSON mapping: int64 is a decimal string.
                try container.encode(String(i), forKey: .intValue)
            case .bool(let b):
                try container.encode(b, forKey: .boolValue)
            case .stringArray(let items):
                try container.encode(
                    ArrayValue(values: items.map { Value.string($0) }), forKey: .arrayValue)
            }
        }

        struct ArrayValue: Encodable {
            let values: [Value]
        }
    }

    let key: String
    let value: Value

    static func string(_ key: String, _ value: String) -> OTelAttribute {
        OTelAttribute(key: key, value: .string(value))
    }
    static func int(_ key: String, _ value: Int64) -> OTelAttribute {
        OTelAttribute(key: key, value: .int64(value))
    }
    static func bool(_ key: String, _ value: Bool) -> OTelAttribute {
        OTelAttribute(key: key, value: .bool(value))
    }
    static func stringArray(_ key: String, _ values: [String]) -> OTelAttribute {
        OTelAttribute(key: key, value: .stringArray(values))
    }
}
