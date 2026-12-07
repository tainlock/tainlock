// SPDX-License-Identifier: Apache-2.0
//
//  DetectDiagnostics.swift
//  TainlockDetect
//
//  Detective-layer factories for the core `DiagnosticEvent` type. The core's
//  package-scoped initializer is the redaction boundary: these factories are
//  the only way egress/anomaly events come into existence, and they accept
//  labels, counts, and enum kinds ONLY — inspected text, destinations,
//  finding details, and window samples cannot flow in.
//

import Tainlock

extension OutputFinding.Severity {
    /// Stable label for diagnostics and audit notes. Package-scoped so the
    /// adapter layer's composite inspector labels metadata findings the same
    /// way `OutputGuard` labels its own.
    package var label: String {
        switch self {
        case .warn: return "warn"
        case .high: return "high"
        case .critical: return "critical"
        }
    }
}

extension DiagnosticEvent {
    /// One `OutputGuard` inspection completed. `mode` is `"output"` or
    /// `"egress"`; kinds are `OutputFinding.Kind` rawValues, sorted.
    static func egressScreened(
        mode: String,
        findingCount: Int,
        kindLabels: [String],
        maxSeverity: OutputFinding.Severity?
    ) -> DiagnosticEvent {
        DiagnosticEvent(
            subsystem: .egress,
            name: "screened",
            // `.high`+ is what the gate bridge blocks on — those are worth
            // persisting; clean or warn-only screens are routine.
            level: (maxSeverity ?? .warn) >= .high ? .notice : .info,
            fields: [
                Field(key: "mode", value: .string(mode)),
                Field(key: "findings", value: .int(findingCount)),
                Field(key: "kinds", value: .string(kindLabels.joined(separator: ","))),
                Field(key: "max-severity", value: .string(maxSeverity?.label ?? "none")),
            ]
        )
    }

    /// One successful `SecureAuditLog` append's chain status: the head's
    /// sequence number, how many entries are memory-resident, a truncated
    /// head-hash prefix (integrity metadata the anchor sink already exports
    /// in full — a digest prefix cannot be inverted into entry content), the
    /// signing backend label, and the durability-ladder tier
    /// (`in-memory`/`primary`/`reserve`). Status only — entry payloads,
    /// intents, and provenance never enter this event; the chain itself is
    /// the evidence surface.
    static func auditChainStatus(
        headSequence: UInt64,
        retainedEntries: Int,
        headHashPrefix: String,
        signerBackend: String,
        durabilityTier: String
    ) -> DiagnosticEvent {
        DiagnosticEvent(
            subsystem: .audit,
            name: "chain-status",
            level: .info,
            fields: [
                // `Int(clamping:)`: sequences are UInt64 and `Int` is 32-bit
                // on arm64_32 (watchOS) — saturate, never trap or wrap.
                Field(key: "head-sequence", value: .int(Int(clamping: headSequence))),
                Field(key: "retained-entries", value: .int(retainedEntries)),
                Field(key: "head", value: .string(headHashPrefix)),
                Field(key: "signer", value: .string(signerBackend)),
                Field(key: "tier", value: .string(durabilityTier)),
            ]
        )
    }

    /// An `AnomalyDetector` correlation heuristic fired. Carries the event
    /// kind and the retained-sample count only — the detail string (which
    /// names intents) stays on the `SecurityEvent` itself.
    static func anomalyRaised(
        kind: SecurityEvent.Kind,
        sampleCount: Int
    ) -> DiagnosticEvent {
        DiagnosticEvent(
            subsystem: .anomaly,
            name: "event",
            level: .notice,
            fields: [
                Field(key: "kind", value: .string(kind.rawValue)),
                Field(key: "samples", value: .int(sampleCount)),
            ]
        )
    }
}
