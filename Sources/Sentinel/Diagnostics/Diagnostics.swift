// SPDX-License-Identifier: Apache-2.0
//
//  Diagnostics.swift
//  Sentinel
//
//  Structured, redaction-safe diagnostic events for the gate, egress,
//  anomaly, and budget subsystems. Observability only: events are emitted
//  AFTER a decision is made and are never consulted by one — a sink that is
//  slow, broken, or absent changes nothing about what the gate does.
//
//  REDACTION-SAFE BY CONSTRUCTION: an event can only be built inside this
//  package (the initializer is `package`-scoped), and every construction site
//  is restricted to metadata — intent/rule names, capability and signal
//  labels, outcome/disposition labels, counts, booleans, and truncated
//  hash-digest prefixes of chain heads (integrity metadata the anchor sink
//  already exports; a digest prefix cannot be inverted into content). Input
//  payloads, resolved parameters, confirmation summaries, provenance
//  strings, and finding details NEVER enter an event, so a sink can forward
//  events to any log transport without a scrubbing pass. The one residual is
//  developer-authored metadata (intent and rule names): keep user content
//  out of those, as the audit log already requires.
//

import Foundation

/// The Sentinel subsystem a diagnostic event originates from.
public enum DiagnosticSubsystem: String, Sendable, Codable, CaseIterable {
    /// `Sentinel.guardAction` decisions and outcomes.
    case gate
    /// `OutputGuard` output/egress screening (SentinelDetect).
    case egress
    /// `AnomalyDetector` correlation events (SentinelDetect).
    case anomaly
    /// `BudgetTracker` cap enforcement.
    case budget
    /// Rule-pack lifecycle (`RulePackInstaller`): installs, revocations,
    /// staleness, state resets.
    case rules
    /// Audit-chain status (`SecureAuditLog` in SentinelDetect): chain length,
    /// head-hash prefix, signer backend, durability tier.
    case audit
}

/// How a sink should weight an event.
public enum DiagnosticLevel: String, Sendable, Codable {
    /// Routine observation (an admission, a clean screen).
    case info
    /// A refusal or security-relevant transition — worth persisting.
    case notice
}

/// One structured, redaction-safe diagnostic observation.
///
/// **Guarantees:** constructible only by Sentinel's own targets; field values
/// carry labels, names, counts, and booleans only — never input payloads or
/// resolved parameters (see the file-level construction rule). Events are
/// value types: retaining or forwarding one cannot keep gate state alive.
/// Export is one-way: the event is `Encodable` (a JSON sink needs nothing
/// custom) but deliberately NOT `Decodable` — a decoding path would mint
/// events outside the package-scoped initializer, and that initializer IS
/// the redaction boundary. **Does not guarantee:** delivery or ordering —
/// emission is synchronous, in-line, and fire-and-forget; a sink sees
/// exactly the events of the code paths that ran, in the order each
/// emitting actor ran them.
public struct DiagnosticEvent: Sendable, Equatable, Encodable {
    /// A single key/value field. Values are constrained to primitives so an
    /// event serializes losslessly into any structured-logging backend.
    public struct Field: Sendable, Equatable, Encodable {
        public let key: String
        public let value: Value

        /// Package-scoped like ``DiagnosticEvent``'s initializer — fields are
        /// minted only where the redaction rule is enforced.
        package init(key: String, value: Value) {
            self.key = key
            self.value = value
        }
    }

    /// The primitive payload of a ``Field``.
    public enum Value: Sendable, Equatable, CustomStringConvertible, Encodable {
        case string(String)
        case int(Int)
        case bool(Bool)

        public var description: String {
            switch self {
            case .string(let s): return s
            case .int(let i): return String(i)
            case .bool(let b): return String(b)
            }
        }
    }

    /// Originating subsystem.
    public let subsystem: DiagnosticSubsystem
    /// Event name within the subsystem (stable, kebab-case — e.g.
    /// `"decision"`, `"screened"`, `"cap-denied"`).
    public let name: String
    /// Sink weighting hint.
    public let level: DiagnosticLevel
    /// Ordered fields. Order is deterministic per event name.
    public let fields: [Field]

    /// Package-scoped on purpose: construction is the redaction boundary.
    /// Downstream code observes events; it does not mint them.
    package init(
        subsystem: DiagnosticSubsystem,
        name: String,
        level: DiagnosticLevel,
        fields: [Field]
    ) {
        self.subsystem = subsystem
        self.name = name
        self.level = level
        self.fields = fields
    }

    /// The fields rendered `key=value`, space-separated, in field order —
    /// a deterministic single-line form for text sinks.
    public var renderedFields: String {
        fields.map { "\($0.key)=\($0.value)" }.joined(separator: " ")
    }
}

/// Receives diagnostic events from Sentinel subsystems.
///
/// Implementations MUST be fast and non-blocking: `emit` is called
/// synchronously on gate, budget, egress, and anomaly code paths (some
/// inside actors). Hand the event to a queue/logger and return; never
/// perform I/O inline and never throw work back onto the caller. A sink is
/// pure observation — nothing it does (or fails to do) can alter a decision.
public protocol DiagnosticSink: Sendable {
    func emit(_ event: DiagnosticEvent)
}

// MARK: - Core event factories (gate + budget)

extension DiagnosticEvent {
    /// The gate's per-record event: one per audit record the gate writes,
    /// mirroring the record's metadata (and only its metadata — provenance
    /// notes and summaries stay out by construction). `attribution` — and
    /// therefore the `decided-by` field — is present exactly when the audit
    /// record carries its `decided-by:` note: for confirm/authenticate/deny
    /// decisions with a resolvable attribution, never for an allow (an allow
    /// needs no attribution — nothing objected). The event and the record can
    /// never disagree, and neither depends on whether a sink is wired.
    static func gateRecord(
        intent: String,
        outcome: AuditEntry.Outcome,
        disposition: String,
        trust: TrustLevel,
        capabilities: Capability,
        signals: [String],
        depth: Int,
        attribution: DecisionAttribution?
    ) -> DiagnosticEvent {
        // `.confirmedByGrant` is an ADMISSION like the other three: the gate
        // let the action through. Omitting it would log every grant-satisfied
        // action at `.notice`, making routine covered work look like friction
        // in exactly the stream an operator watches for friction.
        let admitted: Set<AuditEntry.Outcome> = [
            .allowed, .confirmed, .authenticated, .confirmedByGrant,
        ]
        var fields: [Field] = [
            Field(key: "intent", value: .string(intent)),
            Field(key: "outcome", value: .string(outcome.rawValue)),
            Field(key: "disposition", value: .string(disposition)),
            Field(key: "trust", value: .string(trust.description)),
            Field(key: "capabilities", value: .string(
                capabilities.componentNames.joined(separator: "+"))),
            Field(key: "signals", value: .string(signals.joined(separator: ","))),
            Field(key: "depth", value: .int(depth)),
        ]
        if let attribution {
            fields.append(Field(key: "decided-by", value: .string(attribution.label)))
        }
        return DiagnosticEvent(
            subsystem: .gate,
            name: "record",
            level: admitted.contains(outcome) ? .info : .notice,
            fields: fields
        )
    }

    /// The gate's per-decision policy trace: one field per rule, in
    /// evaluation order, carrying the rule's NAME (developer-authored, same
    /// standing as the audit log's `decided-by:` note) and its verdict LABEL
    /// only — `allow`/`confirm`/`authenticate`/`deny`, or `—` when the rule
    /// did not apply. Reasons and remediation text stay out: the label set is
    /// closed, so the event stays trivially auditable against the
    /// construction rule. Emitted only for decisions where `guardAction`
    /// already ran the attribution re-trace (non-allow, policy-decided, trace
    /// in agreement) — the frictionless allow path and floor-decided outcomes
    /// emit no trace, and the gate never evaluates a rule just to feed a
    /// sink.
    static func gateTrace(
        intent: String,
        ruleTraces: [RuleTrace],
        attribution: DecisionAttribution
    ) -> DiagnosticEvent {
        var fields: [Field] = [Field(key: "intent", value: .string(intent))]
        for trace in ruleTraces {
            fields.append(Field(
                key: "rule:\(trace.name)",
                value: .string(trace.verdict.map(\.description) ?? "—")))
        }
        fields.append(Field(key: "decided-by", value: .string(attribution.label)))
        return DiagnosticEvent(
            subsystem: .gate, name: "trace", level: .notice, fields: fields)
    }

    /// A budget cap refused an attempt. `capKind` is a stable label naming
    /// the cap (`"steps"`, `"wall-clock"`, `"spend"`, `"tool-calls"`,
    /// `"identical-invocations"`, `"counter-saturated"`).
    static func budgetDenied(capKind: String, intent: String?) -> DiagnosticEvent {
        var fields = [Field(key: "cap", value: .string(capKind))]
        if let intent {
            fields.append(Field(key: "intent", value: .string(intent)))
        }
        return DiagnosticEvent(
            subsystem: .budget, name: "cap-denied", level: .notice, fields: fields)
    }

    /// One admitted consumption's ledger snapshot — counts only, so a sink
    /// can render live budget gauges. Cap fields are present exactly when the
    /// corresponding cap is set (an unset cap is unlimited and has no gauge);
    /// spend values are rendered with up to two fractional digits in the
    /// host's own abstract unit. Fingerprints and ledger keys never leave the
    /// tracker. Emitted only for ADMITTED attempts — a denial emits
    /// `cap-denied` instead, and the two can never both fire for one attempt.
    static func budgetCharged(
        intent: String,
        stepsUsed: Int, stepsCap: Int?,
        toolCallsUsed: Int, toolCallsCap: Int?,
        spendUsed: Double, spendCap: Double?,
        elapsedSeconds: Int, wallClockCapSeconds: Int?
    ) -> DiagnosticEvent {
        // Deterministic, locale-independent spend rendering (String(format:)
        // is locale-safe for %f only by accident of the C locale default —
        // avoid the trap entirely with integer arithmetic).
        func units(_ value: Double) -> String {
            let clamped = max(0, min(value.isFinite ? value : 9e15, 9e15))
            let hundredths = Int((clamped * 100).rounded())
            let fraction = hundredths % 100
            return "\(hundredths / 100).\(fraction < 10 ? "0" : "")\(fraction)"
        }
        var fields: [Field] = [
            Field(key: "intent", value: .string(intent)),
            Field(key: "steps-used", value: .int(stepsUsed)),
        ]
        if let stepsCap { fields.append(Field(key: "steps-cap", value: .int(stepsCap))) }
        fields.append(Field(key: "tool-calls-used", value: .int(toolCallsUsed)))
        if let toolCallsCap {
            fields.append(Field(key: "tool-calls-cap", value: .int(toolCallsCap)))
        }
        if let spendCap {
            fields.append(Field(key: "spend-used", value: .string(units(spendUsed))))
            fields.append(Field(key: "spend-cap", value: .string(units(spendCap))))
        }
        if let wallClockCapSeconds {
            fields.append(Field(key: "elapsed-seconds", value: .int(elapsedSeconds)))
            fields.append(Field(key: "wall-clock-cap-seconds", value: .int(wallClockCapSeconds)))
        }
        return DiagnosticEvent(
            subsystem: .budget, name: "charged", level: .info, fields: fields)
    }

    /// The host reported non-finite spend — its own accounting is broken and
    /// the ledger resolved to exhaustion (the stricter reading).
    static func budgetSpendAnomaly() -> DiagnosticEvent {
        DiagnosticEvent(
            subsystem: .budget, name: "spend-anomaly", level: .notice,
            fields: [Field(key: "resolution", value: .string("treated-as-exhausted"))])
    }
}

// MARK: - Rule-pack lifecycle events (`RulePackInstaller`)

extension DiagnosticEvent {
    /// A verified pack was installed and activated. Versions and counts only.
    /// `clockStamped` is `false` when the activation succeeded but persisting
    /// the staleness timestamp did not — the pack is in force while the
    /// staleness clock still reads from the previous activation (the
    /// fail-closed direction: it reports stale sooner, never later).
    static func rulesPackInstalled(
        version: UInt64, findingCount: Int, clockStamped: Bool
    ) -> DiagnosticEvent {
        DiagnosticEvent(
            subsystem: .rules, name: "pack-installed", level: .info,
            fields: [
                Field(key: "version", value: .string(String(version))),
                Field(key: "findings", value: .int(findingCount)),
                Field(key: "clock-stamped", value: .bool(clockStamped)),
            ])
    }

    /// A verified revocation list was folded into the persisted revocation
    /// set. `revokedTotal` is the post-merge union size.
    static func rulesRevocationInstalled(version: UInt64, revokedTotal: Int) -> DiagnosticEvent {
        DiagnosticEvent(
            subsystem: .rules, name: "revocation-installed", level: .notice,
            fields: [
                Field(key: "version", value: .string(String(version))),
                Field(key: "revoked-total", value: .int(revokedTotal)),
            ])
    }

    /// The active pack's age exceeded the configured maximum — updates have
    /// stopped arriving (starvation or neglect). Detection coverage is
    /// degraded to what is already loaded; gate/policy semantics are
    /// unaffected. Ages are whole seconds.
    static func rulesPackStale(
        ageSeconds: Int, maxAgeSeconds: Int, activeVersion: UInt64, everActivated: Bool
    ) -> DiagnosticEvent {
        DiagnosticEvent(
            subsystem: .rules, name: "pack-stale", level: .notice,
            fields: [
                Field(key: "age-seconds", value: .int(ageSeconds)),
                Field(key: "max-age-seconds", value: .int(maxAgeSeconds)),
                Field(key: "active-version", value: .string(String(activeVersion))),
                Field(key: "ever-activated", value: .bool(everActivated)),
            ])
    }

    /// Persisted installer state was unreadable and tracking restarted from
    /// scratch — the rollback floor and revocation set it carried are LOST
    /// until re-learned. `reason` is a stable label ("corrupt", for an
    /// unreadable or undecodable store), never file contents.
    static func rulesStateReset(reason: String) -> DiagnosticEvent {
        DiagnosticEvent(
            subsystem: .rules, name: "state-reset", level: .notice,
            fields: [Field(key: "reason", value: .string(reason))])
    }

    /// An install attempt was REFUSED — the security-interesting half of the
    /// lifecycle (forged or tampered envelopes, revoked keys, rollback
    /// attempts, persistence failures). `artifact` is `"pack"` or
    /// `"revocation-list"`; `kind` is the stable `RulePackError` case label —
    /// never an associated value, so no key ID, version, path, or content can
    /// ride along.
    static func rulesInstallRejected(artifact: String, kind: String) -> DiagnosticEvent {
        DiagnosticEvent(
            subsystem: .rules, name: "install-rejected", level: .notice,
            fields: [
                Field(key: "artifact", value: .string(artifact)),
                Field(key: "kind", value: .string(kind)),
            ])
    }
}
