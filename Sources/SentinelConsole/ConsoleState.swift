// SPDX-License-Identifier: Apache-2.0
//
//  ConsoleState.swift
//  SentinelConsole
//
//  The console's entire world-model, as a value type, plus the pure reducer
//  that folds one diagnostic event into it. Everything the inspector view or
//  the text transcript can ever show is a projection of this state, and this
//  state is built ONLY from `DiagnosticEvent` values — the console has no
//  other input channel, so the redaction boundary is the event stream's own
//  package-scoped construction rule. The reducer is TOTAL: any event —
//  including one whose name this version has never seen — updates counters
//  and returns; nothing throws, traps, or recurses.
//

import Sentinel

/// A bounded, reduced view of the diagnostic event stream.
///
/// **Guarantees:** value semantics (a snapshot never changes under an
/// observer); bounded memory — every list is a newest-last ring with a hard
/// cap, overflow drops the OLDEST entry and counts it in ``prunedEntries``
/// (a console that silently forgot would be a lying debugger); every string
/// retained from an event field is passed through ``ConsoleText`` first, so
/// a hostile intent/tool name can neither bloat the state nor forge
/// transcript lines; and reduction is deterministic — the same event
/// sequence always yields the same state. **Does not guarantee:** anything
/// about events that were never emitted (a sink sees exactly the code paths
/// that ran — see `DiagnosticSink`), cross-event correlation (a `trace` is
/// rendered adjacent to its decision only chronologically; under concurrent
/// gate calls interleaving is real and the console does not pretend
/// otherwise), or completeness beyond the ring caps.
public struct ConsoleState: Sendable, Equatable {
    /// Default ring size for ``decisions``. Enough to scroll a demo or a bug
    /// report; small enough that a decision flood cannot bloat a debug
    /// session.
    public static let defaultDecisionLimit = 200

    /// Ring size for the secondary lists (traces, egress, anomalies, rules).
    static let secondaryLimit = 64

    /// Rule lines retained per trace; a policy longer than this renders the
    /// overflow as a count, never silently.
    static let traceRuleLimit = 64

    // MARK: - Entry types

    /// One gate audit record's metadata (mirrors the `gate/record` event).
    public struct Decision: Sendable, Equatable {
        public let intent: String
        public let outcome: String
        public let disposition: String
        public let trust: String
        public let capabilities: String
        public let signals: [String]
        public let depth: Int
        /// The `decided-by:` attribution, when the record carried one.
        public let decidedBy: String?
    }

    /// One per-rule policy trace (mirrors the `gate/trace` event).
    public struct Trace: Sendable, Equatable {
        public struct RuleLine: Sendable, Equatable {
            public let name: String
            /// Verdict LABEL (`allow`/`confirm`/`authenticate`/`deny`) or
            /// `—` for a rule that did not apply.
            public let verdict: String
        }
        public let intent: String
        public let rules: [RuleLine]
        /// Rule lines the ``ConsoleState/traceRuleLimit`` cap dropped.
        public let omittedRules: Int
        public let decidedBy: String
    }

    /// The latest budget-ledger snapshot (mirrors `budget/charged`). Cap
    /// fields are `nil` when the corresponding cap is unset (unlimited).
    public struct BudgetGauge: Sendable, Equatable {
        public let intent: String
        public let stepsUsed: Int
        public let stepsCap: Int?
        public let toolCallsUsed: Int
        public let toolCallsCap: Int?
        /// Pre-rendered decimal strings in the host's abstract spend unit.
        public let spendUsed: String?
        public let spendCap: String?
        public let elapsedSeconds: Int?
        public let wallClockCapSeconds: Int?
    }

    /// One egress/output screen (mirrors `egress/screened`).
    public struct EgressScreen: Sendable, Equatable {
        public let mode: String
        public let findingCount: Int
        public let kinds: [String]
        public let maxSeverity: String
    }

    /// One anomaly correlation (mirrors `anomaly/event`).
    public struct Anomaly: Sendable, Equatable {
        public let kind: String
        public let sampleCount: Int
    }

    /// One rule-pack lifecycle event, kept as its rendered line (the five
    /// `rules/*` events have disjoint field sets; the console shows them
    /// chronologically rather than modelling each).
    public struct RulesLifecycle: Sendable, Equatable {
        public let name: String
        public let detail: String
    }

    /// The audit chain's latest status (mirrors `audit/chain-status`).
    public struct AuditChain: Sendable, Equatable {
        public let headSequence: Int
        public let retainedEntries: Int
        public let headHashPrefix: String
        public let signerBackend: String
        public let durabilityTier: String
    }

    // MARK: - State

    /// Gate decisions, newest last, capped at ``decisionLimit``.
    public private(set) var decisions: [Decision] = []
    /// Per-rule traces, newest last, capped at ``secondaryLimit``.
    public private(set) var traces: [Trace] = []
    /// Running count per outcome label (`allowed`, `denied`, …) — counts
    /// survive ring pruning.
    public private(set) var outcomeCounts: [String: Int] = [:]
    /// Latest ledger snapshot, `nil` until a budget-charged event arrives.
    public private(set) var budget: BudgetGauge?
    /// Budget cap denials observed (`budget/cap-denied`).
    public private(set) var budgetDenials = 0
    /// Spend-accounting anomalies observed (`budget/spend-anomaly`).
    public private(set) var budgetSpendAnomalies = 0
    /// Egress screens, newest last, capped at ``secondaryLimit``.
    public private(set) var egressScreens: [EgressScreen] = []
    /// Anomaly events, newest last, capped at ``secondaryLimit``.
    public private(set) var anomalies: [Anomaly] = []
    /// Rule-pack lifecycle events, newest last, capped at ``secondaryLimit``.
    public private(set) var rulesLifecycle: [RulesLifecycle] = []
    /// Latest audit-chain status, `nil` until one arrives.
    public private(set) var auditChain: AuditChain?
    /// Every event reduced, ever (saturating).
    public private(set) var totalEvents = 0
    /// Entries a full ring dropped (oldest-first) to admit newer ones.
    public private(set) var prunedEntries = 0
    /// Events whose name this console version does not model. They still
    /// count — a stream this console cannot fully render must say so.
    public private(set) var unrecognizedEvents = 0

    /// The ``decisions`` ring cap this state was created with.
    public let decisionLimit: Int

    public init(decisionLimit: Int = ConsoleState.defaultDecisionLimit) {
        // A non-positive limit is a caller bug; retaining ONE entry keeps the
        // console truthful (it can still show the latest decision) without
        // turning the bug into a trap or an unbounded default.
        self.decisionLimit = max(1, decisionLimit)
    }

    // MARK: - Reduction

    /// Fold one event into the state. Total and non-throwing: unknown event
    /// names are counted, malformed field sets fall back to safe defaults,
    /// and every retained string is display-folded and bounded.
    public mutating func apply(_ event: DiagnosticEvent) {
        if totalEvents < Int.max { totalEvents += 1 }
        let fields = FieldReader(event.fields)
        switch (event.subsystem, event.name) {
        case (.gate, "record"):
            recordPruned(Self.appendBounded(&decisions, Decision(
                intent: fields.text("intent"),
                outcome: fields.text("outcome"),
                disposition: fields.text("disposition"),
                trust: fields.text("trust"),
                capabilities: fields.text("capabilities"),
                signals: fields.list("signals"),
                depth: fields.count("depth"),
                decidedBy: fields.optionalText("decided-by")
            ), limit: decisionLimit))
            let outcome = fields.text("outcome")
            outcomeCounts[outcome] = (outcomeCounts[outcome] ?? 0).saturatingIncrement()
        case (.gate, "trace"):
            let ruleFields = event.fields.filter { $0.key.hasPrefix("rule:") }
            let kept = ruleFields.prefix(Self.traceRuleLimit)
            recordPruned(Self.appendBounded(&traces, Trace(
                intent: fields.text("intent"),
                rules: kept.map { field in
                    Trace.RuleLine(
                        name: ConsoleText.folded(String(field.key.dropFirst("rule:".count))),
                        verdict: ConsoleText.folded(field.value.description))
                },
                omittedRules: ruleFields.count - kept.count,
                decidedBy: fields.text("decided-by")
            ), limit: Self.secondaryLimit))
        case (.budget, "charged"):
            budget = BudgetGauge(
                intent: fields.text("intent"),
                stepsUsed: fields.count("steps-used"),
                stepsCap: fields.optionalCount("steps-cap"),
                toolCallsUsed: fields.count("tool-calls-used"),
                toolCallsCap: fields.optionalCount("tool-calls-cap"),
                spendUsed: fields.optionalText("spend-used"),
                spendCap: fields.optionalText("spend-cap"),
                elapsedSeconds: fields.optionalCount("elapsed-seconds"),
                wallClockCapSeconds: fields.optionalCount("wall-clock-cap-seconds")
            )
        case (.budget, "cap-denied"):
            budgetDenials = budgetDenials.saturatingIncrement()
        case (.budget, "spend-anomaly"):
            budgetSpendAnomalies = budgetSpendAnomalies.saturatingIncrement()
        case (.egress, "screened"):
            recordPruned(Self.appendBounded(&egressScreens, EgressScreen(
                mode: fields.text("mode"),
                findingCount: fields.count("findings"),
                kinds: fields.list("kinds"),
                maxSeverity: fields.text("max-severity")
            ), limit: Self.secondaryLimit))
        case (.anomaly, "event"):
            recordPruned(Self.appendBounded(&anomalies, Anomaly(
                kind: fields.text("kind"),
                sampleCount: fields.count("samples")
            ), limit: Self.secondaryLimit))
        case (.rules, _):
            recordPruned(Self.appendBounded(&rulesLifecycle, RulesLifecycle(
                name: ConsoleText.folded(event.name),
                detail: ConsoleText.folded(event.renderedFields, limit: 240)
            ), limit: Self.secondaryLimit))
        case (.audit, "chain-status"):
            auditChain = AuditChain(
                headSequence: fields.count("head-sequence"),
                retainedEntries: fields.count("retained-entries"),
                headHashPrefix: fields.text("head"),
                signerBackend: fields.text("signer"),
                durabilityTier: fields.text("tier")
            )
        default:
            unrecognizedEvents = unrecognizedEvents.saturatingIncrement()
        }
    }

    private mutating func recordPruned(_ dropped: Int) {
        for _ in 0..<dropped { prunedEntries = prunedEntries.saturatingIncrement() }
    }

    /// Append to a newest-last ring, returning how many oldest entries the
    /// cap dropped. Static (not mutating) so the `inout` ring — itself a
    /// stored property of the caller — is the only access to `self`.
    private static func appendBounded<T>(_ ring: inout [T], _ entry: T, limit: Int) -> Int {
        ring.append(entry)
        let overflow = ring.count - limit
        guard overflow > 0 else { return 0 }
        ring.removeFirst(overflow)
        return overflow
    }
}

/// Keyed, display-folded access to an event's fields. Missing or
/// wrongly-typed fields resolve to safe defaults (`"?"` / `0` / `nil`) —
/// the reducer must be total against any stream a future Sentinel version
/// (or a fuzzer holding the package-scoped initializer) can produce.
private struct FieldReader {
    private let fields: [DiagnosticEvent.Field]

    init(_ fields: [DiagnosticEvent.Field]) { self.fields = fields }

    private func value(_ key: String) -> DiagnosticEvent.Value? {
        fields.first(where: { $0.key == key })?.value
    }

    /// The field's folded text, `"?"` when absent (a placeholder is honest;
    /// inventing an empty string would render as a present-but-blank value).
    func text(_ key: String) -> String {
        optionalText(key) ?? "?"
    }

    func optionalText(_ key: String) -> String? {
        value(key).map { ConsoleText.folded($0.description) }
    }

    /// A comma-joined label list, folded per element, empty when absent.
    /// Element count is bounded by the fold: the source string is bounded
    /// FIRST, so a hostile value cannot mint thousands of elements.
    func list(_ key: String) -> [String] {
        guard case .string(let joined)? = value(key), !joined.isEmpty else { return [] }
        return ConsoleText.folded(joined, limit: 240)
            .split(separator: ",")
            .map { ConsoleText.folded(String($0), limit: 60) }
    }

    /// A non-negative count, `0` when absent or negative (a negative count
    /// in a counts-only event is a bug upstream; clamping renders it inert).
    func count(_ key: String) -> Int {
        optionalCount(key) ?? 0
    }

    func optionalCount(_ key: String) -> Int? {
        guard case .int(let raw)? = value(key) else { return nil }
        return max(0, raw)
    }
}

extension Int {
    /// Saturating `+1` for the console's counters: a counter pinned at
    /// `Int.max` stops counting instead of trapping. Rendering-side twin of
    /// the core's `OverflowSafety` rule (that helper is internal to core).
    func saturatingIncrement() -> Int {
        self == .max ? self : self + 1
    }
}
