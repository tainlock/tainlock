// SPDX-License-Identifier: Apache-2.0
//
//  ResourceBudget.swift
//  Sentinel
//
//  ENFORCED resource governance for a guarded session. The detective layer's
//  AnomalyDetector NOTICES runaway behaviour (intent loops, probing bursts)
//  after the fact; this file STOPS it: hard deterministic limits, checked
//  inside the gate before the policy even runs, for every cap that is set.
//
//  No model, no heuristics, no dependencies — a breached cap is a plain
//  integer/time comparison that fails closed.
//

import CryptoKit
import Foundation

/// Hard caps for one guarded agent session.
///
/// Every limit is optional and an unset limit is unlimited. That default is
/// deliberate — a budget must never surprise an adopter into denials — but it
/// means an absent budget provides no protection at all. `Assurance` SENT006
/// warns when a lethal-trifecta intent ships without one (see ``enforcesAnyCap``).
///
/// **Guarantees:** every cap that IS set is enforced deterministically by
/// ``BudgetTracker``; wired into `Sentinel.guardAction` via ``BudgetCheck``,
/// a breach denies the action before the policy is consulted and before the
/// body runs. **Does not guarantee:** anything about limits left unset; cost
/// accounting the host never reports (see ``BudgetTracker/recordSpend(_:)``);
/// or fine-grained loop detection without a parameter fingerprint (see
/// ``BudgetTracker/consume(intent:parameterFingerprint:)``).
public struct ResourceBudget: Sendable {
    /// Maximum guarded actions (gate consultations) in the session.
    public let maxSteps: Int?

    /// Maximum session age in seconds, measured from ``BudgetTracker``
    /// creation on the tracker's clock. Session age is tracked as a
    /// high-water mark: a backwards clock adjustment can slow how fast age
    /// accrues, but it can never un-reach a limit the tracker already
    /// observed as reached.
    public let maxWallClock: TimeInterval?

    /// Per-tool call caps, keyed by the intent/tool name passed to the gate.
    /// Keys must **exactly** match that string — there is no fuzzy matching,
    /// deliberately (determinism over convenience) — so a misspelled key caps
    /// nothing and the tool is bounded only by `maxSteps`. Tools with no
    /// entry are uncapped by this limit.
    public let maxToolCalls: [String: Int]

    /// Cumulative abstract-cost ceiling. Sentinel does not know what a unit
    /// is — tokens, cents, API credits — the host reports spend through
    /// ``BudgetTracker/recordSpend(_:)`` and the session is exhausted once
    /// the running total reaches this value. Accumulation is IEEE double
    /// arithmetic: integer-unit reporting stays exact up to 2⁵³ units, but
    /// fractional units can under-count by a rounding epsilon at the exact
    /// boundary — prefer integer units (whole tokens, cents).
    public let spendCap: Double?

    /// Circuit-breaker threshold: how many times the *same* invocation
    /// (intent name + parameter fingerprint) may run before further repeats
    /// are denied. This is the enforced counterpart of `AnomalyDetector`'s
    /// heuristic intent-loop event.
    public let maxIdenticalInvocations: Int?

    /// Negative caps are clamped to zero — zero means "already exhausted" —
    /// never reinterpreted as "unset"; a NaN cap is likewise treated as zero
    /// (a garbage value in a security limit resolves to the stricter reading
    /// and surfaces the bug loudly). `+infinity` is treated as unset: it
    /// imposes no bound either way.
    public init(
        maxSteps: Int? = nil,
        maxWallClock: TimeInterval? = nil,
        maxToolCalls: [String: Int] = [:],
        spendCap: Double? = nil,
        maxIdenticalInvocations: Int? = nil
    ) {
        self.maxSteps = maxSteps.map { max(0, $0) }
        self.maxWallClock = maxWallClock.flatMap { ($0.isNaN || $0 < 0) ? 0 : ($0.isFinite ? $0 : nil) }
        self.maxToolCalls = maxToolCalls.mapValues { max(0, $0) }
        self.spendCap = spendCap.flatMap { ($0.isNaN || $0 < 0) ? 0 : ($0.isFinite ? $0 : nil) }
        self.maxIdenticalInvocations = maxIdenticalInvocations.map { max(0, $0) }
    }

    /// True when at least one cap is actually set. An "empty" budget enforces
    /// nothing; `Assurance` SENT006 treats it the same as no budget at all.
    public var enforcesAnyCap: Bool {
        maxSteps != nil || maxWallClock != nil || spendCap != nil
            || maxIdenticalInvocations != nil || !maxToolCalls.isEmpty
    }
}

/// The tracker's deterministic answer for one consumption attempt.
public enum BudgetVerdict: Sendable, Equatable {
    /// Within budget; the gate may continue to policy evaluation.
    case allow
    /// A cap is breached; the gate must deny without running the body.
    case deny(reason: String)
}

/// Session-scoped consumption ledger and enforcement point.
///
/// Create one tracker per agent session and pass it to every
/// `Sentinel.guardAction` call in that session via ``BudgetCheck``. The actor
/// serializes recording and checking, so every verdict is computed against a
/// consistent ledger even under concurrent gate calls.
///
/// **Guarantees:** verdicts are pure functions of the budget, the recorded
/// consumption, and the injected clock; denied attempts still consume budget,
/// so hammering a denial can never mint fresh headroom; session age is
/// latched (see ``ResourceBudget/maxWallClock``); every counter advance is
/// overflow-checked — a counter that reaches `Int.max` saturates and every
/// further attempt is denied (fail closed), never wrapped back to fresh
/// headroom and never a trap. **Does not guarantee:**
/// enforcement for actions that bypass the gate or never attach the tracker,
/// nor spend accounting more complete than the host's `recordSpend` calls.
///
/// Memory note: both ledgers are bounded on BOTH axes — entry COUNT and key
/// LENGTH — because both are reachable from model-chosen text. Entries only
/// admit attempts that survive the session-wide limits, so when `maxSteps` is
/// set growth is bounded by it; when it is not, a fail-closed ceiling
/// (`maxFingerprintLedgerEntries`, clamped by `maxLedgerEntriesHardCeiling`)
/// denies further DISTINCT invocations rather than growing without bound
/// (`maxWallClock`/`spendCap` bound time and spend, not call count, so they do
/// not bound a ledger). Keys past `maxLedgerKeyBytes` are stored as their
/// SHA-256, so a single huge argument cannot be retained for the session.
/// An uncapped long-lived session should still be given a fresh tracker per
/// agent turn.
public actor BudgetTracker {
    /// Fail-closed ceiling on the ledgers, so a model that varies its tool name
    /// or parameter fingerprint on every call cannot grow them without bound
    /// (see `consume`). Chosen far above any honest on-device agent turn's
    /// distinct-call count and matched to the resident-history bound used
    /// elsewhere (`SecureAuditLog`), so it is a runaway backstop, not a working
    /// limit. Internal (not private) so the bounded-ledger test can assert
    /// against it without guessing.
    static let maxFingerprintLedgerEntries = 4096

    /// Absolute ceiling the `maxSteps` float cannot exceed. Without it, a
    /// declared-but-enormous `maxSteps` silently disabled the ledger bound (see
    /// ``ledgerCeiling``). 65 536 entries of at most
    /// ``maxLedgerKeyBytes``-sized keys is a few megabytes — a runaway backstop
    /// that is still cheaper than the runaway it stops.
    static let maxLedgerEntriesHardCeiling = 65_536

    /// Longest ledger key stored verbatim; anything longer is stored as its
    /// digest. Comfortably above any real tool name plus a resolved parameter
    /// summary, and far below the megabyte-scale arguments a hijacked model can
    /// produce.
    static let maxLedgerKeyBytes = 256

    public let budget: ResourceBudget

    private let now: @Sendable () -> Date
    private let sessionStart: Date
    private let diagnostics: (any DiagnosticSink)?
    private var elapsedHighWater: TimeInterval = 0
    private var stepsTaken = 0
    private var callsPerTool: [String: Int] = [:]
    private var identicalRuns: [String: Int] = [:]
    private var unitsSpent: Double = 0

    /// - Parameters:
    ///   - budget: the caps to enforce for this session.
    ///   - now: injectable clock so wall-clock enforcement is testable;
    ///          defaults to the system clock.
    ///   - diagnostics: optional sink receiving a redaction-safe event per
    ///          cap denial (cap label + intent name only — fingerprints and
    ///          spend values never leave the ledger). Observability only;
    ///          verdicts are identical with or without a sink.
    public init(
        budget: ResourceBudget,
        now: @escaping @Sendable () -> Date = { Date() },
        diagnostics: (any DiagnosticSink)? = nil
    ) {
        self.budget = budget
        self.now = now
        self.sessionStart = now()
        self.diagnostics = diagnostics
    }

    /// Every deny funnels through here so the diagnostic event and the
    /// verdict can never disagree. `capKind` is the stable cap label; the
    /// reason is the developer-facing sentence the verdict carries.
    private func denied(_ capKind: String, intent: String?, _ reason: String) -> BudgetVerdict {
        diagnostics?.emit(.budgetDenied(capKind: capKind, intent: intent))
        return .deny(reason: reason)
    }

    /// The entry ceiling both ledgers share, for this tracker's budget.
    ///
    /// It floats up to an explicit larger `maxSteps` — a session allowed 10 000
    /// steps may legitimately produce 10 000 distinct invocations, and denying
    /// it at 4096 would be the guard breaking honest use — but it is then
    /// clamped to ``maxLedgerEntriesHardCeiling``. Without that clamp,
    /// `ResourceBudget(maxSteps: 10_000_000)` — a plausible way to write
    /// "declared but effectively unlimited", and one that satisfies Assurance
    /// SENT006 because a cap *is* set — restored the exact unbounded-growth
    /// vector the ceiling was added to close.
    private var ledgerCeiling: Int {
        Swift.min(
            Swift.max(Self.maxFingerprintLedgerEntries, budget.maxSteps ?? 0),
            Self.maxLedgerEntriesHardCeiling)
    }

    /// A bounded, collision-free storage key for a ledger.
    ///
    /// Ledger keys are built from `intent` and `parameterFingerprint`, and BOTH
    /// can be model-chosen and arbitrarily long: `ToolCallGate` builds the
    /// fingerprint by joining canonicalized argument VALUES verbatim, so a tool
    /// call carrying a 4 MB argument used to be retained, in full, for the life
    /// of the session — under a ledger documented as hard-bounded. Anything past
    /// ``maxLedgerKeyBytes`` is replaced by its SHA-256.
    ///
    /// The `r:`/`h:` prefixes are not decoration. Without them a short intent
    /// whose name happened to be 64 hex characters would occupy the same key as
    /// some long invocation's digest, and two unrelated invocations would share
    /// one counter. The prefix makes the two key spaces disjoint by
    /// construction, so the only remaining collision source is SHA-256 itself.
    ///
    /// This is a memory bound, not a privacy control: a key under the threshold
    /// is still stored verbatim, exactly as before.
    private static func ledgerKey(_ text: String) -> String {
        let utf8 = text.utf8
        guard utf8.count > maxLedgerKeyBytes else { return "r:" + text }
        return "h:" + SHA256.hash(data: Data(utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Report host-measured cost in whatever unit ``ResourceBudget/spendCap``
    /// was set in (tokens, cents, credits). Non-positive amounts — including
    /// `-infinity` — are ignored: spend only accumulates, so a buggy or
    /// hostile "refund" cannot reopen an exhausted budget. A positive-infinite
    /// or NaN report means the host's own accounting is broken; that resolves
    /// to exhaustion (the stricter reading), not to a dropped sample.
    public func recordSpend(_ units: Double) {
        guard !(units <= 0) else { return }
        guard units.isFinite else {
            diagnostics?.emit(.budgetSpendAnomaly())
            unitsSpent = .greatestFiniteMagnitude
            return
        }
        unitsSpent += units
        // IEEE addition of two finite values can still round to +infinity at
        // the extreme; clamp so the running total stays a finite, comparable
        // exhaustion mark (every cap comparison would also deny on infinity —
        // the clamp just keeps the ledger's invariant simple).
        if !unitsSpent.isFinite { unitsSpent = .greatestFiniteMagnitude }
    }

    /// Non-consuming preflight of the session-wide limits: steps already
    /// taken, wall clock, and spend. Per-tool caps and the circuit breaker
    /// are only evaluated in ``consume(intent:parameterFingerprint:)``
    /// because they need to know which invocation is being attempted.
    public func check() -> BudgetVerdict {
        if let cap = budget.maxSteps, stepsTaken >= cap {
            return denied("steps", intent: nil, "Resource budget: step cap of \(cap) exhausted.")
        }
        return sessionWideVerdict(intent: nil)
    }

    /// Record one gate consultation and return the verdict for it.
    /// `guardAction` calls this before policy evaluation; a host driving its
    /// own agent loop can also call it directly.
    ///
    /// - Parameters:
    ///   - intent: the tool/intent name — the same string passed to the gate.
    ///   - parameterFingerprint: a stable digest of the *resolved* parameters
    ///     (e.g. `"to=a@b.c|subject=Hi"`). Pass one whenever you can: with
    ///     `nil` the circuit breaker counts every call to `intent` as
    ///     identical, which is coarser and therefore stricter.
    public func consume(intent: String, parameterFingerprint: String? = nil) -> BudgetVerdict {
        // Every counter advance below is saturating, never trapping or
        // wrapping: a counter that has reached `Int.max` can no longer count,
        // and a ledger that cannot count can no longer enforce its cap — so
        // saturation IS exhaustion (deny), not a crash and never a wrap back
        // to fresh headroom. Unreachable by honest use; cheap to close.
        if stepsTaken.addSaturating(1) {
            return denied("counter-saturated", intent: intent,
                "Resource budget: step counter saturated — failing closed.")
        }
        if let cap = budget.maxSteps, stepsTaken > cap {
            return denied("steps", intent: intent,
                "Resource budget: step cap of \(cap) exhausted.")
        }
        if case .deny(let reason) = sessionWideVerdict(intent: intent) {
            return .deny(reason: reason)
        }

        // Only attempts that survive the session-wide limits enter the
        // ledgers below, so an exhausted session cannot be made to grow
        // memory by hammering it with ever-varying fingerprints.
        //
        // Both ledgers are bounded on BOTH axes — how many keys they hold and
        // how long a key may be — because BOTH axes are reachable from
        // model-chosen text. An earlier version bounded neither for
        // `callsPerTool`, on the stated ground that it "is keyed by
        // developer-declared intent names and stays small". That was false for
        // the adapter this package ships: `ToolCallGate` charges the budget on
        // the UNDECLARED-tool path under the canonicalized tool name the MODEL
        // chose — a name that matched no declaration, which is exactly why it is
        // being refused. Every refused call planted a permanent arbitrary-length
        // key.
        let toolKey = Self.ledgerKey(intent)
        if callsPerTool[toolKey] == nil, callsPerTool.count >= ledgerCeiling {
            return denied("tool-ledger", intent: intent,
                "Resource budget: the per-tool ledger reached its \(ledgerCeiling)-entry cap "
                    + "— refusing further distinct tool names (fail closed). A session naming "
                    + "this many distinct tools is itself runaway.")
        }
        var toolCount = callsPerTool[toolKey, default: 0]
        let toolCounterSaturated = toolCount.addSaturating(1)
        callsPerTool[toolKey] = toolCount

        if toolCounterSaturated {
            return denied("counter-saturated", intent: intent,
                "Resource budget: call counter for '\(intent)' saturated — failing closed.")
        }
        // The per-tool cap is checked BEFORE the fingerprint ledger is
        // touched: attempts already doomed by this cap must not keep planting
        // fresh model-varied fingerprints — with `maxToolCalls` but no
        // session-wide cap, that would be unbounded memory growth in the
        // ledger, steerable by content the model controls.
        //
        // Looked up on the RAW intent, not the ledger key: `maxToolCalls` is a
        // developer-declared dictionary written with real tool names in it, and
        // the ledger key is an internal storage detail.
        if let cap = budget.maxToolCalls[intent], toolCount > cap {
            return denied("tool-calls", intent: intent,
                "Resource budget: '\(intent)' exceeded its cap of \(cap) call\(cap == 1 ? "" : "s").")
        }
        // U+001F (unit separator) keeps ("ab", "c") distinct from ("a", "bc")
        // and cannot plausibly appear in an intent type name.
        let invocation = Self.ledgerKey(intent + "\u{1F}" + (parameterFingerprint ?? ""))
        // Bound the distinct-fingerprint ledger, fail closed. The fingerprint
        // is MODEL-controlled, and only `maxSteps` bounds the NUMBER of
        // admitted attempts — `maxWallClock`/`spendCap` bound time and spend,
        // not call count, and a `maxIdenticalInvocations`-only (or fully
        // session-uncapped) tracker bounds neither. Without this, a hijacked
        // model varying the fingerprint every call would grow the ledger
        // without bound: a memory-DoS steerable by content the model controls,
        // exactly the vector the per-tool-cap ordering above closes for its
        // case. When a NEW fingerprint would push the ledger past the ceiling,
        // deny rather than plant — a session producing this many DISTINCT
        // parameterizations is itself runaway, the circuit breaker's own
        // concern. Only NEW keys are gated: an already-tracked fingerprint
        // keeps counting even with the ledger full, so a genuine loop still
        // trips its own `maxIdenticalInvocations` cap first.
        if identicalRuns[invocation] == nil, identicalRuns.count >= ledgerCeiling {
            return denied("circuit-breaker-ledger", intent: intent,
                "Circuit breaker: the distinct-invocation ledger reached its "
                    + "\(ledgerCeiling)-entry cap — refusing further distinct invocations "
                    + "(fail closed). Set maxSteps or use a fresh tracker per agent turn.")
        }
        var runCount = identicalRuns[invocation, default: 0]
        let runCounterSaturated = runCount.addSaturating(1)
        identicalRuns[invocation] = runCount

        if runCounterSaturated {
            return denied("counter-saturated", intent: intent,
                "Circuit breaker: repeat counter for '\(intent)' saturated — failing closed.")
        }
        if let cap = budget.maxIdenticalInvocations, runCount > cap {
            return denied("identical-invocations", intent: intent,
                "Circuit breaker: '\(intent)' repeated with identical parameters more than \(cap) time\(cap == 1 ? "" : "s").")
        }
        // Observability only, and only for ADMITTED attempts (every denial
        // above already emitted `cap-denied`): a counts-only ledger snapshot
        // so a sink can render live gauges. The verdict is already `.allow`
        // before this runs — a sink can never change it — and with no sink
        // wired the snapshot is never built.
        if diagnostics != nil {
            // Saturating Double→Int: `Int(_: Double)` TRAPS past `Int.max`,
            // and both values are reachable by a broken clock or an absurd
            // declared cap — a trap in the gate is an attacker-aimable DoS,
            // so the gauge saturates instead (it is a rendering, not a limit).
            func wholeSeconds(_ interval: TimeInterval) -> Int {
                let rounded = interval.rounded()
                guard rounded >= 0 else { return 0 }
                guard rounded < 9e18 else { return Int.max }
                return Int(rounded)
            }
            diagnostics?.emit(.budgetCharged(
                intent: intent,
                stepsUsed: stepsTaken, stepsCap: budget.maxSteps,
                toolCallsUsed: toolCount, toolCallsCap: budget.maxToolCalls[intent],
                spendUsed: unitsSpent, spendCap: budget.spendCap,
                elapsedSeconds: wholeSeconds(elapsedHighWater),
                wallClockCapSeconds: budget.maxWallClock.map(wholeSeconds)
            ))
        }
        return .allow
    }

    /// TEST SEAM — internal on purpose (reachable only via `@testable`).
    /// Preloads the consumption ledgers so counter-saturation behavior is
    /// provable without `Int.max` real consultations. Ledgers not passed are
    /// left untouched.
    ///
    /// Keys are given in the NATURAL form — a tool name, and the
    /// `intent + "\u{1F}" + fingerprint` composition `consume` builds — and are
    /// run through the same ``ledgerKey(_:)`` derivation `consume` uses. That is
    /// deliberate: a test that spelled the storage key itself would keep passing
    /// while silently preloading a bucket the real code never reads, and the
    /// saturation guard it exists to watch would be testing nothing.
    func preloadCountersForTesting(
        stepsTaken: Int? = nil,
        callsPerTool: [String: Int]? = nil,
        identicalRuns: [String: Int]? = nil
    ) {
        if let stepsTaken { self.stepsTaken = stepsTaken }
        if let callsPerTool {
            self.callsPerTool = Dictionary(
                uniqueKeysWithValues: callsPerTool.map { (Self.ledgerKey($0.key), $0.value) })
        }
        if let identicalRuns {
            self.identicalRuns = Dictionary(
                uniqueKeysWithValues: identicalRuns.map { (Self.ledgerKey($0.key), $0.value) })
        }
    }

    /// Re-screen of the session-wide limits run by the gate *after* the
    /// confirmation/authentication wait and immediately before the body.
    /// Non-consuming — the attempt was already charged at admission; this
    /// only catches a session that expired (wall clock) or was exhausted
    /// (spend) while the gate waited on the user.
    func recheckBeforeExecution() -> BudgetVerdict {
        sessionWideVerdict(intent: nil)
    }

    /// Limits that do not depend on which invocation is being attempted.
    /// Boundary comparisons are `>=`: reaching a cap exactly is exhaustion,
    /// not the last drop of headroom (fail closed at the boundary).
    /// `intent` is diagnostics metadata only (nil for the intent-less
    /// preflight and pre-execution re-screen).
    private func sessionWideVerdict(intent: String?) -> BudgetVerdict {
        if let cap = budget.maxWallClock {
            elapsedHighWater = max(elapsedHighWater, now().timeIntervalSince(sessionStart))
            if elapsedHighWater >= cap {
                return denied("wall-clock", intent: intent,
                    "Resource budget: session wall-clock limit of \(cap)s reached.")
            }
        }
        if let cap = budget.spendCap, unitsSpent >= cap {
            return denied("spend", intent: intent,
                "Resource budget: spend cap of \(cap) units reached.")
        }
        return .allow
    }

    /// TEST SEAM — internal on purpose (reachable only via `@testable`): the
    /// fingerprint-ledger entry count, so the bounded-memory claim (attempts
    /// denied by a per-tool cap plant no fresh fingerprints) is provable
    /// without exposing the ledger contents.
    var identicalRunLedgerCountForTesting: Int { identicalRuns.count }

    /// TEST SEAM — the per-tool ledger's entry count, for the same reason.
    var toolLedgerCountForTesting: Int { callsPerTool.count }

    /// TEST SEAM — the widest key either ledger holds, so "keys are bounded"
    /// is asserted against the real storage rather than inferred from the
    /// hashing helper.
    var widestLedgerKeyByteCountForTesting: Int {
        let widest = { (keys: Dictionary<String, Int>.Keys) in
            keys.reduce(0) { Swift.max($0, $1.utf8.count) }
        }
        return Swift.max(widest(callsPerTool.keys), widest(identicalRuns.keys))
    }
}

/// Bundles a session ``BudgetTracker`` with this attempt's parameter
/// fingerprint, for handing to `Sentinel.guardAction` (the same shape as
/// `EgressCheck`). The gate charges the tracker before evaluating policy.
public struct BudgetCheck: Sendable {
    public let tracker: BudgetTracker
    public let parameterFingerprint: String?

    /// - Parameters:
    ///   - tracker: the session's ledger; share one across the whole session.
    ///   - parameterFingerprint: stable digest of the resolved parameters for
    ///     the circuit breaker; `nil` makes the breaker per-intent (stricter).
    public init(using tracker: BudgetTracker, parameterFingerprint: String? = nil) {
        self.tracker = tracker
        self.parameterFingerprint = parameterFingerprint
    }
}
