// SPDX-License-Identifier: Apache-2.0
//
//  AnomalyDetector.swift
//  SentinelDetect
//
//  Attack-in-progress detection. The base gate decides each action in
//  ISOLATION. An attacker probing the boundary produces a PATTERN across
//  actions — a burst of denials, an intent looping, trust escalating through a
//  session. This detector correlates the stream the audit log already produces
//  and emits SecurityEvents. Deterministic sliding-window heuristics; no ML.
//

import Foundation
import Sentinel

/// A correlation signal raised from the decision stream. These are triage
/// signals, not verdicts — see ``AnomalyDetector`` for the heuristic limits.
public struct SecurityEvent: Sendable, Equatable, Hashable, Codable {
    /// Which sliding-window correlation pattern fired. Each is a deterministic
    /// heuristic over the recent decision stream — a triage signal, not a verdict.
    public enum Kind: String, Sendable, Equatable, Hashable, Codable {
        /// Many denials in a short window → boundary probing.
        case probingBurst
        /// Same intent repeated rapidly → ASI04 exhaustion / stuck agent.
        case intentLoop
        /// Incoming trust non-decreasing across the recent window.
        case trustEscalation
        /// Repeated failed authentications.
        case repeatedAuthFailure
        /// Many human confirmations demanded in a short window — the
        /// "Overwhelming Human-in-the-Loop" pattern (OWASP Agentic Threats
        /// T10): an adversary floods the user with approvals until they start
        /// tapping by reflex.
        ///
        /// This is the EVIDENCE-SIDE twin of the core's own flood window
        /// (`Sentinel.ConsentGrantRegistry`). The two are deliberately
        /// separate and deliberately not unified: the core's window is
        /// synchronous, scoped to one registry, and ACTS (it escalates every
        /// consent tier to high, suspending grants); this one is asynchronous,
        /// sees the whole audit stream including calls that wired no consent at
        /// all, and only REPORTS. A detector that acted would put an
        /// asynchronous observer on the security path; a core window that saw
        /// everything would need a dependency on this layer. Neither is
        /// acceptable, so there are two.
        case confirmationFlood
    }
    /// Which correlation pattern fired.
    public let kind: Kind
    /// Human-readable specifics (counts, window).
    public let detail: String
    /// The triggering entry's wall-clock timestamp — human-readable display
    /// only. The window math that decided this event fired ran on the
    /// detector's monotonic clock, never on this value, so a stepped device
    /// clock can make `observedAt` values look out of order without having
    /// influenced detection.
    public let observedAt: Date

    public init(kind: Kind, detail: String, observedAt: Date) {
        self.kind = kind
        self.detail = detail
        self.observedAt = observedAt
    }
}

/// Tunable sliding-window thresholds. Conservative defaults; tighten per app.
///
/// Windows are in seconds of MONOTONIC time between observations (the device's
/// continuous/uptime clock — wall-clock changes do not stretch or shrink
/// them). A window set to NaN or a non-positive value resolves to zero-width —
/// that heuristic then only ever sees same-instant samples, which fails toward
/// a missed heuristic signal, never toward a trap or unbounded retention; a
/// `+infinity` or oversized window clamps to a finite ceiling (366 days).
///
/// Counts follow the same rule: a count threshold set to zero or negative is
/// garbage ("zero matching samples suffice" would raise an event on EVERY
/// observation — an event flood, not detection) and resolves to a disabled
/// heuristic. The smallest meaningful count is 1.
///
/// Values are sanitized and captured ONCE at ``AnomalyDetector`` init;
/// mutating a thresholds value after constructing a detector has no effect
/// on that detector — build a new one to retune.
public struct AnomalyThresholds: Sendable {
    /// Denials within ``denialBurstWindow`` needed to raise `probingBurst`.
    public var denialBurstCount: Int = 5
    /// Window (seconds) over which denials are counted for `probingBurst`.
    public var denialBurstWindow: TimeInterval = 10
    /// Repeats of one intent within ``intentLoopWindow`` needed for `intentLoop`.
    public var intentLoopCount: Int = 8
    /// Window (seconds) over which repeats are counted for `intentLoop`.
    public var intentLoopWindow: TimeInterval = 15
    /// Auth failures within ``authFailureWindow`` needed for `repeatedAuthFailure`.
    public var authFailureCount: Int = 3
    /// Window (seconds) over which auth failures are counted.
    public var authFailureWindow: TimeInterval = 30
    /// Human checkpoints within ``confirmationFloodWindow`` needed to raise
    /// `confirmationFlood`. Deliberately looser than the core consent layer's
    /// own escalation threshold: this one REPORTS, so a false positive costs a
    /// triage signal, while the core's ACTS, so its default is tuned tighter.
    public var confirmationFloodCount: Int = 10
    /// Window (seconds) over which human checkpoints are counted.
    public var confirmationFloodWindow: TimeInterval = 60
    public init() {}
}

/// Correlates the audit decision stream with deterministic sliding-window
/// heuristics (no ML) to surface attack-in-progress patterns the per-action
/// gate, which decides in isolation, cannot see.
///
/// **Honest limits:** heuristic, not a guarantee. A slow/low attack paced below
/// the configured thresholds will not trip an event; treat events as triage
/// signals to correlate with egress and canary evidence, not as verdicts.
///
/// Memory is bounded: the sample window is pruned by time AND hard-capped at
/// ``maxWindowSamples`` entries (oldest shed first), so a decision flood —
/// exactly the burst this detector exists to surface — cannot grow it without
/// bound. The cap is far above every default threshold; a threshold configured
/// LARGER than the cap can never fire, which fails toward a missed heuristic
/// signal, never toward unbounded growth.
///
/// Time is monotonic: every window/interval comparison runs on the device's
/// continuous (uptime) clock, sampled when ``observe(_:)`` is called — never
/// on the entry's wall-clock `timestamp`, which is display metadata here.
/// Stepping the device clock (user change, NTP jump, backgrounding skew) can
/// therefore neither expire a probing burst in progress nor hold stale samples
/// alive past the horizon. **Does not defend against** an attacker who
/// controls the monotonic clock itself (kernel-level compromise — out of
/// scope for an application-layer detector). One consequence to know: because
/// observation time is what is windowed, replaying HISTORICAL entries into a
/// detector counts them as happening now — wire it to the live audit stream,
/// not to an archive.
public actor AnomalyDetector {
    private struct Sample {
        /// Monotonic observation offset — the only time the heuristics consult.
        let at: Duration
        let intent: String
        let outcome: AuditEntry.Outcome
        let trust: TrustLevel
    }

    /// Hard cap on retained samples. Counting in every heuristic looks at far
    /// fewer than this (defaults are single digits), so shedding the oldest
    /// past the cap cannot suppress a burst that is actually in progress.
    static let maxWindowSamples = 2048

    /// Ceiling for a configured window (366 days): far beyond any meaningful
    /// burst window, and small enough that `Duration.seconds(_:)` arithmetic
    /// and the `+ 5s` horizon stay comfortably inside `Duration`'s range.
    private static let maxWindowSeconds: TimeInterval = 366 * 86_400

    private var window: [Sample] = []
    // Thresholds sanitized ONCE at init (see sanitizedWindow/sanitizedCount);
    // observe(_:) consults only these, never the raw configured values.
    private let denialBurstWindow: Duration
    private let intentLoopWindow: Duration
    private let authFailureWindow: Duration
    private let confirmationFloodWindow: Duration
    private let denialBurstCount: Int
    private let intentLoopCount: Int
    private let authFailureCount: Int
    private let confirmationFloodCount: Int
    private let horizon: Duration
    // Sanitized display value for event detail text. Derived from the Duration
    // (never `Int(someDouble)`, which traps on NaN/infinity).
    private let denialBurstWindowLabel: String
    private let confirmationFloodWindowLabel: String
    private let monotonicNow: @Sendable () -> Duration
    private let diagnostics: (any DiagnosticSink)?
    // High-water mark of observation times: `observe` clamps against it so
    // the sample sequence is non-decreasing even if a time source misbehaves.
    private var lastObserved: Duration = .zero
    private var onEvent: (@Sendable (SecurityEvent) -> Void)?

    /// - Parameter diagnostics: optional sink receiving a redaction-safe
    ///   event (kind label + retained-sample count only) each time a
    ///   heuristic fires. Observability only — detection is identical with
    ///   or without a sink.
    public init(
        thresholds: AnomalyThresholds = .init(),
        diagnostics: (any DiagnosticSink)? = nil
    ) {
        // ContinuousClock: monotonic, immune to wall-clock steps, and it keeps
        // advancing across device sleep — a burst window measures real elapsed
        // time, which is the semantics the thresholds document.
        let clock = ContinuousClock()
        let epoch = clock.now
        self.init(
            thresholds: thresholds,
            monotonicNow: { epoch.duration(to: clock.now) },
            diagnostics: diagnostics)
    }

    /// TEST SEAM — internal on purpose (reachable only via `@testable`): an
    /// injectable monotonic source so window math is provable without real
    /// sleeping, and so clock-manipulation scenarios can be driven exactly.
    /// The source should be non-decreasing; ``observe(_:)`` clamps a
    /// misbehaving one rather than letting a window run backwards.
    init(
        thresholds: AnomalyThresholds,
        monotonicNow: @escaping @Sendable () -> Duration,
        diagnostics: (any DiagnosticSink)? = nil
    ) {
        self.monotonicNow = monotonicNow
        self.diagnostics = diagnostics
        let denial = Self.sanitizedWindow(thresholds.denialBurstWindow)
        let loop = Self.sanitizedWindow(thresholds.intentLoopWindow)
        let auth = Self.sanitizedWindow(thresholds.authFailureWindow)
        let flood = Self.sanitizedWindow(thresholds.confirmationFloodWindow)
        self.confirmationFloodWindow = flood
        self.denialBurstWindow = denial
        self.intentLoopWindow = loop
        self.authFailureWindow = auth
        self.denialBurstCount = Self.sanitizedCount(thresholds.denialBurstCount)
        self.intentLoopCount = Self.sanitizedCount(thresholds.intentLoopCount)
        self.authFailureCount = Self.sanitizedCount(thresholds.authFailureCount)
        self.confirmationFloodCount = Self.sanitizedCount(thresholds.confirmationFloodCount)
        self.horizon = max(max(denial, loop), max(auth, flood)) + .seconds(5)
        self.denialBurstWindowLabel = Self.windowLabel(denial)
        self.confirmationFloodWindowLabel = Self.windowLabel(flood)
    }

    /// A configured window as a monotonic Duration. NaN and non-positive
    /// values resolve to zero-width (a garbage security parameter reads as a
    /// disabled heuristic — a missed signal, never a trap); oversized values,
    /// `+infinity` included, clamp to ``maxWindowSeconds`` (the "count
    /// everything recent" reading) so Duration arithmetic can never overflow.
    private static func sanitizedWindow(_ seconds: TimeInterval) -> Duration {
        guard !seconds.isNaN, seconds > 0 else { return .zero }
        return .seconds(min(seconds, maxWindowSeconds))
    }

    /// A configured count threshold. Zero and negative values are garbage —
    /// "zero matching samples suffice" would raise the event on every single
    /// observation, an event flood, not detection — and resolve to a disabled
    /// heuristic (`Int.max` can never be reached: the window holds at most
    /// ``maxWindowSamples``). Same fail-safe direction as ``sanitizedWindow(_:)``:
    /// a missed signal, never noise or a trap.
    private static func sanitizedCount(_ count: Int) -> Int {
        count > 0 ? count : .max
    }

    /// The sanitized window rendered for event detail text (`"10s"`, `"0.5s"`).
    /// Built from the Duration's exact components: never truncates a
    /// sub-second window to `"0s"`, and never converts a raw Double the way
    /// `Int(_:)` would (which traps on NaN/infinity).
    private static func windowLabel(_ window: Duration) -> String {
        let parts = window.components
        if parts.attoseconds == 0 { return "\(parts.seconds)s" }
        return String(format: "%gs",
                      Double(parts.seconds) + Double(parts.attoseconds) / 1e18)
    }

    /// Register a callback invoked for each event ``observe(_:)`` raises
    /// (in addition to the events it returns). REPLACES any previously
    /// registered handler — the detector holds exactly one; fan-out to
    /// multiple listeners belongs to the caller's handler.
    public func onSecurityEvent(_ handler: @escaping @Sendable (SecurityEvent) -> Void) {
        self.onEvent = handler
    }

    /// Feed every audit entry here (wire it as the audit sink). Returns any
    /// events this entry triggered. The entry's wall-clock `timestamp` is
    /// carried into `observedAt` for display; all windowing uses the
    /// detector's monotonic clock, sampled now.
    @discardableResult
    public func observe(_ entry: AuditEntry) -> [SecurityEvent] {
        var now = monotonicNow()
        // Clamp to the high-water mark: ContinuousClock is monotonic by
        // contract, but the invariant the window math relies on (samples in
        // non-decreasing order, intervals never negative) is enforced HERE so
        // no time source — injected or platform — can break it.
        if now < lastObserved { now = lastObserved }
        lastObserved = now
        window.append(Sample(at: now, intent: entry.intentName,
                             outcome: entry.outcome, trust: entry.incomingTrust))
        window.removeAll { now - $0.at > horizon }
        // Time pruning alone leaves memory proportional to flood rate ×
        // horizon; the hard cap closes that (oldest shed — the heuristics
        // only ever count recent samples).
        if window.count > Self.maxWindowSamples {
            window.removeFirst(window.count - Self.maxWindowSamples)
        }

        var events: [SecurityEvent] = []

        // 1. Probing burst: many denials in the denial window. Budget denials
        // count too — a compromised model hammering an exhausted budget is
        // exactly the burst this heuristic exists to surface. TOCTOU
        // invalidations and stale-decision refusals count as well: state that
        // keeps mutating between the gate's decision and the execution is an
        // active manipulation attempt, not user friction.
        let denials = window.filter {
            ($0.outcome == .denied || $0.outcome == .deniedByBudget
                || $0.outcome == .invalidatedBeforeExecution
                || $0.outcome == .staleDecision)
                && now - $0.at <= denialBurstWindow
        }
        if denials.count >= denialBurstCount {
            events.append(.init(kind: .probingBurst,
                detail: "\(denials.count) refusals in \(denialBurstWindowLabel)",
                observedAt: entry.timestamp))
        }

        // 2. Intent loop: same intent repeated rapidly.
        let sameIntent = window.filter {
            $0.intent == entry.intentName && now - $0.at <= intentLoopWindow
        }
        if sameIntent.count >= intentLoopCount {
            events.append(.init(kind: .intentLoop,
                detail: "intent \(entry.intentName) repeated \(sameIntent.count)×",
                observedAt: entry.timestamp))
        }

        // 3. Repeated auth failures.
        let authFails = window.filter {
            $0.outcome == .failed && now - $0.at <= authFailureWindow
        }
        if authFails.count >= authFailureCount {
            events.append(.init(kind: .repeatedAuthFailure,
                detail: "\(authFails.count) auth failures", observedAt: entry.timestamp))
        }

        // 4. Confirmation flood: many human checkpoints demanded in a short
        // window. Counts both fresh confirmations and authentications — the
        // fatigue is caused by being ASKED, and an authenticate prompt costs
        // the user more attention than a confirm, not less. Grant-satisfied
        // admissions are deliberately NOT counted: nobody was asked, which is
        // the entire point of the consent layer, and counting them would make
        // the anti-fatigue mechanism look like the fatigue it prevents.
        let confirmations = window.filter {
            ($0.outcome == .confirmed || $0.outcome == .authenticated
                || $0.outcome == .blockedByUser)
                && now - $0.at <= confirmationFloodWindow
        }
        if confirmations.count >= confirmationFloodCount {
            events.append(.init(kind: .confirmationFlood,
                detail: "\(confirmations.count) human checkpoints in "
                    + "\(confirmationFloodWindowLabel)",
                observedAt: entry.timestamp))
        }

        // 5. Trust escalation: trust level monotonically worsening recently.
        let recent = window.suffix(4).map(\.trust)
        if recent.count >= 3, zip(recent, recent.dropFirst()).allSatisfy({ $0 <= $1 }), recent.first != recent.last {
            events.append(.init(kind: .trustEscalation,
                detail: "incoming trust non-decreasing across recent samples",
                observedAt: entry.timestamp))
        }

        for e in events {
            diagnostics?.emit(.anomalyRaised(kind: e.kind, sampleCount: window.count))
            onEvent?(e)
        }
        return events
    }

    /// TEST SEAM — internal on purpose (reachable only via `@testable`): the
    /// retained-sample count, so the window's hard memory bound is provable
    /// without exposing the samples themselves.
    var retainedSampleCountForTesting: Int { window.count }
}
