// SPDX-License-Identifier: Apache-2.0
//
//  ConsoleFeed.swift
//  SentinelConsole
//
//  The live end of the console: a DiagnosticSink that reduces every event
//  into a ConsoleState under a lock and hands bounded snapshots to
//  observers. READ-ONLY AND OUT-OF-PATH by construction: the feed holds no
//  reference to any gate, policy, or log; it exposes nothing a decision
//  could consult; `emit` does a bounded reduction and returns — it cannot
//  throw, suspend, block on an observer, or push back on the caller. The
//  console OBSERVES the events of verdicts already fixed; a feed that is
//  slow, full, or deallocated changes nothing about what Sentinel does —
//  no decision consults a sink, and no evidence write depends on one.
//
//  Wiring patterns (both compile-checked in SentinelConsoleTests):
//
//    // Debug-only console, compiled out of release entirely:
//    #if DEBUG
//    let feed = SentinelConsoleFeed()
//    let sentinel = Sentinel(policy: .strictDefault, host: host,
//                            diagnostics: feed)
//    #else
//    let sentinel = Sentinel(policy: .strictDefault, host: host)
//    #endif
//
//    // Console beside an existing sink (events are payload-free by
//    // construction, so leaving both wired in release is safe):
//    let sentinel = Sentinel(policy: .strictDefault, host: host,
//                            diagnostics: MultiplexDiagnosticSink([
//                                OSLogDiagnosticSink(), feed]))
//

import Foundation
import Sentinel

/// Reduces the diagnostic event stream into observable ``ConsoleState``
/// snapshots.
///
/// **Guarantees:** `emit` is non-blocking and bounded (one lock-scoped
/// reduction; observer delivery buffers the NEWEST snapshot and never
/// waits); snapshots are values — an observer can never see a state
/// mid-mutation or mutate the feed's own; dropping the feed (or an
/// observer) loses nothing in any audit log, because no evidence write
/// depends on a sink — the audit path runs identically with or without
/// one. **Does not guarantee:** delivery of every intermediate state to a
/// slow observer (newest-wins conflation is the point — a debug UI wants
/// the current truth, not a backlog); events from code paths that ran
/// before the feed was wired; or a uniform ordering of emission against
/// persistence — the gate's `record` and the chain's `chain-status` fire
/// only after their appends, but a policy trace, budget denial, or egress
/// screen fires when its verdict is fixed, which can be before the
/// decision's audit record lands — so around a crash, the console and the
/// log can each hold an entry the other never saw. The log is the
/// evidence; the console is a view of it.
public final class SentinelConsoleFeed: DiagnosticSink, @unchecked Sendable {
    // @unchecked because NSLock-guarded mutable state has no checkable
    // spelling: every access to `state` and `continuations` below is inside
    // `lock.withLock`, and both stored types are themselves Sendable values.
    // (`Mutex` would express this to the compiler, but it needs iOS 18+ and
    // the package floor is iOS 17.)
    private let lock = NSLock()
    private var state: ConsoleState
    private var continuations: [UUID: AsyncStream<ConsoleState>.Continuation] = [:]

    /// - Parameter decisionLimit: the decisions-ring cap for the reduced
    ///   state; see ``ConsoleState/decisionLimit``.
    public init(decisionLimit: Int = ConsoleState.defaultDecisionLimit) {
        self.state = ConsoleState(decisionLimit: decisionLimit)
    }

    /// The current reduced state, as a snapshot.
    public var currentState: ConsoleState {
        lock.withLock { state }
    }

    /// Reduce one event and fan the new snapshot out to observers.
    /// Called synchronously on gate/budget/egress/anomaly code paths — the
    /// whole body is one bounded critical section; `yield` on a
    /// newest-conflating stream never blocks.
    public func emit(_ event: DiagnosticEvent) {
        lock.withLock {
            state.apply(event)
            for continuation in continuations.values {
                continuation.yield(state)
            }
        }
    }

    /// The current state followed by every subsequent snapshot, conflated
    /// newest-wins for slow consumers. Each call returns an independent
    /// stream; the stream finishes when its consumer stops iterating.
    public func states() -> AsyncStream<ConsoleState> {
        AsyncStream(bufferingPolicy: .bufferingNewest(1)) { continuation in
            let id = UUID()
            lock.withLock {
                // Registered and primed under one lock hold so no event can
                // fall between the initial snapshot and the live tail.
                continuations[id] = continuation
                continuation.yield(state)
            }
            // Installed AFTER registration: a stream terminated before this
            // line fires the handler immediately on assignment, so the
            // registration above can never outlive its consumer.
            continuation.onTermination = { [weak self] _ in
                self?.removeObserver(id)
            }
        }
    }

    private func removeObserver(_ id: UUID) {
        lock.withLock { _ = continuations.removeValue(forKey: id) }
    }
}

/// Forwards each event to several sinks, in order. Exists so wiring the
/// console never costs an adopter their existing sink (the gate takes one).
///
/// **Guarantees:** forwarding order is the array order, per event; the
/// multiplexer adds no buffering, filtering, or mutation. **Does not
/// guarantee:** isolation from a slow member — `emit` is synchronous, so
/// the sink contract (fast, non-blocking) must hold for every member.
public struct MultiplexDiagnosticSink: DiagnosticSink {
    private let sinks: [any DiagnosticSink]

    public init(_ sinks: [any DiagnosticSink]) {
        self.sinks = sinks
    }

    public func emit(_ event: DiagnosticEvent) {
        for sink in sinks { sink.emit(event) }
    }
}
