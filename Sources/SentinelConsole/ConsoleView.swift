// SPDX-License-Identifier: Apache-2.0
//
//  ConsoleView.swift
//  SentinelConsole
//
//  The drop-in SwiftUI inspector. Deliberately a THIN projection: every
//  string it draws comes out of a ``ConsoleState`` snapshot, which the
//  reducer already display-folded — the view adds layout, never content.
//  The reducer and the transcript renderer carry the tests; this file
//  carries the pixels, and compiles only where SwiftUI exists.
//
//  Mounting is observation-only: the view iterates the feed's snapshot
//  stream. Unmounting cancels its `.task`, which ends that one stream;
//  nothing about the feed, the gate, or any audit log changes. Cost when
//  not mounted: none — no stream exists until a view (or other observer)
//  asks for one.
//

#if canImport(SwiftUI)
import Sentinel
import SwiftUI

/// A live, read-only inspector over a ``SentinelConsoleFeed``.
///
/// **Guarantees:** renders only the feed's reduced state — it can neither
/// mint events, reach any gate, nor mutate anything (its single stored
/// dependency is the feed it observes); unmounting mid-stream affects the
/// feed's state and the underlying audit trail not at all. **Does not
/// guarantee:** a stable visual layout across versions (debug surface),
/// or events from before the feed was wired.
public struct SentinelConsoleView: View {
    private let feed: SentinelConsoleFeed
    @State private var state: ConsoleState

    public init(feed: SentinelConsoleFeed) {
        self.feed = feed
        self._state = State(initialValue: feed.currentState)
    }

    public var body: some View {
        List {
            Section("Decisions (\(state.decisions.count))") {
                if state.decisions.isEmpty {
                    Text("None observed").foregroundStyle(.secondary)
                }
                // Newest first for a live panel; the ring is newest-last.
                ForEach(Array(state.decisions.reversed().enumerated()), id: \.offset) { _, decision in
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text(decision.outcome).bold()
                                .foregroundStyle(color(forOutcome: decision.outcome))
                            Text(decision.intent).lineLimit(1)
                        }
                        Text("\(decision.disposition) · trust \(decision.trust) · caps \(decision.capabilities.isEmpty ? "none" : decision.capabilities)")
                            .font(.caption).foregroundStyle(.secondary)
                        if !decision.signals.isEmpty {
                            Text("signals: \(decision.signals.joined(separator: ", "))")
                                .font(.caption).foregroundStyle(.orange)
                        }
                        if let decidedBy = decision.decidedBy {
                            Text("decided by \(decidedBy)")
                                .font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                }
            }

            Section("Policy traces (\(state.traces.count))") {
                if state.traces.isEmpty {
                    Text("None observed").foregroundStyle(.secondary)
                }
                ForEach(Array(state.traces.reversed().enumerated()), id: \.offset) { _, trace in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(trace.intent).bold().lineLimit(1)
                        ForEach(Array(trace.rules.enumerated()), id: \.offset) { _, rule in
                            Text("\(rule.name) → \(rule.verdict)")
                                .font(.caption.monospaced())
                        }
                        if trace.omittedRules > 0 {
                            Text("+\(trace.omittedRules) more rules")
                                .font(.caption2).foregroundStyle(.secondary)
                        }
                        Text("decided by \(trace.decidedBy)")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }
            }

            Section("Budget") {
                if let budget = state.budget {
                    row("Steps", used: "\(budget.stepsUsed)", cap: budget.stepsCap.map(String.init))
                    row("Tool calls", used: "\(budget.toolCallsUsed)", cap: budget.toolCallsCap.map(String.init))
                    if let spend = budget.spendUsed {
                        row("Spend", used: spend, cap: budget.spendCap)
                    }
                    if let elapsed = budget.elapsedSeconds {
                        row("Wall clock (s)", used: "\(elapsed)",
                            cap: budget.wallClockCapSeconds.map(String.init))
                    }
                } else {
                    Text("No ledger snapshot observed").foregroundStyle(.secondary)
                }
                if state.budgetDenials > 0 {
                    Text("Cap denials: \(state.budgetDenials)").foregroundStyle(.red)
                }
            }

            Section("Egress screens (\(state.egressScreens.count))") {
                if state.egressScreens.isEmpty {
                    Text("None observed").foregroundStyle(.secondary)
                }
                ForEach(Array(state.egressScreens.reversed().enumerated()), id: \.offset) { _, screen in
                    Text("\(screen.mode): \(screen.findingCount) findings · max \(screen.maxSeverity)"
                        + (screen.kinds.isEmpty ? "" : " · \(screen.kinds.joined(separator: ", "))"))
                        .font(.caption)
                }
            }

            Section("Anomalies (\(state.anomalies.count))") {
                if state.anomalies.isEmpty {
                    Text("None observed").foregroundStyle(.secondary)
                }
                ForEach(Array(state.anomalies.reversed().enumerated()), id: \.offset) { _, anomaly in
                    Text("\(anomaly.kind) · \(anomaly.sampleCount) samples")
                        .font(.caption).foregroundStyle(.red)
                }
            }

            Section("Audit chain") {
                if let chain = state.auditChain {
                    Text("head #\(chain.headSequence) \(chain.headHashPrefix)…")
                        .font(.caption.monospaced())
                    Text("\(chain.retainedEntries) resident · signer \(chain.signerBackend) · tier \(chain.durabilityTier)")
                        .font(.caption).foregroundStyle(.secondary)
                } else {
                    Text("No chain status observed").foregroundStyle(.secondary)
                }
            }

            if state.prunedEntries > 0 || state.unrecognizedEvents > 0 {
                Section("Console") {
                    if state.prunedEntries > 0 {
                        Text("\(state.prunedEntries) entries pruned from view (audit unaffected)")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                    if state.unrecognizedEvents > 0 {
                        Text("\(state.unrecognizedEvents) unrecognized events")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .task {
            for await snapshot in feed.states() {
                state = snapshot
            }
        }
    }

    private func row(_ label: String, used: String, cap: String?) -> some View {
        HStack {
            Text(label)
            Spacer()
            Text("\(used) / \(cap ?? "∞")").font(.caption.monospaced())
        }
    }

    /// The outcome strings are `AuditEntry.Outcome` raw values, arriving as
    /// plain text on a self-describing event stream (this target depends on
    /// `Sentinel` only, so there is no enum to switch over exhaustively).
    /// `confirmed-by-grant` is named EXPLICITLY rather than left to the
    /// `default` arm: it is an admission, and rendering the one outcome that
    /// means "this ran without asking the user" in the same neutral grey as an
    /// event the console does not recognize is exactly backwards for a
    /// debugging surface.
    private func color(forOutcome outcome: String) -> Color {
        switch outcome {
        case "allowed", "confirmed", "authenticated", "confirmed-by-grant": return .green
        case "denied", "deniedByBudget", "blockedByEgress", "blockedByUser",
             "invalidatedBeforeExecution", "staleDecision": return .red
        default: return .secondary
        }
    }
}
#endif
