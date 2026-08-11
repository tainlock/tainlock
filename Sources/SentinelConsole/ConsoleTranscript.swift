// SPDX-License-Identifier: Apache-2.0
//
//  ConsoleTranscript.swift
//  SentinelConsole
//
//  Deterministic text renderings of the console's two shapes: a per-event
//  LINE (for streaming a live run into a terminal — the demo's `--console`
//  flag) and a full STATE panel (what the SwiftUI inspector shows, as
//  text). Both are pure functions, so golden-string tests can pin them
//  byte-for-byte, and both route every event-derived string through the
//  ``ConsoleText`` fold — `DiagnosticEvent.renderedFields` is NOT reused
//  verbatim, because it joins raw values and a model-chosen intent name
//  must not forge or bloat transcript lines.
//

import Sentinel

/// Deterministic text renderings of events and reduced state.
///
/// **Guarantees:** pure functions of their input — no clock, locale, or
/// environment — so identical input renders byte-identical text; every
/// event-derived string is display-folded (bounded, line-safe) before it
/// is placed on a line. **Does not guarantee:** stability of the exact
/// layout across library versions (this is a debug surface, not a wire
/// format — pin it in tests, do not parse it in production).
public enum ConsoleTranscript {
    /// One event as one line: `[subsystem] name key=value key=value`.
    /// Values are folded per field; a value containing a newline or a
    /// megabyte of combining marks renders as one bounded line.
    public static func line(for event: DiagnosticEvent) -> String {
        var parts = ["[\(event.subsystem.rawValue)]", ConsoleText.folded(event.name, limit: 60)]
        for field in event.fields {
            let key = ConsoleText.folded(field.key, limit: 60)
            let value = ConsoleText.folded(field.value.description)
            parts.append("\(key)=\(value)")
        }
        return parts.joined(separator: " ")
    }

    /// The whole reduced state as a multi-line panel, section by section.
    /// Sections with nothing to show say so explicitly — an empty console
    /// must be distinguishable from an unwired one only by its header
    /// counters, never by guesswork.
    public static func render(_ state: ConsoleState) -> String {
        var lines: [String] = []
        lines.append("SENTINEL CONSOLE — \(state.totalEvents) event\(state.totalEvents == 1 ? "" : "s")"
            + (state.prunedEntries > 0 ? " (\(state.prunedEntries) pruned from view)" : "")
            + (state.unrecognizedEvents > 0 ? " (\(state.unrecognizedEvents) unrecognized)" : ""))

        lines.append("── decisions (\(state.decisions.count) shown)")
        if state.decisions.isEmpty { lines.append("   none observed") }
        for decision in state.decisions {
            var line = "   \(decision.outcome) \(decision.intent)"
                + " — \(decision.disposition), trust \(decision.trust)"
                + ", caps \(decision.capabilities.isEmpty ? "none" : decision.capabilities)"
            if !decision.signals.isEmpty {
                line += ", signals \(decision.signals.joined(separator: "+"))"
            }
            if decision.depth > 1 { line += ", depth \(decision.depth)" }
            if let decidedBy = decision.decidedBy { line += " [\(decidedBy)]" }
            lines.append(line)
        }
        if !state.outcomeCounts.isEmpty {
            let tally = state.outcomeCounts.sorted { $0.key < $1.key }
                .map { "\($0.key)=\($0.value)" }
                .joined(separator: " ")
            lines.append("   totals: \(tally)")
        }

        lines.append("── policy traces (\(state.traces.count) shown)")
        if state.traces.isEmpty { lines.append("   none observed") }
        for trace in state.traces {
            lines.append("   \(trace.intent):")
            for rule in trace.rules {
                lines.append("     \(rule.name) → \(rule.verdict)")
            }
            if trace.omittedRules > 0 {
                lines.append("     (+\(trace.omittedRules) more rules)")
            }
            lines.append("     decided by \(trace.decidedBy)")
        }

        lines.append("── budget")
        if let budget = state.budget {
            var gauges = ["steps \(gauge(budget.stepsUsed, budget.stepsCap))"]
            gauges.append("tool-calls \(gauge(budget.toolCallsUsed, budget.toolCallsCap))")
            if let used = budget.spendUsed {
                gauges.append("spend \(used)/\(budget.spendCap ?? "∞")")
            }
            if let elapsed = budget.elapsedSeconds {
                gauges.append("wall-clock \(gauge(elapsed, budget.wallClockCapSeconds))s")
            }
            lines.append("   \(gauges.joined(separator: ", ")) (after \(budget.intent))")
        } else {
            lines.append("   no ledger snapshot observed")
        }
        if state.budgetDenials > 0 {
            lines.append("   cap denials: \(state.budgetDenials)")
        }
        if state.budgetSpendAnomalies > 0 {
            lines.append("   spend anomalies: \(state.budgetSpendAnomalies)")
        }

        lines.append("── egress screens (\(state.egressScreens.count) shown)")
        if state.egressScreens.isEmpty { lines.append("   none observed") }
        for screen in state.egressScreens {
            var line = "   \(screen.mode): \(screen.findingCount) finding\(screen.findingCount == 1 ? "" : "s")"
                + ", max severity \(screen.maxSeverity)"
            if !screen.kinds.isEmpty { line += " (\(screen.kinds.joined(separator: ", ")))" }
            lines.append(line)
        }

        lines.append("── anomalies (\(state.anomalies.count) shown)")
        if state.anomalies.isEmpty { lines.append("   none observed") }
        for anomaly in state.anomalies {
            lines.append("   \(anomaly.kind) (\(anomaly.sampleCount) samples)")
        }

        lines.append("── audit chain")
        if let chain = state.auditChain {
            lines.append("   head #\(chain.headSequence) \(chain.headHashPrefix)…"
                + ", \(chain.retainedEntries) resident"
                + ", signer \(chain.signerBackend), tier \(chain.durabilityTier)")
        } else {
            lines.append("   no chain status observed")
        }

        if !state.rulesLifecycle.isEmpty {
            lines.append("── rule packs (\(state.rulesLifecycle.count) shown)")
            for event in state.rulesLifecycle {
                lines.append("   \(event.name): \(event.detail)")
            }
        }

        return lines.joined(separator: "\n")
    }

    private static func gauge(_ used: Int, _ cap: Int?) -> String {
        cap.map { "\(used)/\($0)" } ?? "\(used)/∞"
    }
}
