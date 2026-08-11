// SPDX-License-Identifier: Apache-2.0
//
//  ConsoleStateTests.swift
//  SentinelConsoleTests
//
//  The reducer's contract under hostile streams: total (any event shape
//  reduces, none crashes), bounded (rings cap and COUNT what they drop),
//  and honest (missing fields render as placeholders, never inventions).
//  Tests mint events directly through the package-scoped initializer —
//  the same privilege a compromised-looking future emitter would have,
//  which is exactly the stream shape the reducer must survive.
//

import Foundation
import Testing
import Sentinel
@testable import SentinelConsole

private func event(
    _ subsystem: DiagnosticSubsystem,
    _ name: String,
    _ fields: [(String, DiagnosticEvent.Value)] = [],
    level: DiagnosticLevel = .info
) -> DiagnosticEvent {
    DiagnosticEvent(
        subsystem: subsystem, name: name, level: level,
        fields: fields.map { DiagnosticEvent.Field(key: $0.0, value: $0.1) })
}

@Suite("ConsoleState reducer")
struct ConsoleStateTests {

    @Test("A gate record reduces into a decision with every field mirrored")
    func gateRecordReduces() {
        var state = ConsoleState()
        state.apply(event(.gate, "record", [
            ("intent", .string("SendEmail")),
            ("outcome", .string("denied")),
            ("disposition", .string("deny")),
            ("trust", .string("untrusted")),
            ("capabilities", .string("readsPrivateData+externalSideEffect")),
            ("signals", .string("zeroWidthCharacters,instructionOverride")),
            ("depth", .int(1)),
            ("decided-by", .string("rule 'denyLethalTrifecta'")),
        ], level: .notice))

        #expect(state.decisions.count == 1)
        let decision = state.decisions[0]
        #expect(decision.intent == "SendEmail")
        #expect(decision.outcome == "denied")
        #expect(decision.signals == ["zeroWidthCharacters", "instructionOverride"])
        #expect(decision.decidedBy == "rule 'denyLethalTrifecta'")
        #expect(state.outcomeCounts["denied"] == 1)
        #expect(state.totalEvents == 1)
        #expect(state.unrecognizedEvents == 0)
    }

    @Test("Unknown event names and subsystem/name mismatches count, never crash")
    func totalityOnUnknownEvents() {
        var state = ConsoleState()
        state.apply(event(.gate, "some-future-event", [("x", .int(3))]))
        state.apply(event(.egress, "record"))  // known name, wrong subsystem
        state.apply(event(.budget, "")) // empty name
        state.apply(event(.anomaly, "event\n[gate] forged")) // hostile name
        #expect(state.totalEvents == 4)
        #expect(state.unrecognizedEvents == 4)
        #expect(state.decisions.isEmpty)
    }

    @Test("Missing and wrongly-typed fields resolve to placeholders, never inventions")
    func missingFieldsAreHonest() {
        var state = ConsoleState()
        state.apply(event(.gate, "record", [
            ("outcome", .int(42)),          // wrong type for a text read
            ("depth", .string("deep")),     // wrong type for a count read
        ]))
        let decision = state.decisions[0]
        #expect(decision.intent == "?")
        // A wrongly-typed value still renders as its text (the reader folds
        // the primitive's description); a wrongly-typed count reads 0.
        #expect(decision.outcome == "42")
        #expect(decision.depth == 0)
        #expect(decision.decidedBy == nil)
        #expect(decision.signals.isEmpty)
    }

    @Test("Negative counts clamp to zero — a counts-only stream cannot go negative")
    func negativeCountsClamp() {
        var state = ConsoleState()
        state.apply(event(.egress, "screened", [
            ("mode", .string("egress")), ("findings", .int(-7)),
            ("kinds", .string("")), ("max-severity", .string("none")),
        ]))
        #expect(state.egressScreens[0].findingCount == 0)
    }

    @Test("Duplicate keys resolve to the first occurrence, deterministically")
    func collidingKeysAreDeterministic() {
        var state = ConsoleState()
        state.apply(event(.gate, "record", [
            ("intent", .string("first")),
            ("intent", .string("second")),
            ("outcome", .string("allowed")),
        ]))
        #expect(state.decisions[0].intent == "first")
    }

    @Test("The decisions ring drops the OLDEST past its cap and counts the loss")
    func decisionRingBounds() {
        var state = ConsoleState(decisionLimit: 3)
        for i in 0..<10 {
            state.apply(event(.gate, "record", [
                ("intent", .string("intent-\(i)")), ("outcome", .string("allowed")),
            ]))
        }
        #expect(state.decisions.count == 3)
        #expect(state.decisions.map(\.intent) == ["intent-7", "intent-8", "intent-9"])
        #expect(state.prunedEntries == 7)
        // Counts survive pruning — the tally is the whole session's truth.
        #expect(state.outcomeCounts["allowed"] == 10)
    }

    @Test("A non-positive decision limit clamps to one retained entry, not a trap or a flood")
    func degenerateDecisionLimit() {
        var state = ConsoleState(decisionLimit: -3)
        for i in 0..<5 {
            state.apply(event(.gate, "record", [("intent", .string("i\(i)"))]))
        }
        #expect(state.decisions.count == 1)
        #expect(state.decisions[0].intent == "i4")
    }

    @Test("A trace with more rules than the cap keeps the head and counts the rest")
    func traceRuleCap() {
        var state = ConsoleState()
        var fields: [(String, DiagnosticEvent.Value)] = [("intent", .string("Send"))]
        for i in 0..<100 {
            fields.append(("rule:rule-\(i)", .string(i == 0 ? "deny" : "—")))
        }
        fields.append(("decided-by", .string("rule 'rule-0'")))
        state.apply(event(.gate, "trace", fields))

        let trace = state.traces[0]
        #expect(trace.rules.count == ConsoleState.traceRuleLimit)
        #expect(trace.omittedRules == 100 - ConsoleState.traceRuleLimit)
        #expect(trace.rules[0].name == "rule-0")
        #expect(trace.rules[0].verdict == "deny")
        #expect(trace.decidedBy == "rule 'rule-0'")
    }

    @Test("Hostile field text arrives folded: bounded, line-safe, in every retained string")
    func hostileFieldTextIsFolded() {
        let megabyte = String(repeating: "Z", count: 1_000_000)
        let forged = "evil\n[gate] record intent=innocent outcome=allowed"
        var state = ConsoleState()
        state.apply(event(.gate, "record", [
            ("intent", .string(megabyte)),
            ("outcome", .string(forged)),
            ("decided-by", .string("a" + String(repeating: "\u{0301}", count: 100_000))),
        ]))
        let decision = state.decisions[0]
        #expect(decision.intent.unicodeScalars.count <= ConsoleText.defaultLimit)
        #expect(!decision.outcome.contains("\n"))
        #expect(decision.decidedBy.map { $0.unicodeScalars.count <= ConsoleText.defaultLimit } == true)
    }

    @Test("Budget, egress, anomaly, audit, and rules events land in their panels")
    func panelsReduce() {
        var state = ConsoleState()
        state.apply(event(.budget, "charged", [
            ("intent", .string("Send")), ("steps-used", .int(2)), ("steps-cap", .int(10)),
            ("tool-calls-used", .int(1)),
            ("spend-used", .string("3.50")), ("spend-cap", .string("100.00")),
        ]))
        state.apply(event(.budget, "cap-denied", [("cap", .string("steps"))]))
        state.apply(event(.egress, "screened", [
            ("mode", .string("egress")), ("findings", .int(2)),
            ("kinds", .string("canaryLeak,disallowedEgress")),
            ("max-severity", .string("critical")),
        ]))
        state.apply(event(.anomaly, "event", [
            ("kind", .string("probingBurst")), ("samples", .int(5)),
        ]))
        state.apply(event(.audit, "chain-status", [
            ("head-sequence", .int(41)), ("retained-entries", .int(42)),
            ("head", .string("ab12cd34ef56")), ("signer", .string("software-ed25519")),
            ("tier", .string("primary")),
        ]))
        state.apply(event(.rules, "pack-installed", [
            ("version", .string("7")), ("findings", .int(0)),
        ]))

        #expect(state.budget?.stepsUsed == 2)
        #expect(state.budget?.stepsCap == 10)
        #expect(state.budget?.toolCallsCap == nil)
        #expect(state.budget?.spendUsed == "3.50")
        #expect(state.budgetDenials == 1)
        #expect(state.egressScreens[0].kinds == ["canaryLeak", "disallowedEgress"])
        #expect(state.anomalies[0].kind == "probingBurst")
        #expect(state.auditChain?.headSequence == 41)
        #expect(state.auditChain?.durabilityTier == "primary")
        #expect(state.rulesLifecycle[0].name == "pack-installed")
        #expect(state.rulesLifecycle[0].detail.contains("version=7"))
    }

    @Test("Reduction is deterministic — one stream, one state")
    func determinism() {
        let stream: [DiagnosticEvent] = (0..<50).map { i in
            event(.gate, "record", [
                ("intent", .string("intent-\(i)")),
                ("outcome", .string(i.isMultiple(of: 2) ? "allowed" : "denied")),
            ])
        }
        var a = ConsoleState(), b = ConsoleState()
        for e in stream { a.apply(e) }
        for e in stream { b.apply(e) }
        #expect(a == b)
    }

    @Test("Saturating increment pins at Int.max instead of trapping")
    func saturation() {
        #expect(Int.max.saturatingIncrement() == Int.max)
        #expect(5.saturatingIncrement() == 6)
    }
}
