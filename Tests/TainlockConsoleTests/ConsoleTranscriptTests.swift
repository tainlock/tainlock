// SPDX-License-Identifier: Apache-2.0
//
//  ConsoleTranscriptTests.swift
//  TainlockConsoleTests
//
//  Golden-string tests: a scripted decision stream renders byte-identically.
//  The transcript is the console's testable rendering surface (the SwiftUI
//  view is a thin projection of the same state); pinning it whole catches
//  layout drift, ordering drift, and any nondeterminism at once.
//

import Foundation
import Testing
import Tainlock
@testable import TainlockConsole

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

/// The scripted stream: an attack arriving (signals), the deny landing, a
/// benign admission, budget movement, an egress hit, an anomaly, and the
/// chain acknowledging — the demo's arc in miniature.
private let scriptedStream: [DiagnosticEvent] = [
    event(.gate, "trace", [
        ("intent", .string("ForwardEmail")),
        ("rule:denyLethalTrifecta", .string("deny")),
        ("rule:confirmExternalEffects", .string("confirm")),
        ("rule:structuralInjectionRequiresConfirmation", .string("—")),
        ("decided-by", .string("rule 'denyLethalTrifecta'")),
    ], level: .notice),
    event(.gate, "record", [
        ("intent", .string("ForwardEmail")),
        ("outcome", .string("denied")),
        ("disposition", .string("deny")),
        ("trust", .string("untrusted")),
        ("capabilities", .string("readsPrivateData+consumesUntrustedContent+externalSideEffect")),
        ("signals", .string("instructionOverride,strippedZeroWidth")),
        ("depth", .int(1)),
        ("decided-by", .string("rule 'denyLethalTrifecta'")),
    ], level: .notice),
    event(.budget, "charged", [
        ("intent", .string("RefreshInbox")),
        ("steps-used", .int(2)), ("steps-cap", .int(10)),
        ("tool-calls-used", .int(1)),
        ("spend-used", .string("3.50")), ("spend-cap", .string("100.00")),
    ]),
    event(.gate, "record", [
        ("intent", .string("RefreshInbox")),
        ("outcome", .string("allowed")),
        ("disposition", .string("allow")),
        ("trust", .string("userProvided")),
        ("capabilities", .string("")),
        ("signals", .string("")),
        ("depth", .int(1)),
    ]),
    event(.egress, "screened", [
        ("mode", .string("egress")), ("findings", .int(2)),
        ("kinds", .string("canaryLeak,disallowedEgress")),
        ("max-severity", .string("critical")),
    ], level: .notice),
    event(.anomaly, "event", [
        ("kind", .string("probingBurst")), ("samples", .int(5)),
    ], level: .notice),
    event(.audit, "chain-status", [
        ("head-sequence", .int(1)), ("retained-entries", .int(2)),
        ("head", .string("ab12cd34ef56")),
        ("signer", .string("software-ed25519")),
        ("tier", .string("in-memory")),
    ]),
]

@Suite("ConsoleTranscript golden renderings")
struct ConsoleTranscriptTests {

    /// `confirmed-by-grant` is NAMED here, not merely tolerated as an
    /// unrecognized outcome string. It is the one outcome meaning "this ran
    /// without asking the user", so a debugging surface that rendered it
    /// indistinguishably from an unknown event would be hiding exactly the
    /// line an operator opens the console to find.
    @Test("A grant-satisfied admission renders as itself, tallied and named")
    func grantSatisfiedAdmissionRenders() {
        var state = ConsoleState()
        state.apply(event(.gate, "record", [
            ("intent", .string("SendDraft")),
            ("outcome", .string("confirmed-by-grant")),
            ("disposition", .string("confirm")),
            ("trust", .string("user-provided")),
            ("capabilities", .string("externalSideEffect")),
            ("signals", .string("")),
            ("depth", .int(1)),
        ]))

        let rendered = ConsoleTranscript.render(state)
        #expect(rendered.contains(
            "   confirmed-by-grant SendDraft — confirm, trust user-provided, "
                + "caps externalSideEffect"))
        #expect(rendered.contains("totals: confirmed-by-grant=1"))
        // It is a recognized decision, not an unrecognized event.
        #expect(!rendered.contains("unrecognized"))
        #expect(state.unrecognizedEvents == 0)
    }

    @Test("The scripted stream renders the exact panel, byte for byte")
    func goldenPanel() {
        var state = ConsoleState()
        for e in scriptedStream { state.apply(e) }

        let expected = """
        TAINLOCK CONSOLE — 7 events
        ── decisions (2 shown)
           denied ForwardEmail — deny, trust untrusted, caps readsPrivateData+consumesUntrustedContent+externalSideEffect, signals instructionOverride+strippedZeroWidth [rule 'denyLethalTrifecta']
           allowed RefreshInbox — allow, trust userProvided, caps none
           totals: allowed=1 denied=1
        ── policy traces (1 shown)
           ForwardEmail:
             denyLethalTrifecta → deny
             confirmExternalEffects → confirm
             structuralInjectionRequiresConfirmation → —
             decided by rule 'denyLethalTrifecta'
        ── budget
           steps 2/10, tool-calls 1/∞, spend 3.50/100.00 (after RefreshInbox)
        ── egress screens (1 shown)
           egress: 2 findings, max severity critical (canaryLeak, disallowedEgress)
        ── anomalies (1 shown)
           probingBurst (5 samples)
        ── audit chain
           head #1 ab12cd34ef56…, 2 resident, signer software-ed25519, tier in-memory
        """
        #expect(ConsoleTranscript.render(state) == expected)
    }

    @Test("An empty state says so in every section — never blank, never invented")
    func goldenEmptyPanel() {
        let expected = """
        TAINLOCK CONSOLE — 0 events
        ── decisions (0 shown)
           none observed
        ── policy traces (0 shown)
           none observed
        ── budget
           no ledger snapshot observed
        ── egress screens (0 shown)
           none observed
        ── anomalies (0 shown)
           none observed
        ── audit chain
           no chain status observed
        """
        #expect(ConsoleTranscript.render(ConsoleState()) == expected)
    }

    @Test("Per-event lines render deterministically, folded per field")
    func goldenLines() {
        let lines = scriptedStream.map(ConsoleTranscript.line(for:))
        #expect(lines[0] == "[gate] trace intent=ForwardEmail rule:denyLethalTrifecta=deny "
            + "rule:confirmExternalEffects=confirm rule:structuralInjectionRequiresConfirmation=— "
            + "decided-by=rule 'denyLethalTrifecta'")
        #expect(lines[6] == "[audit] chain-status head-sequence=1 retained-entries=2 "
            + "head=ab12cd34ef56 signer=software-ed25519 tier=in-memory")
        // Rendering twice is byte-identical (no clock, locale, or environment).
        #expect(lines == scriptedStream.map(ConsoleTranscript.line(for:)))
    }

    @Test("Rendering output is bounded even when every field is hostile")
    func renderBoundedUnderHostileFields() {
        var state = ConsoleState(decisionLimit: 50)
        let hostile = String(repeating: "🇺🇳\u{202E}", count: 100_000) + "\n[gate] forged"
        for i in 0..<100 {
            state.apply(event(.gate, "record", [
                ("intent", .string(hostile + String(i))),
                ("outcome", .string("denied")),
                ("signals", .string(hostile)),
            ]))
        }
        let transcript = ConsoleTranscript.render(state)
        // 50 retained decisions × bounded fields: generous ceiling, far below
        // what unbounded retention (100 × 200k scalars) would produce.
        #expect(transcript.count < 100_000)
        #expect(!transcript.contains("\n[gate] forged"))
    }
}
