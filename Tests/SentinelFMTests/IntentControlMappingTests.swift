// SPDX-License-Identifier: Apache-2.0
//
//  IntentControlMappingTests.swift
//  SentinelFMTests
//
//  The outbound half of the App Intents bridge: when the gate demands a
//  checkpoint, which Apple control must the host operate? Invariants:
//
//   M1. The mapping is total and severity-faithful: every disposition maps,
//       reasons are carried verbatim, and no mapping is weaker than its
//       disposition (a deny never maps to something presentable).
//   M2. A Sentinel-demanded confirmation maps to the UNCONDITIONAL
//       `requestConfirmation()` form only. The conditions form authorizes
//       the SYSTEM to skip the dialog, and a skippable confirmation is not
//       the confirmation the gate demanded — `AppIntentsControl` has no case
//       that can carry `ConfirmationConditions`, so the skip is
//       unrepresentable, not merely discouraged.
//   M3. End to end, with an APPROVING host (a refusing host would let the
//       weaker "did not execute" claim pass): a trifecta intent never
//       reaches its body and no sheet is presented (deny is not a confirm);
//       a schema-floored destructive intent reaches its body only through
//       the mapped authentication.
//   M4. The platform default `authenticationPolicy` is `.alwaysAllowed` —
//       the executable pin behind PLATFORM_ASSUMPTIONS.md §14 (the value
//       lives in an opaque SDK getter the drift check cannot read).
//

import Foundation
import Testing
import Sentinel
@testable import SentinelFM

@Suite("IntentControlMapping")
struct IntentControlMappingTests {

    @Test("M1: the mapping is total and carries reasons verbatim")
    func mappingIsTotal() {
        #expect(IntentControlMapping.control(for: .allow) == .proceed)
        #expect(IntentControlMapping.control(for: .confirm(reason: "check first"))
            == .unconditionalConfirmation(reason: "check first"))
        #expect(IntentControlMapping.control(for: .authenticate(reason: "high stakes"))
            == .deviceAuthentication(reason: "high stakes"))
        #expect(IntentControlMapping.control(for: .deny(reason: "trifecta"))
            == .refuse(reason: "trifecta"))
    }

    @Test("M2: a Sentinel-demanded confirmation is never skippable — structurally")
    func confirmationIsUnconditional() {
        // The pin is the TYPE's shape: this switch is exhaustive, and no case
        // of AppIntentsControl carries ConfirmationConditions (or any other
        // system-may-skip knob), so a mapping to the skippable
        // `requestConfirmation(conditions:)` form cannot even be spelled. If
        // a conditions-carrying case is ever added, this test's premise —
        // and M2 — must be re-argued, not just recompiled.
        switch IntentControlMapping.control(for: .confirm(reason: "r")) {
        case .unconditionalConfirmation(let reason):
            #expect(reason == "r")
        case .proceed, .deviceAuthentication, .refuse:
            Issue.record("a .confirm disposition must map to the unconditional confirmation")
        }
    }

    @Test("M1: a deny maps to refuse — no Apple control substitutes for a denial")
    func denyIsNotPresentable() {
        let control = IntentControlMapping.control(for: .deny(reason: "no"))
        #expect(!control.isPresentable)
        #expect(control == .refuse(reason: "no"))
    }

    @Test("M3: a trifecta intent cannot reach perform() — approving host, no sheet, no body")
    func trifectaNeverReachesBody() async throws {
        // The host approves EVERYTHING. If the body still cannot run, the
        // stop is the policy's — not a refusing host's.
        let audit = AuditLog()
        let host = RecordingHost(confirmAnswer: true, authAnswer: true)
        let sentinel = Sentinel(host: host, audit: audit)
        let spy = ExecutionSpy()

        await #expect(throws: SentinelError.self) {
            try await sentinel.guardAction(
                intent: "send-summary",
                capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
                inputs: [.untrusted],
                summary: "Send summary externally"
            ) { _ in await spy.run() }
        }
        #expect(await spy.runs == 0)
        // Deny is not a confirm: no control was presented to approve.
        #expect(await host.confirmationSummaries.isEmpty)
        #expect(await host.authenticationReasons.isEmpty)
        #expect(await audit.recent(1).first?.outcome == .denied)
    }

    @Test("M3: a schema-floored destructive intent reaches its body only through the mapped authentication")
    func floorAuthenticationPrecedesBody() async throws {
        let audit = AuditLog()
        let host = RecordingHost(confirmAnswer: true, authAnswer: true)
        let sentinel = Sentinel(
            policy: Policy {
                Rule.schemaFloor(IntentSchemaDefaults(requiresAuthentication: true))
            },
            host: host,
            audit: audit
        )
        let spy = ExecutionSpy()

        _ = try await sentinel.guardAction(
            intent: "delete-archive",
            capabilities: [.irreversible],
            inputs: [.userProvided],
            summary: "Delete the archive"
        ) { _ in await spy.run() }

        #expect(await host.authenticationReasons.count == 1,
                "the mapped control must have fired exactly once")
        #expect(await spy.runs == 1)
        #expect(await audit.recent(1).first?.outcome == .authenticated)
    }
}

// MARK: - The platform default (glue; compiles only where the SDK exists)

#if canImport(AppIntents)
import AppIntents

/// Declares NOTHING — this is the probe for what the platform gives an
/// intent whose author never thought about authentication.
private struct UndeclaredPolicyProbeIntent: AppIntent {
    static let title: LocalizedStringResource = "Probe"
    func perform() async throws -> some IntentResult { .result() }
}

@Suite("AppIntentsSchemaDefaultsTests — the platform default, executed")
struct AppIntentsSchemaDefaultsTests {

    @Test("M4: the default authenticationPolicy is .alwaysAllowed (PLATFORM_ASSUMPTIONS §14)")
    func defaultIsAlwaysAllowed() {
        // Evaluates the SDK's own default getter. If Apple ever changes the
        // default, this fails and §14's locked-device premise — and the
        // SENTA006 lint's keying — must be re-examined.
        #expect(UndeclaredPolicyProbeIntent.authenticationPolicy == .alwaysAllowed)
    }

    @Test("M4: the bridge reads the undeclared default as no floor — honestly")
    func bridgeReadsDefaultAsNoFloor() {
        let defaults = IntentSchemaDefaults(reading: UndeclaredPolicyProbeIntent.self)
        #expect(!defaults.requiresAuthentication)
        #expect(defaults.floor == nil)
    }
}
#endif
