// SPDX-License-Identifier: Apache-2.0
//
//  SchemaBridgeTests.swift
//  TainlockFMTests
//
//  The one-way rule: schema defaults compose into Tainlock policy as a floor
//  that can only RAISE the outcome. Every test here is some phrasing of
//  "stricter is possible, weaker is not."
//

import Testing
import Tainlock
@testable import TainlockFM

@Suite("IntentSchemaDefaults")
struct SchemaBridgeTests {

    @Test("No declared protections impose no floor")
    func noFloor() {
        #expect(IntentSchemaDefaults().floor == nil)
        let d = IntentSchemaDefaults().strengthen(.allow)
        #expect(d == .allow)
    }

    @Test("A requires-authentication schema raises .allow to .authenticate")
    func authFloorRaisesAllow() {
        let schema = IntentSchemaDefaults(requiresAuthentication: true)
        #expect(schema.strengthen(.allow).severity == Disposition.authenticate(reason: "").severity)
    }

    @Test("A confirmation schema raises .allow to .confirm, and authentication outranks it")
    func confirmFloor() {
        let confirmOnly = IntentSchemaDefaults(requiresConfirmation: true)
        #expect(confirmOnly.strengthen(.allow).severity == Disposition.confirm(reason: "").severity)

        let both = IntentSchemaDefaults(requiresAuthentication: true, requiresConfirmation: true)
        #expect(both.strengthen(.allow).severity == Disposition.authenticate(reason: "").severity)
    }

    @Test("The floor never weakens: a policy .deny survives every schema")
    func floorNeverWeakens() {
        let schemas = [
            IntentSchemaDefaults(),
            IntentSchemaDefaults(requiresAuthentication: true),
            IntentSchemaDefaults(requiresConfirmation: true),
        ]
        for schema in schemas {
            let kept = schema.strengthen(.deny(reason: "trifecta"))
            #expect(kept == .deny(reason: "trifecta"))
        }
    }

    @Test("A policy stricter than the floor keeps its own disposition")
    func policyMayExceedFloor() {
        let schema = IntentSchemaDefaults(requiresConfirmation: true)
        let kept = schema.strengthen(.authenticate(reason: "high stakes"))
        #expect(kept == .authenticate(reason: "high stakes"))
    }

    @Test("An authentication floor raises a policy .confirm to .authenticate")
    func authFloorRaisesConfirm() {
        let schema = IntentSchemaDefaults(requiresAuthentication: true)
        let raised = schema.strengthen(.confirm(reason: "policy confirm"))
        #expect(raised.severity == Disposition.authenticate(reason: "").severity)
    }

    @Test("On a severity tie the floor keeps the POLICY's disposition and reason")
    func tiePreservesPolicyReason() {
        // strictest folds left (the policy disposition is arg `a`), so an
        // .authenticate policy under an .authenticate floor keeps its own reason.
        let schema = IntentSchemaDefaults(requiresAuthentication: true)
        let kept = schema.strengthen(.authenticate(reason: "policy reason"))
        #expect(kept == .authenticate(reason: "policy reason"))
    }

    @Test("A schema floor is enforced end to end: failed authentication blocks the body")
    func floorBlocksThroughGate() async throws {
        let audit = AuditLog()
        let host = RecordingHost(authAnswer: false)
        let spy = ExecutionSpy()
        let gate = ToolCallGate(
            tainlock: Tainlock(
                policy: Policy { Rule.schemaFloor(IntentSchemaDefaults(requiresAuthentication: true)) },
                host: host,
                audit: audit
            ),
            capabilities: ["export": []]
        )

        await #expect(throws: TainlockError.authenticationFailed) {
            try await gate.run(ToolCallRequest(toolName: "export", initiatorTrust: .trusted)) {
                await spy.run()
            }
        }
        #expect(await spy.runs == 0)
        #expect(await audit.recent(1).first?.outcome == .failed)
        #expect(await host.authenticationReasons.count == 1)
    }

    @Test("Rule.schemaFloor composes into a policy as the minimum outcome")
    func ruleComposesAsFloor() {
        let policy = Policy {
            Rule.schemaFloor(IntentSchemaDefaults(requiresAuthentication: true))
            Rule.denyLethalTrifecta()
        }

        // A benign action still meets the schema's floor…
        let benign = PolicyContext(
            capabilities: [], incomingTrust: .trusted,
            intentName: "T", isDeviceLocked: false
        )
        #expect(policy.decide(benign).severity == Disposition.authenticate(reason: "").severity)

        // …and the floor cannot rescue a trifecta from denial.
        let trifecta = PolicyContext(
            capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
            incomingTrust: .untrusted, intentName: "T", isDeviceLocked: false
        )
        #expect(policy.decide(trifecta).severity == Disposition.deny(reason: "").severity)
    }
}

// MARK: - The AppIntents reader (glue; compiles only where the SDK exists)

#if canImport(AppIntents)
import AppIntents

private struct OpenThingIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Thing"
    static var authenticationPolicy: IntentAuthenticationPolicy { .alwaysAllowed }
    func perform() async throws -> some IntentResult { .result() }
}

private struct PayIntent: AppIntent {
    static let title: LocalizedStringResource = "Pay"
    static var authenticationPolicy: IntentAuthenticationPolicy { .requiresAuthentication }
    func perform() async throws -> some IntentResult { .result() }
}

private struct UnlockIntent: AppIntent {
    static let title: LocalizedStringResource = "Unlock"
    static var authenticationPolicy: IntentAuthenticationPolicy { .requiresLocalDeviceAuthentication }
    func perform() async throws -> some IntentResult { .result() }
}

@Suite("IntentSchemaDefaults(reading:) — AppIntents glue")
struct SchemaReaderTests {
    // The mapping direction is the whole game: inverting it would be a
    // fail-OPEN bug (a .requiresAuthentication intent losing its floor), so
    // both known cases are pinned here against real AppIntent declarations.

    @Test("An always-allowed intent contributes no floor")
    func alwaysAllowedReadsAsNoFloor() {
        let defaults = IntentSchemaDefaults(reading: OpenThingIntent.self)
        #expect(!defaults.requiresAuthentication)
        #expect(defaults.floor == nil)
    }

    @Test("A requires-authentication intent reads as an .authenticate floor")
    func requiresAuthReadsAsAuthFloor() {
        let defaults = IntentSchemaDefaults(reading: PayIntent.self)
        #expect(defaults.requiresAuthentication)
        #expect(defaults.floor?.severity == Disposition.authenticate(reason: "").severity)
    }

    @Test("A requires-local-device-authentication intent also reads as an .authenticate floor")
    func requiresLocalDeviceAuthReadsAsAuthFloor() {
        let defaults = IntentSchemaDefaults(reading: UnlockIntent.self)
        #expect(defaults.requiresAuthentication)
        #expect(defaults.floor?.severity == Disposition.authenticate(reason: "").severity)
    }
}
#endif
