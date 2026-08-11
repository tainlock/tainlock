// SPDX-License-Identifier: Apache-2.0
//
//  PolicyDocumentTests.swift
//  SentinelTests
//
//  The versioned, serializable policy format, proven end-to-end:
//   • FIDELITY — a compiled document decides identically to the same rules
//     written in code, across a full context matrix (the format is faithful, or
//     the whole abstraction is worthless).
//   • ROUND-TRIP — encode → load → compile is loss-free for the built-in
//     vocabulary; omitted optional fields fill the built-in defaults.
//   • FAIL-CLOSED LOADING — every hostile/edge input (missing/too-new/invalid
//     version, unknown rule, malformed bytes) RAISES a precise error; loading
//     never returns a partial or guessed policy.
//   • MIGRATION — an older format migrates up through the shipped table, and
//     every migration edge (no path, a throwing migrator, an unstamped result,
//     an overshoot) fails closed with a clear error. Exercised with a synthetic
//     next-version table so the machinery is proven before a real v2 ships.
//

import Testing
import Foundation
@testable import Sentinel

@Suite("PolicyDocument — fidelity to the code-authored policy")
struct PolicyDocumentFidelityTests {

    /// A representative cross-product of the inputs every built-in rule keys on:
    /// capability sets spanning each trifecta leg and high-stakes flag, all three
    /// trust levels, both lock states, and the two escalating signal sets. If the
    /// serialized `strictDefault` and the code `strictDefault` ever disagree on
    /// any of these, the format is not faithful.
    static let matrix: [PolicyContext] = {
        let capabilitySets: [Capability] = [
            [],
            [.readsPrivateData],
            [.externalSideEffect],
            [.consumesUntrustedContent, .externalSideEffect],
            .lethalTrifecta,
            [.financialTransaction],
            [.irreversible],
            [.crossUserAccess],
            [.externalSideEffect, .financialTransaction, .crossUserAccess, .irreversible],
            [.mutatesLocalState],
        ]
        let trusts: [TrustLevel] = [.trusted, .userProvided, .untrusted]
        let locks = [false, true]
        // `.inputOversized` is deliberately in the matrix on its own: the
        // serialized strictDefault once shipped WITHOUT the oversized rule
        // while `Policy.strictDefault` carried it, and this matrix — which
        // then covered only the highRisk set — called the two identical.
        let canonSignalSets: [Set<CanonicalizationSignal>] = [
            [], CanonicalizationSignal.highRisk, [.inputOversized],
        ]
        let injectionSignalSets: [Set<InjectionSignal>] = [[], InjectionSignal.escalating]

        var contexts: [PolicyContext] = []
        for caps in capabilitySets {
            for trust in trusts {
                for locked in locks {
                    for canon in canonSignalSets {
                        for injection in injectionSignalSets {
                            contexts.append(PolicyContext(
                                capabilities: caps,
                                incomingTrust: trust,
                                intentName: "MatrixIntent",
                                isDeviceLocked: locked,
                                canonicalizationSignals: canon,
                                injectionSignals: injection))
                        }
                    }
                }
            }
        }
        return contexts
    }()

    @Test("Compiled strictDefault decides identically to Policy.strictDefault, everywhere")
    func compiledMatchesCode() {
        let compiled = PolicyDocument.strictDefault.compiled()
        let code = Policy.strictDefault
        for ctx in Self.matrix {
            // Full equality (reason payloads included): both paths use the SAME
            // built-in factories and the SAME shared default reasons, so the
            // dispositions must be byte-for-byte equal, not merely same-severity.
            #expect(compiled.decide(ctx) == code.decide(ctx),
                    "disagreement for \(ctx.capabilities.componentNames) / \(ctx.incomingTrust) / locked=\(ctx.isDeviceLocked)")
        }
    }

    @Test("The serialized strictDefault survives encode → load → compile with identical decisions")
    func roundTripDecisionsMatch() throws {
        let data = try JSONEncoder().encode(PolicyDocument.strictDefault)
        let reloaded = try PolicyDocument.load(from: data)
        #expect(reloaded == PolicyDocument.strictDefault)
        let compiled = reloaded.compiled()
        let code = Policy.strictDefault
        for ctx in Self.matrix {
            #expect(compiled.decide(ctx) == code.decide(ctx))
        }
    }

    @Test("SentinelVersion exposes the wire-format version")
    func versionSurface() {
        #expect(SentinelVersion.policyFormat == PolicyDocument.currentFormatVersion)
        #expect(PolicyDocument.strictDefault.policyFormatVersion == PolicyDocument.currentFormatVersion)
    }
}

@Suite("PolicyDocument — round-trip and defaults")
struct PolicyDocumentRoundTripTests {

    @Test("Every rule with an explicit parameter round-trips exactly")
    func explicitParametersRoundTrip() throws {
        let document = PolicyDocument(rules: [
            .denyLethalTrifecta(reason: "custom deny reason"),
            .confirmExternalEffects(minTrust: .userProvided),
            .authenticateHighStakes,
            .requireAuthWhenLocked,
            .confusableInputRequiresConfirmation(reason: "custom confusable"),
            .structuralInjectionRequiresConfirmation(reason: "custom structural"),
        ])
        let data = try JSONEncoder().encode(document)
        let reloaded = try PolicyDocument.load(from: data)
        #expect(reloaded == document)
        #expect(reloaded.rules.count == 6)
    }

    @Test("Omitted optional fields decode to the built-in defaults")
    func omittedFieldsFillDefaults() throws {
        let json = """
        {"policyFormatVersion":1,"rules":[
          {"rule":"denyLethalTrifecta"},
          {"rule":"confirmExternalEffects"},
          {"rule":"confusableInputRequiresConfirmation"},
          {"rule":"structuralInjectionRequiresConfirmation"}
        ]}
        """
        let document = try PolicyDocument.load(from: Data(json.utf8))
        #expect(document.rules == [
            .denyLethalTrifecta(reason: PolicyRuleDefaults.lethalTrifectaReason),
            .confirmExternalEffects(minTrust: .trusted),
            .confusableInputRequiresConfirmation(reason: PolicyRuleDefaults.confusableInputReason),
            .structuralInjectionRequiresConfirmation(reason: PolicyRuleDefaults.structuralInjectionReason),
        ])
    }

    @Test("Unknown keys are ignored, not rejected (SPEC §7.1 forward-compat within a version)")
    func unknownKeysAreForwardCompatible() throws {
        // A document produced by a LATER minor of the SAME format version may carry
        // additional optional parameters (per rule) and additional top-level keys.
        // A current reader must tolerate them — ignore what it does not understand —
        // so additive, backward-compatible evolution stays within one format version
        // (SPEC §7.1 / §7.3). This is the counterpart to fail-closed loading: an
        // unknown RULE is refused (it could be a deny), but an unknown FIELD on a
        // recognized rule, or an unknown top-level key, is harmless and ignored.
        let json = #"""
        {
          "policyFormatVersion": 1,
          "futureTopLevelKey": {"nested": [1, 2, 3]},
          "rules": [
            {"rule": "denyLethalTrifecta", "futureKnob": 42},
            {"rule": "confirmExternalEffects", "minTrust": 1, "futureFlag": true}
          ]
        }
        """#
        let document = try PolicyDocument.load(from: Data(json.utf8))
        // The recognized fields decode exactly; the unknown ones vanish without a trace.
        #expect(document.rules == [
            .denyLethalTrifecta(reason: PolicyRuleDefaults.lethalTrifectaReason),
            .confirmExternalEffects(minTrust: .userProvided),
        ])
    }

    @Test("An unknown field cannot DISABLE the rule that carries it — ignoring is the fail-closed direction")
    func unknownFieldCannotDisableItsRule() throws {
        // The adversarial reading of SPEC §7.1. Tolerating unknown fields sounds
        // permissive, so it is worth pinning WHICH WAY it fails: every unknown
        // field an attacker can invent is one whose *purpose* would be to weaken
        // the rule it sits on — switch it off, downgrade it, re-target it. Ignoring
        // such a field leaves the rule exactly as the recognized keys spell it,
        // which for a `deny` means the deny stays IN FORCE. The permissive
        // alternative is the one that would fail open: a reader that HONOURED
        // `"enabled": false` from a field it does not understand would let anyone
        // who can write the policy bytes turn off a deny by inventing a key name.
        //
        // The genuinely dangerous direction — a rule NAME this reader does not
        // know — is rejected, not ignored, because a dropped rule could be a deny
        // (`unknownRuleNameIsRejected`). Unknown FIELD vs unknown RULE is the whole
        // distinction, and both arms resolve strict.
        let json = #"""
        {
          "policyFormatVersion": 1,
          "rules": [
            {
              "rule": "denyLethalTrifecta",
              "enabled": false,
              "disabled": true,
              "action": "allow",
              "severity": "none",
              "minTrust": 3
            }
          ]
        }
        """#
        let compiled = try PolicyDocument.load(from: Data(json.utf8)).compiled()
        let trifecta = PolicyContext(
            capabilities: .lethalTrifecta, incomingTrust: .untrusted,
            intentName: "SendMail", isDeviceLocked: false)

        // Four different spellings of "turn this off", none of them recognized,
        // none of them honoured: the verdict is the deny the document names.
        guard case .deny = compiled.decide(trifecta) else {
            Issue.record("an unrecognized field disabled a deny — that is fail-OPEN")
            return
        }
    }

    @Test("An empty rule set compiles to an allow-everything policy (explicit, not accidental)")
    func emptyDocumentIsExplicitAllow() throws {
        let data = try JSONEncoder().encode(PolicyDocument(rules: []))
        let compiled = try PolicyDocument.load(from: data).compiled()
        let ctx = PolicyContext(
            capabilities: .lethalTrifecta, incomingTrust: .untrusted,
            intentName: "x", isDeviceLocked: false)
        // An empty document is a deliberate, representable choice — allow — and is
        // reached only by literally shipping zero rules, never by a malformed load
        // (those throw). strictDefault is the safe starting point.
        #expect(compiled.decide(ctx) == .allow)
    }

    @Test("Encoding is stable: the same document produces the same bytes twice")
    func encodingIsDeterministic() throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let a = try encoder.encode(PolicyDocument.strictDefault)
        let b = try encoder.encode(PolicyDocument.strictDefault)
        #expect(a == b)
    }
}

@Suite("PolicyDocument — fail-closed loading")
struct PolicyDocumentFailClosedTests {

    @Test("A missing version is malformed, not assumed-current")
    func missingVersionIsMalformed() {
        let json = #"{"rules":[]}"#
        #expect(throws: PolicyFormatError.self) {
            try PolicyDocument.load(from: Data(json.utf8))
        }
        do {
            _ = try PolicyDocument.load(from: Data(json.utf8))
        } catch let error as PolicyFormatError {
            guard case .malformed = error else {
                Issue.record("expected .malformed, got \(error)"); return
            }
        } catch { Issue.record("unexpected error \(error)") }
    }

    @Test("A non-positive version is malformed")
    func nonPositiveVersionIsMalformed() {
        for bad in ["0", "-3"] {
            let json = #"{"policyFormatVersion":\#(bad),"rules":[]}"#
            do {
                _ = try PolicyDocument.load(from: Data(json.utf8))
                Issue.record("expected throw for version \(bad)")
            } catch let error as PolicyFormatError {
                guard case .malformed = error else {
                    Issue.record("expected .malformed for version \(bad), got \(error)"); continue
                }
            } catch { Issue.record("unexpected error \(error)") }
        }
    }

    @Test("Non-JSON bytes are malformed")
    func garbageBytesAreMalformed() {
        let data = Data([0xFF, 0x00, 0x11, 0x22])
        do {
            _ = try PolicyDocument.load(from: data)
            Issue.record("expected throw for garbage bytes")
        } catch let error as PolicyFormatError {
            guard case .malformed = error else {
                Issue.record("expected .malformed, got \(error)"); return
            }
        } catch { Issue.record("unexpected error \(error)") }
    }

    @Test("A newer format version is refused, never partially interpreted")
    func newerVersionIsTooNew() {
        let json = #"{"policyFormatVersion":2,"rules":[]}"#
        do {
            _ = try PolicyDocument.load(from: Data(json.utf8))
            Issue.record("expected .tooNew")
        } catch let error as PolicyFormatError {
            #expect(error == .tooNew(found: 2, supported: PolicyDocument.currentFormatVersion))
        } catch { Issue.record("unexpected error \(error)") }
    }

    @Test("An unknown rule name is rejected — never silently dropped")
    func unknownRuleIsRejected() {
        let json = #"""
        {"policyFormatVersion":1,"rules":[{"rule":"denyLethalTrifecta"},{"rule":"allowEverything"}]}
        """#
        do {
            _ = try PolicyDocument.load(from: Data(json.utf8))
            Issue.record("expected .unsupportedRule")
        } catch let error as PolicyFormatError {
            #expect(error == .unsupportedRule(name: "allowEverything"))
        } catch { Issue.record("unexpected error \(error)") }
    }

    @Test("An out-of-range trust value throws — it is never silently defaulted to .trusted")
    func outOfRangeMinTrustThrows() {
        // A hostile document tries to smuggle an invalid trust (5) into a rule.
        // It MUST fail closed — decoding it as .trusted (or dropping it) would be
        // the dangerous permissive guess.
        let json = #"{"policyFormatVersion":1,"rules":[{"rule":"confirmExternalEffects","minTrust":5}]}"#
        do {
            _ = try PolicyDocument.load(from: Data(json.utf8))
            Issue.record("expected a throw for an out-of-range minTrust")
        } catch let error as PolicyFormatError {
            // Surfaces as malformed via the post-decode wrapper — a clear refusal.
            guard case .malformed = error else {
                Issue.record("expected .malformed, got \(error)"); return
            }
        } catch { Issue.record("unexpected error \(error)") }
    }

    @Test("A null version is malformed (not treated as present-and-current)")
    func nullVersionIsMalformed() {
        let json = #"{"policyFormatVersion":null,"rules":[]}"#
        do {
            _ = try PolicyDocument.load(from: Data(json.utf8))
            Issue.record("expected .malformed for null version")
        } catch let error as PolicyFormatError {
            guard case .malformed = error else {
                Issue.record("expected .malformed, got \(error)"); return
            }
        } catch { Issue.record("unexpected error \(error)") }
    }

    @Test("A direct decode of a wrong-version document refuses, pointing at load(from:)")
    func directDecodeGuardsVersion() {
        let json = #"{"policyFormatVersion":2,"rules":[]}"#
        do {
            _ = try JSONDecoder().decode(PolicyDocument.self, from: Data(json.utf8))
            Issue.record("expected .unsupportedFormatVersion")
        } catch let error as PolicyFormatError {
            #expect(error == .unsupportedFormatVersion(
                found: 2, supported: PolicyDocument.currentFormatVersion))
        } catch { Issue.record("unexpected error \(error)") }
    }

    @Test("errorDescription is present and non-empty for every case (a clear error, always)")
    func errorsAreLegible() {
        let errors: [PolicyFormatError] = [
            .malformed(reason: "x"),
            .unsupportedFormatVersion(found: 2, supported: 1),
            .tooNew(found: 9, supported: 1),
            .noMigrationPath(from: 1, to: 2),
            .migrationFailed(from: 1, to: 2, reason: "x"),
            .unsupportedRule(name: "x"),
        ]
        for error in errors {
            #expect((error.errorDescription ?? "").isEmpty == false)
        }
    }
}

@Suite("PolicyDocument — migration machinery")
struct PolicyDocumentMigrationTests {

    /// A migrator that rewrites the stored `policyFormatVersion` to `newVersion`,
    /// leaving the rules untouched — the shape of a real field-preserving
    /// migration step. Uses JSONSerialization so the test does not depend on the
    /// production decode path.
    private static func stampVersion(_ newVersion: Int) -> @Sendable (Data) throws -> Data {
        { data in
            guard var object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw MigrationTestError.notAnObject
            }
            object["policyFormatVersion"] = newVersion
            return try JSONSerialization.data(withJSONObject: object)
        }
    }

    private enum MigrationTestError: Error { case notAnObject, boom }

    @Test("An older document migrates up to the current version and compiles faithfully")
    func migratesOlderToCurrent() throws {
        // v1 bytes on disk; this (synthetic) build's format is v2.
        let v1Bytes = try JSONEncoder().encode(PolicyDocument.strictDefault) // stamped v1
        let table = PolicyMigrationTable(currentVersion: 2, migrations: [
            PolicyMigration(from: 1, to: 2, transform: Self.stampVersion(2)),
        ])
        let loaded = try PolicyDocument.load(from: v1Bytes, using: table)
        #expect(loaded.policyFormatVersion == 2)
        // Rules are preserved through migration; decisions match strictDefault.
        let code = Policy.strictDefault
        let ctx = PolicyContext(
            capabilities: .lethalTrifecta, incomingTrust: .untrusted,
            intentName: "x", isDeviceLocked: false)
        #expect(loaded.compiled().decide(ctx) == code.decide(ctx))
    }

    @Test("A multi-step chain climbs every version in order")
    func migratesMultipleSteps() throws {
        let v1Bytes = try JSONEncoder().encode(PolicyDocument.strictDefault)
        let table = PolicyMigrationTable(currentVersion: 3, migrations: [
            PolicyMigration(from: 1, to: 2, transform: Self.stampVersion(2)),
            PolicyMigration(from: 2, to: 3, transform: Self.stampVersion(3)),
        ])
        let loaded = try PolicyDocument.load(from: v1Bytes, using: table)
        #expect(loaded.policyFormatVersion == 3)
        #expect(loaded.rules == PolicyDocument.strictDefault.rules)
    }

    @Test("No migrator for a step fails closed with noMigrationPath")
    func noMigrationPath() throws {
        let v1Bytes = try JSONEncoder().encode(PolicyDocument.strictDefault)
        let table = PolicyMigrationTable(currentVersion: 2, migrations: [])
        do {
            _ = try PolicyDocument.load(from: v1Bytes, using: table)
            Issue.record("expected .noMigrationPath")
        } catch let error as PolicyFormatError {
            #expect(error == .noMigrationPath(from: 1, to: 2))
        }
    }

    @Test("A throwing migrator surfaces as migrationFailed")
    func throwingMigratorFailsClosed() throws {
        let v1Bytes = try JSONEncoder().encode(PolicyDocument.strictDefault)
        let table = PolicyMigrationTable(currentVersion: 2, migrations: [
            PolicyMigration(from: 1, to: 2, transform: { _ in throw MigrationTestError.boom }),
        ])
        do {
            _ = try PolicyDocument.load(from: v1Bytes, using: table)
            Issue.record("expected .migrationFailed")
        } catch let error as PolicyFormatError {
            guard case .migrationFailed(let from, let to, _) = error else {
                Issue.record("expected .migrationFailed, got \(error)"); return
            }
            #expect(from == 1 && to == 2)
        }
    }

    @Test("A migrator that fails to stamp its output is caught (no silent version drift)")
    func unstampedMigrationIsCaught() throws {
        let v1Bytes = try JSONEncoder().encode(PolicyDocument.strictDefault)
        // Migrator declares 1→2 but returns the bytes unchanged (still v1).
        let table = PolicyMigrationTable(currentVersion: 2, migrations: [
            PolicyMigration(from: 1, to: 2, transform: { $0 }),
        ])
        do {
            _ = try PolicyDocument.load(from: v1Bytes, using: table)
            Issue.record("expected .migrationFailed for unstamped output")
        } catch let error as PolicyFormatError {
            guard case .migrationFailed = error else {
                Issue.record("expected .migrationFailed, got \(error)"); return
            }
        }
    }

    @Test("A non-advancing migration is refused rather than looping")
    func nonAdvancingMigrationRefused() throws {
        let v1Bytes = try JSONEncoder().encode(PolicyDocument.strictDefault)
        let table = PolicyMigrationTable(currentVersion: 2, migrations: [
            PolicyMigration(from: 1, to: 1, transform: { $0 }),   // to == from
        ])
        do {
            _ = try PolicyDocument.load(from: v1Bytes, using: table)
            Issue.record("expected .migrationFailed for non-advancing step")
        } catch let error as PolicyFormatError {
            guard case .migrationFailed = error else {
                Issue.record("expected .migrationFailed, got \(error)"); return
            }
        }
    }

    @Test("A too-new document is refused even against a higher-version table")
    func tooNewAgainstTable() throws {
        let json = #"{"policyFormatVersion":9,"rules":[]}"#
        let table = PolicyMigrationTable(currentVersion: 2, migrations: [
            PolicyMigration(from: 1, to: 2, transform: Self.stampVersion(2)),
        ])
        do {
            _ = try PolicyDocument.load(from: Data(json.utf8), using: table)
            Issue.record("expected .tooNew")
        } catch let error as PolicyFormatError {
            #expect(error == .tooNew(found: 9, supported: 2))
        }
    }

    @Test("The production table ships no legacy migrators and targets the current version")
    func standardTableShape() {
        #expect(PolicyMigrationTable.standard.currentVersion == PolicyDocument.currentFormatVersion)
        #expect(PolicyMigrationTable.standard.migrations.isEmpty)
    }
}
