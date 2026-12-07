// SPDX-License-Identifier: Apache-2.0
//
//  PublicAPIStabilityTests.swift
//  TainlockTests
//
//  Executable enforcement of the STABLE public API contract documented in
//  API_STABILITY.md. Two mechanisms, deliberately:
//
//   1. COMPILE-TIME PINS. Each stable symbol is referenced with an explicit
//      type, an exhaustive `switch`, or a never-run call of the exact shape a
//      caller writes. If a stable signature changes — a renamed/removed case, a
//      changed label, a changed parameter or return type — THIS TEST TARGET
//      STOPS COMPILING, which fails CI. That is stronger than a runtime check:
//      the break is caught at build time, at the exact call site.
//
//   2. RUNTIME WIRE-VALUE PINS. The enum raw values and rule discriminators that
//      are serialized to disk / config / the network are asserted at runtime.
//      Silently changing `TrustLevel.untrusted` from 2 to 3, or the
//      `denyLethalTrifecta` discriminator string, would misread every persisted
//      artifact — so those constants are frozen here.
//
//  A deliberate break to a stable symbol should update API_STABILITY.md, bump the
//  MAJOR version, and change the corresponding pin here IN THE SAME COMMIT. An
//  ACCIDENTAL break is exactly what this file exists to stop. Experimental
//  surfaces (see API_STABILITY.md) are intentionally NOT pinned here.
//

import CryptoKit
import Testing
import Foundation
@testable import Tainlock
import TainlockDetect

// MARK: - Conformance pins (a lost protocol conformance breaks the build)

private func pinValueType<T: Sendable & Equatable>(_: T.Type) {}
private func pinCodable<T: Codable>(_: T.Type) {}
private func pinError<T: Error & Equatable>(_: T.Type) {}
private func pinComparable<T: Comparable>(_: T.Type) {}
private func pinOptionSet<T: OptionSet>(_: T.Type) {}

private func _pinConformances() {
    pinComparable(TrustLevel.self); pinCodable(TrustLevel.self)
    pinOptionSet(Capability.self); pinCodable(Capability.self); pinValueType(Capability.self)
    pinValueType(Disposition.self)
    pinValueType(PolicyDocument.self); pinCodable(PolicyDocument.self)
    pinCodable(PolicyRule.self); pinValueType(PolicyRule.self)
    pinError(PolicyFormatError.self)
    pinError(TainlockError.self)
}

// MARK: - Exhaustiveness pins (a renamed/removed/added case breaks the build)

// No `default:` on purpose: adding a case is an API change that must be reviewed
// and reflected here, so it should break the build too.

private func _pin(_ level: TrustLevel) {
    switch level {
    case .trusted, .userProvided, .untrusted: break
    }
}

private func _pin(_ disposition: Disposition) {
    switch disposition {
    case .allow: break
    case .confirm(reason: _): break
    case .authenticate(reason: _): break
    case .deny(reason: _): break
    }
}

private func _pin(_ rule: PolicyRule) {
    switch rule {
    case .denyLethalTrifecta(reason: _): break
    case .confirmExternalEffects(minTrust: _): break
    case .authenticateHighStakes: break
    case .requireAuthWhenLocked: break
    case .confusableInputRequiresConfirmation(reason: _): break
    case .structuralInjectionRequiresConfirmation(reason: _): break
    case .oversizedInputRequiresConfirmation(reason: _): break
    case .requiresDurableAudit(capabilities: _): break
    }
}

private func _pin(_ error: PolicyFormatError) {
    switch error {
    case .malformed(reason: _): break
    case .unsupportedFormatVersion(found: _, supported: _): break
    case .tooNew(found: _, supported: _): break
    case .noMigrationPath(from: _, to: _): break
    case .migrationFailed(from: _, to: _, reason: _): break
    case .unsupportedRule(name: _): break
    }
}

private func _pin(_ error: TainlockError) {
    switch error {
    case .denied(reason: _): break
    case .userDeclined: break
    case .authenticationFailed: break
    case .egressBlocked: break
    case .budgetExhausted(reason: _): break
    case .decisionInvalidated(reason: _): break
    case .auditUnavailable(reason: _): break
    case .checkpointUnavailable(reason: _): break
    }
}

// `AuditEntry.Outcome` is a de-facto wire format: its raw strings are persisted
// inside every evidence chain (the bytes feed the SHA-256 chain hash) and are
// read back by TainlockExport's replay. A renamed case silently invalidates
// every previously exported packet, so the case set is pinned exhaustively here
// and the raw strings are frozen at runtime below.
private func _pin(_ outcome: AuditEntry.Outcome) {
    switch outcome {
    case .allowed: break
    case .confirmed: break
    case .authenticated: break
    case .confirmedByGrant: break
    case .denied: break
    case .blockedByUser: break
    case .blockedByEgress: break
    case .deniedByBudget: break
    case .failed: break
    case .invalidatedBeforeExecution: break
    case .staleDecision: break
    case .sinkOverflow: break
    case .securityEvent: break
    }
}

// MARK: - Signature pins (a changed label/parameter/return type breaks the build)

private func _pinSignatures() {
    // Rule factory vocabulary — unapplied references with explicit types.
    let _: (String) -> Rule = Rule.denyLethalTrifecta
    let _: (TrustLevel) -> Rule = Rule.confirmExternalEffects
    let _: () -> Rule = Rule.authenticateHighStakes
    let _: () -> Rule = Rule.requireAuthWhenLocked
    let _: (String) -> Rule = Rule.confusableInputRequiresConfirmation
    let _: (String) -> Rule = Rule.structuralInjectionRequiresConfirmation

    // Policy evaluation surface.
    let _: (PolicyContext) -> Disposition = Policy.strictDefault.decide
    let _: Policy = Policy.strictDefault
    let _ = Policy { Rule.denyLethalTrifecta() }

    // PolicyContext construction (full labelled shape).
    let _ = PolicyContext(
        capabilities: [], incomingTrust: .trusted, intentName: "",
        isDeviceLocked: false, canonicalizationSignals: [], injectionSignals: [])

    // Disposition helpers.
    let _: Int = Disposition.allow.severity
    let _: (Disposition, Disposition) -> Disposition = Disposition.strictest

    // Capability trifecta surface (the mask AND the predicate are stable API —
    // API_STABILITY.md lists `isLethalTrifecta` alongside `lethalTrifecta`).
    let _: Capability = Capability.lethalTrifecta
    let _: Bool = Capability.lethalTrifecta.isLethalTrifecta

    // PolicyDocument surface.
    let _: ([PolicyRule]) -> PolicyDocument = PolicyDocument.init(rules:)
    let _: (Data) throws -> PolicyDocument = PolicyDocument.load(from:)
    let _: () -> Policy = PolicyDocument.strictDefault.compiled
    let _: Int = PolicyDocument.currentFormatVersion
    let _: Rule = PolicyRule.authenticateHighStakes.compiled

    // Tainted core (call-shaped: overloaded/generic factories resolve by context).
    let value: Tainted<String> = .trusted("x", origin: "o")
    let _: Tainted<String> = .userProvided("x", origin: "o")
    let _: Tainted<String> = .untrusted("x", origin: "o")
    let _: String = value.unsafeValue
    let _: TrustLevel = value.trust
    let _: [String] = value.provenance
    let _: Tainted<Int> = declassify(value, reason: "test") { (_: String) -> Int in 0 }

    // The canonicalizing ingest surface of the thirty-second path: the
    // value-only factory (STABLE at birth), its full spelling with an
    // explicit canonicalizer, and the label surface `TaintCarrying` reads.
    let _: Tainted<String> = .untrusted(canonicalized: "x", origin: "o")
    let _: Tainted<String> = .untrusted(canonicalized: "x", origin: "o", using: Canonicalizer())
    let _: Set<CanonicalizationSignal> = value.canonicalizationSignals
    let _: any TaintCarrying = value

    // Redactor.shape and ShapedPrompt (STABLE at birth): the exact member
    // names are one-way doors — they are what every adopter's gate call
    // spells (`injectionSignals: shaped.injectionSignals`).
    let shaped: ShapedPrompt = Redactor().shape(
        instruction: "", untrusted: .untrusted("x", origin: "o"))
    let _: String = shaped.prompt
    let _: Set<InjectionSignal> = shaped.injectionSignals
    let _: Set<CanonicalizationSignal> = shaped.canonicalizationSignals

    // Rule.custom escape hatch.
    let _: Rule = Rule.custom(name: "n", remediation: nil) { _ in nil }

    // Version surface.
    let _: String = TainlockVersion.library
    let _: Int = TainlockVersion.policyFormat
}

/// Pins the `TainlockHost` protocol requirements: a conforming type must supply
/// exactly these members. A changed requirement breaks this conformance.
/// `checkpointAvailability` has a protocol-extension default, so a bare
/// conformance would compile straight through a rename — it is implemented
/// explicitly here so its name and type are pinned like the other three.
private struct _PinnedHost: TainlockHost {
    var isDeviceLocked: Bool { false }
    var checkpointAvailability: CheckpointAvailability { .available }
    func requestConfirmation(summary: String) async -> Bool { false }
    func authenticate(reason: String) async -> Bool { false }
}

// `TainlockRules.withPack`, both variants, as a caller writes them. The async
// one is `withPack(_:operation:)` with a `nonisolated(nonsending)` operation
// since 0.2.0 (P52-F8): the `isolation:` parameter is GONE, deliberately, so
// a call that passes it must not compile — and a call without it must.
private let _pinWithPackSync: @Sendable (VerifiedRulePack) -> Void = { pack in
    let _: Int = TainlockRules.withPack(pack) { 1 }
}
private let _pinWithPackAsync: @Sendable (VerifiedRulePack) async throws -> Void = { pack in
    let _: Int = try await TainlockRules.withPack(pack) {
        try await Task.sleep(for: .zero)
        return 1
    }
}

// The two `guardAction` overloads, pinned as never-run closures of the exact
// shape a caller writes. A change to any label, default, or type breaks the build.
private let _pinGuardActionWithToken: @Sendable (Tainlock) async throws -> Void = { tainlock in
    _ = try await tainlock.guardAction(
        intent: "", capabilities: [], inputs: [],
        provenance: [], canonicalization: [], injectionSignals: [],
        floor: nil, binding: nil, budget: nil, egress: nil,
        summary: "", perform: { (_: DecisionToken) in () })
}

private let _pinGuardActionSimple: @Sendable (Tainlock) async throws -> Void = { tainlock in
    _ = try await tainlock.guardAction(
        intent: "", capabilities: [], inputs: [], summary: "", perform: { () in () })
}

// The `deriving:` overloads (the thirty-second path — API_STABILITY.md "The
// gate"), pinned in both the full and the minimal caller shape. The minimal
// pins double as the NON-AMBIGUITY proof: they compile in the same target as
// the base-overload pins above, so neither spelling shadows or captures the
// other.
private struct _PinnedCarrier: TaintCarrying {
    var trust: TrustLevel { .untrusted }
    var provenance: [String] { [] }
    var canonicalizationSignals: Set<CanonicalizationSignal> { [] }
}

private let _pinGuardActionDerivingWithToken: @Sendable (Tainlock) async throws -> Void = { tainlock in
    _ = try await tainlock.guardAction(
        intent: "", capabilities: [],
        deriving: Tainted<String>.trusted("", origin: ""), _PinnedCarrier(),
        provenance: [], injectionSignals: [],
        floor: nil, binding: nil, budget: nil, egress: nil,
        summary: "", perform: { (_: DecisionToken) in () })
}

private let _pinGuardActionDerivingSimple: @Sendable (Tainlock) async throws -> Void = { tainlock in
    _ = try await tainlock.guardAction(
        intent: "", capabilities: [],
        deriving: Tainted<String>.trusted("", origin: ""),
        summary: "", perform: { () in () })
}

// The egress seam the thirty-second path wires (promoted to STABLE in the
// same change): `EgressCheck`'s full initializer shape and `EgressSinkKind`'s
// case set. A new sink kind is an API change that must be reviewed here.
private func _pin(_ sink: EgressSinkKind) {
    switch sink {
    case .unspecified, .url, .mailRecipient: break
    }
}

private struct _PinnedInspector: EgressInspecting {
    func isEgressAllowed(destination: String?, payload: String) -> Bool { false }
}

private let _pinEgressCheck: @Sendable () -> EgressCheck = {
    EgressCheck(
        using: _PinnedInspector(), destination: nil,
        sink: .unspecified, payload: "")
}
private let _pinEgressCheckDefaults: @Sendable () -> EgressCheck = {
    EgressCheck(using: _PinnedInspector(), destination: nil, payload: "")
}

// The NARROW promoted slice of TainlockDetect (API_STABILITY.md): exactly the
// two constructions the thirty-second path writes. The rest of the detect
// surface — finding kinds, configuration knobs, report fields — deliberately
// stays experimental and is NOT pinned here.
private let _pinOutputGuardConstruction: @Sendable () -> OutputGuard = {
    OutputGuard(egress: EgressPolicy(allowedHosts: ["api.example.com"]))
}
private let _pinEgressPolicyFull: @Sendable () -> EgressPolicy = {
    EgressPolicy(allowedHosts: [], denyUnknownHosts: true, allowDataURIs: false)
}

// The gate's designated initializer, pinned as a never-run construction of the
// exact caller-facing shape. API_STABILITY.md lists
// `Tainlock.init(policy:host:redactor:audit:pendingActions:diagnostics:)` as
// stable "including every labelled parameter and default"; a changed label or
// type breaks the FULL form, and dropping a default breaks the MINIMAL form —
// either stops this target compiling, exactly as the document promises.
private let _pinTainlockInitFull: @Sendable () -> Tainlock = {
    Tainlock(
        policy: .strictDefault,
        host: _PinnedHost(),
        redactor: Redactor(),
        audit: .shared,
        pendingActions: nil,
        diagnostics: nil)
}
private let _pinTainlockInitDefaults: @Sendable () -> Tainlock = {
    Tainlock(host: _PinnedHost())
}

// The decision-binding surface, including the additive generation-staleness
// vocabulary (API_STABILITY.md "The gate"): the full form, the 0.2.0
// parameters-only spelling, and the optimistic-concurrency types.
private let _pinDecisionBindingFull: @Sendable () -> DecisionBinding = {
    DecisionBinding(
        parameters: { [:] },
        dependencies: [DecisionDependency(label: "", of: GenerationCounter())])
}
private let _pinDecisionBindingParametersOnly: @Sendable () -> DecisionBinding = {
    DecisionBinding(parameters: { [:] })
}
private let _pinGenerationCounter: @Sendable () -> UInt64 = {
    let counter = GenerationCounter()
    counter.withMutation {}
    return counter.current
}
private let _pinDecisionDependencyPrecaptured: @Sendable () -> DecisionDependency = {
    let counter = GenerationCounter()
    return DecisionDependency(label: "", of: counter, capturedAt: counter.current)
}

// Reference the pins so they are unambiguously "used" (belt-and-suspenders; Swift
// does not warn on unused private functions, but this documents intent).
private func _referencePins() {
    _ = _pinConformances
    _ = _pinSignatures
    _ = _pinGuardActionWithToken
    _ = _pinGuardActionSimple
    _ = _pinGuardActionDerivingWithToken
    _ = _pinGuardActionDerivingSimple
    _ = _pinEgressCheck
    _ = _pinEgressCheckDefaults
    _ = _pinOutputGuardConstruction
    _ = _pinEgressPolicyFull
    _ = _pin as (EgressSinkKind) -> Void
    _ = _pinTainlockInitFull
    _ = _pinTainlockInitDefaults
    _ = _pinDecisionBindingFull
    _ = _pinDecisionBindingParametersOnly
    _ = _pinGenerationCounter
    _ = _pinDecisionDependencyPrecaptured
    _ = _pin as (TrustLevel) -> Void
    _ = _pin as (Disposition) -> Void
    _ = _pin as (PolicyRule) -> Void
    _ = _pin as (PolicyFormatError) -> Void
    _ = _pin as (TainlockError) -> Void
    _ = _pin as (AuditEntry.Outcome) -> Void
    _ = _referencePins
}

// MARK: - Runtime wire-value pins

@Suite("Public API stability — frozen wire values")
struct PublicAPIWireValueTests {

    @Test("TrustLevel raw values are frozen (persisted taint / policy documents depend on them)")
    func trustLevelRawValues() {
        #expect(TrustLevel.trusted.rawValue == 0)
        #expect(TrustLevel.userProvided.rawValue == 1)
        #expect(TrustLevel.untrusted.rawValue == 2)
        // The ordering contract: higher raw value == less trustworthy.
        #expect(TrustLevel.trusted < TrustLevel.userProvided)
        #expect(TrustLevel.userProvided < TrustLevel.untrusted)
    }

    @Test("Capability bit values are frozen (serialized in audit records and policy)")
    func capabilityBitValues() {
        #expect(Capability.readsPrivateData.rawValue == 1 << 0)
        #expect(Capability.consumesUntrustedContent.rawValue == 1 << 1)
        #expect(Capability.externalSideEffect.rawValue == 1 << 2)
        #expect(Capability.mutatesLocalState.rawValue == 1 << 3)
        #expect(Capability.financialTransaction.rawValue == 1 << 4)
        #expect(Capability.crossUserAccess.rawValue == 1 << 5)
        #expect(Capability.irreversible.rawValue == 1 << 6)
        #expect(Capability.lethalTrifecta == [
            .readsPrivateData, .consumesUntrustedContent, .externalSideEffect])
    }

    @Test("Disposition severity ranking is frozen (strictest-wins depends on it)")
    func dispositionSeverity() {
        #expect(Disposition.allow.severity == 0)
        #expect(Disposition.confirm(reason: "").severity == 1)
        #expect(Disposition.authenticate(reason: "").severity == 2)
        #expect(Disposition.deny(reason: "").severity == 3)
    }

    @Test("PolicyDocument format version is 1 and matches the version surface")
    func policyFormatVersionFrozen() {
        #expect(PolicyDocument.currentFormatVersion == 1)
        #expect(TainlockVersion.policyFormat == PolicyDocument.currentFormatVersion)
    }

    @Test("Policy-document rule discriminators are frozen wire strings")
    func ruleDiscriminatorsFrozen() throws {
        func discriminator(_ rule: PolicyRule) throws -> String {
            let data = try JSONEncoder().encode(rule)
            let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            return (object?["rule"] as? String) ?? "<none>"
        }
        #expect(try discriminator(.denyLethalTrifecta()) == "denyLethalTrifecta")
        #expect(try discriminator(.confirmExternalEffects()) == "confirmExternalEffects")
        #expect(try discriminator(.authenticateHighStakes) == "authenticateHighStakes")
        #expect(try discriminator(.requireAuthWhenLocked) == "requireAuthWhenLocked")
        #expect(try discriminator(.confusableInputRequiresConfirmation())
            == "confusableInputRequiresConfirmation")
        #expect(try discriminator(.structuralInjectionRequiresConfirmation())
            == "structuralInjectionRequiresConfirmation")
        #expect(try discriminator(.oversizedInputRequiresConfirmation())
            == "oversizedInputRequiresConfirmation")
        #expect(try discriminator(.requiresDurableAudit(capabilities: [.financialTransaction]))
            == "requiresDurableAudit")
    }

    @Test("The set of serializable rule identifiers is exactly the documented eight")
    func ruleIdentifierSetFrozen() {
        #expect(Set(PolicyRule.Identifier.allCases.map(\.rawValue)) == [
            "denyLethalTrifecta",
            "confirmExternalEffects",
            "authenticateHighStakes",
            "requireAuthWhenLocked",
            "confusableInputRequiresConfirmation",
            "structuralInjectionRequiresConfirmation",
            "oversizedInputRequiresConfirmation",
            "requiresDurableAudit",
        ])
    }

    @Test("Sibling wire-format versions are frozen (persisted artifacts depend on them)")
    func siblingFormatVersionsFrozen() {
        // Asserted here so the claim in API_STABILITY.md ("frozen under the same
        // rule") is backed by a test, even though these formats live in their
        // own modules.
        #expect(PersistedTaintFormat.version == 1)
        #expect(RulePack.supportedFormatVersion == 1)
        #expect(RulePackRevocationList.supportedFormatVersion == 1)
        #expect(RulePackUpdateState.supportedFormatVersion == 1)
        #expect(RulePackProvenance.supportedFormatVersion == 1)
        #expect(RulePackTransparencyLog.supportedFormatVersion == 1)
    }

    @Test("Rule-pack envelope magic bytes are frozen (burned into every shipped signed artifact)")
    func rulePackEnvelopeMagicFrozen() throws {
        // Pinned through the PUBLIC authoring surface: signer and verifier
        // share these constants, so the signer's output IS the wire format.
        let signing = Curve25519.Signing.PrivateKey()
        let root = Curve25519.Signing.PrivateKey()
        let pack = RulePack(version: 1)

        let direct = try RulePackSigner.envelope(
            for: pack, signingKey: signing.rawRepresentation)
        #expect(direct.prefix(8) == Data([0x54, 0x4E, 0x4C, 0x4B, 0x52, 0x50, 0x00, 0x01])) // "TNLKRP\0\u{1}"

        let certificate = try RulePackSigner.signingKeyCertificate(
            signingPublicKey: signing.publicKey.rawRepresentation,
            rootKey: root.rawRepresentation)
        let certified = try RulePackSigner.envelope(
            for: pack, signingKey: signing.rawRepresentation, certificate: certificate)
        #expect(certified.prefix(8) == Data([0x54, 0x4E, 0x4C, 0x4B, 0x52, 0x50, 0x00, 0x02]))

        let revocation = try RulePackSigner.revocationListEnvelope(
            for: RulePackRevocationList(version: 1, revokedKeyIDs: []),
            rootKey: root.rawRepresentation)
        #expect(revocation.prefix(8) == Data([0x54, 0x4E, 0x4C, 0x4B, 0x52, 0x4C, 0x00, 0x01])) // "TNLKRL\0\u{1}"

        let provenance = RulePackProvenance(
            packVersion: 1,
            packEnvelopeDigest: RulePackVerifier.envelopeDigest(direct),
            publishedAtMillis: 0, changelog: "pin")
        let provenanceDirect = try RulePackSigner.provenanceEnvelope(
            for: provenance, signingKey: signing.rawRepresentation)
        #expect(provenanceDirect.prefix(8) == Data([0x54, 0x4E, 0x4C, 0x4B, 0x50, 0x56, 0x00, 0x01])) // "TNLKPV\0\u{1}"
        let provenanceCertified = try RulePackSigner.provenanceEnvelope(
            for: provenance, signingKey: signing.rawRepresentation, certificate: certificate)
        #expect(provenanceCertified.prefix(8) == Data([0x54, 0x4E, 0x4C, 0x4B, 0x50, 0x56, 0x00, 0x02]))

        let log = RulePackTransparencyLog()
        let logDirect = try RulePackSigner.transparencyLogEnvelope(
            for: log, signingKey: signing.rawRepresentation)
        #expect(logDirect.prefix(8) == Data([0x54, 0x4E, 0x4C, 0x4B, 0x54, 0x4C, 0x00, 0x01])) // "TNLKTL\0\u{1}"
        let logCertified = try RulePackSigner.transparencyLogEnvelope(
            for: log, signingKey: signing.rawRepresentation, certificate: certificate)
        #expect(logCertified.prefix(8) == Data([0x54, 0x4E, 0x4C, 0x4B, 0x54, 0x4C, 0x00, 0x02]))
    }

    @Test("Rule-pack signature domains are frozen (every deployed signature was made over one)")
    func rulePackSignatureDomainsFrozen() {
        // Changing any of these silently invalidates every signed artifact
        // in the field — signer and verifier move together, so only a pinned
        // literal can catch it.
        #expect(RulePackVerifier.signatureDomain == Array("tainlock.rulepack.v1\n".utf8))
        #expect(RulePackVerifier.certifiedSignatureDomain == Array("tainlock.rulepack.v2\n".utf8))
        #expect(RulePackVerifier.certificateDomain == Array("tainlock.rulepack.signing-key.v1\n".utf8))
        #expect(RulePackVerifier.revocationDomain == Array("tainlock.rulepack.revocation.v1\n".utf8))
        #expect(RulePackVerifier.provenanceDomain
            == Array("tainlock.rulepack.provenance.v1\n".utf8))
        #expect(RulePackVerifier.certifiedProvenanceDomain
            == Array("tainlock.rulepack.provenance.v2\n".utf8))
        #expect(RulePackVerifier.transparencyLogDomain
            == Array("tainlock.rulepack.transparency-log.v1\n".utf8))
        #expect(RulePackVerifier.certifiedTransparencyLogDomain
            == Array("tainlock.rulepack.transparency-log.v2\n".utf8))
        #expect(RulePackTransparencyLog.entryHashDomain
            == Array("tainlock.rulepack.transparency-log.entry.v1\n".utf8))
        #expect(RulePackTransparencyLog.genesisHash == String(repeating: "0", count: 64))
    }

    @Test("The transparency-log entry-hash layout is frozen (known-answer vectors derived from FEED.md, not from the code)")
    func transparencyLogEntryHashLayoutFrozen() throws {
        // Both expected values were computed OUTSIDE Swift (Python hashlib)
        // from the byte layout FEED.md §4 documents, so this pins the code's
        // agreement with the DOCUMENTED encoding — the "reimplementable in
        // any language" claim — not the code's agreement with itself.
        // Reordering a field, changing an integer's width or endianness, or
        // dropping the presence byte changes these values, and would break
        // every published log in the field.
        let first = RulePackTransparencyLog.Entry(
            index: 0, packVersion: 1,
            packEnvelopeDigest: String(repeating: "ab", count: 32),
            publishedAtMillis: 1_754_500_000_000,
            previousEntryHash: RulePackTransparencyLog.genesisHash)
        #expect(try RulePackTransparencyLog.entryHash(of: first)
            == "6363d5b4d09fc3cc338e468b7e18f08f6b26356d1a1543d0945608af7c600707")
        // The second vector exercises the provenance PRESENCE byte and chains
        // from the first, so the previous-hash field is covered too.
        let second = RulePackTransparencyLog.Entry(
            index: 1, packVersion: 2,
            packEnvelopeDigest: String(repeating: "cd", count: 32),
            provenanceEnvelopeDigest: String(repeating: "ef", count: 32),
            publishedAtMillis: 0,
            previousEntryHash: try RulePackTransparencyLog.entryHash(of: first))
        #expect(try RulePackTransparencyLog.entryHash(of: second)
            == "f132a0d0a717239000e54090caf38be27b492dc64d4e1921c211d7a937e95681")
    }

    @Test("Rule-pack JSON keys are frozen (one set is root-signed, the other is on every device)")
    func rulePackJSONKeysFrozen() throws {
        // `RulePackRevocationList`'s keys are burned into ROOT-SIGNED
        // artifacts already in the field: rename one and every shipped list
        // fails to decode AFTER a valid signature — revocations silently stop
        // applying. `RulePackUpdateState`'s keys live in every device's state
        // file: rename one and the blob fails to decode on update, which
        // resets the rollback floor and the revocation union — exactly the
        // protection the file exists to persist. Neither is caught by a
        // signature check or a compiler, so only a pinned key set catches it.
        func keys(_ value: some Encodable) throws -> Set<String> {
            let data = try JSONEncoder().encode(value)
            let object = try JSONSerialization.jsonObject(with: data)
            return Set((object as? [String: Any])?.keys.map { $0 } ?? [])
        }

        #expect(try keys(RulePackRevocationList(version: 1, revokedKeyIDs: []))
            == ["formatVersion", "version", "revokedKeyIDs"])
        #expect(try keys(RulePackUpdateState(created: Date(), lastActivation: Date()))
            == ["stateFormatVersion", "created", "minimumPackVersion",
                "revocationVersion", "revokedKeyIDs", "lastActivation"])

        // The feed artifacts' keys are burned into SIGNED envelopes in the
        // field, and the transparency-log entry keys additionally feed the
        // entry-hash layout's companions: rename one and every published
        // provenance or log fails to decode after a valid signature.
        #expect(try keys(RulePackProvenance(
            packVersion: 1, packEnvelopeDigest: String(repeating: "0", count: 64),
            publishedAtMillis: 0, changelog: "pin",
            entries: [.init(summary: "s", corpusCaseIDs: ["C-1"])]))
            == ["formatVersion", "packVersion", "packEnvelopeDigest",
                "publishedAtMillis", "changelog", "entries"])
        #expect(try keys(RulePackProvenance.Entry(summary: "s", corpusCaseIDs: ["C-1"]))
            == ["summary", "corpusCaseIDs"])
        #expect(try keys(RulePackTransparencyLog()) == ["formatVersion", "entries"])
        #expect(try keys(RulePackTransparencyLog.Entry(
            index: 0, packVersion: 1,
            packEnvelopeDigest: String(repeating: "0", count: 64),
            provenanceEnvelopeDigest: String(repeating: "0", count: 64),
            publishedAtMillis: 0,
            previousEntryHash: RulePackTransparencyLog.genesisHash))
            == ["index", "packVersion", "packEnvelopeDigest",
                "provenanceEnvelopeDigest", "publishedAtMillis", "previousEntryHash"])
    }

    @Test("AuditEntry.Outcome raw strings are frozen (persisted in evidence chains, replayed by TainlockExport)")
    func auditOutcomeRawValuesFrozen() {
        #expect(AuditEntry.Outcome.allowed.rawValue == "allowed")
        #expect(AuditEntry.Outcome.confirmed.rawValue == "confirmed")
        #expect(AuditEntry.Outcome.authenticated.rawValue == "authenticated")
        #expect(AuditEntry.Outcome.confirmedByGrant.rawValue == "confirmed-by-grant")
        #expect(AuditEntry.Outcome.denied.rawValue == "denied")
        #expect(AuditEntry.Outcome.blockedByUser.rawValue == "blockedByUser")
        #expect(AuditEntry.Outcome.blockedByEgress.rawValue == "blockedByEgress")
        #expect(AuditEntry.Outcome.deniedByBudget.rawValue == "deniedByBudget")
        #expect(AuditEntry.Outcome.failed.rawValue == "failed")
        #expect(AuditEntry.Outcome.invalidatedBeforeExecution.rawValue
            == "invalidatedBeforeExecution")
        #expect(AuditEntry.Outcome.staleDecision.rawValue == "staleDecision")
        #expect(AuditEntry.Outcome.sinkOverflow.rawValue == "sinkOverflow")
        #expect(AuditEntry.Outcome.securityEvent.rawValue == "securityEvent")
    }

    @Test("Signal vocabularies are frozen (persisted in PersistedTaint envelopes and audit entries)")
    func signalVocabulariesFrozen() {
        // A renamed signal is silently DROPPED by the fail-closed PersistedTaint
        // decoder — losing escalation, not protection. Freezing the raw strings
        // here turns that quiet degradation into a caught API break. Adding a
        // case is fine (the vocabulary is open-ended, additive across minors);
        // renaming or removing one is not.
        #expect(Set(CanonicalizationSignal.allCases.map(\.rawValue)).isSuperset(of: [
            "strippedZeroWidth",
            "decodedTagBlock",
            "mixedScriptConfusable",
            "bidiOverride",
            "compatibilityFolded",
        ]))
        #expect(Set(InjectionSignal.allCases.map(\.rawValue)).isSuperset(of: [
            "instructionOverride",
            "roleImpersonation",
            "exfiltrationSink",
            "toolInvocationAttempt",
            "delimiterEscape",
            "encodedPayload",
            "policyPuppetry",
            "instructionSuppression",
        ]))
    }
}
