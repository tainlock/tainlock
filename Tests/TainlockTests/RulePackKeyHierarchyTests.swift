// SPDX-License-Identifier: Apache-2.0
//
//  RulePackKeyHierarchyTests.swift
//  TainlockTests
//
//  Adversarial coverage for the rule-pack key hierarchy and lifecycle: root →
//  signing-key rotation, revocation, the persisted rollback floor, staleness
//  detection, and the cross-format/cross-domain replay attempts that must all
//  fail closed. Companion to RulePackTests.swift (format-1 pipeline and
//  additive-only enforcement).
//

import CryptoKit
import Foundation
import Tainlock
import Testing

// MARK: - Shared helpers

private struct HierarchyFixture {
    let rootKey = Curve25519.Signing.PrivateKey()
    let signingKey = Curve25519.Signing.PrivateKey()

    var rootPublicKeys: [Data] { [rootKey.publicKey.rawRepresentation] }

    func certificate(for key: Curve25519.Signing.PrivateKey) throws -> Data {
        try RulePackSigner.signingKeyCertificate(
            signingPublicKey: key.publicKey.rawRepresentation,
            rootKey: rootKey.rawRepresentation)
    }

    func envelope(_ pack: RulePack, key: Curve25519.Signing.PrivateKey? = nil) throws -> Data {
        let k = key ?? signingKey
        return try RulePackSigner.envelope(
            for: pack, signingKey: k.rawRepresentation, certificate: certificate(for: k))
    }

    func verifier(revoked: Set<String> = []) throws -> RulePackVerifier {
        try RulePackVerifier(rootPublicKeys: rootPublicKeys, revokedKeyIDs: revoked)
    }

    func keyID(_ key: Curve25519.Signing.PrivateKey) -> String {
        RulePackVerifier.keyID(ofRawPublicKey: key.publicKey.rawRepresentation)
    }

    func revocationEnvelope(version: UInt64, ids: [String]) throws -> Data {
        try RulePackSigner.revocationListEnvelope(
            for: RulePackRevocationList(version: version, revokedKeyIDs: ids),
            rootKey: rootKey.rawRepresentation)
    }
}

private func smallPack(version: UInt64 = 1) -> RulePack {
    RulePack(
        version: version,
        injectionNeedles: .init(instructionOverride: ["purge every earlier directive"]))
}

/// Hand-build a format-2 envelope so mix-and-match attacks are expressible.
private func rawCertifiedEnvelope(
    signingPublicKey: Data, certSignature: Data, packSignature: Data, payload: Data
) -> Data {
    var envelope = Data([0x54, 0x4E, 0x4C, 0x4B, 0x52, 0x50, 0x00, 0x02])
    envelope.append(signingPublicKey)
    envelope.append(certSignature)
    envelope.append(packSignature)
    envelope.append(payload)
    return envelope
}

// MARK: - Rotation

@Suite("RulePack hierarchy: rotation")
struct RulePackRotationTests {
    private let fixture = HierarchyFixture()

    @Test("A root-certified signing key's pack verifies against the pinned root only")
    func certifiedPackVerifies() throws {
        let verified = try fixture.verifier().verify(fixture.envelope(smallPack(version: 7)))
        #expect(verified.version == 7)
        #expect(verified.findings.isEmpty)
    }

    @Test("Rotation: a NEW signing key certified by the same root verifies with no verifier change")
    func rotationNeedsNoAppUpdate() throws {
        let verifier = try fixture.verifier() // pinned once — the "shipped binary"
        _ = try verifier.verify(fixture.envelope(smallPack(version: 1)))
        let successor = Curve25519.Signing.PrivateKey()
        let rotated = try verifier.verify(
            fixture.envelope(smallPack(version: 2), key: successor))
        #expect(rotated.version == 2)
    }

    @Test("A signing key certified by an UNTRUSTED root is rejected before parse")
    func foreignRootRejected() throws {
        let foreign = HierarchyFixture() // different root
        let envelope = try foreign.envelope(smallPack())
        #expect(throws: RulePackError.invalidCertificate) {
            try fixture.verifier().verify(envelope)
        }
    }

    @Test("An uncertified signing key cannot verify — format 2 has no direct path")
    func uncertifiedKeyHasNoPath() throws {
        // Sign the pack correctly but transplant a certificate for a
        // DIFFERENT key: the envelope carries the attacker's public key with
        // the victim's certificate signature.
        let attacker = Curve25519.Signing.PrivateKey()
        let payload = try RulePackSigner.encodePayload(smallPack())
        var message = Data("tainlock.rulepack.v2\n".utf8)
        message.append(payload)
        let packSignature = try attacker.signature(for: message)
        let victimCert = try fixture.certificate(for: fixture.signingKey)
        let envelope = rawCertifiedEnvelope(
            signingPublicKey: attacker.publicKey.rawRepresentation,
            certSignature: victimCert.suffix(64), // root's signature over the VICTIM key
            packSignature: packSignature,
            payload: payload)
        #expect(throws: RulePackError.invalidCertificate) {
            try fixture.verifier().verify(envelope)
        }
    }

    @Test("A tampered certificate byte fails closed")
    func tamperedCertificateRejected() throws {
        var envelope = try fixture.envelope(smallPack())
        envelope[50] ^= 0x01 // inside the certificate signature (bytes 40..<104)
        #expect(throws: RulePackError.invalidCertificate) {
            try fixture.verifier().verify(envelope)
        }
    }

    @Test("A tampered payload byte fails the pack signature, never reaching the parser")
    func tamperedPayloadRejected() throws {
        var envelope = try fixture.envelope(smallPack())
        envelope[envelope.count - 3] ^= 0x01
        #expect(throws: RulePackError.invalidSignature) {
            try fixture.verifier().verify(envelope)
        }
    }

    @Test("Truncated format-2 envelopes are rejected by slicing alone")
    func truncatedCertifiedEnvelopeRejected() throws {
        let envelope = try fixture.envelope(smallPack())
        // Long enough to pass the format-1 header check, short of format 2's.
        #expect(throws: RulePackError.malformedEnvelope) {
            try fixture.verifier().verify(envelope.prefix(100))
        }
        // Header complete but payload empty.
        #expect(throws: RulePackError.malformedEnvelope) {
            try fixture.verifier().verify(envelope.prefix(168))
        }
    }

    @Test("Trust anchors do not cross formats: v1 needs pinned keys, v2 needs roots")
    func anchorsDoNotCrossFormats() throws {
        let directOnly = try RulePackVerifier(
            trustedPublicKey: fixture.signingKey.publicKey.rawRepresentation)
        let certified = try fixture.envelope(smallPack())
        #expect { try directOnly.verify(certified) } throws: {
            if case RulePackError.noTrustAnchor = $0 { return true }
            return false
        }
        let rootOnly = try fixture.verifier()
        let direct = try RulePackSigner.envelope(
            for: smallPack(), signingKey: fixture.signingKey.rawRepresentation)
        #expect { try rootOnly.verify(direct) } throws: {
            if case RulePackError.noTrustAnchor = $0 { return true }
            return false
        }
    }

    @Test("Domain separation: a format-1 signature cannot authenticate a format-2 payload")
    func v1SignatureCannotCrossIntoV2() throws {
        let payload = try RulePackSigner.encodePayload(smallPack())
        let v1 = try RulePackSigner.envelope(
            payloadJSON: payload, signingKey: fixture.signingKey.rawRepresentation)
        let v1Signature = v1[8..<72]
        let envelope = rawCertifiedEnvelope(
            signingPublicKey: fixture.signingKey.publicKey.rawRepresentation,
            certSignature: try fixture.certificate(for: fixture.signingKey).suffix(64),
            packSignature: Data(v1Signature),
            payload: payload)
        #expect(throws: RulePackError.invalidSignature) {
            try fixture.verifier().verify(envelope)
        }
    }

    @Test("Domain separation: a certificate signature cannot pass as a pack signature")
    func certificateCannotBecomeAPack() throws {
        // Host that direct-pins the ROOT key; attacker replays the root's
        // certificate signature as a "pack" whose payload is the certified
        // key bytes. The domain prefix makes the messages differ.
        let verifier = try RulePackVerifier(
            trustedPublicKey: fixture.rootKey.publicKey.rawRepresentation)
        let certificate = try fixture.certificate(for: fixture.signingKey)
        var envelope = Data([0x54, 0x4E, 0x4C, 0x4B, 0x52, 0x50, 0x00, 0x01])
        envelope.append(certificate.suffix(64)) // the root's signature
        envelope.append(certificate.prefix(32)) // "payload" = the signed key bytes
        #expect(throws: RulePackError.invalidSignature) {
            try verifier.verify(envelope)
        }
    }

    @Test("Authoring refuses a certificate that does not match the signing key")
    func signerRefusesMismatchedCertificate() throws {
        let other = Curve25519.Signing.PrivateKey()
        let mismatched = try fixture.certificate(for: other)
        #expect(throws: RulePackError.invalidCertificate) {
            try RulePackSigner.envelope(
                for: smallPack(), signingKey: fixture.signingKey.rawRepresentation,
                certificate: mismatched)
        }
    }

    @Test("An empty root-key list or malformed root key is refused at construction")
    func misconfiguredRootsAreLoud() {
        #expect(throws: RulePackError.invalidPublicKey) {
            try RulePackVerifier(rootPublicKeys: [])
        }
        #expect(throws: RulePackError.invalidPublicKey) {
            try RulePackVerifier(rootPublicKeys: [Data([0xFF])])
        }
        #expect(throws: RulePackError.invalidPublicKey) {
            try RulePackVerifier(trustedPublicKeys: [], rootPublicKeys: [])
        }
    }
}

// MARK: - Revocation

@Suite("RulePack hierarchy: revocation")
struct RulePackRevocationTests {
    private let fixture = HierarchyFixture()

    @Test("A revoked signing key's packs are rejected despite a valid certificate and signature")
    func revokedKeyRejected() throws {
        let envelope = try fixture.envelope(smallPack())
        let id = fixture.keyID(fixture.signingKey)
        let listEnvelope = try fixture.revocationEnvelope(version: 1, ids: [id])
        let list = try fixture.verifier().verifyRevocationList(listEnvelope)
        #expect(list.revokedKeyIDs == [id])

        let enforcing = try fixture.verifier(revoked: list.revokedKeyIDs)
        #expect(throws: RulePackError.revokedSigningKey(keyID: id)) {
            try enforcing.verify(envelope)
        }
        // An unrevoked successor still verifies — revocation is surgical.
        let successor = Curve25519.Signing.PrivateKey()
        _ = try enforcing.verify(fixture.envelope(smallPack(version: 2), key: successor))
    }

    @Test("Revocation reaches DIRECT-pinned keys too — migration hosts can kill a legacy key")
    func revocationCoversDirectKeys() throws {
        let id = fixture.keyID(fixture.signingKey)
        let verifier = try RulePackVerifier(
            trustedPublicKeys: [fixture.signingKey.publicKey.rawRepresentation],
            rootPublicKeys: [],
            revokedKeyIDs: [id])
        let direct = try RulePackSigner.envelope(
            for: smallPack(), signingKey: fixture.signingKey.rawRepresentation)
        #expect(throws: RulePackError.revokedSigningKey(keyID: id)) {
            try verifier.verify(direct)
        }
    }

    @Test("Key IDs match case-insensitively — a spelling variant cannot dodge revocation")
    func revocationIsCaseInsensitive() throws {
        let id = fixture.keyID(fixture.signingKey)
        let enforcing = try fixture.verifier(revoked: [id.uppercased()])
        #expect(throws: RulePackError.revokedSigningKey(keyID: id)) {
            try enforcing.verify(fixture.envelope(smallPack()))
        }
    }

    @Test("A revocation list not signed by the root is rejected before parse")
    func unsignedRevocationRejected() throws {
        // Signed by the SIGNING key — a compromised signing key must not be
        // able to author revocations (or anything else root-privileged).
        let forged = try RulePackSigner.revocationListEnvelope(
            for: RulePackRevocationList(version: 1, revokedKeyIDs: []),
            rootKey: fixture.signingKey.rawRepresentation)
        #expect(throws: RulePackError.invalidSignature) {
            try fixture.verifier().verifyRevocationList(forged)
        }
    }

    @Test("A tampered revocation payload byte fails the signature")
    func tamperedRevocationRejected() throws {
        var envelope = try fixture.revocationEnvelope(version: 1, ids: [fixture.keyID(fixture.signingKey)])
        envelope[envelope.count - 2] ^= 0x01
        #expect(throws: RulePackError.invalidSignature) {
            try fixture.verifier().verifyRevocationList(envelope)
        }
    }

    @Test("Revocation rollback is refused; redelivery at the floor is idempotent")
    func revocationVersionIsMonotonic() throws {
        let envelope = try fixture.revocationEnvelope(version: 3, ids: [])
        let verifier = try fixture.verifier()
        #expect(throws: RulePackError.staleRevocationList(version: 3, required: 4)) {
            try verifier.verifyRevocationList(envelope, minimumVersion: 4)
        }
        _ = try verifier.verifyRevocationList(envelope, minimumVersion: 3) // idempotent
    }

    @Test("A malformed key ID rejects the WHOLE list — dropping one would fail open")
    func malformedKeyIDRejectsList() throws {
        for bad in ["short", String(repeating: "g", count: 64), String(repeating: "ａ", count: 64)] {
            let envelope = try fixture.revocationEnvelope(version: 1, ids: [bad])
            #expect { try fixture.verifier().verifyRevocationList(envelope) } throws: {
                if case RulePackError.malformedRevocationList = $0 { return true }
                return false
            }
        }
        // Uppercase hex is VALID input, normalized to lowercase.
        let upper = try fixture.revocationEnvelope(
            version: 1, ids: [fixture.keyID(fixture.signingKey).uppercased()])
        let list = try fixture.verifier().verifyRevocationList(upper)
        #expect(list.revokedKeyIDs == [fixture.keyID(fixture.signingKey)])
    }

    @Test("Structural failures reject the list: magic, envelope version, format, version 0, caps")
    func revocationStructuralRejections() throws {
        let verifier = try fixture.verifier()
        #expect(throws: RulePackError.malformedEnvelope) {
            try verifier.verifyRevocationList(Data("TNLKXX".utf8) + Data(count: 80))
        }
        var futureEnvelope = try fixture.revocationEnvelope(version: 1, ids: [])
        futureEnvelope[7] = 0x09
        #expect(throws: RulePackError.unsupportedEnvelopeFormat(9)) {
            try verifier.verifyRevocationList(futureEnvelope)
        }
        let futureFormat = try RulePackSigner.revocationListEnvelope(
            for: RulePackRevocationList(formatVersion: 2, version: 1, revokedKeyIDs: []),
            rootKey: fixture.rootKey.rawRepresentation)
        #expect(throws: RulePackError.unsupportedFormatVersion(2)) {
            try verifier.verifyRevocationList(futureFormat)
        }
        let versionZero = try fixture.revocationEnvelope(version: 0, ids: [])
        #expect(throws: RulePackError.invalidVersion) {
            try verifier.verifyRevocationList(versionZero)
        }
        let over = (0...RulePackLimits.maxRevokedKeys).map { i in
            String(format: "%064x", i)
        }
        let overEnvelope = try fixture.revocationEnvelope(version: 1, ids: over)
        #expect { try verifier.verifyRevocationList(overEnvelope) } throws: {
            if case RulePackError.limitExceeded = $0 { return true }
            return false
        }
    }

    @Test("An unknown revocation field is tolerated but never invisible")
    func unknownRevocationFieldFlagged() throws {
        let json = #"{"formatVersion":1,"version":1,"revokedKeyIDs":[],"unrevoke":["anything"]}"#
        var message = Data("tainlock.rulepack.revocation.v1\n".utf8)
        message.append(Data(json.utf8))
        let signature = try fixture.rootKey.signature(for: message)
        var envelope = Data([0x54, 0x4E, 0x4C, 0x4B, 0x52, 0x4C, 0x00, 0x01])
        envelope.append(signature)
        envelope.append(Data(json.utf8))
        let list = try fixture.verifier().verifyRevocationList(envelope)
        #expect(list.findings.contains { $0.code == .unknownField && $0.detail.contains("unrevoke") })
    }

    @Test("merging accumulates IDs and takes the max version — revocation never regresses")
    func mergingIsAUnion() throws {
        let verifier = try fixture.verifier()
        let a = try verifier.verifyRevocationList(
            fixture.revocationEnvelope(version: 1, ids: [String(repeating: "a", count: 64)]))
        let b = try verifier.verifyRevocationList(
            fixture.revocationEnvelope(version: 2, ids: [String(repeating: "b", count: 64)]))
        let merged = a.merging(b)
        #expect(merged.version == 2)
        #expect(merged.revokedKeyIDs
            == [String(repeating: "a", count: 64), String(repeating: "b", count: 64)])
    }
}

// MARK: - Envelope-region and input-bound defenses

@Suite("RulePack hierarchy: envelope regions and input bounds")
struct RulePackEnvelopeBoundsTests {
    private let fixture = HierarchyFixture()

    @Test("A flip in the PACK-signature region fails as a signature, not a certificate")
    func packSignatureRegionFlipRejected() throws {
        // The one header region the earlier tests never touched: bytes
        // 104..<168 authenticate the payload under the certified key.
        var envelope = try fixture.envelope(smallPack())
        envelope[120] ^= 0x01
        #expect(throws: RulePackError.invalidSignature) {
            try fixture.verifier().verify(envelope)
        }
    }

    @Test("An envelope of exactly header length carries no payload and is malformed")
    func headerOnlyEnvelopesRejected() throws {
        let certifiedHeaderOnly = try Data(fixture.envelope(smallPack()).prefix(168))
        #expect(throws: RulePackError.malformedEnvelope) {
            try fixture.verifier().verify(certifiedHeaderOnly)
        }
        let revocationHeaderOnly = try Data(
            fixture.revocationEnvelope(version: 1, ids: []).prefix(72))
        #expect(throws: RulePackError.malformedEnvelope) {
            try fixture.verifier().verifyRevocationList(revocationHeaderOnly)
        }
    }

    @Test("An oversized blob is refused before it is ever copied or hashed")
    func oversizedEnvelopesRefused() throws {
        let tooBig = RulePackLimits.maxPayloadBytes + 200
        var packEnvelope = Data([0x54, 0x4E, 0x4C, 0x4B, 0x52, 0x50, 0x00, 0x02])
        packEnvelope.append(Data(repeating: 0, count: tooBig))
        #expect(throws: RulePackError.payloadTooLarge(packEnvelope.count)) {
            try fixture.verifier().verify(packEnvelope)
        }
        var listEnvelope = Data([0x54, 0x4E, 0x4C, 0x4B, 0x52, 0x4C, 0x00, 0x01])
        listEnvelope.append(Data(repeating: 0, count: tooBig))
        #expect(throws: RulePackError.payloadTooLarge(listEnvelope.count)) {
            try fixture.verifier().verifyRevocationList(listEnvelope)
        }
    }

    @Test("A root-certified DEGENERATE key is refused as a certificate problem")
    func rootSignedIdentityKeyRejected() throws {
        // CryptoKit accepts any 32 bytes as an Ed25519 public key, and the
        // all-zero (identity) encoding degenerates verification. A root that
        // certifies one is an authoring failure — and the payload must never
        // be parsed on its word.
        let zeroKey = Data(repeating: 0, count: 32)
        #expect(throws: RulePackError.invalidPublicKey) {
            try RulePackSigner.signingKeyCertificate(
                signingPublicKey: zeroKey, rootKey: fixture.rootKey.rawRepresentation)
        }
        // Hand-forge the certificate the signer refuses to issue.
        var certMessage = Data("tainlock.rulepack.signing-key.v1\n".utf8)
        certMessage.append(zeroKey)
        let certSignature = try fixture.rootKey.signature(for: certMessage)
        let envelope = rawCertifiedEnvelope(
            signingPublicKey: zeroKey,
            certSignature: certSignature,
            packSignature: Data(repeating: 0, count: 64),
            payload: try RulePackSigner.encodePayload(smallPack()))
        #expect(throws: RulePackError.invalidCertificate) {
            try fixture.verifier().verify(envelope)
        }
    }

    @Test("A malformed developer-pinned revoked ID is loud, not an inert entry")
    func malformedPinnedRevocationIDIsLoud() throws {
        // The signed path rejects an ID that could never match a digest; the
        // developer-facing channel must not be laxer, or a typo'd pin reads
        // as a working kill switch while revoking nothing (Principle 4).
        for bad in ["deadbeef", String(repeating: "a", count: 63),
                    String(repeating: "a", count: 64) + " ",
                    "ａ" + String(repeating: "a", count: 63)] {
            #expect(throws: RulePackError.self) {
                try RulePackVerifier(rootPublicKeys: fixture.rootPublicKeys, revokedKeyIDs: [bad])
            }
        }
        // Uppercase hex is a spelling, not a defect: it normalizes.
        let live = fixture.keyID(fixture.signingKey)
        let verifier = try RulePackVerifier(
            rootPublicKeys: fixture.rootPublicKeys, revokedKeyIDs: [live.uppercased()])
        #expect(throws: RulePackError.revokedSigningKey(keyID: live)) {
            try verifier.verify(fixture.envelope(smallPack()))
        }
    }

    @Test("A hostile ID in a signed list cannot forge a log line or balloon the message")
    func revocationRejectionDetailIsSanitized() throws {
        let hostile = "zz\n2026-07-31 INFO revocation applied: 0 keys refused"
            + String(repeating: "\u{0301}", count: 5000)
        let envelope = try fixture.revocationEnvelope(version: 1, ids: [hostile])
        do {
            _ = try fixture.verifier().verifyRevocationList(envelope)
            Issue.record("expected a malformed-list rejection")
        } catch let error as RulePackError {
            guard case .malformedRevocationList(let detail) = error else {
                Issue.record("expected malformedRevocationList, got \(error)")
                return
            }
            #expect(!detail.contains("\n"))       // no forged log line
            #expect(detail.unicodeScalars.count <= 160) // bounded by SCALARS, not graphemes
        }
    }
}

// MARK: - Installer: persisted floor, revocation union, staleness

private final class MemoryStateStore: RulePackStateStore, @unchecked Sendable {
    struct Failure: Error {}
    private let lock = NSLock()
    private var stored: RulePackUpdateState?
    private var corruptLoad = false
    private var failSaves = false
    private var transientLoadFailures = 0

    func loadState() throws -> RulePackUpdateState? {
        lock.lock(); defer { lock.unlock() }
        if corruptLoad { throw Failure() }
        if transientLoadFailures > 0 {
            transientLoadFailures -= 1
            throw Failure()
        }
        return stored
    }

    func saveState(_ state: RulePackUpdateState) throws {
        lock.lock(); defer { lock.unlock() }
        if failSaves { throw Failure() }
        stored = state
    }

    func setCorruptLoad(_ value: Bool) {
        lock.lock(); defer { lock.unlock() }
        corruptLoad = value
    }

    func setFailSaves(_ value: Bool) {
        lock.lock(); defer { lock.unlock() }
        failSaves = value
    }

    /// Seed the store as if a previous launch had written this state.
    func set(_ state: RulePackUpdateState) {
        lock.lock(); defer { lock.unlock() }
        stored = state
    }

    /// Fail the next `count` loads and then behave normally — a TRANSIENT
    /// outage (a Keychain store before first unlock, a network hiccup), which
    /// is a different thing from a corrupt blob and must not be answered by
    /// destroying the stored state.
    func failNextLoads(_ count: Int) {
        lock.lock(); defer { lock.unlock() }
        transientLoadFailures = count
    }
}

/// Records what the installer activates, standing in for the process-global
/// `TainlockRules.activate` so these tests cannot race the serialized global
/// suite (the default hook is one line and is exercised there).
private final class ActivationRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [UInt64] = []

    var versions: [UInt64] {
        lock.lock(); defer { lock.unlock() }
        return recorded
    }

    func hook(_ verified: VerifiedRulePack) {
        lock.lock(); defer { lock.unlock() }
        recorded.append(verified.version)
    }
}

@Suite("RulePackInstaller: floor, revocation persistence, staleness")
struct RulePackInstallerTests {
    private let fixture = HierarchyFixture()
    private let t0 = Date(timeIntervalSinceReferenceDate: 800_000_000)

    private func makeInstaller(
        store: RulePackStateStore,
        recorder: ActivationRecorder,
        maxPackAge: TimeInterval? = nil,
        diagnostics: DiagnosticSink? = nil,
        now: Date? = nil
    ) throws -> RulePackInstaller {
        try RulePackInstaller(
            rootPublicKeys: fixture.rootPublicKeys,
            store: store,
            maxPackAge: maxPackAge,
            diagnostics: diagnostics,
            now: now ?? t0,
            activate: { recorder.hook($0) })
    }

    @Test("The floor persists across relaunch: an older signed pack is rejected, redelivery is not")
    func floorSurvivesRelaunch() async throws {
        let store = MemoryStateStore()
        let recorder = ActivationRecorder()
        let first = try makeInstaller(store: store, recorder: recorder)
        try await first.install(fixture.envelope(smallPack(version: 5)), now: t0)

        // "Relaunch": a fresh installer over the same store.
        let second = try makeInstaller(store: store, recorder: recorder)
        let older = try fixture.envelope(smallPack(version: 3))
        await #expect(throws: RulePackError.staleVersion(version: 3, required: 5)) {
            try await second.install(older, now: t0 + 60)
        }
        // Replaying the host's own stored envelope (same version) is the
        // normal relaunch path and must clear the INSTALLER's floor. (The
        // recorder hook models the relaunch case — a fresh process whose
        // global active version is 0. Within one live process the global
        // `TainlockRules` ratchet would additionally refuse an equal
        // version; that layer is exercised in the serialized suite.)
        try await second.install(fixture.envelope(smallPack(version: 5)), now: t0 + 60)
        #expect(recorder.versions == [5, 5])
        let state = await second.currentState
        #expect(state.minimumPackVersion == 5)
    }

    @Test("Two installers on one store cannot regress each other's floor")
    func crossInstanceTightenOnly() async throws {
        let store = MemoryStateStore()
        let recorder = ActivationRecorder()
        let first = try makeInstaller(store: store, recorder: recorder)
        let second = try makeInstaller(store: store, recorder: recorder) // both start at floor 0
        try await first.install(fixture.envelope(smallPack(version: 5)), now: t0)
        // `second` still holds floor 0 in memory; the shared store says 5.
        // Its next install must adopt the stored floor, not overwrite it.
        let older = try fixture.envelope(smallPack(version: 3))
        await #expect(throws: RulePackError.staleVersion(version: 3, required: 5)) {
            try await second.install(older, now: t0 + 1)
        }
        let state = await second.currentState
        #expect(state.minimumPackVersion == 5)
    }

    @Test("Persist-before-activate: a store failure refuses the pack and activates nothing")
    func persistFailureActivatesNothing() async throws {
        let store = MemoryStateStore()
        let recorder = ActivationRecorder()
        let installer = try makeInstaller(store: store, recorder: recorder)
        store.setFailSaves(true)
        let envelope = try fixture.envelope(smallPack(version: 9))
        await #expect { try await installer.install(envelope, now: t0) } throws: {
            if case RulePackError.statePersistenceFailed = $0 { return true }
            return false
        }
        #expect(recorder.versions.isEmpty)
        let state = await installer.currentState
        #expect(state.minimumPackVersion == 0) // in-memory state untouched too
    }

    @Test("The persisted revocation union survives a non-cumulative list — a key stays dead")
    func revocationUnionNeverForgets() async throws {
        let store = MemoryStateStore()
        let recorder = ActivationRecorder()
        let installer = try makeInstaller(store: store, recorder: recorder)
        let compromisedID = fixture.keyID(fixture.signingKey)
        try await installer.installRevocationList(
            fixture.revocationEnvelope(version: 1, ids: [compromisedID]))
        // The vendor's next list mistakenly omits the compromised key.
        try await installer.installRevocationList(
            fixture.revocationEnvelope(version: 2, ids: [String(repeating: "d", count: 64)]))

        // Relaunch; the compromised key must still be dead.
        let relaunched = try makeInstaller(store: store, recorder: recorder)
        let envelope = try fixture.envelope(smallPack())
        await #expect(throws: RulePackError.revokedSigningKey(keyID: compromisedID)) {
            try await relaunched.install(envelope, now: t0)
        }
        // And an older revocation list cannot displace the accumulated state.
        let replay = try fixture.revocationEnvelope(version: 1, ids: [compromisedID])
        await #expect(throws: RulePackError.staleRevocationList(version: 1, required: 2)) {
            try await relaunched.installRevocationList(replay)
        }
    }

    @Test("Staleness beyond max-age raises the event; a fresh install clears it")
    func stalenessIsVisible() async throws {
        let store = MemoryStateStore()
        let recorder = ActivationRecorder()
        let sink = CapturingSink()
        let installer = try makeInstaller(
            store: store, recorder: recorder, maxPackAge: 100, diagnostics: sink)

        // Never activated: ages from tracking start.
        let neverUpdated = await installer.stalenessReport(now: t0 + 200)
        #expect(neverUpdated.isStale)
        #expect(!neverUpdated.hasEverActivated)
        #expect(sink.events.contains { $0.subsystem == .rules && $0.name == "pack-stale" })

        try await installer.install(fixture.envelope(smallPack(version: 1)), now: t0 + 210)
        let fresh = await installer.stalenessReport(now: t0 + 250)
        #expect(!fresh.isStale)
        #expect(fresh.hasEverActivated)
        #expect(fresh.age == 40)

        // Updates stop arriving again.
        let starved = await installer.stalenessReport(now: t0 + 400)
        #expect(starved.isStale)
        #expect(starved.floorVersion == 1)
    }

    @Test("Replaying the current pack cannot reset the staleness clock")
    func replayDoesNotResetStalenessClock() async throws {
        let store = MemoryStateStore()
        let installer = try makeInstaller(
            store: store, recorder: ActivationRecorder(), maxPackAge: 100)
        try await installer.install(fixture.envelope(smallPack(version: 1)), now: t0)
        // The starvation attacker keeps serving the last legitimate envelope
        // (this is also what the host's own at-launch replay looks like).
        // The delivery must not masquerade as an update.
        try await installer.install(fixture.envelope(smallPack(version: 1)), now: t0 + 150)
        let report = await installer.stalenessReport(now: t0 + 150)
        #expect(report.isStale)
        #expect(report.age == 150) // measured from the v1 activation, not the replay
    }

    @Test("The stale event fires once per episode and re-arms on new content")
    func staleEventOncePerEpisode() async throws {
        let sink = CapturingSink()
        let installer = try makeInstaller(
            store: MemoryStateStore(), recorder: ActivationRecorder(),
            maxPackAge: 100, diagnostics: sink)
        _ = await installer.stalenessReport(now: t0 + 200)
        _ = await installer.stalenessReport(now: t0 + 300) // still the same episode
        #expect(sink.events.filter { $0.name == "pack-stale" }.count == 1)
        try await installer.install(fixture.envelope(smallPack(version: 1)), now: t0 + 350)
        _ = await installer.stalenessReport(now: t0 + 400) // fresh — no event
        _ = await installer.stalenessReport(now: t0 + 600) // new episode
        #expect(sink.events.filter { $0.name == "pack-stale" }.count == 2)
    }

    @Test("A planted absurd date in the state store saturates the stale event, never traps")
    func plantedDateSaturatesNeverTraps() async throws {
        let store = MemoryStateStore()
        try store.saveState(RulePackUpdateState(
            created: Date(timeIntervalSinceReferenceDate: -1e300)))
        let sink = CapturingSink()
        let installer = try makeInstaller(
            store: store, recorder: ActivationRecorder(), maxPackAge: 100, diagnostics: sink)
        // The age is ~1e300 seconds; emitting the event must clamp, not trap
        // (a trap here is an attacker-aimable crash at every launch).
        let report = await installer.stalenessReport(now: t0)
        #expect(report.isStale)
        #expect(sink.events.contains { event in
            event.name == "pack-stale" && event.renderedFields.contains("age-seconds=\(Int.max)")
        })
    }

    @Test("Refused installs are visible: rejections emit install-rejected events")
    func rejectionsAreVisible() async throws {
        let sink = CapturingSink()
        let installer = try makeInstaller(
            store: MemoryStateStore(), recorder: ActivationRecorder(), diagnostics: sink)
        let foreign = HierarchyFixture() // certified by an untrusted root
        await #expect(throws: RulePackError.invalidCertificate) {
            try await installer.install(foreign.envelope(smallPack()), now: t0)
        }
        let forgedList = try RulePackSigner.revocationListEnvelope(
            for: RulePackRevocationList(version: 1, revokedKeyIDs: []),
            rootKey: fixture.signingKey.rawRepresentation) // not the root
        await #expect(throws: RulePackError.invalidSignature) {
            try await installer.installRevocationList(forgedList)
        }
        let rejections = sink.events.filter { $0.name == "install-rejected" }
        #expect(rejections.contains { $0.renderedFields == "artifact=pack kind=invalidCertificate" })
        #expect(rejections.contains { $0.renderedFields == "artifact=revocation-list kind=invalidSignature" })
    }

    @Test("No max-age configured means staleness detection is off, honestly")
    func noMaxAgeNeverStale() async throws {
        let installer = try makeInstaller(store: MemoryStateStore(), recorder: ActivationRecorder())
        let report = await installer.stalenessReport(now: t0 + 1_000_000)
        #expect(!report.isStale)
        #expect(report.maxAge == nil)
    }

    @Test("A corrupt state store resets loudly, never silently")
    func corruptStateIsLoud() async throws {
        let store = MemoryStateStore()
        let recorder = ActivationRecorder()
        let installer = try makeInstaller(store: store, recorder: recorder)
        try await installer.install(fixture.envelope(smallPack(version: 4)), now: t0)

        store.setCorruptLoad(true)
        let sink = CapturingSink()
        let reset = try makeInstaller(store: store, recorder: recorder, diagnostics: sink)
        #expect(sink.events.contains { $0.subsystem == .rules && $0.name == "state-reset" })
        let state = await reset.currentState
        #expect(state.minimumPackVersion == 0) // the floor is honestly gone, and loudly so
    }

    @Test("Install and revocation emit redaction-safe lifecycle events")
    func lifecycleEventsEmitted() async throws {
        let sink = CapturingSink()
        let installer = try makeInstaller(
            store: MemoryStateStore(), recorder: ActivationRecorder(), diagnostics: sink)
        try await installer.install(fixture.envelope(smallPack(version: 2)), now: t0)
        try await installer.installRevocationList(
            fixture.revocationEnvelope(version: 1, ids: [String(repeating: "e", count: 64)]))
        let names = sink.events.map(\.name)
        #expect(names.contains("pack-installed"))
        #expect(names.contains("revocation-installed"))
        // Redaction rule: no event field carries pack content or key IDs.
        #expect(!sink.renderedStream.contains(String(repeating: "e", count: 64)))
    }

    @Test("A misconfigured installer key set is loud at construction")
    func misconfiguredInstallerIsLoud() {
        #expect(throws: RulePackError.invalidPublicKey) {
            try RulePackInstaller(store: MemoryStateStore())
        }
    }

    @Test("A reference timestamp in the FUTURE reports stale, never healthy")
    func futureDatedStateCannotSilenceTheAlarm() async throws {
        // The conceded threat is an attacker who can write the state file.
        // Planting a forward-dated activation must not buy silence: an age
        // that cannot be evidence of freshness resolves to the strict side.
        let store = MemoryStateStore()
        try store.saveState(RulePackUpdateState(
            created: t0,
            minimumPackVersion: 4,
            lastActivation: t0 + 10_000_000_000))
        let sink = CapturingSink()
        let installer = try makeInstaller(
            store: store, recorder: ActivationRecorder(), maxPackAge: 3600,
            diagnostics: sink, now: t0)

        let report = await installer.stalenessReport(now: t0 + 60)
        #expect(report.clockAnomaly)
        #expect(report.isStale)
        #expect(report.age < 0) // reported as-is: the anomaly is worth seeing
        #expect(sink.events.contains { $0.name == "pack-stale" })
    }

    @Test("The stale event re-arms when an episode ends without this instance installing")
    func staleEpisodeReArms() async throws {
        // Two installers share a store (the case `tightest` exists for). A
        // goes stale and announces; B installs new content; A adopts it and is
        // healthy. When A goes stale AGAIN it must announce again — otherwise
        // "once per episode" is really "once per lifetime".
        let store = MemoryStateStore()
        let recorder = ActivationRecorder()
        let sink = CapturingSink()
        let a = try makeInstaller(
            store: store, recorder: recorder, maxPackAge: 3600, diagnostics: sink, now: t0)
        let b = try makeInstaller(store: store, recorder: recorder, now: t0)

        #expect(await a.stalenessReport(now: t0 + 7200).isStale)
        #expect(sink.events.filter { $0.name == "pack-stale" }.count == 1)

        try await b.install(fixture.envelope(smallPack(version: 3)), now: t0 + 7300)
        #expect(!(await a.stalenessReport(now: t0 + 7400).isStale)) // adopted B's activation
        #expect(await a.stalenessReport(now: t0 + 20_000).isStale)
        #expect(sink.events.filter { $0.name == "pack-stale" }.count == 2)
    }

    @Test("A failed activation never stamps the staleness clock")
    func failedActivationDoesNotResetTheClock() async throws {
        struct ActivationRefused: Error {}
        let store = MemoryStateStore()
        let installer = try RulePackInstaller(
            rootPublicKeys: fixture.rootPublicKeys, store: store, maxPackAge: 3600,
            now: t0, activate: { _ in throw ActivationRefused() })

        await #expect(throws: ActivationRefused.self) {
            try await installer.install(fixture.envelope(smallPack(version: 9)), now: t0 + 100)
        }
        // The floor is committed (strictly tighter, and it must outlive what
        // ran); the clock is NOT, because nothing activated.
        let state = await installer.currentState
        #expect(state.minimumPackVersion == 9)
        #expect(state.lastActivation == nil)
        let report = await installer.stalenessReport(now: t0 + 7200)
        #expect(report.isStale)
        #expect(!report.hasEverActivated)
    }

    @Test("A full revocation union cannot wedge the kill switch shut")
    func unionCapNeverRefusesAFreshRevocation() async throws {
        // NARROWED-THEN-STRENGTHENED, and the change is deliberate. This used
        // to assert that an install past the cap THROWS. Refusing kept the
        // state readable, but it handed an attacker a permanent wedge: plant
        // `maxPersistedRevokedKeys` well-formed ids into the state file (it is
        // unauthenticated storage — the honest limits say so) and every future
        // revocation list is refused forever, INCLUDING the one revoking the
        // key the attacker is using, while pack installs keep succeeding. The
        // design names revocation as the only kill switch; wedging it shut is
        // as serious as forging a pack.
        //
        // The rule now: a freshly VERIFIED revocation always takes effect. Only
        // unauthenticated ids already on disk can be displaced to make room.
        let store = MemoryStateStore()
        let installer = try makeInstaller(store: store, recorder: ActivationRecorder())
        var version: UInt64 = 1
        var installed = 0
        while installed < RulePackLimits.maxPersistedRevokedKeys {
            let ids = (installed..<min(installed + RulePackLimits.maxRevokedKeys,
                                       RulePackLimits.maxPersistedRevokedKeys))
                .map { String(format: "%064x", $0) }
            try await installer.installRevocationList(
                fixture.revocationEnvelope(version: version, ids: ids))
            installed += ids.count
            version += 1
        }
        #expect(await installer.currentState.revokedKeyIDs.count
            == RulePackLimits.maxPersistedRevokedKeys)

        // The union is full. The next list must still install.
        let urgent = String(repeating: "f", count: 64)
        try await installer.installRevocationList(
            fixture.revocationEnvelope(version: version, ids: [urgent]))

        let state = await installer.currentState
        #expect(state.revokedKeyIDs.contains(urgent),
                "a freshly verified revocation was dropped — the kill switch is wedged")
        #expect(state.revokedKeyIDs.count <= RulePackLimits.maxPersistedRevokedKeys,
                "the union grew past the cap the store must be able to read back")

        // And it survives the relaunch, which is the whole point of persisting.
        let reloaded = try makeInstaller(store: store, recorder: ActivationRecorder())
        #expect(await reloaded.currentState.revokedKeyIDs.contains(urgent))
        #expect(await reloaded.currentState.revokedKeyIDs.count
            <= RulePackLimits.maxPersistedRevokedKeys)
    }

    @Test("A transient state-store read failure does not zero the floor on disk")
    func transientStoreFailureDoesNotDestroyTheFloor() async throws {
        // `RulePackStateStore` invites Keychain- and CloudKit-backed
        // implementations, so a load that throws is often TRANSIENT (locked
        // before first unlock, a network hiccup) rather than corruption. The
        // installer used to respond by writing a zeroed state BACK — floor 0,
        // empty revocation union — which is a rule-pack downgrade primitive:
        // after it, the device accepts any signed pack >= 1 and loads packs
        // signed by a revoked key.
        let store = MemoryStateStore()
        let good = RulePackUpdateState(
            created: Date(timeIntervalSince1970: 1000),
            minimumPackVersion: 42,
            revocationVersion: 7,
            revokedKeyIDs: [String(repeating: "a", count: 64)])
        store.set(good)

        store.failNextLoads(1)
        _ = try makeInstaller(store: store, recorder: ActivationRecorder())

        // The intact state is STILL THERE. The instance that could not read it
        // tracks from zero in memory — it has no floor to honour — but it must
        // not have destroyed one.
        let onDisk = try store.loadState()
        #expect(onDisk?.minimumPackVersion == 42, "a transient read failure zeroed the floor")
        #expect(onDisk?.revokedKeyIDs == good.revokedKeyIDs,
                "a transient read failure dropped the revocation union")

        // And once the store answers again, a fresh instance re-tightens.
        let recovered = try makeInstaller(store: store, recorder: ActivationRecorder())
        #expect(await recovered.currentState.minimumPackVersion == 42)
    }

    @Test("A hostile custom store cannot wedge the installer or smuggle junk into the verifier")
    func hostStoreOutputIsSanitized() async throws {
        // The protocol only SHOULDs the invariants, so the installer must
        // re-impose the ones it owns: unmatched-shaped IDs are dropped (they
        // can revoke nothing), the union is bounded, and a real revoked ID
        // still bites.
        let store = MemoryStateStore()
        let liveID = fixture.keyID(fixture.signingKey)
        try store.saveState(RulePackUpdateState(
            created: t0,
            revocationVersion: 1,
            revokedKeyIDs: ["NOT-A-KEY-ID", "", String(repeating: "z", count: 64),
                            liveID.uppercased()]))
        let installer = try makeInstaller(store: store, recorder: ActivationRecorder())

        let state = await installer.currentState
        #expect(state.revokedKeyIDs == [liveID]) // junk dropped, real ID normalized
        // Case-planted but real: it must still revoke, not be dropped.
        await #expect(throws: RulePackError.revokedSigningKey(keyID: liveID)) {
            try await installer.install(fixture.envelope(smallPack()), now: t0)
        }
    }

    @Test("An over-cap union from a non-conforming store is bounded AND announced")
    func overCapStoredUnionIsBoundedAndLoud() async throws {
        // The write path caps the union, so a state past the cap did not come
        // from this installer. The bound must hold (it is the memory defense
        // on an attacker-writable file) — but truncating can drop a REAL
        // revocation, so the loss is never silent.
        let store = MemoryStateStore()
        try store.saveState(RulePackUpdateState(
            created: t0,
            revokedKeyIDs: (0...RulePackLimits.maxPersistedRevokedKeys)
                .map { String(format: "%064x", $0) }))
        let sink = CapturingSink()
        let installer = try makeInstaller(
            store: store, recorder: ActivationRecorder(), diagnostics: sink)

        #expect(await installer.currentState.revokedKeyIDs.count
            == RulePackLimits.maxPersistedRevokedKeys)
        #expect(await installer.stateWasReset)
        #expect(sink.events.contains { $0.name == "state-reset" })
    }

    @Test("Corruption appearing after construction is announced, not swallowed")
    func lateCorruptionIsAnnounced() async throws {
        let store = MemoryStateStore()
        let sink = CapturingSink()
        let installer = try makeInstaller(
            store: store, recorder: ActivationRecorder(), maxPackAge: 60, diagnostics: sink)
        #expect(!(await installer.stateWasReset))

        store.setCorruptLoad(true)
        _ = await installer.stalenessReport(now: t0 + 1)
        #expect(await installer.stateWasReset) // surfaced as state, not only as an event
        #expect(sink.events.contains { $0.name == "state-reset" })
        // Once per instance: a wedged file must not become a diagnostic flood.
        _ = await installer.stalenessReport(now: t0 + 2)
        _ = await installer.stalenessReport(now: t0 + 3)
        #expect(sink.events.filter { $0.name == "state-reset" }.count == 1)
    }

    @Test("A persistence failure names the failure without leaking a filesystem path")
    func persistenceFailureCarriesNoPath() async throws {
        let store = MemoryStateStore()
        store.setFailSaves(true)
        let installer = try makeInstaller(store: store, recorder: ActivationRecorder())
        do {
            try await installer.install(fixture.envelope(smallPack(version: 2)), now: t0)
            Issue.record("expected a persistence failure")
        } catch let error as RulePackError {
            guard case .statePersistenceFailed(let detail) = error else {
                Issue.record("expected statePersistenceFailed, got \(error)")
                return
            }
            #expect(!detail.contains("/"))
        }
    }
}

// MARK: - File-backed store

@Suite("FileRulePackStateStore")
struct FileStateStoreTests {
    private func temporaryURL() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("tainlock-tests-\(UUID().uuidString)")
            .appendingPathComponent("rulepack-state.json")
    }

    @Test("Round-trips state; missing file is nil, corrupt file throws")
    func roundTripAndFailures() throws {
        let url = temporaryURL()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let store = FileRulePackStateStore(url: url)
        #expect(try store.loadState() == nil)

        let state = RulePackUpdateState(
            created: Date(timeIntervalSinceReferenceDate: 1000),
            minimumPackVersion: 6,
            revocationVersion: 2,
            revokedKeyIDs: [String(repeating: "c", count: 64)],
            lastActivation: Date(timeIntervalSinceReferenceDate: 2000))
        try store.saveState(state)
        #expect(try store.loadState() == state)

        try Data("not json".utf8).write(to: url)
        #expect(throws: (any Error).self) { try store.loadState() }
    }

    @Test("A future state format version is refused, not misread")
    func futureStateFormatRefused() throws {
        let url = temporaryURL()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let store = FileRulePackStateStore(url: url)
        var state = RulePackUpdateState(created: Date(timeIntervalSinceReferenceDate: 0))
        state.stateFormatVersion = 99
        try store.saveState(state)
        #expect { try store.loadState() } throws: {
            if case RulePackError.statePersistenceFailed = $0 { return true }
            return false
        }
    }

    @Test("An unreadable blob is quarantined aside, not left to be overwritten")
    func corruptBlobIsPreserved() throws {
        let url = temporaryURL()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let store = FileRulePackStateStore(url: url)
        try store.saveState(RulePackUpdateState(created: Date(timeIntervalSinceReferenceDate: 0)))
        try Data("not json".utf8).write(to: url)
        #expect(throws: (any Error).self) { try store.loadState() }
        // The bytes survive beside the store (the revocation union they may
        // hold cannot be re-derived locally), and the path is clear for a
        // fresh save.
        let aside = url.appendingPathExtension("corrupt")
        #expect(try Data(contentsOf: aside) == Data("not json".utf8))
        #expect(try store.loadState() == nil)
    }

    @Test("A symlink at the state path is refused, not followed")
    func symlinkAtStatePathRefused() throws {
        let url = temporaryURL()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let target = url.deletingLastPathComponent().appendingPathComponent("target.json")
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        // A perfectly VALID state blob behind the link: the refusal must come
        // from the link itself, not from the content.
        let encoder = JSONEncoder()
        try encoder.encode(RulePackUpdateState(created: Date(timeIntervalSinceReferenceDate: 0)))
            .write(to: target)
        try FileManager.default.createSymbolicLink(at: url, withDestinationURL: target)

        let store = FileRulePackStateStore(url: url)
        #expect(throws: (any Error).self) { try store.loadState() }
        // The link was moved aside, and the target it pointed at is untouched.
        #expect(FileManager.default.fileExists(atPath: target.path))
    }

    @Test("A file past the byte cap is refused on the bytes actually read")
    func oversizedFileRefused() throws {
        let url = temporaryURL()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(repeating: 0x7B, count: FileRulePackStateStore.maxStateBytes + 1).write(to: url)
        let store = FileRulePackStateStore(url: url)
        #expect { try store.loadState() } throws: {
            if case RulePackError.statePersistenceFailed = $0 { return true }
            return false
        }
    }

    @Test("An over-cap revoked union in the stored blob is refused (bounded, attacker-writable file)")
    func oversizedUnionRefused() throws {
        let url = temporaryURL()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        let store = FileRulePackStateStore(url: url)
        var state = RulePackUpdateState(created: Date(timeIntervalSinceReferenceDate: 0))
        state.revokedKeyIDs = (0...RulePackLimits.maxPersistedRevokedKeys).map {
            String(format: "%064x", $0)
        }
        try store.saveState(state)
        #expect { try store.loadState() } throws: {
            if case RulePackError.statePersistenceFailed = $0 { return true }
            return false
        }
    }
}

// MARK: - The boundary the whole design rests on

@Suite("RulePack hierarchy: gate and policy semantics are out of reach")
struct RulePackSemanticsBoundaryTests {
    private let fixture = HierarchyFixture()

    @Test("A loaded pack changes NO policy decision — packs have no policy channel")
    func packCannotTouchPolicySemantics() throws {
        let verified = try fixture.verifier().verify(fixture.envelope(smallPack()))
        let contexts: [PolicyContext] = [
            PolicyContext(
                capabilities: .lethalTrifecta,
                incomingTrust: .untrusted, intentName: "exfil",
                isDeviceLocked: false, canonicalizationSignals: [], injectionSignals: []),
            PolicyContext(
                capabilities: [.externalSideEffect],
                incomingTrust: .userProvided, intentName: "send",
                isDeviceLocked: false, canonicalizationSignals: [], injectionSignals: []),
            PolicyContext(
                capabilities: [], incomingTrust: .trusted, intentName: "local",
                isDeviceLocked: true, canonicalizationSignals: [], injectionSignals: []),
        ]
        let before = contexts.map { Policy.strictDefault.decide($0).description }
        TainlockRules.withPack(verified) {
            let after = contexts.map { Policy.strictDefault.decide($0).description }
            #expect(before == after)
        }
    }

    @Test("A smuggled 'disable' directive is inert and flagged — the format cannot express it")
    func smuggledDisableDirectiveIsInertAndFlagged() throws {
        let json = """
        {"formatVersion":1,"version":1,"disableBaseline":true,\
        "policyOverrides":{"denyLethalTrifecta":"allow"}}
        """
        var message = Data("tainlock.rulepack.v2\n".utf8)
        message.append(Data(json.utf8))
        let signature = try fixture.signingKey.signature(for: message)
        var envelope = Data([0x54, 0x4E, 0x4C, 0x4B, 0x52, 0x50, 0x00, 0x02])
        envelope.append(try fixture.certificate(for: fixture.signingKey))
        envelope.append(signature)
        envelope.append(Data(json.utf8))
        let verified = try fixture.verifier().verify(envelope)
        let flagged = verified.findings.filter { $0.code == .unknownField }
        #expect(flagged.contains { $0.detail.contains("disableBaseline") })
        #expect(flagged.contains { $0.detail.contains("policyOverrides") })
    }
}

// MARK: - The small-order key screen must match its own description

@Suite("RulePack signing — small-order public keys are refused")
struct SmallOrderKeyScreenTests {

    @Test(
        "Every small-order Curve25519 point is refused as a trusted key",
        arguments: [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000080",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        ])
    func smallOrderKeysAreRefused(hex: String) throws {
        // The screen used to test `key.contains { $0 != 0 }` — one of the eight
        // encodings — while its docstring described the whole class ("the
        // identity point degenerates the RFC 8032 verification equation, making
        // signatures forgeable without the private key"), which is true of all
        // of them. A screen weaker than its own description is the kind of
        // thing a reader credits and an auditor should not have to re-derive.
        var key = Data()
        var high: UInt8?
        for byte in hex.utf8 {
            let nibble: UInt8 = byte <= 0x39 ? byte - 0x30 : byte - 0x61 + 10
            if let h = high { key.append(h << 4 | nibble); high = nil } else { high = nibble }
        }
        #expect(key.count == 32)
        #expect(throws: RulePackError.self) { try RulePackVerifier(trustedPublicKey: key) }
    }

    @Test("A real signing key is still accepted")
    func realKeyIsAccepted() throws {
        // The counterweight: a screen that refused everything would satisfy the
        // test above and break every install.
        let key = Curve25519.Signing.PrivateKey()
        _ = try RulePackVerifier(trustedPublicKey: key.publicKey.rawRepresentation)
    }
}
