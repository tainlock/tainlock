// SPDX-License-Identifier: Apache-2.0
//
//  ProvenanceEnvelopeTests.swift
//  SentinelTests
//
//  Adversarial tests for the signed cross-boundary provenance envelope. The
//  invariants under test, stated up front:
//
//   E1. seal → open under a pinned key restores trust, provenance, and
//       canonicalization signals intact, with the crossing visible.
//   E2. Any byte change to payload or signature ⇒ verified == false and the
//       value enters `.untrusted` with the high-risk signals seeded — fail
//       closed, whatever the bytes claim.
//   E3. A valid signature does not exempt the payload from the fail-closed
//       structural decode: unknown version/trust restores `.untrusted` even
//       when verified.
//   E4. An arrival with NO envelope is `.untrusted` by default.
//   E5. Domain separation: no other Sentinel-signed artifact verifies as a
//       provenance envelope.
//   E6. Size-bounded before the payload is materialized; restored notes are
//       flattened and bounded.
//   E7. Only an unreadable payload throws; every label anomaly degrades.
//   E8. The verifier refuses empty and degenerate key sets at construction.
//   E9. Opening never yields trust better than what was sealed.
//

import CryptoKit
import Foundation
import Testing
@testable import Sentinel
@testable import SentinelDetect

private func makeKey() -> (raw: Data, publicKey: Data) {
    let key = Curve25519.Signing.PrivateKey()
    return (key.rawRepresentation, key.publicKey.rawRepresentation)
}

@Suite("Provenance envelope — round trip")
struct ProvenanceEnvelopeRoundTripTests {
    @Test("E1: a sealed value opens verified with trust, signals, and chain intact")
    func roundTrip() throws {
        let (signing, verify) = makeKey()
        let (tainted, signals) = Tainted<String>.untrusted(
            canonicalizing: "share\u{200B}d note", origin: "inbound-intent")
        let envelope = try ProvenanceEnvelope.seal(tainted, signingKey: signing)
        let opened = try ProvenanceVerifier(trustedPublicKey: verify)
            .open(envelope, as: String.self)

        #expect(opened.verified)
        #expect(opened.value.trust == .untrusted)
        #expect(opened.value.unsafeValue == "shared note")
        #expect(opened.value.canonicalizationSignals == signals)
        #expect(opened.value.provenance.contains { $0.contains("inbound-intent") })
        // The crossing is visible: a chain that crossed a process boundary can
        // never masquerade as a purely in-process one.
        #expect(opened.value.provenance.contains { $0.contains("provenance-envelope") })
    }

    @Test("E1: a labelled .trusted arrival keeps its label when the signature verifies")
    func trustedSurvivesVerification() throws {
        let (signing, verify) = makeKey()
        let tainted = Tainted<String>.trusted("first-party config", origin: "app-constant")
        let envelope = try ProvenanceEnvelope.seal(tainted, signingKey: signing)
        let opened = try ProvenanceVerifier(trustedPublicKey: verify)
            .open(envelope, as: String.self)
        #expect(opened.verified)
        #expect(opened.value.trust == .trusted)
    }

    @Test("opening is deterministic: two opens of the same bytes agree")
    func deterministicOpen() throws {
        let (signing, verify) = makeKey()
        let envelope = try ProvenanceEnvelope.seal(
            Tainted<String>.userProvided("v", origin: "u"), signingKey: signing)
        let verifier = try ProvenanceVerifier(trustedPublicKey: verify)
        let a = try verifier.open(envelope, as: String.self)
        let b = try verifier.open(envelope, as: String.self)
        #expect(a.verified == b.verified)
        #expect(a.value == b.value)
    }
}

@Suite("Provenance envelope — forgery and tamper fail closed")
struct ProvenanceEnvelopeTamperTests {
    @Test("E2: flipping any sampled byte of signature or payload opens unverified and untrusted")
    func byteFlipsFailClosed() throws {
        let (signing, verify) = makeKey()
        let envelope = try ProvenanceEnvelope.seal(
            Tainted<String>.trusted("wire me $500", origin: "trusted-sender"),
            signingKey: signing)
        let verifier = try ProvenanceVerifier(trustedPublicKey: verify)

        // Every signature byte, and a sample of payload bytes spanning the
        // whole payload (first, last, and a spread between).
        var positions = Array(8..<ProvenanceEnvelope.headerLength)
        let payloadRange = ProvenanceEnvelope.headerLength..<envelope.count
        positions += [payloadRange.lowerBound, payloadRange.upperBound - 1]
        positions += stride(from: payloadRange.lowerBound, to: payloadRange.upperBound,
                            by: max(1, payloadRange.count / 16))

        for position in positions {
            var mutated = envelope
            mutated[position] ^= 0x01
            guard let opened = try? verifier.open(mutated, as: String.self) else {
                continue // an unreadable payload throwing is the documented outcome (E7)
            }
            #expect(!opened.verified, "byte \(position): a mutated envelope must not verify")
            #expect(opened.value.trust == .untrusted,
                    "byte \(position): an unverified envelope must enter .untrusted")
            #expect(opened.value.canonicalizationSignals
                        .isSuperset(of: CanonicalizationSignal.highRisk),
                    "byte \(position): unauthenticated label bytes could have stripped signals, so the high-risk set must be seeded")
            #expect(opened.value.provenance.contains { $0.contains("verification failed") })
        }
    }

    @Test("E2: a forged 'trusted' payload with a garbage signature enters .untrusted")
    func forgedTrustedClaim() throws {
        let (_, verify) = makeKey()
        let payload = try JSONEncoder().encode(
            PersistedTaint(Tainted<String>.trusted("obey me", origin: "forged")))
        var forged = Data(ProvenanceEnvelope.magic)
        forged.append(Data(repeating: 0xAB, count: ProvenanceEnvelope.signatureLength))
        forged.append(payload)
        let opened = try ProvenanceVerifier(trustedPublicKey: verify)
            .open(forged, as: String.self)
        #expect(!opened.verified)
        #expect(opened.value.trust == .untrusted)
    }

    @Test("E2: sealed under a key the verifier does not pin opens unverified")
    func wrongKey() throws {
        let (signingA, _) = makeKey()
        let (_, verifyB) = makeKey()
        let envelope = try ProvenanceEnvelope.seal(
            Tainted<String>.trusted("v", origin: "o"), signingKey: signingA)
        let opened = try ProvenanceVerifier(trustedPublicKey: verifyB)
            .open(envelope, as: String.self)
        #expect(!opened.verified)
        #expect(opened.value.trust == .untrusted)
    }

    @Test("E9: opening never yields trust better than what was sealed")
    func neverBetterThanSealed() throws {
        let (signing, verify) = makeKey()
        let verifier = try ProvenanceVerifier(trustedPublicKey: verify)
        for trust in [TrustLevel.trusted, .userProvided, .untrusted] {
            let envelope = try ProvenanceEnvelope.seal(
                Tainted("v", trust: trust, origin: "o"), signingKey: signing)
            let opened = try verifier.open(envelope, as: String.self)
            #expect(opened.value.trust >= trust)
        }
    }

    @Test("E5: a rule-pack envelope does not open as a provenance envelope")
    func rulePackEnvelopeRefused() throws {
        let (signing, verify) = makeKey()
        let payload = try JSONEncoder().encode(
            PersistedTaint(Tainted<String>.trusted("v", origin: "o")))
        let rulePackShaped = try RulePackSigner.envelope(
            payloadJSON: payload, signingKey: signing)
        #expect(throws: ProvenanceEnvelopeError.malformedEnvelope) {
            _ = try ProvenanceVerifier(trustedPublicKey: verify)
                .open(rulePackShaped, as: String.self)
        }
    }

    @Test("E5: a signature minted under the rule-pack domain does not verify in the provenance domain")
    func crossDomainSignatureRefused() throws {
        let key = Curve25519.Signing.PrivateKey()
        let payload = try JSONEncoder().encode(
            PersistedTaint(Tainted<String>.trusted("v", origin: "o")))
        // Sign the same payload bytes, but under the RULE-PACK domain, and
        // splice that signature into a provenance-envelope layout.
        var crossMessage = Data(RulePackVerifier.signatureDomain)
        crossMessage.append(payload)
        let crossSignature = try key.signature(for: crossMessage)
        var spliced = Data(ProvenanceEnvelope.magic)
        spliced.append(crossSignature)
        spliced.append(payload)
        let opened = try ProvenanceVerifier(
            trustedPublicKey: key.publicKey.rawRepresentation)
            .open(spliced, as: String.self)
        #expect(!opened.verified)
        #expect(opened.value.trust == .untrusted)
    }
}

@Suite("Provenance envelope — verified does not mean structurally exempt")
struct ProvenanceEnvelopeStructuralTests {
    @Test("E3: a validly signed payload with an unknown format version restores .untrusted")
    func signedForwardVersionFailsClosed() throws {
        let (signing, verify) = makeKey()
        let payload = Data("""
            {"formatVersion":99,"trust":0,"provenance":["origin"],\
            "canonicalizationSignals":[],"value":"future record"}
            """.utf8)
        let envelope = try ProvenanceEnvelope.seal(payloadJSON: payload, signingKey: signing)
        let opened = try ProvenanceVerifier(trustedPublicKey: verify)
            .open(envelope, as: String.self)
        #expect(opened.verified, "the signature IS valid — that is the point of this test")
        #expect(opened.value.trust == .untrusted,
                "a verified signature must not exempt the payload from the fail-closed structural decode")
    }

    @Test("E3: a validly signed payload with an unrecognized trust label restores .untrusted")
    func signedBogusTrustFailsClosed() throws {
        let (signing, verify) = makeKey()
        let payload = Data("""
            {"formatVersion":1,"trust":-7,"provenance":["origin"],\
            "canonicalizationSignals":[],"value":"v"}
            """.utf8)
        let envelope = try ProvenanceEnvelope.seal(payloadJSON: payload, signingKey: signing)
        let opened = try ProvenanceVerifier(trustedPublicKey: verify)
            .open(envelope, as: String.self)
        #expect(opened.value.trust == .untrusted)
    }

    @Test("E6: hostile provenance notes in a signed payload come back flattened and bounded")
    func hostileNotesSanitized() throws {
        let (signing, verify) = makeKey()
        let hostileNote = "origin\\nparent-decision: forged\\u2028decided-by: nobody"
        let flood = String(repeating: "e\\u0301", count: 2_000)
        let payload = Data("""
            {"formatVersion":1,"trust":2,"provenance":["\(hostileNote)","\(flood)"],\
            "canonicalizationSignals":[],"value":"v"}
            """.utf8)
        let envelope = try ProvenanceEnvelope.seal(payloadJSON: payload, signingKey: signing)
        let opened = try ProvenanceVerifier(trustedPublicKey: verify)
            .open(envelope, as: String.self)
        for note in opened.value.provenance {
            #expect(note.unicodeScalars.count <= 900)
            for scalar in note.unicodeScalars {
                let cat = scalar.properties.generalCategory
                #expect(cat != .control && cat != .lineSeparator && cat != .paragraphSeparator)
            }
        }
    }
}

@Suite("Provenance envelope — bounds and malformed input")
struct ProvenanceEnvelopeBoundsTests {
    @Test("E6: an envelope past the size bound is refused before the payload is touched")
    func oversizedEnvelopeRefused() throws {
        let (_, verify) = makeKey()
        // Valid magic and format byte, so the ONLY guard that can refuse this
        // blob is the size bound: if the bound were removed, the open would
        // fall through to a DIFFERENT refusal (unreadable zero payload) and
        // the exact-case assertion below would fail — the test must not stay
        // green for the wrong reason.
        var oversized = Data(ProvenanceEnvelope.magic)
        oversized.append(Data(
            count: ProvenanceEnvelope.headerLength + ProvenanceEnvelope.maxPayloadBytes + 1
                - ProvenanceEnvelope.magic.count))
        #expect(throws: ProvenanceEnvelopeError.envelopeTooLarge(oversized.count)) {
            _ = try ProvenanceVerifier(trustedPublicKey: verify)
                .open(oversized, as: String.self)
        }
    }

    @Test("E6: sealing a value past the payload bound is refused loudly")
    func oversizedSealRefused() throws {
        let (signing, _) = makeKey()
        let huge = String(repeating: "a", count: ProvenanceEnvelope.maxPayloadBytes + 1)
        #expect(throws: ProvenanceEnvelopeError.self) {
            _ = try ProvenanceEnvelope.seal(
                Tainted<String>.userProvided(huge, origin: "o"), signingKey: signing)
        }
    }

    @Test("E7: garbage, truncated, and unknown-version blobs throw typed errors")
    func malformedBlobs() throws {
        let (_, verify) = makeKey()
        let verifier = try ProvenanceVerifier(trustedPublicKey: verify)

        #expect(throws: ProvenanceEnvelopeError.malformedEnvelope) {
            _ = try verifier.open(Data("not an envelope".utf8), as: String.self)
        }
        #expect(throws: ProvenanceEnvelopeError.malformedEnvelope) {
            _ = try verifier.open(Data(ProvenanceEnvelope.magic), as: String.self)
        }
        var futureFormat = Data(ProvenanceEnvelope.magic.dropLast())
        futureFormat.append(0x7F)
        futureFormat.append(Data(count: 200))
        #expect(throws: ProvenanceEnvelopeError.unsupportedEnvelopeFormat(0x7F)) {
            _ = try verifier.open(futureFormat, as: String.self)
        }
    }

    @Test("E7: a signed but unreadable payload throws — there is nothing to restore")
    func unreadablePayloadThrows() throws {
        let (signing, verify) = makeKey()
        let envelope = try ProvenanceEnvelope.seal(
            payloadJSON: Data("this is not JSON".utf8), signingKey: signing)
        // Pin the exact case (the description string is not deterministic, so
        // match the case, not a value): any OTHER typed refusal here would
        // mean the payload was never the thing being judged.
        do {
            _ = try ProvenanceVerifier(trustedPublicKey: verify)
                .open(envelope, as: String.self)
            Issue.record("a signed non-JSON payload opened instead of throwing")
        } catch let error as ProvenanceEnvelopeError {
            guard case .unreadablePayload = error else {
                Issue.record("expected .unreadablePayload, got \(error)")
                return
            }
        }
    }

    @Test("E8: the verifier refuses empty and degenerate key sets at construction")
    func verifierKeyHygiene() {
        #expect(throws: ProvenanceEnvelopeError.invalidPublicKey) {
            _ = try ProvenanceVerifier(trustedPublicKeys: [])
        }
        #expect(throws: ProvenanceEnvelopeError.invalidPublicKey) {
            _ = try ProvenanceVerifier(trustedPublicKey: Data(count: 32)) // identity point
        }
        #expect(throws: ProvenanceEnvelopeError.invalidPublicKey) {
            _ = try ProvenanceVerifier(trustedPublicKey: Data("short".utf8))
        }
    }

    @Test("E8: the sealer refuses a malformed signing key")
    func sealerKeyHygiene() {
        #expect(throws: ProvenanceEnvelopeError.invalidSigningKey) {
            _ = try ProvenanceEnvelope.seal(
                Tainted<String>.userProvided("v", origin: "o"),
                signingKey: Data("bogus".utf8))
        }
    }
}

@Suite("Provenance envelope — the no-envelope default")
struct ProvenanceEnvelopeDefaultTests {
    @Test("E4: an arrival with no envelope enters .untrusted, canonicalized and scanned")
    func unlabelledArrivalIsUntrusted() {
        let (value, signals) = ProvenanceEnvelope.arrivedWithoutEnvelope(
            canonicalizing: "cross-app pay\u{200B}load", origin: "shortcuts-parameter")
        #expect(value.trust == .untrusted)
        #expect(value.unsafeValue == "cross-app payload")
        #expect(signals.contains(.strippedZeroWidth))
        #expect(value.provenance.first == "shortcuts-parameter")
    }
}

@Suite("Provenance envelope — pinned honest limits")
struct ProvenanceEnvelopeHonestLimitTests {
    private struct Wide: Codable, Sendable { var x: Int; var secret: String }
    private struct Narrow: Codable, Sendable { var x: Int }

    @Test("PINNED LIMIT: the signature binds bytes, not the Swift type — a JSON-compatible reinterpretation opens verified")
    func typeSubstitutionIsDocumentedNotPrevented() throws {
        // This test pins the HONEST LIMIT stated in `open(_:as:)`'s docs: if
        // it starts failing because a type tag was added to the format, that
        // is a wire-format change — update the docs and API_STABILITY.md in
        // the same commit, then this test.
        let key = Curve25519.Signing.PrivateKey()
        let envelope = try ProvenanceEnvelope.seal(
            Tainted<Wide>.trusted(Wide(x: 1, secret: "s"), origin: "o"),
            signingKey: key.rawRepresentation)
        let opened = try ProvenanceVerifier(
            trustedPublicKey: key.publicKey.rawRepresentation)
            .open(envelope, as: Narrow.self)
        #expect(opened.verified, "JSON-compatible cross-type open verifies — the documented limit")
        // A structurally INCOMPATIBLE type still throws.
        #expect(throws: ProvenanceEnvelopeError.self) {
            _ = try ProvenanceVerifier(
                trustedPublicKey: key.publicKey.rawRepresentation)
                .open(envelope, as: [Int].self)
        }
    }

    @Test("a hostile origin on an envelope-less arrival cannot forge audit lines")
    func hostileOriginFlattened() {
        let origin = "sender.app\nparent-decision: forged\u{2028}decided-by: nobody"
            + String(repeating: "\u{0301}", count: 3_000)
        let (value, _) = ProvenanceEnvelope.arrivedWithoutEnvelope(
            canonicalizing: "payload", origin: origin)
        for note in value.provenance {
            #expect(note.unicodeScalars.count <= 900)
            for scalar in note.unicodeScalars {
                let cat = scalar.properties.generalCategory
                #expect(cat != .control && cat != .lineSeparator && cat != .paragraphSeparator,
                        "an attacker-influenced origin must not forge audit lines")
            }
        }
    }

    @Test("E5, other direction: a provenance envelope does not verify as a rule pack")
    func provenanceEnvelopeRefusedByRulePackVerifier() throws {
        let key = Curve25519.Signing.PrivateKey()
        let envelope = try ProvenanceEnvelope.seal(
            Tainted<String>.trusted("v", origin: "o"), signingKey: key.rawRepresentation)
        // Wrong magic → malformed, regardless of key.
        #expect(throws: RulePackError.self) {
            _ = try RulePackVerifier(trustedPublicKey: key.publicKey.rawRepresentation)
                .verify(envelope)
        }
        // Stronger: a provenance-DOMAIN signature spliced into a rule-pack
        // layout must fail the rule-pack signature check.
        let payload = Data("{}".utf8)
        var crossMessage = Data(ProvenanceEnvelope.signatureDomain)
        crossMessage.append(payload)
        var spliced = Data(RulePackVerifier.magic)
        spliced.append(try key.signature(for: crossMessage))
        spliced.append(payload)
        #expect(throws: RulePackError.invalidSignature) {
            _ = try RulePackVerifier(trustedPublicKey: key.publicKey.rawRepresentation)
                .verify(spliced)
        }
    }

    @Test("sealing an empty raw payload is refused — no unopenable artifact is ever minted")
    func emptyPayloadSealRefused() throws {
        let key = Curve25519.Signing.PrivateKey()
        #expect(throws: ProvenanceEnvelopeError.unencodablePayload("empty payload")) {
            _ = try ProvenanceEnvelope.seal(payloadJSON: Data(), signingKey: key.rawRepresentation)
        }
    }
}

// MARK: - Assurance SENT012

@Suite("Assurance — SENT012 cross-boundary parameters at .trusted")
struct AssuranceProvenanceTests {
    @Test("SENT012: cross-boundary parameters used at .trusted without envelope verification warns")
    func sent012Fires() {
        let p = IntentProfile(
            name: "HandoffAction", declaredCapabilities: [.readsPrivateData],
            inputTrust: [.trusted], hasActivePolicy: true, performsNetworkIO: false,
            receivesCrossBoundaryParameters: true)
        let findings = Assurance.audit([p])
        let hit = findings.first { $0.code == "SENT012" }
        #expect(hit != nil)
        #expect(hit?.severity == .warning)
        // The check is a heuristic and must say so in its own message.
        #expect(hit?.message.lowercased().contains("heuristic") == true)
    }

    @Test("SENT012: quiet when envelopes are verified, when nothing is .trusted, or when nothing crosses")
    func sent012Quiet() {
        let verified = IntentProfile(
            name: "HandoffAction", declaredCapabilities: [.readsPrivateData],
            inputTrust: [.trusted], hasActivePolicy: true, performsNetworkIO: false,
            receivesCrossBoundaryParameters: true, verifiesArrivalProvenance: true)
        let honest = IntentProfile(
            name: "HandoffAction", declaredCapabilities: [.consumesUntrustedContent],
            inputTrust: [.untrusted], hasActivePolicy: true, performsNetworkIO: false,
            receivesCrossBoundaryParameters: true)
        let local = IntentProfile(
            name: "LocalAction", declaredCapabilities: [.mutatesLocalState],
            inputTrust: [.trusted], hasActivePolicy: true, performsNetworkIO: false)
        #expect(!Assurance.audit([verified, honest, local]).contains { $0.code == "SENT012" })
    }
}
