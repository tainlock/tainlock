// SPDX-License-Identifier: Apache-2.0
//
//  ProvenanceEnvelopeTarget.swift
//  SentinelFuzz — internal fuzzing tooling (NOT a package product)
//

import CryptoKit
import Foundation
import Sentinel

/// Fuzzes `ProvenanceVerifier.open` — the one surface that parses bytes an
/// arbitrary OTHER process authored (a cross-app/cross-device provenance
/// envelope), including bytes whose signature does NOT verify.
///
/// **Oracles:**
///  1. *typed throw or value* — `open` either throws a
///     `ProvenanceEnvelopeError` or returns; never another error type, never
///     a crash.
///  2. *unverified never claims better than untrusted* — every returned value
///     with `verified == false` has trust exactly `.untrusted` and carries
///     the high-risk canonicalization signals (a forger could have stripped
///     them, so they are seeded).
///  3. *a changed byte never verifies* — an envelope minted by the fixed test
///     sealer and then mutated at one byte either throws or opens with
///     `verified == false` (Ed25519: a different message or signature does
///     not verify).
///  4. *an intact seal round-trips* — a freshly sealed envelope opens
///     `verified == true` with exactly the sealed trust level (the label
///     survives the crossing; this is the over-blocking counterweight, so the
///     target cannot pass vacuously by refusing everything).
///  5. *notes stay flattened and bounded* — restored provenance notes carry
///     no control/line/paragraph separators and respect the per-note scalar
///     bound (mirrors the persistence target's bound oracles; the constants
///     are internal to `Sentinel`, so drift here loosens, never invents, a
///     failure).
///
/// **HONEST LIMIT:** the envelope's unforgeability is Ed25519's (assumption
/// E2), not something a fuzzer can falsify; oracle 3 checks the fail-closed
/// wiring around the primitive, not the primitive.
struct ProvenanceEnvelopeTarget: FuzzTarget {
    let name = "provenance-envelope"
    let maxInputBytes = 64 << 10

    /// Mirrors `PersistedTaintFormat` (internal to `Sentinel`). Drift here
    /// loosens these oracles, never invents a failure.
    private static let maxNoteScalars = 900
    /// head + tail + truncation marker + decoder degradations + the open
    /// path's own crossing notes.
    private static let maxChainNotes = 32 + 31 + 1 + 4 + 2

    /// Fixed, deterministic test keypair — Ed25519 signing is deterministic
    /// (RFC 8032), so a seed fully reproduces every generated envelope.
    private static let signingKey = Data(repeating: 0x42, count: 32)
    private static var verifyingKey: Data {
        // Any 32 bytes are a valid clamped Curve25519 private key, so this
        // cannot fail for a fixed all-0x42 key; degrading to an empty key
        // would only make oracle 4 fail loudly, never silently pass.
        (try? Curve25519.Signing.PrivateKey(rawRepresentation: signingKey))?
            .publicKey.rawRepresentation ?? Data()
    }

    func generate(rng: inout FuzzRandom) -> FuzzInput {
        switch rng.weighted([4, 4, 2, 2, 2, 3]) {
        case 0:
            let (envelope, trust) = sealedEnvelope(rng: &rng)
            return FuzzInput(parts: [[UInt8](envelope)],
                             generator: "provenance-envelope/valid-t\(trust.rawValue)")
        case 1:
            let (envelope, _) = sealedEnvelope(rng: &rng)
            var bytes = [UInt8](envelope)
            let position = rng.int(0, bytes.count - 1)
            bytes[position] ^= UInt8(rng.int(1, 255))
            return FuzzInput(parts: [bytes], generator: "provenance-envelope/mutated")
        case 2:
            // Correct magic, random tail: exercises slicing + verification
            // + payload decode on garbage.
            var bytes: [UInt8] = [0x53, 0x4E, 0x54, 0x4C, 0x50, 0x56, 0x00, 0x01]
            bytes += rng.bytes(rng.int(0, 4096))
            return FuzzInput(parts: [bytes], generator: "provenance-envelope/magicGarbage")
        case 3:
            // A forged label: well-formed PersistedTaint JSON claiming
            // .trusted, garbage signature.
            let payload = """
                {"formatVersion":1,"trust":0,\
                "provenance":["forged origin","persisted: provenance-envelope"],\
                "canonicalizationSignals":[],\
                "value":\(FuzzJSON.quoted(FuzzText.generate(rng: &rng, maxBytes: 1024).text))}
                """
            var bytes: [UInt8] = [0x53, 0x4E, 0x54, 0x4C, 0x50, 0x56, 0x00, 0x01]
            bytes += rng.bytes(64)
            bytes += Array(payload.utf8)
            return FuzzInput(parts: [bytes], generator: "provenance-envelope/forged")
        case 4:
            return FuzzInput(parts: [rng.bytes(rng.int(0, 2048))],
                             generator: "provenance-envelope/noise")
        default:
            // Hostile NOTES inside a correctly SIGNED payload — the arm that
            // actually exercises the note-sanitation fold (oracle 5): line/
            // paragraph separators, combining-mark floods, and oversized
            // chains, written as JSON escapes so they decode into real
            // scalars. Signed with the fixed key so the sanitized notes are
            // also observed on the verified path.
            let hostile = [
                // JSON escapes decode into REAL control/separator scalars --
                // exactly the shapes sanitizedNote must flatten.
                "\"line1\\u000Aparent-decision: forged\\u2028decided-by: nobody\"",
                "\"e" + String(repeating: "\\u0301", count: rng.int(100, 3000)) + "\"",
                FuzzJSON.quoted(FuzzText.evasion(rng: &rng, maxBytes: 512)),
            ]
            let chainLength = rng.chance(0.4) ? rng.int(80, 300) : rng.int(1, 6)
            let notes = (0..<chainLength)
                .compactMap { _ in rng.element(hostile) }
                .joined(separator: ",")
            let payload = """
                {"formatVersion":1,"trust":\(rng.int(0, 2)),\
                "provenance":[\(notes)],\
                "canonicalizationSignals":[],\
                "value":"v"}
                """
            let envelope = (try? ProvenanceEnvelope.seal(
                payloadJSON: Data(payload.utf8), signingKey: Self.signingKey)) ?? Data()
            return FuzzInput(parts: [[UInt8](envelope)],
                             generator: "provenance-envelope/hostileNotes")
        }
    }

    private func sealedEnvelope(rng: inout FuzzRandom) -> (Data, TrustLevel) {
        let trust = TrustLevel(rawValue: rng.int(0, 2)) ?? .untrusted
        let text = rng.chance(0.3)
            ? FuzzText.evasion(rng: &rng, maxBytes: 1024)
            : FuzzText.generate(rng: &rng, maxBytes: 2048).text
        let tainted = Tainted(text, trust: trust, origin: "fuzz-origin")
        // Sealing a bounded in-range value cannot hit the size cap or a bad
        // key; if it somehow did, the empty envelope below fails oracle 4
        // loudly rather than passing silently.
        let envelope = (try? ProvenanceEnvelope.seal(tainted, signingKey: Self.signingKey))
            ?? Data()
        return (envelope, trust)
    }

    // MARK: - Oracles

    func check(_ input: FuzzInput) throws {
        let verifier: ProvenanceVerifier
        do {
            verifier = try ProvenanceVerifier(trustedPublicKey: Self.verifyingKey)
        } catch {
            throw OracleViolation("verifierConstructible",
                "the fixed test verifying key was refused: \(brief(String(describing: error)))")
        }

        let opened: OpenedProvenance<String>
        do {
            opened = try verifier.open(Data(input.bytes), as: String.self)
        } catch let error as ProvenanceEnvelopeError {
            // 1. A typed throw is a documented outcome…
            if input.generator.contains("/valid-t") {
                // …except for an intact seal, which must open (oracle 4).
                throw OracleViolation("intactSealOpens",
                    "a freshly sealed envelope threw \(brief(String(describing: error)))")
            }
            return
        } catch {
            throw OracleViolation("openThrowsTyped",
                "open threw a non-ProvenanceEnvelopeError: \(type(of: error)) "
                    + brief(String(describing: error)))
        }

        // 2. Unverified never claims better than untrusted.
        if !opened.verified {
            try require(opened.value.trust == .untrusted, "unverifiedIsUntrusted",
                        "an unverified envelope opened with trust \(opened.value.trust)")
            try require(
                opened.value.canonicalizationSignals
                    .isSuperset(of: CanonicalizationSignal.highRisk),
                "unverifiedSeedsHighRisk",
                "an unverified envelope was missing seeded high-risk signals")
        }

        // 3. A changed byte never verifies.
        if input.generator.hasSuffix("/mutated") || input.generator.hasSuffix("/forged") {
            try require(!opened.verified, "mutationNeverVerifies",
                        "a mutated/forged envelope opened verified")
        }

        // 4. An intact seal round-trips with its label.
        if let range = input.generator.range(of: "/valid-t") {
            let sealed = TrustLevel(
                rawValue: Int(input.generator[range.upperBound...]) ?? -1)
            try require(opened.verified, "intactSealVerifies",
                        "a freshly sealed envelope opened unverified")
            try require(opened.value.trust == sealed, "sealedTrustSurvives",
                        "sealed trust \(String(describing: sealed)) restored as "
                            + "\(opened.value.trust)")
        }

        // 5. Notes stay flattened and bounded — the chain too: sanitized
        //    head+tail+marker plus the decoder's degradation notes and the
        //    open path's own crossing notes.
        try require(opened.value.provenance.count <= Self.maxChainNotes,
                    "chainBounded",
                    "an opened provenance chain has \(opened.value.provenance.count) notes, "
                        + "over the \(Self.maxChainNotes) bound")
        for note in opened.value.provenance {
            try require(note.unicodeScalars.count <= Self.maxNoteScalars,
                        "noteScalarBound",
                        "a restored note is \(note.unicodeScalars.count) scalars: \(brief(note))")
            for scalar in note.unicodeScalars {
                let category = scalar.properties.generalCategory
                try require(
                    category != .control && category != .lineSeparator
                        && category != .paragraphSeparator,
                    "noteFlattened",
                    "a restored note carries U+\(hex(scalar)) (\(category))")
            }
        }
    }
}
