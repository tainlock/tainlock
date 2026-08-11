// SPDX-License-Identifier: Apache-2.0
//
//  ProvenanceEnvelope.swift
//  Sentinel
//
//  Provenance that travels. App Intents can arrive from another app or
//  another device, and a `Tainted` label is worth nothing at that boundary
//  unless it crosses WITH the value — and cannot be forged by whoever is on
//  the other side. This file is the compact, versioned, signed envelope for
//  that crossing: the payload is the same fail-closed `PersistedTaint` record
//  the persistence boundary uses (trust level, provenance chain,
//  canonicalization signals, payload format version — one decoder, so the
//  two boundaries can never drift), wrapped in a fixed binary layout with an
//  Ed25519 signature over a domain-separated message.
//
//  THE TWO DEFAULTS, stated plainly:
//   • An arriving value with NO envelope is `.untrusted` —
//     ``ProvenanceEnvelope/arrivedWithoutEnvelope(canonicalizing:origin:)``
//     is that default made greppable, and `Assurance` SENT012 watches for
//     the misuse shape (cross-boundary parameters consumed at `.trusted`).
//   • An envelope that FAILS verification still yields its value — refusing
//     to parse would only push the caller onto the raw, label-less path —
//     but the value enters `.untrusted` with the high-risk signal set
//     seeded, whatever the bytes claim. Verification failure downgrades;
//     it never discards.
//
//  Unlike rule packs, the payload here is therefore parsed even when
//  unverified. That is deliberate and bounded: the envelope caps the payload
//  size BEFORE it is materialized (`maxPayloadBytes` — the cap is this
//  layer's, not the decoder's), and the parse surface is the same fail-closed
//  `PersistedTaint` decoder that already handles hostile persisted records
//  (notes canonicalized/flattened/bounded, structural anomalies degrading to
//  `.untrusted`), so an unverified record can never claim better than
//  `.untrusted` — the parser's output is never trusted, only carried.
//
//  HONEST LIMITS (Principle 2):
//   • The signature authenticates ORIGIN (whoever holds the sealing private
//     key) and integrity of the label+value bytes. It does NOT authenticate
//     freshness, context, or the Swift TYPE: an envelope is a static blob, so
//     a party holding an old one can replay it, substituting yesterday's
//     legitimately-sealed value for today's — and under one key, a
//     JSON-compatible envelope sealed for one record type decodes as another
//     (see `open(_:as:)`). Binding envelopes to a request context is the
//     interchange (P40) story, not this seam.
//   • Key distribution is the adopter's: both endpoints must share the
//     verifying key out of band (an app group, the developer's own backend).
//     Sentinel ships no keys and cannot force OTHER apps to seal what they
//     send — the guarantee is only that unlabelled arrivals default to
//     `.untrusted` and labelled arrivals cannot be forged without detection.
//     Adoption is chicken-and-egg by nature; the no-envelope default is what
//     makes partial adoption safe.
//   • Keep sealing keys dedicated to provenance envelopes. Domain separation
//     prevents replay across Sentinel's own signed artifact types; using one
//     key for unrelated signing surfaces outside Sentinel weakens that by
//     key, not by domain.
//

import CryptoKit
import Foundation

/// Errors from sealing or opening a provenance envelope. Every case is a
/// typed, fail-closed refusal; none carries payload content beyond a
/// flattened, bounded diagnostic.
public enum ProvenanceEnvelopeError: Error, Equatable, Sendable {
    /// A verifying key was empty, malformed, or a degenerate (small-order)
    /// point — a verifier that could never verify must be loud at
    /// construction, not silently unable at open time.
    case invalidPublicKey
    /// The sealing key is not a usable Ed25519 private key.
    case invalidSigningKey
    /// The envelope (or the payload being sealed) exceeds
    /// ``ProvenanceEnvelope/maxPayloadBytes``. On OPEN this is refused before
    /// the payload is materialized — a guardrail that can be memory-exhausted
    /// by a large hostile blob is itself the denial of service. On SEAL the
    /// check necessarily runs after the value is encoded (the size is not
    /// knowable earlier); those are the sender's own bytes.
    case envelopeTooLarge(Int)
    /// The bytes are not a provenance envelope (wrong magic or too short).
    case malformedEnvelope
    /// The envelope-format byte names a version this build cannot check.
    /// Fail closed: interpreting a future format's label would be a guess in
    /// the permissive direction.
    case unsupportedEnvelopeFormat(UInt8)
    /// An arriving payload could not be decoded at all — there is nothing to
    /// restore. (Label anomalies do NOT land here; they degrade to
    /// `.untrusted` inside the fail-closed payload decoder.)
    case unreadablePayload(String)
    /// The value being SEALED could not be JSON-encoded, or the raw payload
    /// handed to `seal(payloadJSON:)` was empty (an envelope no receiver
    /// could ever open). A local authoring failure, never a statement about
    /// inbound bytes.
    case unencodablePayload(String)
}

/// The result of opening an envelope: the restored value, and whether the
/// signature verified. When `verified` is false the value is ALREADY
/// `.untrusted` with the high-risk signals seeded — the flag is attribution
/// for logging and UX, never a second gate the caller must remember to check.
public struct OpenedProvenance<Value: Sendable>: Sendable {
    /// The restored value. Trust is the stored label only if `verified`;
    /// otherwise `.untrusted`, with the downgrade recorded in provenance.
    public let value: Tainted<Value>
    /// Did the signature verify under a pinned key?
    public let verified: Bool
}

/// The sealing side and the shared layout constants of the signed provenance
/// envelope. Sealing runs in the SENDING process; the private key never needs
/// to reach a receiver.
///
/// Layout (format 1): `magic (8 bytes, last byte = format) ‖ Ed25519
/// signature (64 bytes) ‖ payload (JSON-encoded PersistedTaint)`. The signed
/// message is `domain ‖ payload` with a domain prefix unique to this artifact
/// type, so no signature can be replayed as, or from, any other
/// Sentinel-signed artifact.
public enum ProvenanceEnvelope {
    /// `"SNTLPV\0\u{1}"` — the eighth byte is the envelope-format version.
    static let magic: [UInt8] = [0x53, 0x4E, 0x54, 0x4C, 0x50, 0x56, 0x00, 0x01]
    static let signatureLength = 64
    static let headerLength = 8 + 64
    /// Domain-separation prefix (see `RulePackSigning.swift`'s design rule).
    /// One artifact type, one domain; never reuse it for anything else.
    static let signatureDomain = Array("sentinel.provenance-envelope.v1\n".utf8)

    /// Maximum payload bytes an envelope may carry, checked on seal AND
    /// before an arriving envelope's payload is materialized.
    public static let maxPayloadBytes = 1 << 20 // 1 MiB

    /// Seal a tainted value for a process or device crossing: the label
    /// (trust, provenance, signals) is encoded WITH the value and signed.
    ///
    /// - Parameters:
    ///   - tainted: the value to seal, label and all. The crossing is
    ///     recorded in its provenance before signing, so the receiver's audit
    ///     trail shows it.
    ///   - signingKey: raw 32-byte Ed25519 private key. Throws
    ///     ``ProvenanceEnvelopeError/invalidSigningKey`` if unusable.
    /// - Throws: ``ProvenanceEnvelopeError/envelopeTooLarge(_:)`` when the
    ///   encoded payload exceeds ``maxPayloadBytes`` — a sender must learn
    ///   loudly that the receiver will refuse it.
    public static func seal<Value: Codable & Sendable>(
        _ tainted: Tainted<Value>, signingKey: Data
    ) throws -> Data {
        let record = PersistedTaint(tainted, store: "provenance-envelope")
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let payload: Data
        do {
            payload = try encoder.encode(record)
        } catch {
            throw ProvenanceEnvelopeError.unencodablePayload(
                RulePackText.flattenedAndBounded(String(describing: error)))
        }
        return try seal(payloadJSON: payload, signingKey: signingKey)
    }

    /// Seal raw payload bytes. Public for the same reason
    /// `RulePackSigner.envelope(payloadJSON:signingKey:)` is: signer and
    /// verifier then agree on the exact byte string, and tests can construct
    /// signed-but-anomalous payloads to prove the opener's fail-closed decode
    /// applies even to a valid signature. The bytes are signed as given,
    /// never re-encoded.
    public static func seal(payloadJSON: Data, signingKey: Data) throws -> Data {
        guard !payloadJSON.isEmpty else {
            // A zero-byte payload would mint a 72-byte envelope every `open`
            // refuses as malformed — an artifact no receiver can ever read.
            // Authoring must be loud, not produce that.
            throw ProvenanceEnvelopeError.unencodablePayload("empty payload")
        }
        guard payloadJSON.count <= maxPayloadBytes else {
            throw ProvenanceEnvelopeError.envelopeTooLarge(payloadJSON.count)
        }
        guard let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: signingKey) else {
            throw ProvenanceEnvelopeError.invalidSigningKey
        }
        var message = Data(signatureDomain)
        message.append(payloadJSON)
        let signature = try key.signature(for: message)
        guard signature.count == signatureLength else {
            // Ed25519 signatures are always 64 bytes; anything else would be
            // a CryptoKit contract change and must be loud, not shipped.
            throw ProvenanceEnvelopeError.invalidSigningKey
        }
        var envelope = Data(magic)
        envelope.append(signature)
        envelope.append(payloadJSON)
        return envelope
    }

    /// The documented default for a cross-boundary text arrival with NO
    /// envelope: `.untrusted`, canonicalized, with the observed signals
    /// returned for `guardAction(canonicalization:)`. It exists so the
    /// no-envelope default is a named, testable convention rather than
    /// folklore.
    ///
    /// Unlike the general `Tainted.untrusted(canonicalizing:origin:)` — whose
    /// `origin` is developer-authored by assumption — the natural origin here
    /// (a sending app's name or bundle identifier) is ATTACKER-INFLUENCED, so
    /// it is canonicalized, control-flattened, and bounded before it can
    /// become a provenance note: a hostile sender name cannot forge
    /// additional audit lines.
    public static func arrivedWithoutEnvelope(
        canonicalizing raw: String, origin: String
    ) -> (value: Tainted<String>, signals: Set<CanonicalizationSignal>) {
        Tainted<String>.untrusted(
            canonicalizing: raw, origin: PersistedTaintFormat.sanitizedNote(origin))
    }
}

/// Opens provenance envelopes against pinned Ed25519 verifying keys.
///
/// **Guarantees:** opening is deterministic and model-free; the stored trust
/// label is honored ONLY when the signature verifies under a pinned key AND
/// the payload decodes structurally intact (the `PersistedTaint` fail-closed
/// decoder applies either way — a valid signature over a forward-version or
/// label-damaged record still restores `.untrusted`); an unverified envelope
/// yields its value at `.untrusted` with the high-risk signal set seeded, so
/// a forged label can strip neither trust escalation nor signal-keyed rules;
/// input is size-bounded before the payload is materialized; restored
/// provenance notes arrive canonicalized, flattened, and bounded.
///
/// **Does not guarantee:** freshness (no replay protection — see the file
/// header), key distribution, or that senders seal at all (an envelope-less
/// arrival never reaches this type; its default is `.untrusted`).
public struct ProvenanceVerifier: Sendable {
    /// Raw 32-byte Ed25519 verifying keys, any-of semantics (supports sender
    /// key rotation across releases). Validated at init.
    private let trustedPublicKeys: [Data]

    /// Pin one or more verifying keys.
    ///
    /// - Throws: ``ProvenanceEnvelopeError/invalidPublicKey`` if the list is
    ///   empty or any key is malformed or a degenerate small-order point — a
    ///   misconfigured verifier must be loud at construction.
    public init(trustedPublicKeys: [Data]) throws {
        guard !trustedPublicKeys.isEmpty else {
            throw ProvenanceEnvelopeError.invalidPublicKey
        }
        for key in trustedPublicKeys {
            guard RulePackVerifier.isUsableRawPublicKey(key) else {
                throw ProvenanceEnvelopeError.invalidPublicKey
            }
        }
        self.trustedPublicKeys = trustedPublicKeys
    }

    /// Convenience for the common single-key case.
    public init(trustedPublicKey: Data) throws {
        try self.init(trustedPublicKeys: [trustedPublicKey])
    }

    /// Open an envelope. Order of operations, each step fail-closed:
    ///
    ///  1. Size bound BEFORE materializing the payload.
    ///  2. Bounds-checked slicing of the fixed layout (magic, format byte,
    ///     signature, payload).
    ///  3. Ed25519 verification of `domain ‖ payload` against the pinned
    ///     keys. Failure does not stop the open — it decides the label.
    ///  4. Fail-closed payload decode (`PersistedTaint`): only an unreadable
    ///     PAYLOAD throws; every label anomaly degrades to `.untrusted`.
    ///  5. Restore: verified → the stored label stands (as the fail-closed
    ///     decoder restored it); unverified → `.untrusted`, high-risk
    ///     signals seeded, downgrade noted in provenance.
    ///
    /// - Parameters:
    ///   - envelope: the envelope bytes exactly as received.
    ///   - as: the payload value type to decode. HONEST LIMIT: the signature
    ///     binds BYTES, not the Swift type — a structurally incompatible
    ///     type throws (`unreadablePayload`), but a JSON-compatible one
    ///     decodes, verified, with extra fields silently dropped (an
    ///     envelope sealed as `{x, secret}` opens as `{x}`). Under ONE
    ///     sealing key, differently-typed but JSON-compatible envelopes are
    ///     therefore mutually replayable. If you seal more than one record
    ///     shape, put an explicit discriminator field INSIDE each value type
    ///     and check it after opening, or dedicate a key per channel — the
    ///     same by-key separation rule the rule-pack signer documents.
    public func open<Value: Codable & Sendable>(
        _ envelope: Data, as _: Value.Type
    ) throws -> OpenedProvenance<Value> {
        // 1. Bound before materializing (the host may hand us a mapped blob).
        guard envelope.count <= ProvenanceEnvelope.headerLength
            + ProvenanceEnvelope.maxPayloadBytes else {
            throw ProvenanceEnvelopeError.envelopeTooLarge(envelope.count)
        }
        // 2. Fixed-layout slicing; `Array` normalizes any slicing base.
        let bytes = [UInt8](envelope)
        guard bytes.count > ProvenanceEnvelope.headerLength else {
            throw ProvenanceEnvelopeError.malformedEnvelope
        }
        guard Array(bytes[0..<7]) == Array(ProvenanceEnvelope.magic[0..<7]) else {
            throw ProvenanceEnvelopeError.malformedEnvelope
        }
        guard bytes[7] == ProvenanceEnvelope.magic[7] else {
            throw ProvenanceEnvelopeError.unsupportedEnvelopeFormat(bytes[7])
        }
        let signature = Data(bytes[8..<ProvenanceEnvelope.headerLength])
        let payload = Data(bytes[ProvenanceEnvelope.headerLength...])

        // 3. Verification decides the LABEL, not whether the value survives.
        var message = Data(ProvenanceEnvelope.signatureDomain)
        message.append(payload)
        let verified = trustedPublicKeys.contains { keyData in
            guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: keyData) else {
                return false // unreachable: validated at init
            }
            return key.isValidSignature(signature, for: message)
        }

        // 4. The same fail-closed decoder as the persistence boundary.
        let record: PersistedTaint<Value>
        do {
            record = try JSONDecoder().decode(PersistedTaint<Value>.self, from: payload)
        } catch {
            throw ProvenanceEnvelopeError.unreadablePayload(
                RulePackText.flattenedAndBounded(String(describing: error)))
        }
        let restored = record.restored()

        // 5. Restore under the verification verdict.
        if verified {
            let value = Tainted(
                restored.unsafeValue,
                trust: restored.trust,
                provenance: restored.provenance
                    + ["provenance-envelope: signature verified against a pinned key"],
                canonicalizationSignals: restored.canonicalizationSignals)
            return OpenedProvenance(value: value, verified: true)
        }
        // Unverified: the label bytes are unauthenticated in EVERY dimension,
        // so trust fails closed to `.untrusted` and the high-risk signal set
        // is seeded — a forger could as easily have STRIPPED signals as
        // upgraded trust, and signal-keyed rules (e.g.
        // `confusableInputRequiresConfirmation`) must not lose their confirm
        // to a forgery. Same rationale as `PersistedTaint`'s decode
        // degradation.
        let value = Tainted(
            restored.unsafeValue,
            trust: .untrusted,
            provenance: restored.provenance
                + ["provenance-envelope: signature verification failed — "
                    + "entered untrusted (fail closed)"],
            canonicalizationSignals: restored.canonicalizationSignals
                .union(CanonicalizationSignal.highRisk))
        return OpenedProvenance(value: value, verified: false)
    }
}
