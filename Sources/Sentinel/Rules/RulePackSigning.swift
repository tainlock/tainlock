// SPDX-License-Identifier: Apache-2.0
//
//  RulePackSigning.swift
//  Sentinel
//
//  Signature envelopes, key-hierarchy verification, revocation, and the
//  authoring-side signing for rule packs.
//
//  DESIGN RULE — verify before parse. Every envelope is a fixed binary layout
//  (magic + raw key material + Ed25519 signatures + payload), so the ONLY
//  processing that ever touches unverified bytes is bounds-checked slicing:
//  no JSON parser, no decoder, no allocation proportional to structure. A
//  payload is parsed only AFTER its signature chain verifies up to a key
//  pinned in the binary. A malformed or hostile blob therefore cannot reach
//  any parsing surface, and every rejection fails closed to the built-in
//  baseline (or the already-active pack).
//
//  KEY HIERARCHY (envelope format 2). A long-lived ROOT key is pinned in the
//  binary; it signs short-lived SIGNING keys (a 96-byte certificate: the raw
//  signing public key + the root's signature over it) and signed REVOCATION
//  LISTS that permanently disable compromised signing keys. Rule packs are
//  signed by a signing key and travel with that key's certificate, so the
//  signing key can rotate freely — publish a new certificate — without an app
//  update, and a compromised signing key is killable on-device by revocation.
//  Rotation never weakens verification: every path still ends at the pinned
//  root, and the direct-pinned format 1 keeps verifying for hosts that have
//  not migrated.
//
//  DOMAIN SEPARATION. Each signed artifact folds a distinct domain prefix
//  into its message (format-1 payload, format-2 payload, signing-key
//  certificate, revocation list, provenance, transparency log) — none a
//  prefix of another (pinned by test over `allSignatureDomains`) — so no
//  signature can ever be replayed as, or from, any other RULE-PACK artifact
//  type or envelope format. Non-confusability with other Ed25519 surfaces
//  (the app's own signing, Sentinel's audit-chain head signatures — which
//  sign undomained hex digests) additionally rests on those surfaces using
//  DIFFERENT keys and message shapes: keep rule-pack keys dedicated to rule
//  packs and that separation holds by key, not just by domain.
//
//  HONEST LIMITS: signature verification authenticates ORIGIN (whoever holds
//  the relevant private key) and integrity in transit/at rest. It does not
//  make the signer competent or honest — a valid signature on a noisy pack
//  still loads it (additive-only, so it can add false positives, never weaken
//  a control). A signing key is valid until REVOKED: there is no time-based
//  expiry, because verification must stay deterministic and a device clock is
//  not a trustworthy security input. Revocation gates LOADING, not what is
//  already in force: a pack activated before its key was revoked stays
//  active until the process restarts (activation has no downgrade path by
//  design), and any version-floor it raised persists. Revocation reaches a
//  device only when the host delivers the revocation list — an attacker who
//  can block delivery delays revocation (and pack updates; see
//  `RulePackInstaller` staleness detection). Root-key compromise is out of scope of this mechanism: the
//  root is the trust anchor, and recovering from its loss requires an app
//  update, exactly like any pinned-key scheme. Rollback protection is
//  monotonic within what the caller tells us: in-process activation ratchets
//  automatically; across launches persist the floor (see `RulePackInstaller`
//  or pass `minimumVersion` yourself).
//

import CryptoKit
import Foundation

/// Verifies and decodes rule-pack envelopes against pinned Ed25519 keys —
/// directly pinned signing keys (envelope format 1), or a pinned ROOT key
/// that certifies rotatable signing keys and signs revocation lists
/// (envelope format 2). See the file header for the verify-before-parse and
/// domain-separation guarantees.
public struct RulePackVerifier: Sendable {

    /// Format-1 envelope layout: `magic (8 bytes) ‖ signature (64 bytes) ‖
    /// payload`. The eighth magic byte is the envelope-format version.
    static let magic: [UInt8] = [0x53, 0x4E, 0x54, 0x4C, 0x52, 0x50, 0x00, 0x01] // "SNTLRP\0\u{1}"
    static let signatureLength = 64
    static let publicKeyLength = 32
    static let headerLength = 8 + 64
    /// Format-2 envelope layout: `magic (8, version byte 0x02) ‖ signing
    /// public key (32) ‖ certificate signature (64, by the root) ‖ pack
    /// signature (64, by the signing key) ‖ payload`.
    static let certifiedFormatVersion: UInt8 = 0x02
    static let certifiedHeaderLength = 8 + 32 + 64 + 64
    /// Revocation-list envelope: `magic (8 bytes) ‖ signature (64, by the
    /// root) ‖ payload`.
    static let revocationMagic: [UInt8] = [0x53, 0x4E, 0x54, 0x4C, 0x52, 0x4C, 0x00, 0x01] // "SNTLRL\0\u{1}"
    /// Provenance envelope: same two layouts as packs (byte 8 = 0x01 direct,
    /// 0x02 certified), distinct magic and domains.
    static let provenanceMagic: [UInt8] = [0x53, 0x4E, 0x54, 0x4C, 0x50, 0x56, 0x00, 0x01] // "SNTLPV\0\u{1}"
    /// Transparency-log envelope: same two layouts as packs, distinct magic
    /// and domains.
    static let transparencyLogMagic: [UInt8] = [0x53, 0x4E, 0x54, 0x4C, 0x54, 0x4C, 0x00, 0x01] // "SNTLTL\0\u{1}"

    /// Domain-separation prefixes (see the file header). One per signed
    /// artifact type; never reuse one for anything else.
    static let signatureDomain = Array("sentinel.rulepack.v1\n".utf8)
    static let certifiedSignatureDomain = Array("sentinel.rulepack.v2\n".utf8)
    static let certificateDomain = Array("sentinel.rulepack.signing-key.v1\n".utf8)
    static let revocationDomain = Array("sentinel.rulepack.revocation.v1\n".utf8)
    static let provenanceDomain = Array("sentinel.rulepack.provenance.v1\n".utf8)
    static let certifiedProvenanceDomain = Array("sentinel.rulepack.provenance.v2\n".utf8)
    static let transparencyLogDomain = Array("sentinel.rulepack.transparency-log.v1\n".utf8)
    static let certifiedTransparencyLogDomain = Array("sentinel.rulepack.transparency-log.v2\n".utf8)

    /// Every domained byte string this module folds into a hash or signature,
    /// so the "none a prefix of another" rule is testable as a property
    /// instead of asserted as prose. Update when adding an artifact type.
    static let allSignatureDomains: [[UInt8]] = [
        signatureDomain, certifiedSignatureDomain, certificateDomain,
        revocationDomain, provenanceDomain, certifiedProvenanceDomain,
        transparencyLogDomain, certifiedTransparencyLogDomain,
        RulePackTransparencyLog.entryHashDomain,
    ]

    /// Raw 32-byte Ed25519 public keys accepted for DIRECT (format 1) pack
    /// signatures. Validated at init.
    private let trustedPublicKeys: [Data]
    /// Raw 32-byte Ed25519 ROOT public keys (format 2): certify signing keys
    /// and sign revocation lists. Validated at init. Any-of semantics support
    /// root rotation across app releases.
    private let rootPublicKeys: [Data]
    /// Revoked signing-key IDs (lowercase-hex SHA-256 of the raw public key).
    /// Checked on EVERY verification — format 2 certified keys and format 1
    /// direct-pinned keys alike — so revocation can only ever tighten.
    private let revokedKeyIDs: Set<String>

    /// Pin one or more signing keys directly (envelope format 1 only).
    ///
    /// - Parameter trustedPublicKeys: one or more pinned raw Ed25519 public
    ///   keys (32 bytes each). Ship these in the binary; they are public
    ///   values. Throws ``RulePackError/invalidPublicKey`` if the list is
    ///   empty or any key is malformed — a misconfigured verifier must be
    ///   loud at construction, not silently unable to verify at load time.
    ///
    /// Prefer ``init(rootPublicKeys:revokedKeyIDs:)`` for new deployments:
    /// direct pinning cannot rotate the signing key without an app update.
    public init(trustedPublicKeys: [Data]) throws {
        guard !trustedPublicKeys.isEmpty else { throw RulePackError.invalidPublicKey }
        try self.init(trusted: trustedPublicKeys, roots: [], revoked: [])
    }

    /// Convenience for the common single-pinned-key case.
    public init(trustedPublicKey: Data) throws {
        try self.init(trustedPublicKeys: [trustedPublicKey])
    }

    /// Pin one or more ROOT keys (envelope format 2): packs must arrive with
    /// a root-signed signing-key certificate.
    ///
    /// - Parameters:
    ///   - rootPublicKeys: one or more raw Ed25519 root public keys (32 bytes
    ///     each), pinned in the binary. Throws
    ///     ``RulePackError/invalidPublicKey`` if empty or malformed.
    ///   - revokedKeyIDs: signing-key IDs to refuse (see ``keyID(ofRawPublicKey:)``).
    ///     Supply the union you have accumulated from verified revocation
    ///     lists (``verifyRevocationList(_:minimumVersion:)``); arbitrary
    ///     extra IDs can only ever tighten. IDs are matched case-insensitively,
    ///     and a malformed one throws
    ///     ``RulePackError/malformedRevocationList(_:)``: an ID that could
    ///     never match a real digest revokes NOTHING, so accepting it silently
    ///     would be a misconfiguration that looks like a working kill switch
    ///     (Principle 4).
    public init(rootPublicKeys: [Data], revokedKeyIDs: Set<String> = []) throws {
        guard !rootPublicKeys.isEmpty else { throw RulePackError.invalidPublicKey }
        try self.init(trusted: [], roots: rootPublicKeys, revoked: revokedKeyIDs)
    }

    /// Migration mode: accept BOTH direct-pinned (format 1) and root-certified
    /// (format 2) envelopes, e.g. while packs re-issued under the hierarchy
    /// roll out. Revocation applies to both.
    public init(
        trustedPublicKeys: [Data],
        rootPublicKeys: [Data],
        revokedKeyIDs: Set<String> = []
    ) throws {
        guard !trustedPublicKeys.isEmpty || !rootPublicKeys.isEmpty else {
            throw RulePackError.invalidPublicKey
        }
        try self.init(trusted: trustedPublicKeys, roots: rootPublicKeys, revoked: revokedKeyIDs)
    }

    private init(trusted: [Data], roots: [Data], revoked: Set<String>) throws {
        for key in trusted + roots {
            guard Self.isUsableRawPublicKey(key) else { throw RulePackError.invalidPublicKey }
        }
        var normalized: Set<String> = []
        for id in revoked {
            let lowered = id.lowercased()
            // Same shape rule as a SIGNED list's entries. The signed path
            // rejects a malformed ID rather than storing an entry that can
            // never match; the developer-facing path must not be laxer, or a
            // typo'd pin reads as a kill switch while revoking nothing.
            guard Self.isWellFormedKeyID(lowered) else {
                throw RulePackError.malformedRevocationList(
                    "revoked key ID is not 64 hex characters: '\(RulePackText.flattenedAndBounded(id, limit: 80))'")
            }
            normalized.insert(lowered)
        }
        self.trustedPublicKeys = trusted
        self.rootPublicKeys = roots
        self.revokedKeyIDs = normalized
    }

    /// The identifier a revocation list names a signing key by: the
    /// lowercase-hex SHA-256 of the raw 32-byte Ed25519 public key. Stable,
    /// content-derived, and computable by anyone — a revocation list never
    /// needs the key itself.
    public static func keyID(ofRawPublicKey key: Data) -> String {
        SHA256.hash(data: key).map { String(format: "%02x", $0) }.joined()
    }

    /// Byte-exact ASCII `[0-9a-f]{64}` — the shape of a lowercase-hex SHA-256
    /// digest. Deliberately NOT `Character.isHexDigit`, which also accepts
    /// fullwidth compatibility forms that could never match a real digest.
    static func isWellFormedKeyID(_ id: String) -> Bool {
        let utf8 = Array(id.utf8)
        return utf8.count == 64
            && utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }

    /// A raw Ed25519 public key usable for verification. Beyond CryptoKit's
    /// structural acceptance (which takes ANY 32 bytes) this refuses the
    /// all-zero encoding: the identity point degenerates the RFC 8032
    /// verification equation, making signatures forgeable without the private
    /// key. Defense in depth — such a key can only enter through a
    /// root-issued certificate or a developer's own pin, never through
    /// attacker-chosen bytes alone.
    /// The eight small-order points of Curve25519, in Ed25519 compressed form.
    ///
    /// The all-zero encoding is the identity, and screening only that one is
    /// what this check used to do — while its own docstring named the general
    /// concern ("the identity point degenerates the RFC 8032 verification
    /// equation, making signatures forgeable without the private key"), which
    /// is true of every point in this set. Narrow reachability (such a key can
    /// only arrive through a root-signed certificate or a developer's own pin)
    /// does not make a screen that is weaker than its description acceptable.
    private static let smallOrderPublicKeys: Set<Data> = Set([
        // order 1 (identity) and order 2
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        // order 4 and order 8
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ].compactMap(hexData))

    /// Parse an even-length lowercase hex string into bytes.
    private static func hexData(_ hex: String) -> Data? {
        var out = Data(capacity: hex.utf8.count / 2)
        var high: UInt8?
        for byte in hex.utf8 {
            let nibble: UInt8
            switch byte {
            case 0x30...0x39: nibble = byte - 0x30
            case 0x61...0x66: nibble = byte - 0x61 + 10
            default: return nil
            }
            if let h = high {
                out.append(h << 4 | nibble)
                high = nil
            } else {
                high = nibble
            }
        }
        return high == nil ? out : nil
    }

    static func isUsableRawPublicKey(_ key: Data) -> Bool {
        guard (try? Curve25519.Signing.PublicKey(rawRepresentation: key)) != nil else { return false }
        return !smallOrderPublicKeys.contains(key)
    }

    // MARK: - Pack verification

    /// Verify `envelope` and return the validated, compiled pack.
    ///
    /// Order of operations (each step fails closed):
    ///  1. Bounds-checked envelope slicing — the only step that touches
    ///     unverified bytes.
    ///  2. Signature-chain verification. Format 1: Ed25519 over
    ///     `domain ‖ payload` against a directly pinned key. Format 2: the
    ///     root verifies the signing-key certificate, the signing key is
    ///     checked against the revocation set, then the signing key verifies
    ///     `domain ‖ payload`. Any failure ⇒ the payload is never parsed.
    ///  3. Payload decode, format-version check, pack-version checks
    ///     (`version ≥ 1`, `version ≥ minimumVersion`).
    ///  4. Entry validation + compilation (`RuleSet.compile`): additive-only
    ///     enforcement, caps, per-entry findings.
    ///
    /// - Parameter envelope: the signed envelope bytes exactly as the host
    ///   received them. Nothing in them is parsed before the signature chain
    ///   verifies (step 2) — unverified bytes only ever get bounds-checked
    ///   slicing.
    /// - Parameter minimumVersion: the rollback floor. Pass the highest
    ///   version the host has ever activated — ``RulePackInstaller`` persists
    ///   and replays this for you — and a pack below the floor throws
    ///   ``RulePackError/staleVersion(version:required:)``. `0` accepts any
    ///   valid pack. In-process activation via ``SentinelRules/activate(_:)``
    ///   additionally ratchets on its own.
    public func verify(_ envelope: Data, minimumVersion: UInt64 = 0) throws -> VerifiedRulePack {
        let payload = try verifiedPayload(
            envelope, magic: Self.magic,
            directDomain: Self.signatureDomain,
            certifiedDomain: Self.certifiedSignatureDomain)
        return try parseAndCompile(payload, minimumVersion: minimumVersion)
    }

    /// The shared envelope walk behind every two-format artifact (packs,
    /// provenance, transparency logs): size bound, fixed-layout slicing,
    /// magic check, then the signature chain for whichever format byte 8
    /// names. Only the DOMAINS and magic differ per artifact type — one
    /// implementation, so the verify-before-parse discipline cannot drift
    /// between them.
    private func verifiedPayload(
        _ envelope: Data, magic: [UInt8], directDomain: [UInt8], certifiedDomain: [UInt8]
    ) throws -> Data {
        // 0. Bound the input BEFORE materializing it. The payload cap is
        //    re-checked per format below against the exact payload range;
        //    this earlier, looser bound exists so an unbounded blob is
        //    refused without first being copied (the host may hand us a
        //    memory-mapped multi-gigabyte `Data`).
        guard envelope.count <= Self.certifiedHeaderLength + RulePackLimits.maxPayloadBytes else {
            throw RulePackError.payloadTooLarge(envelope.count)
        }
        // 1. Fixed-layout slicing. `Array` normalizes any Data slicing base
        //    so all indexing below is plain 0-based arithmetic.
        let bytes = [UInt8](envelope)
        guard bytes.count > Self.headerLength else { throw RulePackError.malformedEnvelope }
        guard Array(bytes[0..<7]) == Array(magic[0..<7]) else {
            throw RulePackError.malformedEnvelope
        }
        switch bytes[7] {
        case magic[7]:
            return try verifiedDirectPayload(bytes, domain: directDomain)
        case Self.certifiedFormatVersion:
            return try verifiedCertifiedPayload(bytes, domain: certifiedDomain)
        default:
            throw RulePackError.unsupportedEnvelopeFormat(bytes[7])
        }
    }

    /// Format 1: `magic ‖ signature ‖ payload`, signature by a directly
    /// pinned key over `domain ‖ payload`. Returns the payload only after its
    /// signature verifies.
    private func verifiedDirectPayload(_ bytes: [UInt8], domain: [UInt8]) throws -> Data {
        guard !trustedPublicKeys.isEmpty else {
            throw RulePackError.noTrustAnchor(
                "direct-signed envelope (format 1) requires pinned signing keys")
        }
        // Local length guard. `verify` already established this, but the one
        // function whose contract is "bounds-checked slicing is all that ever
        // touches unverified bytes" must not depend on a caller for its
        // bounds — a later refactor would turn that into an out-of-bounds trap.
        guard bytes.count > Self.headerLength else { throw RulePackError.malformedEnvelope }
        let signature = Data(bytes[8..<Self.headerLength])
        let payload = Data(bytes[Self.headerLength...])
        guard payload.count <= RulePackLimits.maxPayloadBytes else {
            throw RulePackError.payloadTooLarge(payload.count)
        }

        // Verify BEFORE parse. The signed message is domain ‖ payload.
        var message = Data(domain)
        message.append(payload)
        let matched = trustedPublicKeys.first { keyData in
            guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: keyData) else {
                return false // unreachable: validated at init
            }
            return key.isValidSignature(signature, for: message)
        }
        guard let matched else { throw RulePackError.invalidSignature }

        // Revocation reaches direct-pinned keys too — a strictly tightening
        // extra that lets a migrating host kill a compromised legacy key
        // without waiting for the app update that removes the pin.
        let id = Self.keyID(ofRawPublicKey: matched)
        guard !revokedKeyIDs.contains(id) else {
            throw RulePackError.revokedSigningKey(keyID: id)
        }
        return payload
    }

    /// Format 2: `magic ‖ signing pubkey ‖ cert signature ‖ payload signature
    /// ‖ payload`. The chain is: pinned root certifies the signing key, the
    /// signing key (if unrevoked) authenticates `domain ‖ payload`. Returns
    /// the payload only after the whole chain verifies.
    private func verifiedCertifiedPayload(_ bytes: [UInt8], domain: [UInt8]) throws -> Data {
        guard !rootPublicKeys.isEmpty else {
            throw RulePackError.noTrustAnchor(
                "certified envelope (format 2) requires pinned root keys")
        }
        guard bytes.count > Self.certifiedHeaderLength else {
            throw RulePackError.malformedEnvelope
        }
        let signingKeyData = Data(bytes[8..<40])
        let certSignature = Data(bytes[40..<104])
        let packSignature = Data(bytes[104..<Self.certifiedHeaderLength])
        let payload = Data(bytes[Self.certifiedHeaderLength...])
        guard payload.count <= RulePackLimits.maxPayloadBytes else {
            throw RulePackError.payloadTooLarge(payload.count)
        }

        // Certificate: the ROOT must have signed exactly this signing key.
        // The signed message binds the key bytes, so a certificate can never
        // be transplanted onto a different key.
        var certMessage = Data(Self.certificateDomain)
        certMessage.append(signingKeyData)
        guard verifiesUnderAnyRoot(certSignature, message: certMessage) else {
            throw RulePackError.invalidCertificate
        }

        // Revocation: a root-signed certificate for a REVOKED key is dead.
        let id = Self.keyID(ofRawPublicKey: signingKeyData)
        guard !revokedKeyIDs.contains(id) else {
            throw RulePackError.revokedSigningKey(keyID: id)
        }

        // The certified key authenticates the payload. A root signature over a
        // byte string that is not a USABLE key — CryptoKit accepts any 32
        // bytes, so this is really the identity/degenerate-point screen — is
        // an authoring failure, surfaced as the certificate's problem, and the
        // payload is never parsed.
        guard Self.isUsableRawPublicKey(signingKeyData),
              let signingKey = try? Curve25519.Signing.PublicKey(rawRepresentation: signingKeyData) else {
            throw RulePackError.invalidCertificate
        }
        var message = Data(domain)
        message.append(payload)
        guard signingKey.isValidSignature(packSignature, for: message) else {
            throw RulePackError.invalidSignature
        }
        return payload
    }

    private func verifiesUnderAnyRoot(_ signature: Data, message: Data) -> Bool {
        rootPublicKeys.contains { keyData in
            guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: keyData) else {
                return false // unreachable: validated at init
            }
            return key.isValidSignature(signature, for: message)
        }
    }

    /// Steps 3–4 of ``verify(_:minimumVersion:)``, shared by both envelope
    /// formats. `payload` is AUTHENTICATED by the time it reaches here.
    private func parseAndCompile(_ payload: Data, minimumVersion: UInt64) throws -> VerifiedRulePack {
        let pack: RulePack
        do {
            pack = try JSONDecoder().decode(RulePack.self, from: payload)
        } catch {
            throw RulePackError.malformedPayload(
                RulePackText.flattenedAndBounded(String(describing: error)))
        }
        guard pack.formatVersion == RulePack.supportedFormatVersion else {
            throw RulePackError.unsupportedFormatVersion(pack.formatVersion)
        }
        guard pack.version >= 1 else { throw RulePackError.invalidVersion }
        guard pack.version >= minimumVersion else {
            throw RulePackError.staleVersion(version: pack.version, required: minimumVersion)
        }

        // Unknown fields: tolerated (additive format evolution) but never
        // invisible — a smuggled `"disableX"` directive this binary has no
        // concept of surfaces as a finding instead of vanishing silently. The
        // sweep covers NESTED containers too, because a directive smuggled one
        // level down is exactly as inert and exactly as unreported as one at
        // the root. Parsing here is safe: the bytes are already authenticated.
        var findings = RulePack.unknownFieldFindings(in: payload)

        let compiled = try RuleSet.compile(pack)
        findings.append(contentsOf: compiled.findings)
        return VerifiedRulePack(pack: compiled.sanitizedPack, findings: findings, ruleSet: compiled.ruleSet)
    }

    // MARK: - Feed artifacts (provenance + transparency log)

    /// The name every feed artifact binds a signed envelope by: lowercase-hex
    /// SHA-256 of the COMPLETE envelope bytes as published. Content-derived
    /// and computable by anyone; hashing the whole envelope (signatures
    /// included) means the digest names one exact published artifact, not
    /// just its payload.
    public static func envelopeDigest(_ envelope: Data) -> String {
        SHA256.hash(data: envelope).map { String(format: "%02x", $0) }.joined()
    }

    /// Verify a signed provenance envelope FOR a specific pack envelope.
    ///
    /// Same discipline as packs — bounds-checked slicing, the signature chain
    /// (under the provenance domains), and only then a parse — followed by
    /// strict content validation and the BINDING checks: the provenance must
    /// name exactly `packEnvelope`'s digest, that pack must itself verify
    /// (under `minimumVersion`, so the rollback floor cannot be dodged by
    /// arriving with provenance), and the claimed pack version must equal the
    /// verified pack's. Any disagreement is a typed refusal — claimed lineage
    /// cannot be forged for, or transplanted onto, other bytes.
    ///
    /// **Does not verify freshness:** `publishedAtMillis` is signed data;
    /// no clock is consulted (see `RulePackProvenance.swift`).
    ///
    /// The pack is deliberately RE-verified here even if the caller already
    /// verified it: verification is rare, and the alternative — trusting a
    /// caller-supplied `VerifiedRulePack` to correspond to `packEnvelope` —
    /// would let the pair drift apart at exactly the binding this method
    /// exists to prove.
    ///
    /// - Parameter envelope: the signed provenance envelope bytes as received.
    /// - Parameter packEnvelope: the signed PACK envelope bytes the provenance
    ///   claims to describe, exactly as received.
    /// - Parameter minimumVersion: the pack rollback floor, as in
    ///   ``verify(_:minimumVersion:)``.
    public func verifyProvenance(
        _ envelope: Data, forPackEnvelope packEnvelope: Data, minimumVersion: UInt64 = 0
    ) throws -> VerifiedRulePackProvenance {
        let payload = try verifiedPayload(
            envelope, magic: Self.provenanceMagic,
            directDomain: Self.provenanceDomain,
            certifiedDomain: Self.certifiedProvenanceDomain)
        let provenance: RulePackProvenance
        do {
            provenance = try JSONDecoder().decode(RulePackProvenance.self, from: payload)
        } catch {
            throw RulePackError.malformedProvenance(
                RulePackText.flattenedAndBounded(String(describing: error)))
        }
        try provenance.validate()

        // Bound the PACK envelope before hashing it — the same loose bound
        // `verify` applies before materializing, so the digest (the one
        // linear pass over host-supplied bytes here) never runs on an input
        // the pack verifier could not accept anyway.
        guard packEnvelope.count <= Self.certifiedHeaderLength + RulePackLimits.maxPayloadBytes else {
            throw RulePackError.payloadTooLarge(packEnvelope.count)
        }
        guard provenance.packEnvelopeDigest == Self.envelopeDigest(packEnvelope) else {
            throw RulePackError.provenanceMismatch(
                "the provenance names a different pack envelope digest")
        }
        let pack = try verify(packEnvelope, minimumVersion: minimumVersion)
        guard provenance.packVersion == pack.version else {
            throw RulePackError.provenanceMismatch(
                "the provenance claims pack version \(provenance.packVersion); the pack is \(pack.version)")
        }
        let findings = RulePack.unknownFieldFindings(
            in: payload, knownKeysByPath: RulePackProvenance.knownKeysByPath)
        return VerifiedRulePackProvenance(provenance: provenance, pack: pack, findings: findings)
    }

    /// Verify a signed transparency-log envelope.
    ///
    /// Same discipline as packs — bounds-checked slicing, the signature chain
    /// (under the transparency-log domains), and only then a parse — followed
    /// by the log's full integrity validation (contiguous indices, hash links
    /// from the genesis, strictly increasing pack versions). Strict: the
    /// first violation rejects the whole artifact.
    ///
    /// Verification proves internal consistency and origin, NOT that this is
    /// the latest or only view — retain the result and use
    /// ``VerifiedRulePackTransparencyLog/isAppendOnlyExtension(of:)`` against
    /// later logs (see `RulePackTransparencyLog.swift`'s honest limits).
    public func verifyTransparencyLog(_ envelope: Data) throws -> VerifiedRulePackTransparencyLog {
        let payload = try verifiedPayload(
            envelope, magic: Self.transparencyLogMagic,
            directDomain: Self.transparencyLogDomain,
            certifiedDomain: Self.certifiedTransparencyLogDomain)
        let log: RulePackTransparencyLog
        do {
            log = try JSONDecoder().decode(RulePackTransparencyLog.self, from: payload)
        } catch {
            throw RulePackError.malformedTransparencyLog(
                RulePackText.flattenedAndBounded(String(describing: error)))
        }
        let headHash = try log.validatedHeadHash()
        let findings = RulePack.unknownFieldFindings(
            in: payload, knownKeysByPath: RulePackTransparencyLog.knownKeysByPath)
        return VerifiedRulePackTransparencyLog(log: log, headHash: headHash, findings: findings)
    }

    // MARK: - Revocation-list verification

    /// Verify a root-signed revocation list envelope.
    ///
    /// Same discipline as packs — bounds-checked slicing, then the root's
    /// signature over `domain ‖ payload`, and only then a parse. Entry
    /// validation is STRICT: a malformed key ID rejects the whole list,
    /// because silently dropping one would fail to revoke (the fail-OPEN
    /// direction — the opposite of how pack entries degrade).
    ///
    /// - Parameter envelope: the signed revocation-list envelope bytes as
    ///   received, parsed only after the root's signature verifies.
    /// - Parameter minimumVersion: monotonic floor for the list version
    ///   (persist the highest accepted — ``RulePackInstaller`` does — so a
    ///   replayed older list can never resurrect a revoked key). A list AT
    ///   the floor is accepted: redelivery is idempotent.
    /// - Returns: the verified list. Merge its IDs into your accumulated
    ///   revocation set (``VerifiedRulePackRevocationList/merging(_:)``);
    ///   on-device revocation must only ever grow.
    public func verifyRevocationList(
        _ envelope: Data, minimumVersion: UInt64 = 0
    ) throws -> VerifiedRulePackRevocationList {
        guard !rootPublicKeys.isEmpty else {
            throw RulePackError.noTrustAnchor("revocation lists require pinned root keys")
        }
        // Bound before materializing (see `verify`).
        guard envelope.count <= Self.headerLength + RulePackLimits.maxPayloadBytes else {
            throw RulePackError.payloadTooLarge(envelope.count)
        }
        let bytes = [UInt8](envelope)
        guard bytes.count > Self.headerLength else { throw RulePackError.malformedEnvelope }
        guard Array(bytes[0..<7]) == Array(Self.revocationMagic[0..<7]) else {
            throw RulePackError.malformedEnvelope
        }
        guard bytes[7] == Self.revocationMagic[7] else {
            throw RulePackError.unsupportedEnvelopeFormat(bytes[7])
        }
        let signature = Data(bytes[8..<Self.headerLength])
        let payload = Data(bytes[Self.headerLength...])
        guard payload.count <= RulePackLimits.maxPayloadBytes else {
            throw RulePackError.payloadTooLarge(payload.count)
        }

        var message = Data(Self.revocationDomain)
        message.append(payload)
        guard verifiesUnderAnyRoot(signature, message: message) else {
            throw RulePackError.invalidSignature
        }

        let list: RulePackRevocationList
        do {
            list = try JSONDecoder().decode(RulePackRevocationList.self, from: payload)
        } catch {
            throw RulePackError.malformedRevocationList(
                RulePackText.flattenedAndBounded(String(describing: error)))
        }
        guard list.formatVersion == RulePackRevocationList.supportedFormatVersion else {
            throw RulePackError.unsupportedFormatVersion(list.formatVersion)
        }
        guard list.version >= 1 else { throw RulePackError.invalidVersion }
        guard list.version >= minimumVersion else {
            throw RulePackError.staleRevocationList(version: list.version, required: minimumVersion)
        }
        guard list.revokedKeyIDs.count <= RulePackLimits.maxRevokedKeys else {
            throw RulePackError.limitExceeded(
                "revokedKeyIDs: \(list.revokedKeyIDs.count) > \(RulePackLimits.maxRevokedKeys)")
        }
        var ids: Set<String> = []
        for raw in list.revokedKeyIDs {
            let id = raw.lowercased()
            // An ID that could never match a real SHA-256 hex digest must be
            // an error, not an inert entry (see `isWellFormedKeyID`). The
            // quoted text is flattened and scalar-bounded: it is
            // signer-supplied and travels to logs, so it must not be able to
            // forge a log line or balloon through combining marks.
            guard Self.isWellFormedKeyID(id) else {
                throw RulePackError.malformedRevocationList(
                    "key ID is not 64 hex characters: '\(RulePackText.flattenedAndBounded(raw, limit: 80))'")
            }
            ids.insert(id)
        }

        // Unknown top-level fields: the format has no representation for
        // "un-revoke", so an unknown field can only be inert — but it is
        // surfaced, never invisible, same as pack payloads.
        var findings: [RulePackFinding] = []
        if let object = try? JSONSerialization.jsonObject(with: payload),
           let dictionary = object as? [String: Any] {
            for key in dictionary.keys.sorted() where !RulePackRevocationList.knownTopLevelKeys.contains(key) {
                findings.append(RulePackFinding(.unknownField, "unknown top-level field '\(key)' ignored"))
            }
        }
        return VerifiedRulePackRevocationList(version: list.version, revokedKeyIDs: ids, findings: findings)
    }
}

/// The wire model of a root-signed revocation list: signing-key IDs
/// (lowercase-hex SHA-256 of the raw public key, see
/// ``RulePackVerifier/keyID(ofRawPublicKey:)``) that are permanently refused.
///
/// **Guarantees:** the format expresses revocation only — there is no field
/// that could un-revoke a key, extend trust, or alter any other behavior.
/// **Does not guarantee:** delivery. A list revokes nothing until the host
/// feeds it to ``RulePackVerifier/verifyRevocationList(_:minimumVersion:)``
/// and applies the result; author lists CUMULATIVELY (every list carries all
/// IDs ever revoked) so a device that missed one delivery converges on the
/// next.
public struct RulePackRevocationList: Sendable, Codable, Equatable {
    /// The revocation-list schema version this binary understands. Frozen
    /// under the same rule as ``RulePack/supportedFormatVersion``.
    public static let supportedFormatVersion = 1

    public var formatVersion: Int
    /// Monotonic list version. Must be ≥ 1.
    public var version: UInt64
    /// Revoked signing-key IDs.
    public var revokedKeyIDs: [String]

    public init(
        formatVersion: Int = RulePackRevocationList.supportedFormatVersion,
        version: UInt64,
        revokedKeyIDs: [String]
    ) {
        self.formatVersion = formatVersion
        self.version = version
        self.revokedKeyIDs = revokedKeyIDs
    }

    /// Declared, not synthesized, and the unknown-field sweep derives its key
    /// set from it — the same rule ``RulePack`` follows, so a field added to
    /// this format cannot drift out of the sweep and make every legitimate,
    /// correctly-signed list report a spurious `unknownField` on every device.
    /// Noise on the one channel that is supposed to mean "someone smuggled
    /// something" is how that channel stops being read. The list schema is
    /// flat, so unlike a pack it needs no recursive walk.
    enum CodingKeys: String, CodingKey, CaseIterable {
        case formatVersion, version, revokedKeyIDs
    }

    static let knownTopLevelKeys: Set<String> = Set(CodingKeys.allCases.map(\.stringValue))
}

/// A revocation list whose root signature and contents verified. The only way
/// to obtain one is ``RulePackVerifier/verifyRevocationList(_:minimumVersion:)``
/// — no public initializer, so "verified" is enforced by construction.
public struct VerifiedRulePackRevocationList: Sendable, Equatable {
    /// The list's monotonic version.
    public let version: UInt64
    /// The validated, lowercased key IDs.
    public let revokedKeyIDs: Set<String>
    /// Tolerated-but-flagged anomalies (unknown fields). Surface to telemetry.
    public let findings: [RulePackFinding]

    init(version: UInt64, revokedKeyIDs: Set<String>, findings: [RulePackFinding]) {
        self.version = version
        self.revokedKeyIDs = revokedKeyIDs
        self.findings = findings
    }

    /// Union with another verified list: IDs accumulate, the version is the
    /// max. Use this to fold each newly delivered list into the persisted
    /// set — a revocation, once seen, must never regress, even if a vendor
    /// mistakenly ships a non-cumulative list.
    public func merging(_ other: VerifiedRulePackRevocationList) -> VerifiedRulePackRevocationList {
        VerifiedRulePackRevocationList(
            version: max(version, other.version),
            revokedKeyIDs: revokedKeyIDs.union(other.revokedKeyIDs),
            findings: findings + other.findings
        )
    }
}

/// Authoring-side envelope construction. This runs in the pack VENDOR's
/// tooling (a CI job, a signing service) and in tests — the private keys must
/// never ship in an app. Included in the library because it is small, has no
/// secrets of its own, and keeps the envelope layouts in one place so signer
/// and verifier can never drift.
///
/// Operational guidance: keep the ROOT key offline (it signs only signing-key
/// certificates and revocation lists — rare, auditable events); the SIGNING
/// key is the day-to-day pack signer and is disposable by design — rotate by
/// certifying a successor, kill by revocation.
public enum RulePackSigner {

    /// Deterministically encode a pack payload (sorted keys, stable output)
    /// for signing.
    public static func encodePayload(_ pack: RulePack) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(pack)
    }

    /// Build a directly signed (format 1) envelope around raw payload bytes.
    ///
    /// Accepting raw bytes (rather than only a typed ``RulePack``) is
    /// deliberate: signer and verifier then agree on the exact byte string,
    /// and tests can construct signed-but-malformed payloads to prove the
    /// verifier's ordering (signature first, parse second).
    ///
    /// - Parameter payloadJSON: the exact payload bytes to sign and embed;
    ///   they are signed as given, never re-encoded.
    /// - Parameter signingKey: raw 32-byte Ed25519 private key.
    public static func envelope(payloadJSON: Data, signingKey: Data) throws -> Data {
        try directEnvelope(
            magic: RulePackVerifier.magic, domain: RulePackVerifier.signatureDomain,
            payloadJSON: payloadJSON, signingKey: signingKey)
    }

    /// The shared format-1 construction behind every direct-signed artifact:
    /// `magic ‖ signature over domain ‖ payload`. One implementation, so the
    /// authoring layouts cannot drift from the verifier's.
    private static func directEnvelope(
        magic: [UInt8], domain: [UInt8], payloadJSON: Data, signingKey: Data
    ) throws -> Data {
        let key = try privateKey(signingKey)
        var message = Data(domain)
        message.append(payloadJSON)
        let signature = try checkedSignature(of: message, by: key)
        var envelope = Data(magic)
        envelope.append(signature)
        envelope.append(payloadJSON)
        return envelope
    }

    /// Encode and directly sign a typed pack in one step (format 1).
    public static func envelope(for pack: RulePack, signingKey: Data) throws -> Data {
        try envelope(payloadJSON: encodePayload(pack), signingKey: signingKey)
    }

    /// Issue a signing-key certificate: the ROOT key's signature binding a
    /// signing public key into the hierarchy. The result (96 bytes: raw
    /// signing public key ‖ root signature) is a public value — embed it in
    /// every format-2 envelope the signing key produces.
    ///
    /// - Parameters:
    ///   - signingPublicKey: raw 32-byte Ed25519 public key to certify.
    ///   - rootKey: raw 32-byte Ed25519 ROOT private key.
    public static func signingKeyCertificate(signingPublicKey: Data, rootKey: Data) throws -> Data {
        guard RulePackVerifier.isUsableRawPublicKey(signingPublicKey) else {
            throw RulePackError.invalidPublicKey
        }
        let root = try privateKey(rootKey)
        var message = Data(RulePackVerifier.certificateDomain)
        message.append(signingPublicKey)
        let signature = try checkedSignature(of: message, by: root)
        var certificate = Data(signingPublicKey)
        certificate.append(signature)
        return certificate
    }

    /// Build a root-certified (format 2) envelope around raw payload bytes.
    ///
    /// - Parameters:
    ///   - payloadJSON: the exact payload bytes to sign and embed; they are
    ///     signed as given, never re-encoded.
    ///   - signingKey: raw 32-byte Ed25519 SIGNING private key.
    ///   - certificate: the 96-byte output of
    ///     ``signingKeyCertificate(signingPublicKey:rootKey:)`` for exactly
    ///     this signing key. A certificate for any other key throws
    ///     ``RulePackError/invalidCertificate`` — authoring must be loud, not
    ///     produce an envelope every device will refuse.
    public static func envelope(payloadJSON: Data, signingKey: Data, certificate: Data) throws -> Data {
        try certifiedEnvelope(
            magic: RulePackVerifier.magic,
            domain: RulePackVerifier.certifiedSignatureDomain,
            payloadJSON: payloadJSON, signingKey: signingKey, certificate: certificate)
    }

    /// The shared format-2 construction behind every certified artifact:
    /// `magic (format byte 0x02) ‖ certificate ‖ signature over domain ‖
    /// payload`. One implementation, so the authoring layouts cannot drift
    /// from the verifier's.
    private static func certifiedEnvelope(
        magic: [UInt8], domain: [UInt8], payloadJSON: Data, signingKey: Data, certificate: Data
    ) throws -> Data {
        let key = try privateKey(signingKey)
        let certBytes = [UInt8](certificate)
        let expectedLength = RulePackVerifier.publicKeyLength + RulePackVerifier.signatureLength
        guard certBytes.count == expectedLength,
              Data(certBytes[0..<RulePackVerifier.publicKeyLength]) == key.publicKey.rawRepresentation else {
            throw RulePackError.invalidCertificate
        }
        var message = Data(domain)
        message.append(payloadJSON)
        let signature = try checkedSignature(of: message, by: key)
        var envelope = Data(magic[0..<7])
        envelope.append(RulePackVerifier.certifiedFormatVersion)
        envelope.append(certificate)
        envelope.append(signature)
        envelope.append(payloadJSON)
        return envelope
    }

    /// Encode and sign a typed pack under the key hierarchy in one step
    /// (format 2).
    public static func envelope(for pack: RulePack, signingKey: Data, certificate: Data) throws -> Data {
        try envelope(payloadJSON: encodePayload(pack), signingKey: signingKey, certificate: certificate)
    }

    // MARK: Feed artifacts (provenance + transparency log)

    /// Deterministically encode a provenance payload (sorted keys, stable
    /// output) for signing.
    public static func encodeProvenancePayload(_ provenance: RulePackProvenance) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(provenance)
    }

    /// Deterministically encode a transparency-log payload (sorted keys,
    /// stable output) for signing.
    public static func encodeTransparencyLogPayload(_ log: RulePackTransparencyLog) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(log)
    }

    /// Build a directly signed (format 1) provenance envelope around raw
    /// payload bytes. Same raw-bytes rationale as
    /// ``envelope(payloadJSON:signingKey:)``.
    public static func provenanceEnvelope(payloadJSON: Data, signingKey: Data) throws -> Data {
        try directEnvelope(
            magic: RulePackVerifier.provenanceMagic,
            domain: RulePackVerifier.provenanceDomain,
            payloadJSON: payloadJSON, signingKey: signingKey)
    }

    /// Encode and directly sign a typed provenance in one step (format 1).
    public static func provenanceEnvelope(
        for provenance: RulePackProvenance, signingKey: Data
    ) throws -> Data {
        try provenanceEnvelope(
            payloadJSON: encodeProvenancePayload(provenance), signingKey: signingKey)
    }

    /// Build a root-certified (format 2) provenance envelope around raw
    /// payload bytes.
    public static func provenanceEnvelope(
        payloadJSON: Data, signingKey: Data, certificate: Data
    ) throws -> Data {
        try certifiedEnvelope(
            magic: RulePackVerifier.provenanceMagic,
            domain: RulePackVerifier.certifiedProvenanceDomain,
            payloadJSON: payloadJSON, signingKey: signingKey, certificate: certificate)
    }

    /// Encode and sign a typed provenance under the key hierarchy in one
    /// step (format 2).
    public static func provenanceEnvelope(
        for provenance: RulePackProvenance, signingKey: Data, certificate: Data
    ) throws -> Data {
        try provenanceEnvelope(
            payloadJSON: encodeProvenancePayload(provenance),
            signingKey: signingKey, certificate: certificate)
    }

    /// Build a directly signed (format 1) transparency-log envelope around
    /// raw payload bytes.
    public static func transparencyLogEnvelope(payloadJSON: Data, signingKey: Data) throws -> Data {
        try directEnvelope(
            magic: RulePackVerifier.transparencyLogMagic,
            domain: RulePackVerifier.transparencyLogDomain,
            payloadJSON: payloadJSON, signingKey: signingKey)
    }

    /// Encode and directly sign a typed transparency log in one step
    /// (format 1).
    public static func transparencyLogEnvelope(
        for log: RulePackTransparencyLog, signingKey: Data
    ) throws -> Data {
        try transparencyLogEnvelope(
            payloadJSON: encodeTransparencyLogPayload(log), signingKey: signingKey)
    }

    /// Build a root-certified (format 2) transparency-log envelope around raw
    /// payload bytes.
    public static func transparencyLogEnvelope(
        payloadJSON: Data, signingKey: Data, certificate: Data
    ) throws -> Data {
        try certifiedEnvelope(
            magic: RulePackVerifier.transparencyLogMagic,
            domain: RulePackVerifier.certifiedTransparencyLogDomain,
            payloadJSON: payloadJSON, signingKey: signingKey, certificate: certificate)
    }

    /// Encode and sign a typed transparency log under the key hierarchy in
    /// one step (format 2).
    public static func transparencyLogEnvelope(
        for log: RulePackTransparencyLog, signingKey: Data, certificate: Data
    ) throws -> Data {
        try transparencyLogEnvelope(
            payloadJSON: encodeTransparencyLogPayload(log),
            signingKey: signingKey, certificate: certificate)
    }

    /// Encode and root-sign a revocation list.
    ///
    /// - Parameter list: the revocation list to encode and sign.
    /// - Parameter rootKey: raw 32-byte Ed25519 ROOT private key.
    public static func revocationListEnvelope(for list: RulePackRevocationList, rootKey: Data) throws -> Data {
        let root = try privateKey(rootKey)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let payload = try encoder.encode(list)
        var message = Data(RulePackVerifier.revocationDomain)
        message.append(payload)
        let signature = try checkedSignature(of: message, by: root)
        var envelope = Data(RulePackVerifier.revocationMagic)
        envelope.append(signature)
        envelope.append(payload)
        return envelope
    }

    private static func privateKey(_ raw: Data) throws -> Curve25519.Signing.PrivateKey {
        guard let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: raw) else {
            throw RulePackError.invalidSigningKey
        }
        return key
    }

    private static func checkedSignature(
        of message: Data, by key: Curve25519.Signing.PrivateKey
    ) throws -> Data {
        let signature = try key.signature(for: message)
        guard signature.count == RulePackVerifier.signatureLength else {
            // Ed25519 signatures are always 64 bytes; anything else would be
            // a CryptoKit contract change and must be loud, not shipped.
            throw RulePackError.invalidSigningKey
        }
        return signature
    }
}
