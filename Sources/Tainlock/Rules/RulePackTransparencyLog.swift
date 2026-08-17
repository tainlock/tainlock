// SPDX-License-Identifier: Apache-2.0
//
//  RulePackTransparencyLog.swift
//  Tainlock
//
//  The append-only record of every published rule pack: index, pack version,
//  envelope digest, publication time — hash-chained entry to entry (the same
//  tamper-evident design as the audit log, applied to feed releases) and
//  signed as one artifact. An adopter who retains a verified snapshot can
//  prove a later log still contains their history unchanged, which is what
//  defeats a targeted "special pack for one victim" release: serving one
//  adopter a pack the public log never recorded, or rewriting the log after
//  the fact, breaks the append-only comparison against any retained snapshot.
//
//  DESIGN — full-log verification, deliberately. Releases number in the
//  hundreds over the feed's lifetime, so the whole log is re-verified on
//  every read: no Merkle consistency proofs, no partial views, no state to
//  desynchronize. The cap (`RulePackLimits/maxTransparencyLogEntries`) is
//  sized so a full log still fits the payload cap (pinned by test).
//
//  HONEST LIMITS: the log is signed by the feed's SIGNING key (the root stays
//  offline; a per-release root signature would drag it online). A compromised
//  signing key can therefore publish an internally consistent forged log
//  until the key is revoked — what it can NOT do is make that forgery pass
//  ``VerifiedRulePackTransparencyLog/isAppendOnlyExtension(of:)`` against a
//  snapshot an adopter retained from before the compromise, and serving
//  different logs to different adopters is caught the moment they compare
//  heads out of band. Detection, not prevention — the same standing as every
//  hash chain in this package. Retention and comparison are the ADOPTER's
//  actions: an adopter who retains no snapshot has NO split-view protection
//  (the per-artifact guarantees still hold), and a device that never fetches
//  the log loses nothing but this check (the gate is unaffected).
//  Timestamps are signed data, never a verification input.
//

import CryptoKit
import Foundation

/// The wire model of the feed's release log. Data only; verification is
/// strict (any integrity violation rejects the whole artifact).
///
/// **Guarantees:** a verified log has contiguous indices from 0, a valid
/// hash chain from the zero genesis, strictly increasing pack versions, and
/// well-formed digests throughout.
/// **Does not guarantee:** that the log is the LATEST view, or the only one —
/// see the split-view limit in the file header; the compensating control is
/// the adopter's retained snapshot and the append-only comparison.
public struct RulePackTransparencyLog: Sendable, Codable, Equatable {

    /// One published release.
    public struct Entry: Sendable, Codable, Equatable {
        /// Position in the log, starting at 0. Must equal the entry's array
        /// position.
        public var index: UInt64
        /// The released pack's monotonic version. Strictly increasing across
        /// the log.
        public var packVersion: UInt64
        /// Lowercase-hex SHA-256 of the complete signed pack envelope
        /// (``RulePackVerifier/envelopeDigest(_:)``).
        public var packEnvelopeDigest: String
        /// Digest of the release's provenance envelope, when one was
        /// published alongside (they are separate artifacts; see
        /// `RulePackProvenance.swift`).
        public var provenanceEnvelopeDigest: String?
        /// Publication time as integer Unix milliseconds (UTC). Signed data,
        /// never a verification input.
        public var publishedAtMillis: Int64
        /// The previous entry's ``RulePackTransparencyLog/entryHash(of:)``;
        /// ``RulePackTransparencyLog/genesisHash`` for the first entry.
        public var previousEntryHash: String

        public init(
            index: UInt64,
            packVersion: UInt64,
            packEnvelopeDigest: String,
            provenanceEnvelopeDigest: String? = nil,
            publishedAtMillis: Int64,
            previousEntryHash: String
        ) {
            self.index = index
            self.packVersion = packVersion
            self.packEnvelopeDigest = packEnvelopeDigest
            self.provenanceEnvelopeDigest = provenanceEnvelopeDigest
            self.publishedAtMillis = publishedAtMillis
            self.previousEntryHash = previousEntryHash
        }

        enum CodingKeys: String, CodingKey, CaseIterable {
            case index, packVersion, packEnvelopeDigest
            case provenanceEnvelopeDigest, publishedAtMillis, previousEntryHash
        }
    }

    /// The log schema version this binary understands. A payload with a
    /// HIGHER version is rejected outright (fail closed).
    public static let supportedFormatVersion = 1

    /// The `previousEntryHash` of a log's first entry: 64 zeros. A constant,
    /// not a hash of anything — there is nothing before the first release.
    public static let genesisHash = String(repeating: "0", count: 64)

    public var formatVersion: Int
    public var entries: [Entry]

    public init(
        formatVersion: Int = RulePackTransparencyLog.supportedFormatVersion,
        entries: [Entry] = []
    ) {
        self.formatVersion = formatVersion
        self.entries = entries
    }

    enum CodingKeys: String, CodingKey, CaseIterable {
        case formatVersion, entries
    }

    /// Unknown-field sweep schema — same contract as
    /// ``RulePack/knownKeysByPath``, derived from the `CodingKeys` decoding
    /// is driven by.
    static let knownKeysByPath: [String: Set<String>] = [
        "": Set(CodingKeys.allCases.map(\.stringValue)),
        "entries[]": Set(Entry.CodingKeys.allCases.map(\.stringValue)),
    ]

    // MARK: Entry hashing

    /// Domain prefix folded into every entry hash — distinct from every
    /// signature domain, so an entry hash can never be confused with a signed
    /// message (see `RulePackSigning.swift`'s domain-separation rule).
    static let entryHashDomain = Array("tainlock.rulepack.transparency-log.entry.v1\n".utf8)

    /// The hash that chains entries: SHA-256 over a FIXED-WIDTH binary
    /// encoding (domain ‖ index ‖ packVersion ‖ pack digest ‖ provenance
    /// presence byte + digest-or-zeros ‖ publishedAtMillis ‖ previous hash;
    /// integers big-endian). Fixed widths make the encoding injective without
    /// length prefixes; the presence byte keeps "no provenance" distinct from
    /// any real digest. Deliberately reimplementable outside Swift — FEED.md
    /// specifies the layout byte for byte.
    ///
    /// - Throws: ``RulePackError/malformedTransparencyLog(_:)`` if a digest
    ///   field is not exact 64-lowercase-hex — garbage is refused, never
    ///   hashed into a chain that would then look valid.
    public static func entryHash(of entry: Entry) throws -> String {
        var message = Data(entryHashDomain)
        withUnsafeBytes(of: entry.index.bigEndian) { message.append(contentsOf: $0) }
        withUnsafeBytes(of: entry.packVersion.bigEndian) { message.append(contentsOf: $0) }
        message.append(try digestBytes(entry.packEnvelopeDigest, field: "packEnvelopeDigest"))
        if let provenance = entry.provenanceEnvelopeDigest {
            message.append(0x01)
            message.append(try digestBytes(provenance, field: "provenanceEnvelopeDigest"))
        } else {
            message.append(0x00)
            message.append(Data(repeating: 0, count: 32))
        }
        withUnsafeBytes(of: UInt64(bitPattern: entry.publishedAtMillis).bigEndian) {
            message.append(contentsOf: $0)
        }
        message.append(try digestBytes(entry.previousEntryHash, field: "previousEntryHash"))
        return SHA256.hash(data: message).map { String(format: "%02x", $0) }.joined()
    }

    /// Decode an exact 64-lowercase-hex digest, refusing anything else.
    private static func digestBytes(_ hex: String, field: String) throws -> Data {
        guard RulePackVerifier.isWellFormedKeyID(hex) else {
            throw RulePackError.malformedTransparencyLog(
                "\(field) is not 64 lowercase-hex characters: '\(RulePackText.flattenedAndBounded(hex, limit: 80))'")
        }
        var bytes = Data(capacity: 32)
        var high: UInt8?
        for byte in hex.utf8 {
            let nibble: UInt8 = byte <= 0x39 ? byte - 0x30 : byte - 0x61 + 10
            if let h = high {
                bytes.append(h << 4 | nibble)
                high = nil
            } else {
                high = nibble
            }
        }
        return bytes
    }

    // MARK: Authoring

    /// Append one release, computing its index and chain link. Authoring-side
    /// (the feed operator's tooling); the result must still be signed
    /// (``RulePackSigner/transparencyLogEnvelope(for:signingKey:certificate:)``)
    /// before any verifier accepts it.
    ///
    /// - Throws: ``RulePackError/malformedTransparencyLog(_:)`` on a
    ///   malformed digest or a negative timestamp,
    ///   ``RulePackError/invalidVersion`` on a pack version that does not
    ///   extend the log monotonically (the first entry's must be ≥ 1, the
    ///   floor ``validatedHeadHash()`` enforces), and
    ///   ``RulePackError/limitExceeded(_:)`` past the entry cap — authoring
    ///   must be loud, not produce a log every verifier will refuse.
    public func appending(
        packVersion: UInt64,
        packEnvelopeDigest: String,
        provenanceEnvelopeDigest: String? = nil,
        publishedAtMillis: Int64
    ) throws -> RulePackTransparencyLog {
        guard entries.count < RulePackLimits.maxTransparencyLogEntries else {
            throw RulePackError.limitExceeded(
                "entries: \(entries.count) at the transparency-log cap")
        }
        // The same floor the verifier walks from: an empty log's "previous
        // version" is 0, so the first entry must be ≥ 1 here too.
        guard packVersion > (entries.last?.packVersion ?? 0) else {
            throw RulePackError.invalidVersion
        }
        guard publishedAtMillis >= 0 else {
            throw RulePackError.malformedTransparencyLog("publishedAtMillis is negative")
        }
        let previous = try entries.last.map { try Self.entryHash(of: $0) } ?? Self.genesisHash
        let entry = Entry(
            index: UInt64(entries.count),
            packVersion: packVersion,
            packEnvelopeDigest: packEnvelopeDigest,
            provenanceEnvelopeDigest: provenanceEnvelopeDigest,
            publishedAtMillis: publishedAtMillis,
            previousEntryHash: previous)
        // Hash the new entry now so a malformed digest is refused HERE, with
        // the caller's stack, not on the next append.
        _ = try Self.entryHash(of: entry)
        var extended = self
        extended.entries.append(entry)
        return extended
    }

    // MARK: Validation

    /// Full integrity validation, applied to an AUTHENTICATED payload:
    /// contiguous indices, hash links from the genesis, strictly increasing
    /// pack versions, non-negative timestamps. Strict — the first violation
    /// rejects the whole artifact. Returns the head hash (the last entry's
    /// hash; ``genesisHash`` for an empty log).
    func validatedHeadHash() throws -> String {
        guard formatVersion == Self.supportedFormatVersion else {
            throw RulePackError.unsupportedFormatVersion(formatVersion)
        }
        guard entries.count <= RulePackLimits.maxTransparencyLogEntries else {
            throw RulePackError.limitExceeded(
                "entries: \(entries.count) > \(RulePackLimits.maxTransparencyLogEntries)")
        }
        var previousHash = Self.genesisHash
        var previousVersion: UInt64 = 0
        for (position, entry) in entries.enumerated() {
            guard entry.index == UInt64(position) else {
                throw RulePackError.transparencyLogIntegrity(
                    "entry at position \(position) claims index \(entry.index)")
            }
            guard entry.packVersion > previousVersion else {
                throw RulePackError.transparencyLogIntegrity(
                    "pack version \(entry.packVersion) at index \(position) does not increase")
            }
            guard entry.publishedAtMillis >= 0 else {
                throw RulePackError.malformedTransparencyLog(
                    "publishedAtMillis is negative at index \(position)")
            }
            guard entry.previousEntryHash == previousHash else {
                throw RulePackError.transparencyLogIntegrity(
                    "broken hash link at index \(position)")
            }
            previousHash = try Self.entryHash(of: entry)
            previousVersion = entry.packVersion
        }
        return previousHash
    }
}

/// A transparency log whose signature chain verified against a pinned key and
/// whose integrity rules all held. The only way to obtain one is
/// ``RulePackVerifier/verifyTransparencyLog(_:)`` — no public initializer, so
/// "verified" is enforced by construction.
public struct VerifiedRulePackTransparencyLog: Sendable, Equatable {
    /// The validated log, exactly as signed.
    public let log: RulePackTransparencyLog
    /// The last entry's hash (``RulePackTransparencyLog/genesisHash`` for an
    /// empty log). Two adopters comparing this one value out of band compare
    /// their entire histories.
    public let headHash: String
    /// Tolerated-but-flagged anomalies (unknown fields). Surface to telemetry.
    public let findings: [RulePackFinding]

    init(log: RulePackTransparencyLog, headHash: String, findings: [RulePackFinding]) {
        self.log = log
        self.headHash = headHash
        self.findings = findings
    }

    /// Whether the log records a release of the pack envelope with this
    /// digest. ASCII hex case is normalized (hex has one value per
    /// spelling); anything that is not exact 64-hex after lowercasing — a
    /// truncated digest, a confusable spelling — matches nothing, the
    /// fail-closed direction for a lookup key.
    public func includes(packEnvelopeDigest digest: String) -> Bool {
        let normalized = digest.lowercased()
        guard RulePackVerifier.isWellFormedKeyID(normalized) else { return false }
        return log.entries.contains { $0.packEnvelopeDigest == normalized }
    }

    /// Whether this log preserves `older` unchanged as a prefix — the
    /// append-only check. Retain a verified snapshot; when a later log fails
    /// this against it, history was omitted, reordered, or rewritten, even if
    /// the later log's signature is valid (the compromised-signer case).
    /// Equal logs extend each other; entry hashes cover every field, so
    /// entry-wise equality is the exact comparison.
    public func isAppendOnlyExtension(of older: VerifiedRulePackTransparencyLog) -> Bool {
        guard older.log.entries.count <= log.entries.count else { return false }
        return log.entries.starts(with: older.log.entries)
    }
}
