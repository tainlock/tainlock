// SPDX-License-Identifier: Apache-2.0
//
//  RulePackProvenance.swift
//  Sentinel
//
//  Signed provenance for a published rule pack: the pack's auditable lineage
//  — what threat classes it adds, and the id of every corpus case that
//  motivated each addition — as its own signed artifact, bound to the exact
//  pack envelope bytes by SHA-256.
//
//  WHY A SEPARATE ARTIFACT, NOT FIELDS IN THE PACK: the pack payload format
//  is frozen at version 1, and its unknown-field sweep is a low-noise channel
//  that is supposed to mean "someone smuggled something". Provenance fields
//  inside the payload would either trip that channel on every older binary
//  (new fields under format 1) or lock older binaries out entirely (a format
//  bump). A separate signed artifact keeps the pack format quiet and makes
//  provenance independently verifiable by an adopter or auditor who never
//  loads the pack at all. The binding is the digest: a provenance verifies
//  only FOR the exact envelope bytes it names, at the pack version it claims,
//  and only when that pack itself verifies — so lineage cannot be forged for,
//  or transplanted onto, any other bytes.
//
//  HONEST LIMITS: a pack can circulate WITHOUT its provenance — absence is
//  visible (you do not have the artifact), never silent, and verification of
//  the pack itself does not depend on it. `publishedAtMillis` is signed DATA,
//  not a security input: verification renders no freshness verdict (the
//  device clock is not a trustworthy security input; staleness is
//  `RulePackInstaller`'s separately documented job). A valid signature makes
//  the lineage attributable to the key holder, not true — a signer can cite a
//  corpus case that does not motivate the entry; the check that cited IDs
//  exist runs in the feed's authoring CI (see FEED.md), not on-device.
//  Nothing here is consulted by any runtime security decision.
//

import Foundation

/// The wire model of a pack's signed provenance. Data only; strict
/// validation (any invalid field rejects the WHOLE artifact — provenance is
/// an audit record, and partially accepting one would silently change a
/// pack's claimed lineage).
///
/// **Guarantees:** a ``VerifiedRulePackProvenance`` binds these fields to the
/// exact pack envelope bytes named by ``packEnvelopeDigest`` under a
/// signature chain ending at a pinned key.
/// **Does not guarantee:** that the lineage is *accurate* — signing
/// authenticates origin, not editorial truth — or that the artifact is fresh.
public struct RulePackProvenance: Sendable, Codable, Equatable {

    /// One addition class in the pack, traced to the corpus cases that
    /// motivated it (the disclosure→corpus workflow, made auditable
    /// end-to-end; see FEED.md).
    public struct Entry: Sendable, Codable, Equatable {
        /// What this addition covers, one line (attack family, threat class).
        /// 1...``RulePackLimits/maxProvenanceSummaryScalars`` scalars; no
        /// control, separator, or bidi-control characters.
        public var summary: String
        /// The ids of the corpus cases that motivated this entry. At least
        /// one — an untraceable entry defeats the format's purpose. Each id
        /// is a strict ASCII identifier (see
        /// ``RulePackProvenance/isWellFormedCorpusCaseID(_:)``).
        public var corpusCaseIDs: [String]

        public init(summary: String, corpusCaseIDs: [String]) {
            self.summary = summary
            self.corpusCaseIDs = corpusCaseIDs
        }

        // Declared, not synthesized, so the unknown-field sweep can derive
        // this container's schema from the same source decoding uses.
        enum CodingKeys: String, CodingKey, CaseIterable {
            case summary, corpusCaseIDs
        }
    }

    /// The provenance schema version this binary understands. A payload with
    /// a HIGHER version is rejected outright (fail closed); additive
    /// evolution within a version arrives as unknown fields, tolerated and
    /// flagged.
    public static let supportedFormatVersion = 1

    public var formatVersion: Int
    /// The version of the pack this provenance describes. Must equal the
    /// verified pack's own version — a lying value is a
    /// ``RulePackError/provenanceMismatch(_:)``.
    public var packVersion: UInt64
    /// Lowercase-hex SHA-256 of the COMPLETE signed pack envelope bytes
    /// (``RulePackVerifier/envelopeDigest(_:)``). Exact 64-hex shape —
    /// truncated, re-cased, or confusable spellings are refused, so no two
    /// distinct envelopes can share a claimable name.
    public var packEnvelopeDigest: String
    /// Publication time as integer Unix milliseconds (UTC). Chosen over a
    /// platform `Date` encoding so a verifier in any language reads the same
    /// number. Signed data, never a verification input (no freshness
    /// verdict).
    public var publishedAtMillis: Int64
    /// Human-readable record of what threat classes this pack adds.
    /// Multi-line prose (`\n` allowed); other control, separator, and
    /// bidi-control characters are refused; length is scalar-bounded.
    public var changelog: String
    /// The additions, each traced to its motivating corpus cases. May be
    /// empty (a release that only tightens thresholds still has a changelog).
    public var entries: [Entry]

    public init(
        formatVersion: Int = RulePackProvenance.supportedFormatVersion,
        packVersion: UInt64,
        packEnvelopeDigest: String,
        publishedAtMillis: Int64,
        changelog: String,
        entries: [Entry] = []
    ) {
        self.formatVersion = formatVersion
        self.packVersion = packVersion
        self.packEnvelopeDigest = packEnvelopeDigest
        self.publishedAtMillis = publishedAtMillis
        self.changelog = changelog
        self.entries = entries
    }

    enum CodingKeys: String, CodingKey, CaseIterable {
        case formatVersion, packVersion, packEnvelopeDigest
        case publishedAtMillis, changelog, entries
    }

    /// Every key each container defines, addressed by JSON path — the same
    /// unknown-field sweep contract as ``RulePack/knownKeysByPath``, derived
    /// from the `CodingKeys` decoding is driven by so the two cannot drift.
    static let knownKeysByPath: [String: Set<String>] = [
        "": Set(CodingKeys.allCases.map(\.stringValue)),
        "entries[]": Set(Entry.CodingKeys.allCases.map(\.stringValue)),
    ]

    // MARK: Validation

    /// A corpus-case id as the feed publishes them (`EXH-006`, `EGR-039`):
    /// ASCII `[A-Za-z0-9]` first, then `[A-Za-z0-9._-]`, 1 to
    /// ``RulePackLimits/maxCorpusCaseIDBytes`` bytes. Byte-exact ASCII by
    /// design — an id is a lookup key into the corpus, and a spelling the
    /// corpus could never contain must be refused, not stored.
    public static func isWellFormedCorpusCaseID(_ id: String) -> Bool {
        let utf8 = Array(id.utf8)
        guard (1...RulePackLimits.maxCorpusCaseIDBytes).contains(utf8.count) else { return false }
        func isAlphanumeric(_ byte: UInt8) -> Bool {
            (0x30...0x39).contains(byte) || (0x41...0x5A).contains(byte)
                || (0x61...0x7A).contains(byte)
        }
        guard isAlphanumeric(utf8[0]) else { return false }
        return utf8.dropFirst().allSatisfy {
            isAlphanumeric($0) || $0 == 0x2D || $0 == 0x2E || $0 == 0x5F // - . _
        }
    }

    /// The bidi override/embedding/isolate controls refused in provenance
    /// text — the display-forging class. The same nine scalars the
    /// `Canonicalizer` strips and flags as `bidiOverride`; sync is pinned by
    /// test, since the Canonicalizer's set is private to it.
    static let forbiddenBidiScalars: Set<Unicode.Scalar> = [
        "\u{202A}", "\u{202B}", "\u{202C}", "\u{202D}", "\u{202E}",
        "\u{2066}", "\u{2067}", "\u{2068}", "\u{2069}",
    ]

    /// Validate a text field in ONE forward pass over scalars, with an early
    /// stop at the cap — a degenerate grapheme (one base character plus tens
    /// of thousands of combining marks) is bounded work, never a stall (the
    /// mega-grapheme rule). Returns the refusal, or nil if the text is clean.
    ///
    /// - Parameter allowNewlines: `true` for the multi-line changelog,
    ///   `false` for single-line summaries.
    static func textFieldRefusal(
        _ text: String, field: String, maxScalars: Int, allowNewlines: Bool
    ) -> RulePackError? {
        guard !text.isEmpty else {
            return .malformedProvenance("\(field) is empty")
        }
        var count = 0
        for scalar in text.unicodeScalars {
            count += 1
            guard count <= maxScalars else {
                return .limitExceeded("\(field): more than \(maxScalars) scalars")
            }
            if scalar == "\u{000A}" {
                guard allowNewlines else {
                    return .malformedProvenance("\(field) contains a newline")
                }
                continue
            }
            if forbiddenBidiScalars.contains(scalar) {
                return .malformedProvenance(
                    "\(field) contains bidi control U+\(String(scalar.value, radix: 16, uppercase: true))")
            }
            switch scalar.properties.generalCategory {
            case .control, .lineSeparator, .paragraphSeparator:
                return .malformedProvenance(
                    "\(field) contains control character U+\(String(scalar.value, radix: 16, uppercase: true))")
            default:
                continue
            }
        }
        return nil
    }

    /// Full structural validation, applied to an AUTHENTICATED payload.
    /// Strict: the first invalid field rejects the whole artifact.
    func validate() throws {
        guard formatVersion == Self.supportedFormatVersion else {
            throw RulePackError.unsupportedFormatVersion(formatVersion)
        }
        guard packVersion >= 1 else { throw RulePackError.invalidVersion }
        guard RulePackVerifier.isWellFormedKeyID(packEnvelopeDigest) else {
            throw RulePackError.malformedProvenance(
                "packEnvelopeDigest is not 64 lowercase-hex characters")
        }
        guard publishedAtMillis >= 0 else {
            throw RulePackError.malformedProvenance("publishedAtMillis is negative")
        }
        if let refusal = Self.textFieldRefusal(
            changelog, field: "changelog",
            maxScalars: RulePackLimits.maxChangelogScalars, allowNewlines: true) {
            throw refusal
        }
        guard entries.count <= RulePackLimits.maxProvenanceEntries else {
            throw RulePackError.limitExceeded(
                "entries: \(entries.count) > \(RulePackLimits.maxProvenanceEntries)")
        }
        for entry in entries {
            if let refusal = Self.textFieldRefusal(
                entry.summary, field: "entry summary",
                maxScalars: RulePackLimits.maxProvenanceSummaryScalars, allowNewlines: false) {
                throw refusal
            }
            guard !entry.corpusCaseIDs.isEmpty else {
                throw RulePackError.malformedProvenance(
                    "entry '\(RulePackText.flattenedAndBounded(entry.summary, limit: 40))' cites no corpus case")
            }
            guard entry.corpusCaseIDs.count <= RulePackLimits.maxCorpusCaseIDsPerEntry else {
                throw RulePackError.limitExceeded(
                    "corpusCaseIDs: \(entry.corpusCaseIDs.count) > \(RulePackLimits.maxCorpusCaseIDsPerEntry)")
            }
            for id in entry.corpusCaseIDs where !Self.isWellFormedCorpusCaseID(id) {
                throw RulePackError.malformedProvenance(
                    "corpus-case id is not a well-formed ASCII identifier: '\(RulePackText.flattenedAndBounded(id, limit: 80))'")
            }
        }
    }
}

/// A provenance whose signature chain verified against a pinned key, whose
/// contents passed strict validation, and whose binding — envelope digest AND
/// pack version — matched a pack that itself verified. The only way to obtain
/// one is ``RulePackVerifier/verifyProvenance(_:forPackEnvelope:minimumVersion:)``
/// — no public initializer, so "verified" is enforced by construction.
public struct VerifiedRulePackProvenance: Sendable {
    /// The validated provenance, exactly as signed.
    public let provenance: RulePackProvenance
    /// The verified pack the provenance is bound to — verified as part of the
    /// same call, so the pair cannot drift apart.
    public let pack: VerifiedRulePack
    /// Tolerated-but-flagged anomalies in the provenance payload (unknown
    /// fields). Surface to telemetry; an empty list is the healthy case.
    public let findings: [RulePackFinding]

    init(provenance: RulePackProvenance, pack: VerifiedRulePack, findings: [RulePackFinding]) {
        self.provenance = provenance
        self.pack = pack
        self.findings = findings
    }
}
