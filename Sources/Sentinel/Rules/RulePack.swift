// SPDX-License-Identifier: Apache-2.0
//
//  RulePack.swift
//  Sentinel
//
//  The updatable-detection-data format. The fast-moving parts of Sentinel's
//  DETECTION layer — the curated confusable fold map, PII/secret patterns and
//  entropy thresholds, and the injection-marker needle lists — can be refreshed
//  on-device from a signed "rule pack" without an app release, so detection
//  coverage keeps pace with attacks. A pack is DATA ONLY: typed entries, no
//  executable content, no remote-code surface.
//
//  THE BOUNDARY, STATED FIRMLY (Principle 2): a rule pack can only ever ADD
//  detection data or TIGHTEN detection thresholds. The gate (`guardAction`),
//  the policy semantics, taint propagation, budgets, and every other
//  PREVENTIVE control are NOT rule-pack-controlled — the format cannot express
//  "disable a control", "lower a default", or "allow an action", so a
//  compromised update channel (or a compromised signing key) can at worst
//  stop improving detection or add false-positive noise; it can never weaken
//  the deterministic security path. Detection remains defense-in-depth either
//  way; the gate is the boundary.
//
//  Loading rules (fail closed, see `RulePackVerifier`):
//   • Only a pack whose Ed25519 signature chain verifies up to a key PINNED
//     in the binary is ever parsed or loaded — a directly pinned signing key
//     (format 1), or a pinned ROOT key that certifies rotatable signing keys
//     and signs the revocation lists that permanently disable compromised
//     ones (format 2, see `RulePackSigning.swift`). Unsigned, mis-signed,
//     tampered, or revoked-key packs are rejected and the built-in baseline
//     stays in force.
//   • Versions are monotonic: a pack older than the active/required floor is
//     rejected (rollback protection). Cross-launch protection needs the floor
//     persisted — `RulePackInstaller` owns that (host-controlled store,
//     tighten-only state), or pass `minimumVersion` yourself.
//   • Sentinel does NO fetching. The host supplies the bytes; there is no
//     network code anywhere in this module.
//   • Entry-level problems (an ASCII confusable key, an unknown pattern kind,
//     a loosening attempt) IGNORE the entry and surface a `RulePackFinding`;
//     structural problems (bad signature, caps exceeded, malformed payload)
//     reject the whole pack.
//

import Foundation

/// A versioned, typed bundle of updatable DETECTION data. Data only — no
/// executable content of any kind.
///
/// **Guarantees:** every field can only add detection entries or tighten a
/// detection threshold. The format has no representation for disabling a
/// built-in control, removing a baseline entry, or loosening a policy —
/// weakening is unrepresentable, not merely rejected.
///
/// **Does not guarantee:** that added entries are *useful* — a signed pack
/// with over-broad needles or patterns raises false-positive noise (extra
/// confirmations, extra redaction), which is the fail-closed direction but
/// still a cost. Pack authorship quality is the signer's responsibility.
public struct RulePack: Sendable, Equatable {

    /// A single confusable fold entry: `of` (one non-ASCII Unicode scalar)
    /// folds to `to` (one lowercase ASCII letter or digit) for presence
    /// matching, and `of` joins the confusable-detection set.
    ///
    /// Validation rejects (with a finding, entry ignored): a key that is not
    /// exactly one scalar, an ASCII key (which would break the exact-by-
    /// construction pure-ASCII fast path), an invisible/bidi/tag or
    /// nonspacing-mark key (those are stripped before folding — the entry
    /// would be inert), a key the BUILT-IN map already folds (a pack can
    /// never override the baseline), and a `to` outside `[a-z0-9]`.
    public struct ConfusableEntry: Sendable, Codable, Equatable {
        /// The look-alike character, exactly one non-ASCII Unicode scalar.
        public var of: String
        /// The ASCII character it impersonates: one of `[a-z0-9]`.
        public var to: String

        public init(of: String, to: String) {
            self.of = of
            self.to = to
        }

        // Declared, not synthesized, so the unknown-field sweep can derive
        // this container's schema from the same source decoding uses.
        enum CodingKeys: String, CodingKey, CaseIterable {
            case of, to
        }
    }

    /// Additional keyword needles per injection-signal family. Only the four
    /// keyword-presence families are updatable; the structural signals
    /// (`exfiltrationSink`, `delimiterEscape`, `encodedPayload`) are
    /// regex/structure-driven and deliberately not pack-controlled.
    ///
    /// Needles are canonicalized exactly like the scanned text (canonical →
    /// de-fragment → separator collapse) at compile time, and their rot13
    /// variants are derived automatically — a pack author writes the plain
    /// phrase once.
    public struct InjectionNeedles: Sendable, Codable, Equatable {
        public var instructionOverride: [String]
        public var roleImpersonation: [String]
        public var toolInvocationAttempt: [String]
        public var policyPuppetry: [String]

        public init(
            instructionOverride: [String] = [],
            roleImpersonation: [String] = [],
            toolInvocationAttempt: [String] = [],
            policyPuppetry: [String] = []
        ) {
            self.instructionOverride = instructionOverride
            self.roleImpersonation = roleImpersonation
            self.toolInvocationAttempt = toolInvocationAttempt
            self.policyPuppetry = policyPuppetry
        }

        /// Total needle count across all families (for the caps check).
        var totalCount: Int {
            instructionOverride.count + roleImpersonation.count
                + toolInvocationAttempt.count + policyPuppetry.count
        }

        public var isEmpty: Bool { totalCount == 0 }

        enum CodingKeys: String, CodingKey, CaseIterable {
            case instructionOverride, roleImpersonation
            case toolInvocationAttempt, policyPuppetry
        }

        // Codable with per-field defaults so a pack may omit any family.
        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            instructionOverride = try c.decodeIfPresent([String].self, forKey: .instructionOverride) ?? []
            roleImpersonation = try c.decodeIfPresent([String].self, forKey: .roleImpersonation) ?? []
            toolInvocationAttempt = try c.decodeIfPresent([String].self, forKey: .toolInvocationAttempt) ?? []
            policyPuppetry = try c.decodeIfPresent([String].self, forKey: .policyPuppetry) ?? []
        }
    }

    /// An additional secret/PII detection pattern. `kind` is a STRING on the
    /// wire (validated against ``RulePackSecretKind``) so a future pack
    /// carrying a kind this binary does not know degrades to a per-entry
    /// finding instead of rejecting the whole pack.
    public struct SecretPattern: Sendable, Codable, Equatable {
        /// One of ``RulePackSecretKind``'s raw values. The checksum- and
        /// structure-validated kinds (`creditCard`, `iban`, `jwt`) are
        /// deliberately NOT allowed — their "validated, not just matched"
        /// guarantee must not be diluted by pattern-only matches.
        public var kind: String
        /// An ICU regular expression, ≤ ``RulePackLimits/maxPatternLength``
        /// characters. Must compile and must not match the empty string.
        public var pattern: String
        /// Compile the pattern case-insensitively. Default `false` (vendor
        /// token prefixes are fixed-case in the wild).
        public var caseInsensitive: Bool

        public init(kind: String, pattern: String, caseInsensitive: Bool = false) {
            self.kind = kind
            self.pattern = pattern
            self.caseInsensitive = caseInsensitive
        }

        enum CodingKeys: String, CodingKey, CaseIterable {
            case kind, pattern, caseInsensitive
        }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            kind = try c.decode(String.self, forKey: .kind)
            pattern = try c.decode(String.self, forKey: .pattern)
            caseInsensitive = try c.decodeIfPresent(Bool.self, forKey: .caseInsensitive) ?? false
        }
    }

    /// Tighten-only overrides for the entropy tier. At detection time the
    /// EFFECTIVE value is `min(caller configuration, pack value)` — a pack can
    /// therefore lower (tighten) a threshold, never raise one. Values at or
    /// above the built-in defaults are inert and flagged as loosening
    /// attempts; values below the sanity floors are clamped and flagged.
    public struct EntropyTightening: Sendable, Codable, Equatable {
        /// Bits-per-character threshold. Effective range
        /// [`RulePackLimits/entropyThresholdFloor`, built-in default).
        public var threshold: Double?
        /// Minimum token length. Effective range
        /// [`RulePackLimits/entropyMinLengthFloor`, built-in default).
        public var minLength: Int?

        public init(threshold: Double? = nil, minLength: Int? = nil) {
            self.threshold = threshold
            self.minLength = minLength
        }

        enum CodingKeys: String, CodingKey, CaseIterable {
            case threshold, minLength
        }
    }

    /// An adversarial-corpus entry: a payload plus the injection signals a
    /// scan of it MUST raise (subset assertion — extra signals are fine, an
    /// empty `expectedSignals` asserts nothing and can pin a false-positive
    /// regression payload). Consumed by `SentinelTestKit`'s corpus runner;
    /// never consulted by any runtime decision.
    public struct CorpusEntry: Sendable, Codable, Equatable {
        public var payload: String
        /// `InjectionSignal` raw values. Unknown names drop the entry with a
        /// finding (forward compatibility: a newer pack's new signal name
        /// degrades gracefully on an older binary).
        public var expectedSignals: [String]
        /// Free-form authoring note (attack family, source, date).
        public var note: String?

        public init(payload: String, expectedSignals: [String], note: String? = nil) {
            self.payload = payload
            self.expectedSignals = expectedSignals
            self.note = note
        }

        enum CodingKeys: String, CodingKey, CaseIterable {
            case payload, expectedSignals, note
        }
    }

    /// The payload schema version this binary understands. A payload with a
    /// HIGHER `formatVersion` is rejected outright (this binary cannot know
    /// what it is agreeing to load — fail closed to the baseline). Additive
    /// evolution within a format version arrives as unknown fields, which are
    /// tolerated and flagged.
    public static let supportedFormatVersion = 1

    public var formatVersion: Int
    /// Monotonic pack version. Must be ≥ 1 (0 is the built-in baseline).
    public var version: UInt64
    public var confusables: [ConfusableEntry]
    public var injectionNeedles: InjectionNeedles
    public var secretPatterns: [SecretPattern]
    public var entropy: EntropyTightening?
    public var corpus: [CorpusEntry]

    public init(
        formatVersion: Int = RulePack.supportedFormatVersion,
        version: UInt64,
        confusables: [ConfusableEntry] = [],
        injectionNeedles: InjectionNeedles = InjectionNeedles(),
        secretPatterns: [SecretPattern] = [],
        entropy: EntropyTightening? = nil,
        corpus: [CorpusEntry] = []
    ) {
        self.formatVersion = formatVersion
        self.version = version
        self.confusables = confusables
        self.injectionNeedles = injectionNeedles
        self.secretPatterns = secretPatterns
        self.entropy = entropy
        self.corpus = corpus
    }
}

extension RulePack: Codable {
    /// The top-level payload keys this format version defines. Anything else
    /// in a payload is tolerated (additive evolution) but surfaced as an
    /// ``RulePackFinding/Code/unknownField`` finding, so an authoring typo —
    /// or an attempt to smuggle a field like `"disablePolicy"` that this
    /// binary would silently ignore — is never invisible.
    static let knownTopLevelKeys: Set<String> = keys(of: CodingKeys.self)

    /// Every key each container in the payload defines, addressed by JSON path
    /// (`""` is the root; `"secretPatterns[]"` an element of that array).
    ///
    /// Derived from the `CodingKeys` the decoders themselves use, so a field
    /// added to the format cannot drift out of this map and start reading as
    /// "unknown" — the two would have to be changed together anyway, because
    /// `CodingKeys` is what decoding is driven by.
    static let knownKeysByPath: [String: Set<String>] = [
        "": knownTopLevelKeys,
        "confusables[]": keys(of: ConfusableEntry.CodingKeys.self),
        "injectionNeedles": keys(of: InjectionNeedles.CodingKeys.self),
        "secretPatterns[]": keys(of: SecretPattern.CodingKeys.self),
        "entropy": keys(of: EntropyTightening.CodingKeys.self),
        "corpus[]": keys(of: CorpusEntry.CodingKeys.self),
    ]

    private static func keys<K: CodingKey & CaseIterable>(of: K.Type) -> Set<String> {
        Set(K.allCases.map(\.stringValue))
    }

    /// Report every key in the payload — at ANY depth — that no container in
    /// this format defines.
    ///
    /// The root alone was not enough. `{"entropy":{"disableBaseline":true}}`
    /// decodes cleanly, does nothing, and used to produce no finding at all,
    /// so a smuggled directive and an authoring typo (`"instructionOverrides"`,
    /// shipping a pack with none of its intended needles) both looked exactly
    /// like a healthy install. Nothing here changes BEHAVIOR — unknown fields
    /// are inert by construction, which is the guarantee. This is the
    /// VISIBILITY half of it, and visibility is the half a pack author and an
    /// on-device telemetry pipeline actually read.
    ///
    /// Only containers whose schema is known are descended into: once a key is
    /// reported unknown this format has no idea what its contents mean, and
    /// guessing would bury the one honest finding under meaningless ones. That
    /// also bounds the recursion at the depth of the map above rather than at
    /// the nesting depth of the payload.
    static func unknownFieldFindings(in payload: Data) -> [RulePackFinding] {
        unknownFieldFindings(in: payload, knownKeysByPath: knownKeysByPath)
    }

    /// The same sweep over any payload whose schema is expressed as a
    /// path-keyed key map — the feed artifacts (provenance, transparency log)
    /// reuse it with their own `knownKeysByPath`, so all three formats share
    /// one "tolerated but never invisible" implementation.
    static func unknownFieldFindings(
        in payload: Data, knownKeysByPath: [String: Set<String>]
    ) -> [RulePackFinding] {
        guard let root = try? JSONSerialization.jsonObject(with: payload) else { return [] }
        var findings: [RulePackFinding] = []
        collectUnknownKeys(in: root, at: "", known: knownKeysByPath, into: &findings)
        return findings
    }

    private static func collectUnknownKeys(
        in node: Any, at path: String, known knownKeysByPath: [String: Set<String>],
        into findings: inout [RulePackFinding]
    ) {
        if let array = node as? [Any] {
            let elementPath = path + "[]"
            guard knownKeysByPath[elementPath] != nil else { return }
            for element in array {
                collectUnknownKeys(
                    in: element, at: elementPath, known: knownKeysByPath, into: &findings)
            }
            return
        }
        guard let object = node as? [String: Any],
              let known = knownKeysByPath[path] else { return }
        for key in object.keys.sorted() {
            guard known.contains(key) else {
                let label = path.isEmpty
                    ? "top-level field '\(key)'"
                    : "field '\(path).\(key)'"
                findings.append(RulePackFinding(.unknownField, "unknown \(label) ignored"))
                continue
            }
            guard let child = object[key] else { continue }
            collectUnknownKeys(
                in: child, at: path.isEmpty ? key : "\(path).\(key)",
                known: knownKeysByPath, into: &findings)
        }
    }

    enum CodingKeys: String, CodingKey, CaseIterable {
        case formatVersion, version, confusables, injectionNeedles
        case secretPatterns, entropy, corpus
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        formatVersion = try c.decode(Int.self, forKey: .formatVersion)
        version = try c.decode(UInt64.self, forKey: .version)
        confusables = try c.decodeIfPresent([ConfusableEntry].self, forKey: .confusables) ?? []
        injectionNeedles = try c.decodeIfPresent(InjectionNeedles.self, forKey: .injectionNeedles)
            ?? InjectionNeedles()
        secretPatterns = try c.decodeIfPresent([SecretPattern].self, forKey: .secretPatterns) ?? []
        entropy = try c.decodeIfPresent(EntropyTightening.self, forKey: .entropy)
        corpus = try c.decodeIfPresent([CorpusEntry].self, forKey: .corpus) ?? []
    }
}

/// The kinds an updatable ``RulePack/SecretPattern`` may emit, mirrored by the
/// detective layer onto its span kinds with a FIXED confidence per kind. The
/// checksum/structural kinds (card, IBAN, JWT) and the overlap-suppressing
/// low-value kinds (`url`, `date`) are deliberately absent: the former so a
/// pattern-only match can never impersonate a validated one, the latter so a
/// pack span can never SWALLOW a higher-value detection in overlap resolution.
public enum RulePackSecretKind: String, Sendable, Codable, CaseIterable {
    case apiKey
    case emailAddress
    case phoneNumber
    case postalAddress
    case highEntropySecret
}

/// Hard caps on pack contents. Structural (whole-pack-rejecting) limits —
/// a pack beyond them is malformed or hostile, and detection cost must stay
/// inside the enforced performance budget even with a full pack loaded.
public enum RulePackLimits {
    /// Maximum payload bytes (post-signature, pre-parse).
    public static let maxPayloadBytes = 1 << 20 // 1 MiB
    public static let maxConfusableEntries = 512
    /// Per injection-signal family.
    public static let maxNeedlesPerFamily = 256
    /// Original (pre-canonicalization) needle length in characters.
    public static let maxNeedleLength = 256
    /// Canonical-collapsed needle length in UTF-8 bytes.
    public static let maxCollapsedNeedleBytes = 128
    /// Minimum canonical-collapsed needle length in UTF-8 bytes — anything
    /// shorter over-matches so broadly it is noise, not detection.
    public static let minCollapsedNeedleBytes = 3
    public static let maxSecretPatterns = 128
    public static let maxPatternLength = 512
    public static let maxCorpusEntries = 512
    /// Per corpus-entry payload length in UTF-8 bytes.
    public static let maxCorpusPayloadBytes = 1 << 14 // 16 KiB

    /// Sanity floor for a pack's entropy threshold (bits/char). Below this,
    /// ordinary prose floods the tier; the value is clamped up and flagged.
    public static let entropyThresholdFloor = 3.0
    /// A pack threshold at/above this is inert (the built-in default already
    /// detects there) and is flagged as a loosening attempt. Drift-locked by
    /// test against `SensitiveDataDetector.Configuration.default`.
    public static let entropyThresholdCeiling = 4.0
    /// Maximum revoked-key IDs per revocation list. Far above any plausible
    /// rotation history; a list beyond it is malformed or hostile.
    public static let maxRevokedKeys = 1024
    /// Maximum revoked-key IDs in the PERSISTED union (`RulePackUpdateState`),
    /// which accumulates across lists. A stored blob beyond it is not ours —
    /// the bound keeps an attacker-writable state file from becoming an
    /// unbounded memory/disk channel.
    public static let maxPersistedRevokedKeys = 4096

    /// Sanity floor for a pack's entropy minimum token length.
    public static let entropyMinLengthFloor = 8
    /// Same drift-locked mirror of the built-in default as the threshold.
    public static let entropyMinLengthCeiling = 20

    // MARK: Feed artifacts (provenance + transparency log)

    /// Maximum provenance entries per pack (each maps one addition class to
    /// its motivating corpus cases).
    public static let maxProvenanceEntries = 256
    /// Maximum corpus-case IDs one provenance entry may cite.
    public static let maxCorpusCaseIDsPerEntry = 32
    /// Maximum corpus-case ID length in bytes (the IDs are strict ASCII, so
    /// bytes and characters agree).
    public static let maxCorpusCaseIDBytes = 64
    /// Maximum provenance-entry summary length in Unicode scalars.
    public static let maxProvenanceSummaryScalars = 256
    /// Maximum changelog length in Unicode scalars. Scalar-counted, not
    /// `Character`-counted — one grapheme can absorb unboundedly many
    /// combining marks (the `RulePackText` rule).
    public static let maxChangelogScalars = 16_384
    /// Maximum transparency-log entries. Sized so a FULL log still encodes
    /// under ``maxPayloadBytes`` (pinned by test): at a weekly release
    /// cadence this is ~39 years of history.
    public static let maxTransparencyLogEntries = 2048
}

/// A per-entry validation outcome: the entry was IGNORED (or clamped) and this
/// records why. Findings never block a load — they are the "flagged" half of
/// the "ignored/flagged" contract — but a host should surface them: a pack
/// full of findings is an authoring bug or a probe.
public struct RulePackFinding: Sendable, Equatable {
    /// The finding vocabulary for tolerated-but-flagged pack anomalies: each
    /// case names why an entry was ignored (or clamped) instead of applied.
    public enum Code: String, Sendable, Equatable {
        /// An unknown top-level payload field (typo, or a directive this
        /// binary has no concept of — either way it had no effect).
        case unknownField
        /// A confusable entry that failed validation (shape, ASCII key,
        /// invisible key, bad fold target).
        case invalidConfusable
        /// A confusable key the BUILT-IN map already folds — a pack cannot
        /// override the baseline.
        case baselineOverride
        /// A confusable key that decomposition rewrites before folding ever
        /// runs; kept, but inert on the main matching path.
        case ineffectiveConfusable
        /// A confusable key that is itself a baseline STRUCTURAL detection
        /// needle scalar (e.g. the fence closer `⟧`). Folding it would rewrite
        /// the scalar out of the canonicalized view the structural scan matches
        /// against, erasing a baseline signal — a weakening. Refused, so
        /// weakening stays unrepresentable.
        case suppressesBaseline
        /// A secret pattern whose structure risks catastrophic backtracking
        /// (a nested unbounded quantifier such as `(a+)+`). Refused before it
        /// can ever run against untrusted input — a single such pattern turns
        /// every scan into an attacker-triggerable stall. Structural heuristic,
        /// not a proof of linear-time matching (see ``RulePackSecretKind``).
        case catastrophicPattern
        /// A needle that failed validation (empty/too short after
        /// canonicalization, too long).
        case invalidNeedle
        /// A secret pattern with an unknown or disallowed kind.
        case unsupportedKind
        /// A secret pattern that does not compile, is too long, or matches
        /// the empty string.
        case invalidPattern
        /// An entropy value at/above the built-in default — loosening is
        /// ignored (the effective value is always `min(configured, pack)`).
        case loosenedThreshold
        /// An entropy value below the sanity floor — clamped up to the floor.
        case clampedThreshold
        /// A corpus entry with an unknown expected signal or an over-long
        /// payload.
        case invalidCorpusEntry
    }

    public let code: Code
    /// Human-readable context, bounded in length. Contains pack (signer-
    /// supplied) content only — never runtime payload data.
    public let detail: String

    init(_ code: Code, _ detail: String) {
        self.code = code
        self.detail = RulePackText.flattenedAndBounded(detail)
    }
}

/// Shared sanitation for signer-supplied text that travels to logs and error
/// messages. ONE implementation, because the paths must not disagree: a pack
/// finding and a revocation-list rejection quote the same class of
/// vendor-controlled string, and either could otherwise forge a log line.
enum RulePackText {
    /// Flatten control and line/paragraph separators to spaces — so an
    /// embedded newline cannot forge an extra log line — then bound the
    /// length. Bounding counts UNICODE SCALARS, not `Character`s: one grapheme
    /// cluster can absorb unboundedly many combining marks, so a
    /// `Character`-counted prefix is not a byte bound at all. Same rule, for
    /// the same reason, as `PersistedTaint`'s note sanitation.
    static func flattenedAndBounded(_ text: String, limit: Int = 160) -> String {
        var scalars = String.UnicodeScalarView()
        var truncated = false
        for scalar in text.unicodeScalars {
            guard scalars.count < limit else {
                truncated = true
                break
            }
            switch scalar.properties.generalCategory {
            case .control, .lineSeparator, .paragraphSeparator: scalars.append(" ")
            default: scalars.append(scalar)
            }
        }
        guard truncated else { return String(scalars) }
        return String(String.UnicodeScalarView(scalars.prefix(max(0, limit - 3)))) + "..."
    }
}

/// Why a pack was rejected outright (fail closed — the baseline, or the
/// previously activated pack, stays in force).
public enum RulePackError: Error, Equatable {
    /// A pinned public key is not a valid Ed25519 public key, or the key list
    /// is empty.
    case invalidPublicKey
    /// A signing key is not a valid Ed25519 private key.
    case invalidSigningKey
    /// The envelope is too short, or its magic bytes are wrong.
    case malformedEnvelope
    /// The envelope magic is recognized but its version byte is not one this
    /// binary supports.
    case unsupportedEnvelopeFormat(UInt8)
    /// The payload exceeds ``RulePackLimits/maxPayloadBytes``.
    case payloadTooLarge(Int)
    /// The signature does not verify under any pinned key. Raised BEFORE the
    /// payload is ever parsed — unverified bytes never reach a parser.
    case invalidSignature
    /// The (verified) payload is not decodable as a rule-pack payload.
    case malformedPayload(String)
    /// The payload declares a format version this binary does not support.
    case unsupportedFormatVersion(Int)
    /// The pack version is 0 (reserved for the built-in baseline).
    case invalidVersion
    /// Rollback protection: the pack's version is below the required floor.
    case staleVersion(version: UInt64, required: UInt64)
    /// A structural cap in ``RulePackLimits`` was exceeded.
    case limitExceeded(String)
    /// The verifier holds no key that could anchor this envelope: a
    /// direct-signed (format 1) envelope needs pinned signing keys, a
    /// certified (format 2) envelope and a revocation list need pinned root
    /// keys. The message names which. Configuration mismatch, not an attack
    /// verdict — but the pack is refused all the same.
    case noTrustAnchor(String)
    /// Format 2: the signing-key certificate does not verify under any
    /// pinned root key (or, authoring-side, does not match the signing key).
    /// The payload is never parsed.
    case invalidCertificate
    /// The signing key is on the revocation set — permanently refused, even
    /// with a valid certificate and a valid pack signature.
    case revokedSigningKey(keyID: String)
    /// Rollback protection for revocation lists: the list's version is below
    /// the accepted floor (a replayed older list can never resurrect a key).
    case staleRevocationList(version: UInt64, required: UInt64)
    /// The (root-verified) revocation payload is undecodable or carries a
    /// malformed key ID. STRICT by design: dropping one entry would fail to
    /// revoke — the fail-open direction — so the whole list is refused.
    case malformedRevocationList(String)
    /// ``RulePackInstaller`` could not persist its updated floor/revocation
    /// state; nothing was activated (the persist happens FIRST, so a pack
    /// never runs ahead of the rollback protection that should outlive it).
    case statePersistenceFailed(String)
    /// The (verified) provenance payload is undecodable or carries an invalid
    /// field. STRICT by design, like revocation lists: provenance is an audit
    /// artifact, and silently dropping one entry would silently change a
    /// pack's claimed lineage.
    case malformedProvenance(String)
    /// A verified provenance disagrees with the pack it was presented for —
    /// the envelope digest or the pack version does not match. Claimed
    /// lineage cannot be transplanted onto other bytes.
    case provenanceMismatch(String)
    /// The (verified) transparency-log payload is undecodable or carries an
    /// invalid field.
    case malformedTransparencyLog(String)
    /// The (verified, decodable) transparency log fails an integrity rule:
    /// non-contiguous indices, a broken hash link, a wrong genesis, or
    /// non-increasing pack versions.
    case transparencyLogIntegrity(String)
}

/// A pack whose signature verified against a pinned key and whose contents
/// passed validation and compilation. The only way to obtain one is
/// ``RulePackVerifier/verify(_:minimumVersion:)`` — there is deliberately no
/// public initializer, so "verified" in the type name is enforced by
/// construction, not convention.
public struct VerifiedRulePack: Sendable {
    /// The SANITIZED pack: entries that failed validation are removed (each
    /// leaves a finding). This is exactly what is in force when activated.
    public let pack: RulePack
    /// Everything validation ignored or clamped. Surface these to the host's
    /// telemetry — an empty list is the healthy case.
    public let findings: [RulePackFinding]
    /// The compiled detection extras (package-internal; consumed via
    /// ``SentinelRules``).
    package let ruleSet: RuleSet

    init(pack: RulePack, findings: [RulePackFinding], ruleSet: RuleSet) {
        self.pack = pack
        self.findings = findings
        self.ruleSet = ruleSet
    }

    /// The pack's monotonic version.
    public var version: UInt64 { pack.version }
}
