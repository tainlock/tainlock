// SPDX-License-Identifier: Apache-2.0
//
//  PolicyDocument.swift
//  Tainlock
//
//  The SERIALIZABLE, VERSIONED policy format. `Policy` itself is Swift values
//  (rules are closures), which is the right shape for in-code authoring but
//  cannot cross a storage, config-file, or network boundary. `PolicyDocument`
//  is the portable representation: a `Codable`, version-stamped document over
//  the BUILT-IN rule vocabulary that compiles down to a `Policy`. It is what a
//  host loads from disk / MDM config / a policy service, and it is the artifact
//  a future open standard would describe (see SPEC.md).
//
//  Why a closed vocabulary and not arbitrary code:
//   • Principle 1 (deterministic security path): a portable policy must be pure
//     DATA — never executable content — so loading one can never introduce a
//     code-execution surface, exactly as `RulePack` is data-only. Each entry
//     names a reviewed built-in rule and its typed parameters; there is no field
//     that carries a closure, an expression, or a model call.
//   • Principle 3 (fail closed): loading is fail-closed on EVERY edge. An
//     unknown format version, a missing version, a version newer than this
//     binary understands, an unrecognized rule name, or malformed bytes all
//     RAISE — `load` never returns a partial or guessed policy. Silently
//     dropping an unrecognized rule could drop a `.deny` (fail OPEN); returning
//     an empty policy on malformed input is allow-all (fail OPEN). Both are
//     refused by construction: the only outcomes are a fully-understood policy
//     or a thrown error.
//
//  HONEST LIMITS (Principle 2):
//   • The format covers the BUILT-IN rule vocabulary only. A `Policy` built
//     with `Rule.custom { … }` closures cannot be serialized — closures are
//     code, not data — so the round-trip is `PolicyDocument → Policy`
//     (`compiled()`), never `Policy → PolicyDocument`. Custom rules stay an
//     in-code escape hatch; a portable policy expresses only reviewed built-ins.
//   • This is a FORMAT, not an integrity envelope: there is no signature or MAC
//     over a `PolicyDocument`. Loading a document you did not author trusts
//     whoever supplied the bytes to have supplied a policy you intend to
//     enforce — protect the transport/store the same way you would any config.
//     (Loading a document can only ever produce a policy that enforces the rules
//     it literally names; it cannot weaken taint/budget/audit semantics, which
//     are not policy-controlled — see SPEC.md.)
//   • Version handling is authored, not magic. Older formats migrate only if a
//     migrator for that step ships in this binary (`PolicyMigrationTable`);
//     otherwise loading REJECTS with `PolicyFormatError.noMigrationPath`. A
//     newer format is always rejected (`.tooNew`) — this binary cannot know
//     what a future rule name or field MEANS, and guessing would be a
//     permissive guess.
//

import Foundation

// MARK: - The document

/// A `Codable`, version-stamped policy over the built-in rule vocabulary that
/// compiles to a ``Policy``.
///
/// **Guarantees:** every document carries a ``policyFormatVersion``; ``load(from:)``
/// is deterministic and fail-closed (unknown/missing/too-new version, unknown
/// rule, or malformed bytes all throw ``PolicyFormatError`` — never a partial
/// policy); ``compiled()`` maps each entry to the exact built-in ``Rule`` factory,
/// so a loaded document decides identically to the same rules written in code.
///
/// **Does not guarantee:** serialization of `Rule.custom` closures (unrepresentable
/// — see the file header), integrity of the supplied bytes (no signature/MAC),
/// or that a document's author chose a safe policy (a permissive document
/// compiles to a permissive policy — the format constrains representation, not
/// judgment; ``strictDefault`` is the safe starting point).
///
/// Typical wiring:
///
///     // Author once, in code, and serialize for distribution:
///     let data = try JSONEncoder().encode(PolicyDocument.strictDefault)
///
///     // Load on a later launch / another device / from a config service:
///     let policy = try PolicyDocument.load(from: data).compiled()
///     let tainlock = Tainlock(host: host, policy: policy)
public struct PolicyDocument: Sendable, Equatable, Codable {
    /// The policy-format version THIS binary reads and writes. Bumped only for a
    /// breaking change to the document shape or to a rule's meaning; additive,
    /// backward-compatible evolution (a new rule name, a new optional field)
    /// stays within a version. See SPEC.md for the versioning contract.
    public static let currentFormatVersion = 1

    /// The format version this document is stamped with. After ``load(from:)``
    /// this always equals the loading binary's current version (older inputs are
    /// migrated up before they are accepted); a freshly constructed document is
    /// stamped ``currentFormatVersion``.
    public let policyFormatVersion: Int

    /// The ordered rules. Evaluation is strictest-wins (see ``Policy``), so order
    /// affects only tie-breaking between equally-strict dispositions and the
    /// `decided-by:` attribution — never whether a stricter rule can win.
    public var rules: [PolicyRule]

    /// Build a document from built-in rules; stamped at ``currentFormatVersion``.
    public init(rules: [PolicyRule]) {
        self.policyFormatVersion = Self.currentFormatVersion
        self.rules = rules
    }

    /// Construct at an explicit version — used by ``load(from:using:)`` to stamp a
    /// just-migrated document at the migration table's current version. Internal
    /// on purpose: the public initializer always stamps ``currentFormatVersion``,
    /// so external code cannot mint a document claiming a version this binary
    /// does not actually implement.
    init(formatVersion: Int, rules: [PolicyRule]) {
        self.policyFormatVersion = formatVersion
        self.rules = rules
    }

    /// Compile to the deterministic ``Policy`` the gate consults. Total and
    /// non-failing: every entry was validated at decode time, and each maps to a
    /// reviewed built-in ``Rule`` factory.
    public func compiled() -> Policy {
        Policy(rules: rules.map(\.compiled))
    }

    /// The serialized form of ``Policy/strictDefault`` — the recommended starting
    /// point. Reproducible, and proven in tests to decide identically to
    /// `Policy.strictDefault`.
    public static let strictDefault = PolicyDocument(rules: [
        .denyLethalTrifecta(),
        .confirmExternalEffects(),
        .confusableInputRequiresConfirmation(),
        .structuralInjectionRequiresConfirmation(),
        .oversizedInputRequiresConfirmation(),
        .authenticateHighStakes,
        .requireAuthWhenLocked,
    ])

    // MARK: Codable

    private enum CodingKeys: String, CodingKey {
        case policyFormatVersion, rules
    }

    /// Strict, single-version decode for a DIRECT `JSONDecoder().decode(...)` that
    /// bypasses ``load(from:)``. It accepts only the current format version, so a
    /// direct decode can never silently misread a differently-versioned document
    /// (whose recognized-looking rule names might mean something else). Route
    /// version-mismatched or older documents through ``load(from:)``, which
    /// migrates or rejects with a precise error.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let version = try container.decode(Int.self, forKey: .policyFormatVersion)
        guard version == Self.currentFormatVersion else {
            throw PolicyFormatError.unsupportedFormatVersion(
                found: version, supported: Self.currentFormatVersion)
        }
        self.policyFormatVersion = version
        // `PolicyRule.init(from:)` throws `PolicyFormatError.unsupportedRule` on
        // an unrecognized entry — the whole document is rejected rather than the
        // rule silently dropped (dropping could remove a `.deny`, i.e. fail open).
        self.rules = try container.decode([PolicyRule].self, forKey: .rules)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(policyFormatVersion, forKey: .policyFormatVersion)
        try container.encode(rules, forKey: .rules)
    }

    // MARK: Loading with version handling

    /// Load a serialized policy, handling its format version explicitly:
    /// migrate an older format up to the current one (if a migrator ships), or
    /// reject with a clear ``PolicyFormatError``. Never returns a partial or
    /// guessed policy.
    ///
    /// - `policyFormatVersion == current` → decoded as-is.
    /// - `< current` → migrated step-by-step via the shipped migration table,
    ///   then decoded; if no migrator covers a step,
    ///   ``PolicyFormatError/noMigrationPath(from:to:)``.
    /// - `> current` → ``PolicyFormatError/tooNew(found:supported:)`` (a newer
    ///   format may carry rules or semantics this binary cannot enforce;
    ///   interpreting the recognized subset would be a silently weaker policy).
    /// - missing version / not JSON → ``PolicyFormatError/malformed(reason:)``.
    /// - unrecognized rule name → ``PolicyFormatError/unsupportedRule(name:)``.
    public static func load(from data: Data) throws -> PolicyDocument {
        try load(from: data, using: .standard)
    }

    /// Version-handling load against an explicit migration table. The public
    /// ``load(from:)`` uses ``PolicyMigrationTable/standard``; this seam exists so
    /// the migration machinery is exercised end-to-end in tests (with a synthetic
    /// next-version table) without waiting for a real second format to ship.
    static func load(from data: Data, using table: PolicyMigrationTable) throws -> PolicyDocument {
        let version = try readVersion(from: data)
        if version > table.currentVersion {
            throw PolicyFormatError.tooNew(found: version, supported: table.currentVersion)
        }

        // Migrate the RAW bytes up, one step at a time, until they are stamped at
        // the table's current version. Each migrator is Tainlock-authored and
        // owns rewriting the version field; the final decode re-checks it.
        var bytes = data
        var at = version
        var steps = 0
        while at < table.currentVersion {
            guard let step = table.migration(from: at) else {
                throw PolicyFormatError.noMigrationPath(from: at, to: table.currentVersion)
            }
            // A step that does not strictly advance would loop forever; refuse a
            // mis-authored table rather than hang.
            guard step.to > at else {
                throw PolicyFormatError.migrationFailed(
                    from: step.from, to: step.to,
                    reason: "migration does not advance the version "
                        + "(from \(step.from) to \(step.to))")
            }
            bytes = try step.apply(bytes)
            at = step.to
            steps += 1
            if steps > table.migrations.count {
                // Unreachable with a well-formed table (strictly-increasing `at`
                // consumes each step at most once); a terminating backstop.
                throw PolicyFormatError.migrationFailed(
                    from: version, to: table.currentVersion,
                    reason: "migration chain did not terminate")
            }
        }
        guard at == table.currentVersion else {
            // A migrator overshot the current version.
            throw PolicyFormatError.migrationFailed(
                from: version, to: table.currentVersion,
                reason: "migration produced version \(at), expected \(table.currentVersion)")
        }

        // Decode leniently on version (the strict public `init(from:)` accepts
        // only `currentFormatVersion`, which a test table may exceed), then
        // enforce that the fully-migrated bytes carry exactly the target version.
        // A migrator that failed to stamp its output is caught here.
        let payload: Payload
        do {
            payload = try JSONDecoder().decode(Payload.self, from: bytes)
        } catch let error as PolicyFormatError {
            throw error
        } catch {
            throw PolicyFormatError.malformed(
                reason: "decode failed after migration to v\(table.currentVersion): "
                    + errorSummary(error))
        }
        guard payload.policyFormatVersion == table.currentVersion else {
            throw PolicyFormatError.migrationFailed(
                from: version, to: table.currentVersion,
                reason: "migrated document is stamped v\(payload.policyFormatVersion), "
                    + "expected v\(table.currentVersion)")
        }
        return PolicyDocument(formatVersion: payload.policyFormatVersion, rules: payload.rules)
    }

    /// Read only the version field, leniently, so a malformed or wrong-version
    /// document yields a precise error instead of an opaque decode failure.
    private static func readVersion(from data: Data) throws -> Int {
        let probe: VersionProbe
        do {
            probe = try JSONDecoder().decode(VersionProbe.self, from: data)
        } catch {
            throw PolicyFormatError.malformed(
                reason: "not decodable as a policy document: \(errorSummary(error))")
        }
        guard let version = probe.policyFormatVersion else {
            throw PolicyFormatError.malformed(
                reason: "missing required field 'policyFormatVersion'")
        }
        guard version >= 1 else {
            throw PolicyFormatError.malformed(
                reason: "policyFormatVersion must be a positive integer, found \(version)")
        }
        return version
    }

    /// Version-only probe. `policyFormatVersion` is optional so a document
    /// missing it decodes here (and is reported as malformed) rather than
    /// throwing an uninformative `keyNotFound`.
    private struct VersionProbe: Decodable {
        let policyFormatVersion: Int?
    }

    /// The version-lenient decode used inside ``load(from:using:)`` after
    /// migration. Unlike the public `init(from:)`, it does not gate on the
    /// current version (a test migration table can target a higher version);
    /// `load` enforces the exact expected version around it. Rule decoding still
    /// rejects an unrecognized name via `PolicyRule.init(from:)`.
    private struct Payload: Decodable {
        let policyFormatVersion: Int
        let rules: [PolicyRule]
    }

    /// A short, bounded, deterministic summary of a decode error for messages —
    /// the type and any coding path, never raw input bytes.
    private static func errorSummary(_ error: Error) -> String {
        guard let decodingError = error as? DecodingError else {
            return String(describing: type(of: error))
        }
        switch decodingError {
        case .keyNotFound(let key, _):
            return "missing key '\(key.stringValue)'"
        case .typeMismatch(let type, let ctx):
            return "type mismatch for \(type) at \(codingPath(ctx.codingPath))"
        case .valueNotFound(let type, let ctx):
            return "missing value for \(type) at \(codingPath(ctx.codingPath))"
        case .dataCorrupted(let ctx):
            return "corrupted data at \(codingPath(ctx.codingPath))"
        @unknown default:
            return "decode error"
        }
    }

    private static func codingPath(_ path: [CodingKey]) -> String {
        path.isEmpty ? "<root>" : path.map(\.stringValue).joined(separator: ".")
    }
}
