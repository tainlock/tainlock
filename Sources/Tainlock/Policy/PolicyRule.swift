// SPDX-License-Identifier: Apache-2.0
//
//  PolicyRule.swift
//  Tainlock
//
//  The serializable rule vocabulary behind `PolicyDocument`. Each case names a
//  reviewed built-in `Rule` factory and its typed parameters — DATA, never a
//  closure — so a portable policy can be authored, transmitted, and loaded
//  without ever carrying executable content (Principle 1). `Rule.custom { … }`
//  closures are deliberately NOT representable here (see `PolicyDocument`).
//
//  The wire identifiers (the `rule:` discriminator strings) are a STABLE part of
//  the format: they match the `Rule` factory names one-for-one and must not
//  change within a format version. Renaming one is a breaking change requiring a
//  `policyFormatVersion` bump and a migrator (SPEC.md, API_STABILITY.md).
//

import Foundation

/// One entry in a ``PolicyDocument`` — a built-in rule and its parameters.
///
/// Each case compiles (via ``compiled``) to the identically-named ``Rule``
/// factory, so a document decides exactly as the same rules written in code.
/// `Codable` with a `rule:` string discriminator; decoding an unrecognized
/// discriminator throws ``PolicyFormatError/unsupportedRule(name:)`` (fail
/// closed — a document is never silently loaded with a rule dropped).
public enum PolicyRule: Sendable, Equatable {
    /// See ``Rule/denyLethalTrifecta(reason:)``.
    case denyLethalTrifecta(reason: String)
    /// See ``Rule/confirmExternalEffects(minTrust:)``.
    case confirmExternalEffects(minTrust: TrustLevel)
    /// See ``Rule/authenticateHighStakes()``.
    case authenticateHighStakes
    /// See ``Rule/requireAuthWhenLocked()``.
    case requireAuthWhenLocked
    /// See ``Rule/confusableInputRequiresConfirmation(reason:)``.
    case confusableInputRequiresConfirmation(reason: String)
    /// See ``Rule/structuralInjectionRequiresConfirmation(reason:)``.
    case structuralInjectionRequiresConfirmation(reason: String)
    /// See ``Rule/oversizedInputRequiresConfirmation(reason:)``.
    case oversizedInputRequiresConfirmation(reason: String)
    /// See ``Rule/requiresDurableAudit(for:)``. The capability set is encoded
    /// on the wire as an array of stable capability NAMES (the
    /// `Capability.componentNames` vocabulary), never raw bit masks — a
    /// document must stay reviewable, and an unknown or empty capability list
    /// is refused at decode (fail closed: silently narrowing the protected
    /// set would weaken a deny).
    case requiresDurableAudit(capabilities: Capability)

    // Convenience constructors that fill the built-in default reason, so a
    // document author writes `.denyLethalTrifecta()` exactly as in a `Policy`.

    /// ``denyLethalTrifecta(reason:)`` with the built-in default reason.
    public static func denyLethalTrifecta() -> PolicyRule {
        .denyLethalTrifecta(reason: PolicyRuleDefaults.lethalTrifectaReason)
    }
    /// ``confirmExternalEffects(minTrust:)`` with the built-in default `minTrust`.
    public static func confirmExternalEffects() -> PolicyRule {
        .confirmExternalEffects(minTrust: .trusted)
    }
    /// ``confusableInputRequiresConfirmation(reason:)`` with the default reason.
    public static func confusableInputRequiresConfirmation() -> PolicyRule {
        .confusableInputRequiresConfirmation(reason: PolicyRuleDefaults.confusableInputReason)
    }
    /// ``structuralInjectionRequiresConfirmation(reason:)`` with the default reason.
    public static func structuralInjectionRequiresConfirmation() -> PolicyRule {
        .structuralInjectionRequiresConfirmation(
            reason: PolicyRuleDefaults.structuralInjectionReason)
    }
    /// ``oversizedInputRequiresConfirmation(reason:)`` with the default reason.
    public static func oversizedInputRequiresConfirmation() -> PolicyRule {
        .oversizedInputRequiresConfirmation(reason: PolicyRuleDefaults.oversizedInputReason)
    }

    /// The stable wire discriminator for this rule (matches the `Rule` factory
    /// name). A fixed, exhaustive vocabulary: decoding rejects anything not here.
    enum Identifier: String, Codable, CaseIterable, Sendable {
        case denyLethalTrifecta
        case confirmExternalEffects
        case authenticateHighStakes
        case requireAuthWhenLocked
        case confusableInputRequiresConfirmation
        case structuralInjectionRequiresConfirmation
        case oversizedInputRequiresConfirmation
        case requiresDurableAudit
    }

    /// This entry's wire discriminator.
    var identifier: Identifier {
        switch self {
        case .denyLethalTrifecta: .denyLethalTrifecta
        case .confirmExternalEffects: .confirmExternalEffects
        case .authenticateHighStakes: .authenticateHighStakes
        case .requireAuthWhenLocked: .requireAuthWhenLocked
        case .confusableInputRequiresConfirmation: .confusableInputRequiresConfirmation
        case .structuralInjectionRequiresConfirmation: .structuralInjectionRequiresConfirmation
        case .oversizedInputRequiresConfirmation: .oversizedInputRequiresConfirmation
        case .requiresDurableAudit: .requiresDurableAudit
        }
    }

    /// The compiled built-in ``Rule``. Total — every case maps to a factory.
    public var compiled: Rule {
        switch self {
        case .denyLethalTrifecta(let reason):
            return .denyLethalTrifecta(reason: reason)
        case .confirmExternalEffects(let minTrust):
            return .confirmExternalEffects(minTrust: minTrust)
        case .authenticateHighStakes:
            return .authenticateHighStakes()
        case .requireAuthWhenLocked:
            return .requireAuthWhenLocked()
        case .confusableInputRequiresConfirmation(let reason):
            return .confusableInputRequiresConfirmation(reason: reason)
        case .structuralInjectionRequiresConfirmation(let reason):
            return .structuralInjectionRequiresConfirmation(reason: reason)
        case .oversizedInputRequiresConfirmation(let reason):
            return .oversizedInputRequiresConfirmation(reason: reason)
        case .requiresDurableAudit(let capabilities):
            return .requiresDurableAudit(for: capabilities)
        }
    }
}

// MARK: - Codable

extension PolicyRule: Codable {
    private enum CodingKeys: String, CodingKey {
        case rule          // the discriminator
        case reason        // for the reason-carrying rules
        case minTrust      // for confirmExternalEffects
        case capabilities  // for requiresDurableAudit (array of capability names)
    }

    /// Stable name → flag lookup for the wire capability vocabulary
    /// (the inverse of `Capability.namedFlags`). One source of truth: derived
    /// from the same table that renders `componentNames`.
    private static let capabilityByName: [String: Capability] =
        Dictionary(uniqueKeysWithValues: Capability.namedFlags.map { ($0.name, $0.flag) })

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let raw = try container.decode(String.self, forKey: .rule)
        guard let identifier = Identifier(rawValue: raw) else {
            // Fail closed: an unknown rule name means this binary cannot know
            // what the rule DOES, so the whole document is rejected rather than
            // the rule silently ignored (which could drop a `.deny`).
            throw PolicyFormatError.unsupportedRule(name: raw)
        }
        switch identifier {
        case .denyLethalTrifecta:
            let reason = try container.decodeIfPresent(String.self, forKey: .reason)
            self = .denyLethalTrifecta(reason: reason ?? PolicyRuleDefaults.lethalTrifectaReason)
        case .confirmExternalEffects:
            let minTrust = try container.decodeIfPresent(TrustLevel.self, forKey: .minTrust)
            self = .confirmExternalEffects(minTrust: minTrust ?? .trusted)
        case .authenticateHighStakes:
            self = .authenticateHighStakes
        case .requireAuthWhenLocked:
            self = .requireAuthWhenLocked
        case .confusableInputRequiresConfirmation:
            let reason = try container.decodeIfPresent(String.self, forKey: .reason)
            self = .confusableInputRequiresConfirmation(
                reason: reason ?? PolicyRuleDefaults.confusableInputReason)
        case .structuralInjectionRequiresConfirmation:
            let reason = try container.decodeIfPresent(String.self, forKey: .reason)
            self = .structuralInjectionRequiresConfirmation(
                reason: reason ?? PolicyRuleDefaults.structuralInjectionReason)
        case .oversizedInputRequiresConfirmation:
            let reason = try container.decodeIfPresent(String.self, forKey: .reason)
            self = .oversizedInputRequiresConfirmation(
                reason: reason ?? PolicyRuleDefaults.oversizedInputReason)
        case .requiresDurableAudit:
            // Fail closed on every edge (Principle 3). The capability list is
            // REQUIRED: this rule is a deny, and a guessed or narrowed
            // protected set would weaken it silently.
            //  • missing/empty list → refused (a vacuous deny-nothing rule
            //    makes a document look stricter than it is);
            //  • unknown capability name → refused (this binary cannot know
            //    which actions the author meant to protect).
            let names = try container.decodeIfPresent([String].self, forKey: .capabilities)
            guard let names, !names.isEmpty else {
                throw PolicyFormatError.malformed(
                    reason: "requiresDurableAudit lists no capabilities — an empty "
                        + "protected set is a rule that denies nothing")
            }
            var capabilities = Capability()
            for name in names {
                guard let flag = Self.capabilityByName[name] else {
                    throw PolicyFormatError.malformed(
                        reason: "requiresDurableAudit names unknown capability "
                            + "'\(name)' — refusing rather than narrowing the "
                            + "protected set")
                }
                capabilities.formUnion(flag)
            }
            self = .requiresDurableAudit(capabilities: capabilities)
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(identifier.rawValue, forKey: .rule)
        switch self {
        case .denyLethalTrifecta(let reason),
            .confusableInputRequiresConfirmation(let reason),
            .structuralInjectionRequiresConfirmation(let reason),
            .oversizedInputRequiresConfirmation(let reason):
            try container.encode(reason, forKey: .reason)
        case .confirmExternalEffects(let minTrust):
            try container.encode(minTrust, forKey: .minTrust)
        case .requiresDurableAudit(let capabilities):
            // Names only, and only NAMED flags may travel: an unrecognized bit
            // has no stable wire name, and encoding a lossy subset would emit
            // a document weaker than the in-memory rule — refuse instead.
            let names = capabilities.componentNames
            guard capabilities.rawValue != 0,
                  !names.contains(where: { $0.hasPrefix("unrecognized(") }) else {
                throw EncodingError.invalidValue(capabilities, EncodingError.Context(
                    codingPath: encoder.codingPath,
                    debugDescription: "requiresDurableAudit capabilities must be a "
                        + "non-empty set of named Capability flags; unnamed bits have "
                        + "no stable wire spelling and would serialize lossily"))
            }
            try container.encode(names, forKey: .capabilities)
        case .authenticateHighStakes, .requireAuthWhenLocked:
            break
        }
    }
}

// MARK: - Shared default reasons (single source of truth)

/// The default `reason` text the reason-carrying built-in rules use. Exposed as
/// constants so the ``Rule`` factories and the serializable ``PolicyRule`` share
/// ONE source of truth — a document that omits a reason decodes to exactly the
/// text a code-authored rule would carry. Reasons are attribution metadata only;
/// they never participate in a decision (see ``Rule``).
public enum PolicyRuleDefaults {
    /// Default reason for ``Rule/denyLethalTrifecta(reason:)``.
    public static let lethalTrifectaReason =
        "Untrusted content cannot drive an external action while private data is in scope (lethal trifecta)."
    /// Default reason for ``Rule/confusableInputRequiresConfirmation(reason:)``.
    public static let confusableInputReason =
        "The input contains hidden or look-alike characters commonly used to disguise instructions."
    /// Default reason for ``Rule/structuralInjectionRequiresConfirmation(reason:)``.
    public static let structuralInjectionReason =
        "The input contains a fabricated system/policy block or role-reset template commonly used to hijack an agent."
    /// Default reason for ``Rule/oversizedInputRequiresConfirmation(reason:)``.
    /// Also the reason on the MANDATORY floor `Tainlock.guardAction` applies
    /// for the same signal, so the sheet reads identically whichever path
    /// escalated.
    public static let oversizedInputReason =
        "The input is larger than the scanning limit, so part of it could not be checked for hidden instructions."
}

// MARK: - Errors

/// Why loading a ``PolicyDocument`` failed. Every case is a fail-closed refusal:
/// ``PolicyDocument/load(from:)`` throws rather than return a partial or guessed
/// policy (Principle 3).
public enum PolicyFormatError: Error, Sendable, Equatable {
    /// The bytes are not a decodable policy document (not JSON, or missing the
    /// required `policyFormatVersion`, or a structural type mismatch).
    case malformed(reason: String)
    /// A DIRECT decode saw a version other than the one it accepts. Route the
    /// bytes through ``PolicyDocument/load(from:)`` to migrate or reject cleanly.
    case unsupportedFormatVersion(found: Int, supported: Int)
    /// The document declares a format version newer than this binary understands.
    /// Rejected on purpose — a newer format may carry rules or semantics that
    /// cannot be enforced here, and interpreting the recognized subset would be a
    /// silently weaker policy. Upgrade the library.
    case tooNew(found: Int, supported: Int)
    /// The document is older than the current format and no migrator ships for a
    /// step in the chain from `from` to `to`. (No policy is loaded.)
    case noMigrationPath(from: Int, to: Int)
    /// A migrator ran but failed, or produced output of the wrong version.
    case migrationFailed(from: Int, to: Int, reason: String)
    /// The document names a rule this binary does not implement. Rejected rather
    /// than dropped — a dropped rule could be a `.deny` (fail open).
    case unsupportedRule(name: String)
}

extension PolicyFormatError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .malformed(let reason):
            return "Malformed policy document: \(reason)."
        case .unsupportedFormatVersion(let found, let supported):
            return "Policy document is format v\(found); a direct decode accepts only "
                + "v\(supported). Load it through PolicyDocument.load(from:) to migrate or reject."
        case .tooNew(let found, let supported):
            return "Policy document is format v\(found), newer than this library supports "
                + "(v\(supported)). Upgrade Tainlock to load it — a newer format may carry "
                + "rules this version cannot enforce, so it is refused rather than partly read."
        case .noMigrationPath(let from, let to):
            return "No migration path from policy format v\(from) to v\(to). "
                + "This library ships no migrator for that step; re-author the policy at the "
                + "current format, or use a library version that can migrate it."
        case .migrationFailed(let from, let to, let reason):
            return "Migration of policy format v\(from)→v\(to) failed: \(reason)."
        case .unsupportedRule(let name):
            return "Policy document names an unknown rule '\(name)'. This library does not "
                + "implement it, so the document is rejected (an unknown rule cannot be safely "
                + "ignored — it might be a deny). Upgrade Tainlock or remove the rule."
        }
    }
}

// MARK: - Migration machinery

/// One authored, in-binary migration from an older policy format version to a
/// newer one. Migrations operate on RAW JSON bytes (an older document in, a
/// document stamped at ``to`` out) so a migrator is free to rename fields, split
/// rules, or fill new defaults — transformations a fixed typed shape could not
/// express. Tainlock authors and ships these; hosts never register their own
/// (migration logic is part of the trusted, versioned code, not host-pluggable).
struct PolicyMigration: Sendable {
    /// The version this migrator consumes.
    let from: Int
    /// The version this migrator produces (must be `> from`).
    let to: Int
    /// Transform older bytes into `to`-stamped bytes. May throw; a throw surfaces
    /// as ``PolicyFormatError/migrationFailed(from:to:reason:)``.
    let transform: @Sendable (Data) throws -> Data

    func apply(_ data: Data) throws -> Data {
        do {
            return try transform(data)
        } catch {
            throw PolicyFormatError.migrationFailed(
                from: from, to: to, reason: String(describing: error))
        }
    }
}

/// The ordered set of policy-format migrations this binary ships, plus the
/// version they climb toward. ``standard`` is the production table; the internal
/// initializer lets tests inject a synthetic next-version table to prove the
/// migration path end-to-end before a real second format exists.
struct PolicyMigrationTable: Sendable {
    /// The format version loading climbs to and accepts.
    let currentVersion: Int
    /// Migrations, indexed by their `from` version (at most one per `from`).
    let migrations: [PolicyMigration]

    init(currentVersion: Int, migrations: [PolicyMigration]) {
        self.currentVersion = currentVersion
        self.migrations = migrations
    }

    /// The production table: current version is ``PolicyDocument/currentFormatVersion``
    /// and — v1 being the first shipped format — there are no legacy migrators
    /// yet. When a v2 format lands, its v1→v2 migrator is added HERE (and
    /// `PolicyDocument.currentFormatVersion` is bumped in the same change).
    static let standard = PolicyMigrationTable(
        currentVersion: PolicyDocument.currentFormatVersion,
        migrations: [])

    /// The migrator that consumes version `v`, if one ships.
    func migration(from v: Int) -> PolicyMigration? {
        migrations.first { $0.from == v }
    }
}
