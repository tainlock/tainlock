// SPDX-License-Identifier: Apache-2.0
//
//  Capability.swift
//  Tainlock
//
//  Classifies what an intent can DO. The "lethal trifecta" is the combination
//  of (1) access to private data, (2) exposure to untrusted content, and
//  (3) the ability to externally communicate/act. Tainlock detects when a
//  single agent turn touches all three and forces a deterministic gate.
//

import Foundation

/// A discrete side-effect an intent is capable of producing.
///
/// The developer declares these per-intent. Tainlock uses them — together
/// with the trust level of the data flowing in — to decide when an action
/// is dangerous enough to require confirmation, authentication, or a block.
///
/// The gate decides from the declaration alone. It cannot see what an action
/// really does, so an undeclared side effect is not gated (ASSUMPTIONS.md A1).
public struct Capability: OptionSet, Sendable, Codable, Hashable {
    /// The bit set backing this option set. Each built-in capability is one bit.
    public let rawValue: Int
    /// Creates a capability set from its raw bits.
    public init(rawValue: Int) { self.rawValue = rawValue }

    // — The three legs of the lethal trifecta —

    /// Reads private/sensitive user data (contacts, health, location,
    /// messages, financial records).
    public static let readsPrivateData = Capability(rawValue: 1 << 0)

    /// Ingests content from outside the trust boundary (web, email bodies,
    /// other people's calendar invites, retrieved documents, tool output).
    public static let consumesUntrustedContent = Capability(rawValue: 1 << 1)

    /// Can send data off-device or take an externally-visible action
    /// (send message/email, HTTP request, post, share, payment).
    public static let externalSideEffect = Capability(rawValue: 1 << 2)

    // — Finer-grained capabilities for richer policy —

    /// Mutates persistent local state (writes to the DB, deletes records).
    public static let mutatesLocalState = Capability(rawValue: 1 << 3)

    /// Moves money or makes a purchase.
    public static let financialTransaction = Capability(rawValue: 1 << 4)

    /// Touches another user's data (sharing, multi-account, admin).
    /// Per the routing rule, this is never safe through agent protocols
    /// because the calling identity is the wrong identity.
    public static let crossUserAccess = Capability(rawValue: 1 << 5)

    /// Irreversible (no undo): permanent delete, send-and-forget.
    public static let irreversible = Capability(rawValue: 1 << 6)

    /// The classic lethal trifecta mask.
    public static let lethalTrifecta: Capability =
        [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect]

    /// True when this capability set contains all three trifecta legs.
    public var isLethalTrifecta: Bool {
        contains(.lethalTrifecta)
    }

    /// Every named flag with its stable label, in declaration order. The
    /// single source of truth for rendering a capability set in explain
    /// traces, diagnostics, and enriched error reasons — labels match the
    /// static member names (and the macro plugin's `CapabilityName` table).
    static let namedFlags: [(flag: Capability, name: String)] = [
        (.readsPrivateData, "readsPrivateData"),
        (.consumesUntrustedContent, "consumesUntrustedContent"),
        (.externalSideEffect, "externalSideEffect"),
        (.mutatesLocalState, "mutatesLocalState"),
        (.financialTransaction, "financialTransaction"),
        (.crossUserAccess, "crossUserAccess"),
        (.irreversible, "irreversible"),
    ]

    /// The stable names of the flags in this set, in declaration order —
    /// e.g. `["readsPrivateData", "externalSideEffect"]`. Any bit that is not
    /// a named flag (a rawValue minted outside the vocabulary) is rendered as
    /// `unrecognized(0x…)` rather than silently dropped, so a rendering can
    /// never make a capability set look narrower than it is (fail visible).
    /// Empty for an empty set. Metadata only — never part of a decision.
    public var componentNames: [String] {
        var names: [String] = []
        var covered = Capability()
        for (flag, name) in Self.namedFlags where contains(flag) {
            names.append(name)
            covered.formUnion(flag)
        }
        let unrecognized = subtracting(covered)
        if !unrecognized.isEmpty {
            names.append("unrecognized(0x\(String(unrecognized.rawValue, radix: 16)))")
        }
        return names
    }
}

/// The verdict Tainlock reaches for a given (capabilities × incoming trust).
public enum Disposition: Sendable, Equatable {
    /// Safe to run with no friction.
    case allow

    /// Run, but require explicit user confirmation of the *resolved* action
    /// first (showing the concrete, declassified parameters).
    case confirm(reason: String)

    /// Require device authentication (Face ID / passcode) before running.
    /// Maps to App Intents' `.requiresAuthentication` on a locked device.
    case authenticate(reason: String)

    /// Refuse. The combination is too dangerous to allow under any one-tap
    /// flow; the developer must restructure (e.g. split the intent).
    case deny(reason: String)
}

extension Disposition {
    /// Strictness ranking, ascending: `allow < confirm < authenticate < deny`.
    ///
    /// This is a *strictness* ordering used to combine rules (the strictest
    /// matching disposition wins) and to express adversarial-test expectations
    /// (`mustAtLeast`). It is intentionally **not** a `Comparable`/`==`-consistent
    /// total order: two `.deny` verdicts with different `reason`s share a severity
    /// but are not `==`. Compare severities directly when you mean "at least as
    /// strict as".
    public var severity: Int {
        switch self {
        case .allow: return 0
        case .confirm: return 1
        case .authenticate: return 2
        case .deny: return 3
        }
    }

    /// Returns whichever of two dispositions is stricter (higher `severity`).
    /// Ties resolve to `a` — callers fold left, so the earlier rule is kept.
    public static func strictest(_ a: Disposition, _ b: Disposition) -> Disposition {
        a.severity >= b.severity ? a : b
    }
}

extension Disposition: CustomStringConvertible {
    /// A stable, human-readable label (without the `reason` payload) suitable for
    /// logs and the audit trail. Not localized; not intended for end-user UI.
    public var description: String {
        switch self {
        case .allow: return "allow"
        case .confirm: return "confirm"
        case .authenticate: return "authenticate"
        case .deny: return "deny"
        }
    }
}

extension TrustLevel: CustomStringConvertible {
    /// A stable, human-readable label for logs and audit records.
    public var description: String {
        switch self {
        case .trusted: return "trusted"
        case .userProvided: return "user-provided"
        case .untrusted: return "untrusted"
        }
    }
}
