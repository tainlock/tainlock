// SPDX-License-Identifier: Apache-2.0
//
//  SourceIdentity.swift
//  Sentinel
//
//  Per-source trust attribution for the multi-agent / MCP world. When an app
//  talks to external agents (A2A) or MCP servers, content and tool results
//  arrive from MANY distinct remote parties — and treating them as one
//  undifferentiated "outside" both loses forensically critical attribution
//  and invites the confused-deputy failure: an action initiated by one party
//  executing over data that originated with another, with neither identity
//  recorded.
//
//  `SourceIdentity` names the remote party; `SourceTrustRegistry` maps each
//  declared identity to the trust its content ingests at. Two rules are
//  structural, not configurable:
//    • An external source can never be `.trusted`. `ExternalSourceTrust` has
//      no case that maps to first-party trust, so "my favorite server is
//      first-party" is unrepresentable, not merely discouraged.
//    • An undeclared source is `.untrusted`. The registry's default is the
//      worst level; declaring a source is the only way to raise it, and only
//      as far as `.userProvided`.
//
//  The calling identity and the data-origin identity are DELIBERATELY carried
//  as separate provenance notes (`initiatorNote` vs `dataOriginNote`): the
//  confused-deputy defense is being able to see, in one audit record, that
//  agent A initiated an action over data that came from server B.
//
//  HONEST LIMITS (Principle 2):
//   • A `SourceIdentity` is an ATTRIBUTION LABEL assigned by the integrating
//     code at the boundary — Sentinel performs no cryptographic peer
//     authentication and cannot verify that the remote party IS who the label
//     says. If transport-level identity matters, authenticate the connection
//     (TLS pinning, tokens) and only then mint the label from the verified
//     name.
//   • Sentinel governs the boundary at THIS device/app. It cannot vouch for
//     what a remote agent or server does internally — a vetted source is one
//     whose OPERATOR the developer chose to trust at the `.userProvided`
//     level, not one whose behavior Sentinel has verified.
//

import Foundation

/// The identity of an external party content can arrive from: a peer agent or
/// an MCP-style tool server.
///
/// The identifier is canonicalized at construction (invisibles stripped,
/// tag-block decoded, NFKC — see ``Canonicalizer``) and the observed signals
/// become part of the identity itself: two spellings that canonicalize to the
/// same text but with DIFFERENT signals are different identities. That is the
/// impersonation defense — `"weather"` declared by the developer and
/// `"wea\u{200B}ther"` presented at runtime do not compare equal, so the
/// spoofed spelling can never inherit the declared source's trust or pins; it
/// falls through to the undeclared default (`.untrusted`), the fail-closed
/// direction.
///
/// **Guarantees:** construction is deterministic (same input string, same
/// identity); equality requires the same kind, the same canonical text, and
/// the same canonicalization signals. **Does not guarantee:** that the label
/// corresponds to the actual remote party (see the file header — no peer
/// authentication), nor detection of confusable spellings outside the curated
/// set (`Canonicalizer`'s honest limits apply to the identifier too).
public struct SourceIdentity: Sendable, Hashable {
    /// What kind of external party this is. Deliberately only external kinds:
    /// local/first-party content needs no source attribution — it is labelled
    /// through `Tainted`'s ordinary origins.
    public enum Kind: String, Sendable, Hashable, CaseIterable {
        /// An MCP-style tool server this app connects to.
        case mcpServer = "mcp-server"
        /// A peer agent (agent-to-agent protocols).
        case externalAgent = "external-agent"
    }

    public let kind: Kind

    /// The CANONICALIZED identifier (server name, agent URL, connection id —
    /// whatever stable name the integration uses). An empty identifier is
    /// permitted but almost certainly a caller bug; it names a distinct
    /// identity that nothing legitimate should declare.
    public let identifier: String

    /// What canonicalization observed while cleaning the identifier. Part of
    /// the identity (see the type doc). Non-empty means the raw spelling was
    /// not the canonical one — rendered visibly in ``provenanceLabel`` so an
    /// auditor can tell the spellings apart even though they LOOK identical.
    public let identifierSignals: Set<CanonicalizationSignal>

    /// - Parameters:
    ///   - kind: the kind of external party.
    ///   - identifier: the raw identifier; canonicalized here, deterministically.
    public init(kind: Kind, identifier: String) {
        self.kind = kind
        let result = Canonicalizer().canonicalize(identifier)
        self.identifier = result.text
        self.identifierSignals = result.signals
    }
}

extension SourceIdentity {
    /// Stable, log-safe rendering: `<kind>:<identifier>`, with control
    /// characters flattened to spaces, the identifier bounded (visible
    /// ellipsis past the cap — an attacker-sized identifier must not flood an
    /// audit note), and a visible `⚠[…]` marker naming any canonicalization
    /// signal the identifier carried. Attribution metadata only — never part
    /// of any decision.
    public var provenanceLabel: String {
        var label = "\(kind.rawValue):\(Self.bounded(Self.flattened(identifier)))"
        if !identifierSignals.isEmpty {
            label += " ⚠[\(identifierSignals.map(\.rawValue).sorted().joined(separator: ","))]"
        }
        return label
    }

    /// The provenance note naming this source as where a piece of DATA came
    /// from. Attach it to ingested content (``Tainted`` provenance) so every
    /// downstream audit record can name the data's origin.
    public var dataOriginNote: String { "source: \(provenanceLabel)" }

    /// The provenance note naming this source as the party that INITIATED a
    /// guarded action. Pass it in `guardAction`'s `provenance:` (adapters like
    /// `SentinelFM.ToolCallRequest` do so via `initiatedBy:`). Kept distinct
    /// from ``dataOriginNote`` on purpose — recording the calling identity
    /// and the data-origin identity separately is the confused-deputy
    /// defense.
    public var initiatorNote: String { "initiated-by: \(provenanceLabel)" }

    /// Control characters and Unicode line/paragraph separators become spaces
    /// so an identifier can never forge additional provenance notes or extra
    /// lines of UI text (same rule as the tool-call summary path).
    private static func flattened(_ value: String) -> String {
        String(String.UnicodeScalarView(
            value.unicodeScalars.map {
                switch $0.properties.generalCategory {
                case .control, .lineSeparator, .paragraphSeparator: " "
                default: $0
                }
            }
        ))
    }

    /// Bound BOTH grapheme and scalar count (a combining-mark flood is one
    /// grapheme but unbounded scalars), cutting on a grapheme boundary with a
    /// visible ellipsis.
    private static func bounded(_ value: String) -> String {
        let maxGraphemes = 100, maxScalars = 300
        guard value.count > maxGraphemes || value.unicodeScalars.count > maxScalars else {
            return value
        }
        var out = ""
        for ch in value {
            if out.count >= maxGraphemes { break }
            if out.unicodeScalars.count + ch.unicodeScalars.count > maxScalars { break }
            out.append(ch)
        }
        // ASCII "...", not U+2026. This string can be persisted in a
        // provenance note, and `PersistedTaintFormat.sanitizedNote` canonicalizes
        // on restore — where NFKC folds U+2026 to "..." and the note comes back
        // different from the one that was written. That is exactly the
        // cycle-instability this file already reasoned about when it chose ASCII
        // elsewhere; the truncation marker was the one place it had not been
        // applied.
        return out + "..."
    }
}

extension SourceIdentity: CustomStringConvertible {
    /// Same rendering as ``provenanceLabel`` — there is exactly one way a
    /// source renders, so logs and audit notes can never disagree.
    public var description: String { provenanceLabel }
}

/// The trust a developer may grant a declared external source.
///
/// Deliberately excludes a `.trusted`-equivalent case: first-party trust means
/// "the developer created or fully controls this data", and content that
/// crossed the process boundary from a remote party never qualifies —
/// whatever the developer thinks of the operator. Making the state
/// unrepresentable is the point; a clamp could be forgotten, a missing case
/// cannot.
public enum ExternalSourceTrust: String, Sendable, Hashable, CaseIterable {
    /// The developer reviewed this source's operator and terms and accepts its
    /// content at `.userProvided`: trusted as intent, still never safe to
    /// splice into instructions, and still denied by
    /// `Rule.denyLethalTrifecta()` for trifecta actions. Under
    /// `Policy.strictDefault`, vetting deliberately relaxes very little —
    /// custom rules that distinguish `.userProvided` from `.untrusted` are
    /// where it earns its keep.
    case vetted
    /// Content ingests at `.untrusted` — the same as an undeclared source,
    /// but the declaration itself is valuable: it names the source in the
    /// registry (and, per-source, pins its tools) instead of leaving it
    /// anonymous.
    case unvetted

    /// The `TrustLevel` content from a source with this declaration ingests at.
    public var trustLevel: TrustLevel {
        switch self {
        case .vetted: return .userProvided
        case .unvetted: return .untrusted
        }
    }
}

/// Declared trust per external source, with a fail-closed default.
///
/// Build one at setup with every agent/server the app talks to, hand it to
/// the ingestion boundary (`SentinelDetect.AgentBoundary`), and every piece of
/// content is tainted at its source's declared level.
///
/// **Guarantees:** deterministic — same identity, same answer; an identity
/// with no declaration is `.untrusted`; no declaration can produce
/// `.trusted`; an identifier that carried a high-risk canonicalization signal
/// (tag-block, bidi, confusable — text SHAPED to read differently to a human
/// than to a scanner) is `.untrusted` even if declared vetted, so a
/// look-alike identifier can never be granted trust, not even by the
/// developer's own declaration. **Does not guarantee:** that the identity
/// labels correspond to the actual remote parties (see ``SourceIdentity`` —
/// the integration assigns labels; Sentinel does not authenticate peers).
public struct SourceTrustRegistry: Sendable {
    private let assignments: [SourceIdentity: ExternalSourceTrust]

    /// - Parameter assignments: the declared sources. Immutable by design —
    ///   declare the full set at setup; a source appearing mid-session is
    ///   exactly the case the `.untrusted` default exists for.
    public init(_ assignments: [SourceIdentity: ExternalSourceTrust] = [:]) {
        self.assignments = assignments
    }

    /// The declaration for `source`, if the exact identity was declared.
    /// Attribution metadata (for assurance sweeps and tests); ``trust(of:)``
    /// is the decision surface.
    public func declaredTrust(of source: SourceIdentity) -> ExternalSourceTrust? {
        assignments[source]
    }

    /// The trust level content from `source` ingests at. Fail-closed on every
    /// edge: undeclared → `.untrusted`; declared but the identifier carried a
    /// high-risk canonicalization signal → `.untrusted` (a spoof-shaped name
    /// cannot be vetted); declared but the identifier hit the scan budget →
    /// `.untrusted`; otherwise the declaration's level — which is never
    /// `.trusted`, by ``ExternalSourceTrust``'s construction.
    ///
    /// The oversized case is a COLLISION guard, not a cost guard, and it is
    /// why the check reads ``CanonicalizationSignal/policyRelevant`` rather
    /// than `highRisk` alone. The canonical identifier is this registry's
    /// dictionary KEY. A truncated identifier is a key that no longer
    /// distinguishes the identities that produced it: two sources agreeing on
    /// their first `ScanInputBudget` bytes and differing only past the cut
    /// collapse onto ONE entry, so a vetted source's declaration would answer
    /// for an unvetted one — the same defect class as folding a tool name
    /// before pinning it (see `AgentBoundary`'s exact-bytes rule). No
    /// legitimate source identifier approaches the budget, so refusing the
    /// truncated key costs nothing real and closes the collision without
    /// needing to reason about which spelling arrived first.
    public func trust(of source: SourceIdentity) -> TrustLevel {
        guard source.identifierSignals.isDisjoint(
            with: CanonicalizationSignal.policyRelevant) else {
            return .untrusted
        }
        return assignments[source]?.trustLevel ?? .untrusted
    }
}
