// SPDX-License-Identifier: Apache-2.0
//
//  Tainted.swift
//  Tainlock
//
//  The foundational provenance type. Wraps any value the agent might
//  consume and records WHERE it came from, so downstream code can never
//  accidentally treat attacker-controlled content as a trusted instruction.
//
//  This is the mechanism behind Simon Willison's "lethal trifecta": once a
//  value is tainted, the taint propagates through every transformation, and
//  any sensitive action that consumes tainted data is forced through a gate.
//

import Foundation

/// Where a piece of data originated, ordered from most to least trustworthy.
///
/// `TrustLevel` is `Comparable`: `.trusted < .userProvided < .untrusted`
/// (a higher level means *less* trustworthy, i.e. requires more scrutiny).
public enum TrustLevel: Int, Comparable, Sendable, Codable {
    /// First-party data the developer created or fully controls
    /// (app constants, schema, validated local DB rows the user wrote).
    case trusted = 0

    /// Direct input from the human user in this session
    /// (what they typed/dictated to Siri). Trusted as *intent*,
    /// but still not safe to splice into instructions verbatim.
    case userProvided = 1

    /// Content from outside the trust boundary: emails, web pages,
    /// calendar invites from others, tool outputs, retrieved documents.
    /// MUST be treated as potentially adversarial.
    case untrusted = 2

    public static func < (lhs: TrustLevel, rhs: TrustLevel) -> Bool {
        lhs.rawValue < rhs.rawValue
    }
}

/// A value carrying a provenance label that cannot be silently discarded.
///
/// You cannot read the wrapped value without acknowledging its trust level.
/// Combining tainted values takes the *worst* (highest) trust level — taint
/// is contagious by design, mirroring information-flow control (IFC).
///
/// Reading the payload is deliberately funneled through `unsafeValue` (or the
/// auditable `declassify(_:reason:via:)`) so every untrusted read is greppable
/// in review. There is intentionally **no** `@dynamicMemberLookup`: member
/// access via key path would hand back inner values *stripped of their taint
/// label* with no greppable call site, silently laundering provenance — the
/// exact bypass this type exists to prevent.
public struct Tainted<Value>: Sendable where Value: Sendable {
    /// The trust level this value carries. A value derived from several
    /// tainted inputs carries the worst (highest) of their levels.
    public let trust: TrustLevel

    /// The provenance chain: a human-readable audit trail of where this
    /// value has been. Used by the audit log and by debugging tools.
    public let provenance: [String]

    /// Unicode-evasion signals observed if this value was canonicalized at
    /// ingest (via ``Tainted/untrusted(canonicalizing:origin:using:)``). Empty otherwise. Carried
    /// so a value cleaned at the boundary does not lose its high-risk markers
    /// before they can reach `Tainlock.guardAction`'s `canonicalization:`
    /// argument — the cleaned text no longer contains the evidence, so the
    /// signals must travel with the value, not be recomputed from it.
    public let canonicalizationSignals: Set<CanonicalizationSignal>

    private let value: Value

    /// Wraps `value` with the trust level `trust` and starts its provenance
    /// chain with `origin`.
    ///
    /// The trust level is the caller's declaration. Tainlock does not verify
    /// it: a value labelled more trusted than its real source is gated as the
    /// label says (ASSUMPTIONS.md A2).
    ///
    /// - Parameters:
    ///   - value: the payload to wrap.
    ///   - trust: where the payload came from.
    ///   - origin: a human-readable source description, recorded in
    ///     ``provenance`` and in audit records.
    public init(_ value: Value, trust: TrustLevel, origin: String) {
        self.value = value
        self.trust = trust
        self.provenance = [origin]
        self.canonicalizationSignals = []
    }

    /// Package-scoped so in-package boundaries (e.g. `TainlockDetect`'s
    /// agent/MCP ingestion) can attach a full provenance chain and carried
    /// signals at construction. Deliberately NOT public: outside the package,
    /// provenance grows only through the sanctioned funnels (`map`,
    /// `combined`, `declassify`), so third-party code cannot mint a value
    /// with a fabricated chain.
    package init(
        _ value: Value,
        trust: TrustLevel,
        provenance: [String],
        canonicalizationSignals: Set<CanonicalizationSignal> = []
    ) {
        self.value = value
        self.trust = trust
        self.provenance = provenance
        self.canonicalizationSignals = canonicalizationSignals
    }

    /// Read the value while explicitly acknowledging its trust level.
    /// Naming it `unsafeValue` is deliberate: it should be greppable in
    /// code review. Prefer `redacted(by:)` or `declassify(_:)`.
    public var unsafeValue: Value { value }

    /// Transform the wrapped value, preserving (and appending to) provenance.
    /// The result stays tainted at the same level.
    public func map<NewValue: Sendable>(
        _ origin: String = "map",
        _ transform: (Value) -> NewValue
    ) -> Tainted<NewValue> {
        Tainted<NewValue>(
            transform(value),
            trust: trust,
            provenance: provenance + [origin],
            canonicalizationSignals: canonicalizationSignals
        )
    }

    // MARK: Convenience constructors

    /// Wrap a first-party value the app itself produced (`.trusted`). Use
    /// only for content no external party could have shaped or influenced.
    public static func trusted(_ v: Value, origin: String = "trusted") -> Tainted {
        Tainted(v, trust: .trusted, origin: origin)
    }

    /// Wrap content the user typed or picked directly (`.userProvided`):
    /// human-intended, but not first-party — strict rules (the trifecta deny
    /// included) still treat it as attacker-reachable via social engineering.
    public static func userProvided(_ v: Value, origin: String = "user") -> Tainted {
        Tainted(v, trust: .userProvided, origin: origin)
    }

    /// Wrap attacker-shaped external content (`.untrusted`): emails, web
    /// pages, tool results. Deliberately has NO default origin — the caller
    /// must say where the hostile content came from; it enters provenance.
    public static func untrusted(_ v: Value, origin: String) -> Tainted {
        Tainted(v, trust: .untrusted, origin: origin)
    }
}

extension Tainted where Value == String {
    /// The preferred entry point for untrusted TEXT: canonicalizes the raw
    /// string (invisibles stripped, tag block decoded, NFKC applied — see
    /// ``Canonicalizer``) before wrapping it, records the observed signals in
    /// the provenance chain, and returns them so the caller can hand them to
    /// `Tainlock.guardAction` for policy escalation.
    ///
    /// The wrapped value is the CLEANED text; confusables are detected, not
    /// rewritten. The signals reach the audit log via provenance, but only
    /// the explicit `canonicalization:` argument to `guardAction` lets the
    /// policy act on them — provenance strings are evidence, not inputs.
    public static func untrusted(
        canonicalizing raw: String,
        origin: String,
        using canonicalizer: Canonicalizer = Canonicalizer()
    ) -> (value: Tainted<String>, signals: Set<CanonicalizationSignal>) {
        let result = canonicalizer.canonicalize(raw)
        let note = result.signals.isEmpty
            ? "canonicalized: clean"
            : "canonicalized: \(result.signals.map(\.rawValue).sorted().joined(separator: ", "))"
        let tainted = Tainted(
            result.text,
            trust: .untrusted,
            provenance: [origin, note],
            canonicalizationSignals: result.signals
        )
        return (tainted, result.signals)
    }

    /// Canonicalize untrusted TEXT and wrap it, returning just the value —
    /// the signals ride on it.
    ///
    /// Same canonicalization, same signals, same provenance note as
    /// ``untrusted(canonicalizing:origin:using:)``; the only difference is
    /// the shape of the return. The observed
    /// ``Tainted/canonicalizationSignals`` are carried BY the value, so a
    /// call site that would have discarded the tuple's second element loses
    /// nothing here: hand the value to `guardAction(deriving:)` (or read
    /// `canonicalizationSignals` yourself) and the signals reach the policy.
    ///
    /// Honest limit, unchanged from the tuple spelling: canonicalization
    /// strips Unicode smuggling and DETECTS confusables/bidi — it does not
    /// rewrite them and it is not a semantic sanitizer. The wrapped text is
    /// cleaned, still attacker-shaped, and still `.untrusted`.
    public static func untrusted(
        canonicalized raw: String,
        origin: String,
        using canonicalizer: Canonicalizer = Canonicalizer()
    ) -> Tainted<String> {
        untrusted(canonicalizing: raw, origin: origin, using: canonicalizer).value
    }
}

/// Two tainted values are equal when their trust level, provenance chain, and
/// wrapped value all match. Conditional on `Value: Equatable`; primarily for
/// tests and diffing — equality is **not** a security operation.
extension Tainted: Equatable where Value: Equatable {}

/// Printing a `Tainted` value never discloses the payload.
///
/// Without these conformances Swift falls back to Mirror-based reflection,
/// which prints every stored property — access control included — so a stray
/// `print(tainted)`, a `"\(tainted)"` log interpolation, or a `dump` would
/// hand the raw untrusted text to any log sink with no greppable call site,
/// bypassing the `unsafeValue` funnel this type exists to enforce. The masked
/// rendering keeps what IS safe to show: the trust level and (in the debug
/// form) the developer-authored provenance chain.
///
/// This guards against *accidental* disclosure through logging and string
/// interpolation. It is not memory protection: `unsafeValue` still returns
/// the payload to anyone who writes it, and a debugger can read anything.
extension Tainted: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "Tainted<\(Value.self)>(\(trust), value masked)"
    }

    public var debugDescription: String {
        "Tainted<\(Value.self)>(\(trust), value masked; provenance: \(provenance.joined(separator: " → ")))"
    }

    /// `dump`, playgrounds, and other Mirror clients get the same masking as
    /// `description` — the payload is replaced by a pointer to the sanctioned
    /// reads rather than reflected.
    public var customMirror: Mirror {
        Mirror(
            self,
            children: [
                "trust": trust,
                "provenance": provenance,
                "canonicalizationSignals": canonicalizationSignals,
                "value": "— masked; read via unsafeValue or declassify —",
            ],
            displayStyle: .struct
        )
    }
}

extension Tainted {
    /// Combine two tainted values; the result takes the *worst* trust level
    /// and the merged provenance. This is how taint spreads.
    public func combined<Other: Sendable, Out: Sendable>(
        with other: Tainted<Other>,
        origin: String = "combine",
        _ transform: (Value, Other) -> Out
    ) -> Tainted<Out> {
        Tainted<Out>(
            transform(self.unsafeValue, other.unsafeValue),
            trust: Swift.max(self.trust, other.trust),
            provenance: self.provenance + other.provenance + [origin],
            canonicalizationSignals: self.canonicalizationSignals
                .union(other.canonicalizationSignals)
        )
    }
}

/// Explicit, auditable declassification. The ONLY sanctioned way to lower a
/// value's trust level. Requires you to state a reason and to run the value
/// through a transform that genuinely neutralizes the risk (e.g. a strict parser
/// that returns a typed enum, not free text). The reason is recorded in the
/// returned value's `provenance` chain; it reaches the audit log only once that
/// provenance is passed to
/// ``Tainlock/guardAction(intent:capabilities:inputs:provenance:canonicalization:injectionSignals:floor:binding:budget:egress:consent:summary:perform:)-(_,_,_,_,_,_,_,_,_,_,_,_,(DecisionToken)->Output)``.
///
/// Modeled on the `DECLASSIFY(src, dst)` operation in deterministic
/// information-flow architectures (e.g. the "Trinity" TCB design).
public func declassify<In: Sendable, Out: Sendable>(
    _ tainted: Tainted<In>,
    reason: StaticString,
    via parser: (In) throws -> Out
) rethrows -> Tainted<Out> {
    let parsed = try parser(tainted.unsafeValue)
    var provenance = tainted.provenance + ["declassified: \(reason)"]
    // Declassification CLEARS the typed canonicalization-signal set by design:
    // the developer is explicitly asserting the parser neutralized the risk, and
    // a `.trusted` value that still carried high-risk signals would fire signal-
    // keyed rules (`confusableInputRequiresConfirmation`) AGAINST that audited
    // decision. But the fact that the declassified INPUT carried those signals
    // is forensic evidence — record it in the provenance chain rather than erase
    // it silently, so a parser that only trims (and does not truly neutralize)
    // stays visible in the audit trail, backstopping `Assurance` TLK004.
    if !tainted.canonicalizationSignals.isEmpty {
        let listed = tainted.canonicalizationSignals.map(\.rawValue).sorted()
            .joined(separator: ",")
        provenance.append("declassified-cleared-signals: \(listed)")
    }
    return Tainted<Out>(parsed, trust: .trusted, provenance: provenance)
}
