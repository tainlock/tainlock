// SPDX-License-Identifier: Apache-2.0
//
//  PersistedTaint.swift
//  Sentinel
//
//  The persistence boundary for provenance. The memory-poisoning laundering
//  path does not need `declassify` or a model: content an attacker planted is
//  stored this session (a "memory", a note, a cached summary), the app
//  persists only the raw payload, and next session it is loaded as a plain
//  value with no label — untrusted then, first-party now. `PersistedTaint` is
//  the typed envelope that closes that seam for values stored THROUGH it: the
//  trust level, provenance chain, and canonicalization signals are encoded
//  WITH the value and restored on read, so crossing a session boundary never
//  resets taint.
//
//  Decoding is where the adversarial edges live, and every one fails closed:
//  an unrecognized format version, an unrecognized trust label, or ANY
//  structurally missing/unreadable field (the encoder always writes all of
//  them, so an incomplete record was not written intact by this envelope)
//  restores as `.untrusted` — never as a guess; provenance notes read back
//  from storage are canonicalized, flattened, and bounded so bytes on disk
//  cannot forge audit lines or flood audit records; unrecognized signal
//  names inside a well-formed field are dropped from the typed set but
//  preserved as a provenance note (evidence is kept, escalation is not
//  fabricated).
//
//  HONEST LIMITS (Principle 2):
//   • Sentinel can only preserve taint for values stored THROUGH this
//     envelope. Content the app persists raw — `unsafeValue` written to disk,
//     a plain string in UserDefaults or a database column — loses its
//     provenance entirely, and nothing here can find it again on load.
//     `Assurance` SENT009 flags intents that persist agent-derived content
//     without routing it through a taint-preserving envelope.
//   • The envelope is honest storage, not tamper-evident storage: there is no
//     signature or MAC over the record, so an adversary with WRITE access to
//     the store can rewrite `trust` to `.trusted` and the restore will
//     believe it. That adversary — in-process code execution or a mount of
//     the app container — is the same one the threat model already places out
//     of scope for an application-layer boundary (see THREAT_MODEL.md, Scope
//     & assumptions). Protect the store with platform data protection; if the
//     store is shared or otherwise less trusted than the process, restore
//     with `restored(floor: .untrusted)` so the stored label cannot claim
//     better.
//   • Decoding is also, necessarily, a public way to construct a `Tainted`
//     with a stored provenance chain (the package-scoped initializer stays
//     package-scoped for in-process code). Every value that enters through it
//     is greppably marked: `restored()` always appends a
//     `restored-from-persistence` note, so a chain that crossed a storage
//     boundary can never masquerade as a purely in-process one.
//

import Foundation

/// A `Codable` envelope that persists a ``Tainted`` value WITH its trust
/// level, provenance chain, and canonicalization signals, so taint survives a
/// session boundary instead of being laundered by it.
///
/// **Guarantees:** encoding stores the label with the value; decoding is
/// deterministic and fail-closed — an unrecognized format version or trust
/// label restores as `.untrusted`, provenance notes from storage are
/// canonicalized/flattened/bounded before they can reach an audit record, and
/// ``restored(floor:)`` can only tighten (strictest wins), never relax, the
/// stored trust. Printing an envelope never discloses the payload (same
/// masking rule as ``Tainted``).
///
/// **Does not guarantee:** integrity of the store itself (no MAC/signature —
/// an adversary who can rewrite the stored bytes can rewrite the label; see
/// the file header), or anything about values the app persists raw, bypassing
/// the envelope.
///
/// Typical wiring:
///
///     // Storing (this session):
///     let memory = ingested.value.map("summarized for memory") { … }
///     let data = try JSONEncoder().encode(PersistedTaint(memory, store: "agent-memory"))
///
///     // Loading (a later session):
///     let envelope = try JSONDecoder().decode(PersistedTaint<String>.self, from: data)
///     let restored = envelope.restored()   // still .untrusted, provenance intact
///     try await sentinel.guardAction(
///         intent: "actOnMemory", capabilities: caps,
///         inputs: [restored.trust], provenance: restored.provenance,
///         canonicalization: restored.canonicalizationSignals,
///         summary: "…") { … }
public struct PersistedTaint<Value: Codable & Sendable>: Codable, Sendable {
    /// The stored trust level. After a fail-closed decode degradation this is
    /// `.untrusted` regardless of what the bytes claimed.
    public let trust: TrustLevel

    /// The stored provenance chain — sanitized and bounded when it came from
    /// storage, with any decode degradation appended as further notes.
    public let provenance: [String]

    /// The stored canonicalization signals (only names this Sentinel version
    /// recognizes; unrecognized names are preserved as a provenance note).
    public let canonicalizationSignals: Set<CanonicalizationSignal>

    /// The payload. Deliberately not exposed: reading it goes through
    /// ``restored(floor:)`` and then `Tainted`'s greppable funnels.
    private let value: Value

    private enum CodingKeys: String, CodingKey {
        case formatVersion, trust, provenance, canonicalizationSignals, value
    }

    /// Wrap `tainted` for persistence, recording the storage crossing in its
    /// provenance chain (`persisted: <store>`; the label is flattened and
    /// bounded so a dynamic store name cannot forge or flood audit notes).
    ///
    /// - Parameters:
    ///   - tainted: the value to persist, label and all.
    ///   - store: a short human-readable name for where this is being stored
    ///     (e.g. `"agent-memory"`, `"notes-db"`), for the audit trail.
    public init(_ tainted: Tainted<Value>, store: String = "persistent store") {
        self.trust = tainted.trust
        self.provenance = tainted.provenance
            + ["persisted: \(PersistedTaintFormat.sanitizedNote(store))"]
        self.canonicalizationSignals = tainted.canonicalizationSignals
        self.value = tainted.unsafeValue
    }

    /// Rebuild the ``Tainted`` value, appending a `restored-from-persistence`
    /// provenance note so the storage crossing is visible in every downstream
    /// audit record.
    ///
    /// - Parameter floor: the MINIMUM taint of the restored value — the
    ///   result's trust is `max(stored, floor)`, so the parameter can only
    ///   tighten (strictest wins), never launder. Pass `.untrusted` for a
    ///   store other processes can write, or any store whose integrity you do
    ///   not want the label to depend on. The default (`.trusted`) is the
    ///   identity floor: the stored label stands as stored.
    public func restored(floor: TrustLevel = .trusted) -> Tainted<Value> {
        let effective = max(trust, floor)
        var notes = provenance + ["restored-from-persistence"]
        if effective > trust {
            notes.append("persisted-trust-floor: raised \(trust) to \(effective)")
        }
        return Tainted(
            value,
            trust: effective,
            provenance: notes,
            canonicalizationSignals: canonicalizationSignals
        )
    }

    // MARK: - Codable

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(PersistedTaintFormat.version, forKey: .formatVersion)
        try c.encode(trust.rawValue, forKey: .trust)
        try c.encode(provenance, forKey: .provenance)
        try c.encode(
            canonicalizationSignals.map(\.rawValue).sorted(),
            forKey: .canonicalizationSignals)
        try c.encode(value, forKey: .value)
    }

    /// Fail-closed decoding. Only an unreadable PAYLOAD throws (there is then
    /// nothing to restore); every structural anomaly in the LABELS degrades
    /// to the stricter interpretation with a provenance note saying so. The
    /// encoder always writes all five fields, so a record with ANY field
    /// missing or malformed was not written intact by this envelope — and a
    /// record of uncertain integrity does not get to keep a trust claim:
    ///
    ///  - format version missing/unrecognized → `.untrusted`. A future
    ///    envelope version may carry semantics this version cannot check
    ///    (integrity fields, new trust vocabulary); interpreting its label
    ///    anyway would be a guess in the permissive direction.
    ///  - trust missing/unrecognized → `.untrusted`.
    ///  - provenance or signals field missing/unreadable → `.untrusted`, plus
    ///    a note recording the loss. Notes that DO read back are
    ///    canonicalized, control-flattened, and bounded (per note AND per
    ///    chain) so stored bytes cannot forge audit lines or flood audit
    ///    records.
    ///  - unrecognized signal NAMES inside a well-formed field → `.untrusted`,
    ///    plus a bounded note listing them. At the current format version the
    ///    signal vocabulary is CLOSED (see `PublicAPIStabilityTests`), so an
    ///    unknown name is corruption, tampering, or a forward-version record —
    ///    all stricter-resolving. This is deliberately a degradation: some
    ///    policy rules (e.g. `confusableInputRequiresConfirmation`) key on the
    ///    signal set INDEPENDENTLY of trust, so a dropped high-risk signal would
    ///    otherwise remove a `.confirm` — losing protection, not just
    ///    escalation. Failing closed keeps the drop safe AND visible.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.value = try c.decode(Value.self, forKey: .value)

        var degraded = false

        // The encoder writes a chain of at least two notes (an origin plus the
        // `persisted:` crossing). The check below tests only for EMPTY, so a
        // forged single-note chain restores as intact — say so rather than let
        // the sentence read as an enforced minimum. It is not raised to a real
        // two-note requirement because the envelope carries no MAC (the file's
        // stated honest limit): an attacker who can author the blob can author
        // two notes as easily as one, so the check would cost compatibility
        // with any future single-note encoder and buy nothing. Structural
        // decode failure is what this arm actually catches.
        let storedChain = (try? c.decodeIfPresent([String].self, forKey: .provenance)) ?? nil
        var chain: [String]
        if let storedChain, !storedChain.isEmpty {
            chain = PersistedTaintFormat.sanitizedChain(storedChain)
        } else {
            degraded = true
            chain = ["persisted-taint: provenance missing or unreadable — "
                + "restored as untrusted (fail closed)"]
        }

        let version = (try? c.decodeIfPresent(Int.self, forKey: .formatVersion)) ?? nil
        if version != PersistedTaintFormat.version {
            degraded = true
            chain.append(
                "persisted-taint: format version "
                    + (version.map(String.init) ?? "missing")
                    + " unsupported — restored as untrusted (fail closed)")
        }

        let storedTrust = ((try? c.decodeIfPresent(Int.self, forKey: .trust)) ?? nil)
            .flatMap(TrustLevel.init(rawValue:))
        if storedTrust == nil {
            degraded = true
            chain.append(
                "persisted-taint: trust label missing or unrecognized — "
                    + "restored as untrusted (fail closed)")
        }

        let storedSignals =
            (try? c.decodeIfPresent([String].self, forKey: .canonicalizationSignals)) ?? nil
        if storedSignals == nil {
            degraded = true
            chain.append(
                "persisted-taint: signals missing or unreadable — "
                    + "restored as untrusted (fail closed)")
        }
        let rawSignals = storedSignals ?? []
        var known: Set<CanonicalizationSignal> = []
        var unknown: [String] = []
        for raw in rawSignals {
            if let signal = CanonicalizationSignal(rawValue: raw) {
                known.insert(signal)
            } else {
                unknown.append(raw)
            }
        }
        if !unknown.isEmpty {
            // At the current format version the signal vocabulary is closed
            // (asserted by PublicAPIStabilityTests). An unrecognized NAME is
            // therefore corruption, tampering, or a forward-version record this
            // build cannot fully interpret — all three resolve to the stricter
            // disposition. Fail closed: degrade to `.untrusted`, exactly as an
            // unknown trust or format version does. This is load-bearing —
            // `Rule.confusableInputRequiresConfirmation` keys purely on the
            // signal set, so a silently-dropped `bidiOverride`/`mixedScript…`
            // would otherwise remove a `.confirm`, which is losing PROTECTION,
            // not merely escalation.
            degraded = true
            let listed = unknown.prefix(PersistedTaintFormat.maxListedUnknownSignals)
                .map(PersistedTaintFormat.sanitizedNote)
            var note = "persisted-taint: unrecognized signals — restored as "
                + "untrusted (fail closed): "
                + listed.joined(separator: ", ")
            if unknown.count > listed.count {
                note += " (+\(unknown.count - listed.count) more)"
            }
            // The COMPOSED note must re-enter the per-note bound: each listed
            // name is individually bounded, but eight bounded names joined
            // into one note is not — and a note over the cap would truncate
            // on the NEXT cycle instead, breaking cycle-stability. The fold
            // is idempotent, so re-folding the already-folded parts is a
            // no-op beyond the length cut.
            chain.append(PersistedTaintFormat.sanitizedNote(note))
        }

        self.trust = degraded ? .untrusted : (storedTrust ?? .untrusted)
        self.provenance = chain
        // On ANY degradation the label bytes are untrustworthy in the signal
        // dimension too. Seed the restored set with the high-risk signals so a
        // signal-keyed rule (e.g. `confusableInputRequiresConfirmation`, which
        // reads signals INDEPENDENTLY of trust) still fires — otherwise a corrupt
        // or truncated signals field would silently drop a `.confirm` even though
        // trust already failed closed. Union with whatever DID read back, so a
        // partially-recovered record keeps its recognized signals too.
        self.canonicalizationSignals = degraded
            ? known.union(CanonicalizationSignal.highRisk)
            : known
    }
}

/// Printing an envelope never discloses the payload — the same rule, for the
/// same reasons, as ``Tainted``'s masked printing: without these conformances
/// a stray `print`/interpolation/`dump` would reflect every stored property,
/// payload included.
extension PersistedTaint: CustomStringConvertible, CustomDebugStringConvertible,
    CustomReflectable
{
    public var description: String {
        "PersistedTaint<\(Value.self)>(\(trust), value masked)"
    }

    public var debugDescription: String {
        "PersistedTaint<\(Value.self)>(\(trust), value masked; "
            + "provenance: \(provenance.joined(separator: " → ")))"
    }

    public var customMirror: Mirror {
        Mirror(
            self,
            children: [
                "trust": trust,
                "provenance": provenance,
                "canonicalizationSignals": canonicalizationSignals,
                "value": "— masked; read via restored().unsafeValue —",
            ],
            displayStyle: .struct
        )
    }
}

/// Format constants and the note-sanitation fold, outside the generic type
/// (generic types cannot hold static storage, and the fold must be ONE
/// function so bounds can never drift between call sites).
enum PersistedTaintFormat {
    /// The envelope format this Sentinel version writes and reads.
    static let version = 1

    /// Chain bound: head + tail + 1 truncation marker. Keeping both ends
    /// preserves the origin (first notes) AND the recent history (last notes)
    /// under a hostile flood; the split re-enters under the bound, so
    /// sanitizing a sanitized chain is a no-op.
    static let maxChainHead = 32, maxChainTail = 31

    /// How many unrecognized signal names a degradation note lists verbatim.
    static let maxListedUnknownSignals = 8

    /// One provenance note read back from storage: canonicalized (invisibles
    /// stripped, tag block decoded, NFKC — stored bytes get no smuggling
    /// channel into audit renderings), control/line/paragraph separators
    /// flattened to spaces (a note must not forge additional audit lines),
    /// and bounded in grapheme AND scalar count (a combining-mark flood is
    /// one grapheme but unbounded scalars). IDEMPOTENT by construction, so a
    /// persist → restore → persist cycle cannot mutate a note each pass: the
    /// truncation marker is ASCII `"..."` (the typographic `…` would NFKC-fold
    /// to `...` on the next pass, changing the note), and the cut reserves
    /// room for the marker so bounded output re-enters UNDER the caps.
    static func sanitizedNote(_ raw: String) -> String {
        let canonical = Canonicalizer().canonicalize(raw).text
        let flattened = String(String.UnicodeScalarView(
            canonical.unicodeScalars.map {
                switch $0.properties.generalCategory {
                case .control, .lineSeparator, .paragraphSeparator: " "
                default: $0
                }
            }
        ))
        let maxGraphemes = 300, maxScalars = 900
        guard flattened.count > maxGraphemes || flattened.unicodeScalars.count > maxScalars
        else { return flattened }
        let marker = "..." // ASCII on purpose — see the idempotence note above.
        var out = ""
        for ch in flattened {
            if out.count >= maxGraphemes - marker.count { break }
            if out.unicodeScalars.count + ch.unicodeScalars.count
                > maxScalars - marker.unicodeScalars.count { break }
            out.append(ch)
        }
        return out + marker
    }

    /// The whole chain read back from storage: each note through
    /// ``sanitizedNote(_:)``, the chain bounded to head + tail with a visible
    /// marker for what was dropped. Keeping both ends preserves the origin
    /// (first notes) AND the recent history (last notes) under a hostile
    /// flood. Missing/empty chains are the DECODER's fail-closed branch, not
    /// this fold's.
    static func sanitizedChain(_ raw: [String]) -> [String] {
        let bound = maxChainHead + maxChainTail + 1
        if raw.count <= bound {
            return raw.map(sanitizedNote)
        }
        let dropped = raw.count - maxChainHead - maxChainTail
        return raw.prefix(maxChainHead).map(sanitizedNote)
            + ["persisted-taint: \(dropped) provenance notes truncated"]
            + raw.suffix(maxChainTail).map(sanitizedNote)
    }
}
