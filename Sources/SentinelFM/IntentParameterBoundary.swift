// SPDX-License-Identifier: Apache-2.0
//
//  IntentParameterBoundary.swift
//  SentinelFM
//
//  The App Intents parameter front door. App Intent parameters and entity
//  fields are an unguarded taint source: Apple's own WWDC26 Session 347
//  example has a prompt injection set a timer's LABEL to attacker text, and a
//  later "list timers" pulls that label back into a model context —
//  second-order poisoning through the app's own store. The common developer
//  error is labelling a parameter by who DELIVERED it this invocation ("the
//  user picked it, so it is user content") instead of by where its value
//  ORIGINATED.
//
//  PROVENANCE, NOT IMMEDIACY, DECIDES: a parameter typed, spoken, or selected
//  by the user in THIS invocation is still untrusted if its value originated
//  from prior injected content — a timer label a model wrote last week does
//  not become first-party because the user tapped it today. The origin cases
//  below name where the VALUE came from, not who touched it last.
//
//  This boundary is the parameter-shaped sibling of the core's
//  `SystemSurfaceBoundary` (P36): same pipeline (canonicalize →
//  injection-scan, label-independent, `ScanInputBudget`-bounded), same
//  tighten-only floor, same rule that the label is a property of the declared
//  origin, never a parameter a caller can loosen.
//
//  HONEST LIMITS (Principle 2):
//   • Sentinel cannot retroactively taint a value whose origin the app never
//     labelled, and cannot see parameters that bypass this boundary — a raw
//     `String` parameter used directly is exactly as invisible as any raw
//     string. `Assurance` SENT003/SENT007/SENT012 flag the shapes of that
//     misuse it can see.
//   • The origin is the DEVELOPER's declaration (Principle 4): a value that
//     truly came from an entity store but is declared `.userComposed` gets
//     `.userProvided`, and the gate reasons from that wrong label. The
//     structural guarantee is only that no declaration reaches `.trusted`.
//   • The injection scan is presence-based and deterministic; novel phrasing
//     passes it. The GATE — not the scanner — is the boundary.
//   • PII/secrets screening is the detective layer's job
//     (`SentinelDetect.SensitiveDataDetector`).
//

import Foundation
import Sentinel

/// Where an App Intent parameter's VALUE originated — which is what decides
/// its trust, not who delivered it this invocation. Each case documents its
/// label with a one-line justification; the label is a property of the
/// origin, not a parameter — see ``IntentParameterBoundary``.
public enum IntentParameterOrigin: String, Sendable, Codable, CaseIterable {
    /// Content the user AUTHORED in this invocation — typed or dictated free
    /// text composed by the user: `.userProvided`, never `.trusted` (user
    /// content is first-person but not first-party; the strict rules still
    /// fire at this level). Authored is not the same as touched: a value the
    /// user merely selected, confirmed, or repeated from a screen keeps its
    /// original provenance — use the case that names where it came from. A
    /// value the user EDITED after an assistant or store proposed it is
    /// mixed provenance and takes the stricter case (the proposal's words
    /// are still in it; Principle 3): `.assistantFilled` or `.entityStored`,
    /// not this one.
    case userComposed

    /// A slot Siri or a model filled — from conversation history, personal
    /// context, or its own output: `.untrusted`. Model output is exactly as
    /// trusted as the worst content the model read
    /// (`ModelSessionTaint`'s rule), and the intent layer cannot see that
    /// exposure, so the fail-closed resolution is the floor.
    case assistantFilled

    /// A value that round-tripped through the app's own entity or data store
    /// WITHOUT a taint envelope: `.untrusted` — the Session 347 shape. The
    /// store dropped the label, so whoever wrote the value (a model turn, a
    /// synced device, an import) is unknowable now. To do better than this
    /// blanket label, persist through `PersistedTaint` and restore the
    /// stored label instead of re-ingesting here.
    case entityStored

    /// A value that arrived from outside the app — a Shortcuts variable, a
    /// deep link or URL parameter, Handoff, a widget or control
    /// configuration, another app: `.untrusted`. The sender chose the bytes;
    /// cross-boundary arrival is attribution, not authorship.
    case crossApp

    /// The documented trust label for values from this origin. There is no
    /// better-than-documented case to miss: only ``userComposed`` reaches
    /// `.userProvided`, and nothing reaches `.trusted`.
    public var trust: TrustLevel {
        self == .userComposed ? .userProvided : .untrusted
    }

    /// Human-readable origin name used in the provenance note.
    var originDescription: String {
        switch self {
        case .userComposed: "user-composed this invocation"
        case .assistantFilled: "assistant-filled slot"
        case .entityStored: "entity-store round trip (label lost)"
        case .crossApp: "cross-app/deep-link arrival"
        }
    }
}

/// One App Intent parameter value after the boundary has processed it.
/// Everything here is a deterministic function of the text and the declared
/// origin — no model, no I/O.
public struct IngestedIntentParameter: Sendable {
    /// The value, canonicalized and tainted at the origin's documented level
    /// (or stricter, if a `floor` raised it), with the origin and the
    /// canonicalization evidence in its provenance chain.
    public let value: Tainted<String>

    /// Which origin the value was declared to come from. Attribution only —
    /// the label was already applied structurally.
    public let origin: IntentParameterOrigin

    /// What canonicalization observed. Pass to `guardAction(canonicalization:)`.
    public let canonicalization: Set<CanonicalizationSignal>

    /// Injection markers the deterministic scanner found in the canonicalized
    /// text. Pass to `guardAction(injectionSignals:)` (or merge into the
    /// session's signal set) — the escalating subset can raise the
    /// disposition; the rest are recorded evidence.
    public let injectionSignals: Set<InjectionSignal>

    /// The full provenance chain of ``value`` — origin attribution first.
    public var provenance: [String] { value.provenance }
}

/// Deterministic ingestion for App Intent parameter and entity-field values
/// (see the file header for the full contract and honest limits).
///
/// **Guarantees:** every ingested value carries the declared origin's
/// documented trust or stricter — no origin, parameter name, or content can
/// produce a better label (`.trusted` is unrepresentable here, not merely
/// discouraged); processing is deterministic and model-free (canonicalize →
/// injection-scan, label-independent — `.userComposed` is scanned exactly
/// like `.crossApp`); input is bounded by ``ScanInputBudget`` with the
/// overflow surfaced as `inputOversized`, never silently dropped; a hostile
/// parameter name is canonicalized, flattened, and bounded before it can
/// reach a provenance note, and is attribution ONLY — no label, signal, or
/// decision input is keyed on it.
///
/// **Does not guarantee:** anything about values that bypass `ingest`,
/// correctness of the declared origin (the developer's word — Principle 4),
/// detection of novel injection phrasing (presence-based tier — see
/// `Redactor`), or PII screening (run `SensitiveDataDetector` separately).
public struct IntentParameterBoundary: Sendable {
    private let canonicalizer = Canonicalizer()
    private let redactor = Redactor()

    public init() {}

    /// Process one App Intent parameter or entity-field value.
    /// Deterministic, in order: canonicalize (bounded — see
    /// ``ScanInputBudget``), scan the canonical text for injection markers,
    /// and taint at `max(origin.trust, floor)` with the origin stamped into
    /// provenance.
    ///
    /// - Parameters:
    ///   - raw: the value exactly as `perform()` received it.
    ///   - origin: where the VALUE originated (not who delivered it this
    ///     invocation). Decides the label.
    ///   - name: an optional parameter name for the audit trail ("label",
    ///     "recipient"). Treated as hostile — an entity field name can carry
    ///     stored attacker text — and canonicalized, flattened, and bounded
    ///     before entering provenance. Attribution only: its
    ///     canonicalization signals never join the decision inputs, because
    ///     the name never reaches the model or the gate.
    ///   - floor: the MINIMUM taint of the result — `max(origin.trust,
    ///     floor)`, so the parameter can only tighten (strictest wins), never
    ///     loosen. The default (`.trusted`) is the identity floor: the
    ///     origin's documented label stands.
    public func ingest(
        _ raw: String,
        origin: IntentParameterOrigin,
        parameter name: String? = nil,
        floor: TrustLevel = .trusted
    ) -> IngestedIntentParameter {
        let canonical = canonicalizer.canonicalize(raw)
        let injection = Set(redactor.scan(canonical.text))

        // The sanitized name is quoted with ASCII apostrophes; any apostrophe
        // INSIDE the name becomes U+2019 (visually similar, structurally
        // distinct — NFKC does not fold it back), so a hostile name cannot
        // close the quote and impersonate the surrounding note text. Same
        // rule as SystemSurfaceBoundary's source label.
        let namePart = name.map { " '\(Self.sanitizedName($0))'" } ?? ""
        var provenance = [
            "App Intents parameter\(namePart) — \(origin.originDescription) (intent-parameter ingestion)",
            canonical.signals.isEmpty
                ? "canonicalized: clean"
                : "canonicalized: \(canonical.signals.map(\.rawValue).sorted().joined(separator: ", "))",
        ]

        let effective = max(origin.trust, floor)
        if effective > origin.trust {
            provenance.append(
                "intent-parameter floor: raised \(origin.trust) to \(effective)")
        }

        return IngestedIntentParameter(
            value: Tainted(
                canonical.text,
                trust: effective,
                provenance: provenance,
                canonicalizationSignals: canonical.signals),
            origin: origin,
            canonicalization: canonical.signals,
            injectionSignals: injection)
    }

    /// Flatten and bound a parameter name for display inside a provenance
    /// note: canonicalize (strips zero-width and tag-block smuggling),
    /// flatten every line break and control (no forged note lines), swap the
    /// note's own delimiter out of the name, and bound length in graphemes
    /// AND scalars (a Zalgo run is one grapheme but unbounded scalars).
    /// Display shaping only — detection never keys on the name.
    private static func sanitizedName(_ raw: String) -> String {
        let canonical = Canonicalizer().canonicalize(raw).text
        let flattened = ConfirmationTextHardening.flattenedOneLine(canonical)
            .replacingOccurrences(of: "'", with: "\u{2019}")
        return ConfirmationTextHardening.boundedSummary(flattened)
    }
}
