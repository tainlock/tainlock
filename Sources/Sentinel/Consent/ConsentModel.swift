// SPDX-License-Identifier: Apache-2.0
//
//  ConsentModel.swift
//  Sentinel
//
//  RISK-PROPORTIONAL CONSENT — a deterministic answer to confirmation fatigue.
//
//  The problem, named in the agentic-security literature as "Overwhelming
//  Human-in-the-Loop" (OWASP Agentic Threats T10): today `.confirm` means "show
//  a prompt", so prompt frequency is a function of ACTION COUNT — a quantity
//  the attacker controls. Flood the user with approvals and they start tapping
//  by reflex; the one prompt that mattered arrives into an already-trained
//  reflex. Published mitigations are ML- or bandit-based, which cannot live on
//  Sentinel's security path.
//
//  This layer breaks the coupling deterministically, and only in ONE direction.
//  A `.confirm` carries a risk TIER derived by a fixed rule from facts the gate
//  already has. A LOW-tier confirmable may be satisfied by an existing, valid,
//  user-approved ``ConsentGrant``. A HIGH-tier one always prompts and can never
//  be batched, pre-satisfied, or grant-covered — that is structural, not a
//  check: the gate derives the tier BEFORE it looks for a grant and does not
//  consult the registry at all on the high path.
//
//  WHAT THIS DOES: it reduces the prompt COUNT for genuinely low-risk
//  repetitive actions, so the prompts that remain are rarer and more distinct.
//  WHAT IT DOES NOT DO: it does not read minds. A user who approves a high-tier
//  prompt without reading it is exposed exactly as before. The system's job is
//  to make the high-tier prompt RARE, DISTINCT, and NEVER BATCHABLE — not to
//  guarantee attention. Nothing here claims otherwise.
//
//  Every rule in this file is plain deterministic Swift. No model is consulted,
//  nothing is learned, and no threshold adapts to observed behavior.
//
//  The four principles, in this file specifically:
//   1. No model in the decision — the tier rule and grant validity are integer,
//      set, and duration comparisons.
//   2. Honest limits — stated per type, including the ones that are
//      uncomfortable (a grant is in-process state; the flood window only sees
//      calls that wire a `ConsentCheck`).
//   3. Fail closed — every ambiguity (unreadable grant state, a clock that
//      moved backwards, a displayed scope that no longer matches its bounds)
//      resolves to A FRESH PROMPT, never to silent allowance.
//   4. The developer is in the threat model — a grant's scope is a developer/
//      user declaration; the bounds are enforced, but what a scope CLAIMS is
//      trusted exactly like a declared `Capability`.
//

import Foundation

// MARK: - Tier

/// The deterministic risk tier of a `.confirm` decision.
///
/// **This is NOT a ``Disposition``, deliberately.** The gate's dispositions are
/// a frozen four-case wire vocabulary (`allow`/`confirm`/`authenticate`/`deny`)
/// with a frozen severity ranking; adding a fifth case would break that wire
/// for every adopter and, worse, would mean consent had changed the GATE's
/// semantics rather than layering on top of them. The tier is a sidecar: it
/// decides whether a `.confirm` may be satisfied by standing consent, and it
/// can never turn a `.confirm` into anything weaker or a `.deny` into anything
/// at all.
///
/// Distinctness of a high-tier prompt is carried by a prefix the sheet composer
/// adds (see ``ConsentGrantSheet``), and that prefix cannot be forged by hostile
/// text: every value that reaches a sheet is line-flattened and control-stripped
/// first (``ConfirmationTextHardening``), so no interpolated content can open
/// the new line the marker occupies. Only trusted composition can produce it.
///
/// **Guarantees:** exactly two cases, derived by ``derive(capabilities:incomingTrust:canonicalization:injectionSignals:floodDetected:configuration:)``
/// — a pure function. **Does not guarantee:** that `.low` means safe. It means
/// "this action carries none of the specific high-risk markers below", which is
/// a statement about declarations and signals, not about consequences. An
/// under-declared action is low-tier because the developer said so (Principle 4).
public enum ConsentTier: String, Sendable, Codable, CaseIterable, Equatable {
    /// May be satisfied by a valid ``ConsentGrant`` in scope. Still a
    /// `.confirm`: with no grant, it prompts exactly as it always did.
    case low
    /// Always prompts. Never batched, never pre-satisfied, never grant-covered.
    case high
}

extension ConsentTier {
    /// THE tier rule. Fixed, auditable, and a pure function of facts the gate
    /// already computed — never learned, never model-decided, never derived
    /// from anything an attacker supplies as free text.
    ///
    /// A decision is ``high`` when ANY of these hold:
    ///  1. the capabilities are the full lethal trifecta;
    ///  2. the capabilities include `.irreversible`, `.financialTransaction`,
    ///     or `.crossUserAccess` — the set `Rule.authenticateHighStakes` already
    ///     treats as high-stakes. `.crossUserAccess` is included so that a
    ///     custom policy which merely CONFIRMS a cross-user action (rather than
    ///     authenticating it) still cannot let that action ride a grant;
    ///  3. a ``CanonicalizationSignal/highRisk`` signal fired, or
    ///     `.inputOversized` did — text shaped to evade a scanner, or an input
    ///     whose tail was never scanned at all;
    ///  4. an ``InjectionSignal/escalating`` marker was scanned — the
    ///     anti-camouflage rule: content carrying a structural injection
    ///     template can never be auto-approved, however routine the action
    ///     looks;
    ///  5. a confirmation FLOOD is in progress — escalation only; a flood makes
    ///     things stricter, never looser.
    ///
    /// Everything else is ``low``.
    ///
    /// `incomingTrust` is deliberately NOT a tier input on its own. Trust
    /// already governs whether a `.confirm` happens at all (that is the
    /// policy's job, via `confirmExternalEffects` and friends); re-reading it
    /// here would make a grant's ``ConsentGrantScope/taintCeiling`` redundant
    /// with the tier and hide which control actually refused. It is accepted as
    /// a parameter so the rule's inputs are explicit at every call site and so
    /// a future tightening has the fact available without a signature change.
    ///
    /// **Guarantees:** deterministic and total; `configuration` can only ADD
    /// capabilities to the high tier (the baseline is unioned, never replaced),
    /// so no configuration can make a baseline high-tier action low.
    /// **Does not guarantee:** that the capabilities it reads are correct — a
    /// under-declared action derives the tier its declaration implies (see
    /// `Assurance` SENT001, and Principle 4).
    public static func derive(
        capabilities: Capability,
        incomingTrust: TrustLevel,
        canonicalization: Set<CanonicalizationSignal>,
        injectionSignals: Set<InjectionSignal>,
        floodDetected: Bool,
        configuration: ConsentConfiguration = ConsentConfiguration()
    ) -> ConsentTier {
        if floodDetected { return .high }
        if capabilities.isLethalTrifecta { return .high }
        if !capabilities.isDisjoint(with: configuration.highTierCapabilities) { return .high }
        if !canonicalization.isDisjoint(with: CanonicalizationSignal.policyRelevant) { return .high }
        if !injectionSignals.isDisjoint(with: InjectionSignal.escalating) { return .high }
        return .low
    }

    /// The capabilities that are high-tier in every configuration. Named so the
    /// rule is greppable and so `ConsentConfiguration` can union rather than
    /// replace it.
    public static let baselineHighTierCapabilities: Capability =
        [.irreversible, .financialTransaction, .crossUserAccess]
}

// MARK: - Configuration

/// Tighten-only knobs for the consent layer.
///
/// **Guarantees:** ``additionalHighTierCapabilities`` is tighten-only by
/// construction — it is UNIONED with
/// ``ConsentTier/baselineHighTierCapabilities``, never substituted for it, so
/// no configuration can make a baseline high-tier action low. There is no field
/// that widens what a grant may cover or lowers a tier.
///
/// **Does not guarantee:** that ``flood`` is tighten-only. It is not, and the
/// distinction is worth being plain about: the thresholds are a host-tuned
/// count and window, and a host that sets a large count over a short window
/// leaves the flood condition unreachable in practice — flood escalation is
/// effectively off. Only DEGENERATE values (a non-positive count, a negative
/// window) are clamped; a merely permissive one is honored. This is a developer
/// declaration in exactly the sense Principle 4 means, and it buys the host
/// nothing an attacker could not already have: a host that wants no flood
/// escalation can simply wire no ``ConsentCheck`` at all.
public struct ConsentConfiguration: Sendable {
    /// Capabilities to treat as high-tier IN ADDITION to
    /// ``ConsentTier/baselineHighTierCapabilities``. Adding
    /// `.mutatesLocalState` here, for instance, makes every local mutation
    /// prompt every time.
    public var additionalHighTierCapabilities: Capability

    /// When a confirmation flood escalates every tier to high.
    public var flood: ConsentFloodThresholds

    public init(
        additionalHighTierCapabilities: Capability = [],
        flood: ConsentFloodThresholds = ConsentFloodThresholds()
    ) {
        self.additionalHighTierCapabilities = additionalHighTierCapabilities
        self.flood = flood
    }

    /// The effective high-tier capability set: the baseline UNIONED with the
    /// host's additions. Union, never assignment — that is what makes this
    /// tighten-only.
    var highTierCapabilities: Capability {
        ConsentTier.baselineHighTierCapabilities.union(additionalHighTierCapabilities)
    }
}

/// When a burst of confirmation prompts counts as a FLOOD — the anti-fatigue
/// counter-measure, and the one place where observed behavior feeds the tier
/// rule.
///
/// The direction is one-way by construction: a flood forces every tier to
/// ``ConsentTier/high``, which SUSPENDS grant coverage and makes more prompts
/// happen. There is no code path by which a flood relaxes anything. That is the
/// point — an attacker who floods the user to exhaust their attention gets a
/// stricter gate, not a looser one, and the flood is visible in the evidence
/// trail rather than silently absorbed.
///
/// **Guarantees:** deterministic count-in-window thresholds measured on a
/// MONOTONIC clock; DEGENERATE values — a non-positive count, a negative
/// window — are clamped to a safe reading rather than trusted.
///
/// **Does not guarantee:** that every setting is a tightening. A large
/// ``promptCount`` over a short ``window`` is a perfectly well-formed
/// configuration under which no burst ever counts as a flood, and it is
/// honored, not clamped. Flood escalation is a host-tuned control, not a
/// floor (see ``ConsentConfiguration``).
///
/// **Does not guarantee:** detection of prompts the registry never saw. Exactly
/// three things increment this window, and nothing else does:
///  1. a `.confirm` sheet presented by a `guardAction` call that wired a
///     ``ConsentCheck`` against THIS registry;
///  2. an `.authenticate` prompt from such a call (counted because an
///     authentication prompt costs the user MORE attention than a
///     confirmation, so excluding it would leave the more expensive checkpoint
///     unwatched);
///  3. a consent-grant approval sheet from ``Sentinel/requestConsentGrant(_:in:session:)``
///     against this registry.
///
/// Everything else is invisible to it: prompts from calls that wired no
/// consent, prompts against a DIFFERENT registry (an app using several floods
/// each window separately), and any UI the host presents on its own. The
/// detective layer's `AnomalyDetector.confirmationFlood` watches the whole
/// audit stream and is the broader — asynchronous, evidence-side, reports
/// rather than acts — twin of this counter.
public struct ConsentFloodThresholds: Sendable {
    /// Presentations within ``window`` that constitute a flood. Clamped to at
    /// least 1.
    public var promptCount: Int
    /// The sliding window over which presentations are counted. Clamped to a
    /// non-negative, finite duration.
    public var window: Duration

    public init(promptCount: Int = 8, window: Duration = .seconds(60)) {
        self.promptCount = promptCount
        self.window = window
    }

    /// The clamped reading actually used. A non-positive count would make every
    /// single prompt a flood — escalation, so harmless, but useless — and
    /// resolves to 1.
    var effectivePromptCount: Int { max(1, promptCount) }

    /// A negative window is not a preference, it is a broken value (most likely
    /// arithmetic), and it resolves to the library default rather than to
    /// zero-width.
    ///
    /// Zero-width was the original clamp and it did not deliver what this type
    /// promises. Pruning expires every sample older than the window, so a
    /// zero-width window retains at most the presentation that just landed —
    /// leaving the flood condition exactly as unreachable as the negative value
    /// it was meant to repair, for any ``promptCount`` above 1. Falling back to
    /// the default is the "safe reading" this type says degenerate values get.
    var effectiveWindow: Duration {
        // `ConsentFloodThresholds()` is the library default; reading it here
        // rather than repeating `.seconds(60)` keeps one source of truth with
        // the initializer's default argument.
        window < .zero ? ConsentFloodThresholds().window : window
    }
}

// MARK: - Errors

/// Why a consent grant could not be minted, or why a scope is unusable.
///
/// Every case is a REFUSAL TO MINT. There is deliberately no case meaning "the
/// grant was minted with reduced scope": a scope that cannot be represented
/// exactly as the user would see it is refused outright, because the alternative
/// is showing one thing and enforcing another.
///
/// **Guarantees:** when any of these is thrown, no grant exists and the
/// registry is unchanged — there is no partial-mint state to clean up.
/// **Does not guarantee:** stability of the case set. This enum is
/// EXPERIMENTAL and non-frozen (see API_STABILITY.md); new refusal reasons will
/// be added as the layer meets real adopters, so `switch` over it with a
/// `default`. Nor does it guarantee that a refusal is visible to the user — it
/// is thrown to the CALLER, and surfacing it is the host app's job.
public enum ConsentError: Error, Sendable, Equatable {
    /// The intent name cannot serve as a grant identity — empty, past the scan
    /// budget, or not identical to its own canonical form (see
    /// ``ConsentGrantScope/init(intentName:approvedCapabilities:taintCeiling:ttl:maxUses:)``).
    case unusableIntentName(reason: String)
    /// A scope bound is degenerate: a non-positive TTL or use cap.
    case invalidScope(reason: String)
    /// The user declined the grant sheet. Not a bug — a human reviewed the
    /// scope and said no.
    case declined
    /// The host reported no way to present the grant sheet. Consent is never
    /// assumed: the gate did not ask, and no grant exists.
    case checkpointUnavailable(reason: String)
    /// Session exposure is above the scope's ceiling, so the scope does not
    /// describe this session and no grant is minted.
    ///
    /// Covers BOTH windows the mint path checks: exposure already above the
    /// ceiling when the request arrived (refused before any sheet is
    /// presented — asking would spend attention on a foregone answer), and
    /// exposure rising while the user was looking at the sheet. The `reason`
    /// string says which. The case name reads as the second, and is kept
    /// deliberately: a separate case would be new public surface for a
    /// distinction the caller resolves identically — do not ask, do not mint.
    case taintRoseDuringApproval(reason: String)
}

extension ConsentError: LocalizedError {
    /// Developer-facing description (English; not localized — this is a
    /// developer surface). Every embedded reason is library-authored text.
    public var errorDescription: String? {
        switch self {
        case .unusableIntentName(let reason):
            return "The intent name cannot key a consent grant: \(reason)"
        case .invalidScope(let reason):
            return "The consent scope is not usable: \(reason)"
        case .declined:
            return "The user declined the consent grant; no grant was created."
        case .checkpointUnavailable(let reason):
            return "A consent grant needs a human checkpoint and none could be presented: \(reason)"
        case .taintRoseDuringApproval(let reason):
            return "Session taint rose past the reviewed ceiling during approval: \(reason)"
        }
    }
}
