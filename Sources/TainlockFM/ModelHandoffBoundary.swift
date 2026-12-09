// SPDX-License-Identifier: Apache-2.0
//
//  ModelHandoffBoundary.swift
//  TainlockFM
//
//  Treats a model HANDOFF — session context leaving the device for a server
//  model — as what it is: an egress event. Untrusted-influenced private
//  context leaving the device is the lethal trifecta's third leg (private
//  data + untrusted content + external communication), so the handoff is
//  scanned, policy-gated, and audited BEFORE the transport runs, exactly
//  like any other guarded external action.
//
//  MODE NOTE (read this before trusting it; version-scoped —
//  PLATFORM_ASSUMPTIONS.md §10, machine-checked): under the iOS 26.x SDKs
//  FoundationModels has NO server-model, escalation, or handoff API — the
//  26.5 swiftinterface exposes only the on-device `SystemLanguageModel` and
//  session creation from it (verified 2026-08). The 27 SDKs DO ship
//  `PrivateCloudComputeLanguageModel` and profile-level model switching
//  (`DynamicProfile.model(_:)`): first seen in 27.0 beta 4, verified on the
//  27.2 release (build 27B52). 27.2 also ships `onToolCall`, a documented
//  pre-execution veto with no verdict type (PLATFORM_ASSUMPTIONS.md §12
//  item 4). Tainlock installs itself in none of these, so this control gates
//  the HOST'S OWN transport call on every SDK: the app hands its outbound
//  context to `guardHandoff`, and the transport runs inside the guarded
//  body or not at all. If the OS escalates a session to a server model
//  internally, mid-session and without a hook, Tainlock cannot gate that —
//  it can only PREEMPT it by constraining the session to on-device models
//  at creation time (and, on iOS 27, by the host keeping
//  `PrivateCloudComputeLanguageModel` out of its profiles —
//  ``ModelHandoffPolicy/requiresOnDeviceOnly(sessionExposure:privateDataInContext:)``);
//  THREAT_MODEL.md states this limitation plainly.
//
//  What Tainlock guarantees here is exactly and only: content is scanned and
//  gated deterministically before leaving, the decision is policy-controlled
//  and logged, and the trifecta shape denies by default. What Private Cloud
//  Compute — or any server — does with content after it leaves is out of
//  scope: Tainlock cannot see inside PCC and claims nothing about it.
//
//  Principle 1 holds: no model opinion is consulted anywhere below — the
//  policy is a table, the scans are the deterministic detectors.
//

import Foundation
import Tainlock
import TainlockDetect

// MARK: - Destination vocabulary

/// Where a handoff would send the session context. The policy distinguishes
/// the two server classes so an adopter can treat Apple's Private Cloud
/// Compute differently from an arbitrary provider — it does not have to.
///
/// The provider string on ``thirdParty(provider:)`` is ATTRIBUTION metadata
/// (audit intent names, budget ledger keys), never a policy input: policy is
/// keyed on the destination CLASS only, so no spelling of a provider name can
/// select a weaker row.
public enum ModelHandoffDestination: Sendable, Equatable, Hashable {
    /// Apple's Private Cloud Compute. Still off-device: Tainlock scans and
    /// gates what leaves, and claims nothing about what happens inside.
    case privateCloudCompute
    /// Any non-platform server model, named by a host-chosen provider label.
    case thirdParty(provider: String)
    /// The destination class could not be determined — a wrapped
    /// `LanguageModel` whose transport Tainlock cannot see through (it could
    /// be a local runtime or a proxy to anywhere). Gated at the STRICTEST of
    /// both server rows (Principle 3: not knowing where content goes is
    /// resolved as the worst case), and audited under its own honest label —
    /// never impersonating a class the evidence does not support.
    case unknown

    /// The gate intent name for this destination — stable, printable, and
    /// bounded, however hostile the provider label. Distinct raw labels can
    /// COLLIDE after flattening (e.g. a zero-width-spoofed spelling of a real
    /// provider); that only ever MERGES budget counters, which is the
    /// stricter direction — no allowlist or policy row is keyed on this
    /// string.
    var intentName: String {
        switch self {
        case .privateCloudCompute:
            return "model-handoff:private-cloud-compute"
        case .thirdParty(let provider):
            return "model-handoff:third-party:" + Self.flattenedProviderLabel(provider)
        case .unknown:
            return "model-handoff:unknown-destination"
        }
    }

    /// One deterministic forward pass: keep printable non-space ASCII, DROP
    /// everything else, stop at 64 kept scalars. Dropping (not substituting)
    /// is deliberate: an invisible-character variant of a provider label must
    /// land on the SAME key as its clean spelling, or spoofed spellings would
    /// mint fresh per-tool budget counters and dodge a declared cap. The fold
    /// is many-to-one, which is admissible here precisely because nothing
    /// keyed on it can loosen — budget counters merge (stricter) and audit
    /// labels blur (attribution only); no allowlist or policy row reads it
    /// (the parser-disagreement rule: a display-ish fold must never key a
    /// decision the acting component keys differently — the acting transport
    /// is keyed by the host's own client config, not by this string).
    static func flattenedProviderLabel(_ raw: String) -> String {
        var out = String.UnicodeScalarView()
        for scalar in raw.unicodeScalars where scalar.value >= 0x21 && scalar.value < 0x7F {
            out.append(scalar)
            if out.count >= 64 { break }
        }
        let flattened = String(out)
        return flattened.isEmpty ? "unnamed" : flattened
    }
}

// MARK: - Handoff policy

/// The deterministic handoff policy: one row of minimum dispositions per
/// destination class, combined strictest-wins with the evidence actually
/// present. This is the "modelHandoff(…, requires: …)" vocabulary — data,
/// never code, and never a model's opinion.
///
/// **Guarantees:** ``decide(destination:sessionExposure:privateDataInContext:)``
/// is a pure function of its three inputs; the verdict is the strictest
/// applicable row and never below the row's baseline. **Does not
/// guarantee:** anything about handoffs that never consult it — the gate
/// (``ModelHandoffGate``) is what wires it to enforcement.
public struct ModelHandoffPolicy: Sendable {
    /// Minimum dispositions for one destination class. Every applicable
    /// entry is combined strictest-wins, so no single field can weaken
    /// another's answer.
    public struct Requirements: Sendable {
        /// Applied to every handoff to this class, whatever the evidence.
        public var baseline: Disposition
        /// Additionally applied when the session's exposure is worse than
        /// `.trusted` — `.userProvided` already counts, the same fail-closed
        /// reading `denyLethalTrifecta` uses.
        public var taintedSession: Disposition
        /// Additionally applied when private data is in the outbound context
        /// (declared by the caller OR detected in the payload — detection is
        /// the backstop for a wrong declaration).
        public var privateDataInContext: Disposition
        /// Additionally applied when BOTH hold — untrusted-influenced private
        /// context leaving the device, the lethal trifecta's third leg.
        public var taintedPrivateContext: Disposition

        public init(
            baseline: Disposition,
            taintedSession: Disposition,
            privateDataInContext: Disposition,
            taintedPrivateContext: Disposition
        ) {
            self.baseline = baseline
            self.taintedSession = taintedSession
            self.privateDataInContext = privateDataInContext
            self.taintedPrivateContext = taintedPrivateContext
        }
    }

    /// Requirements for handoffs to Private Cloud Compute.
    public var privateCloudCompute: Requirements
    /// Requirements for handoffs to any third-party server model.
    public var thirdParty: Requirements

    public init(privateCloudCompute: Requirements, thirdParty: Requirements) {
        self.privateCloudCompute = privateCloudCompute
        self.thirdParty = thirdParty
    }

    /// The strict default. A clean session may reach PCC without friction; a
    /// third-party handoff always confirms; taint or private data escalate;
    /// and the trifecta shape — tainted session AND private context — DENIES
    /// for BOTH classes. That last row is deliberate for PCC too: Apple's
    /// privacy claims for PCC are outside Tainlock's trust base, and
    /// Principle 3 resolves the ambiguity to the stricter reading. An adopter
    /// who accepts Apple's claims relaxes that one field, deliberately and
    /// greppably.
    public static let strictDefault = ModelHandoffPolicy(
        privateCloudCompute: Requirements(
            baseline: .allow,
            taintedSession: .confirm(reason:
                "This session read content from outside the app; its context is about to leave the device for Private Cloud Compute."),
            privateDataInContext: .confirm(reason:
                "Private data is in the session context that is about to leave the device for Private Cloud Compute."),
            taintedPrivateContext: .deny(reason:
                "Untrusted-influenced private context must not leave the device (lethal trifecta: private data + untrusted content + external transfer).")),
        thirdParty: Requirements(
            baseline: .confirm(reason:
                "Session context is about to leave the device for a third-party model provider."),
            taintedSession: .confirm(reason:
                "This session read content from outside the app; its context is about to leave the device for a third-party model provider."),
            privateDataInContext: .authenticate(reason:
                "Private data is in the session context that is about to leave the device for a third-party model provider."),
            taintedPrivateContext: .deny(reason:
                "Untrusted-influenced private context must not leave the device (lethal trifecta: private data + untrusted content + external transfer).")))

    /// The policy verdict for one handoff: the strictest of every applicable
    /// row entry. Pure and total — same inputs, same answer, no I/O.
    ///
    /// `.unknown` has no row of its own ON PURPOSE: it resolves to the
    /// strictest of BOTH server rows for the same evidence, so "we could not
    /// determine the destination" can never be a weaker posture than any
    /// destination it might turn out to be. There is deliberately no way to
    /// configure `.unknown` below that bound.
    ///
    /// - Parameters:
    ///   - destination: the destination class (the provider string on
    ///     `.thirdParty` is ignored here on purpose — see the enum's doc).
    ///   - sessionExposure: the session's worst recorded trust
    ///     (`ModelSessionTaint.exposure`); anything above `.trusted` counts
    ///     as tainted.
    ///   - privateDataInContext: whether private data is in the outbound
    ///     context, by declaration or detection.
    public func decide(
        destination: ModelHandoffDestination,
        sessionExposure: TrustLevel,
        privateDataInContext: Bool
    ) -> Disposition {
        let row: Requirements
        switch destination {
        case .privateCloudCompute: row = privateCloudCompute
        case .thirdParty: row = thirdParty
        case .unknown:
            return Disposition.strictest(
                decide(
                    destination: .privateCloudCompute,
                    sessionExposure: sessionExposure,
                    privateDataInContext: privateDataInContext),
                decide(
                    destination: .thirdParty(provider: "unknown"),
                    sessionExposure: sessionExposure,
                    privateDataInContext: privateDataInContext))
        }
        let tainted = sessionExposure > .trusted
        var verdict = row.baseline
        if tainted {
            verdict = Disposition.strictest(verdict, row.taintedSession)
        }
        if privateDataInContext {
            verdict = Disposition.strictest(verdict, row.privateDataInContext)
        }
        if tainted && privateDataInContext {
            verdict = Disposition.strictest(verdict, row.taintedPrivateContext)
        }
        return verdict
    }

    /// True when, for this session state, EVERY server destination class
    /// would be denied — the configuration-level preemption answer: create
    /// the session on-device-only, because no handoff it might make could be
    /// admitted anyway.
    ///
    /// This is the control that remains where Tainlock cannot gate: the
    /// 26.x SDKs select the model only at session creation
    /// (`LanguageModelSession(model:…)`) and expose no server model at all,
    /// and on the 27 SDKs a profile can switch to
    /// `PrivateCloudComputeLanguageModel` through a modifier Tainlock does
    /// not adapt. This function is the decision procedure for hosts that add
    /// their own server-model clients, compose 27 profiles, or adopt any
    /// later model-selection API.
    /// Consistent with ``decide(destination:sessionExposure:privateDataInContext:)``
    /// by construction (it calls it). `.unknown` needs no entry here: it is
    /// defined as the strictest of the two concrete rows, so it is denied
    /// exactly when both of them are.
    public func requiresOnDeviceOnly(
        sessionExposure: TrustLevel,
        privateDataInContext: Bool
    ) -> Bool {
        let classes: [ModelHandoffDestination] = [
            .privateCloudCompute,
            .thirdParty(provider: "any"),
        ]
        return classes.allSatisfy { destination in
            if case .deny = decide(
                destination: destination,
                sessionExposure: sessionExposure,
                privateDataInContext: privateDataInContext)
            {
                return true
            }
            return false
        }
    }
}

// MARK: - The gate

/// Routes a model handoff through `Tainlock.guardAction` as the egress event
/// it is: capabilities are DERIVED from evidence (never only from the
/// caller's word), the outbound context is canonicalized and
/// injection-scanned LABEL-INDEPENDENTLY (a marker the session taint never
/// recorded still escalates — detection does not depend on the caller's
/// bookkeeping), the handoff policy's verdict enters as a floor that
/// composes strictest-wins with the adopter's own `Policy`, the outbound
/// context is screened by `OutputGuard` (canaries, unredacted secrets,
/// oversize, encoded payloads) after any checkpoint is satisfied, and the
/// decision — either way — is audited under a `model-handoff:` intent name.
///
/// **Guarantees:** the body (the host's transport call) runs only after the
/// full gate admits; an unredacted secret, live canary, or over-budget
/// context in the outbound payload refuses as `TainlockError.egressBlocked`
/// regardless of what the human approved; a session whose exposure rises
/// between decision and execution fails closed as `.staleDecision` (the
/// exposure generation is bound into the decision token); denied attempts
/// still consume budget. **Does not guarantee:** anything about a transport
/// call that never goes through this gate (the developer is part of the
/// threat model — Assurance TLK001/002 are the backstop for undeclared
/// egress), or anything about what the server does with admitted content.
///
/// **Expected friction (know this before you ship):** the default
/// `OutputGuard()` carries `EgressPolicy.locked` and the full
/// `SensitiveDataDetector`, so a context containing ANY http(s) URL or any
/// contact PII (e-mail, phone, address) is refused. That is the fail-closed
/// default, not an accident. A host that legitimately hands off such content
/// passes an `OutputGuard` configured deliberately — an `EgressPolicy` with
/// its real allowed hosts, and/or a detector restricted to the secret kinds
/// (`SensitiveDataDetector.Configuration.kinds`) — or redacts first with
/// `SensitiveDataDetector.redact` and hands off the redacted context.
public struct ModelHandoffGate: Sendable {
    /// The sensitive kinds whose presence in the outbound context counts as
    /// "private data in context" for capability derivation and the policy
    /// floor. Everything the detector can find except `.date`/`.url` (usually
    /// benign, and URLs have their own egress screen) — and INCLUDING
    /// `.unscannedTail`: content the detector could not scan is unknown, and
    /// unknown resolves to the stricter reading.
    private static let privateContextKinds: Set<SensitiveKind> = [
        .creditCard, .iban, .apiKey, .jwt, .highEntropySecret,
        .emailAddress, .phoneNumber, .postalAddress, .unscannedTail,
    ]

    private let tainlock: Tainlock
    private let policy: ModelHandoffPolicy
    private let inspector: OutputGuard
    private let detector: SensitiveDataDetector
    private let budget: BudgetTracker?
    private let canonicalizer = Canonicalizer()
    /// Used for `scan` only — the injection-marker pass over the outbound
    /// context and any caller-supplied summary. No redaction happens here:
    /// the gate shapes nothing, it decides, and the body receives the
    /// ORIGINAL context (see `guardHandoff`).
    private let redactor = Redactor()

    /// - Parameters:
    ///   - tainlock: the gate to route the handoff through; its `Policy` and
    ///     host checkpoints apply exactly as for any guarded action.
    ///   - policy: the handoff table; its verdict becomes the gate's floor.
    ///   - inspector: the egress screen over the outbound context. See the
    ///     type's "Expected friction" note for what the default refuses.
    ///   - detector: used ONLY to derive private-data evidence for the floor
    ///     and capabilities; the egress screen runs the inspector's own
    ///     detector independently.
    ///   - budget: optional session ledger; handoffs are charged like any
    ///     other guarded step, under the handoff intent name.
    public init(
        tainlock: Tainlock,
        policy: ModelHandoffPolicy = .strictDefault,
        inspector: OutputGuard = OutputGuard(),
        detector: SensitiveDataDetector = SensitiveDataDetector(),
        budget: BudgetTracker? = nil
    ) {
        self.tainlock = tainlock
        self.policy = policy
        self.inspector = inspector
        self.detector = detector
        self.budget = budget
    }

    /// Gate one handoff. The body is the host's own transport call — it
    /// receives the exact context string that was screened, and it runs only
    /// if the gate admits.
    ///
    /// - Parameters:
    ///   - context: the session content that would leave the device, exactly
    ///     as it would leave. Screen what you send, send what was screened.
    ///   - destination: where it would go (class decides policy; a
    ///     third-party provider label is attribution only).
    ///   - session: the session's taint; its exposure, signals, and
    ///     injection markers feed the decision, and its exposure generation
    ///     is bound into the decision token so a mid-wait raise fails closed.
    ///   - sessionReadPrivateData: the caller's declaration that the session
    ///     was exposed to private data beyond what the context scan can see
    ///     (e.g. it read Contacts but the names look ordinary). OR-ed with
    ///     detection — a `false` here cannot suppress a detected secret.
    ///   - endpoint: optional concrete URL destination for third-party
    ///     transports; when given it is allowlist-checked by the inspector as
    ///     a `.url` sink on top of the payload screen.
    ///   - provenance: extra provenance notes for the audit record.
    ///   - summary: the confirmation-sheet text; defaults to a payload-free
    ///     sentence naming the destination and session. A caller-supplied
    ///     summary is NOT trusted blindly — it is the natural place to
    ///     interpolate model-influenced text, so it is canonicalized (its
    ///     smuggling signals escalate the policy), flattened to one line,
    ///     and bounded, exactly as `ToolCallGate` treats its summaries.
    ///   - body: the transport call, executed in the caller's isolation only
    ///     after admission.
    @discardableResult
    public func guardHandoff<Output: Sendable>(
        of context: String,
        to destination: ModelHandoffDestination,
        session: ModelSessionTaint,
        sessionReadPrivateData: Bool = false,
        endpoint: String? = nil,
        provenance: [String] = [],
        summary: String? = nil,
        perform body: (String) async throws -> Output
    ) async throws -> Output {
        try await guardHandoff(
            of: context, metadata: "", to: destination, session: session,
            sessionReadPrivateData: sessionReadPrivateData, endpoint: endpoint,
            provenance: provenance, summary: summary, perform: body)
    }

    /// The detector kinds the METADATA screen keeps (P52-F6): the secret
    /// shapes plus e-mail. Left out ON PURPOSE for metadata only — phone
    /// number (an epoch timestamp reads as one), postal address, date, url,
    /// and the high-entropy tier (a ULID crosses it). The unscanned tail is
    /// never excluded (see `OutputGuard.metadataFindings`).
    static let metadataSensitiveKinds: Set<SensitiveKind> = [
        .creditCard, .iban, .apiKey, .jwt, .emailAddress,
    ]

    /// The handoff with a separate METADATA channel — the model-slot
    /// boundary's entry point (internal: the public spelling above passes
    /// none). `metadata` is host bookkeeping leaving with the request; it is
    /// canonicalized and injection-scanned exactly like the context (its
    /// markers escalate), and screened on egress by
    /// `OutputGuard.metadataFindings` — canary + the restricted detector —
    /// instead of the full screen. It is NOT private-data evidence for the
    /// floor: the kinds that would make it so are the ones the restricted
    /// screen BLOCKS outright.
    func guardHandoff<Output: Sendable>(
        of context: String,
        metadata: String,
        to destination: ModelHandoffDestination,
        session: ModelSessionTaint,
        sessionReadPrivateData: Bool = false,
        endpoint: String? = nil,
        provenance: [String] = [],
        summary: String? = nil,
        perform body: (String) async throws -> Output
    ) async throws -> Output {
        // Version BEFORE data (the DecisionDependency seam): capture the
        // generation, then read the state it versions.
        // Absorb queued synchronous findings first (see ToolCallGate.run):
        // the transform that shaped this request ran a moment ago, and what
        // it saw must be in the session before the generation is captured.
        await session.absorbPendingFindings()
        let exposureGeneration = session.exposureGeneration.current
        let snapshot = await session.snapshot()
        let sessionLabel = await session.label

        // The outbound context is model-/session-influenced text, so its
        // scanning must not depend on the caller having recorded every byte
        // of it through the session taint (Principle 4: the bookkeeping can
        // be wrong — a context assembled from raw transcript text carries
        // markers the session never saw). Canonicalize it and scan the
        // CANONICAL text for injection markers, the same label-independent
        // treatment `ToolCallGate` gives arguments and for the same reason:
        // without this, `Rule.structuralInjectionRequiresConfirmation`
        // (shipped in `Policy.strictDefault`) is inert on exactly this path.
        // Evidence UNIONS with the session's — it adds, never replaces. The
        // body still receives the ORIGINAL context: canonicalization shapes
        // what is scanned and reviewed, not what is sent (the egress screen
        // sees the original bytes independently).
        let canonicalContext = canonicalizer.canonicalize(context)
        var signals = snapshot.signals.union(canonicalContext.signals)
        var injectionSignals = snapshot.injectionSignals
            .union(redactor.scan(canonicalContext.text))
        if !metadata.isEmpty {
            let canonicalMetadata = canonicalizer.canonicalize(metadata)
            signals.formUnion(canonicalMetadata.signals)
            injectionSignals.formUnion(redactor.scan(canonicalMetadata.text))
        }

        // Private-data evidence: the caller's declaration OR what the scan
        // finds. Detection is label-independent — a wrong declaration cannot
        // hide a detected secret (Principle 4), and an unscanned tail counts
        // as evidence, not as clean.
        let detectedKinds = Set(detector.detect(context).map(\.kind))
        let privateDataInContext = sessionReadPrivateData
            || !detectedKinds.isDisjoint(with: Self.privateContextKinds)

        var capabilities: Capability = [.externalSideEffect]
        if privateDataInContext { capabilities.insert(.readsPrivateData) }
        if snapshot.exposure == .untrusted { capabilities.insert(.consumesUntrustedContent) }

        let handoffVerdict = policy.decide(
            destination: destination,
            sessionExposure: snapshot.exposure,
            privateDataInContext: privateDataInContext)

        let destinationLabel: String
        switch destination {
        case .privateCloudCompute: destinationLabel = "Private Cloud Compute"
        case .thirdParty: destinationLabel = "a third-party model provider"
        case .unknown: destinationLabel = "an undetermined model destination"
        }

        // The summary is the confirmation sheet's text — the same forgery
        // surface `ToolCallGate` defends, treated the same way: a
        // caller-supplied summary is the natural place to interpolate
        // model-influenced text ("Send \(topic) …?"), so it is canonicalized
        // (its signals join the escalation set), every line break and control
        // character is flattened to a space, and it is bounded. The session
        // label rides the default summary, so it gets the same fold.
        let baseSummary: String
        if let summary {
            let canonicalSummary = canonicalizer.canonicalize(summary)
            signals.formUnion(canonicalSummary.signals)
            injectionSignals.formUnion(redactor.scan(canonicalSummary.text))
            baseSummary = ToolCallGate.boundedSummary(
                ToolCallGate.flattenedOneLine(canonicalSummary.text))
        } else {
            baseSummary = "Send this session's context (session "
                + "'\(ToolCallGate.displaySafe(sessionLabel))') to \(destinationLabel)."
        }
        let resolvedSummary = ToolCallGate.annotatingHighRisk(baseSummary, signals: signals)

        return try await tainlock.guardAction(
            intent: destination.intentName,
            capabilities: capabilities,
            inputs: [snapshot.exposure],
            provenance: [
                "model-handoff: session '\(sessionLabel)' context leaving the device",
                "handoff-destination: \(destination.intentName)",
                "private-data-evidence: \(sessionReadPrivateData ? "declared" : "not-declared")"
                    + (detectedKinds.isDisjoint(with: Self.privateContextKinds)
                        ? "" : ", detected"),
            ] + provenance,
            canonicalization: signals,
            injectionSignals: injectionSignals,
            floor: handoffVerdict == .allow ? nil : handoffVerdict,
            binding: DecisionBinding(dependencies: [
                DecisionDependency(
                    label: "model-session-exposure",
                    of: session.exposureGeneration,
                    capturedAt: exposureGeneration),
            ]),
            budget: budget.map {
                BudgetCheck(using: $0, parameterFingerprint: destination.intentName)
            },
            egress: EgressCheck(
                using: metadata.isEmpty
                    ? inspector as any EgressInspecting
                    : HandoffEgressInspector(full: inspector, metadata: metadata),
                destination: endpoint,
                sink: endpoint == nil ? .unspecified : .url,
                payload: context),
            summary: resolvedSummary
        ) { _ in
            try await body(context)
        }
    }
}

/// The handoff's egress inspector when metadata rides along: the FULL screen
/// over the context payload (and the destination), AND the narrower metadata
/// screen over the metadata text. Both must pass. One `EgressCheck`, so the
/// verdict and its audit labels come out of the gate's single egress step —
/// a metadata refusal is an ordinary `blockedByEgress` record, with its
/// finding labels prefixed `metadata:`.
struct HandoffEgressInspector: EgressInspecting {
    let full: OutputGuard
    let metadata: String

    private var metadataBlocking: [OutputFinding] {
        full.metadataFindings(metadata, sensitiveKinds: ModelHandoffGate.metadataSensitiveKinds)
            .filter { $0.severity >= .high }
    }

    func isEgressAllowed(destination: String?, payload: String) -> Bool {
        isEgressAllowed(destination: destination, sink: .unspecified, payload: payload)
    }

    func isEgressAllowed(destination: String?, sink: EgressSinkKind, payload: String) -> Bool {
        full.isEgressAllowed(destination: destination, sink: sink, payload: payload)
            && metadataBlocking.isEmpty
    }

    func blockedEgressFindingLabels(destination: String?, payload: String) -> [String] {
        blockedEgressFindingLabels(destination: destination, sink: .unspecified, payload: payload)
    }

    func blockedEgressFindingLabels(
        destination: String?, sink: EgressSinkKind, payload: String) -> [String] {
        full.blockedEgressFindingLabels(destination: destination, sink: sink, payload: payload)
            + Set(metadataBlocking.map { "metadata:\($0.kind.rawValue)(\($0.severity.label))" })
                .sorted()
    }
}
