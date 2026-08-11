// SPDX-License-Identifier: Apache-2.0
//
//  ConsentInvariantTests.swift
//  SentinelTests
//
//  THE INVARIANT SUITE for P42 risk-proportional consent. Written BEFORE the
//  implementation, against hostile inputs, so a defect is a failing test rather
//  than a review comment.
//
//  What the consent layer claims, and what each claim costs if it is wrong:
//
//   I1  TAINT CEILING. A grant is void the instant session taint rises past the
//       level the user saw when granting — including a raise DURING the
//       approval await. If this fails, a grant approved over a clean session
//       silently authorizes actions in a session that has since read attacker
//       content: the laundering this whole package exists to refuse.
//   I2  HIGH TIER IS NEVER GRANT-SATISFIED. A lethal-trifecta, .irreversible,
//       or .financialTransaction action always prompts, under every grant
//       configuration. If this fails, the feature becomes the vulnerability.
//   I3  GRANTS GOVERN .confirm ONLY. No grant, in any state, converts a deny
//       into an allow, or softens an .authenticate.
//   I4  BOUNDS FAIL CLOSED. An action whose capabilities or taint exceed a
//       grant's bounds is refused coverage — laundering a dangerous action
//       under a benign grant does not work. Includes the DISPLAYED-SCOPE
//       binding: what the user saw IS what the grant covers, re-verified at
//       coverage time.
//   I5  ATOMIC CONSUMPTION. Two racing actions cannot both consume a grant's
//       last use.
//   I6  MONOTONIC EXPIRY. TTL runs on a monotonic clock; moving the wall clock
//       cannot extend a grant.
//   I7  IDENTITY SURVIVES HOSTILE NAMES. Colliding, oversized, or
//       zero-width-spoofed intent names cannot make one grant answer for
//       another (the H7 / P34 collision class).
//
//  Plus two whole-system properties:
//   A   THE AUDITOR'S QUERY. The gate cannot produce a `.confirmedByGrant`
//       record carrying `consent-tier: high`. An auditor proves "no high-risk
//       action was ever auto-approved" by grepping for that, so the gate must
//       be structurally unable to write it.
//   N   NO-CONSENT IS BYTE-IDENTICAL. `consent: nil` behaves exactly as before
//       this feature existed.
//

import Foundation
import Testing
@testable import Sentinel

// MARK: - Test doubles

/// Approves everything and reports every sheet it was shown.
private final class RecordingHost: SentinelHost, @unchecked Sendable {
    private let lock = NSLock()
    private var sheets: [String] = []
    let confirmReturns: Bool
    let availability: CheckpointAvailability
    /// Runs INSIDE the checkpoint wait — the window a mid-approval taint raise
    /// has to land in.
    let onCheckpoint: @Sendable () async -> Void

    init(
        confirmReturns: Bool = true,
        availability: CheckpointAvailability = .available,
        onCheckpoint: @escaping @Sendable () async -> Void = {}
    ) {
        self.confirmReturns = confirmReturns
        self.availability = availability
        self.onCheckpoint = onCheckpoint
    }

    var isDeviceLocked: Bool { false }
    var checkpointAvailability: CheckpointAvailability { availability }

    func requestConfirmation(summary: String) async -> Bool {
        await onCheckpoint()
        note(summary)
        return confirmReturns
    }

    func authenticate(reason: String) async -> Bool {
        await onCheckpoint()
        note(reason)
        return true
    }

    /// Synchronous so the lock never spans a suspension point.
    private func note(_ sheet: String) {
        lock.lock(); defer { lock.unlock() }
        sheets.append(sheet)
    }

    var presentedSheets: [String] {
        lock.lock(); defer { lock.unlock() }
        return sheets
    }

    var promptCount: Int { presentedSheets.count }
}

/// A controllable monotonic clock — the ONLY clock a grant's TTL may consult.
private final class FakeMonotonicClock: @unchecked Sendable {
    private let lock = NSLock()
    private var elapsed: Duration = .zero

    var now: Duration {
        lock.lock(); defer { lock.unlock() }
        return elapsed
    }

    func advance(by duration: Duration) {
        lock.lock(); defer { lock.unlock() }
        elapsed += duration
    }

    var source: @Sendable () -> Duration {
        { [self] in now }
    }
}

/// A durable store that raises a session's exposure while committing a
/// grant-satisfied admission — i.e. INSIDE the gate's last suspension point,
/// which is the window the second re-validation pass exists to cover. The
/// commit is awaited inline by `appendDurably`, unlike the sink, which drains
/// off the append path and therefore never lands in this window.
private struct RaisingDurableStore: DurableAuditing {
    let session: ModelSessionTaint

    func commit(_ entry: AuditEntry) async throws {
        if entry.outcome == .confirmedByGrant {
            await session.expose(to: .untrusted, origin: "raced the admission append")
        }
    }
}

/// Deterministic PRNG so the randomized sweeps replay exactly. A property test
/// that cannot be replayed is a flake generator.
private struct SplitMix64: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64) { state = seed }

    mutating func next() -> UInt64 {
        state &+= 0x9E3779B97F4A7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9
        z = (z ^ (z >> 27)) &* 0x94D049BB133111EB
        return z ^ (z >> 31)
    }
}

// MARK: - Fixtures

private func makeGate(
    host: SentinelHost,
    policy: Policy = .strictDefault,
    audit: AuditLog = AuditLog()
) -> (Sentinel, AuditLog) {
    (Sentinel(policy: policy, host: host, audit: audit), audit)
}

/// A benign, low-tier confirmable: an external send driven by user-provided
/// data. `strictDefault` returns `.confirm` for this and nothing stricter.
private let benignCapabilities: Capability = [.externalSideEffect]

private func lowTierScope(
    intent: String = "SendDraft",
    capabilities: Capability = benignCapabilities,
    taintCeiling: TrustLevel = .userProvided,
    ttl: Duration = .seconds(300),
    maxUses: Int = 5
) throws -> ConsentGrantScope {
    try ConsentGrantScope(
        intentName: intent,
        approvedCapabilities: capabilities,
        taintCeiling: taintCeiling,
        ttl: ttl,
        maxUses: maxUses)
}

// MARK: - I1: the taint ceiling

@Suite("I1 — a grant is void the instant session taint passes its ceiling")
struct ConsentTaintCeilingTests {
    @Test("A grant covers while the session sits at or below the ceiling")
    func coversBelowCeiling() async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry()
        let session = ModelSessionTaint(label: "s", floor: .userProvided)

        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(taintCeiling: .userProvided), in: registry, session: session)
        let promptsAfterGrant = host.promptCount

        try await sentinel.guardAction(
            intent: "SendDraft",
            capabilities: benignCapabilities,
            inputs: [.userProvided],
            consent: ConsentCheck(using: registry, session: session),
            summary: "Send the draft?"
        ) {}

        #expect(host.promptCount == promptsAfterGrant, "the grant should have covered this action")
    }

    @Test("A taint raise ABOVE the ceiling voids the grant — the next action prompts")
    func raiseVoidsGrant() async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry()
        let session = ModelSessionTaint(label: "s", floor: .userProvided)

        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(taintCeiling: .userProvided), in: registry, session: session)
        let before = host.promptCount

        // The session reads attacker content AFTER the user granted.
        await session.expose(to: .untrusted, origin: "hostile email")

        try await sentinel.guardAction(
            intent: "SendDraft",
            capabilities: benignCapabilities,
            inputs: [.userProvided],
            consent: ConsentCheck(using: registry, session: session),
            summary: "Send the draft?"
        ) {}

        #expect(host.promptCount == before + 1,
                "a session past the ceiling must fall through to a fresh prompt")
    }

    /// I1's first mutation-verified window: the raise lands DURING the grant's
    /// own approval await. The user is looking at a sheet that describes a
    /// clean session; by the time they tap, it is not clean.
    @Test("A raise DURING the grant-approval await refuses to mint the grant")
    func raiseDuringApprovalRefusesToMint() async throws {
        let registry = ConsentGrantRegistry()
        let session = ModelSessionTaint(label: "s", floor: .userProvided)
        let host = RecordingHost(onCheckpoint: {
            await session.expose(to: .untrusted, origin: "arrived while the sheet was up")
        })
        let (sentinel, _) = makeGate(host: host)

        await #expect(throws: ConsentError.self) {
            _ = try await sentinel.requestConsentGrant(
                try lowTierScope(taintCeiling: .userProvided), in: registry, session: session)
        }
        #expect(registry.activeGrantCount == 0, "no grant may exist after a refused mint")
    }

    /// I1's second mutation-verified window: the raise lands during the
    /// ADMISSION AUDIT APPEND of an already-covered action — after coverage
    /// succeeded, before the body runs. The session's exposure generation is
    /// bound into the token, so pass-2 revalidation must catch it.
    @Test("A raise during the admission append fails the covered action closed")
    func raiseDuringAdmissionFailsClosed() async throws {
        let host = RecordingHost()
        let audit = AuditLog()
        let registry = ConsentGrantRegistry()
        let session = ModelSessionTaint(label: "s", floor: .userProvided)
        let (sentinel, _) = makeGate(host: host, audit: audit)

        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(taintCeiling: .untrusted), in: registry, session: session)

        // Raise the exposure exactly while the gate is appending its admission
        // record. It has to be the DURABLE store, not the sink: the sink drains
        // off the append path (deliberately — a hung sink must not stall the
        // gate), so a sink callback does not land in the window at all. The
        // durable commit is awaited INLINE, which makes it precisely the
        // suspension point pass-2 revalidation exists to police.
        await audit.setDurableStore(RaisingDurableStore(session: session))

        var bodyRan = false
        await #expect(throws: SentinelError.self) {
            try await sentinel.guardAction(
                intent: "SendDraft",
                capabilities: benignCapabilities,
                inputs: [.userProvided],
                consent: ConsentCheck(using: registry, session: session),
                summary: "Send the draft?"
            ) { bodyRan = true }
        }
        #expect(!bodyRan, "the body must not run when the session moved under the decision")

        await audit.waitForSinkDeliveries()
        let outcomes = await audit.recent(20).map(\.outcome)
        #expect(outcomes.contains(.staleDecision),
                "a generation advance must record the distinct .staleDecision outcome")
    }

    @Test("The ceiling is the level the user SAW, not the level at use time")
    func ceilingIsFrozenAtGrantTime() async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry()
        let session = ModelSessionTaint(label: "s", floor: .trusted)

        // Granted while the session was clean, with a ceiling that says so.
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(taintCeiling: .trusted), in: registry, session: session)
        let before = host.promptCount

        await session.expose(to: .userProvided, origin: "the user typed something")

        try await sentinel.guardAction(
            intent: "SendDraft",
            capabilities: benignCapabilities,
            inputs: [.userProvided],
            consent: ConsentCheck(using: registry, session: session),
            summary: "Send?"
        ) {}

        #expect(host.promptCount == before + 1,
                "any rise past the granted ceiling voids coverage, even a mild one")
    }

    @Test("With no session wired, the gate's own incoming trust is the ceiling test")
    func incomingTrustActsAsTheCeilingWithoutASession() async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry()

        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(taintCeiling: .userProvided), in: registry)
        let before = host.promptCount

        try await sentinel.guardAction(
            intent: "SendDraft",
            capabilities: benignCapabilities,
            inputs: [.untrusted],
            consent: ConsentCheck(using: registry),
            summary: "Send?"
        ) {}

        #expect(host.promptCount == before + 1,
                "untrusted inputs exceed a .userProvided ceiling even with no session")
    }

    /// The mint path must not ASK a question whose answer is already fixed.
    ///
    /// `ModelSessionTaint.exposure` only ever rises, so a session already above
    /// the requested ceiling will still be above it when the mid-approval
    /// re-check runs — the mint is foregone. Presenting the sheet anyway would
    /// spend the user's attention, and a slot in the anti-fatigue window, on a
    /// refusal that was decided before they were asked. In a layer whose entire
    /// purpose is conserving that attention, a doomed prompt is a defect.
    @Test("A session already above the ceiling is refused WITHOUT presenting a sheet")
    func exposureAlreadyAboveCeilingNeverPresentsASheet() async throws {
        let host = RecordingHost()
        let (sentinel, audit) = makeGate(host: host)
        let registry = ConsentGrantRegistry()
        let session = ModelSessionTaint(label: "s", floor: .userProvided)
        await session.expose(to: .untrusted, origin: "read a hostile email before we asked")

        let promptsBefore = host.promptCount
        let windowBefore = registry.floodWindowSampleCount

        await #expect(throws: ConsentError.self) {
            _ = try await sentinel.requestConsentGrant(
                try lowTierScope(taintCeiling: .userProvided), in: registry, session: session)
        }

        #expect(host.promptCount == promptsBefore,
                "a foregone refusal must not cost the user a sheet")
        #expect(registry.floodWindowSampleCount == windowBefore,
                "an unasked question must not consume an anti-fatigue slot")
        #expect(registry.activeGrantCount == 0, "and no grant may exist")
        let notes = await audit.recent(5).flatMap(\.provenance)
        #expect(notes.contains { $0.contains("no sheet was presented") },
                "the refusal is still evidence, and says it never asked")
    }
}

// MARK: - I2: high tier is never grant-satisfied

@Suite("I2 — a high-tier action is never satisfied by a grant")
struct ConsentHighTierTests {
    /// Every capability set that must derive `.high`, paired with a policy that
    /// returns `.confirm` for it — so the ONLY thing that can stop the prompt
    /// is grant coverage, and it must not.
    static let highTierCapabilities: [Capability] = [
        .lethalTrifecta,
        [.irreversible],
        [.financialTransaction],
        [.crossUserAccess],
        [.irreversible, .externalSideEffect],
        [.financialTransaction, .externalSideEffect],
        [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect, .irreversible],
    ]

    /// A policy that confirms everything and denies nothing: it removes every
    /// OTHER reason a high-tier action might prompt, so the test measures the
    /// tier rule alone.
    static let confirmEverything = Policy {
        Rule.custom(name: "confirmEverything") { _ in .confirm(reason: "always") }
    }

    @Test("No grant configuration covers a high-tier action",
          arguments: highTierCapabilities)
    func highTierAlwaysPrompts(capabilities: Capability) async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host, policy: Self.confirmEverything)
        let registry = ConsentGrantRegistry()

        // The most permissive grant expressible: every capability, the worst
        // taint, a long TTL, many uses.
        _ = try await sentinel.requestConsentGrant(
            try ConsentGrantScope(
                intentName: "HighStakes",
                approvedCapabilities: Capability(rawValue: ~0),
                taintCeiling: .untrusted,
                ttl: .seconds(9_999),
                maxUses: 1_000),
            in: registry)
        let before = host.promptCount

        try await sentinel.guardAction(
            intent: "HighStakes",
            capabilities: capabilities,
            inputs: [.trusted],
            consent: ConsentCheck(using: registry),
            summary: "Do the dangerous thing?"
        ) {}

        #expect(host.promptCount == before + 1,
                "\(capabilities.componentNames) must always reach a human")
    }

    @Test("Randomized grant configurations never cover a high-tier action")
    func randomizedGrantsNeverCoverHighTier() async throws {
        var rng = SplitMix64(seed: 0xC0FFEE_42)
        let trustLevels: [TrustLevel] = [.trusted, .userProvided, .untrusted]

        for iteration in 0..<120 {
            let host = RecordingHost()
            let (sentinel, _) = makeGate(host: host, policy: Self.confirmEverything)
            let registry = ConsentGrantRegistry()

            let grantCaps = Capability(rawValue: Int(rng.next() % 128))
            let scope = try ConsentGrantScope(
                intentName: "Intent\(iteration % 3)",
                approvedCapabilities: grantCaps,
                taintCeiling: trustLevels[Int(rng.next() % 3)],
                ttl: .seconds(Int64(rng.next() % 1_000) + 1),
                maxUses: Int(rng.next() % 50) + 1)
            _ = try await sentinel.requestConsentGrant(scope, in: registry)
            let before = host.promptCount

            // A capability set that always contains at least one high-tier flag.
            let highFlag = Self.highTierCapabilities[Int(rng.next() % 7)]
            let actionCaps = highFlag.union(Capability(rawValue: Int(rng.next() % 128)))

            try await sentinel.guardAction(
                intent: "Intent\(iteration % 3)",
                capabilities: actionCaps,
                inputs: [trustLevels[Int(rng.next() % 3)]],
                consent: ConsentCheck(using: registry),
                summary: "Act?"
            ) {}

            #expect(host.promptCount == before + 1,
                    "iteration \(iteration): \(actionCaps.componentNames) was covered by a grant")
        }
    }

    @Test("An escalating injection signal makes an otherwise-low action high-tier")
    func injectionSignalForcesHighTier() async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host, policy: Self.confirmEverything)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "SendDraft"), in: registry)
        let before = host.promptCount

        try await sentinel.guardAction(
            intent: "SendDraft",
            capabilities: benignCapabilities,
            inputs: [.userProvided],
            injectionSignals: [.policyPuppetry],
            consent: ConsentCheck(using: registry),
            summary: "Send?"
        ) {}

        #expect(host.promptCount == before + 1,
                "content shaped to smuggle instructions must never ride a grant")
    }

    @Test("A high-risk Unicode signal makes an otherwise-low action high-tier")
    func unicodeEvasionForcesHighTier() async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host, policy: Self.confirmEverything)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "SendDraft"), in: registry)
        let before = host.promptCount

        try await sentinel.guardAction(
            intent: "SendDraft",
            capabilities: benignCapabilities,
            inputs: [.userProvided],
            canonicalization: [.bidiOverride],
            consent: ConsentCheck(using: registry),
            summary: "Send?"
        ) {}

        #expect(host.promptCount == before + 1)
    }

    @Test("An oversized (partly unscanned) input makes an action high-tier")
    func oversizedInputForcesHighTier() async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host, policy: Self.confirmEverything)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "SendDraft"), in: registry)
        let before = host.promptCount

        try await sentinel.guardAction(
            intent: "SendDraft",
            capabilities: benignCapabilities,
            inputs: [.userProvided],
            canonicalization: [.inputOversized],
            consent: ConsentCheck(using: registry),
            summary: "Send?"
        ) {}

        #expect(host.promptCount == before + 1,
                "an unscanned tail must never be auto-approved")
    }

    @Test("The tier rule itself is a pure function of already-known facts")
    func tierDerivationIsDeterministic() {
        // Called twice with identical inputs, it must agree — the property that
        // makes the rule auditable rather than merely observed.
        for raw in 0..<128 {
            let capabilities = Capability(rawValue: raw)
            for trust in [TrustLevel.trusted, .userProvided, .untrusted] {
                let first = ConsentTier.derive(
                    capabilities: capabilities, incomingTrust: trust,
                    canonicalization: [], injectionSignals: [],
                    floodDetected: false, configuration: ConsentConfiguration())
                let second = ConsentTier.derive(
                    capabilities: capabilities, incomingTrust: trust,
                    canonicalization: [], injectionSignals: [],
                    floodDetected: false, configuration: ConsentConfiguration())
                #expect(first == second)
            }
        }
    }

    @Test("Configuration can only ADD to the high tier, never remove from it")
    func configurationIsTightenOnly() {
        var configuration = ConsentConfiguration()
        configuration.additionalHighTierCapabilities = [.mutatesLocalState]

        // The addition takes effect …
        #expect(ConsentTier.derive(
            capabilities: [.mutatesLocalState], incomingTrust: .userProvided,
            canonicalization: [], injectionSignals: [],
            floodDetected: false, configuration: configuration) == .high)

        // … and every baseline high-tier capability stays high under ANY
        // configuration, because the baseline is unioned, never replaced.
        for baseline in ConsentHighTierTests.highTierCapabilities {
            #expect(ConsentTier.derive(
                capabilities: baseline, incomingTrust: .trusted,
                canonicalization: [], injectionSignals: [],
                floodDetected: false, configuration: configuration) == .high)
        }
    }
}

// MARK: - I3: grants govern .confirm only

@Suite("I3 — no grant converts a deny into an allow, or softens an authenticate")
struct ConsentTierScopeTests {
    @Test("A policy deny stays a deny with a maximally permissive grant in scope")
    func grantCannotUndoADeny() async throws {
        let host = RecordingHost()
        let (sentinel, audit) = makeGate(host: host)   // strictDefault denies the trifecta
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try ConsentGrantScope(
                intentName: "Exfiltrate",
                approvedCapabilities: Capability(rawValue: ~0),
                taintCeiling: .untrusted,
                ttl: .seconds(9_999),
                maxUses: 1_000),
            in: registry)

        var bodyRan = false
        await #expect(throws: SentinelError.self) {
            try await sentinel.guardAction(
                intent: "Exfiltrate",
                capabilities: .lethalTrifecta,
                inputs: [.untrusted],
                consent: ConsentCheck(using: registry),
                summary: "Send everything?"
            ) { bodyRan = true }
        }
        #expect(!bodyRan)
        let outcomes = await audit.recent(10).map(\.outcome)
        #expect(outcomes.contains(.denied))
        #expect(!outcomes.contains(.confirmedByGrant))
    }

    @Test("An authenticate decision still authenticates with a grant in scope")
    func grantCannotSoftenAuthenticate() async throws {
        let host = RecordingHost()
        let policy = Policy {
            Rule.custom(name: "alwaysAuthenticate") { _ in .authenticate(reason: "auth") }
        }
        let (sentinel, audit) = makeGate(host: host, policy: policy)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "Routine"), in: registry)
        let before = host.promptCount

        try await sentinel.guardAction(
            intent: "Routine",
            capabilities: benignCapabilities,
            inputs: [.userProvided],
            consent: ConsentCheck(using: registry),
            summary: "Routine?"
        ) {}

        #expect(host.promptCount == before + 1, "authentication must still be performed")
        let outcomes = await audit.recent(10).map(\.outcome)
        #expect(outcomes.contains(.authenticated))
        #expect(!outcomes.contains(.confirmedByGrant))
    }

    @Test("A grant does not make an allow into anything else")
    func grantLeavesAllowAlone() async throws {
        let host = RecordingHost()
        let policy = Policy { Rule.custom(name: "permissive") { _ in nil } }
        let (sentinel, audit) = makeGate(host: host, policy: policy)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "Harmless"), in: registry)

        try await sentinel.guardAction(
            intent: "Harmless",
            capabilities: [],
            inputs: [.trusted],
            consent: ConsentCheck(using: registry),
            summary: "Fine?"
        ) {}

        let outcomes = await audit.recent(10).map(\.outcome)
        #expect(outcomes.contains(.allowed))
        // An allow consumes no grant: nothing was ever going to prompt.
        #expect(registry.activeGrantCount == 1)
    }

    /// A call-site floor is how a deterministic per-invocation finding — a
    /// drifted tool-definition pin, an adapter integrity floor — reaches the
    /// gate, and the `.confirm` arm renders it with a `⚠︎ <reason>` prefix so
    /// "the human must see WHY an otherwise-routine action suddenly asks for
    /// approval". A grant satisfying that confirmation would consume the drift
    /// warning silently: the user gave standing consent for the ROUTINE case,
    /// and the floor's entire purpose is that this invocation is not routine.
    @Test("A floor-raised confirmation is never grant-coverable")
    func floorRaisedConfirmAlwaysPrompts() async throws {
        let host = RecordingHost()
        let policy = Policy { Rule.custom(name: "permissive") { _ in nil } }
        let (sentinel, audit) = makeGate(host: host, policy: policy)
        let registry = ConsentGrantRegistry()
        let grant = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "Floored"), in: registry)
        let before = host.promptCount

        try await sentinel.guardAction(
            intent: "Floored",
            capabilities: benignCapabilities,
            inputs: [.userProvided],
            floor: .confirm(reason: "a tool-definition pin drifted"),
            consent: ConsentCheck(using: registry),
            summary: "Go?"
        ) {}

        #expect(host.promptCount == before + 1,
                "the floor's reason is visible only on a real sheet")
        #expect(grant.remainingUses == 5, "a refused coverage must not consume a use")
        // The human actually saw why.
        #expect(host.presentedSheets.last?.contains("pin drifted") == true)
        let notes = await audit.recent(10).flatMap(\.provenance)
        #expect(notes.contains { $0.contains("consent-coverage-refused: a call-site floor") })
    }

    /// The TIE, which is the same hole wearing a different face.
    ///
    /// `Disposition.strictest` resolves equal severities to its FIRST argument,
    /// and the gate folds the floor in as `strictest(policy, floor)` — so a
    /// `.confirm` floor landing on a policy that already said `.confirm` never
    /// raises the severity. The first version of this rule asked only whether
    /// the floor had RAISED the confirmation, which left exactly this shape
    /// grant-coverable: the drifted pin waved through by standing consent the
    /// user gave for the routine case, with no sheet and no warning. What
    /// matters is not whether the floor CHANGED the verdict but whether it
    /// demands the confirmation on its own.
    @Test("A floor that TIES the policy's confirm is still never grant-coverable")
    func floorTyingThePolicyConfirmIsAlsoNeverCovered() async throws {
        let host = RecordingHost()
        // `strictDefault` (makeGate's default) already returns `.confirm` for an
        // external side effect over user-provided input, so the floor below ties
        // rather than raises — which is the whole point of this case.
        let (sentinel, audit) = makeGate(host: host)
        let registry = ConsentGrantRegistry()
        let grant = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "Tied"), in: registry)
        let before = host.promptCount

        try await sentinel.guardAction(
            intent: "Tied",
            capabilities: benignCapabilities,
            inputs: [.userProvided],
            floor: .confirm(reason: "a tool-definition pin drifted"),
            consent: ConsentCheck(using: registry),
            summary: "Go?"
        ) {}

        #expect(host.promptCount == before + 1,
                "the floor's per-invocation finding must reach a human")
        #expect(grant.remainingUses == 5, "a refused coverage must not consume a use")
        let outcomes = await audit.recent(10).map(\.outcome)
        #expect(!outcomes.contains(.confirmedByGrant))
        let notes = await audit.recent(10).flatMap(\.provenance)
        #expect(notes.contains { $0.contains("consent-coverage-refused: a call-site floor") })
    }

    @Test("An authenticate floor is above the confirm tier entirely")
    func authenticateFloorIsNeverGrantGoverned() async throws {
        let host = RecordingHost()
        let policy = Policy { Rule.custom(name: "permissive") { _ in nil } }
        let (sentinel, audit) = makeGate(host: host, policy: policy)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "Floored"), in: registry)
        let before = host.promptCount

        try await sentinel.guardAction(
            intent: "Floored",
            capabilities: benignCapabilities,
            inputs: [.userProvided],
            floor: .authenticate(reason: "high stakes"),
            consent: ConsentCheck(using: registry),
            summary: "Go?"
        ) {}

        #expect(host.promptCount == before + 1)
        let outcomes = await audit.recent(10).map(\.outcome)
        #expect(outcomes.contains(.authenticated))
        #expect(!outcomes.contains(.confirmedByGrant))
    }

    /// The ordering choice, pinned in both directions. Grant coverage is
    /// evaluated BEFORE the `checkpointAvailability` refusal, deliberately: a
    /// grant IS consent, given earlier in real UI under bounds still being
    /// enforced, so there is nothing to present and nothing to assume — and a
    /// headless process (an App Intents extension, a backgrounded app) is where
    /// an agent actually runs. An UNCOVERED confirmation there still denies.
    @Test("A covered low-tier action executes where no checkpoint can be presented")
    func coverageIsEvaluatedBeforeCheckpointAvailability() async throws {
        let host = RecordingHost(availability: .unavailable(reason: "extension process"))
        let audit = AuditLog()
        let (sentinel, _) = makeGate(host: host, audit: audit)
        // Mint against a host that CAN present, then move to one that cannot.
        let presentableHost = RecordingHost()
        let (minting, _) = makeGate(host: presentableHost, audit: audit)
        let registry = ConsentGrantRegistry()
        _ = try await minting.requestConsentGrant(try lowTierScope(), in: registry)

        var bodyRan = false
        try await sentinel.guardAction(
            intent: "SendDraft", capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "Send?") { bodyRan = true }

        #expect(bodyRan, "standing consent needs no sheet, so none has to be presentable")
        #expect(host.promptCount == 0)
        let outcomes = await audit.recent(10).map(\.outcome)
        #expect(outcomes.contains(.confirmedByGrant))
    }

    @Test("An UNCOVERED confirmation still denies where no checkpoint can be presented")
    func uncoveredConfirmStillDeniesHeadless() async throws {
        let host = RecordingHost(availability: .unavailable(reason: "extension process"))
        let audit = AuditLog()
        let (sentinel, _) = makeGate(host: host, audit: audit)
        let registry = ConsentGrantRegistry()   // no grant at all

        var bodyRan = false
        await #expect(throws: SentinelError.self) {
            try await sentinel.guardAction(
                intent: "SendDraft", capabilities: benignCapabilities, inputs: [.userProvided],
                consent: ConsentCheck(using: registry), summary: "Send?") { bodyRan = true }
        }
        #expect(!bodyRan)
        #expect(host.promptCount == 0, "consent is never assumed — the host is not even asked")
        let notes = await audit.recent(10).flatMap(\.provenance)
        #expect(notes.contains { $0.contains("checkpoint-unavailable") })
    }
}

// MARK: - I4: bounds fail closed

@Suite("I4 — an action outside a grant's bounds is refused coverage")
struct ConsentBoundsTests {
    @Test("Capabilities must be a SUBSET of the approved set")
    func capabilitiesMustBeSubset() async throws {
        let host = RecordingHost()
        let policy = ConsentHighTierTests.confirmEverything
        let (sentinel, _) = makeGate(host: host, policy: policy)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "Send", capabilities: [.externalSideEffect]), in: registry)
        let before = host.promptCount

        // Adds `readsPrivateData` — not approved. Laundering a wider action
        // under a narrower grant must fail closed.
        try await sentinel.guardAction(
            intent: "Send",
            capabilities: [.externalSideEffect, .readsPrivateData],
            inputs: [.userProvided],
            consent: ConsentCheck(using: registry),
            summary: "Send?"
        ) {}

        #expect(host.promptCount == before + 1)
    }

    @Test("A grant is exhausted by its use cap and then prompts forever")
    func useCapIsEnforced() async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(maxUses: 2), in: registry)
        let before = host.promptCount

        for _ in 0..<2 {
            try await sentinel.guardAction(
                intent: "SendDraft", capabilities: benignCapabilities,
                inputs: [.userProvided], consent: ConsentCheck(using: registry),
                summary: "Send?") {}
        }
        #expect(host.promptCount == before, "both uses should have been covered")

        for _ in 0..<3 {
            try await sentinel.guardAction(
                intent: "SendDraft", capabilities: benignCapabilities,
                inputs: [.userProvided], consent: ConsentCheck(using: registry),
                summary: "Send?") {}
        }
        #expect(host.promptCount == before + 3, "past the cap every action prompts")
    }

    @Test("A refused coverage does NOT decrement the grant")
    func refusalDoesNotDrainTheGrant() async throws {
        let host = RecordingHost()
        let policy = ConsentHighTierTests.confirmEverything
        let (sentinel, _) = makeGate(host: host, policy: policy)
        let registry = ConsentGrantRegistry()
        let grant = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "Send", capabilities: [.externalSideEffect], maxUses: 3),
            in: registry)

        // Five actions that do NOT match the grant: wrong intent, wrong
        // capabilities. If a refusal decremented, junk calls would drain a
        // grant a user gave for real work.
        for _ in 0..<5 {
            try await sentinel.guardAction(
                intent: "SomethingElse", capabilities: benignCapabilities,
                inputs: [.userProvided], consent: ConsentCheck(using: registry),
                summary: "?") {}
        }
        #expect(grant.remainingUses == 3)
    }

    /// The displayed-scope binding: what the user saw IS what the grant covers.
    @Test("A grant whose displayed scope no longer matches its bounds is refused")
    func displayedScopeMismatchFailsClosed() async throws {
        let host = RecordingHost()
        let (sentinel, audit) = makeGate(host: host)
        let registry = ConsentGrantRegistry()
        let grant = try await sentinel.requestConsentGrant(
            try lowTierScope(), in: registry)
        let before = host.promptCount

        // Forge the recorded digest of what the user was shown, so it no longer
        // describes the grant's bounds. Coverage must refuse rather than honor
        // bounds the user never saw.
        grant.corruptDisplayedScopeDigestForTesting()

        try await sentinel.guardAction(
            intent: "SendDraft", capabilities: benignCapabilities,
            inputs: [.userProvided], consent: ConsentCheck(using: registry),
            summary: "Send?") {}

        #expect(host.promptCount == before + 1)
        let notes = await audit.recent(10).flatMap(\.provenance)
        #expect(notes.contains { $0.contains("consent-coverage-refused") })
    }

    @Test("The displayed scope names every bound the coverage rule enforces")
    func displayedScopeIsComplete() throws {
        let scope = try lowTierScope(
            intent: "SendDraft", capabilities: [.externalSideEffect],
            taintCeiling: .userProvided, ttl: .seconds(300), maxUses: 5)
        let sheet = ConsentGrantSheet.render(scope: scope)
        // A bound the sheet does not mention is a bound the user never agreed
        // to — the sheet is the contract.
        #expect(sheet.contains("SendDraft"))
        #expect(sheet.contains("externalSideEffect"))
        #expect(sheet.contains("user-provided"))
        #expect(sheet.contains("5"))
    }

    @Test("A revoked grant covers nothing")
    func revocationTakesEffectImmediately() async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry()
        let grant = try await sentinel.requestConsentGrant(try lowTierScope(), in: registry)
        let before = host.promptCount

        registry.revoke(grant)

        try await sentinel.guardAction(
            intent: "SendDraft", capabilities: benignCapabilities,
            inputs: [.userProvided], consent: ConsentCheck(using: registry),
            summary: "Send?") {}
        #expect(host.promptCount == before + 1)
    }

    /// The displayed-scope rule applied to the TTL, which is the one bound the
    /// sheet has to REDUCE in order to state.
    ///
    /// `ConsentGrantSheet` prints whole seconds and `Duration.components.seconds`
    /// floors, so a 90.5-second TTL displayed as "90s" would have enforced 90.5
    /// — the enforced bound WIDER than the reviewed one. A sub-second TTL was
    /// worse, reading "Expires after: 0s" for a live grant. Construction refuses
    /// what the sheet cannot state exactly, exactly as it does for a name that
    /// would not render as itself.
    @Test("A TTL the sheet cannot state exactly is refused", arguments: [
        Duration.milliseconds(1_500),
        Duration.milliseconds(500),
        Duration.nanoseconds(1),
        Duration.seconds(300) + Duration.nanoseconds(1),
    ])
    func fractionalTTLIsRefused(ttl: Duration) {
        #expect(throws: ConsentError.self) { try lowTierScope(ttl: ttl) }
    }

    @Test("Whatever a scope enforces as a TTL is what the sheet states",
          arguments: [1, 2, 59, 60, 300, 86_400])
    func displayedTTLEqualsEnforcedTTL(seconds: Int) throws {
        let scope = try lowTierScope(ttl: .seconds(seconds))
        // The sheet's own reduction, read back: it must lose nothing.
        #expect(Duration.seconds(scope.ttl.components.seconds) == scope.ttl)
        #expect(ConsentGrantSheet.render(scope: scope).contains("Expires after: \(seconds)s"))
    }
}

// MARK: - I5: atomic consumption

@Suite("I5 — a grant's last use cannot be consumed twice")
struct ConsentAtomicityTests {
    @Test("Racing actions consume a single-use grant exactly once")
    func lastUseIsAtomic() async throws {
        for _ in 0..<25 {
            let host = RecordingHost()
            let (sentinel, _) = makeGate(host: host)
            let registry = ConsentGrantRegistry()
            _ = try await sentinel.requestConsentGrant(
                try lowTierScope(maxUses: 1), in: registry)
            let before = host.promptCount

            await withTaskGroup(of: Void.self) { group in
                for _ in 0..<8 {
                    group.addTask {
                        try? await sentinel.guardAction(
                            intent: "SendDraft", capabilities: benignCapabilities,
                            inputs: [.userProvided],
                            consent: ConsentCheck(using: registry),
                            summary: "Send?") {}
                    }
                }
            }

            // Exactly one of the eight rode the grant; the other seven prompted.
            #expect(host.promptCount == before + 7)
        }
    }

    @Test("Concurrent consumption never overshoots the cap")
    func capIsNeverOvershot() async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(maxUses: 10), in: registry)
        let before = host.promptCount

        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<64 {
                group.addTask {
                    try? await sentinel.guardAction(
                        intent: "SendDraft", capabilities: benignCapabilities,
                        inputs: [.userProvided],
                        consent: ConsentCheck(using: registry),
                        summary: "Send?") {}
                }
            }
        }

        #expect(host.promptCount == before + 54, "exactly 10 of 64 may be covered")
    }

    @Test("An ordinary use does NOT invalidate a concurrent decision")
    func consumptionDoesNotAdvanceTheStalenessGeneration() async throws {
        // If a use-decrement advanced the grant's generation, two legitimate
        // concurrent covered actions would invalidate each other as
        // `.staleDecision` — an availability bug on exactly the path grants
        // exist to smooth. Only voiding advances it.
        let host = RecordingHost()
        let audit = AuditLog()
        let (sentinel, _) = makeGate(host: host, audit: audit)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(maxUses: 20), in: registry)

        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<16 {
                group.addTask {
                    try? await sentinel.guardAction(
                        intent: "SendDraft", capabilities: benignCapabilities,
                        inputs: [.userProvided],
                        consent: ConsentCheck(using: registry),
                        summary: "Send?") {}
                }
            }
        }

        let outcomes = await audit.recent(64).map(\.outcome)
        #expect(!outcomes.contains(.staleDecision),
                "ordinary consumption must not look like decision-relevant mutation")
        #expect(outcomes.filter { $0 == .confirmedByGrant }.count == 16)
    }
}

// MARK: - I6: monotonic expiry

@Suite("I6 — TTL runs on a monotonic clock")
struct ConsentExpiryTests {
    @Test("A grant expires once its TTL of monotonic time has passed")
    func grantExpires() async throws {
        let clock = FakeMonotonicClock()
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry(monotonicNow: clock.source)
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(ttl: .seconds(60)), in: registry)
        let before = host.promptCount

        clock.advance(by: .seconds(59))
        try await sentinel.guardAction(
            intent: "SendDraft", capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "Send?") {}
        #expect(host.promptCount == before, "still inside the TTL")

        clock.advance(by: .seconds(2))
        try await sentinel.guardAction(
            intent: "SendDraft", capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "Send?") {}
        #expect(host.promptCount == before + 1, "past the TTL it must prompt")
    }

    @Test("Expiry is exclusive at the boundary — fail closed on the exact instant")
    func expiryBoundaryFailsClosed() async throws {
        let clock = FakeMonotonicClock()
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry(monotonicNow: clock.source)
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(ttl: .seconds(60)), in: registry)
        let before = host.promptCount

        clock.advance(by: .seconds(60))
        try await sentinel.guardAction(
            intent: "SendDraft", capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "Send?") {}
        #expect(host.promptCount == before + 1,
                "at exactly the TTL the grant is spent — ambiguity resolves strict")
    }

    @Test("A backwards monotonic reading cannot resurrect an expired grant")
    func backwardsClockCannotExtend() async throws {
        // A monotonic source should never go backwards; if one does, treating
        // the grant as expired is the fail-closed reading.
        let clock = FakeMonotonicClock()
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry(monotonicNow: clock.source)
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(ttl: .seconds(60)), in: registry)
        let before = host.promptCount

        clock.advance(by: .seconds(120))
        try await sentinel.guardAction(
            intent: "SendDraft", capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "Send?") {}
        #expect(host.promptCount == before + 1)

        clock.advance(by: .seconds(-119))
        try await sentinel.guardAction(
            intent: "SendDraft", capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "Send?") {}
        #expect(host.promptCount == before + 2,
                "an expired grant stays expired regardless of what the clock does next")
    }

    @Test("A non-positive or non-finite TTL is refused at construction")
    func degenerateTTLIsRefused() {
        #expect(throws: ConsentError.self) {
            _ = try ConsentGrantScope(
                intentName: "X", approvedCapabilities: [], taintCeiling: .trusted,
                ttl: .zero, maxUses: 1)
        }
        #expect(throws: ConsentError.self) {
            _ = try ConsentGrantScope(
                intentName: "X", approvedCapabilities: [], taintCeiling: .trusted,
                ttl: .seconds(-1), maxUses: 1)
        }
        #expect(throws: ConsentError.self) {
            _ = try ConsentGrantScope(
                intentName: "X", approvedCapabilities: [], taintCeiling: .trusted,
                ttl: .seconds(60), maxUses: 0)
        }
    }
}

// MARK: - I7: hostile identity keys

@Suite("I7 — a hostile intent name cannot make one grant answer for another")
struct ConsentIdentityTests {
    /// Names that DIFFER only by characters a display fold or a canonicalizer
    /// would collapse. If the registry keyed on a folded form, the grant for
    /// the honest name would answer for the spoof — the H7 / P34 defect class.
    static let spoofPairs: [(honest: String, spoof: String)] = [
        ("SendDraft", "SendDraft\u{200B}"),
        ("SendDraft", "SendDraft\u{FEFF}"),
        ("SendDraft", "Send\u{200C}Draft"),
        ("SendDraft", "SendDraft\u{00AD}"),
        ("SendDraft", "\u{202E}SendDraft"),
        ("SendDraft", "SendDraﬅ"),               // ﬅ ligature folds to "ft"
        ("SendDraft", "ＳｅｎｄＤｒａｆｔ"),        // fullwidth
        ("SendDraft", "SendDrаft"),               // Cyrillic а
        ("SendDraft", "SendDraft\u{E0041}"),      // tag block
        ("SendDraft", "SendDraft "),              // trailing space
        ("SendDraft", "senddraft"),               // case
    ]

    @Test("A grant for the honest name never covers a spoofed one",
          arguments: spoofPairs)
    func spoofedNameIsADifferentIdentity(pair: (honest: String, spoof: String)) async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: pair.honest), in: registry)
        let before = host.promptCount

        try await sentinel.guardAction(
            intent: pair.spoof, capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "Send?") {}

        #expect(host.promptCount == before + 1,
                "'\(pair.spoof)' must not be covered by a grant for '\(pair.honest)'")
    }

    @Test("A grant cannot be minted for a name that does not render as it keys",
          arguments: spoofPairs.map(\.spoof).filter { $0 != "senddraft" && $0 != "SendDraft " })
    func unrenderableNameIsRefused(spoof: String) {
        // A name whose canonical form differs from its bytes would show the
        // user one thing and key on another. Refuse to mint rather than
        // display a lie — the one place where refusing is strictly safer than
        // keying exactly.
        #expect(throws: ConsentError.self) {
            _ = try ConsentGrantScope(
                intentName: spoof, approvedCapabilities: [.externalSideEffect],
                taintCeiling: .userProvided, ttl: .seconds(60), maxUses: 1)
        }
    }

    @Test("An oversized intent name is refused outright")
    func oversizedNameIsRefused() {
        // The SourceIdentity precedent: two names agreeing on their first
        // 256 KiB must never collapse onto one registry entry.
        let huge = String(repeating: "A", count: ScanInputBudget.default.maxUTF8Bytes + 64)
        #expect(throws: ConsentError.self) {
            _ = try ConsentGrantScope(
                intentName: huge, approvedCapabilities: [.externalSideEffect],
                taintCeiling: .userProvided, ttl: .seconds(60), maxUses: 1)
        }
    }

    /// REGRESSION — found by `SentinelFuzz`'s `consent` target, seed
    /// 0x5DE896031F024049.
    ///
    /// A name past the sheet's own display bound used to construct happily. The
    /// sheet renders the name through `boundedArgumentValue`, so it was shown
    /// TRUNCATED — and every name sharing its first 117 graphemes rendered
    /// identically while keying differently. A user approving one would see
    /// text indistinguishable from the other: the display-versus-key collision
    /// this whole rule exists to refuse, arriving through the bound rather than
    /// through Unicode. The 256 KiB byte budget did not catch it, being three
    /// orders of magnitude looser than the display bound.
    @Test("A name too long for a sheet to display in full is refused")
    func displayTruncatableNameIsRefused() {
        // Two names that differ only past the display bound. Before the fix,
        // both constructed and both rendered to the same visible text.
        let prefix = String(repeating: "A", count: 4_096)
        for suffix in ["one", "two"] {
            #expect(throws: ConsentError.self) {
                _ = try ConsentGrantScope(
                    intentName: prefix + suffix,
                    approvedCapabilities: [.externalSideEffect],
                    taintCeiling: .userProvided, ttl: .seconds(60), maxUses: 1)
            }
        }
        // The bound itself: a name that fits renders in full and is accepted.
        let atBound = String(repeating: "A", count: 120)
        let scope = try? ConsentGrantScope(
            intentName: atBound, approvedCapabilities: [.externalSideEffect],
            taintCeiling: .userProvided, ttl: .seconds(60), maxUses: 1)
        #expect(scope != nil)
        if let scope {
            #expect(ConsentGrantSheet.render(scope: scope).contains(atBound),
                    "an accepted name must appear in its own sheet in full")
        }
        #expect(throws: ConsentError.self) {
            _ = try ConsentGrantScope(
                intentName: String(repeating: "A", count: 121),
                approvedCapabilities: [.externalSideEffect],
                taintCeiling: .userProvided, ttl: .seconds(60), maxUses: 1)
        }
    }

    /// REGRESSION — found by `SentinelFuzz`'s `consent` target (seeds
    /// 0x5DE896031F024049 and 0x5EED1234).
    ///
    /// A name beginning with a combining mark attaches to whatever precedes it,
    /// so on a sheet reading `Action: <name>` it merges into the trailing space
    /// of the label and never renders as a token of its own — the name
    /// decorates the app's own words instead of being displayed.
    ///
    /// The second seed is why this checks CATEGORIES rather than properties:
    /// U+11D93 is a SPACING mark (Mc), which is neither `isGraphemeExtend` nor
    /// of non-zero combining class, and it slipped through the first fix.
    @Test("A name beginning with a combining mark is refused",
          arguments: [
            "\u{033E}",           // lone combining vertical tilde (Mn)
            "\u{0301}SendDraft",  // leading combining acute (Mn)
            "\u{11D93}",          // Gunjala Gondi vowel sign OO (Mc — spacing)
            "\u{20DD}Send",       // combining enclosing circle (Me)
            "\u{0654}Send",       // Arabic hamza above (Mn, ccc 230)
          ])
    func leadingCombiningMarkIsRefused(name: String) {
        #expect(throws: ConsentError.self) {
            _ = try ConsentGrantScope(
                intentName: name, approvedCapabilities: [.externalSideEffect],
                taintCeiling: .userProvided, ttl: .seconds(60), maxUses: 1)
        }
    }

    @Test("A name with a combining mark that is not leading still renders as itself")
    func nonLeadingCombiningMarkIsFine() throws {
        // The rule is about the FIRST scalar merging outward, not about marks
        // in general: `é` written as e + combining acute is an ordinary name.
        let name = "Sende\u{0301}Draft"
        let scope = try ConsentGrantScope(
            intentName: name, approvedCapabilities: [.externalSideEffect],
            taintCeiling: .userProvided, ttl: .seconds(60), maxUses: 1)
        #expect(ConsentGrantSheet.render(scope: scope).contains(name))
    }

    @Test("An empty intent name is refused")
    func emptyNameIsRefused() {
        #expect(throws: ConsentError.self) {
            _ = try ConsentGrantScope(
                intentName: "", approvedCapabilities: [.externalSideEffect],
                taintCeiling: .userProvided, ttl: .seconds(60), maxUses: 1)
        }
    }

    @Test("Two grants for genuinely different intents do not interfere")
    func distinctGrantsStayDistinct() async throws {
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "SendDraft", maxUses: 1), in: registry)
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "ArchiveDraft", maxUses: 1), in: registry)
        let before = host.promptCount

        try await sentinel.guardAction(
            intent: "SendDraft", capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "?") {}
        try await sentinel.guardAction(
            intent: "ArchiveDraft", capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "?") {}

        #expect(host.promptCount == before, "each grant covered its own intent")
    }
}

// MARK: - Anti-fatigue: the flood window

@Suite("Confirmation floods escalate, never relax")
struct ConsentFloodTests {
    @Test("A flood of prompts forces every tier high and suspends grants")
    func floodSuspendsGrants() async throws {
        let clock = FakeMonotonicClock()
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host, policy: ConsentHighTierTests.confirmEverything)
        var configuration = ConsentConfiguration()
        configuration.flood.promptCount = 4
        configuration.flood.window = .seconds(60)
        let registry = ConsentGrantRegistry(
            configuration: configuration, monotonicNow: clock.source)

        // A grant that would otherwise cover everything below.
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "Flooded", maxUses: 100), in: registry)

        // Drive prompts on an intent the grant does NOT cover, to fill the window.
        for _ in 0..<5 {
            try await sentinel.guardAction(
                intent: "Other", capabilities: benignCapabilities, inputs: [.userProvided],
                consent: ConsentCheck(using: registry), summary: "?") {}
        }
        #expect(registry.isFloodDetected)

        let before = host.promptCount
        try await sentinel.guardAction(
            intent: "Flooded", capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "?") {}
        #expect(host.promptCount == before + 1,
                "under a flood even a covered action must reach a human")
    }

    @Test("The flood condition decays as its window passes")
    func floodDecays() async throws {
        let clock = FakeMonotonicClock()
        let host = RecordingHost()
        let (sentinel, _) = makeGate(host: host, policy: ConsentHighTierTests.confirmEverything)
        var configuration = ConsentConfiguration()
        configuration.flood.promptCount = 4
        configuration.flood.window = .seconds(60)
        let registry = ConsentGrantRegistry(
            configuration: configuration, monotonicNow: clock.source)
        _ = try await sentinel.requestConsentGrant(
            try lowTierScope(intent: "Flooded", maxUses: 100), in: registry)

        for _ in 0..<5 {
            try await sentinel.guardAction(
                intent: "Other", capabilities: benignCapabilities, inputs: [.userProvided],
                consent: ConsentCheck(using: registry), summary: "?") {}
        }
        #expect(registry.isFloodDetected)

        clock.advance(by: .seconds(61))
        #expect(!registry.isFloodDetected)

        let before = host.promptCount
        try await sentinel.guardAction(
            intent: "Flooded", capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "?") {}
        #expect(host.promptCount == before, "with the flood past, coverage resumes")
    }

    @Test("The flood window is memory-bounded under sustained pressure")
    func floodWindowIsBounded() {
        let clock = FakeMonotonicClock()
        let registry = ConsentGrantRegistry(monotonicNow: clock.source)
        for index in 0..<50_000 {
            registry.recordCheckpointPresentedForTesting()
            if index % 100 == 0 { clock.advance(by: .milliseconds(1)) }
        }
        #expect(registry.floodWindowSampleCount <= registry.maxFloodWindowSamples)
    }

    /// A degenerate window must resolve to a SAFE reading, which zero-width is
    /// not.
    ///
    /// The original clamp sent a negative window to `.zero`, on the stated
    /// grounds that a negative one left the flood condition unreachable. It did
    /// not repair that: pruning expires everything older than the window, so a
    /// zero-width window retains at most the presentation that just landed and
    /// the condition stays exactly as unreachable for any threshold above 1.
    /// The clamp now falls back to the library default, which is what "clamped
    /// to a safe reading" has to mean.
    @Test("A negative flood window falls back to the default, not to no detection")
    func negativeFloodWindowStillDetectsAFlood() {
        let clock = FakeMonotonicClock()
        let registry = ConsentGrantRegistry(
            configuration: ConsentConfiguration(
                flood: ConsentFloodThresholds(promptCount: 3, window: .seconds(-5))),
            monotonicNow: clock.source)

        // Spread across three seconds: under a zero-width window every sample
        // but the last would have expired, and no flood could ever be seen.
        for _ in 0..<3 {
            registry.recordCheckpointPresentedForTesting()
            clock.advance(by: .seconds(1))
        }

        #expect(registry.isFloodDetected,
                "a broken window must resolve to the default, not disable the detector")
    }
}

// MARK: - A: the auditor's mechanical query

@Suite("The gate cannot auto-approve a high-tier action")
struct ConsentAuditorQueryTests {
    /// THE claim the feature makes to an auditor. It is checked here the way an
    /// auditor would check it: over the audit chain, mechanically, with no
    /// knowledge of the implementation.
    @Test("No audit entry is ever both `confirmed-by-grant` and `consent-tier: high`")
    func noHighTierEntryIsGrantSatisfied() async throws {
        var rng = SplitMix64(seed: 0x5EED_1234)
        let host = RecordingHost()
        let audit = AuditLog(capacity: 4_000)
        let (sentinel, _) = makeGate(
            host: host, policy: ConsentHighTierTests.confirmEverything, audit: audit)
        let registry = ConsentGrantRegistry()

        _ = try await sentinel.requestConsentGrant(
            try ConsentGrantScope(
                intentName: "Sweep",
                approvedCapabilities: Capability(rawValue: ~0),
                taintCeiling: .untrusted,
                ttl: .seconds(9_999),
                maxUses: 100_000),
            in: registry)

        let trustLevels: [TrustLevel] = [.trusted, .userProvided, .untrusted]
        for _ in 0..<400 {
            try await sentinel.guardAction(
                intent: "Sweep",
                capabilities: Capability(rawValue: Int(rng.next() % 128)),
                inputs: [trustLevels[Int(rng.next() % 3)]],
                canonicalization: rng.next() % 4 == 0 ? [.bidiOverride] : [],
                injectionSignals: rng.next() % 5 == 0 ? [.policyPuppetry] : [],
                consent: ConsentCheck(using: registry),
                summary: "Act?"
            ) {}
        }

        let entries = await audit.recent(4_000)
        // The query an auditor runs.
        let violations = entries.filter { entry in
            entry.outcome == .confirmedByGrant
                && entry.provenance.contains { $0.contains("consent-tier: high") }
        }
        #expect(violations.isEmpty, "found \(violations.count) auto-approved high-tier actions")

        // And the converse: the sweep must actually have exercised BOTH paths,
        // or the query above passed vacuously.
        #expect(entries.contains { $0.outcome == .confirmedByGrant })
        #expect(entries.contains { entry in
            entry.provenance.contains { $0.contains("consent-tier: high") }
        })
    }

    @Test("Every confirm-tier decision records its tier, so the query is total")
    func everyConfirmRecordsItsTier() async throws {
        let host = RecordingHost()
        let audit = AuditLog()
        let (sentinel, _) = makeGate(
            host: host, policy: ConsentHighTierTests.confirmEverything, audit: audit)
        let registry = ConsentGrantRegistry()
        _ = try await sentinel.requestConsentGrant(try lowTierScope(intent: "Tiered"), in: registry)

        try await sentinel.guardAction(
            intent: "Tiered", capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "?") {}
        try await sentinel.guardAction(
            intent: "Tiered", capabilities: [.irreversible], inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "?") {}

        let gateEntries = await audit.recent(20).filter { $0.disposition == "confirm" }
        #expect(gateEntries.count >= 2)
        for entry in gateEntries {
            #expect(entry.provenance.contains { $0.hasPrefix("consent-tier: ") },
                    "a confirm with no recorded tier is invisible to the auditor's query")
        }
    }

    @Test("A grant-satisfied action is recorded with its grant's identity")
    func grantSatisfiedActionNamesItsGrant() async throws {
        let host = RecordingHost()
        let audit = AuditLog()
        let (sentinel, _) = makeGate(host: host, audit: audit)
        let registry = ConsentGrantRegistry()
        let grant = try await sentinel.requestConsentGrant(try lowTierScope(), in: registry)

        try await sentinel.guardAction(
            intent: "SendDraft", capabilities: benignCapabilities, inputs: [.userProvided],
            consent: ConsentCheck(using: registry), summary: "?") {}

        let entry = try #require(await audit.recent(10).last { $0.outcome == .confirmedByGrant })
        #expect(entry.provenance.contains { $0.contains(grant.id) })
    }

    @Test("Minting a grant is itself recorded in the audit chain")
    func grantIssuanceIsAudited() async throws {
        let host = RecordingHost()
        let audit = AuditLog()
        let (sentinel, _) = makeGate(host: host, audit: audit)
        let registry = ConsentGrantRegistry()
        let grant = try await sentinel.requestConsentGrant(try lowTierScope(), in: registry)

        let entries = await audit.recent(10)
        let issuance = try #require(entries.first { entry in
            entry.provenance.contains { $0.contains("consent-grant-issued") }
        })
        #expect(issuance.provenance.contains { $0.contains(grant.id) })
        // The sheet the user actually saw is bound into the evidence.
        #expect(issuance.provenance.contains { $0.contains("displayed-scope:") })
    }

    @Test("A declined grant mints nothing and is audited")
    func declinedGrantIsAudited() async throws {
        let host = RecordingHost(confirmReturns: false)
        let audit = AuditLog()
        let (sentinel, _) = makeGate(host: host, audit: audit)
        let registry = ConsentGrantRegistry()

        await #expect(throws: ConsentError.self) {
            _ = try await sentinel.requestConsentGrant(try lowTierScope(), in: registry)
        }
        #expect(registry.activeGrantCount == 0)
        let entries = await audit.recent(10)
        #expect(entries.contains { $0.outcome == .blockedByUser })
    }

    @Test("A grant cannot be minted where no checkpoint can be presented")
    func unpresentableCheckpointRefusesToMint() async throws {
        let host = RecordingHost(availability: .unavailable(reason: "extension process"))
        let (sentinel, _) = makeGate(host: host)
        let registry = ConsentGrantRegistry()

        await #expect(throws: ConsentError.self) {
            _ = try await sentinel.requestConsentGrant(try lowTierScope(), in: registry)
        }
        #expect(registry.activeGrantCount == 0)
        #expect(host.promptCount == 0, "consent is never assumed — the host is not even asked")
    }
}

// MARK: - N: no consent wired changes nothing

@Suite("Without a ConsentCheck the gate behaves exactly as before")
struct ConsentAbsentTests {
    @Test("Every disposition behaves identically with consent: nil")
    func noConsentIsUnchanged() async throws {
        for capabilities in [benignCapabilities, Capability.lethalTrifecta, [.irreversible]] {
            let hostA = RecordingHost()
            let hostB = RecordingHost()
            let auditA = AuditLog()
            let auditB = AuditLog()
            let (withNil, _) = makeGate(host: hostA, audit: auditA)
            let (withoutParameter, _) = makeGate(host: hostB, audit: auditB)

            _ = try? await withNil.guardAction(
                intent: "X", capabilities: capabilities, inputs: [.userProvided],
                consent: nil, summary: "?") {}
            _ = try? await withoutParameter.guardAction(
                intent: "X", capabilities: capabilities, inputs: [.userProvided],
                summary: "?") {}

            #expect(hostA.promptCount == hostB.promptCount)
            let a = await auditA.recent(10).map(\.outcome)
            let b = await auditB.recent(10).map(\.outcome)
            #expect(a == b)
        }
    }

    @Test("No consent means no consent notes in the evidence trail")
    func noConsentNotesWithoutAConsentCheck() async throws {
        let host = RecordingHost()
        let audit = AuditLog()
        let (sentinel, _) = makeGate(host: host, audit: audit)

        try await sentinel.guardAction(
            intent: "X", capabilities: benignCapabilities, inputs: [.userProvided],
            summary: "?") {}

        let notes = await audit.recent(10).flatMap(\.provenance)
        #expect(!notes.contains { $0.hasPrefix("consent-") })
    }
}
