// SPDX-License-Identifier: Apache-2.0
//
//  ConsentGrant.swift
//  Sentinel
//
//  The scoped, user-approved authorization that a LOW-tier `.confirm` may be
//  satisfied by — and the registry that holds, matches, and atomically consumes
//  them.
//
//  A grant is bounded by ALL of: an exact intent identity, a capability set, a
//  taint ceiling, a monotonic TTL, and a use count. Every bound is checked on
//  every coverage attempt, and any failure — including any state the layer
//  cannot positively verify — falls through to a fresh prompt. Falling through
//  is the ONLY failure mode: a grant can never produce an allowance the gate
//  would not otherwise have reached, because it is consulted exclusively on the
//  `.confirm` path, after the policy has already decided.
//

import CryptoKit
import Foundation

// MARK: - Scope

/// What a user approves when they grant standing consent: the exact bounds
/// inside which a low-tier `.confirm` may proceed without asking again.
///
/// Every field is a BOUND, and every bound is enforced on every use. There is
/// no field that widens anything, and no way to construct a scope that covers
/// "any intent" or "any capability": the intent name is a single exact
/// identity, and the capability set is a subset test.
///
/// **Guarantees:** immutable once constructed; construction REFUSES a scope it
/// could not display honestly — an intent name that renders as something other
/// than itself (see below), a TTL the sheet could not state exactly, or a
/// non-positive TTL or use cap. **Does not guarantee:** that the capabilities named
/// are the capabilities the action actually has — a scope is a declaration, in
/// exactly the same threat position as a declared ``Capability`` (Principle 4).
/// A user who approves "send email" for an action that also deletes files has
/// approved what the developer declared, not what the code does.
public struct ConsentGrantScope: Sendable, Equatable {
    /// The intent this grant covers, matched by EXACT BYTES.
    ///
    /// Exact-byte matching is the same rule `AgentBoundary` pins tool names
    /// with, and for the same reason: the gate dispatches on this string, so a
    /// fold here would be many-to-one while the dispatch stayed byte-exact —
    /// `SendDraft` and `SendDraft\u{200B}` would share one grant, and consent
    /// given for one intent would answer for another.
    public let intentName: String
    /// The action's capabilities must be a SUBSET of these. A wider action is
    /// refused coverage, so a dangerous action cannot be laundered under a
    /// benign grant.
    public let approvedCapabilities: Capability
    /// The worst session/input trust level the user saw described when they
    /// approved. The grant is void the instant the session rises above it.
    public let taintCeiling: TrustLevel
    /// How long the grant lives, measured on a MONOTONIC clock — moving the
    /// device's wall clock cannot extend it. A whole number of seconds:
    /// construction refuses a fractional TTL, because the sheet states the TTL
    /// in seconds and must state it exactly.
    public let ttl: Duration
    /// How many actions the grant may cover. Decremented atomically on each
    /// successful coverage; a refused coverage never decrements.
    public let maxUses: Int

    /// Construct a scope, refusing anything that could not be enforced exactly
    /// as it would be displayed.
    ///
    /// The intent name must be non-empty, within the ``ScanInputBudget``, and
    /// IDENTICAL TO ITS OWN CANONICAL FORM. That last rule is the one worth
    /// explaining. The registry keys on exact bytes (so a spoofed spelling is a
    /// different identity and cannot borrow another grant's authority), while
    /// the approval sheet necessarily shows a rendered form. If those two could
    /// differ, a name like `SendDraft\u{200B}` would DISPLAY as `SendDraft` and
    /// KEY as something else — the user would approve one thing and the
    /// registry would hold another. Rather than pick which side to compromise,
    /// construction refuses: a grant may only exist for a name that renders
    /// exactly as it keys. Intent names are developer-authored identifiers, so
    /// this costs nothing honest.
    ///
    /// The oversize refusal follows `SourceTrustRegistry`'s precedent: two
    /// names agreeing on their first 256 KiB must never collapse onto one
    /// registry entry.
    ///
    /// - Throws: ``ConsentError/unusableIntentName(reason:)`` or
    ///   ``ConsentError/invalidScope(reason:)``. Never returns a silently
    ///   narrowed or widened scope.
    public init(
        intentName: String,
        approvedCapabilities: Capability,
        taintCeiling: TrustLevel,
        ttl: Duration,
        maxUses: Int
    ) throws {
        guard !intentName.isEmpty else {
            throw ConsentError.unusableIntentName(reason: "the name is empty")
        }
        let budget = ScanInputBudget.default
        guard intentName.utf8.count <= budget.maxUTF8Bytes else {
            throw ConsentError.unusableIntentName(reason:
                "the name exceeds the \(budget.maxUTF8Bytes)-byte scan budget, so two names "
                    + "agreeing on their bounded prefix could collapse onto one grant")
        }
        // The render-equals-key rule. `Canonicalizer` strips invisibles and
        // bidi, decodes tag blocks, and applies NFKC; `ConfirmationTextHardening`
        // flattens anything that could forge a line of UI. A name unchanged by
        // BOTH is a name whose displayed form is its key.
        //
        // The SIGNAL check is not redundant with the text check, and leaving it
        // out was a real hole. A cross-script confusable is DETECTED, never
        // REWRITTEN (see `Canonicalizer`) — `SendDrаft` with a Cyrillic а comes
        // back byte-identical, so the text comparison passes while the name
        // still renders indistinguishably from `SendDraft`. Requiring a clean
        // signal set is what actually closes the look-alike channel. Honest
        // intent names are developer-authored identifiers and raise nothing.
        let canonical = Canonicalizer().canonicalize(intentName)
        let displayed = ConfirmationTextHardening.flattenedOneLine(canonical.text)
        guard canonical.text == intentName, displayed == intentName,
              canonical.signals.isEmpty else {
            throw ConsentError.unusableIntentName(reason:
                "the name is not identical to its canonical, display-safe form, or it carries "
                    + "a canonicalization signal (look-alike, invisible, or smuggled "
                    + "characters) — it would be shown to the user as one thing and matched "
                    + "as another")
        }
        // The name must also survive the SHEET'S OWN BOUND intact, not merely
        // canonicalization. Found by the fuzzer, and it is the same
        // display-versus-key hole in a second disguise: the sheet renders the
        // name through `boundedArgumentValue`, so a name past that bound is
        // shown truncated — and every name sharing its first 117 graphemes then
        // renders IDENTICALLY while keying differently. A user approving one
        // sees text indistinguishable from the other, which is exactly the
        // collision this rule exists to refuse (and the same shape as the
        // `SourceIdentity` prefix-collision defect). The byte-budget check
        // above does not cover it: 256 KiB is far past the display bound.
        // Honest intent names are identifiers and cost nothing here.
        guard ConfirmationTextHardening.boundedArgumentValue(intentName) == intentName else {
            throw ConsentError.unusableIntentName(reason:
                "the name is longer than a consent sheet can display in full, so it would be "
                    + "shown truncated — and every name sharing its displayed prefix would "
                    + "look identical to the user while matching a different grant")
        }
        // A name may not BEGIN with a combining mark or other grapheme
        // extender. Also a fuzzer find, and the last shape of the same hole: a
        // leading non-starter attaches to whatever character precedes it, so on
        // a sheet reading `Action: <name>` it merges into the trailing space of
        // the label instead of rendering as a token of its own. The name is
        // then not displayed as itself at all — it decorates the app's own
        // words. Refusing is the only honest option, since nothing this layer
        // can do to the SHEET makes a combining mark stand alone.
        // The test is the three Unicode MARK CATEGORIES, not a property probe.
        // `isGraphemeExtend` alone was not enough and the fuzzer proved it:
        // U+11D93 GUNJALA GONDI VOWEL SIGN OO is a SPACING mark (Mc), which is
        // neither grapheme-extend nor of non-zero combining class, yet still
        // attaches to a preceding base. Mn/Mc/Me is by definition the complete
        // set of characters that combine with what precedes them, so keying on
        // the category closes the class rather than the instance.
        if let first = intentName.unicodeScalars.first {
            switch first.properties.generalCategory {
            case .nonspacingMark, .spacingMark, .enclosingMark:
                throw ConsentError.unusableIntentName(reason:
                    "the name begins with a combining mark, so it would merge into the "
                        + "preceding text of the consent sheet rather than being displayed "
                        + "as itself")
            default:
                break
            }
        }
        guard ttl > .zero else {
            throw ConsentError.invalidScope(reason: "the TTL must be positive")
        }
        // The same render-equals-enforce rule the intent name obeys, applied to
        // the one other bound the sheet has to reduce in order to show. The
        // sheet prints whole seconds (`ConsentGrantSheet.render`), and
        // `Duration.components.seconds` FLOORS: a 90.5-second TTL would display
        // as "90s" while enforcing 90.5 — the enforced bound wider than the
        // reviewed one, which is the dangerous direction. Sub-second TTLs are
        // worse still, displaying "0s" for a grant that is very much alive.
        // Rather than widen the sheet's vocabulary, refuse a TTL the sheet
        // cannot state exactly. Standing consent is measured in seconds at
        // least; nothing honest is lost.
        guard ttl.components.attoseconds == 0 else {
            throw ConsentError.invalidScope(reason:
                "the TTL must be a whole number of seconds — the consent sheet displays it in "
                    + "seconds, so a fractional TTL would enforce a longer life than the user "
                    + "was shown")
        }
        guard maxUses > 0 else {
            throw ConsentError.invalidScope(reason: "the use cap must be positive")
        }
        self.intentName = intentName
        self.approvedCapabilities = approvedCapabilities
        self.taintCeiling = taintCeiling
        self.ttl = ttl
        self.maxUses = maxUses
    }
}

// MARK: - The approval sheet

/// The ONE composition rule for the text a user reviews before granting
/// standing consent — and the same rule used to re-verify, at every coverage
/// attempt, that the grant's bounds still describe what was displayed.
///
/// A single implementation on purpose, exactly like the gate's own
/// `CheckpointSheet`: if minting and re-verification rendered differently, every
/// grant would fail closed (safe, but a total availability bug) or — far worse
/// — the re-verification would pass while the sheet lied.
///
/// **Guarantees:** the rendering names every bound the coverage rule enforces,
/// is a pure function of the scope, and passes the intent name through the same
/// hardening every checkpoint surface uses. **Does not guarantee:** that a host
/// displays this text. Sentinel hands it to ``SentinelHost/requestConfirmation(summary:)``;
/// what the app renders is the app's choice, and a host that shows its own text
/// has shown the user something Sentinel did not compose (the same honest limit
/// the gate's action sheets carry).
public enum ConsentGrantSheet {
    /// The prefix marking standing-consent approval. Library-composed and
    /// unforgeable by content: the intent name is flattened first, so no
    /// interpolated value can open the line this occupies.
    static let grantPrefix = "⚠︎ Standing approval — this will apply to future actions without asking again."

    /// Render the scope for human review.
    public static func render(scope: ConsentGrantScope) -> String {
        let capabilities = scope.approvedCapabilities.componentNames
        let capabilityList = capabilities.isEmpty ? "no declared capabilities"
            : capabilities.joined(separator: ", ")
        // The name is already required to equal its display-safe canonical form
        // (see `ConsentGrantScope.init`), so this is belt-and-braces: it keeps
        // the composition rule correct on its own terms rather than depending
        // on a caller-side invariant.
        let name = ConfirmationTextHardening.boundedArgumentValue(
            ConfirmationTextHardening.flattenedOneLine(scope.intentName))
        return """
            \(grantPrefix)
            Action: \(name)
            Allowed to: \(capabilityList)
            Only while incoming data stays at or below: \(scope.taintCeiling.description)
            Expires after: \(seconds(scope.ttl))s
            At most: \(scope.maxUses) time\(scope.maxUses == 1 ? "" : "s")
            """
    }

    /// A digest of exactly the text a user was shown, bound into the grant so
    /// the displayed scope and the enforced scope cannot drift apart.
    static func digest(of sheet: String) -> String {
        var data = Data()
        let domain = Data("sentinel.consent-grant-sheet.v1".utf8)
        var length = UInt64(domain.count).bigEndian
        withUnsafeBytes(of: &length) { data.append(contentsOf: $0) }
        data.append(domain)
        let body = Data(sheet.utf8)
        var bodyLength = UInt64(body.count).bigEndian
        withUnsafeBytes(of: &bodyLength) { data.append(contentsOf: $0) }
        data.append(body)
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func seconds(_ duration: Duration) -> Int64 {
        duration.components.seconds
    }
}

// MARK: - The grant

/// One user-approved standing authorization.
///
/// A grant is a reference type because its remaining uses and its voided state
/// are mutable and must be observed consistently by concurrent gate calls. It
/// carries its own ``GenerationCounter`` so a gate decision made against it can
/// be invalidated — through the SAME `.staleDecision` path a drifted tool pin
/// or a raised session exposure uses — if the grant is voided during the
/// decision's execution window.
///
/// **Guarantees:** uses are consumed atomically (no two actions can consume one
/// remaining use — see ``ConsentGrantRegistry``); voiding is one-way; the
/// generation advances on VOIDING ONLY, never on ordinary consumption.
/// **Does not guarantee:** survival of the process. A grant is in-memory state
/// with no persistence, deliberately: standing consent that outlived a relaunch
/// would be consent the user cannot see or revoke, and reconstructing one from
/// disk would need an integrity envelope this layer does not have. A relaunch
/// therefore returns to prompting, which is the fail-closed direction.
///
/// @unchecked Sendable is justified (per the project rule requiring the
/// justification in a comment): all mutable state is behind `lock`, and the
/// generation counter is itself independently lock-guarded.
public final class ConsentGrant: @unchecked Sendable {
    /// Stable identifier, recorded in every audit entry this grant satisfies so
    /// an auditor can attribute an unprompted action to the approval that
    /// authorized it. A correlation key, never a secret and never an authority.
    public let id: String
    /// The bounds the user approved.
    public let scope: ConsentGrantScope

    /// Advances when the grant is VOIDED (revoked, or its ceiling breached) —
    /// never on ordinary consumption.
    ///
    /// The distinction is load-bearing. If a use-decrement advanced this, two
    /// legitimate concurrent covered actions would each invalidate the other's
    /// decision as `.staleDecision`: a fail-closed availability bug on exactly
    /// the repetitive path grants exist to smooth. What a decision needs to be
    /// protected against is the grant CEASING TO BE VALID mid-flight, and that
    /// is what this reports.
    let generation = GenerationCounter()

    private let lock = NSLock()
    private var usesRemaining: Int
    private var voided = false
    /// Digest of the exact sheet text the user reviewed. Re-verified against a
    /// re-render of the live bounds on every coverage attempt.
    private var displayedScopeDigest: String
    /// Monotonic instant the grant was created, against which the TTL runs.
    let issuedAt: Duration

    init(scope: ConsentGrantScope, displayedScopeDigest: String, issuedAt: Duration) {
        self.id = "grant-\(UUID().uuidString.lowercased())"
        self.scope = scope
        self.usesRemaining = scope.maxUses
        self.displayedScopeDigest = displayedScopeDigest
        self.issuedAt = issuedAt
    }

    /// Uses left before the grant is spent. Informational — a reader can be
    /// stale the instant it returns; the authoritative check is the atomic
    /// consumption inside ``ConsentGrantRegistry``.
    public var remainingUses: Int {
        lock.lock(); defer { lock.unlock() }
        return voided ? 0 : usesRemaining
    }

    /// Whether the grant has been revoked or voided. One-way.
    public var isVoid: Bool {
        lock.lock(); defer { lock.unlock() }
        return voided
    }

    /// Void the grant permanently, advancing the generation so any in-flight
    /// decision bound to it fails closed as `.staleDecision`.
    func void() {
        lock.lock()
        let alreadyVoid = voided
        lock.unlock()
        guard !alreadyVoid else { return }
        // The advance and the write are one critical section of the counter's
        // lock, so no reader can observe a voided grant behind an unchanged
        // generation. The grant's own lock is taken INSIDE the counter's, which
        // is the single ordering used everywhere in this file — nothing takes
        // the grant lock and then the counter's.
        generation.withMutation {
            lock.lock()
            voided = true
            lock.unlock()
        }
    }

    /// Attempt to consume one use, under the caller-supplied validity checks,
    /// in ONE critical section. Returns the generation captured INSIDE that
    /// section (version-before-data) so the caller can bind it into a decision
    /// token, or `nil` when this grant cannot cover the action.
    ///
    /// The validity predicate runs inside the lock so that no other thread can
    /// consume the same remaining use between the check and the decrement.
    func consumeIfValid(_ isValid: (ConsentGrant) -> Bool) -> UInt64? {
        // Read the generation FIRST, then the data it versions: a void landing
        // between the two advances the counter, and the caller's re-validation
        // sees the advance and refuses.
        let capturedGeneration = generation.current
        lock.lock()
        defer { lock.unlock() }
        guard !voided, usesRemaining > 0, isValid(self) else { return nil }
        usesRemaining -= 1
        return capturedGeneration
    }

    /// The stored digest of what the user saw. Read inside coverage to confirm
    /// the displayed scope still describes the enforced bounds.
    var storedDisplayedScopeDigest: String {
        lock.lock(); defer { lock.unlock() }
        return displayedScopeDigest
    }

    /// TEST SEAM — internal on purpose (reachable only via `@testable`).
    ///
    /// The displayed-scope binding is a construction invariant: the public API
    /// mints the digest from the same scope it stores, so the two cannot
    /// legitimately diverge. That is exactly why the re-verification needs a
    /// way to be SEEN failing — an oracle nobody has watched fire is a claim,
    /// not a check. This forges the stored digest so the coverage rule's
    /// mismatch path is exercised for real.
    func corruptDisplayedScopeDigestForTesting() {
        lock.lock(); defer { lock.unlock() }
        displayedScopeDigest = "forged"
    }
}

// MARK: - The registry

/// Holds a session's active grants and performs the ONE atomic
/// match-and-consume that decides whether a low-tier `.confirm` may proceed
/// unprompted.
///
/// **Guarantees:** two concurrent actions can never both consume a grant's last
/// use. The mechanism is worth stating exactly, because it is two locks rather
/// than one: candidates are snapshotted under the registry's lock, and the
/// authoritative test-and-decrement happens inside the individual grant's own
/// critical section (``ConsentGrant/consumeIfValid(_:)``), where the mutable
/// state — the remaining uses and the voided flag — is re-read. A coverage
/// REFUSAL never decrements anything (junk calls cannot drain a grant a user
/// gave for real work); every bound in ``ConsentGrantScope`` is checked on
/// every attempt; the TTL is measured on a monotonic clock; and any failure —
/// including a state this layer cannot positively verify — resolves to
/// `.notCovered`, which means a fresh prompt.
///
/// **Does not guarantee:** persistence (grants die with the process — see
/// ``ConsentGrant``); cross-registry visibility (an app using several
/// registries floods and grants each separately); or that the flood window sees
/// every prompt the user experienced — it counts checkpoints presented by
/// `guardAction` calls that wired a ``ConsentCheck`` against THIS registry, and
/// nothing else. `SentinelDetect.AnomalyDetector` watches the whole audit
/// stream and is the broader evidence-side twin.
///
/// @unchecked Sendable is justified (per the project rule requiring the
/// justification in a comment): every stored property is either immutable or
/// accessed exclusively inside `lock`.
public final class ConsentGrantRegistry: @unchecked Sendable {
    /// The consent configuration in force. Immutable after construction so a
    /// decision cannot race a reconfiguration.
    public let configuration: ConsentConfiguration

    private let lock = NSLock()
    private var grants: [ConsentGrant] = []
    /// Monotonic instants at which a checkpoint was presented, for the flood
    /// window. Pruned by time AND hard-capped, so a prompt flood — precisely
    /// the burst this exists to detect — cannot grow it without bound.
    private var checkpointPresentations: [Duration] = []
    private let monotonicNow: @Sendable () -> Duration

    /// The hard cap on retained flood samples. Oldest are shed first; shedding
    /// can only make the window count LOWER, and a lower count can only fail to
    /// escalate — never falsely escalate — so the cap cannot manufacture a
    /// flood. The cap is far above any honest threshold.
    public let maxFloodWindowSamples = 4_096

    /// Create a registry using the device's monotonic clock.
    public convenience init(configuration: ConsentConfiguration = ConsentConfiguration()) {
        // ContinuousClock: monotonic, immune to wall-clock steps, and it keeps
        // running while the device is asleep — the same source
        // `AnomalyDetector` measures its windows on, and for the same reason.
        let clock = ContinuousClock()
        let epoch = clock.now
        self.init(configuration: configuration, monotonicNow: { epoch.duration(to: clock.now) })
    }

    /// Injectable monotonic source, so TTL and flood-window behavior are
    /// provable without real sleeping and clock-manipulation scenarios can be
    /// driven exactly. Internal: production callers use ``init(configuration:)``.
    init(
        configuration: ConsentConfiguration = ConsentConfiguration(),
        monotonicNow: @escaping @Sendable () -> Duration
    ) {
        self.configuration = configuration
        self.monotonicNow = monotonicNow
    }

    /// How many non-voided grants the registry holds. Informational, and
    /// deliberately not a count of USABLE grants: a grant whose TTL has run out
    /// is still counted here, because expiry is evaluated against the clock at
    /// coverage time rather than swept in the background. There is no periodic
    /// prune — a grant leaves the registry when it is revoked, or when a
    /// coverage attempt finds it expired or over its ceiling and voids it.
    public var activeGrantCount: Int {
        lock.lock(); defer { lock.unlock() }
        return grants.filter { !$0.isVoid }.count
    }

    /// Revoke one grant immediately. Any in-flight decision bound to it fails
    /// closed as `.staleDecision`.
    public func revoke(_ grant: ConsentGrant) {
        grant.void()
        lock.lock(); defer { lock.unlock() }
        grants.removeAll { $0 === grant }
    }

    /// Revoke every grant this registry holds — the "forget my standing
    /// approvals" control an app should surface in its own UI.
    public func revokeAll() {
        lock.lock()
        let held = grants
        grants.removeAll()
        lock.unlock()
        for grant in held { grant.void() }
    }

    /// Whether a confirmation flood is currently in progress. While true, every
    /// tier derives ``ConsentTier/high`` and no grant covers anything.
    public var isFloodDetected: Bool {
        lock.lock(); defer { lock.unlock() }
        return floodDetectedLocked()
    }

    // MARK: Internal — the gate's seam

    func register(_ grant: ConsentGrant) {
        lock.lock(); defer { lock.unlock() }
        grants.append(grant)
    }

    func makeGrant(scope: ConsentGrantScope, displayedScopeDigest: String) -> ConsentGrant {
        lock.lock()
        let now = monotonicNow()
        lock.unlock()
        return ConsentGrant(scope: scope, displayedScopeDigest: displayedScopeDigest, issuedAt: now)
    }

    /// Record that a human checkpoint was presented, for the flood window.
    func recordCheckpointPresented() {
        lock.lock(); defer { lock.unlock() }
        checkpointPresentations.append(monotonicNow())
        pruneFloodWindowLocked()
    }

    /// Why a coverage attempt did not succeed, as a redaction-safe label for the
    /// audit note. Every case names a BOUND, never any content.
    enum CoverageOutcome {
        case covered(grant: ConsentGrant, capturedGeneration: UInt64)
        case notCovered(reason: String)
    }

    /// THE match-and-consume. Finds a grant whose every bound covers this
    /// action and consumes one of its uses — atomically, so no two actions can
    /// ride one remaining use.
    ///
    /// Callers must have already established that the decision is a LOW-tier
    /// `.confirm`. This function does not re-derive the tier and must never be
    /// reached on the high path: that ordering is what makes "a high-tier
    /// action is never grant-satisfied" structural rather than a check.
    ///
    /// - Parameter effectiveTrust: the worst of the gate's incoming trust and
    ///   any wired session's live exposure. Compared against the grant's
    ///   ceiling; strictly greater means void for this action.
    func coverage(
        intentName: String,
        capabilities: Capability,
        effectiveTrust: TrustLevel
    ) -> CoverageOutcome {
        lock.lock()
        let now = monotonicNow()
        // A flood suspends every grant. Checked inside the same lock as the
        // match so a presentation landing concurrently cannot be missed.
        if floodDetectedLocked() {
            lock.unlock()
            return .notCovered(reason: "a confirmation flood is in progress")
        }
        let candidates = grants
        lock.unlock()

        var lastReason = "no grant covers this action"
        for grant in candidates {
            // Exact-byte identity. A fold here would be many-to-one while the
            // gate stayed byte-exact — one grant answering for another intent.
            guard grant.scope.intentName == intentName else { continue }

            if grant.isVoid {
                lastReason = "the matching grant was revoked"
                continue
            }
            // The action's capabilities must be a SUBSET of what was approved.
            guard capabilities.isSubset(of: grant.scope.approvedCapabilities) else {
                lastReason = "the action's capabilities exceed the approved set"
                continue
            }
            // The taint ceiling: void the instant the session rises above the
            // level the user saw.
            guard effectiveTrust <= grant.scope.taintCeiling else {
                lastReason = "incoming trust (\(effectiveTrust.description)) is above the "
                    + "approved ceiling (\(grant.scope.taintCeiling.description))"
                grant.void()
                continue
            }
            // Monotonic expiry. A reading at or past the deadline is spent —
            // and a source that somehow moved BACKWARDS leaves `elapsed`
            // negative, which is not less than the TTL by this comparison's
            // construction only if we say so: state it explicitly, because a
            // clock that cannot be trusted must not extend a grant.
            let elapsed = now - grant.issuedAt
            guard elapsed >= .zero, elapsed < grant.scope.ttl else {
                lastReason = "the grant has expired"
                grant.void()
                continue
            }
            // WHAT THE USER SAW IS WHAT THE GRANT COVERS. Re-render the sheet
            // from the LIVE bounds and compare against the digest bound at
            // approval. A mismatch means the enforced scope and the displayed
            // scope have diverged, and there is no safe way to honor bounds the
            // user never reviewed.
            let rerendered = ConsentGrantSheet.digest(
                of: ConsentGrantSheet.render(scope: grant.scope))
            guard rerendered == grant.storedDisplayedScopeDigest else {
                lastReason = "the grant's displayed scope no longer matches its bounds"
                grant.void()
                continue
            }
            // Atomically consume. The MUTABLE state — remaining uses, and the
            // voided flag a concurrent revocation or ceiling breach may have
            // just set — is re-read inside the grant's own critical section, so
            // it cannot change between the test and the decrement. The bounds
            // re-asserted in the predicate below are immutable per grant; they
            // are restated defensively, not because they could have moved. The
            // one check NOT repeated is expiry: `now` was sampled once at the
            // top of this call, so re-testing it here would compare against the
            // same instant. A grant that expires in the microseconds between is
            // honored for that one action.
            if let capturedGeneration = grant.consumeIfValid({ candidate in
                capabilities.isSubset(of: candidate.scope.approvedCapabilities)
                    && effectiveTrust <= candidate.scope.taintCeiling
            }) {
                return .covered(grant: grant, capturedGeneration: capturedGeneration)
            }
            lastReason = "the matching grant had no uses left"
        }
        return .notCovered(reason: lastReason)
    }

    // MARK: Private

    private func floodDetectedLocked() -> Bool {
        pruneFloodWindowLocked()
        return checkpointPresentations.count >= configuration.flood.effectivePromptCount
    }

    /// Prune by time, then by the hard cap. Both shed only the OLDEST samples,
    /// so pruning can lower the count but never raise it — the bookkeeping
    /// cannot manufacture a flood.
    ///
    /// Pruning walks the FRONT of the array and stops at the first sample still
    /// inside the window, rather than scanning the whole array. Samples are
    /// appended in monotonic order, so the front is the oldest and an
    /// early-stopping walk is exact. This matters for more than tidiness: a
    /// full scan on every presentation would make the window cost O(n²) in the
    /// number of prompts — quadratic in a quantity the ATTACKER controls, which
    /// would make the flood detector itself the denial of service it exists to
    /// surface. Amortized, each sample is examined at most twice.
    ///
    /// A sample with a NEGATIVE age (from "the future", reachable only if an
    /// injected source moved backwards) stops the walk and is kept. Keeping it
    /// leaves the count higher, and a higher count can only escalate — never
    /// fail to.
    private func pruneFloodWindowLocked() {
        let now = monotonicNow()
        let window = configuration.flood.effectiveWindow
        var expired = 0
        while expired < checkpointPresentations.count {
            let age = now - checkpointPresentations[expired]
            guard age >= .zero, age > window else { break }
            expired += 1
        }
        if expired > 0 { checkpointPresentations.removeFirst(expired) }
        if checkpointPresentations.count > maxFloodWindowSamples {
            checkpointPresentations.removeFirst(
                checkpointPresentations.count - maxFloodWindowSamples)
        }
    }

    /// TEST SEAMS — internal on purpose (reachable only via `@testable`), so the
    /// window's boundedness can be driven without routing 50,000 actions
    /// through the gate.
    func recordCheckpointPresentedForTesting() { recordCheckpointPresented() }

    var floodWindowSampleCount: Int {
        lock.lock(); defer { lock.unlock() }
        return checkpointPresentations.count
    }
}

// MARK: - The gate seam

/// Bundles the grant registry with the model session whose taint bounds those
/// grants, for one `guardAction` call — the consent analogue of
/// ``BudgetCheck`` and ``EgressCheck``.
///
/// Passing one is what OPTS IN to consent. With no `ConsentCheck`, the gate's
/// behavior is byte-identical to a build without this feature: no tier is
/// derived, no registry is consulted, and no consent note enters the evidence
/// trail.
///
/// **Guarantees:** on any decision that reaches a grant lookup, the session's
/// live exposure is read fresh — never cached across decisions — and its
/// generation is bound into the decision token, so a taint raise during the
/// execution window fails the action closed. A decision that never reaches the
/// lookup (a `.high` tier, a floor-demanded confirmation) reads no session and
/// binds nothing: it is heading for a fresh prompt regardless, which is the
/// stricter outcome, and any session binding it needs is the caller's own
/// (`ToolCallGate` wires one automatically).
/// **Does not guarantee:** that the session reflects everything the model read
/// — a `ModelSessionTaint` is only as complete as the recording (see its own
/// honest limits). With no session wired, the gate's own worst incoming trust
/// is what the ceiling is tested against, which is narrower but never wider.
public struct ConsentCheck: Sendable {
    public let registry: ConsentGrantRegistry
    public let session: ModelSessionTaint?

    /// - Parameters:
    ///   - registry: the grants in force for this session.
    ///   - session: the model session whose exposure ratchet bounds those
    ///     grants. Omitting it does not disable the ceiling — it narrows the
    ///     ceiling test to the gate's own incoming trust.
    public init(using registry: ConsentGrantRegistry, session: ModelSessionTaint? = nil) {
        self.registry = registry
        self.session = session
    }
}
