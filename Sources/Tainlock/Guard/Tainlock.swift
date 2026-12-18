// SPDX-License-Identifier: Apache-2.0
//
//  Tainlock.swift
//  Tainlock
//
//  The central entry point. A developer wraps the body of a risky App Intent
//  (or a Foundation Models tool call) in `Tainlock.guardAction(...)`. Tainlock:
//    1. computes the worst incoming trust level from the tainted inputs,
//    2. charges the session resource budget (if attached) and fails closed
//       on any breached cap — before the policy is even consulted,
//    3. asks the deterministic Policy for a Disposition and binds the
//       decision's snapshot (resolved parameters via `DecisionBinding`, plus
//       the static decision inputs) into a single-use `DecisionToken`,
//    4. enforces the disposition (confirm / authenticate / deny) BEFORE the
//       action runs, binding the exact confirmed sheet into the token — with
//       ONE exception, opted into per call: a `.confirm` whose risk tier is
//       LOW may instead be satisfied by an existing, bounded, user-approved
//       `ConsentGrant` (see Consent/), recording `.confirmedByGrant`; a HIGH
//       tier, and any confirmation raised by a call-site floor, always present
//       a sheet — and
//       when a checkpoint is required but the host reports no way to present
//       one (extension process, backgrounded app), denies fail-closed with a
//       resumable pending-action record (see HeadlessCheckpoint.swift),
//    5. before the body — twice, the second pass after the last suspension
//       point: re-validates the captured generation vector and re-verifies
//       the snapshot digest, the confirmed sheet, the policy on fresh device
//       state, and the budget — any divergence from what was decided/approved
//       fails closed (staleness/TOCTOU detection, not atomicity),
//    6. optionally screens the outbound payload through an egress inspector,
//    7. records the decision in the append-only audit log — through the
//       durable store when one is wired, committed BEFORE the body runs; a
//       lethal-trifecta action whose record cannot be durably committed is
//       denied fail-closed (see `TainlockError.auditUnavailable`).
//
//  The action body only executes if the gate is satisfied. A compromised
//  model cannot bypass this because the gate is plain Swift, not a prompt.
//
//  The gate is REENTRANT: a guarded body may invoke another guarded action.
//  Nested decisions link to their parent in the audit trail, inherit the
//  parent's incoming trust as a floor, share the session budget (one charge
//  per decision), and are cut off by a fail-closed depth cap — see the
//  "Nesting / reentrancy" section of `guardAction`'s documentation and
//  GateNesting.swift.
//

import Foundation

/// Raised when the gate refuses or the user declines.
public enum TainlockError: Error, Sendable, Equatable {
    /// The policy denied the action; the body never ran.
    case denied(reason: String)
    /// The user declined the confirmation prompt.
    case userDeclined
    /// Device authentication was required and did not succeed.
    case authenticationFailed
    /// The egress inspector reported a high- or critical-severity finding on the
    /// outbound payload; the body was blocked before it could send.
    case egressBlocked
    /// A resource budget cap was breached (step, wall-clock, per-tool, spend,
    /// or the loop circuit breaker) and the body never ran. Thrown in two
    /// cases: at admission, before the policy is consulted; or on the
    /// wall-clock/spend re-check after a confirmation/authentication wait, in
    /// which case the policy HAD been consulted and a human may have already
    /// approved — the audit entry's disposition tells the two apart.
    case budgetExhausted(reason: String)
    /// The pre-execution re-verification found that something the decision —
    /// or the human approval — was bound to changed between the check and the
    /// use: a bound resolved parameter, the exact confirmed summary, a policy
    /// input re-read on fresh device state, a registered
    /// ``DecisionDependency`` whose generation advanced during the wait, or
    /// an already-consumed ``DecisionToken``. The body never ran (fail
    /// closed); the audit entry carries the specifics in its provenance —
    /// outcome `.staleDecision` with a `stale-decision:` note for a
    /// generation advance, `.invalidatedBeforeExecution` with a `toctou:`
    /// note for everything else. The re-verification covers only bound,
    /// re-rendered, generation-tracked, or policy-read state — see
    /// ``DecisionToken`` for what it does not cover.
    case decisionInvalidated(reason: String)
    /// A durable audit store is wired (``AuditLog/setDurableStore(_:)``) but
    /// could not commit the admission record, and the action declares the full
    /// lethal trifecta: the gate refused to run an UNLOGGABLE high-risk action
    /// (fail closed) even though the policy — and any human checkpoint — had
    /// admitted it. The trade-off is deliberate: for trifecta actions the
    /// evidence guarantee outranks availability, because an attacker who can
    /// suppress the log (disk-full, revoked protection class, deleted
    /// directory) must not thereby gain unaudited exfiltration. Non-trifecta
    /// actions proceed on a failed commit (recorded in memory and counted on
    /// ``AuditLog/failedDurableCommits``) — availability wins below the
    /// trifecta line. Thrown only when a durable store is configured; with
    /// none, durability was never promised and nothing is denied.
    ///
    /// Fail-closed is the LAST rung, not the first: a store may degrade
    /// through defined tiers before its commit throws.
    /// `TainlockDetect.SecureAuditLog` spills to a bounded, pre-allocated
    /// emergency reserve on a primary outage (actions continue, entries
    /// marked degraded-durability, a security event raised) and reaches this
    /// error only when that reserve too is exhausted or unwritable — the
    /// `reason` then names the outage, its duration and classification, the
    /// reserve state, and the remediation.
    case auditUnavailable(reason: String)
    /// The policy required a human checkpoint (`.confirm`/`.authenticate`)
    /// but the host reported ``CheckpointAvailability/unavailable(reason:)``
    /// — an App Intents extension process, a backgrounded app, any context
    /// with no way to present UI. The gate denied WITHOUT asking the host to
    /// present (consent is never assumed), audited the refusal with a
    /// `checkpoint-unavailable:` provenance note, and — when a
    /// ``PendingActionRecording`` is wired — stored a resumable
    /// ``PendingActionRecord`` (its id in a `pending-action:` note) for the
    /// host app to surface from real UI later. The body never ran.
    case checkpointUnavailable(reason: String)
}

extension TainlockError {
    /// Stable, developer-facing guidance on what to do about this error.
    ///
    /// **Guarantees:** static library-authored text per case — deterministic,
    /// testable, and free of any input content by construction. **Does not
    /// guarantee:** localization (English only; this is a developer surface,
    /// not end-user UI), nor case-specific detail beyond what the case's
    /// `reason` payload already carries.
    public var guidance: String {
        switch self {
        case .denied:
            return "Run Tainlock.explain(intent:capabilities:inputs:) with the same "
                + "declarations to see every rule's verdict; the reason's decided-by "
                + "line names what fired. Restructure the action or neutralize the "
                + "data flow (declassify via a strict parser) — never relax the "
                + "inputs' trust labels just to pass the gate."
        case .userDeclined:
            return "Not a bug: a human reviewed the resolved action and declined it. "
                + "Degrade gracefully and do not auto-retry the same request — "
                + "re-prompting trains users to approve."
        case .authenticationFailed:
            return "Device authentication did not succeed. Offer a retry through "
                + "normal UI; the gate will require authentication again on the "
                + "next attempt."
        case .egressBlocked:
            return "The outbound payload or destination carried a high- or "
                + "critical-severity finding. When the inspector reports finding "
                + "labels (OutputGuard does; the protocol defaults to none), the "
                + "audit entry (outcome .blockedByEgress) lists the finding KINDS "
                + "in its egress-findings: note — kinds only, contents are never "
                + "logged. Check the destination against the EgressPolicy "
                + "allowlist and redact sensitive spans before sending."
        case .budgetExhausted:
            return "A session resource cap was breached; the reason names the cap. "
                + "Raise the ResourceBudget limit deliberately or use a fresh "
                + "tracker per agent turn — do not drop the budget to silence "
                + "denials (Assurance TLK006 will flag that)."
        case .decisionInvalidated:
            return "State the decision was bound to changed between check and use "
                + "(fail-closed); the audit entry's toctou: or stale-decision: note "
                + "names the failing check. If the change was legitimate, invoke "
                + "guardAction again so a fresh decision covers current state — and "
                + "keep the summary and binding reads pure and repeatable."
        case .auditUnavailable:
            return "The durable audit store could not commit the admission record "
                + "to ANY stable medium, and for lethal-trifecta actions evidence "
                + "outranks availability. With SecureAuditLog this is the last rung "
                + "of the durability ladder (primary AND emergency reserve refused) "
                + "— the reason names the outage and the remediation. Restore the "
                + "store (disk space, protection class, directory, relaunch for a "
                + "wedged store); recovery flushes the reserve and re-enables "
                + "high-risk actions automatically. Unwire the durable store only "
                + "if durability was never intended."
        case .checkpointUnavailable:
            return "The policy required a human checkpoint but the host reported no "
                + "way to present one. Surface the stored PendingActionRecord from "
                + "real UI later, and make sure checkpointAvailability reflects the "
                + "process's actual UI capability."
        }
    }
}

extension TainlockError: LocalizedError {
    /// A developer-facing description (English; not localized — see
    /// ``guidance``). The `reason` payloads it embeds are library- or
    /// rule-authored text and never contain input payloads.
    public var errorDescription: String? {
        switch self {
        case .denied(let reason):
            return "Tainlock denied the action before it ran: \(reason)"
        case .userDeclined:
            return "The user declined the confirmation; the action did not run."
        case .authenticationFailed:
            return "Device authentication was required and did not succeed; the action did not run."
        case .egressBlocked:
            return "The egress screen blocked the outbound payload before it could be sent."
        case .budgetExhausted(let reason):
            return "A session resource cap refused the action: \(reason)"
        case .decisionInvalidated(let reason):
            return "The decision was invalidated before execution (TOCTOU fail-closed): \(reason)"
        case .auditUnavailable(let reason):
            return "The admission record could not be durably committed; the lethal-trifecta action was denied fail-closed: \(reason)"
        case .checkpointUnavailable(let reason):
            return "A required human checkpoint could not be presented: \(reason)"
        }
    }

    public var recoverySuggestion: String? { guidance }
}

/// The host hooks Tainlock needs from the app/OS. Injectable so the whole
/// engine is unit-testable without a device (the test kit supplies fakes).
///
/// ## Isolation contract — read before implementing
///
/// **Every member is called from the CALLER'S isolation, not from any actor
/// or executor of Tainlock's own.** `guardAction` is `nonisolated(nonsending)`
/// (see ``Tainlock/guardAction(intent:capabilities:inputs:provenance:canonicalization:injectionSignals:floor:binding:budget:egress:consent:summary:perform:)-(_,_,_,_,_,_,_,_,_,_,_,_,(DecisionToken)->Output)`` and
/// `DecisionToken.swift` for why: a `@MainActor` caller must be able to bind
/// main-actor state). So a host called from a `@MainActor` context runs on the
/// main actor, and a host called from a detached task or a background actor
/// does not. **Nothing here promises the main actor**, and an implementation
/// must not assume one.
///
/// This matters most for the two SYNCHRONOUS members. ``isDeviceLocked`` and
/// ``checkpointAvailability`` are non-`async` and non-`throws`, and a UI app
/// naturally wants to read UI state inside them — which invites
/// `MainActor.assumeIsolated`, and **that traps when the assumption is
/// wrong**. A trap inside the gate is not a crash in the host's UI layer: it
/// is an attacker-aimable denial of service in a security control, and it
/// takes down the decision, the audit append, and every concurrent decision
/// in the process with it. (This is the mistake made while building the
/// sample app that exists to demonstrate fail-closed behaviour, which is the
/// strongest available evidence that it is the natural mistake rather than a
/// careless one.)
///
/// ### Rules an implementation MUST follow
///
/// 1. **Never trap.** No `MainActor.assumeIsolated` (or any other
///    `assumeIsolated`), no `precondition`/`assert`/`fatalError`, no `try!`,
///    no force-unwrap, no force-cast, and no unchecked array or integer
///    arithmetic in ANY member. Tainlock cannot catch a trap — nothing can —
///    so an implementation that traps has no fail-closed behaviour to fall
///    back to.
/// 2. **Never block.** Do not `DispatchQueue.main.sync`, wait on a semaphore,
///    or sleep in a synchronous member. The gate holds no lock across these
///    calls, but a blocked cooperative-pool thread is still a stall in every
///    decision behind it. If an answer needs the main actor, use the cached
///    fallback in rule 3 rather than hopping synchronously.
/// 3. **Return the STRICTER answer under uncertainty.** These are security
///    inputs, and Principle 3 applies to the host as much as to the engine:
///    if you cannot determine the answer here and now, `isDeviceLocked`
///    returns `true` and `checkpointAvailability` returns `.unavailable`.
///    Both directions cost availability, never safety — a spurious `true`
///    triggers a real authentication, a spurious `.unavailable` denies with
///    distinct evidence and a resumable ``PendingActionRecord``. Guessing the
///    permissive answer is the one thing that silently weakens the gate.
/// 4. **The `async` members may suspend, and should not trap either.**
///    ``requestConfirmation(summary:)`` and ``authenticate(reason:)`` are
///    `async`, so presenting UI from them is fine — hop to the main actor
///    with `await` rather than assuming it. A host that never returns from
///    one of them hangs that decision (the body never runs, so nothing is
///    admitted), but it still consumes the user's attention slot and blocks
///    the caller: prefer returning `false` to hanging.
///
/// ### Reference pattern for a synchronous member
///
/// Check the main thread rather than asserting it, and fall back stricter:
///
/// ```swift
/// // Cached on the main actor whenever the app's UI state changes, so the
/// // synchronous read never needs to hop.
/// private let cachedAvailability = Mutex<CheckpointAvailability>(.available)
///
/// var checkpointAvailability: CheckpointAvailability {
///     if Thread.isMainThread, let live = try? liveAvailabilityOnMainActor() {
///         return live                       // best information, no hop
///     }
///     return cachedAvailability.withLock { $0 }   // last known, or .unavailable
/// }
/// ```
///
/// `MainActor.assumeIsolated` would be the wrong tool even guarded by
/// `Thread.isMainThread`: the main thread and the main actor are not the same
/// claim, and the failure mode of getting it wrong is a trap rather than a
/// wrong answer.
///
/// ### What Tainlock does NOT do about this
///
/// Nothing enforces the above. `Sendable` bounds data races; it says nothing
/// about termination, blocking, or isolation assumptions. There is no runtime
/// probe and none is possible in principle — the probe that would trip the
/// trap IS the crash it was meant to warn about. A static lint over
/// conformers is proposed (`TainlockAuditCore`, TLKA008 — see its shape in
/// `Assurance.swift`'s note) and is not built. Until it is, this contract is
/// documentation, and ASSUMPTIONS B20 records that as an OPEN assumption with
/// no compensating control.
public protocol TainlockHost: Sendable {
    /// Present the resolved action to the user and await a yes/no.
    /// `summary` shows the CONCRETE, declassified parameters — never raw
    /// untrusted text.
    func requestConfirmation(summary: String) async -> Bool

    /// Perform device authentication (Face ID / Optic ID / passcode).
    /// `reason` is the policy rule's reason followed, on a new line, by the
    /// same resolved-action summary a confirmation would show — authenticate
    /// outranks confirm in strictest-wins, so this prompt is the human review
    /// when both fire. Implementations SHOULD display what is being
    /// authorized, not just why; note the stock LocalAuthentication path
    /// cannot guarantee that rendering (Face ID / Optic ID prompts omit the
    /// reason string — see `TainlockFM.DeviceOwnerAuthenticator`), so an app
    /// needing a guaranteed-visible review must present the summary in its
    /// own UI.
    func authenticate(reason: String) async -> Bool

    /// Whether the device is currently locked.
    ///
    /// Called SYNCHRONOUSLY from the caller's isolation — see the protocol's
    /// isolation contract. Must never trap and never block; when the answer
    /// cannot be determined here and now, return `true` (the stricter
    /// reading: a spurious lock costs an authentication prompt, a spurious
    /// unlock silently skips one).
    var isDeviceLocked: Bool { get }

    /// Whether a human checkpoint (confirmation sheet / authentication
    /// prompt) can be presented RIGHT NOW. Read fresh for every decision.
    /// Defaults to `.available` (see the extension in HeadlessCheckpoint.swift
    /// for why that default cannot loosen the gate); hosts that can run
    /// without UI — extension processes, backgrounded apps — should override
    /// honestly so an unpresentable checkpoint denies with distinct evidence
    /// and a resumable pending-action record instead of a bare refusal.
    ///
    /// Called SYNCHRONOUSLY from the caller's isolation — see the protocol's
    /// isolation contract. Must never trap and never block; when the answer
    /// cannot be determined here and now, return `.unavailable` (the stricter
    /// reading: the decision denies with distinct evidence rather than
    /// presenting a sheet nobody can see and reading silence as consent).
    var checkpointAvailability: CheckpointAvailability { get }
}

/// A deterministic egress screen for an outbound payload, run inside the gate
/// just before the body executes. `TainlockDetect.OutputGuard` conforms to this.
///
/// Implementations MUST fail closed: return `false` whenever the outbound data
/// or destination carries a high- or critical-severity finding (disallowed host,
/// live canary leak, `data:` URI, …). The core engine knows nothing of `OutputGuard`'s
/// concrete finding types — this protocol is the seam that keeps the trusted
/// core free of any detective-layer dependency.
public protocol EgressInspecting: Sendable {
    /// Return `true` only if it is safe to send `payload` to `destination`.
    func isEgressAllowed(destination: String?, payload: String) -> Bool

    /// Return `true` only if it is safe to send `payload` to `destination`,
    /// told which reader will ACT on the destination (see ``EgressSinkKind``).
    ///
    /// Defaulted to the sink-blind ``isEgressAllowed(destination:payload:)``,
    /// which is the strictest reading — an inspector that does not implement
    /// this keeps its existing, more conservative verdict for every sink kind.
    func isEgressAllowed(destination: String?, sink: EgressSinkKind, payload: String) -> Bool

    /// REDACTION-SAFE labels describing why
    /// ``isEgressAllowed(destination:payload:)`` would refuse this
    /// payload/destination — finding kinds and severities ONLY, never the
    /// matched content, hosts, or spans. The gate calls this on the blocked
    /// path and records the labels in the audit entry's `egress-findings:`
    /// note, so a developer can see WHAT KIND of finding fired without the
    /// evidence trail ever carrying the sensitive value itself.
    ///
    /// Defaulted to `[]` (existing conformers keep compiling and simply
    /// produce no note). Diagnostics only: the gate's block/allow verdict
    /// comes from `isEgressAllowed` alone.
    func blockedEgressFindingLabels(destination: String?, payload: String) -> [String]

    /// The sink-aware twin of
    /// ``blockedEgressFindingLabels(destination:payload:)``, defaulted to it.
    func blockedEgressFindingLabels(
        destination: String?, sink: EgressSinkKind, payload: String) -> [String]
}

extension EgressInspecting {
    public func blockedEgressFindingLabels(destination: String?, payload: String) -> [String] {
        []
    }

    // Both defaults DROP the sink kind rather than acting on it. That is the
    // fail-closed direction: a sink kind is a licence to trust ONE reader, and
    // an inspector that never learned to read it must not be assumed to have
    // honoured the licence — it keeps applying its own, stricter rule.
    public func isEgressAllowed(
        destination: String?, sink: EgressSinkKind, payload: String) -> Bool {
        isEgressAllowed(destination: destination, payload: payload)
    }

    public func blockedEgressFindingLabels(
        destination: String?, sink: EgressSinkKind, payload: String) -> [String] {
        blockedEgressFindingLabels(destination: destination, payload: payload)
    }
}

/// Which component will actually PARSE and act on an ``EgressCheck``'s
/// destination — i.e. whose reading of that string is authoritative.
///
/// The egress allowlist has to decide where a destination goes, but the
/// component that ultimately *sends* re-parses the same string under its own
/// grammar. Where the two grammars disagree — `/`, `?` and `#` end a URL
/// authority yet are ordinary RFC 5322 `atext`; a URL parser resolves the host
/// from the LAST `@` while a mail header is a recipient list — a guard with no
/// idea which reader acts can only refuse (see
/// `TainlockDetect.OutputGuard`'s reader-agreement rule). Declaring the sink
/// names the authoritative reader, so the guard can judge the destination the
/// way it will actually be dispatched instead of demanding that every
/// plausible reader agree.
///
/// HONEST LIMIT — this is a DEVELOPER DECLARATION, and it is trusted, exactly
/// like a declared ``Capability``. Principle 4 applies in full: declaring
/// `.url` for a value that a mail composer will send re-opens the recipient-
/// list bypass (`a@evil.example,svc@allowed.com`), because the guard will
/// believe the URL reading. Declare the sink the code actually uses, and when
/// in doubt declare nothing — ``unspecified`` is the default and the strictest
/// option. Nothing here can ever *loosen* the allowlist itself: a destination
/// still has to resolve to an allowlisted host under the reader named.
public enum EgressSinkKind: String, Sendable, Equatable, Hashable, Codable, CaseIterable {
    /// The caller has not said. The destination clears only if it is
    /// unambiguously one well-formed thing under EVERY plausible reader —
    /// the fail-closed default, and the behavior of every call written
    /// before this parameter existed.
    case unspecified
    /// A URL loader / opener will act on it (`URLSession`, `WKWebView`,
    /// `UIApplication.open`). The URL grammar is authoritative: userinfo is
    /// stripped and the host resolves from the last `@`.
    case url
    /// A mail or messaging composer will deliver to it as EXACTLY ONE
    /// recipient. The address grammar is authoritative: the host is
    /// everything after the single `@`, and the local part may contain URL
    /// delimiters without that being evidence of anything.
    case mailRecipient
}

/// Bundles an egress inspector with the resolved outbound payload/destination to
/// screen before the guarded body runs. Pass to ``Tainlock/guardAction(intent:capabilities:inputs:provenance:canonicalization:injectionSignals:floor:binding:budget:egress:consent:summary:perform:)-(_,_,_,_,_,_,_,_,_,_,_,_,(DecisionToken)->Output)``.
///
/// The payload and destination are FROZEN at the call: exactly these bytes are
/// screened, and only these bytes. A body that re-renders its outbound content
/// from mutable state sends bytes this screen never saw — the TOCTOU
/// re-verification covers that state only if a ``DecisionBinding`` reads it,
/// so bind it, or (better) have the body send the same frozen value screened
/// here.
public struct EgressCheck: Sendable {
    public let inspector: any EgressInspecting
    public let destination: String?
    /// Which reader will act on `destination` (see ``EgressSinkKind``).
    /// Defaults to ``EgressSinkKind/unspecified`` — the strictest reading.
    public let sink: EgressSinkKind
    public let payload: String

    /// - Parameters:
    ///   - inspector: the egress screen (e.g. an `OutputGuard`).
    ///   - destination: the resolved destination (host/URL/recipient), if known.
    ///   - sink: the component that will parse and act on `destination`.
    ///     Declaring it lets the screen judge the destination under the
    ///     grammar it will actually be dispatched with; omitting it keeps the
    ///     fail-closed every-reader-must-agree rule. A wrong declaration is a
    ///     misconfiguration in the same class as a wrong `Capability` —
    ///     read ``EgressSinkKind``'s honest limit before passing one.
    ///   - payload: the resolved, declassified outbound content.
    public init(using inspector: any EgressInspecting, destination: String?,
                sink: EgressSinkKind = .unspecified, payload: String) {
        self.inspector = inspector
        self.destination = destination
        self.sink = sink
        self.payload = payload
    }
}

/// The gate. Construct one (typically app-wide) wiring a ``TainlockHost``, then
/// wrap every risky action in ``guardAction(intent:capabilities:inputs:provenance:canonicalization:injectionSignals:floor:binding:budget:egress:consent:summary:perform:)-(_,_,_,_,_,_,_,_,_,_,_,_,(DecisionToken)->Output)``.
public struct Tainlock: Sendable {
    /// The rules every guarded action is decided by.
    public let policy: Policy
    /// The app-supplied host that presents confirmation and authentication
    /// checkpoints and reports device state, such as whether it is locked.
    public let host: TainlockHost
    /// Scans and redacts the text inputs of a guarded action.
    public let redactor: Redactor
    /// The decision stream every gate outcome is appended to. Exposed so
    /// adapters that must record their own refusals (e.g. `TainlockFM`'s
    /// undeclared-tool denial) write to the SAME log — a second, separately
    /// wired log would silently split the evidence stream.
    public let audit: AuditLog
    /// Receives a resumable ``PendingActionRecord`` whenever a
    /// `.confirm`/`.authenticate` decision is denied because the host
    /// reported no way to present the checkpoint (see
    /// ``TainlockError/checkpointUnavailable(reason:)``). Optional: with none
    /// wired the denial still happens and is audited — only the resumable
    /// record is lost.
    public let pendingActions: (any PendingActionRecording)?
    /// Optional structured-diagnostics sink. Observability only: the gate
    /// emits one redaction-safe ``DiagnosticEvent`` per audit record it
    /// writes, plus one per-rule `trace` event for each decision whose
    /// attribution re-trace already ran (non-allow, policy-decided — the
    /// trace exists there regardless, so no rule is ever evaluated to feed
    /// a sink; see ``DiagnosticSink``). With none wired, the only cost is a
    /// nil check. Nothing a sink does — or fails to do — can alter a
    /// decision.
    public let diagnostics: (any DiagnosticSink)?

    /// Creates a gate.
    ///
    /// - Parameters:
    ///   - policy: the rules to decide by. Defaults to ``Policy/strictDefault``.
    ///   - host: the app's checkpoint and device-state host.
    ///   - redactor: the input scanner. Defaults to the standard configuration.
    ///   - audit: the log every decision is appended to. Defaults to
    ///     ``AuditLog/shared``.
    ///   - pendingActions: where to record actions denied because no
    ///     checkpoint could be presented. Optional.
    ///   - diagnostics: an observability sink. Optional; it cannot alter a
    ///     decision.
    public init(
        policy: Policy = .strictDefault,
        host: TainlockHost,
        redactor: Redactor = Redactor(),
        audit: AuditLog = .shared,
        pendingActions: (any PendingActionRecording)? = nil,
        diagnostics: (any DiagnosticSink)? = nil
    ) {
        self.policy = policy
        self.host = host
        self.redactor = redactor
        self.audit = audit
        self.pendingActions = pendingActions
        self.diagnostics = diagnostics
    }

    /// Guard a risky action.
    ///
    /// The decision is computed over an immutable snapshot captured by value
    /// — the generation vector of every ``DecisionDependency`` the binding
    /// lists, then a SHA-256 digest of the bound inputs — sealed into a
    /// single-use ``DecisionToken``. Before the side effect the gate
    /// re-validates the generation vector and re-verifies the snapshot (via
    /// `binding`), the exact confirmed sheet, the policy on fresh device
    /// state, and the session budget — twice, the second pass after the last
    /// suspension point (the admission audit append), so no `await` separates
    /// the final check from the body dispatch. Any divergence fails closed
    /// with ``TainlockError/decisionInvalidated(reason:)``: a generation
    /// advance records the distinct audit outcome `.staleDecision`; every
    /// other divergence records `.invalidatedBeforeExecution`.
    ///
    /// HONEST LIMIT: this DETECTS intervening mutation of decision-relevant
    /// state and fails closed — it is not atomicity and not "TOCTOU-proof".
    /// Decision→execution cannot be one atomic step across a human
    /// checkpoint (every `await` is a suspension point); unbound, untracked
    /// state is unverified; and an attacker who already has code execution
    /// in the process can patch memory or forge generations (see
    /// `THREAT_MODEL.md`).
    ///
    /// Consequence for rule authors: the policy is evaluated (at least) three
    /// times per admitted action — once to decide, and once in each of the
    /// two pre-execution re-verification passes (before and after the
    /// admission audit append, so no suspension point separates the final
    /// check from the body). Rules were always required to be pure functions
    /// of their `PolicyContext` (plus any live state they deliberately read);
    /// a rule with side effects or its own counters now visibly misbehaves.
    ///
    /// **Nesting / reentrancy.** A guarded body may itself call `guardAction`
    /// (same gate or another instance); the nested decision is a full,
    /// independent gate consultation with deterministic linkage to its
    /// parent, carried by a task-local:
    /// - every audit record of the child — refusals included — carries a
    ///   `parent-decision:` provenance note with the parent's intent, its
    ///   ``DecisionToken/decisionID`` and its snapshot fingerprint, so an
    ///   auditor can walk the decision tree. The decision ID is what makes that
    ///   walk possible: the snapshot fingerprint alone is a pure function of
    ///   the declarations, so with no `DecisionBinding` every invocation of an
    ///   intent shares it and 200 loop iterations were indistinguishable from
    ///   one;
    /// - the child's incoming trust is AT LEAST the parent's effective
    ///   incoming trust: the child is causally downstream of everything the
    ///   parent admitted, so the worst-input ratchet crosses the nesting
    ///   boundary (a deliberately coarse over-approximation, like
    ///   `ModelSessionTaint`, and for the same anti-laundering reason — a
    ///   body cannot re-enter the gate with `.trusted` inputs to wash the
    ///   provenance it ran under). A `nested-trust:` note records when the
    ///   inheritance raised the declared level;
    /// - a shared ``BudgetTracker`` is charged exactly once per decision, at
    ///   admission — parent and child each consume one step; the gate's
    ///   re-verification passes and post-wait re-screens never consume.
    ///   NOTE THE ASYMMETRY, because it is a trap for exactly the developer
    ///   Principle 4 says to expect: trust, depth and linkage propagate through
    ///   the task-local automatically, but the BUDGET does not — a nested call
    ///   that omits `budget:` inherits the ratchet and the depth cap (so it
    ///   looks governed) while consuming nothing, and `maxSteps` /
    ///   `maxIdenticalInvocations` / per-tool caps never see it. Pass the same
    ///   ``BudgetCheck`` to every guarded call in a session;
    /// - nesting deeper than 32 levels is denied fail-closed before the
    ///   policy is consulted (reentrancy circuit breaker for runaway
    ///   recursion); the depth denial, like any denial, still consumes budget.
    ///
    /// The linkage follows the task tree: guarded actions started from the
    /// body via structured concurrency or `Task {}` inherit it; work the body
    /// hands to `Task.detached` (or to another pre-existing task, e.g.
    /// through a continuation or queue) starts a NEW top level — the gate
    /// cannot see through an unstructured handoff, so linkage and trust
    /// inheritance stop there. Pass provenance and correctly-tainted inputs
    /// explicitly across such seams. There is no deadlock hazard in nesting:
    /// the gate holds no lock across the body, and all shared state
    /// (budget, audit, anomaly) lives in reentrancy-safe actors.
    ///
    /// - Parameters:
    ///   - intent: a name for logging (usually the intent type name).
    ///   - capabilities: what this action can do.
    ///   - inputs: the trust levels of every value flowing into the action.
    ///             An EMPTY array fails closed to `.untrusted`: the gate cannot
    ///             distinguish "this action genuinely consumes no values" from
    ///             "the developer forgot to pass them", and the capabilities may
    ///             cover content the action reads internally. An action with no
    ///             gated inputs must say so explicitly with `inputs: [.trusted]`
    ///             — a deliberate, greppable claim, like `unsafeValue`.
    ///   - provenance: optional provenance chain to record with the decision.
    ///   - canonicalization: signals observed while canonicalizing the text
    ///             inputs (from ``Tainted/untrusted(canonicalizing:origin:using:)``
    ///             or `RedactionResult.canonicalization`). High-risk signals let
    ///             rules like `Rule.confusableInputRequiresConfirmation()`
    ///             escalate; they are also recorded in the audit entry.
    ///   - injectionSignals: injection markers scanned out of this action's
    ///             inputs (`RedactionResult.signals`, `Redactor.scan`, or an
    ///             adapter's aggregate such as `SanitizedHistory.injectionSignals`).
    ///             `Rule.structuralInjectionRequiresConfirmation()` escalates on
    ///             the high-precision structural subset; the rest ride along as
    ///             evidence in the audit entry. Supplying them is the caller's
    ///             job — a rule cannot escalate on a signal it never receives,
    ///             so an empty set silently disables that rule for this call.
    ///   - floor: optional MINIMUM disposition for this one call, merged with
    ///             the policy's decision strictest-wins (the per-call analogue
    ///             of `Rule.schemaFloor` — that rule raises every decision a
    ///             policy makes; this raises one). By construction it can only
    ///             tighten: a `.confirm` floor forces at least a confirmation,
    ///             and an `.allow` floor is a no-op — a floor can NEVER soften
    ///             a policy `.deny`. Adapters use it to impose deterministic
    ///             per-invocation findings (e.g. a drifted tool-definition pin)
    ///             on the gate without widening the policy itself. The merged
    ///             disposition is what the audit entry records; put the
    ///             finding's specifics in `provenance` so the evidence trail
    ///             says why the floor was raised. When a `.confirm` floor is
    ///             what raised the decision (the policy alone would have
    ///             allowed), its reason is prefixed onto the confirmation
    ///             sheet — the human must see WHY an otherwise-routine action
    ///             suddenly asks for approval. On a tie (the policy also said
    ///             confirm) the policy's reason governs and the sheet stays
    ///             as the policy renders it; the floor's finding is then only
    ///             in `provenance`.
    ///   - binding: optional re-readable view of the RESOLVED parameters the
    ///             body will execute with, plus any generation-tracked
    ///             dependencies (see ``DecisionBinding``). Read once at
    ///             decision time — the dependency generations and the
    ///             parameter digest are bound into the token — and again in
    ///             each pre-execution re-verification pass: a bound value
    ///             that changed during the confirmation/authentication wait
    ///             fails closed recording `.invalidatedBeforeExecution`; a
    ///             ``DecisionDependency`` generation that advanced fails
    ///             closed recording the distinct `.staleDecision`. Both throw
    ///             ``TainlockError/decisionInvalidated(reason:)``. Without a
    ///             binding the gate still re-verifies the confirmed sheet and
    ///             re-evaluates the policy on fresh device state, but the
    ///             parameters themselves are unverified — pass one whenever
    ///             the body reads mutable state.
    ///   - budget: optional session resource ledger (``BudgetCheck``). Charged
    ///             *before* policy evaluation; any breached cap denies with
    ///             ``TainlockError/budgetExhausted(reason:)`` and the body never
    ///             runs. A budget composes with policy strictest-wins: it can
    ///             only add denials, never relax a policy decision — and an
    ///             attempt the policy later denies has still consumed budget.
    ///             The wall-clock and spend limits are re-screened after the
    ///             confirmation/authentication wait, so an approval granted
    ///             before the session expired cannot execute after it did.
    ///   - egress: optional outbound screen run *after* the policy is satisfied
    ///             and *before* the body executes; a high- or critical-severity
    ///             finding fails closed with ``TainlockError/egressBlocked``.
    ///   - consent: optional risk-proportional consent (see
    ///             `Sources/Tainlock/Consent/`). Consulted on the `.confirm`
    ///             path ONLY, and only ever to answer whether THIS confirmation
    ///             is satisfied by standing consent the user already gave or by
    ///             a fresh prompt — it can never soften a `.deny`, an
    ///             `.authenticate`, or the confirmation requirement itself.
    ///             With none wired the gate behaves exactly as it did before
    ///             this parameter existed: no tier is derived, no registry is
    ///             consulted, and no `consent-` note enters the audit trail.
    ///             When one is wired, every `.confirm` records a
    ///             `consent-tier:` note. A `.high` tier ALWAYS presents a sheet
    ///             — the registry is not even consulted — and so does any
    ///             confirmation a `floor:` demands, whose reason is visible only
    ///             on a real sheet. "Demands" is broader than "raised", on
    ///             purpose: a floor at or above the confirmation's own severity
    ///             blocks coverage even when it did not change the verdict,
    ///             because ties resolve to the policy and a `.confirm` floor
    ///             meeting a `.confirm` policy would otherwise be invisible.
    ///             A `.low` tier may be satisfied by a
    ///             ``ConsentGrant`` covering it on every bound, recording
    ///             `.confirmedByGrant`; the grant's validity generation and the
    ///             session's exposure generation are bound into the decision
    ///             token, so a revocation or taint raise during the execution
    ///             window fails closed as `.staleDecision`.
    ///
    ///             ORDERING NOTE, deliberate: grant coverage is evaluated
    ///             BEFORE the `checkpointAvailability` refusal, so a covered
    ///             low-tier action executes even in a process that could not
    ///             present a sheet (an extension, a backgrounded app). A grant
    ///             IS consent — given earlier, in real UI, under bounds still
    ///             being enforced — so there is nothing to present and nothing
    ///             to assume; and headless is where an agent actually runs.
    ///             An UNCOVERED confirmation in such a process still denies
    ///             with ``TainlockError/checkpointUnavailable(reason:)``.
    ///   - summary: a closure producing the human-readable confirmation
    ///              string from the *resolved* (safe) parameters. Shown on a
    ///              `.confirm`, and ALSO appended to the reason on an
    ///              `.authenticate` — authentication outranks confirmation,
    ///              so its prompt carries the review that a co-firing confirm
    ///              rule would otherwise lose. Evaluated again immediately
    ///              before the body runs: if the text no longer matches what
    ///              the human approved, execution fails closed — so keep it a
    ///              pure, repeatable read of the resolved parameters.
    ///   - body: the actual work. Runs ONLY if the gate is satisfied, and
    ///           receives the single-use ``DecisionToken`` as a receipt —
    ///           log its digests alongside the side effect to bind the audit
    ///           trail to what actually ran.
    @discardableResult
    nonisolated(nonsending)
    public func guardAction<Output: Sendable>(
        intent: String,
        capabilities: Capability,
        inputs: [TrustLevel],
        provenance: [String] = [],
        canonicalization: Set<CanonicalizationSignal> = [],
        injectionSignals: Set<InjectionSignal> = [],
        floor: Disposition? = nil,
        binding: DecisionBinding? = nil,
        budget: BudgetCheck? = nil,
        egress: EgressCheck? = nil,
        consent: ConsentCheck? = nil,
        summary: @autoclosure () -> String,
        perform body: (DecisionToken) async throws -> Output
    ) async throws -> Output {
        // Empty inputs fail CLOSED: `.trusted` here would let a zero-input
        // declared-trifecta action run with no friction at all — the exact
        // shape of a developer forgetting to thread the inputs through. See
        // the `inputs:` parameter doc.
        let declaredTrust = inputs.max() ?? .untrusted

        // NESTING: when this call runs inside another guarded action's body,
        // the task-local carries that parent decision. The child inherits the
        // parent's incoming trust as a floor — it is causally downstream of
        // everything the parent admitted, and without the ratchet a body
        // could launder untrusted provenance by re-invoking the gate with
        // `.trusted` inputs (deliberately coarse, like `ModelSessionTaint`,
        // and for the same reason). The inheritance participates in
        // everything downstream: the policy context, the decision-snapshot
        // digest, and the audit record.
        let parent = GateNesting.parent
        let incomingTrust = max(declaredTrust, parent?.incomingTrust ?? .trusted)
        let depth = (parent?.depth ?? 0) + 1
        // Every record of this decision — refusals included — carries the
        // parent linkage, so an auditor can walk the decision tree from any
        // entry. The trust note appears only when inheritance actually raised
        // the declared level (that divergence is the interesting evidence).
        // Notes the CONSENT layer contributes (the derived tier, and either the
        // satisfying grant or why coverage was refused). Threaded exactly like
        // `nestingNotes`: filled in before any record is written on the
        // `.confirm` path, and carried by EVERY entry that path produces — an
        // auditor's tier query must be answerable from any entry, not only the
        // admission one.
        var consentNotes: [String] = []
        var nestingNotes: [String] = []
        if let parent {
            nestingNotes.append(
                "parent-decision: \(parent.intent) decision:\(parent.decisionID) "
                    + "\(parent.tokenFingerprint) (depth \(depth))")
            if incomingTrust > declaredTrust {
                nestingNotes.append(
                    "nested-trust: inherited \(incomingTrust) from the parent decision "
                        + "(declared \(declaredTrust))")
            }
        }

        // Sorted once: the audit entry and every diagnostic event render the
        // same signal labels — the Unicode canonicalization signals AND the
        // structural injection signals the caller threaded into the gate. Both
        // are redaction-safe enum labels (never input content), and recording
        // the injection signals here keeps the evidence honest: an escalation
        // driven by `structuralInjectionRequiresConfirmation` would otherwise
        // leave the deciding signal absent from the audit record, visible only
        // as a `decided-by:` note. Deduped in case a label appears in both sets.
        let signalLabels = Set(canonicalization.map(\.rawValue))
            .union(injectionSignals.map(\.rawValue))
            .sorted()

        // ATTRIBUTION — evidence and diagnostics only, never the verdict.
        // Which rule (or the call-site floor) decided the disposition is
        // filled in after the policy runs; it stays nil for refusals that
        // happen BEFORE the policy is consulted (budget, depth cap), and for
        // the pathological case of an impure rule whose re-trace no longer
        // matches the decision (better no attribution than a wrong one).
        // The remediation travels with it into an enriched denial reason.
        var decisionAttribution: DecisionAttribution?
        var decisionRemediation: String?

        // The nested async helpers are `nonisolated(nonsending)` like the gate
        // itself: they must stay in the caller's isolation, both so the
        // non-Sendable `binding`/`summary`/`body` never cross an isolation
        // boundary and so the synchronous re-verification runs where the
        // caller's state lives.
        // Every decision is recorded through the DURABLE path: when a durable
        // store is wired, the entry is committed to stable storage before this
        // returns — the decision is not "done" until it is logged. The
        // returned outcome lets the admission site apply the trifecta
        // fail-closed rule; refusal sites discard it (the refusal stands
        // regardless, and `AuditLog.failedDurableCommits` counts the loss).
        @discardableResult
        nonisolated(nonsending)
        func record(
            _ outcome: AuditEntry.Outcome, disposition: String, noting extra: [String] = []
        ) async -> AuditLog.DurableCommitOutcome {
            let attributionNotes = decisionAttribution.map { ["decided-by: \($0.label)"] } ?? []
            let durability = await audit.appendDurably(AuditEntry(
                timestamp: Date(),
                intentName: intent,
                capabilities: capabilities.rawValue,
                incomingTrust: incomingTrust,
                disposition: disposition,
                injectionSignals: signalLabels,
                provenance: provenance + nestingNotes + consentNotes + attributionNotes + extra,
                outcome: outcome
            ))
            // Diagnostics mirror the record's METADATA only — provenance
            // notes, summaries, and payloads never enter an event (see
            // Diagnostics.swift). Emitted after the append so a sink can
            // never delay or influence the evidence write.
            diagnostics?.emit(.gateRecord(
                intent: intent,
                outcome: outcome,
                disposition: disposition,
                trust: incomingTrust,
                capabilities: capabilities,
                signals: signalLabels,
                depth: depth,
                attribution: decisionAttribution
            ))
            return durability
        }

        // Charged before the policy runs — see the `budget:` parameter doc.
        // Nested decisions share the caller's tracker and are each charged
        // exactly once, here at admission; nothing later in the gate (the two
        // re-verification passes, the wall-clock/spend re-screen) consumes.
        if let budget,
           case .deny(let reason) = await budget.tracker.consume(
               intent: intent, parameterFingerprint: budget.parameterFingerprint) {
            await record(.deniedByBudget, disposition: "deny")
            throw TainlockError.budgetExhausted(reason: reason)
        }

        // Reentrancy circuit breaker — after the budget charge (a denied
        // attempt still consumes, so hammering the cap mints no headroom),
        // before the policy: a recursion this deep is structural runaway, not
        // a decision any rule should be asked to make. Fail closed.
        if depth > GateNesting.maxDepth {
            await record(.denied, disposition: "deny", noting: [
                "nesting-depth: \(depth) exceeded the reentrancy cap of \(GateNesting.maxDepth)"
            ])
            throw TainlockError.denied(reason:
                "guarded-action nesting exceeded \(GateNesting.maxDepth) levels — "
                    + "reentrancy circuit breaker (fail closed)")
        }

        // The audit-durability state for this decision, read ONCE before the
        // policy consults it (Rule.requiresDurableAudit). Deliberately not
        // re-read by the synchronous pass-2 revalidation — a degradation that
        // begins mid-wait is caught by the next decision, and (for the class
        // that matters most) by the unconditional trifecta fail-closed denial
        // of an admission record that cannot be durably committed below.
        let auditDurability = await audit.durabilityState()

        let ctx = PolicyContext(
            capabilities: capabilities,
            incomingTrust: incomingTrust,
            intentName: intent,
            isDeviceLocked: host.isDeviceLocked,
            canonicalizationSignals: canonicalization,
            injectionSignals: injectionSignals,
            auditDurability: auditDurability
        )
        // MANDATORY ESCALATION for an oversized input: content past the
        // `ScanInputBudget` is unscanned, so `.inputOversized` must be
        // treated at least as severely as a detected injection signal —
        // enforced HERE, in the gate, so a custom policy that omits
        // `Rule.oversizedInputRequiresConfirmation` cannot miss it (the
        // whole point of a mandatory floor; see ScanInputBudget). Merged
        // with the caller's floor strictest-wins; ties keep the caller's
        // floor so its reason survives.
        let oversizedFloor: Disposition? = canonicalization.contains(.inputOversized)
            ? .confirm(reason: PolicyRuleDefaults.oversizedInputReason)
            : nil
        let effectiveFloor: Disposition?
        switch (floor, oversizedFloor) {
        case (nil, nil): effectiveFloor = nil
        case (let f?, nil): effectiveFloor = f
        case (nil, let o?): effectiveFloor = o
        case (let f?, let o?): effectiveFloor = Disposition.strictest(f, o)
        }
        // Merge the effective floor strictest-wins: it can raise the policy's
        // decision, never lower it (see the `floor:` parameter doc). Ties keep
        // the policy's disposition — and its reason — so a floor never
        // rewrites why an equally-strict policy decision fired.
        let policyDisposition = policy.decide(ctx)
        let disposition = effectiveFloor.map { Disposition.strictest(policyDisposition, $0) }
            ?? policyDisposition

        // Fill in the attribution now that the policy has decided — for
        // non-allow dispositions only. An allow needs no attribution: an
        // `.allow` verdict can never win the strictest-wins fold and an
        // `.allow` floor can never exceed it, so an allow's attribution is
        // the constant `.defaultAllow` — a zero-information note. Gating on
        // the DISPOSITION (never on whether a sink is wired) keeps every
        // audit record's content a pure function of the decision: wiring
        // diagnostics can never change what the evidence says, and the
        // frictionless allow path stays free of the re-trace. On non-allow
        // paths the trace runs once; `Policy.decide` above remains the sole
        // authority — a trace that disagrees with it (an impure rule) yields
        // NO attribution rather than a guessed one, and the decision stands
        // unchanged.
        if disposition.severity > Disposition.allow.severity {
            let floorWon = effectiveFloor.map { $0.severity > policyDisposition.severity } ?? false
            if floorWon {
                // Which floor decided: the caller's, or the gate's mandatory
                // oversized-input floor. Ties in the floor merge keep the
                // caller's floor, so the caller's floor "won" exactly when it
                // alone exceeds the policy.
                let callerFloorWon = floor.map { $0.severity > policyDisposition.severity } ?? false
                decisionAttribution = callerFloorWon ? .callSiteFloor : .oversizedInputFloor
            } else {
                let traced = policy.explain(ctx)
                if traced.resolved == policyDisposition {
                    if let winner = traced.winningRule {
                        decisionAttribution = .rule(name: winner.name)
                        decisionRemediation = winner.remediation
                    } else {
                        decisionAttribution = .defaultAllow
                    }
                    // The per-rule trace ALREADY exists here (it is what the
                    // attribution above was read from), so emitting it costs
                    // no extra rule evaluation — the one condition under
                    // which a live trace event is acceptable. Rule names and
                    // verdict labels only; the decision itself was made by
                    // `Policy.decide` above and is unaffected by whether a
                    // sink is wired.
                    if let attribution = decisionAttribution {
                        diagnostics?.emit(.gateTrace(
                            intent: intent,
                            ruleTraces: traced.ruleTraces,
                            attribution: attribution
                        ))
                    }
                }
            }
        }

        // The DECISION-TIME snapshot: the dependency generations and bound
        // parameters are read here — before any human checkpoint opens — and
        // only the generation vector and the parameter digest travel forward
        // (the token never retains resolved parameter plaintext). Everything
        // below that lets the action proceed re-validates against this
        // capture. Generations are read BEFORE the parameters — version
        // before data, the classic optimistic-concurrency order, so a
        // mutation landing between the two reads advances a generation the
        // re-validation will catch. A dependency whose tracked state the
        // CALLER read before entering the gate carries its own earlier
        // pre-capture (`init(label:of:capturedAt:)`) and seals that value
        // instead — the earlier capture is the fail-closed direction.
        // Minting is per-arm so a policy `.deny` never invokes the
        // developer's binding closure at all.
        //
        // Two pieces of live state are deliberately NOT generation- or
        // digest-checked for stasis, because their legitimate mid-wait
        // changes are part of the design (a stasis check would be a
        // fail-closed-into-uselessness availability bug, not added safety):
        // - DEVICE LOCK changes legitimately during an `.authenticate`
        //   checkpoint (unlocking is the point), so it is re-checked
        //   DIRECTIONALLY instead, by re-evaluating the policy on fresh
        //   state just before the body (see `proceed`);
        // - the BUDGET LEDGER is legitimately consumed by concurrent
        //   decisions (parallel gate calls are a documented guarantee), so
        //   it is re-validated by INVARIANT instead — the wall-clock/spend
        //   limits are re-screened after the wait (`recheckBeforeExecution`)
        //   rather than demanding a frozen ledger.
        // Dependencies the CONSENT layer adds to this decision, populated in the
        // `.confirm` arm when a grant satisfies it: the grant's own validity
        // generation and the session's exposure generation. They join the
        // binding's dependencies in exactly one place (`allDependencies`), so
        // minting and both re-verification passes read one list and cannot
        // disagree about the vector's shape.
        var consentDependencies: [DecisionDependency] = []
        var allDependencies: [DecisionDependency] {
            (binding?.dependencies ?? []) + consentDependencies
        }

        func mint(confirmedSheet: String?) -> DecisionToken {
            let generations = allDependencies.map(CapturedGeneration.init(reading:))
            return DecisionToken(
                intent: intent,
                issuedAt: Date(),
                disposition: disposition.description,
                snapshotDigest: DecisionSnapshot.digest(
                    intent: intent,
                    capabilities: capabilities,
                    incomingTrust: incomingTrust,
                    parameters: binding?.readParameters() ?? [:]
                ),
                confirmedSheetDigest: confirmedSheet.map(DecisionSnapshot.sheetDigest),
                dependencyGenerations: generations
            )
        }

        // Pre-execution fail-closed exit: audit first, then hand back the
        // error for the caller to throw. The audit outcome is DISTINCT per
        // failure class so forensics can tell them apart: a generation
        // advance records `.staleDecision` (decision-relevant state mutated
        // during the wait — the world the decision was made in no longer
        // exists) with a `stale-decision:` note; every other divergence
        // (bound values, approved sheet, fresh policy, consumed token)
        // records `.invalidatedBeforeExecution` with a `toctou:` note. Both
        // throw the same fail-closed error — the split is evidence, never a
        // softer disposition.
        nonisolated(nonsending)
        /// - Parameter supersedingAdmission: set when this refusal happens
        ///   AFTER the admission entry was written, carrying the note that
        ///   overrides it. `nil` for the pass-1 refusal, which precedes
        ///   admission and has nothing to supersede.
        func invalidated(
            _ failure: RevalidationFailure,
            token: DecisionToken,
            supersedingAdmission: String? = nil
        ) async -> TainlockError {
            let (outcome, noteKey): (AuditEntry.Outcome, String) = switch failure {
            case .stale: (.staleDecision, "stale-decision")
            case .mutated: (.invalidatedBeforeExecution, "toctou")
            }
            await record(
                outcome,
                disposition: disposition.description,
                noting: [
                    "\(noteKey): \(failure.why)",
                    "decision-token: \(DecisionSnapshot.provenancePrefix(token.snapshotDigest))",
                    "decision: \(token.decisionID)",
                ] + (supersedingAdmission.map { [$0] } ?? [])
            )
            return .decisionInvalidated(reason: failure.why)
        }

        // Fail-closed exit for a checkpoint the host cannot present: a
        // confirmation/authentication that cannot be shown is one that FAILED
        // — the gate denies without asking, never assumes consent. The
        // pending-action record is written FIRST so its id can ride in the
        // audit note; the denial stands whether or not the recorder is wired.
        nonisolated(nonsending)
        func refuseUnpresentableCheckpoint(
            _ unavailableReason: String, checkpointReason: String, resolvedSummary: String
        ) async -> TainlockError {
            // The pending record's id is minted UP FRONT so it can ride in the
            // audit note, but the RECORDER runs after the evidence write.
            //
            // The order used to be the other way round, and it contradicted the
            // rule this same file states for the diagnostics sink 170 lines
            // earlier — "emitted after the append so a sink can never delay or
            // influence the evidence write". `PendingActionRecording` is a
            // host-supplied `async` protocol with no timeout, and its contract
            // ("MUST NOT throw or block indefinitely") is a request, not an
            // enforcement: an extension-process store persisting into an
            // app-group container on a locked device can block. That left the
            // denial invisible to the evidence stream AND hung the caller. The
            // denial is a decision already made; a side channel must not
            // precede recording it.
            var pending: PendingActionRecord?
            var notes = ["checkpoint-unavailable: \(unavailableReason)"]
            if pendingActions != nil {
                let record = PendingActionRecord(
                    intentName: intent,
                    capabilities: capabilities,
                    incomingTrust: incomingTrust,
                    requiredDisposition: disposition.description,
                    checkpointReason: checkpointReason,
                    summary: resolvedSummary,
                    unavailableReason: unavailableReason,
                    provenance: provenance + nestingNotes)
                pending = record
                notes.append("pending-action: \(record.id.uuidString)")
            }
            // Outcome `.denied` with the policy's ACTUAL disposition (confirm/
            // authenticate), mirroring the audit-durability denial: an auditor
            // sees what the policy required and that the environment — not the
            // policy — turned it into a denial.
            await record(.denied, disposition: disposition.description, noting: notes)
            // A pending record is a UX affordance, never an approval token, so
            // its failure or slowness cannot change the verdict — which is
            // exactly why it belongs after the evidence write.
            if let pendingActions, let pending {
                await pendingActions.record(pending)
            }
            return .checkpointUnavailable(reason:
                "the policy requires '\(disposition.description)' but no checkpoint can be "
                    + "presented (\(unavailableReason)) — denied fail-closed")
        }

        // Once the policy permits proceeding: re-verify everything the
        // decision (and the human approval) was bound to, screen egress, and
        // only then run the body — all fail closed.
        nonisolated(nonsending)
        func proceed(
            recording outcome: AuditEntry.Outcome,
            token: DecisionToken,
            approvedSheet: CheckpointSheet?
        ) async throws -> Output {
            // Every record written past this point describes a decision whose
            // token exists — all of them carry its fingerprint, so refusals
            // after admission correlate to the decision exactly like the
            // admission entry itself does.
            let tokenNote = "decision-token: \(DecisionSnapshot.provenancePrefix(token.snapshotDigest))"
            // The decision's own identity, distinct from the state digest above.
            // Every entry this decision writes carries it, which is what lets a
            // reader group them — and, critically, lets a post-admission refusal
            // be tied to the admission entry it supersedes. Without it two
            // concurrent decisions on one intent were indistinguishable, so
            // "this admission was superseded" was not a statement the chain
            // could support.
            let decisionNote = "decision: \(token.decisionID)"
            // What a post-admission refusal must say. The admission entry is
            // already in the chain and an append-only chain cannot take it back,
            // so the refusal has to carry the correction: same decision id, and
            // an explicit statement of which admission outcome it overrides.
            // `DecisionTimeline` reads this and reports the effective outcome,
            // so a refused action is not counted as executed.
            let supersedes = "supersedes-admission: \(outcome.rawValue) — the gate admitted, "
                + "then refused before the body ran; the admission entry above did NOT execute"
            // Re-screen the session-wide budget limits: the confirmation/auth
            // wait is unbounded user time, and admission must not become a
            // ticket that outlives the session's wall clock or spend headroom.
            if let budget,
               case .deny(let reason) = await budget.tracker.recheckBeforeExecution() {
                // Record the policy's ACTUAL disposition, not "deny": this branch
                // fires after admission (the policy said confirm/authenticate/allow
                // and any human checkpoint already passed), so hardcoding "deny"
                // would tell an auditor the budget refused at admission and no
                // approval occurred — both false. The egress path below records
                // `disposition.description` for the same reason.
                await record(.deniedByBudget, disposition: disposition.description,
                             noting: [tokenNote, decisionNote])
                throw TainlockError.budgetExhausted(reason: reason)
            }
            // The fully SYNCHRONOUS re-verification: returns why the decision
            // no longer holds, or nil. It runs TWICE — once before the
            // admission is recorded (so a refusal audits without a misleading
            // admission entry), and once after, because the audit append is
            // an `await` and a suspension point is exactly where in-process
            // state can be scheduled to mutate. The second pass leaves NO
            // suspension point between the last check and the body.
            func revalidate() -> RevalidationFailure? {
                // 0. OPTIMISTIC-CONCURRENCY check, first because it is the
                //    broadest: every registered dependency's generation must
                //    equal the value captured at decision time. An advance
                //    means decision-relevant state mutated during the wait —
                //    including a mutation that restored the original value,
                //    which the digest checks below can never see. A counter
                //    already saturated at capture can no longer witness
                //    mutations, so it is treated as stale outright (the
                //    "saturation fails closed" rule).
                do {
                    // The binding's dependencies plus any the consent layer
                    // added — one list, so the vector minted and the vector
                    // re-validated are the same by construction.
                    for (index, dependency) in allDependencies.enumerated() {
                        // Same array, same order, by construction; a shape
                        // divergence would mean the token was not minted over
                        // this binding — the security path spells the
                        // fail-closed fallback anyway.
                        guard index < token.dependencyGenerations.count,
                              token.dependencyGenerations[index].label == dependency.label else {
                            return .stale("dependency generation vector shape diverged "
                                + "between decision and execution")
                        }
                        let captured = token.dependencyGenerations[index]
                        guard captured.generation < .max else {
                            return .stale("generation counter '\(dependency.label)' was "
                                + "saturated at decision time — mutations can no longer "
                                + "be observed")
                        }
                        let live = dependency.readGeneration()
                        guard live == captured.generation else {
                            return .stale("decision-relevant state '\(dependency.label)' "
                                + "mutated during the wait (generation "
                                + "\(captured.generation) → \(live))")
                        }
                    }
                }
                // 1. The bound parameters must be byte-identical to what the
                //    decision was computed over.
                if let binding {
                    let live = DecisionSnapshot.digest(
                        intent: intent,
                        capabilities: capabilities,
                        incomingTrust: incomingTrust,
                        parameters: binding.readParameters()
                    )
                    guard live == token.snapshotDigest else {
                        return .mutated("bound parameters changed between decision and execution "
                            + "(decided over \(DecisionSnapshot.provenancePrefix(token.snapshotDigest)), "
                            + "found \(DecisionSnapshot.provenancePrefix(live)))")
                    }
                }
                // 2. The value the human approved must be the value that
                //    executes: rebuild the sheet exactly as the checkpoint
                //    composed it and compare against the digest bound at
                //    approval time.
                if let approvedSheet {
                    let rebuilt = approvedSheet.rendered(summary: summary())
                    guard DecisionSnapshot.sheetDigest(rebuilt) == token.confirmedSheetDigest else {
                        return .mutated("the resolved summary no longer matches what the user approved")
                    }
                }
                // 3. The policy must still agree, on FRESH device state. This
                //    is the directional device-lock re-check (and it also
                //    re-runs any custom rule that reads live state): a fresh
                //    decision at or below the satisfied severity proceeds —
                //    the unlock that authentication itself performs must not
                //    invalidate the very flow that required it — while
                //    anything stricter fails closed rather than re-prompting
                //    (a second prompt would reopen the window this check
                //    exists to close).
                let freshContext = PolicyContext(
                    capabilities: capabilities,
                    incomingTrust: incomingTrust,
                    intentName: intent,
                    isDeviceLocked: host.isDeviceLocked,
                    canonicalizationSignals: canonicalization,
                    injectionSignals: injectionSignals,
                    // The decision-time reading, NOT a re-read: this pass is
                    // deliberately synchronous (no suspension before the
                    // body) and the store is an actor. See the capture above
                    // for why that window is acceptable.
                    auditDurability: auditDurability
                )
                let freshPolicy = policy.decide(freshContext)
                let fresh = effectiveFloor.map { Disposition.strictest(freshPolicy, $0) } ?? freshPolicy
                guard fresh.severity <= disposition.severity else {
                    return .mutated("policy re-evaluation on fresh state escalated from "
                        + "'\(disposition.description)' to '\(fresh.description)' during the wait")
                }
                return nil
            }

            if let failure = revalidate() {
                throw await invalidated(failure, token: token)
            }
            // Egress inputs (payload, destination) are frozen at the call and
            // the inspector is deterministic, so once is enough — re-running
            // it could not change the answer. A body that re-renders its
            // outbound content from mutated state is covered only by the
            // binding, not by this screen (see `EgressCheck`).
            if let egress,
               !egress.inspector.isEgressAllowed(
                   destination: egress.destination, sink: egress.sink, payload: egress.payload) {
                // Ask the inspector WHY — kinds/severities only, by the
                // protocol's redaction contract — so the refusal is legible
                // without the evidence trail carrying the flagged content.
                let labels = egress.inspector.blockedEgressFindingLabels(
                    destination: egress.destination, sink: egress.sink, payload: egress.payload)
                var notes = [tokenNote, decisionNote]
                if !labels.isEmpty {
                    notes.append("egress-findings: \(labels.joined(separator: ", "))")
                }
                await record(.blockedByEgress, disposition: disposition.description, noting: notes)
                throw TainlockError.egressBlocked
            }
            let durability = await record(
                outcome,
                disposition: disposition.description,
                noting: [tokenNote, decisionNote]
            )
            // An admitted lethal-trifecta action whose admission record could
            // not be durably committed does NOT run: evidence outranks
            // availability above the trifecta line (see
            // `TainlockError.auditUnavailable` for the full trade-off). The
            // denial entry below is best-effort by construction — the store
            // just failed — but the in-memory record and sink stream still
            // carry it, and the thrown error tells the caller exactly why.
            // The disposition recorded is the policy's ACTUAL one (confirm/
            // authenticate) — the outcome `.denied` plus the note say the
            // ENVIRONMENT refused, not the policy, mirroring the checkpoint-
            // unavailable and post-admission denial entries.
            if capabilities.isLethalTrifecta, case .failed(let reason) = durability {
                await record(.denied, disposition: disposition.description, noting: [
                    "audit-durability: admission record could not be durably committed "
                        + "(\(reason)) — lethal-trifecta action denied fail-closed",
                    tokenNote, decisionNote, supersedes,
                ])
                throw TainlockError.auditUnavailable(reason: reason)
            }
            // SECOND budget re-screen, and the reason it exists here rather
            // than inside `revalidate()`. The file header and `guardAction`'s
            // docstring both say the budget is re-verified in BOTH passes; it
            // was not — the re-screen above ran once, and the admission append
            // is an unbounded `await` after it (a durable commit does
            // `F_FULLFSYNC` plus a directory fsync, and can run a whole
            // degradation-ladder episode). A session whose wall clock expired,
            // or whose spend cap was reached by a concurrent decision, during
            // that append would still have dispatched the body.
            //
            // It cannot move into `revalidate()`: that function is deliberately
            // and entirely synchronous so no suspension point separates the
            // final check from the use, and the tracker is an actor. So the
            // await happens HERE, and the synchronous pass-2 revalidation plus
            // the single-use claim still run after it with nothing in between —
            // the invariant is unchanged, and the claim is now true.
            if let budget,
               case .deny(let reason) = await budget.tracker.recheckBeforeExecution() {
                await record(.deniedByBudget, disposition: disposition.description,
                             noting: [tokenNote, decisionNote, supersedes])
                throw TainlockError.budgetExhausted(reason: reason)
            }
            // The audit append above suspended; re-verify so that nothing —
            // not even the gate's own bookkeeping — sits between the final
            // check and the use. Both passes are pure reads, so a pass-2
            // failure means state mutated DURING the append: the admission
            // entry already written is then superseded by the invalidation
            // entry, and the body still never runs.
            if let failure = revalidate() {
                throw await invalidated(failure.afterAdmission, token: token,
                                        supersedingAdmission: supersedes)
            }
            // One decision, one execution: consuming the single-use claim is
            // the last check, synchronous — unreachable-by-construction
            // through the public API (each call mints a fresh token and
            // reaches here once), kept as defense-in-depth against any future
            // path that hands a token to `proceed` twice.
            guard token.consumeForExecution() else {
                throw await invalidated(
                    .mutated("decision token already consumed — one approval cannot "
                        + "authorize a second execution"),
                    token: token,
                    supersedingAdmission: supersedes
                )
            }
            return try await body(token)
        }

        // Bind this decision's task-local around everything from admission to
        // the body, so any guarded action the body triggers links back here
        // and inherits this decision's effective trust. Wrapping `proceed`
        // (not just `body`) keeps the final re-verification → body window
        // exactly as tight as before — no interposed call sits between the
        // last check and the use; the gate itself reads the task-local only
        // at entry, so scoping its own bookkeeping inside is harmless.
        // Linkage follows the task tree: `Task {}` children inherit it,
        // `Task.detached` deliberately starts a new top level.
        nonisolated(nonsending)
        func inNestingScope<T>(
            _ token: DecisionToken,
            // `nonisolated(nonsending)` is load-bearing for OVERLOAD
            // RESOLUTION, not decoration: `TaskLocal.withValue` ships two
            // overloads, and only a nonsending operation selects the
            // non-deprecated one. It also states the truth — the body runs in
            // the caller's isolation, which is what `guardAction` promises.
            _ operation: nonisolated(nonsending) () async throws -> T
        ) async throws -> T {
            // `isolation:`-less overload ON PURPOSE. The isolation-taking
            // overload is deprecated from the Swift 6.4 toolchain in favour of
            // this one, whose `nonisolated(nonsending)` semantics are exactly
            // what this function already declares — the operation runs in the
            // CALLER'S isolation, which is the property the whole gate is
            // built on (see `guardAction`'s own `nonisolated(nonsending)` and
            // DecisionToken.swift). Same behaviour, no deprecation: the older
            // toolchain resolves this spelling too.
            try await GateNesting.$parent.withValue(
                ParentDecision(
                    intent: intent,
                    tokenFingerprint: DecisionSnapshot.provenancePrefix(token.snapshotDigest),
                    decisionID: token.decisionID,
                    incomingTrust: incomingTrust,
                    depth: depth),
                operation: operation,
                file: #fileID, line: #line)
        }

        switch disposition {
        case .deny(let reason):
            await record(.denied, disposition: disposition.description)
            // The thrown reason is the rule's own text plus a structured
            // WHY (attribution, capability/trust/signal labels) and the
            // deciding rule's remediation — developer-facing metadata only,
            // never input content. Line 1 is always the verbatim rule reason.
            throw TainlockError.denied(reason: Tainlock.enrichedDenialReason(
                reason: reason,
                attribution: decisionAttribution,
                remediation: decisionRemediation,
                capabilities: capabilities,
                trust: incomingTrust,
                signalLabels: signalLabels
            ))

        case .authenticate(let reason):
            // The summary rides with the reason: strictest-wins ranks
            // authenticate ABOVE confirm, so when both fire, authentication is
            // the only human checkpoint left — if it showed nothing but the
            // rule's static reason, the resolved action (and any ⚠ high-risk
            // annotation on it) would never be reviewed by anyone. Passing it
            // here makes the review POSSIBLE; whether and how much the host's
            // auth UI actually renders is outside Tainlock's control (the
            // stock LocalAuthentication path does not show the reason on
            // Face ID / Optic ID prompts — see `DeviceOwnerAuthenticator`).
            //
            // Availability first: a context that cannot present the prompt is
            // denied before the host is even asked (see
            // `refuseUnpresentableCheckpoint`). Read fresh per decision — a
            // backgrounded app can report unavailable now and available later.
            if case .unavailable(let why) = host.checkpointAvailability {
                throw await refuseUnpresentableCheckpoint(
                    why, checkpointReason: reason, resolvedSummary: summary())
            }
            let checkpoint = CheckpointSheet.authenticate(reason: reason)
            let sheet = checkpoint.rendered(summary: summary())
            let token = mint(confirmedSheet: sheet)
            // Counted for the anti-fatigue window exactly like a confirmation.
            // An authentication prompt costs the user MORE attention than a
            // confirm, not less, so leaving it out would let an adversary drive
            // fatigue through the more expensive checkpoint while the flood
            // detector watched the cheaper one.
            consent?.registry.recordCheckpointPresented()
            guard await host.authenticate(reason: sheet) else {
                await record(.failed, disposition: disposition.description)
                throw TainlockError.authenticationFailed
            }
            return try await inNestingScope(token) {
                try await proceed(recording: .authenticated, token: token, approvedSheet: checkpoint)
            }

        case .confirm(let reason):
            // RISK-PROPORTIONAL CONSENT (see Consent/ConsentModel.swift).
            //
            // The tier is derived HERE, before anything else in this arm, and
            // the registry is consulted ONLY on the low path. That ordering is
            // the enforcement: a high-tier action never reaches a grant lookup,
            // so "a lethal-trifecta / irreversible / financial action is never
            // grant-satisfied" is a structural property of the control flow
            // rather than a check that could be inverted by a later edit.
            //
            // Nothing here can weaken the decision. This arm has already been
            // reached, which means the policy (merged with any floor) said
            // `.confirm`; the only question consent answers is whether THIS
            // confirm is satisfied by standing consent the user already gave,
            // or by a fresh prompt. A `.deny` never arrives here at all.
            // Did a per-call FLOOR have a hand in this confirmation? Computed
            // here because consent must know: a floor-demanded confirm is NEVER
            // grant-coverable.
            //
            // The reason is the sheet. A floor is how a deterministic
            // per-invocation finding — a drifted tool-definition pin, an
            // adapter's integrity floor — reaches the gate, and this file's
            // `.confirm` arm renders it with a `⚠︎ <reason>` prefix precisely
            // so "the human must see WHY an otherwise-routine action suddenly
            // asks for approval". Satisfying that confirmation from standing
            // consent would show the human nothing at all: the drift warning
            // that the floor exists to surface would be silently consumed by a
            // grant the user gave for the routine case. The floor's whole
            // purpose is that THIS invocation is not routine.
            let floorRaisedThisConfirm =
                effectiveFloor != nil && policyDisposition.severity < disposition.severity
            // Consent must ask the BROADER question, and the difference is a
            // real hole rather than a nicety. `Disposition.strictest` resolves
            // TIES to the policy (see its docstring), so a `.confirm` floor
            // landing on a policy that already said `.confirm` never raises the
            // severity — `floorRaisedThisConfirm` is false, and the drift
            // warning would have been grant-coverable even though a
            // per-invocation finding is exactly what produced the floor. What
            // matters to consent is not whether the floor CHANGED the verdict
            // but whether it DEMANDS this confirmation on its own; a floor at or
            // above the confirmation's severity does.
            let floorDemandsThisConfirm =
                (effectiveFloor?.severity ?? Disposition.allow.severity) >= disposition.severity

            if let consent {
                let tier = ConsentTier.derive(
                    capabilities: capabilities,
                    incomingTrust: incomingTrust,
                    canonicalization: canonicalization,
                    injectionSignals: injectionSignals,
                    floodDetected: consent.registry.isFloodDetected,
                    configuration: consent.registry.configuration)
                consentNotes.append("consent-tier: \(tier.rawValue)")

                if floorDemandsThisConfirm {
                    consentNotes.append("consent-coverage-refused: a call-site floor demands "
                        + "this confirmation, and its reason is shown only on a real sheet")
                } else if tier == .low {
                    // Version before data: capture the session's exposure
                    // generation BEFORE reading the exposure it versions, so a
                    // raise landing during our own read advances the counter
                    // and the pre-execution re-validation refuses.
                    let sessionGeneration = consent.session?.exposureGeneration.current
                    let sessionExposure = await consent.session?.exposure
                    // The worst of what the gate computed and what the session
                    // has seen — never the narrower of the two.
                    let effectiveTrust = max(incomingTrust, sessionExposure ?? .trusted)

                    switch consent.registry.coverage(
                        intentName: intent,
                        capabilities: capabilities,
                        effectiveTrust: effectiveTrust
                    ) {
                    case .covered(let grant, let capturedGeneration):
                        // Bind BOTH the grant's validity generation and the
                        // session's exposure generation into the token. A
                        // revocation, a ceiling breach, or a taint raise during
                        // the admission audit append then fails the action
                        // closed through the gate's existing `.staleDecision`
                        // path — the consent layer adds no new refusal
                        // machinery, it feeds the machinery that already
                        // policed this window.
                        consentDependencies.append(DecisionDependency(
                            label: "consent-grant",
                            of: grant.generation,
                            capturedAt: capturedGeneration))
                        if let session = consent.session, let sessionGeneration {
                            consentDependencies.append(DecisionDependency(
                                label: "consent-session-exposure",
                                of: session.exposureGeneration,
                                capturedAt: sessionGeneration))
                        }
                        consentNotes.append("consent-grant: \(grant.id) satisfied this "
                            + "confirmation (\(grant.remainingUses) use(s) left)")
                        consentNotes.append("displayed-scope: "
                            + consentDigestPrefix(grant.storedDisplayedScopeDigest))
                        // No sheet was shown, so none is bound: the approved
                        // sheet the token would otherwise carry belongs to the
                        // ACTION's summary, and there is no action summary the
                        // user approved here. What the user DID approve — the
                        // grant's scope — was verified against its bound digest
                        // inside `coverage` above, which is where that check
                        // belongs.
                        let token = mint(confirmedSheet: nil)
                        return try await inNestingScope(token) {
                            try await proceed(
                                recording: .confirmedByGrant, token: token, approvedSheet: nil)
                        }
                    case .notCovered(let why):
                        // Falling through to a fresh prompt is the FULL
                        // control: nothing was consumed, nothing was softened.
                        consentNotes.append("consent-coverage-refused: \(why)")
                    }
                }
            }

            // When the per-call FLOOR raised this confirmation (the policy
            // alone would have allowed), the sheet must say why it appeared:
            // a drifted tool pin rendered as a perfectly routine confirmation
            // would train the user to approve the exact case the floor exists
            // to surface. A policy-raised confirm keeps the plain resolved
            // summary — its reason is the rule's own static text, and the
            // summary is the review. Floor reasons are composed by trusted
            // code (adapters/registries), never model-influenced text.
            //
            // Same availability-first rule as the `.authenticate` arm: no
            // sheet can be shown ⇒ deny without asking, never assume consent.
            if case .unavailable(let why) = host.checkpointAvailability {
                throw await refuseUnpresentableCheckpoint(
                    why, checkpointReason: reason, resolvedSummary: summary())
            }
            let checkpoint = CheckpointSheet.confirm(
                reason: reason, floorRaised: floorRaisedThisConfirm)
            let sheet = checkpoint.rendered(summary: summary())
            let token = mint(confirmedSheet: sheet)
            // One presentation, counted for the anti-fatigue window. Recorded
            // when the sheet is about to be SHOWN — not when the user answers —
            // because the fatigue this measures is caused by being asked, and a
            // flood of prompts the user abandons is still a flood.
            consent?.registry.recordCheckpointPresented()
            guard await host.requestConfirmation(summary: sheet) else {
                await record(.blockedByUser, disposition: disposition.description)
                throw TainlockError.userDeclined
            }
            return try await inNestingScope(token) {
                try await proceed(recording: .confirmed, token: token, approvedSheet: checkpoint)
            }

        case .allow:
            // No sheet to re-verify (nothing was shown), but the snapshot and
            // fresh-policy checks in `proceed` still run.
            let token = mint(confirmedSheet: nil)
            return try await inNestingScope(token) {
                try await proceed(recording: .allowed, token: token, approvedSheet: nil)
            }
        }
    }

    /// Compose the developer-facing reason for a policy/floor denial: the
    /// verbatim rule reason first (line 1 is ALWAYS what the rule said), then
    /// a structured `decided-by` line naming the attribution and the
    /// capability/trust/signal labels the decision was computed over, then
    /// the deciding rule's remediation when it declares one.
    ///
    /// Pure and deterministic; every ingredient is metadata (names and
    /// labels) — input payloads cannot appear here by construction.
    static func enrichedDenialReason(
        reason: String,
        attribution: DecisionAttribution?,
        remediation: String?,
        capabilities: Capability,
        trust: TrustLevel,
        signalLabels: [String]
    ) -> String {
        let capNames = capabilities.componentNames
        let caps = capNames.isEmpty ? "none" : capNames.joined(separator: "+")
        let signals = signalLabels.isEmpty ? "none" : signalLabels.joined(separator: ", ")
        var lines = [reason]
        lines.append("decided-by: \(attribution?.label ?? "policy (unattributed)") | "
            + "capabilities: \(caps) | trust: \(trust) | signals: \(signals)")
        if let remediation {
            lines.append("remediation: \(remediation)")
        }
        return lines.joined(separator: "\n")
    }

    /// The token-free convenience overload: identical gate, body takes no
    /// receipt. See ``guardAction(intent:capabilities:inputs:provenance:canonicalization:injectionSignals:floor:binding:budget:egress:consent:summary:perform:)-(_,_,_,_,_,_,_,_,_,_,_,_,(DecisionToken)->Output)``.
    @discardableResult
    nonisolated(nonsending)
    public func guardAction<Output: Sendable>(
        intent: String,
        capabilities: Capability,
        inputs: [TrustLevel],
        provenance: [String] = [],
        canonicalization: Set<CanonicalizationSignal> = [],
        injectionSignals: Set<InjectionSignal> = [],
        floor: Disposition? = nil,
        binding: DecisionBinding? = nil,
        budget: BudgetCheck? = nil,
        egress: EgressCheck? = nil,
        consent: ConsentCheck? = nil,
        summary: @autoclosure () -> String,
        perform body: () async throws -> Output
    ) async throws -> Output {
        try await guardAction(
            intent: intent,
            capabilities: capabilities,
            inputs: inputs,
            provenance: provenance,
            canonicalization: canonicalization,
            injectionSignals: injectionSignals,
            floor: floor,
            binding: binding,
            budget: budget,
            egress: egress,
            consent: consent,
            summary: summary()
        ) { _ in try await body() }
    }
}

/// Why the pre-execution re-verification refused: `.stale` — a registered
/// ``DecisionDependency``'s generation advanced during the wait (audit
/// outcome `.staleDecision`); `.mutated` — a bound value, the approved
/// sheet, the fresh-policy re-check, or the single-use claim diverged (audit
/// outcome `.invalidatedBeforeExecution`). The split is evidence only: both
/// classes fail closed with the same `TainlockError.decisionInvalidated`,
/// and neither is ever silently retried.
private enum RevalidationFailure {
    case stale(String)
    case mutated(String)

    var why: String {
        switch self {
        case .stale(let why), .mutated(let why): return why
        }
    }

    /// The same failure re-labelled for the second re-verification pass,
    /// which runs after the admission entry was already written (the audit
    /// append is a suspension point — exactly where in-process state can be
    /// scheduled to mutate).
    var afterAdmission: RevalidationFailure {
        switch self {
        case .stale(let why): return .stale("after admission was recorded: \(why)")
        case .mutated(let why): return .mutated("after admission was recorded: \(why)")
        }
    }
}

/// How the human checkpoint composed the sheet it showed, so `proceed` can
/// rebuild the exact same text for the pre-execution comparison. Carries the
/// reason (immutable once the disposition is decided); the live part —
/// `summary()` — is re-evaluated at rebuild time, which is the point.
private enum CheckpointSheet {
    case authenticate(reason: String)
    case confirm(reason: String, floorRaised: Bool)

    /// The ONE composition rule, used both to mint the sheet the human sees
    /// and to rebuild it for the pre-execution digest comparison. A single
    /// implementation on purpose: if mint and rebuild ever drifted apart,
    /// every confirm/authenticate flow would fail closed — safe, but a 100%
    /// availability bug.
    func rendered(summary: String) -> String {
        switch self {
        case .authenticate(let reason):
            return "\(reason)\n\(summary)"
        case .confirm(let reason, floorRaised: true):
            // A floor-raised confirmation flags WHY an otherwise-routine
            // action suddenly asks for approval (see the `.confirm` arm).
            return "⚠︎ \(reason)\n\(summary)"
        case .confirm(_, floorRaised: false):
            return summary
        }
    }
}
