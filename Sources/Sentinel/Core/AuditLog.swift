// SPDX-License-Identifier: Apache-2.0
//
//  AuditLog.swift
//  Sentinel
//
//  An append-only record of every gate decision. Critical for two reasons:
//  (1) it gives developers a forensic trail when something goes wrong, and
//  (2) it is the evidence surface a security reviewer (or an acquirer's
//  diligence team) inspects to verify the guarantees actually held.
//
//  Kept deliberately small and dependency-free so it can be part of the
//  trusted computing base.
//

import Foundation

/// One immutable record of a single gate decision.
///
/// This is the canonical evidence unit: `SecureAuditLog` wraps it in a hash
/// chain, `AnomalyDetector` correlates a stream of them, and `exportJSON`
/// serializes them for diligence. It is `Codable` so it round-trips losslessly.
public struct AuditEntry: Sendable, Codable, Equatable {
    /// When the decision was made — wall clock, for human-readable forensics.
    /// Display metadata only: security-relevant interval logic never runs on
    /// it (`AnomalyDetector` measures its windows on a monotonic clock sampled
    /// at observation; `SecureAuditLog` orders its chain by sequence and hash
    /// linkage), so stepping the device clock cannot erase a detection window
    /// or reorder evidence — it only makes displayed timestamps look skewed.
    public let timestamp: Date
    /// The guarded intent's name (for grouping and loop detection).
    public let intentName: String
    /// `Capability.rawValue` of the action's declared capabilities.
    public let capabilities: Int
    /// The worst (highest) trust level among the action's inputs.
    public let incomingTrust: TrustLevel
    /// Human-readable disposition label (e.g. `"deny"`); see ``Outcome`` for the
    /// machine-stable enforcement result.
    public let disposition: String
    /// The signals observed for this action's inputs, if any: the Unicode
    /// canonicalization signals plus the structural injection signals the caller
    /// threaded into the gate via `guardAction(injectionSignals:)`. The
    /// escalating subset (see `InjectionSignal.escalating`) can raise the
    /// disposition and is recorded here so the deciding evidence is not lost;
    /// the rest ride along as observed context. Presence-based `Redactor` scan
    /// hits the caller does NOT forward stay on `RedactionResult` and do not
    /// appear here.
    public let injectionSignals: [String]
    /// The provenance chain of the inputs that drove the decision.
    public let provenance: [String]
    /// What actually happened after the gate decided.
    public let outcome: Outcome

    public init(
        timestamp: Date,
        intentName: String,
        capabilities: Int,
        incomingTrust: TrustLevel,
        disposition: String,
        injectionSignals: [String],
        provenance: [String],
        outcome: Outcome
    ) {
        self.timestamp = timestamp
        self.intentName = intentName
        self.capabilities = capabilities
        self.incomingTrust = incomingTrust
        self.disposition = disposition
        self.injectionSignals = injectionSignals
        self.provenance = provenance
        self.outcome = outcome
    }

    /// The machine-stable enforcement result of a guarded action.
    ///
    /// The `.allowed` / `.confirmed` / `.authenticated` outcomes attest that
    /// the gate ADMITTED the action. They are written just before the final
    /// pre-execution checks, so that a crash or throw inside the body cannot
    /// lose the gate decision — which necessarily means they precede the last
    /// three things that can still refuse it.
    ///
    /// **They do not, on their own, mean the body ran.** Three paths write an
    /// admission entry and then refuse: a lethal-trifecta action whose
    /// admission record could not be durably committed, a pass-2 revalidation
    /// failure (state mutated during the audit append), and an
    /// already-consumed token. In each case a LATER entry carries the same
    /// `decision:` id and an explicit `supersedes-admission:` note, and the
    /// body never ran.
    ///
    /// An append-only chain cannot retract a record, so the correction arrives
    /// afterwards by construction; reading an admission in isolation therefore
    /// over-reports execution. Consumers must resolve supersession —
    /// `SentinelExport.DecisionTimeline` does it for you and exposes
    /// ``DecisionTimeline/Event/didExecute`` and `effectiveOutcome`; its
    /// summary counts the effective outcome. This was previously documented as
    /// "the body was DISPATCHED", which was wrong on those three paths, and the
    /// replay layer counted a refused trifecta action as executed AND left it
    /// out of `refusedLethalTrifecta`.
    ///
    /// Even resolved, these attest admission, not that the body SUCCEEDED: a
    /// body that throws leaves the record at its admission outcome and writes
    /// no failure entry. Wrap the body yourself if you need that.
    public enum Outcome: String, Sendable, Codable {
        /// The gate admitted with no friction (policy returned `.allow`).
        /// Admission, not execution — see the enum's note.
        case allowed
        /// The user confirmed and the gate admitted. Admission, not execution.
        case confirmed
        /// Device authentication succeeded and the gate admitted. Admission, not
        /// execution.
        case authenticated
        /// A LOW-tier `.confirm` was satisfied by an existing, valid
        /// ``ConsentGrant`` instead of a fresh prompt, and the gate admitted.
        /// Admission, not execution — the same note as the enum's.
        ///
        /// The entry always carries `consent-tier: low` and the satisfying
        /// grant's id in its provenance. It can NEVER carry `consent-tier:
        /// high`: the gate derives the tier before it consults the registry and
        /// does not look for a grant on the high path, so the pairing is
        /// unreachable rather than merely unlikely. That is what lets an
        /// auditor prove "no high-risk action was ever auto-approved" by
        /// querying this outcome against the tier note.
        case confirmedByGrant = "confirmed-by-grant"
        /// Refused before the body ran — by policy, or fail-closed when an
        /// admitted lethal-trifecta action's record could not be durably
        /// committed (the `audit-durability:` provenance note marks the
        /// latter).
        case denied
        /// The user declined the confirmation; the body did not run.
        case blockedByUser
        /// The egress inspector reported a critical finding; the body was blocked.
        case blockedByEgress
        /// A resource budget cap denied the action; the body never ran. Recorded
        /// both when a cap is breached at admission (before the policy is
        /// consulted) and when the session's wall-clock/spend expired during the
        /// confirmation/authentication wait (after the policy and any human
        /// checkpoint) — the entry's `disposition` distinguishes the two: `deny`
        /// for the admission case, the policy's own disposition for the latter.
        case deniedByBudget
        /// Device authentication was required and did not succeed; the body did
        /// not run.
        case failed
        /// The gate was satisfied but the pre-execution re-verification found
        /// that something the decision — or the human approval — was bound to
        /// changed during the wait: the bound resolved parameters, the exact
        /// approved summary, a policy input re-read on fresh device state, or
        /// an already-consumed decision token. Execution was refused and the
        /// body never ran (TOCTOU fail-closed — see `DecisionToken`); which
        /// check failed rides in the entry's `provenance` as a `toctou:` note.
        case invalidatedBeforeExecution
        /// The gate was satisfied but the pre-execution re-verification found
        /// that a registered generation dependency (`DecisionDependency`)
        /// advanced during the wait: decision-relevant state — a pin
        /// registry, a session-taint ratchet — mutated between decision and
        /// execution, even if every re-read VALUE looks unchanged (a
        /// mutate-and-restore is invisible to the digest checks but not to a
        /// generation). Execution was refused fail-closed and the body never
        /// ran; the advancing dependency's label rides in the entry's
        /// `provenance` as a `stale-decision:` note. Distinct from
        /// `.invalidatedBeforeExecution` deliberately, so an auditor can
        /// separate "the bound values changed" from "the world the decision
        /// was made in moved underneath it".
        case staleDecision
        /// Synthetic, library-authored record delivered INTO A SINK stream when
        /// undelivered entries were shed under backlog (see
        /// ``AuditLog/setSink(_:)``). Not a gate decision and never stored in
        /// the log's own ring buffer: it exists so evidence LOSS is visible
        /// in-band — a downstream evidence store (e.g. `SecureAuditLog`) hash-
        /// chains the gap instead of silently presenting a seamless, incomplete
        /// stream. The shed count rides in the entry's `provenance`.
        case sinkOverflow
        /// Synthetic, library-authored record of a security-relevant RUNTIME
        /// TRANSITION rather than a gate decision — e.g. the audit signing key
        /// was invalidated and head signing failed over to the software
        /// backend (`SentinelDetect.FailoverSigner`). Nothing ran and nothing
        /// was refused; the entry exists so the transition is visible in the
        /// same evidence stream an auditor already reads. The specifics ride
        /// in the entry's `provenance`.
        case securityEvent
    }
}

/// A store that commits an ``AuditEntry`` to durable storage before returning.
///
/// This is the seam through which a gate decision becomes DURABLE before it is
/// final: `Sentinel.guardAction` records through ``AuditLog/appendDurably(_:)``,
/// which awaits `commit(_:)` INLINE on the gating path — unlike the async sink,
/// which delivers in the background and can lose its queue to a crash.
/// `SentinelDetect.SecureAuditLog` conforms when constructed with on-disk
/// persistence.
///
/// **Contract:** return only after the entry is committed to stable storage
/// (written AND synced through to media); throw whenever that cannot be
/// guaranteed. A conformer that cannot promise durability MUST throw rather
/// than pretend — the gate treats a thrown commit as "this decision is
/// unloggable" and fails closed on lethal-trifecta actions. Do not swallow
/// errors to keep actions flowing; that silently converts an evidence
/// guarantee into a best-effort one. A conformer MAY degrade gracefully
/// before throwing — commit to a bounded fallback medium that still
/// satisfies "stable storage", mark the entry accordingly, and surface the
/// downgrade — so that the throw (and the trifecta denial it triggers) is
/// the last rung, not the first. `SentinelDetect.SecureAuditLog` does
/// exactly that with its pre-allocated emergency reserve; what a conformer
/// must NEVER do is return after an in-memory-only "commit".
public protocol DurableAuditing: Sendable {
    /// Commit `entry` to durable storage, returning only once it would survive
    /// a crash or power loss. Throws if durability cannot be guaranteed.
    func commit(_ entry: AuditEntry) async throws

    /// Whether commits are currently landing on a DEGRADED medium — a bounded
    /// fallback that still satisfies "stable storage" but not the primary
    /// store's guarantees (e.g. `SecureAuditLog`'s emergency reserve during a
    /// degradation episode). Defaults to `false`: a conformer with no
    /// degraded tier is simply never degraded. Read by the gate to populate
    /// `PolicyContext.auditDurability`, so `Rule.requiresDurableAudit(for:)`
    /// can deny chosen capabilities while degraded. Advisory state, not part
    /// of the commit contract: a `true` here never excuses a failed commit,
    /// and a `false` never substitutes for one.
    var isDurabilityDegraded: Bool { get async }
}

extension DurableAuditing {
    /// Default: not degraded. A store with no fallback tier either commits
    /// durably or throws; there is no in-between state to report.
    public var isDurabilityDegraded: Bool { false }
}

/// The audit-durability state the gate observed when it consulted the policy —
/// the coarse, decision-relevant projection of the durable store's health that
/// `Rule.requiresDurableAudit(for:)` keys on.
///
/// **Guarantees:** exactly one of three states, read at decision time from the
/// wired ``DurableAuditing`` store (``AuditLog/durabilityState()``).
/// **Does not guarantee:** stasis — durability can degrade between the policy
/// consultation and the admission commit. That window is closed for the class
/// that matters most by a different control: an admitted lethal-trifecta
/// action whose admission record cannot be durably committed is denied
/// fail-closed regardless of this state (see `SentinelError.auditUnavailable`).
/// For everything else the next decision observes the new state.
public enum AuditDurabilityState: String, Sendable, Equatable {
    /// No durable store is wired (`AuditLog.setDurableStore` was never
    /// called, or was cleared). Decisions are recorded in memory and to the
    /// async sink only. Deliberately DISTINCT from ``durable``:
    /// `Rule.requiresDurableAudit(for:)` treats it as failing the durability
    /// demand — demanding Tier-1 durability without wiring a durable store is
    /// a misconfiguration that must be loud, not silently satisfied
    /// (Principle 4).
    case notConfigured = "not-configured"
    /// A durable store is wired and committing on its primary path.
    case durable
    /// A durable store is wired but committing through a degraded fallback
    /// (e.g. the emergency reserve of `SecureAuditLog`'s degradation ladder).
    case degraded
}

/// Thread-safe append-only log. Backed by an in-memory ring buffer by default;
/// inject a persistent sink (file, OSLog, your backend, or the detective layer)
/// via ``setSink(_:)``, and a write-ahead durable store (awaited inline on the
/// gating path) via ``setDurableStore(_:)``.
///
/// **Guarantees:** appends are serialized through the actor and bounded to
/// `capacity` entries (oldest evicted first). **Does not guarantee:** durability
/// across process restarts — the ring buffer is in-memory, the sink delivers
/// asynchronously (its queue dies with the process), and only entries recorded
/// through ``appendDurably(_:)`` with a durable store wired via
/// ``setDurableStore(_:)`` survive a crash. Nor tamper-evidence — for that,
/// the store/sink should be a `SecureAuditLog`.
public actor AuditLog {
    /// Process-wide shared log. Convenient, but a single mutable buffer: in
    /// tests and multi-instance apps, construct a dedicated `AuditLog()` to keep
    /// decision streams isolated.
    public static let shared = AuditLog()

    private var entries: [AuditEntry] = []
    private let capacity: Int
    private var onAppend: (@Sendable (AuditEntry) async -> Void)?
    // Sink-delivery machinery: `append` pushes into `sinkBuffer` and a single
    // drain task feeds the sink one entry at a time, strictly in append order.
    // Awaiting the sink inline was wrong on two counts — the actor is
    // reentrant, so two concurrent `append`s could complete their sink calls
    // out of order (scrambling a downstream hash chain or `AnomalyDetector`
    // window), and a hung sink stalled every appending caller (some sit on the
    // action-gating path). The buffer is CAPPED: under a stalled sink the
    // OLDEST undelivered entries are shed (never the newest), keeping memory
    // bounded — and the shed count is delivered IN-BAND as a synthetic
    // `.sinkOverflow` record at the exact position of the gap, so an evidence
    // sink records the loss instead of a seamless, incomplete stream.
    //
    // NOTE: similar in shape to `SecureAuditLog`'s anchor drain, but the
    // semantics deliberately DIVERGE and the two must not be unified: anchor
    // heads are subsumable (the newest head covers its predecessors, sheds
    // need no in-band notice, and a swapped-in sink SHOULD receive the pending
    // heads), whereas audit entries are each irreplaceable evidence belonging
    // to the sink that was installed when they were appended.
    private var sinkBuffer: [AuditEntry] = []
    private var sinkDrain: Task<Void, Never>?
    private let sinkBufferLimit = 1024
    // Renewed on every setSink: a drain task belongs to one epoch and exits
    // (touching nothing) the moment a swap makes it stale, so a swapped sink
    // can never receive another epoch's entries out from under the residual
    // flush. An identity token rather than an integer generation on purpose:
    // `===` on a fresh object cannot collide, so there is no counter to
    // overflow, saturate, or wrap (see OverflowSafety.swift for the rule this
    // sidesteps entirely).
    private var sinkEpoch = IdentityToken()
    // Entries shed since the last in-band `.sinkOverflow` notice; the drain
    // (or the swap-time residual flush) reports and resets it.
    private var unreportedShedCount = 0
    // Residual flushes still delivering a replaced sink's tail, keyed by an
    // identity token for self-removal (same no-arithmetic reasoning as
    // `sinkEpoch`; each task captures its ticket, so a key can never be
    // reused while its entry is still registered). `waitForSinkDeliveries`
    // awaits these too.
    private var residualFlushes: [ObjectIdentifier: Task<Void, Never>] = [:]

    /// How many entries were shed undelivered because the sink backlog
    /// exceeded the buffer cap. Zero in healthy operation. Each shed is also
    /// reported in-band to the affected sink as a synthetic `.sinkOverflow`
    /// record carrying the count (see ``setSink(_:)``); this counter is the
    /// out-of-band aggregate — under flood, anchor it externally.
    public private(set) var droppedSinkDeliveries = 0

    // The write-ahead durable store, awaited INLINE by `appendDurably` (never
    // through the drain): the caller must know the commit outcome before its
    // decision is final, which the fire-and-forget sink path cannot tell it.
    private var durableStore: (any DurableAuditing)?

    /// How many durable commits have thrown since this log was created. Zero
    /// in healthy operation. Each failure is also returned in-band to the
    /// appending caller as ``DurableCommitOutcome/failed(reason:)`` — this
    /// counter is the aggregate for health checks and assurance sweeps.
    public private(set) var failedDurableCommits = 0

    /// - Parameter capacity: maximum retained entries. Clamped to `>= 0`.
    public init(capacity: Int = 1000) {
        self.capacity = max(0, capacity)
    }

    /// Install a sink invoked once for every appended entry.
    ///
    /// The sink is `async` so the detective layer composes directly — e.g. feed
    /// each entry to `AnomalyDetector.observe` and `SecureAuditLog.append`. A
    /// synchronous closure also satisfies this parameter.
    ///
    /// **Guarantees:** deliveries run OFF the append path through a single drain
    /// task, strictly serialized in append order — a slow or hung sink never
    /// stalls an appending caller, and concurrent gate calls cannot deliver out
    /// of order. Every entry is delivered to the sink that was installed when
    /// it was appended: swapping sinks hands the undelivered tail to a
    /// background flush bound to the OLD sink (evidence streams are not
    /// cross-wired), and the new sink receives only entries appended after the
    /// swap. When backlog forces shedding, a synthetic `.sinkOverflow` record
    /// carrying the shed count is delivered in-band at the position of the gap,
    /// so an evidence sink records that loss occurred there.
    /// **Does not guarantee:** delivery of every entry under sustained backlog —
    /// the buffer is capped at `sinkBufferLimit` and sheds the OLDEST
    /// undelivered entries first (the in-band notice says HOW MANY were lost,
    /// never WHAT they said, and reaches the sink only if the sink is still
    /// draining at all). The loss is also counted on ``droppedSinkDeliveries``;
    /// an app whose sink is an evidence store should check it and, under flood,
    /// anchor that count out-of-band. Because delivery is asynchronous, entries
    /// queued right before process exit may not have been delivered — call
    /// ``waitForSinkDeliveries()`` before an orderly shutdown (it also awaits
    /// the residual flush of any replaced sink; a hung OLD sink therefore
    /// hangs it too). One consequence of that per-sink binding: re-installing
    /// the SAME closure after a swap makes it a new stream — its residual
    /// tail (old installation) and fresh deliveries (new installation) then
    /// run concurrently, so an order-sensitive sink (e.g. a hash-chaining
    /// evidence store) can observe them interleaved. Await
    /// ``waitForSinkDeliveries()`` between the swaps if the sink must see one
    /// totally ordered stream.
    public func setSink(_ sink: (@Sendable (AuditEntry) async -> Void)?) {
        // Entries buffered under the outgoing sink belong to ITS evidence
        // stream. Hand them (plus any unreported shed count) to a background
        // flush bound to that sink, ordered AFTER the delivery the current
        // drain may have in flight; deliver nothing of this tail to the new
        // sink. The old drain task is invalidated by the generation bump and
        // exits without touching state.
        //
        // `sinkDrain != nil` is part of the condition on purpose: the drain
        // pops an entry BEFORE awaiting its delivery, so at swap time the
        // buffer can be empty while an entry is still mid-flight inside the
        // old sink. Registering a flush that merely awaits that drain keeps
        // `waitForSinkDeliveries()` honest — without it, a swap during the
        // in-flight suspension would let the wait return while the last
        // delivery to the old sink is still running (and a shutdown right
        // after could lose it).
        if let outgoing = onAppend, sinkDrain != nil || !sinkBuffer.isEmpty || unreportedShedCount > 0 {
            let residual = sinkBuffer
            let shed = unreportedShedCount
            let inFlight = sinkDrain
            let ticket = IdentityToken()
            let id = ObjectIdentifier(ticket)
            residualFlushes[id] = Task { [weak self] in
                // `ticket`'s identity is the dictionary key; the defer keeps
                // it alive — and the key unrecyclable — until this task has
                // deregistered itself.
                defer { withExtendedLifetime(ticket) {} }
                await inFlight?.value
                if shed > 0 { await outgoing(AuditLog.sinkOverflowNotice(count: shed)) }
                for entry in residual { await outgoing(entry) }
                await self?.removeResidualFlush(id)
            }
        }
        sinkBuffer.removeAll()
        unreportedShedCount = 0
        sinkEpoch = IdentityToken()
        sinkDrain = nil
        onAppend = sink
    }

    /// Install (or remove, with `nil`) the write-ahead durable store that
    /// ``appendDurably(_:)`` commits through.
    ///
    /// Wire `SentinelDetect.SecureAuditLog(persistingTo:)` here to make gate
    /// decisions durable before they are final. **Do not ALSO deliver entries
    /// to the same store via ``setSink(_:)``** — the entry would be appended
    /// to its chain twice. The sink remains the right seam for observers that
    /// tolerate asynchrony (`AnomalyDetector`, telemetry); the durable store
    /// is the one that must answer before the gate proceeds.
    public func setDurableStore(_ store: (any DurableAuditing)?) {
        durableStore = store
    }

    /// The current ``AuditDurabilityState`` of the wired durable store —
    /// `.notConfigured` when none is wired. The gate reads this once per
    /// decision to populate `PolicyContext.auditDurability`; see
    /// ``AuditDurabilityState`` for what the reading does and does not
    /// guarantee about the window after it.
    public func durabilityState() async -> AuditDurabilityState {
        guard let durableStore else { return .notConfigured }
        return await durableStore.isDurabilityDegraded ? .degraded : .durable
    }

    /// How ``appendDurably(_:)`` fared against the configured durable store.
    public enum DurableCommitOutcome: Sendable, Equatable {
        /// No durable store is configured; the entry exists in this log's
        /// ring buffer (and the sink stream) only.
        case notConfigured
        /// The durable store returned: the entry is on stable storage.
        case committed
        /// The durable store threw: the entry could NOT be durably persisted.
        /// The in-memory append and sink delivery still happened.
        case failed(reason: String)
    }

    /// Append an entry exactly like ``append(_:)``, then commit it to the
    /// durable store — INLINE, so the outcome is known before this returns.
    ///
    /// **Guarantees:** on `.committed`, the entry is on stable storage before
    /// the caller proceeds; the in-memory record and sink delivery happen
    /// regardless of the durable outcome, so a failed commit still leaves a
    /// transient trace. **Does not guarantee:** cross-caller ordering in the
    /// durable store — concurrent gate decisions each await their own commit,
    /// so the durable chain's order is commit order, which can differ from
    /// this log's ring-buffer order (each entry's `timestamp` is authoritative
    /// for reconstruction). With no store configured this is `append(_:)` plus
    /// a `.notConfigured` result — durability is opt-in, never assumed.
    @discardableResult
    public func appendDurably(_ entry: AuditEntry) async -> DurableCommitOutcome {
        await append(entry)
        guard let durableStore else { return .notConfigured }
        do {
            try await durableStore.commit(entry)
            return .committed
        } catch {
            // Saturating: a tally pinned at `Int.max` still reads "commits
            // are failing", which is all a health counter promises.
            failedDurableCommits.addSaturating(1)
            return .failed(reason: String(describing: error))
        }
    }

    /// Append an entry, evict beyond capacity, then queue it for the sink.
    public func append(_ entry: AuditEntry) async {
        entries.append(entry)
        if entries.count > capacity {
            entries.removeFirst(entries.count - capacity)
        }
        guard onAppend != nil else { return }
        sinkBuffer.append(entry)
        if sinkBuffer.count > sinkBufferLimit {
            let shed = sinkBuffer.count - sinkBufferLimit
            sinkBuffer.removeFirst(shed)
            // Saturating (never trapping/wrapping): pinned at `Int.max` these
            // still read "entries were shed", which is what they promise.
            droppedSinkDeliveries.addSaturating(shed)
            unreportedShedCount.addSaturating(shed)
        }
        if sinkDrain == nil {
            // Weak: a hung sink must not keep a per-instance log alive forever
            // through its own drain task.
            sinkDrain = Task { [weak self, epoch = sinkEpoch] in
                await self?.drainSinkBuffer(epoch: epoch)
            }
        }
    }

    /// Feed buffered entries to the sink one at a time, in append order, until
    /// the buffer empties, the sink is removed, or a sink swap makes this
    /// epoch stale. Exactly one drain task runs per epoch; both it and
    /// `append` execute on the actor, so no wakeup is lost. An unreported
    /// shed count is delivered first as a `.sinkOverflow` notice — the shed
    /// entries were at the buffer FRONT, so the notice sits exactly where the
    /// gap is.
    private func drainSinkBuffer(epoch: IdentityToken) async {
        while epoch === sinkEpoch, let sink = onAppend {
            if unreportedShedCount > 0 {
                let count = unreportedShedCount
                unreportedShedCount = 0
                await sink(Self.sinkOverflowNotice(count: count))
                continue // conditions may have changed across the await
            }
            guard !sinkBuffer.isEmpty else { break }
            let entry = sinkBuffer.removeFirst()
            await sink(entry)
        }
        // Only the live epoch may clear the handle — a stale drain exiting
        // late must not clobber its successor's.
        if epoch === sinkEpoch { sinkDrain = nil }
    }

    /// The synthetic in-band record for shed deliveries. Library-authored
    /// constant text plus the count — no gate data rides in it.
    private static func sinkOverflowNotice(count: Int) -> AuditEntry {
        AuditEntry(
            timestamp: Date(),
            intentName: "sentinel.audit.sink-overflow",
            capabilities: 0,
            incomingTrust: .trusted, // library-authored content, not an action input
            disposition: "sink-overflow",
            injectionSignals: [],
            provenance: ["\(count) audit entr\(count == 1 ? "y" : "ies") shed undelivered "
                + "— sink backlog exceeded the buffer cap; the gap precedes this record"],
            outcome: .sinkOverflow
        )
    }

    private func removeResidualFlush(_ id: ObjectIdentifier) {
        residualFlushes[id] = nil
    }

    /// Await delivery of every entry queued so far — including the residual
    /// tail of any replaced sink — call before an orderly shutdown so late
    /// entries reach the sink they belong to. Honest limit: this waits on the
    /// sink(s), so a hung sink (old or current) hangs this call too; bound it
    /// with your own timeout if the shutdown path cannot block.
    public func waitForSinkDeliveries() async {
        while sinkDrain != nil || !residualFlushes.isEmpty {
            if let drain = sinkDrain {
                await drain.value
            } else if let flush = residualFlushes.first?.value {
                await flush.value
            }
        }
    }

    /// The most recent `n` entries, oldest-to-newest.
    public func recent(_ n: Int = 50) -> [AuditEntry] {
        Array(entries.suffix(max(0, n)))
    }

    /// Export as JSON for diligence / compliance review.
    public func exportJSON() throws -> Data {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        return try enc.encode(entries)
    }
}

/// A pure identity marker: two tokens are "the same" only when they are the
/// same instance. Used where an integer generation counter would otherwise
/// need overflow rules — `===` on a fresh instance cannot collide, wrap, or
/// saturate. Immutable and stateless, hence trivially `Sendable`.
final class IdentityToken: Sendable {}
