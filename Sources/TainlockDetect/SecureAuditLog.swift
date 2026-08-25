// SPDX-License-Identifier: Apache-2.0
//
//  SecureAuditLog.swift
//  TainlockDetect
//
//  Tamper-EVIDENT (not tamper-proof) audit log. Each entry commits to the hash
//  of the previous one, forming a chain: any retroactive edit breaks every
//  downstream hash, so tampering is detectable by re-verification.
//
//  HONEST LIMITS (stated up front, because overclaiming kills security tools):
//   • An attacker with code execution can rewrite the WHOLE chain forward from
//     the point of compromise and recompute all hashes. Hash-chaining alone
//     does not stop that.
//   • The ONLY real defense is an EXTERNAL ANCHOR: periodically ship the chain
//     head off-device (remote dashboard / SIEM). A local rewrite then diverges
//     from the anchored copy and is caught by bidirectional verification. We
//     expose that as a hook; we don't pretend to be the anchor. Head signing
//     (see SecureEnclaveSigner.swift) strengthens the evidence but is NOT an
//     anchor — a signer on a compromised device signs whatever it is handed.
//
//  Based on the classical Schneier–Kelsey secure-logging construction, adapted
//  to an on-device agent runtime.
//
//  DURABILITY is opt-in via `init(persistingTo:retention:reserve:)`: appends
//  then commit to an append-only, fsync'd segment store BEFORE returning,
//  launch re-verifies the persisted chain, a torn tail is reported as
//  recoverable TRUNCATION (distinct from tampering, which fails closed), and
//  rotation keeps segments cross-verifiable. See AuditChainStore.swift for
//  the format, the sync discipline, and the truncation-vs-tamper reasoning.
//  The default `init()` remains in-memory: tamper-evident within the process,
//  gone with it.
//
//  A primary-store outage DEGRADES through a defined ladder instead of
//  binary-failing: entries spill to a bounded, pre-allocated emergency
//  reserve (marked degraded-durability in their hash-covered provenance, with
//  a loud security event), the primary is probed on every append, and the
//  reserve flushes IN ORDER on recovery with the episode recorded as a
//  first-class `.securityEvent` chain entry. Only when the reserve too is
//  exhausted or unwritable does an append throw — the last rung, which is
//  what denies lethal-trifecta actions at the gate. See AuditDurability.swift
//  for the ladder, its honest limits, and the recovery semantics.
//

import Foundation
import CryptoKit
import Tainlock

/// One link in the tamper-evident chain: an `AuditEntry` plus its position, the
/// previous link's hash, and this link's own SHA-256 hash.
public struct ChainedEntry: Sendable, Codable, Equatable {
    /// 0-based position in the chain.
    public let sequence: UInt64
    /// When this link was appended — wall clock, quantized to whole seconds,
    /// for human-readable forensics. Display metadata: the chain's ORDER is
    /// established by `sequence` and the hash linkage (each link commits to
    /// its predecessor), so stepping the device clock can make timestamps
    /// non-monotonic across links but can never reorder the chain or move an
    /// entry within it — a timestamp edit is a payload edit and breaks the
    /// hash like any other.
    public let timestamp: Date
    /// The wrapped Tainlock audit record.
    public let payload: AuditEntry
    /// Hex of the previous link's hash (`""` for the genesis link).
    public let prevHash: String
    /// Hex SHA-256 over (sequence | timestamp | payload | prevHash).
    public let hash: String

    init(sequence: UInt64, timestamp: Date, payload: AuditEntry, prevHash: String, hash: String) {
        self.sequence = sequence
        self.timestamp = timestamp
        self.payload = payload
        self.prevHash = prevHash
        self.hash = hash
    }

    static func computeHash(sequence: UInt64, timestamp: Date, payloadData: Data, prevHash: String) -> String {
        var hasher = SHA256()
        hasher.update(data: withUnsafeBytes(of: sequence.bigEndian) { Data($0) })
        hasher.update(data: withUnsafeBytes(of: timestamp.timeIntervalSince1970.bitPattern.bigEndian) { Data($0) })
        hasher.update(data: payloadData)
        hasher.update(data: Data(prevHash.utf8))
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

/// The result of re-verifying a chain.
public enum ChainVerification: Sendable, Equatable {
    /// Every link hashes and links correctly (and matches the anchor, if given).
    case valid(entries: Int)
    /// A link's stored hash or back-link did not recompute — a retroactive
    /// edit. `atSequence` is the EXPECTED absolute sequence at the failing
    /// position (the chain's starting sequence plus the array index) — for a
    /// rotation-pruned chain that is the number an analyst can actually find
    /// in the entries, and it deliberately ignores the failing entry's own
    /// (possibly attacker-authored) `sequence` claim.
    case broken(atSequence: UInt64, reason: String)
    /// The chain is internally consistent but its head differs from the external
    /// anchor — the hallmark of a full forward rewrite (see the file's limits).
    case divergedFromAnchor(atSequence: UInt64)
}

/// SHA-256 hash-chained, signed-head decision record. Each appended entry
/// commits to its predecessor's hash, so any retroactive edit to retained
/// history breaks every downstream link and is caught by re-verification —
/// tamper-EVIDENT. With `init(persistingTo:retention:reserve:)`, a torn tail from a
/// crash is reported as recoverable TRUNCATION, distinct from tampering
/// (which fails closed instead of constructing the log).
///
/// **Does not guarantee:** tamper-PROOFING. An attacker with code execution
/// in-process can rewrite the whole chain forward from the point of
/// compromise and recompute every hash — a fresh, internally valid chain.
/// Only an EXTERNAL ANCHOR (ship the chain head off-device via the anchor
/// sink) detects that divergence; head signing strengthens the evidence but
/// is not an anchor. The default `init()` is in-memory: tamper-evident
/// within the process, gone with it — use `init(persistingTo:retention:reserve:)`
/// for durability. See the file header for the full limits discussion.
public actor SecureAuditLog {
    public static let shared = SecureAuditLog()

    private var chain: [ChainedEntry] = []
    // Where the retained (in-memory) chain begins. In-memory logs start at
    // genesis ("" / 0); a persistent log recovered after rotation starts at
    // the oldest retained segment — its genesis header committed to the
    // pruned history's head, carried here so verification and export stay
    // correct for a chain that no longer begins at sequence 0.
    private var basePrev = ""
    private var baseSequence: UInt64 = 0
    // The durable backing store, when constructed with one. Non-Sendable by
    // design: it is touched only from inside this actor.
    private let store: AuditChainStore?
    // Tier 2 of the durability ladder (see AuditDurability.swift). `nil` for
    // in-memory logs, a disabled policy, or a reserve region that could not
    // be prepared (`reserveUnavailableReason` then says why, and the ladder
    // collapses to the binary behavior). Touched only from inside this actor.
    private let reserve: EmergencyAuditReserve?
    private var reserveUnavailableReason: String?
    // Non-nil exactly while appends commit to the reserve instead of the
    // primary. Set when the primary first refuses, cleared when the flush and
    // the episode-end record both reach the primary.
    private var degradationEpisode: DegradationEpisode?
    private var onDurabilityEvent: (@Sendable (AuditDurabilityEvent) -> Void)?
    // Security notes about the durability MEDIUM discovered at construction —
    // a reserve region that could not be prepared, or content quarantined
    // instead of adopted. An actor initializer cannot append (appending is
    // async and must reach a medium), so they are recorded at the head of the
    // next append: the evidence then lives in the chain and flows to the
    // anchor, instead of only in a sidecar file nobody is told about.
    private var pendingStartupNotes: [AuditEntry] = []
    // True only while a startup note is being recorded, so a refusal of one is
    // not counted as a refused DECISION in the episode's evidence.
    private var recordingHousekeeping = false
    private let encoder: JSONEncoder

    /// In-actor episode bookkeeping behind ``AuditDurabilityStatus``.
    private struct DegradationEpisode {
        var startedAt: Date
        var failureClass: AuditWriteFailureClass
        var triggerDetail: String
        /// Entries committed via the reserve during this episode (episode
        /// records included) — the count the end-of-episode record reports.
        var reservedCount: Int
        /// Entries that could not be committed even to the reserve (each was
        /// a Tier-3 refusal).
        var unreservedCount: Int
        /// Set when a reserve flush was STOPPED because the primary rejected
        /// a pending entry on its own terms (see `attemptPrimaryRecovery`).
        /// Detail only — the flush retries on every later probe, so this is
        /// never a latch; it exists so a wedge that should be unreachable
        /// names itself in the Tier-3 error instead of being inferred from a
        /// reserve that mysteriously stops draining.
        var flushBlockedBy: String?
        var resumedAfterRelaunch: Bool
    }
    private var anchorSink: (@Sendable (ChainedEntry) async -> Void)?
    // Anchor-delivery machinery: appends push into `anchorBuffer` and a single
    // drain task feeds the sink one entry at a time, in append order. The
    // buffer is CAPPED — when a stalled sink lets it overflow, the OLDEST
    // undelivered heads are shed, never the newest: the latest head subsumes
    // its predecessors for divergence checking, and the receiver can see the
    // gap in `sequence`. That keeps memory bounded where the old inline await
    // would have applied backpressure. (See append(_:) for the full why.)
    // Similar in shape to `AuditLog`'s sink drain, but deliberately NOT
    // unified with it: heads are subsumable (shedding needs no in-band
    // notice, and pending heads SHOULD follow a sink swap), whereas audit
    // entries are irreplaceable evidence bound to the sink they were
    // appended under. Unifying the two would force one semantics onto both.
    private var anchorBuffer: [ChainedEntry] = []
    private var anchorDrain: Task<Void, Never>?
    private let anchorBufferLimit = 64
    private var signer: (any AuditSigner)?
    private var attestor: (any DeviceIntegrityAttesting)?
    // Observability only (see `configure`): one redaction-safe chain-status
    // event per successful public append. Never consulted by anything.
    private var diagnostics: (any DiagnosticSink)?
    // How long exportEvidence waits for a DeviceIntegrityAttesting hook before
    // shipping the packet without an assertion. Internal so tests can shrink it.
    private var attestationDeadline: Duration = .seconds(5)
    func setAttestationDeadline(_ deadline: Duration) { attestationDeadline = deadline }

    /// How the persisted chain came back at construction; `nil` for an
    /// in-memory log. `.truncatedTail` is the recoverable-with-loss state —
    /// report it to your backend, but the log is already usable.
    public nonisolated let recovery: AuditRecovery?

    /// Hard cap on the entries an IN-MEMORY log (the default `init()`) keeps
    /// resident: appending past it prunes the OLDEST entries, advancing the
    /// chain's base exactly as segment rotation does for a persistent log —
    /// the retained chain stays verifiable (its first entry links back to the
    /// pruned head), the head is untouched, and a decision flood cannot grow
    /// memory without bound. Matches the persistent default's retained window
    /// (512 entries × 8 segments); a PERSISTENT log's resident mirror is
    /// governed by its `AuditRetentionPolicy` instead, which bounds disk and
    /// memory together.
    static let maxInMemoryEntries = 4096

    /// An IN-MEMORY log: full tamper-evidence, no durability. A crash or
    /// process exit loses the chain — use ``init(persistingTo:retention:reserve:)``
    /// when the evidence must survive the process. Bounded: retains the
    /// newest ``maxInMemoryEntries`` entries, pruning the oldest beyond that
    /// (loss BY POLICY, like rotation — the pruned history is gone from this
    /// log, the remaining chain still verifies against the pruned head).
    public init() {
        encoder = Self.makeEncoder()
        store = nil
        reserve = nil
        recovery = nil
    }

    /// A DURABLE log: every appended entry is committed to an append-only
    /// segment store under `directory` — written and pushed to stable media
    /// (`F_FULLFSYNC`) — before ``append(_:)`` returns. On construction the
    /// persisted chain is loaded and re-verified; see ``recovery`` for what
    /// was found.
    ///
    /// **Guarantees:** a returned append survives crash/power loss; recovery
    /// distinguishes a torn tail (recoverable-with-loss, quarantined to a
    /// `.torn-<offset>` sidecar) from tampering (this initializer throws
    /// ``AuditStoreError/tamperEvident(_:)`` and refuses to extend the
    /// chain); rotation preserves verifiability across segments (each
    /// segment's header commits to its predecessor's head). Files carry the
    /// `.completeUntilFirstUserAuthentication` protection class and the
    /// directory is excluded from backup — see `AuditChainStore.swift` for
    /// both justifications. **Does not guarantee:** tamper-PROOF storage (an
    /// attacker with code execution rewrites files and recomputes hashes —
    /// the external anchor remains the defense), retention beyond the policy
    /// (pruned segments are gone from this device), or detection of an edit
    /// confined to the newest segment's very tail (indistinguishable from a
    /// crash; reported as truncation and bounded by the anchor).
    ///
    /// Throws `AuditStoreError.io` when the directory cannot be prepared,
    /// `.tamperEvident` when the persisted chain shows a non-crash edit
    /// (preserve the directory for forensics; this library never silently
    /// discards a tamper-evident chain), and `.unsupportedFormat` for
    /// segments written by a build this one cannot read.
    /// One log owns a directory at a time: construction takes an advisory
    /// exclusive lock, so a second instance — including one in an App Intents
    /// extension process — throws `.io` instead of interleaving records into
    /// the chain. Construction performs blocking I/O (recovery and
    /// verification of every retained segment); do it once at launch.
    ///
    /// `reserve` sizes the emergency reserve — Tier 2 of the durability
    /// degradation ladder (see AuditDurability.swift): a bounded on-disk
    /// region pre-allocated HERE, at construction, so it exists before any
    /// disk-full outage. Entries a previous process committed to the reserve
    /// are adopted back into the chain (they were durable — a crash lost
    /// nothing they held) and flush to the primary on the first append; a
    /// reserve whose content does not correctly LINK to the recovered chain
    /// (contiguous sequences, matching back-hashes) is quarantined, never
    /// adopted — an unauthenticated linkage check, which distinguishes crash
    /// debris from a linked extension but NOT honest entries from forged
    /// ones (see `EmergencyAuditReserve` and THREAT_MODEL.md; the external
    /// anchor remains the defense). A reserve region that cannot be
    /// prepared does NOT fail this initializer — the log runs without one
    /// (the pre-ladder binary behavior) and says so in every Tier-3 error.
    /// Pass ``AuditReservePolicy/disabled`` to opt out of the ladder
    /// entirely.
    public init(
        persistingTo directory: URL,
        retention: AuditRetentionPolicy = .default,
        reserve reservePolicy: AuditReservePolicy = .default
    ) throws {
        encoder = Self.makeEncoder()
        let store = try AuditChainStore(directory: directory, retention: retention)
        let load = store.takeLoaded()
        self.store = store
        self.basePrev = load.basePrev
        self.baseSequence = load.baseSequence
        self.recovery = load.recovery

        // Announced before anything else, so the very first thing the chain
        // says after a planted-file launch is what was found and set aside.
        for notice in load.quarantineNotices {
            pendingStartupNotes.append(Self.storeQuarantinedEntry(notice: notice))
        }

        var chain = load.entries
        var adoptedReserve: EmergencyAuditReserve?
        if reservePolicy.isEnabled {
            do {
                let reserve = try EmergencyAuditReserve(directory: directory, policy: reservePolicy)
                let head = chain.last?.hash ?? load.basePrev
                // Cannot overflow for a chain recovery already bounded to
                // `maxHonestValue`, but fail closed (skip adoption) rather
                // than trap if that invariant is ever violated upstream.
                let (nextSequence, overflowed) =
                    load.baseSequence.addingReportingOverflow(UInt64(chain.count))
                let adopted = overflowed ? [] : try reserve.adoptPending(
                    primaryHead: head,
                    primaryNextSequence: nextSequence,
                    primaryBaseSequence: load.baseSequence,
                    primaryEntries: chain)
                if !adopted.isEmpty {
                    // The previous process died mid-episode. The entries were
                    // durable in the reserve, so they rejoin the chain; the
                    // episode resumes and flushes on the first append.
                    chain += adopted
                    degradationEpisode = DegradationEpisode(
                        startedAt: adopted.first?.timestamp ?? Date(),
                        failureClass: .persistent,
                        triggerDetail: "episode resumed after relaunch — the previous process "
                            + "degraded to the emergency reserve",
                        reservedCount: adopted.count,
                        unreservedCount: 0,
                        flushBlockedBy: nil,
                        resumedAfterRelaunch: true)
                }
                for notice in reserve.quarantineNotices {
                    pendingStartupNotes.append(Self.reserveQuarantinedEntry(notice: notice))
                }
                adoptedReserve = reserve
            } catch {
                adoptedReserve = nil
                let reason = Self.bounded(String(describing: error))
                reserveUnavailableReason = reason
                // A ladder that silently collapsed to its binary form is a
                // security-relevant state change: without this the developer
                // learns of it only when the FIRST primary failure denies a
                // trifecta action.
                pendingStartupNotes.append(Self.reserveUnavailableEntry(reason: reason))
            }
        }
        self.reserve = adoptedReserve
        self.chain = chain
    }

    /// The default on-device home for the durable audit chain:
    /// `Application Support/TainlockAudit` in the app's container. Exposed so
    /// apps and tests agree on one location instead of inventing paths.
    public static func defaultAuditDirectory() throws -> URL {
        do {
            let base = try FileManager.default.url(
                for: .applicationSupportDirectory, in: .userDomainMask,
                appropriateFor: nil, create: true)
            return base.appendingPathComponent("TainlockAudit", isDirectory: true)
        } catch {
            throw AuditStoreError.io("could not resolve Application Support: \(error)")
        }
    }

    /// The canonical encoder used for hashing AND for the evidence wire
    /// format. Deterministic (`.sortedKeys`, ISO-8601 dates) so the same
    /// payload always hashes identically across append and verify. Internal
    /// (not private) so `AuditChainStore` persists with the SAME encoder —
    /// two drifting encoders would make honest persisted entries fail
    /// re-verification on load.
    static func makeEncoder() -> JSONEncoder {
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        return enc
    }

    /// The decoder mirroring ``makeEncoder()``. Keep the two in lockstep: a
    /// date-strategy drift between them makes honest exported packets fail
    /// re-verification off-device. Internal for the same reason as
    /// ``makeEncoder()``.
    static func makeDecoder() -> JSONDecoder {
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        return dec
    }

    /// Wire up the log's hooks. Each call REPLACES all four: a parameter you
    /// omit resets to nil, so configure everything in one call — a later
    /// `configure(anchorSink:)` would silently drop a previously set signer
    /// and quietly downgrade your evidence stream to unsigned.
    /// - `signer` signs the chain HEAD (not every entry) at export time for
    ///   non-repudiation. Use ``AuditSigners/preferred(keychainTag:)`` to get the Secure
    ///   Enclave on hardware that has one and the software path elsewhere.
    /// - `attestor` attaches a best-effort device-integrity assertion to
    ///   exported packets. Its absence, failure, or slowness never blocks
    ///   appending or signing.
    /// - `anchorSink` ships each new head off-device for divergence checks —
    ///   still the only defense against a full forward rewrite, signed or not.
    ///   Deliveries run OFF the append path, strictly serialized in append
    ///   order: a slow sink never stalls an appending caller, and a stale
    ///   head can never land after a newer one. Two honest costs: while one
    ///   sink call is stuck, later heads queue behind it and the anchor goes
    ///   stale (deliberately no unstick/reset — that would reintroduce the
    ///   reordering); and the queue is CAPPED, shedding the oldest
    ///   undelivered heads under backlog — the newest head subsumes them for
    ///   divergence checking, and the receiver sees the gap in `sequence`.
    ///   Monitor delivery lag or sequence gaps on the receiving side, and
    ///   call ``waitForAnchorDeliveries()`` before an orderly shutdown.
    /// - `onDurabilityEvent` is the loud host-facing notification of a
    ///   durability-ladder transition (degradation began/ended) — alerting
    ///   only, called synchronously from inside the actor (keep it cheap:
    ///   record and return). The EVIDENCE of the transition is the
    ///   `.securityEvent` chain entry, which is written with or without this
    ///   hook; an episode resumed from a previous process at construction
    ///   time predates any handler and is visible via
    ///   ``durabilityStatus()`` instead.
    /// - `diagnostics` receives one redaction-safe chain-status event per
    ///   successful ``append(_:)`` (head sequence, retained count, head-hash
    ///   prefix, signer backend, durability tier — never entry content).
    ///   Observability only: emitted after the entry is committed, so a sink
    ///   can never delay, refuse, or observe an append before the chain does.
    public func configure(
        signer: (any AuditSigner)? = nil,
        attestor: (any DeviceIntegrityAttesting)? = nil,
        anchorSink: (@Sendable (ChainedEntry) async -> Void)? = nil,
        onDurabilityEvent: (@Sendable (AuditDurabilityEvent) -> Void)? = nil,
        diagnostics: (any DiagnosticSink)? = nil
    ) {
        self.signer = signer
        self.attestor = attestor
        self.anchorSink = anchorSink
        self.onDurabilityEvent = onDurabilityEvent
        self.diagnostics = diagnostics
        // Undelivered heads survive a sink swap and deliver to the NEW sink
        // (they are pending anchor state, not property of the old sink). If a
        // sink is installed while heads sit buffered from before an unconfigure,
        // resume draining now rather than waiting for the next append.
        if anchorSink != nil, !anchorBuffer.isEmpty, anchorDrain == nil {
            anchorDrain = Task { [weak self] in await self?.drainAnchorBuffer() }
        }
    }

    /// Append a decision to the chain. Never suspends on the anchor sink: the
    /// entry is linked and returned immediately, and its head is queued for
    /// background delivery in append order (see
    /// ``configure(signer:attestor:anchorSink:)`` for the staleness and
    /// shedding trade-offs that buys).
    ///
    /// On a PERSISTENT log the entry is committed to stable storage before
    /// this returns — the primary segment store on the normal path, or,
    /// during a degradation episode, the bounded emergency reserve (still
    /// stable media, still fsync'd; the entry's own provenance carries the
    /// degraded mark). A throw means nothing was ACKNOWLEDGED: the entry never
    /// enters the in-memory chain, so the chain never contains an entry that
    /// could vanish in a crash. (One residual case can still leave bytes on
    /// disk for a throwing append: a primary record whose write completed but
    /// whose sync AND rollback both failed can reach media via ordinary
    /// writeback and be adopted at the next launch — `AuditChainStore`'s
    /// documented write-then-fail ambiguity, bounded like every tail-shaped
    /// edit by the external anchor.) With a reserve configured, a throw is the LAST rung of the
    /// durability ladder (``AuditStoreError/durabilityExhausted(_:)``) or an
    /// entry-specific refusal (oversized/unencodable). An in-memory log has
    /// no store to fail and throws only on the pathological case of an entry
    /// that cannot be JSON-encoded; the `throws` exists so a durable append
    /// can refuse honestly instead of pretending.
    @discardableResult
    public func append(_ payload: AuditEntry) async throws -> ChainedEntry {
        if !pendingStartupNotes.isEmpty { drainStartupNotes() }
        let entry = try record(payload)
        // Again afterwards: an episode RESUMED from a previous process is
        // exactly the state that queues these notes, and it is closed by the
        // recovery probe inside the call above — so without this second pass
        // the notes would sit until some later append happened to arrive.
        if !pendingStartupNotes.isEmpty { drainStartupNotes() }
        // Status event AFTER the commit: the entry is already durable (or
        // resident, for an in-memory log) before any sink hears about it, so
        // a sink can never delay or influence the evidence write. Status
        // metadata only — see the factory's docs.
        if let diagnostics {
            // The LIVE head, not `entry`: the second startup-note drain above
            // can legitimately append past the caller's entry.
            let head = chain.last ?? entry
            let tier = store == nil ? "in-memory"
                : (degradationEpisode == nil ? "primary" : "reserve")
            diagnostics.emit(.auditChainStatus(
                headSequence: head.sequence,
                retainedEntries: chain.count,
                headHashPrefix: String(head.hash.prefix(12)),
                signerBackend: signer?.backend.rawValue ?? "none",
                durabilityTier: tier
            ))
        }
        return entry
    }

    /// Record the construction-time medium notes ahead of the caller's own
    /// entry. Best effort by design: a note must never displace the decision
    /// the caller is trying to record, so a note that cannot reach a medium
    /// stays queued for a later append. Skipped entirely while degraded —
    /// spending the bounded reserve on housekeeping would be exactly backwards
    /// during an outage, and the notes still land once the primary recovers.
    private func drainStartupNotes() {
        // A refused NOTE is housekeeping, not a refused decision: without this
        // the episode-end record would count it among the entries that were
        // "refused fail-closed (lethal-trifecta actions denied)" and overstate
        // the denials in hash-covered evidence. A refused note is not lost —
        // it stays queued for a later append.
        recordingHousekeeping = true
        defer { recordingHousekeeping = false }
        while degradationEpisode == nil, let note = pendingStartupNotes.first {
            guard (try? record(note)) != nil else { return }
            pendingStartupNotes.removeFirst()
        }
    }

    private func record(_ payload: AuditEntry) throws -> ChainedEntry {
        // Degraded: probe the primary first — flushing the reserve BEFORE
        // linking this entry keeps the chain's order equal to commit order —
        // and spill to the reserve if the primary is still refusing.
        if degradationEpisode != nil { attemptPrimaryRecovery() }
        if degradationEpisode != nil { return try appendDegraded(payload) }

        let entry = try link(payload)
        if let store {
            // Durable first: only an entry that reached stable media may
            // enter the chain.
            do {
                applyStoreEffect(try store.append(entry))
            } catch let failure as AuditChainStore.AppendFailure {
                switch failure {
                case .entryRejected(let error):
                    // This ENTRY is unstorable (oversized/unencodable) — the
                    // reserve could not hold it either, and the store is not
                    // in outage. No episode; rethrow.
                    throw error
                case .storeUnavailable(let error, let errnoValue):
                    guard !recordingHousekeeping else {
                        // A startup NOTE must never open an episode: doing so
                        // would spend two of the bounded reserve's slots (the
                        // episode-start record and the note itself) on
                        // housekeeping at the exact moment an outage begins,
                        // ahead of the caller's actual decision. The note
                        // stays queued and lands after recovery; the caller's
                        // decision, one line below, opens the episode.
                        throw error
                    }
                    // The provisional link above never reached any medium and
                    // is discarded; the episode re-links from the same
                    // coordinates — start record first, then this entry.
                    return try beginDegradedEpisode(
                        trigger: error, errnoValue: errnoValue, payload: payload)
                }
            }
        }
        finishAppend(entry)
        return entry
    }

    /// Compute the next link: sequence guard, back-link, quantized timestamp,
    /// canonical payload encoding, chained hash. Pure with respect to storage
    /// — the caller decides which medium (primary, reserve, none) the link
    /// must reach before `finishAppend` admits it to the chain.
    private func link(_ payload: AuditEntry) throws -> ChainedEntry {
        // Overflow-checked, and capped strictly below the store's honest
        // maximum: past that bound the chain can no longer number entries, so
        // the append fails closed (throws — on the gate's durable path that
        // denies lethal-trifecta actions) rather than trapping the process or
        // minting a sequence the next launch must reject as tamper.
        let (seq, seqOverflowed) = baseSequence.addingReportingOverflow(UInt64(chain.count))
        guard !seqOverflowed, seq < AuditChainStore.maxHonestValue else {
            throw AuditStoreError.io(
                "audit chain sequence space exhausted — refusing to append (fail closed)")
        }
        let prev = chain.last?.hash ?? basePrev
        // Quantize to whole seconds: the link timestamp is hashed via its raw
        // bit pattern but exported as ISO-8601 (whole seconds), so fractional
        // seconds would make an exported chain fail re-verification off-device.
        let ts = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
        let payloadData: Data
        do {
            payloadData = try encoder.encode(payload)
        } catch {
            // Hashing an empty fallback would durably record an entry whose
            // payload silently vanished — refuse instead.
            throw AuditStoreError.io("could not encode audit entry: \(error)")
        }
        let hash = ChainedEntry.computeHash(sequence: seq, timestamp: ts, payloadData: payloadData, prevHash: prev)
        return ChainedEntry(sequence: seq, timestamp: ts, payload: payload, prevHash: prev, hash: hash)
    }

    /// Mirror a store append's retention pruning into the in-memory chain so
    /// memory and disk agree.
    private func applyStoreEffect(_ effect: AuditChainStore.AppendEffect) {
        guard effect.evictedEntries > 0 else { return }
        let evicted = min(effect.evictedEntries, chain.count)
        guard evicted > 0 else { return }
        basePrev = chain[evicted - 1].hash
        // Cannot exceed the sequence bound `link` enforced — saturating
        // anyway so no future refactor can turn this into a trap.
        baseSequence.addSaturating(UInt64(evicted))
        chain.removeFirst(evicted)
    }

    /// Admit a medium-committed link to the chain and queue its head for the
    /// anchor sink.
    private func finishAppend(_ entry: ChainedEntry) {
        chain.append(entry)
        if store == nil, chain.count > Self.maxInMemoryEntries {
            // Same eviction mirror as rotation: advance the base so the
            // retained chain still links back to the pruned head and keeps
            // its true sequence coordinates. `evicted` is always ≥ 1 here and
            // bounded by the count, so the subscript is safe; the sequence
            // advance cannot exceed the bound `link` enforced — saturating
            // anyway so no refactor can make it trap.
            let evicted = chain.count - Self.maxInMemoryEntries
            basePrev = chain[evicted - 1].hash
            baseSequence.addSaturating(UInt64(evicted))
            chain.removeFirst(evicted)
        }
        if anchorSink != nil {
            // Buffer instead of awaiting the sink inline. Awaiting inline had
            // two failure modes: a dead sink endpoint hung every appending
            // caller (which can sit on the action-gating path), and two
            // reentrant appends could complete their sink calls out of order —
            // regressing the remote anchor to a stale head, which would let
            // truncation of the newest entries pass verification.
            anchorBuffer.append(entry)
            if anchorBuffer.count > anchorBufferLimit {
                anchorBuffer.removeFirst(anchorBuffer.count - anchorBufferLimit)
            }
            if anchorDrain == nil {
                // Weak: a hung sink must not keep a per-instance log alive
                // forever through its own drain task.
                anchorDrain = Task { [weak self] in await self?.drainAnchorBuffer() }
            }
        }
    }

    // MARK: - Durability degradation ladder (see AuditDurability.swift)

    /// Whether appends currently commit to the primary store or to the
    /// emergency reserve. Read it at launch to detect an episode resumed
    /// from a previous process, and after any
    /// ``AuditDurabilityEvent/Kind/degradationBegan`` notification for the
    /// live counts.
    public func durabilityStatus() -> AuditDurabilityStatus {
        guard let episode = degradationEpisode else { return .normal }
        return .degraded(AuditDurabilityDegradation(
            startedAt: episode.startedAt,
            failureClass: episode.failureClass,
            triggerDetail: episode.triggerDetail,
            reservedEntries: reserve?.pending.count ?? 0,
            reserveCapacityEntries: reserve?.capacityEntries ?? 0,
            unreservedEntries: episode.unreservedCount))
    }

    /// Tier 1 → Tier 2: the primary refused a write it should have taken.
    /// Chain an episode-start record and the caller's entry into the reserve;
    /// if even the reserve cannot hold the START record, this is already the
    /// last rung and the whole append throws (the episode stays active so
    /// later appends keep probing the primary).
    private func beginDegradedEpisode(
        trigger: AuditStoreError, errnoValue: Int32?, payload: AuditEntry
    ) throws -> ChainedEntry {
        guard let reserve else {
            // No reserve (disabled policy, or the region could not be
            // prepared): the pre-ladder binary behavior, with the absence
            // named so the denial is still actionable.
            if let reason = reserveUnavailableReason {
                throw AuditStoreError.durabilityExhausted(
                    "primary audit store append failed (\(Self.describe(trigger))) and no "
                        + "emergency reserve is available (\(reason)). "
                        + Self.tier3Remediation)
            }
            throw trigger
        }
        let episode = DegradationEpisode(
            startedAt: Date(),
            failureClass: AuditWriteFailureClassifier.classify(errnoValue: errnoValue),
            triggerDetail: Self.describe(trigger),
            reservedCount: 0,
            unreservedCount: 0,
            flushBlockedBy: nil,
            resumedAfterRelaunch: false)
        // Active from here even if the reserve write below fails: subsequent
        // appends must keep probing the primary instead of re-entering this
        // path as a fresh first failure.
        degradationEpisode = episode
        // The loud host-facing event fires UNCONDITIONALLY, before the start
        // record is attempted: it is alerting, not evidence, and the case
        // where the reserve is dead on arrival is exactly the one that most
        // needs the alert.
        onDurabilityEvent?(AuditDurabilityEvent(
            kind: .degradationBegan,
            detail: "primary audit store unwritable (\(episode.triggerDetail); classified "
                + "\(episode.failureClass.rawValue)) — entries now commit to the emergency "
                + "reserve (capacity \(reserve.capacityEntries) entries); actions continue"))
        do {
            let startEntry = try link(Self.degradationBeganEntry(episode: episode))
            try reserve.append(startEntry)
            finishAppend(startEntry)
            degradationEpisode?.reservedCount.addSaturating(1)
        } catch let failure as EmergencyAuditReserve.Failure {
            throw refuse(failure)
        }
        return try appendDegraded(payload)
    }

    /// Tier 2: commit the entry to the reserve, marked degraded-durability in
    /// its hash-covered provenance. Throws the Tier-3 error when the reserve
    /// is exhausted or unwritable.
    private func appendDegraded(_ payload: AuditEntry) throws -> ChainedEntry {
        guard let reserve else {
            // Unreachable by construction (an episode only activates with a
            // reserve, except the no-reserve path which throws before this) —
            // fail closed if a refactor ever breaks that.
            throw AuditStoreError.durabilityExhausted(
                "degraded append with no emergency reserve. " + Self.tier3Remediation)
        }
        // The mark rides IN the hashed payload, so it cannot later be
        // stripped without breaking the chain — degraded durability is
        // honest, permanent evidence, not an ephemeral flag.
        let annotated = AuditEntry(
            timestamp: payload.timestamp,
            intentName: payload.intentName,
            capabilities: payload.capabilities,
            incomingTrust: payload.incomingTrust,
            disposition: payload.disposition,
            injectionSignals: payload.injectionSignals,
            provenance: payload.provenance + [
                "audit-durability: degraded — committed to the emergency reserve "
                    + "(primary audit store unwritable at decision time)"
            ],
            outcome: payload.outcome)
        let entry = try link(annotated)
        do {
            try reserve.append(entry)
        } catch let failure as EmergencyAuditReserve.Failure {
            throw refuse(failure)
        }
        degradationEpisode?.reservedCount.addSaturating(1)
        finishAppend(entry)
        return entry
    }

    /// Convert a reserve refusal into the thrown error, keeping the episode's
    /// bookkeeping honest: `entryTooLarge` is an ENTRY-specific refusal — the
    /// primary enforces the identical cap, so this entry was never storable
    /// on any medium and is NOT an outage casualty (mirrors the non-degraded
    /// path's entry-rejected rethrow); everything else is the Tier-3 rung and
    /// counts on `unreservedCount`. Saturating: a pinned counter still reads
    /// "entries were refused", which is all it promises.
    private func refuse(_ failure: EmergencyAuditReserve.Failure) -> AuditStoreError {
        if case .entryTooLarge(let bytes) = failure {
            return .io("entry payload (\(bytes) bytes) exceeds the record size cap")
        }
        if !recordingHousekeeping {
            degradationEpisode?.unreservedCount.addSaturating(1)
        }
        return durabilityExhausted(failure)
    }

    /// Tier 2 → Tier 1: probe the primary and, the moment it accepts, flush
    /// the reserve IN ORDER (the entries were chained normally — continuity
    /// was never broken, only the medium degraded), close the episode with a
    /// first-class `.securityEvent` record, and reclaim the reserve region.
    /// Any failure along the way leaves the episode active; the next append
    /// probes again.
    private func attemptPrimaryRecovery() {
        guard let store, let reserve, let episode = degradationEpisode else { return }
        while let entry = reserve.pending.first {
            // ANY refusal — store-level or entry-level — stops the flush and
            // leaves the episode active. Nothing pending is ever discarded.
            //
            // An entry-specific rejection is unreachable here by construction
            // (the reserve enforces the primary's own payload cap, the
            // adoption path enforces contiguity, and the encoder is
            // deterministic), so this branch is defense-in-depth — and it is
            // written to be SAFE when the construction argument fails, not
            // merely to keep moving. An earlier version dropped the rejected
            // entry and continued, on the reasoning that one unacceptable
            // entry should not wedge the episode. Mechanically there is no
            // such thing as ONE entry here: `AuditChainStore.append` refuses
            // unless `entry.sequence == nextSequence`, and `nextSequence`
            // advances only on a SUCCESSFUL append — so dropping k leaves the
            // store still expecting k, entry k+1 fails the same guard, and
            // the loop drains the entire reserve into nothing. The episode-end
            // record was then sequence-rejected too, its `try?` swallowed the
            // failure, `degradationEpisode` was never cleared, and every later
            // `append` returned SUCCESS to the caller while writing nothing
            // durable, for the life of the process. Silent unbounded evidence
            // loss, in the one subsystem whose whole purpose is that evidence
            // is not silently lost.
            //
            // Staying degraded is the strictly better failure. The entries
            // survive; the reserve keeps filling; and the ladder ends where it
            // was designed to end — at the Tier-3 `durabilityExhausted`
            // denial, which is loud, specific, and fail-closed. Renumbering
            // the pending entries to the store's actual `nextSequence` was the
            // alternative and is rejected: reserve entries are already chained,
            // so renumbering rewrites evidence bytes to make them acceptable,
            // which is the one thing an audit chain must never do to itself.
            let effect: AuditChainStore.AppendEffect
            do {
                effect = try store.append(entry)
            } catch let failure as AuditChainStore.AppendFailure where failure.isEntryRejected {
                degradationEpisode?.flushBlockedBy =
                    "the primary rejected reserve entry #\(entry.sequence) on its own terms; "
                    + "the flush stopped there and nothing pending was discarded"
                return
            } catch {
                return
            }
            applyStoreEffect(effect)
            reserve.markOldestFlushed()
            degradationEpisode?.flushBlockedBy = nil
        }
        // Every reserved entry is on the primary. Close the episode — its
        // record must ALSO reach the primary before the episode is over, so
        // a flake here just keeps us degraded with an empty reserve.
        guard let endEntry = try? link(Self.degradationEndedEntry(episode: episode)),
              let effect = try? store.append(endEntry) else { return }
        applyStoreEffect(effect)
        finishAppend(endEntry)
        // Reclamation is housekeeping: if it fails, the already-flushed bytes
        // linger and are deduplicated (or reclaimed) at the next launch.
        try? reserve.reset()
        degradationEpisode = nil
        onDurabilityEvent?(AuditDurabilityEvent(
            kind: .degradationEnded,
            detail: "primary audit store recovered — \(episode.reservedCount) reserve-committed "
                + "entr\(episode.reservedCount == 1 ? "y" : "ies") flushed in order; episode "
                + "began \(episode.startedAt.formatted(.iso8601))"))
    }

    /// The specific, actionable Tier-3 error. Names the outage, its
    /// classification and duration, the reserve state, and the remediation —
    /// this string is what reaches the developer inside
    /// `TainlockError.auditUnavailable`.
    private func durabilityExhausted(_ failure: EmergencyAuditReserve.Failure) -> AuditStoreError {
        var outage: String
        if let episode = degradationEpisode {
            outage = "the primary audit store has been unwritable since "
                + "\(episode.startedAt.formatted(.iso8601)) "
                + "(\(episode.triggerDetail); classified \(episode.failureClass.rawValue))"
            if let blocked = episode.flushBlockedBy {
                outage += ". The last recovery probe stopped mid-flush: \(blocked)"
            }
        } else {
            outage = "the primary audit store is unwritable"
        }
        switch failure {
        case .exhausted(let pendingEntries, let usedBytes):
            return .durabilityExhausted(
                "emergency audit reserve exhausted "
                    + "(\(pendingEntries)/\(reserve?.capacityEntries ?? 0) entries, "
                    + "\(usedBytes)/\(reserve?.capacityBytes ?? 0) bytes) and \(outage). "
                    + Self.tier3Remediation)
        case .unwritable(let detail):
            return .durabilityExhausted(
                "emergency audit reserve write failed (\(detail)) and \(outage). "
                    + Self.tier3Remediation)
        case .entryTooLarge(let bytes):
            // Routed to the entry-specific rethrow in `refuse` before this is
            // reachable; spelled out so the switch stays exhaustive and any
            // future path through here still refuses with the honest cause.
            return .io("entry payload (\(bytes) bytes) exceeds the record size cap")
        }
    }

    private static let tier3Remediation =
        "Lethal-trifecta actions are denied fail-closed until an audit medium recovers; "
        + "non-trifecta actions continue with in-memory records only. Remediation: free disk "
        + "space, restore the audit directory and its protection class, or relaunch the app to "
        + "recover a wedged store — the reserve flushes automatically once the primary accepts "
        + "writes again."

    private static func describe(_ error: AuditStoreError) -> String {
        switch error {
        case .io(let detail): return detail
        case .tamperEvident(let detail): return "tamper-evident: \(detail)"
        case .unsupportedFormat(let detail): return "unsupported format: \(detail)"
        case .notPersistent: return "store is not persistent"
        case .durabilityExhausted(let detail): return detail
        }
    }

    /// The first-class episode-start record — a synthetic `.securityEvent`
    /// chained at the exact position degradation began, so the gap in
    /// primary-store coverage is visible and explainable to an auditor.
    private static func degradationBeganEntry(episode: DegradationEpisode) -> AuditEntry {
        AuditEntry(
            timestamp: Date(),
            intentName: "tainlock.audit.durability-degradation",
            capabilities: 0,
            incomingTrust: .trusted, // library-authored content, not an action input
            disposition: "security-event",
            injectionSignals: [],
            provenance: [
                "durability-degradation: began — primary audit store append failed: "
                    + "\(episode.triggerDetail) (classified \(episode.failureClass.rawValue))",
                "entries from here commit to the bounded emergency reserve (degraded "
                    + "durability, marked per entry) until the primary recovers; actions "
                    + "continue — fail-closed denial is reserved for reserve exhaustion",
            ],
            outcome: .securityEvent)
    }

    /// The first-class episode-end record: start, end (this entry's own
    /// timestamp), and entry count — the durability gap, bounded and
    /// explained in the same evidence stream an auditor already reads.
    private static func degradationEndedEntry(episode: DegradationEpisode) -> AuditEntry {
        var notes = [
            "durability-degradation: ended — primary store writable again; "
                + "\(episode.reservedCount) reserve-committed "
                + "entr\(episode.reservedCount == 1 ? "y" : "ies") flushed in order with "
                + "chain continuity intact",
            "episode began \(episode.startedAt.formatted(.iso8601))"
                + (episode.resumedAfterRelaunch ? " (resumed after relaunch)" : "")
                + "; trigger: \(episode.triggerDetail) "
                + "(classified \(episode.failureClass.rawValue))",
        ]
        if episode.unreservedCount > 0 {
            notes.append(
                "\(episode.unreservedCount) entr\(episode.unreservedCount == 1 ? "y" : "ies") "
                    + "could not be committed even to the reserve during this episode — each "
                    + "was refused fail-closed (lethal-trifecta actions denied; non-trifecta "
                    + "actions proceeded with in-memory records only)")
        }
        return AuditEntry(
            timestamp: Date(),
            intentName: "tainlock.audit.durability-degradation",
            capabilities: 0,
            incomingTrust: .trusted, // library-authored content, not an action input
            disposition: "security-event",
            injectionSignals: [],
            provenance: notes,
            outcome: .securityEvent)
    }

    /// The emergency reserve could not be prepared at launch: the ladder is
    /// collapsed to its binary form and the developer deserves to know BEFORE
    /// an outage turns that into denied actions.
    private static func reserveUnavailableEntry(reason: String) -> AuditEntry {
        AuditEntry(
            timestamp: Date(),
            intentName: "tainlock.audit.durability-reserve",
            capabilities: 0,
            incomingTrust: .trusted, // library-authored content, not an action input
            disposition: "security-event",
            injectionSignals: [],
            provenance: [
                "durability-reserve: unavailable — the emergency reserve region could not be "
                    + "prepared at launch: \(reason)",
                "the durability ladder is collapsed to its binary form: the FIRST primary-store "
                    + "write failure now denies lethal-trifecta actions fail-closed",
            ],
            outcome: .securityEvent)
    }

    /// Reserve content was set aside instead of adopted. Someone should see
    /// this: on an honest device it means crash debris, and on a compromised
    /// one it means something wrote the (deliberately unprotected) region.
    /// The lead-in is deliberately neutral — this covers both a hard
    /// quarantine (content that contradicts or does not extend the chain) and
    /// a presumed-long-flushed drop below the retained window, which an
    /// honest crash plus rotation can produce; the notice itself says which.
    private static func reserveQuarantinedEntry(notice: String) -> AuditEntry {
        AuditEntry(
            timestamp: Date(),
            intentName: "tainlock.audit.durability-reserve",
            capabilities: 0,
            incomingTrust: .trusted, // library-authored content, not an action input
            disposition: "security-event",
            injectionSignals: [],
            provenance: [
                "durability-reserve: content set aside at launch, never adopted — "
                    + bounded(notice),
                "the reserve region is unprotected by design (it must accept entries before "
                    + "first unlock), so its content is checked for LINKAGE to the recovered "
                    + "chain, never authenticated; preserved bytes are evidence to inspect, "
                    + "not a verdict",
            ],
            outcome: .securityEvent)
    }

    /// A file in the audit directory that could not be linked to the chain and
    /// was set aside so the store could still open.
    ///
    /// This exists because refusing to open was itself a security failure. A
    /// planted `segment-00000009.tainlockaudit`, a symlink at a segment name,
    /// or a FIFO at the writer-lock path made construction throw on EVERY
    /// subsequent launch — and with no store, every lethal-trifecta action is
    /// denied fail-closed, permanently, by anyone who can write one file into
    /// that directory. The bytes are preserved and the anomaly is recorded HERE,
    /// in the chain that continues, which is more than a store that will not
    /// open can tell anyone.
    ///
    /// What this does NOT relax: a hash or back-link break inside the recovered
    /// chain is still fatal. Only files that could not be linked at all are set
    /// aside.
    private static func storeQuarantinedEntry(notice: String) -> AuditEntry {
        AuditEntry(
            timestamp: Date(),
            intentName: "tainlock.audit.store-quarantine",
            capabilities: 0,
            incomingTrust: .trusted, // library-authored content, not an action input
            disposition: "security-event",
            injectionSignals: [],
            provenance: [
                "audit-store: a file in the audit directory could not be linked to the "
                    + "recovered chain and was set aside at launch — " + bounded(notice),
                "an unlinkable file is not evidence this store wrote; refusing to open over "
                    + "one would let anyone who can write this directory deny every "
                    + "lethal-trifecta action permanently. Tamper INSIDE the recovered chain "
                    + "remains fatal and is reported separately.",
            ],
            outcome: .securityEvent)
    }

    /// Keep a library-authored detail string from growing an audit record
    /// without bound (a path, an errno description, a quarantine reason).
    private static func bounded(_ text: String, limit: Int = 400) -> String {
        text.count <= limit ? text : String(text.prefix(limit)) + "… (truncated)"
    }

    /// TEST SEAM — internal on purpose (reachable only via `@testable`).
    /// Forces the primary store's next appends to fail, so the degradation
    /// ladder is provable without a real disk-full/locked-file outage.
    func failPrimaryAppendsForTesting(count: Int, errnoValue: Int32) {
        store?.failAppendsForTesting(count: count, errnoValue: errnoValue)
    }

    /// TEST SEAM — internal on purpose (reachable only via `@testable`).
    /// Forces the primary store's next appends to fail as `entryRejected`
    /// rather than as an outage, so `attemptPrimaryRecovery`'s handling of
    /// the entry-specific arm is provable. That branch is defense-in-depth
    /// against a construction argument (see its comment); a branch nobody
    /// has watched run is a claim, and this one was WRONG for as long as
    /// nobody could run it.
    func rejectPrimaryAppendsForTesting(count: Int) {
        store?.rejectAppendsForTesting(count: count)
    }

    /// TEST SEAM — hands an already-linked entry DIRECTLY to the primary
    /// store, bypassing `link`'s bookkeeping, so the store's defense-in-depth
    /// refusal of a mis-numbered entry is provable. Never touches the chain.
    func forcePrimaryStoreAppendForTesting(_ entry: ChainedEntry) throws {
        guard let store else { throw AuditStoreError.notPersistent }
        do {
            _ = try store.append(entry)
        } catch let failure as AuditChainStore.AppendFailure {
            switch failure {
            case .entryRejected(let error), .storeUnavailable(let error, _):
                throw error
            }
        }
    }

    /// Feed buffered heads to the sink one at a time, in order, until the
    /// buffer empties or the sink is unconfigured. Exactly one drain task
    /// exists at a time; append(_:) starts one only when none is running,
    /// and both run on the actor, so there are no lost wakeups.
    private func drainAnchorBuffer() async {
        while let sink = anchorSink, !anchorBuffer.isEmpty {
            let entry = anchorBuffer.removeFirst()
            await sink(entry)
        }
        anchorDrain = nil
    }

    /// Await delivery of every head queued so far — call before an orderly
    /// shutdown or backgrounding so the newest entries are anchored and their
    /// truncation would be detectable. Heads appended while a delivery is in
    /// flight are anchored too. Honest limit: this waits on the sink, so a
    /// hung sink hangs this call as well — bound it with your own timeout if
    /// the shutdown path cannot block.
    public func waitForAnchorDeliveries() async {
        while let drain = anchorDrain {
            await drain.value
        }
    }

    /// Re-verify the whole chain. O(n), cheap. Run on launch and before export.
    ///
    /// Pass `againstAnchorHead` with a head previously shipped off-device to catch
    /// the documented attack (a full forward rewrite that passes *local* checks):
    /// an internally-consistent chain whose head differs from the anchor returns
    /// ``ChainVerification/divergedFromAnchor(atSequence:)``.
    public func verify(againstAnchorHead anchorHead: String? = nil) -> ChainVerification {
        Self.verify(
            chain, startingPrev: basePrev, startingSequence: baseSequence,
            againstAnchorHead: anchorHead)
    }

    /// Pure verification over an explicit chain. The instance method is a thin
    /// wrapper over this; exposing it lets callers (and tests) verify a chain
    /// snapshot — e.g. one that has been tampered with — without the actor's
    /// private state. Uses the same canonical encoding as ``append(_:)``.
    ///
    /// `startingPrev` is the hash the FIRST entry must link back to: `""` for
    /// a chain that begins at genesis (the default), or the pruned
    /// predecessor's head for a rotated persistent chain / a packet exported
    /// from one. `startingSequence` offsets the reported `atSequence`
    /// coordinates the same way, so a break in a rotated chain names the
    /// sequence an analyst can actually find in the entries — not an array
    /// index that collides with pruned history.
    static func verify(
        _ chain: [ChainedEntry],
        startingPrev: String = "",
        startingSequence: UInt64 = 0,
        againstAnchorHead anchorHead: String? = nil
    ) -> ChainVerification {
        let encoder = Self.makeEncoder()
        // `startingSequence` can be self-asserted (a packet's first entry
        // sequence); reported coordinates must saturate rather than trap on a
        // hostile near-max value. They are reporting-only — position, not
        // sequence, is the load-bearing coordinate downstream.
        func coordinate(_ offset: Int) -> UInt64 {
            let (sum, overflow) = startingSequence.addingReportingOverflow(UInt64(offset))
            return overflow ? .max : sum
        }
        var prev = startingPrev
        for (i, e) in chain.enumerated() {
            // An encode failure is NOT an empty payload. Substituting `Data()`
            // recomputes the hash over a DIFFERENT PREIMAGE than the appender
            // could ever have produced — `link` refuses to append on exactly
            // this failure, for exactly this reason — so an entry whose stored
            // hash happened to equal `computeHash(seq, ts, Data(), prev)` would
            // verify clean with its payload never hashed at all. A verifier that
            // cannot reproduce the preimage has not verified anything; the only
            // honest verdict is broken.
            guard let payloadData = try? encoder.encode(e.payload) else {
                return .broken(atSequence: coordinate(i),
                               reason: "entry payload could not be re-encoded for verification")
            }
            let recomputed = ChainedEntry.computeHash(
                sequence: e.sequence, timestamp: e.timestamp, payloadData: payloadData, prevHash: prev)
            if e.prevHash != prev {
                return .broken(atSequence: coordinate(i), reason: "prevHash mismatch")
            }
            if e.hash != recomputed {
                return .broken(
                    atSequence: coordinate(i),
                    reason: "hash mismatch — entry was modified")
            }
            prev = e.hash
        }
        // If we have an external anchor, the local head MUST match it. An empty
        // chain compares as its starting head (the same tainlock head() and
        // exports use) rather than skipping the check — otherwise wiping the
        // chain to nothing would pass against any anchor, and truncation-to-
        // zero is exactly the edit this check exists to catch (fail closed).
        if let anchor = anchorHead, anchor != (chain.last?.hash ?? startingPrev) {
            return .divergedFromAnchor(atSequence: coordinate(chain.count))
        }
        return .valid(entries: chain.count)
    }

    /// An immutable snapshot of the current chain (for export, inspection, or
    /// out-of-actor verification via ``verify(_:againstAnchorHead:)``).
    public func snapshot() -> [ChainedEntry] { chain }

    /// What ``exportEvidence()`` produces: the full chain, its head, and — when
    /// a signer is configured — a head signature verifiable offline, plus
    /// which backend produced it.
    ///
    /// The `signingBackend` and `publicKey` fields are SELF-ASSERTED by
    /// whoever built the packet. An honest exporter that degraded to software
    /// signing says so here — that is the downgrade visibility this type
    /// provides. Against a forger, these fields prove nothing until the
    /// verifier pins the key: compare `publicKey` to one recorded
    /// out-of-band, or use
    /// ``hasValidHeadSignature(trustedPublicKey:expectedBackend:)``.
    ///
    /// The signature covers ONLY the head bytes. `exportedAt` and
    /// `deviceIntegrity` are NOT signed, so a stale genuine packet can be
    /// re-dated and replayed — hiding every entry appended since — and still
    /// pass both signature checks and `verifyChain()`. Freshness comes from
    /// one place only: comparing `head` against the latest externally
    /// anchored head. No field of this type establishes it.
    public struct EvidencePacket: Codable, Sendable {
        public let entries: [ChainedEntry]
        public let head: String
        /// The hash the FIRST entry links back to: `nil`/`""` for a chain
        /// that begins at genesis; the pruned predecessor's head for a packet
        /// exported from a rotated persistent log (whose oldest retained
        /// segment committed to it). Absent in packets exported by builds
        /// that predate rotation — those always began at genesis.
        ///
        /// Self-asserted, like every field here: a packet claiming a
        /// `priorHead` is claiming that older history was retained out of it,
        /// and `verifyChain()` can only check internal consistency above that
        /// claim. Whether the claimed prior history ever existed — and
        /// whether this packet is FRESH — remains the external anchor's call.
        public let priorHead: String?
        /// Base64 signature over the UTF-8 bytes of `head`, or `nil` if no
        /// signer was configured.
        public let signature: String?
        /// Which algorithm/key-storage produced `signature`; `software` is
        /// weaker evidence than `secureEnclave`. Self-asserted — see the
        /// type docs.
        public let signingBackend: SigningBackend?
        /// Base64 of the signer's encoded public key (X9.63 for P-256, raw
        /// for Ed25519).
        public let publicKey: String?
        /// Best-effort hardware integrity assertion; `nil` whenever the hook
        /// is absent, failed, or timed out. Verified server-side, not here.
        /// Covers the chain head only — not this packet or its date — and is
        /// strippable, since it sits outside the head signature.
        public let deviceIntegrity: DeviceIntegrityAssertion?
        /// When the packet was exported. Outside the head signature — never
        /// a freshness proof (see the type docs).
        public let exportedAt: Date

        /// Offline check that `signature` verifies over `head` with the
        /// packet's OWN embedded key and backend. `false` for unsigned or
        /// malformed packets.
        ///
        /// This is an integrity/format check, NOT device binding: the
        /// embedded `publicKey` and `signingBackend` are self-asserted, so a
        /// forger who signs with their own key and labels it however they like
        /// passes this check. To trust who signed, use
        /// ``hasValidHeadSignature(trustedPublicKey:expectedBackend:)`` with a
        /// key you recorded out-of-band (at enrollment, via your anchor
        /// backend).
        public func hasValidHeadSignature() -> Bool {
            guard let signature, let signingBackend, let publicKey,
                  let sig = Data(base64Encoded: signature),
                  let key = Data(base64Encoded: publicKey) else { return false }
            return signingBackend.isValidSignature(sig, for: Data(head.utf8), publicKey: key)
        }

        /// The strict variant: verifies the head signature against a key and
        /// backend the verifier ALREADY trusts, ignoring what the packet
        /// claims about itself. Fails closed — an unsigned packet, an
        /// embedded key that differs from the pinned one, or a backend
        /// mismatch (e.g. a packet labelled Enclave-signed when you enrolled
        /// an Enclave key but this signature is not from it) all return
        /// `false`. This is the check that makes downgrades visible.
        public func hasValidHeadSignature(
            trustedPublicKey: Data, expectedBackend: SigningBackend
        ) -> Bool {
            guard let signature, let sig = Data(base64Encoded: signature),
                  signingBackend == expectedBackend,
                  let embedded = publicKey.flatMap({ Data(base64Encoded: $0) }),
                  embedded == trustedPublicKey else { return false }
            return expectedBackend.isValidSignature(sig, for: Data(head.utf8), publicKey: trustedPublicKey)
        }

        /// Re-verify the embedded chain link-by-link AND that it terminates at
        /// the packet's claimed `head`. This is what a third-party assessor
        /// runs after ``hasValidHeadSignature()``: the signature binds the
        /// head, this binds the entries to the head. The first entry must
        /// link back to ``priorHead`` (genesis `""` when absent).
        public func verifyChain() -> ChainVerification {
            SecureAuditLog.verify(
                entries,
                startingPrev: priorHead ?? "",
                // The base for reported coordinates is the first entry's own
                // (hash-covered) sequence claim — for an honest packet that
                // is the true offset; a first entry that lies about it
                // breaks the chain at that very entry anyway.
                startingSequence: entries.first?.sequence ?? 0,
                againstAnchorHead: head)
        }
    }

    /// Export a signed evidence packet for diligence / a third-party assessor.
    ///
    /// Signs the current chain HEAD only — each entry is already committed to
    /// the head through the hash chain, so one signature covers the history at
    /// export time without per-append signing cost. If the signer itself
    /// throws, so does this method: a signing failure must not silently
    /// produce an unsigned-but-plausible packet.
    public func exportEvidence() async throws -> Data {
        // Snapshot entries and head together, BEFORE any suspension: the actor
        // is reentrant, so an append landing during the attestation await
        // would otherwise pair a longer chain with an already-signed older
        // head and make an honest packet fail its own verifyChain().
        let entries = chain
        let priorHead = basePrev
        let head = entries.last?.hash ?? priorHead
        var signature: String?
        var backend: SigningBackend?
        var publicKey: String?
        if let signer {
            signature = try signer.signature(for: Data(head.utf8)).base64EncodedString()
            backend = signer.backend
            publicKey = signer.publicKey.base64EncodedString()
        }
        let packet = EvidencePacket(
            entries: entries, head: head, priorHead: priorHead, signature: signature,
            signingBackend: backend, publicKey: publicKey,
            deviceIntegrity: await bestEffortAttestation(head: head),
            exportedAt: Date())
        let enc = Self.makeEncoder()
        enc.outputFormatting.insert(.prettyPrinted)
        return try enc.encode(packet)
    }

    /// Decode a packet produced by ``exportEvidence()`` (matching date
    /// strategy), so verifiers don't have to guess the wire format.
    public static func decodeEvidence(_ data: Data) throws -> EvidencePacket {
        try makeDecoder().decode(EvidencePacket.self, from: data)
    }

    /// Run the configured attestor without letting it stall an export past the
    /// deadline. Deliberately NOT a task group — a group joins all children
    /// before returning, so a hook that ignores cancellation (a completion-
    /// handler network call bridged through a continuation, the natural
    /// App Attest shape) would hold the export for its full duration. Instead,
    /// whichever of {attestor, deadline} claims the latch first resumes the
    /// export; a late attestor is cancelled as a courtesy, left to finish in
    /// the background, and its result is discarded. A `nil` here is normal,
    /// not an error (see the protocol docs).
    private func bestEffortAttestation(head: String) async -> DeviceIntegrityAssertion? {
        guard let attestor else { return nil }
        let deadline = attestationDeadline
        let headData = Data(head.utf8)
        let latch = FirstWinsLatch()
        var deadlineTask: Task<Void, Never>?
        let assertion = await withCheckedContinuation { continuation in
            let attestTask = Task {
                let assertion = await attestor.attest(chainHead: headData)
                if latch.claim() { continuation.resume(returning: assertion) }
            }
            deadlineTask = Task {
                try? await Task.sleep(for: deadline)
                if latch.claim() {
                    attestTask.cancel()
                    continuation.resume(returning: nil)
                }
            }
        }
        // If the attestor won, don't leave the watchdog sleeping out the rest
        // of its deadline. (A no-op when the watchdog itself resumed us.)
        deadlineTask?.cancel()
        return assertion
    }

    /// TEST SEAM — internal on purpose (reachable only via `@testable`).
    /// Repositions the chain's starting sequence so the sequence-exhaustion
    /// guard in ``append(_:)`` is provable without `Int64.max` real appends.
    func forceBaseSequenceForTesting(_ value: UInt64) { baseSequence = value }

    /// The chain head: the newest entry's hash, or — for a persistent log
    /// whose retained window is momentarily empty — the pruned predecessor's
    /// head. `""` only for a truly empty in-memory/genesis chain.
    public func head() -> String { chain.last?.hash ?? basePrev }
    /// Entries currently RETAINED (in memory, mirroring the retained
    /// segments); rotation-pruned history no longer counts here.
    public func count() -> Int { chain.count }
}

extension SecureAuditLog: DurableAuditing {
    /// The write-ahead seam for `AuditLog.setDurableStore(_:)`: appends to
    /// the chain and returns only once the entry is on stable media — the
    /// primary store, or (during a degradation episode) the bounded emergency
    /// reserve, which is still fsync'd stable media with the downgrade marked
    /// in the entry itself and raised as a security event. A throw here is
    /// therefore the LAST rung of the durability ladder, and it is what
    /// denies lethal-trifecta actions at the gate — see AuditDurability.swift.
    ///
    /// Fails closed on misconfiguration: a `SecureAuditLog` constructed
    /// WITHOUT persistence throws ``AuditStoreError/notPersistent`` rather
    /// than pretending memory is durable — wired into the gate, that surfaces
    /// immediately as denied lethal-trifecta actions instead of silently
    /// downgrading the evidence guarantee.
    public func commit(_ entry: AuditEntry) async throws {
        guard store != nil else { throw AuditStoreError.notPersistent }
        try await append(entry)
    }

    /// `true` exactly while a degradation episode is active — commits are
    /// landing on the emergency reserve (Tier 2), not the primary store. The
    /// projection of ``durabilityStatus()`` the gate reads to populate
    /// `PolicyContext.auditDurability` for `Rule.requiresDurableAudit(for:)`.
    /// Advisory (see the protocol requirement's docs): it never excuses a
    /// failed commit and never substitutes for one.
    public var isDurabilityDegraded: Bool {
        if case .degraded = durabilityStatus() { return true }
        return false
    }
}

/// One-shot latch for the attestation race: exactly one caller wins `claim()`.
///
/// `@unchecked Sendable` is justified the same way as `CanaryRegistry`: the
/// only mutable state, `claimed`, is read and written exclusively under
/// `lock`, and nothing mutable escapes. A lock-guarded class (not an actor)
/// because both racers must claim synchronously — an async claim would allow
/// both to suspend past each other and double-resume the continuation.
private final class FirstWinsLatch: @unchecked Sendable {
    private let lock = NSLock()
    private var claimed = false

    /// `true` for the first caller only.
    func claim() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if claimed { return false }
        claimed = true
        return true
    }
}
