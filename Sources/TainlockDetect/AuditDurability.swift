// SPDX-License-Identifier: Apache-2.0
//
//  AuditDurability.swift
//  TainlockDetect
//
//  The audit-durability DEGRADATION LADDER. The gate's rule is unchanged and
//  deliberately simple: an admitted lethal-trifecta action whose admission
//  record cannot be durably committed is denied fail-closed. What this file
//  changes is WHEN a commit "cannot" happen — fail-closed is the LAST rung,
//  not the first:
//
//    Tier 1  the primary segment store (AuditChainStore) — the normal path.
//    Tier 2  on a primary write failure, the entry is committed to a bounded,
//            PRE-ALLOCATED emergency reserve in the same directory (in-memory
//            mirror + a reserved on-disk region created at startup, so a full
//            disk cannot prevent the reserve from existing), marked
//            degraded-durability in its own hash-covered provenance, and a
//            loud one-time security event is raised. Actions CONTINUE.
//    Tier 3  only when the reserve is ALSO exhausted or unwritable does the
//            commit throw — and the gate then denies lethal-trifecta actions
//            with a specific, actionable reason (`.durabilityExhausted`).
//            Non-trifecta actions continue regardless (the gate's existing
//            below-the-trifecta-line rule).
//
//  RECOVERY. Every append during a degradation episode first probes the
//  primary; the moment it is writable again the reserve is flushed IN ORDER
//  (the entries were chained normally, so continuity was never broken — only
//  the storage medium degraded), a first-class episode record (start, end,
//  entry count) is appended as a `.securityEvent`, and the reserve region is
//  reclaimed. A crash mid-episode loses nothing the reserve had synced: the
//  next launch adopts the reserve's pending entries back into the chain and
//  flushes them on the first append.
//
//  HONEST LIMITS:
//   • Pre-allocation reserves space with `F_PREALLOCATE`, but APFS is
//     copy-on-write: an overwrite can still allocate fresh blocks, so a full
//     disk makes reserve exhaustion UNLIKELY, not impossible. A reserve write
//     that fails anyway is exactly the Tier-3 rung.
//   • The reserve file deliberately carries NO Data Protection class
//     (`FileProtectionType.none`): its whole purpose is to accept entries
//     when the class-C primary is blocked (before first unlock after boot).
//     The exposure is bounded — the reserve is small, short-lived, and
//     truncated after every flush into class-C storage — but entries sitting
//     in it are readable without first unlock. That trade is documented in
//     THREAT_MODEL.md.
//   • The transient/persistent classification is errno-based best effort and
//     colors evidence and error text ONLY — it never changes ladder behavior
//     (every failure class gets the reserve; Tier 3 is reached by reserve
//     state, not by classification).
//   • Degraded durability is still durability of ENTRIES, not of the
//     primary's guarantees: while degraded, rotation/retention do not run and
//     the reserve region is single-file (no segment cross-commitment). The
//     flush restores the full guarantee set.
//

import Foundation
import Tainlock

#if canImport(Darwin)
import Darwin
#endif

/// How large the emergency audit reserve may grow. The reserve exists so a
/// primary-store outage degrades durability instead of denying every
/// high-risk action; these bounds are HARD — the reserve never grows past
/// them, and exhausting them is the (deliberate, loud) Tier-3 fail-closed
/// rung.
///
/// **Guarantees:** the on-disk reserve region is created and pre-allocated at
/// construction time (best-effort on copy-on-write filesystems — see the
/// file-header limits) and never exceeds `maxBytes` of records or
/// `maxEntries` entries. **Does not guarantee:** durability beyond the bound
/// — the caps are the availability window, not an unlimited spill.
///
/// **Operational note:** these bounds are also what a LATER launch adopts
/// against. REDUCING them between launches can orphan a region a previous
/// process legitimately filled: entries beyond the new cap are preserved to a
/// sidecar and reported as a `.securityEvent`, but not adopted back into the
/// chain. Grow these values freely; shrink them only when no degradation
/// episode is outstanding (``SecureAuditLog/durabilityStatus()`` is `.normal`
/// and the region is empty).
public struct AuditReservePolicy: Sendable {
    /// Maximum entries held in the reserve. Clamped to `>= 0`; `0` disables
    /// the reserve entirely (the pre-ladder binary behavior: the FIRST
    /// primary failure is already the fail-closed rung).
    public let maxEntries: Int
    /// Maximum bytes of framed records in the reserve region. Clamped to
    /// `>= 0`.
    public let maxBytes: Int

    /// - Parameters:
    ///   - maxEntries: entry cap (default 256 — roughly one busy agent
    ///     session of decisions).
    ///   - maxBytes: byte cap for the pre-allocated region (default 512 KiB;
    ///     audit entries are typically a few hundred bytes framed).
    public init(maxEntries: Int = 256, maxBytes: Int = 512 << 10) {
        self.maxEntries = max(0, maxEntries)
        self.maxBytes = max(0, maxBytes)
    }

    public static let `default` = AuditReservePolicy()

    /// No reserve: restore the binary fail-closed behavior where the first
    /// uncommittable admission record denies lethal-trifecta actions.
    public static let disabled = AuditReservePolicy(maxEntries: 0, maxBytes: 0)

    var isEnabled: Bool { maxEntries > 0 && maxBytes > 0 }
}

/// Best-effort classification of a primary-store write failure, recorded in
/// the degradation episode's evidence and error text.
///
/// **Guarantees:** deterministic mapping from the observed errno. **Does not
/// guarantee:** ground truth about the outage — errnos are ambiguous (EPERM
/// is how a Data-Protection-blocked file surfaces on Apple platforms, but a
/// genuinely broken permission also reports EPERM). The classification NEVER
/// changes ladder behavior; it is evidence coloring only.
public enum AuditWriteFailureClass: String, Sendable, Codable {
    /// Likely to clear on its own: device locked before first unlock
    /// (Data Protection), interrupted/busy I/O, contention.
    case transient
    /// Needs intervention: disk full, read-only volume, permissions, a
    /// wedged or corrupted store, or any failure with no observable errno.
    case persistent
}

enum AuditWriteFailureClassifier {
    /// EPERM is deliberately `transient`: on Apple platforms it is the
    /// signature of a Data-Protection-blocked file (clears at first unlock).
    /// EAGAIN covers EWOULDBLOCK (same value on Darwin).
    static func classify(errnoValue: Int32?) -> AuditWriteFailureClass {
        guard let code = errnoValue else { return .persistent }
        switch code {
        case EINTR, EAGAIN, EBUSY, EDEADLK, ETIMEDOUT, EPERM:
            return .transient
        default:
            return .persistent
        }
    }
}

/// A live degradation episode, as reported by
/// ``SecureAuditLog/durabilityStatus()``.
public struct AuditDurabilityDegradation: Sendable, Equatable {
    /// When the primary store first refused (or, for an episode resumed
    /// after a relaunch, the oldest reserve entry's timestamp).
    public let startedAt: Date
    /// Best-effort classification of the triggering failure.
    public let failureClass: AuditWriteFailureClass
    /// The triggering failure, stringified. Library-authored text — never
    /// input content.
    public let triggerDetail: String
    /// Entries currently committed to the reserve and awaiting flush.
    public let reservedEntries: Int
    /// The reserve's entry capacity (`AuditReservePolicy.maxEntries`).
    public let reserveCapacityEntries: Int
    /// Entries that could not be committed even to the reserve during this
    /// episode (each was the Tier-3 rung: lethal-trifecta actions denied,
    /// non-trifecta actions proceeded with in-memory records only).
    public let unreservedEntries: Int
}

/// Whether the durable log is currently on its primary store or degraded to
/// the emergency reserve.
public enum AuditDurabilityStatus: Sendable, Equatable {
    /// Appends commit to the primary segment store (Tier 1). Also the state
    /// of an in-memory log, which has no primary to lose.
    case normal
    /// Appends commit to the emergency reserve (Tier 2); the primary is
    /// probed on every append and the reserve flushes the moment it recovers.
    case degraded(AuditDurabilityDegradation)
}

/// The loud, host-facing notification of a durability transition, delivered
/// to the handler configured via
/// ``SecureAuditLog/configure(signer:attestor:anchorSink:onDurabilityEvent:)``.
/// This callback is ALERTING, not evidence: the transition is also recorded in
/// the chain as a `.securityEvent` entry whenever any medium can hold it.
///
/// **Does not guarantee** a chain twin for every callback. `degradationBegan`
/// fires unconditionally — deliberately, since a reserve that is dead on
/// arrival is the case that most needs the alert — so if the reserve cannot
/// hold even the episode-start record, the alert has no matching chain entry.
/// The episode-end record then reports the refusals it caused, and a process
/// that dies mid-outage can leave the callback as the only trace.
public struct AuditDurabilityEvent: Sendable, Equatable {
    public enum Kind: String, Sendable {
        /// The primary store refused a write; entries now commit to the
        /// emergency reserve. Actions continue (degraded durability).
        case degradationBegan
        /// The primary store recovered; the reserve was flushed in order and
        /// the episode was recorded in the chain.
        case degradationEnded
    }
    public let kind: Kind
    /// Library-authored description of the transition (trigger, counts).
    public let detail: String
}

/// The Tier-2 medium: a bounded, pre-allocated, fsync'd spill region for
/// chained entries the primary store cannot currently accept. Internal by
/// design — the public surface is the policy, the status, and the event.
///
/// Not tamper-adjudicating: unlike segments, the reserve draws no
/// truncation-vs-tamper verdict. Anything in it that does not correctly LINK
/// to the recovered primary chain — contiguous sequences, matching back-
/// hashes — is QUARANTINED (copied aside, never adopted) — fail closed toward
/// "do not extend a history we cannot vouch for" without manufacturing tamper
/// alarms from a crash-torn emergency buffer. Content that verifiably
/// DUPLICATES the primary (the crash-between-flush-and-reset case) is simply
/// reclaimed; content dropped without being verifiable — entries below the
/// primary's retained window — is preserved to a sidecar first, so nothing
/// this code could not check is destroyed by the reclamation.
///
/// Preservation is bounded, not unlimited: see
/// ``AuditChainStore/maxSidecarsPerRegion``.
///
/// HONEST LIMIT: linkage is NOT authentication. The chain has no key, so the
/// adoption check distinguishes crash debris from a well-linked extension —
/// it cannot distinguish honest entries from ones forged by an adversary who
/// can write this file (which, being unprotected, is writable in more device
/// states than the class-C segments). That adversary already has the power
/// the threat model documents for the segments themselves (rewrite +
/// recompute); the defense is the same: the external anchor. See
/// THREAT_MODEL.md.
final class EmergencyAuditReserve {
    /// Why the reserve refused. `exhausted`/`unwritable` are the Tier-3 rung
    /// (`SecureAuditLog` converts them into the specific, actionable
    /// `.durabilityExhausted` error); `entryTooLarge` is an ENTRY-specific
    /// refusal, not an outage — the same cap the primary enforces, applied
    /// here so nothing the reserve acknowledges can later be refused by the
    /// primary at flush time (which would leave the episode unable to close).
    enum Failure: Error {
        case exhausted(pendingEntries: Int, usedBytes: Int)
        case unwritable(detail: String)
        case entryTooLarge(bytes: Int)
    }

    static let fileName = "emergency-reserve.tainlockreserve"

    let capacityEntries: Int
    let capacityBytes: Int
    let url: URL
    /// Set when construction or adoption moved content aside instead of
    /// adopting it. The owning log turns these into a `.securityEvent` chain
    /// entry, so a quarantine is not merely a sidecar file nobody is told
    /// about. Bounded — a launch performs at most a handful of quarantines.
    private(set) var quarantineNotices: [String] = []
    /// Whether the startup `F_PREALLOCATE` succeeded. Best-effort evidence
    /// coloring only (see the file-header limits).
    private(set) var preallocated = false
    /// Entries committed to the reserve and not yet flushed, oldest first.
    private(set) var pending: [ChainedEntry] = []

    private let directory: URL
    private let encoder: JSONEncoder
    private var fd: Int32 = -1
    /// Bytes of framed records currently in the file — includes entries
    /// already flushed to the primary but not yet reclaimed by `reset()`
    /// (reclamation happens once per episode, after a FULL flush; a partial
    /// flush leaves its bytes counted so the cap stays hard).
    private var usedBytes = 0
    /// Entries found on disk at construction, awaiting `adoptPending`.
    private var loaded: [ChainedEntry] = []
    private var wedged = false
    private var didPreserveRegion = false

    /// Opens (creating if absent) the reserve region, scans any entries a
    /// crash left in it (quarantining a torn tail), and pre-allocates the
    /// full region so it exists BEFORE any disk-full outage. Throws
    /// `AuditStoreError.io` when the region cannot be prepared at all — the
    /// owning log then runs without a reserve (binary behavior) rather than
    /// failing construction.
    init(directory: URL, policy: AuditReservePolicy) throws {
        self.capacityEntries = policy.maxEntries
        self.capacityBytes = policy.maxBytes
        self.encoder = SecureAuditLog.makeEncoder()
        self.directory = directory
        self.url = directory.appendingPathComponent(Self.fileName)

        // Two attempts, for the same reason `openRegion` retries: if the scan
        // itself refuses the region (it grew past the cap between the open and
        // the read — the file is writable by anyone who can write the
        // directory), displace it and start clean rather than spending the
        // whole launch with no ladder at all.
        var lastError: Error?
        for attempt in 0...1 {
            do {
                try prepareRegion(cap: policy.maxBytes)
                lastError = nil
                break
            } catch {
                lastError = error
                guard attempt == 0 else { break }
                guard (try? quarantinePath(reason: "reserve region could not be scanned: \(error)"))
                        != nil else { break }
            }
        }
        if let lastError { throw lastError }
        preallocate()
    }

    /// Open the region, apply its protection class, scan what a previous
    /// process left in it, and make its directory entry durable. Leaves `fd`
    /// closed and `-1` on any failure, so the caller may retry cleanly.
    private func prepareRegion(cap: Int) throws {
        fd = try openRegion(cap: cap)
        do {
            // NO protection class, deliberately: the reserve's purpose is to
            // stay writable when the class-C primary is Data-Protection
            // blocked (before first unlock). Bounded exposure — see the
            // file-header honest limits and THREAT_MODEL.md. Path-based
            // because Foundation exposes no fd-based equivalent; the fd above
            // has already established that this path is a regular file, and
            // an adversary who can swap it in the window between the two has
            // in-sandbox write access the whole file is scoped against.
            try Self.applyNoProtection(url)
            try scanExisting()
            // The region's DIRECTORY ENTRY must be durable, not just its
            // bytes: the store fsyncs the directory for every segment it
            // creates, and without the same step here a power cut could take
            // the whole reserve file — with every acknowledged Tier-2 entry
            // in it — while `append` had already promised stable media.
            try Self.fsyncDirectory(directory)
        } catch {
            close(fd)
            fd = -1
            throw error
        }
    }

    /// Open the region and judge it through the FD WE HOLD, never through its
    /// path. The reserve is the one deliberately unprotected, attacker-
    /// writable file in the audit directory, so every path-based check is a
    /// TOCTOU (and `attributesOfItem` does not even follow the final symlink,
    /// while `open`/`Data(contentsOf:)` do — checking a link's 119 bytes and
    /// then reading, truncating, or protection-classing its multi-gigabyte
    /// target is exactly the confusion this must not have).
    ///
    /// `O_NOFOLLOW` refuses a symlink outright; `S_IFREG` refuses a FIFO,
    /// device, or directory; the size comes from `fstat` on the open fd, so
    /// nothing can grow between the check and the read. Anything that is not
    /// a plausible reserve region is moved aside (preserved, never adopted,
    /// never read) and a fresh region is created in its place — one retry, so
    /// a hostile racer cannot spin this loop.
    private func openRegion(cap: Int) throws -> Int32 {
        for attempt in 0...1 {
            // `O_NONBLOCK` on the OPEN: `O_RDWR` on a FIFO happens not to block
            // on Darwin, but POSIX leaves that case explicitly UNDEFINED, and a
            // launch that parks forever in `open(2)` renders no verdict at all.
            // A defense against a planted file must not rest on undefined
            // behavior. Cleared below once the fd is known to be a regular
            // file, so the region's own reads and writes stay blocking.
            let opened = open(
                url.path,
                O_RDWR | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK,
                0o600)
            if opened < 0 {
                let code = errno
                // ELOOP: the path is a symlink. EISDIR/EOPNOTSUPP: not a
                // regular file. Both are plants or debris — never something
                // this writer produced.
                guard attempt == 0, code == ELOOP || code == EISDIR || code == EOPNOTSUPP else {
                    throw AuditStoreError.io("could not open emergency reserve: errno \(code)")
                }
                try quarantinePath(reason: "reserve path is not a regular file (errno \(code))")
                continue
            }
            var status = stat()
            guard fstat(opened, &status) == 0 else {
                let code = errno
                close(opened)
                throw AuditStoreError.io("could not stat emergency reserve: errno \(code)")
            }
            let isRegular = (status.st_mode & S_IFMT) == S_IFREG
            let fitsCap = status.st_size <= off_t(cap)
            if isRegular, fitsCap {
                let flags = fcntl(opened, F_GETFL)
                if flags >= 0 { _ = fcntl(opened, F_SETFL, flags & ~O_NONBLOCK) }
                return opened
            }
            close(opened)
            guard attempt == 0 else {
                throw AuditStoreError.io(
                    "emergency reserve could not be replaced with a usable region")
            }
            // An honest region never exceeds `maxBytes` (append enforces the
            // cap against the file's real extent), so an oversized one is a
            // plant or corruption — moved aside UNREAD.
            try quarantinePath(reason: isRegular
                ? "reserve is \(status.st_size) bytes (cap \(cap))"
                : "reserve is not a regular file")
        }
        throw AuditStoreError.io("could not open emergency reserve")
    }

    /// Move whatever currently occupies the reserve path aside, without
    /// reading, following, or truncating it.
    ///
    /// `rename(2)`, not `FileManager.moveItem`: rename moves the LINK itself
    /// (never follows it) and atomically REPLACES an existing destination,
    /// which is what `availableSidecarURL`'s bounded probe requires — past its
    /// cap it deliberately hands back an occupied name. `moveItem` refuses a
    /// destination that exists, so using it here would mean that filling the
    /// sidecar names (64 files) plus one planted symlink makes the reserve
    /// permanently unopenable — reinstating exactly the ladder-disable DoS
    /// that keeping archiving non-fatal exists to prevent.
    private func quarantinePath(reason: String) throws {
        let sidecar = AuditChainStore.availableSidecarURL(for: url, offset: 0)
        if rename(url.path, sidecar.path) != 0 {
            let code = errno
            // Already gone (a racing unlink) is success: the path is free,
            // which is all this needs. `lstat`, not `fileExists`, so a
            // DANGLING symlink still counts as occupying the path.
            var status = stat()
            guard lstat(url.path, &status) != 0 else {
                throw AuditStoreError.io(
                    "could not quarantine emergency reserve (\(reason)): errno \(code)")
            }
            return
        }
        note(quarantine: reason, sidecar: sidecar)
    }

    deinit {
        if fd >= 0 { close(fd) }
    }

    /// Reconcile the entries a previous process left in the reserve with the
    /// recovered primary chain: entries the primary already holds are dropped
    /// (a crash between flush and reset), entries that verifiably EXTEND the
    /// primary head become `pending` (returned for the owning log to adopt
    /// into its chain), and anything else — a foreign or diverged reserve —
    /// is quarantined whole. Call exactly once, at construction of the log.
    func adoptPending(
        primaryHead: String,
        primaryNextSequence: UInt64,
        primaryBaseSequence: UInt64,
        primaryEntries: [ChainedEntry]
    ) throws -> [ChainedEntry] {
        defer { loaded = [] }
        guard !loaded.isEmpty else { return [] }
        var remaining = loaded
        var unverifiableDrops = 0
        while let first = remaining.first, first.sequence < primaryNextSequence {
            // Within the primary's retained window the copy must MATCH; a
            // mismatch means this reserve does not belong to this chain.
            // Below the retained window (rotation pruned it) there is nothing
            // left to compare against: such an entry is PRESUMED long-flushed
            // and dropped — so the region is preserved to a sidecar before it
            // is reclaimed, rather than destroying bytes we never verified.
            if first.sequence >= primaryBaseSequence {
                let index = Int(first.sequence - primaryBaseSequence)
                guard index < primaryEntries.count,
                      primaryEntries[index].hash == first.hash else {
                    quarantineAll(
                        reason: "reserve entry at sequence \(first.sequence) does not match "
                            + "the primary chain's copy")
                    return []
                }
            } else {
                unverifiableDrops += 1
            }
            remaining.removeFirst()
        }
        if unverifiableDrops > 0 {
            preserveRegion(
                reason: "\(unverifiableDrops) reserve entr"
                    + "\(unverifiableDrops == 1 ? "y" : "ies") sit below the primary's retained "
                    + "window and could not be verified against it — presumed long-flushed and "
                    + "dropped, bytes preserved")
        }
        // The entry cap is a HARD bound the policy advertises, and `append`
        // enforces it on the way in — so under an unchanged policy a region
        // holding more adoptable entries than the cap was not written by this
        // code. Adopting it would blow the documented bound, grow the
        // in-memory chain past any retention policy, and make the first
        // append after launch fsync the whole plant into the primary.
        //
        // The honest ambiguity: the region was written under the PREVIOUS
        // run's policy, which the developer may have since reduced. The bytes
        // are preserved either way, so the reason names that cause and its
        // remedy rather than asserting a plant.
        guard remaining.count <= capacityEntries else {
            quarantineAll(
                reason: "reserve holds \(remaining.count) adoptable entries, beyond the "
                    + "\(capacityEntries)-entry cap this reserve enforces on append — either "
                    + "the region was not written by this code, or AuditReservePolicy.maxEntries "
                    + "was reduced since it was written (restore the previous value to adopt "
                    + "the preserved bytes)")
            return []
        }
        if let first = remaining.first {
            // Strict contiguity and the honest sequence bound come FIRST:
            // `verify` recomputes each hash over the entry's own claimed
            // sequence and checks only the prevHash linkage, so without this
            // walk a planted-but-linked extension could smuggle an arbitrary
            // (even near-max) sequence into the chain — which the primary
            // would then have to refuse, or the next launch brand as tamper.
            for (index, entry) in remaining.enumerated() {
                let (expected, overflowed) =
                    primaryNextSequence.addingReportingOverflow(UInt64(index))
                guard !overflowed, entry.sequence == expected,
                      entry.sequence < AuditChainStore.maxHonestValue else {
                    quarantineAll(
                        reason: "reserve entry claims sequence \(entry.sequence) where "
                            + "a contiguous chain requires "
                            + "\(overflowed ? "an unrepresentable value" : String(expected))")
                    return []
                }
            }
            guard first.prevHash == primaryHead,
                  case .valid = SecureAuditLog.verify(
                    remaining, startingPrev: primaryHead,
                    startingSequence: primaryNextSequence) else {
                quarantineAll(
                    reason: "reserve entries do not extend the recovered primary head")
                return []
            }
        }
        if remaining.isEmpty {
            // Everything in the file was already flushed — reclaim now.
            try? reset()
            return []
        }
        pending = remaining
        return remaining
    }

    /// Commit one chained entry to the reserve region: framed exactly like a
    /// segment record, pushed to stable media before returning, counted
    /// against BOTH hard caps. Throws ``Failure`` — the Tier-3 rung — when
    /// the caps are exhausted or the region is unwritable.
    func append(_ entry: ChainedEntry) throws {
        guard !wedged else {
            throw Failure.unwritable(
                detail: "reserve is wedged: an earlier failed write could not be rolled "
                    + "back; relaunch to recover")
        }
        let payload: Data
        do {
            payload = try encoder.encode(entry)
        } catch {
            throw Failure.unwritable(detail: "could not encode entry: \(error)")
        }
        guard payload.count <= AuditChainStore.maxPayloadBytes else {
            throw Failure.entryTooLarge(bytes: payload.count)
        }
        let recordBytes = AuditChainStore.recordOverheadBytes + payload.count
        // Budget and roll back against the region's REAL extent, exactly as
        // the primary store does. A cached counter can outlive the file it
        // describes (a `reset` whose truncate landed but whose sync threw),
        // and a rollback `ftruncate` to a STALE, LARGER value would EXTEND the
        // region with a zero hole — under which the next launch's scan stops,
        // quarantining acknowledged entries written after it as torn debris.
        let extent = try currentExtent()
        let (projected, overflowed) = extent.addingReportingOverflow(recordBytes)
        guard !overflowed, pending.count < capacityEntries, projected <= capacityBytes else {
            throw Failure.exhausted(pendingEntries: pending.count, usedBytes: extent)
        }
        do {
            try AuditChainStore.writeRecord(payload, to: fd)
        } catch {
            // Same rollback discipline as the primary: a torn record must not
            // sit under a later successful append, or the next launch's scan
            // stops at it and quarantines valid successors.
            //
            // Clamped to the extent as it is NOW: this file is writable by
            // anyone who can write the directory, and truncating UP to a
            // stale larger value would extend the region with a zero hole —
            // the very hazard measuring from the fd exists to remove.
            let rollbackTo = min(extent, (try? currentExtent()) ?? extent)
            if ftruncate(fd, off_t(rollbackTo)) != 0 {
                wedged = true
            } else if (try? AuditChainStore.synchronize(fd)) == nil {
                wedged = true
            }
            let detail = (error as? SyscallError).map { "\($0.call) failed: errno \($0.code)" }
                ?? String(describing: error)
            throw Failure.unwritable(detail: detail)
        }
        usedBytes = projected
        pending.append(entry)
    }

    /// The region's real extent, from the fd this instance holds. Fails the
    /// append (never guesses) when the fd cannot be stat'd.
    private func currentExtent() throws -> Int {
        var status = stat()
        guard fstat(fd, &status) == 0 else {
            throw Failure.unwritable(detail: "fstat failed: errno \(errno)")
        }
        return Int(clamping: status.st_size)
    }

    /// The oldest entry awaiting flush was durably appended to the primary;
    /// drop it from the pending mirror. Its file bytes are reclaimed by
    /// `reset()` after the episode's FULL flush.
    func markOldestFlushed() {
        if !pending.isEmpty { pending.removeFirst() }
    }

    /// Reclaim the region after a full flush: truncate, sync, re-preallocate.
    /// A successful reset also clears a wedge — the orphan bytes that wedged
    /// the region are gone with the truncation, so the clean region may serve
    /// the next episode.
    func reset() throws {
        guard ftruncate(fd, 0) == 0 else {
            throw Failure.unwritable(detail: "could not truncate reserve: errno \(errno)")
        }
        // Commit the logical extent the MOMENT the truncate lands, before the
        // sync that may fail: from here the region is empty as far as this
        // process is concerned, and a counter still describing the old size
        // would make a later rollback extend the file into a zero hole.
        // Durability of the truncation is what the sync below reports; a
        // crash that resurrects the old bytes is reconciled by the next
        // launch's dedup walk, which is what that walk is for.
        usedBytes = 0
        pending = []
        wedged = false
        defer { preallocate() }
        do {
            try AuditChainStore.synchronize(fd)
        } catch {
            throw Failure.unwritable(detail: "could not sync truncated reserve: \(error)")
        }
    }

    // MARK: - Construction internals

    /// Walk the record framing over whatever a previous process left in the
    /// file. The valid prefix becomes `loaded` (reconciled later by
    /// `adoptPending`); a torn tail is quarantined to a sidecar and trimmed.
    /// Unlike a segment's quarantine this draws no tamper verdict and skips
    /// the sidecar-durable-before-trim ceremony — these are torn bytes of an
    /// emergency buffer, preserved best-effort, not acknowledged evidence.
    private func scanExisting() throws {
        let data = try readRegion()
        let decoder = SecureAuditLog.makeDecoder()
        var entries: [ChainedEntry] = []
        var offset = 0
        scanning: while offset < data.count {
            switch AuditChainStore.scanRecord(data, at: offset) {
            case .complete(let payload, let next):
                guard let entry = try? decoder.decode(ChainedEntry.self, from: payload) else {
                    break scanning
                }
                entries.append(entry)
                offset = next
            case .badDigest, .incomplete:
                break scanning
            }
        }
        if offset < data.count {
            try quarantineTail(of: data, keeping: offset)
        }
        loaded = entries
        usedBytes = offset
    }

    /// Read the whole region THROUGH THE FD, bounded by the byte cap. Never
    /// `Data(contentsOf:)`: that resolves the path again (following a symlink
    /// planted since the open) and may memory-map, so a concurrent truncate
    /// would fault the process instead of shortening the read. `pread` keeps
    /// the region's own append offset untouched, and a short read is honest
    /// data rather than a crash.
    private func readRegion() throws -> Data {
        let extent = try currentExtent()
        guard extent <= capacityBytes else {
            throw AuditStoreError.io(
                "emergency reserve grew to \(extent) bytes (cap \(capacityBytes))"
                    + " — refusing to read it")
        }
        var buffer = [UInt8](repeating: 0, count: extent)
        var read = 0
        while read < extent {
            let n: Int = buffer.withUnsafeMutableBytes { raw in
                guard let base = raw.baseAddress else { return -1 }
                return pread(fd, base + read, extent - read, off_t(read))
            }
            if n > 0 {
                read += n
            } else if n == 0 {
                break   // the region shrank under us; what we have is what exists
            } else if errno == EINTR {
                continue
            } else {
                throw AuditStoreError.io("could not read emergency reserve: errno \(errno)")
            }
        }
        return Data(buffer[0..<read])
    }

    /// Copy the whole region aside for forensics WITHOUT reclaiming it — used
    /// when content was dropped unverified, so nothing this code could not
    /// check is destroyed by the reclamation that follows. At most one
    /// preservation per construction; repeat calls are no-ops.
    ///
    /// Deliberately NON-fatal. Archiving is evidence housekeeping, not a
    /// security decision, and making it fatal would hand anyone who can write
    /// this directory a cheap way to DISABLE the ladder (fill the sidecar
    /// names, plant one stale entry, and the reserve refuses to exist — so
    /// the next primary outage denies every lethal-trifecta action). The
    /// fail-closed part is the adoption verdict, which is unconditional; a
    /// preservation that fails is recorded and announced instead.
    private func preserveRegion(reason: String) {
        guard !didPreserveRegion else { return }
        didPreserveRegion = true
        let data: Data
        do {
            data = try readRegion()
        } catch {
            // A failed READ must be as loud as a failed write: the region is
            // about to be reclaimed, and `didPreserveRegion` is already
            // latched, so silence here would destroy content with no trace.
            noteFailure("could not read the reserve region to preserve it (\(reason)): \(error)")
            return
        }
        guard !data.isEmpty else { return }
        let sidecar = AuditChainStore.availableSidecarURL(for: url, offset: 0)
        do {
            try data.write(to: sidecar, options: [.atomic])
        } catch {
            noteFailure("could not preserve the reserve region (\(reason)): \(error)")
            return
        }
        try? Self.fsyncDirectory(directory)
        note(quarantine: reason, sidecar: sidecar)
    }

    /// Record that content was moved aside, for the owning log to raise as a
    /// `.securityEvent`. Library-authored text only, and bounded: a launch
    /// performs at most a handful of quarantines, and the cap keeps a
    /// pathological one from growing the record it feeds.
    private func note(quarantine reason: String, sidecar: URL) {
        guard quarantineNotices.count < Self.maxQuarantineNotices else { return }
        quarantineNotices.append("\(reason); bytes preserved as \(sidecar.lastPathComponent)")
    }

    /// Preservation itself failed: the adoption verdict still stands (nothing
    /// unverifiable is ever adopted), but the bytes are gone or unreadable and
    /// that must not pass in silence.
    /// Leads with the invariant and trails with the diagnostic detail, because
    /// the owning log bounds this string's length: truncation must cost the
    /// verbose errno text, never the meaning.
    private func noteFailure(_ detail: String) {
        guard quarantineNotices.count < Self.maxQuarantineNotices else { return }
        quarantineNotices.append(
            "the content was NOT adopted, but its bytes could not be preserved for"
                + " inspection — \(detail)")
    }

    private static let maxQuarantineNotices = 4

    /// Best effort in the same shape as its siblings: the load-bearing half —
    /// trim the unreadable tail, adopt nothing from it — is unconditional; a
    /// failed ARCHIVE is announced, not thrown. Throwing here would propagate
    /// out of construction and collapse the ladder for the whole launch, so
    /// leaving a torn tail plus occupied sidecar names would be a permanent
    /// one-shot ladder disarm from filesystem state alone.
    ///
    /// Announcing is not optional: a tail can contain entries the process
    /// already ACKNOWLEDGED as durably committed at Tier 2, and discarding
    /// those in silence is exactly the "sidecar file nobody is told about"
    /// this type's contract rules out.
    private func quarantineTail(of data: Data, keeping validExtent: Int) throws {
        let torn = data.subdata(in: validExtent..<data.count)
        let sidecar = AuditChainStore.availableSidecarURL(for: url, offset: validExtent)
        do {
            try torn.write(to: sidecar, options: [.atomic])
            try? Self.fsyncDirectory(directory)
            note(quarantine: "reserve region ended in \(torn.count) unreadable byte(s) at offset "
                + "\(validExtent) — trimmed; nothing in the tail was adopted", sidecar: sidecar)
        } catch {
            noteFailure("reserve region ended in \(torn.count) unreadable byte(s) at offset "
                + "\(validExtent), which were trimmed but could not be archived: \(error)")
        }
        guard ftruncate(fd, off_t(validExtent)) == 0 else {
            throw AuditStoreError.io("could not trim torn reserve tail: errno \(errno)")
        }
        try? AuditChainStore.synchronize(fd)
    }

    /// Move the ENTIRE current region aside and start empty. Used when the
    /// on-disk content does not belong to the recovered chain.
    ///
    /// The load-bearing half — never adopt, always clear — is unconditional.
    /// ARCHIVING the bytes is best effort for the same reason as
    /// `preserveRegion`: if an inability to write a sidecar could abort this,
    /// anyone able to write the directory could turn a plant into a permanent
    /// ladder outage. A failed archive is recorded and announced instead.
    private func quarantineAll(reason: String) {
        do {
            let data = try readRegion()
            if !data.isEmpty {
                let sidecar = AuditChainStore.availableSidecarURL(for: url, offset: 0)
                do {
                    try data.write(to: sidecar, options: [.atomic])
                    try? Self.fsyncDirectory(directory)
                    note(quarantine: reason, sidecar: sidecar)
                } catch {
                    noteFailure("could not quarantine the reserve region (\(reason)): \(error)")
                }
            }
        } catch {
            // The reclamation below still happens — refusing content we
            // cannot vouch for is unconditional — but it must not happen in
            // silence.
            noteFailure("could not read the reserve region to quarantine it (\(reason)): \(error)")
        }
        do {
            try reset()
        } catch {
            // The region could not be cleared; appending after content we
            // refused to adopt would poison the next launch's adoption.
            // Wedge — fail closed over limp along.
            wedged = true
        }
    }

    /// Best-effort `F_PREALLOCATE` of the full region beyond EOF, so the
    /// space exists before any disk-full outage. See the file-header limits
    /// for why this is best-effort on copy-on-write filesystems.
    private func preallocate() {
        #if canImport(Darwin)
        var request = fstore_t(
            fst_flags: UInt32(F_ALLOCATEALL),
            fst_posmode: Int32(F_PEOFPOSMODE),
            fst_offset: 0,
            fst_length: off_t(max(0, capacityBytes - usedBytes)),
            fst_bytesalloc: 0)
        preallocated = fcntl(fd, F_PREALLOCATE, &request) == 0
        #else
        preallocated = false
        #endif
    }

    /// Make the region's own directory entry durable. The primary store does
    /// this for every segment it creates; without the same step the reserve
    /// file itself — not just its contents — can vanish in a power cut, and
    /// with it every acknowledged Tier-2 entry.
    private static func fsyncDirectory(_ directory: URL) throws {
        // `O_DIRECTORY` is the exact check (ENOTDIR if the path is not one) and
        // `O_NONBLOCK` keeps the open from parking if it is a FIFO.
        let dirFD = open(directory.path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NONBLOCK)
        guard dirFD >= 0 else {
            throw AuditStoreError.io(
                "could not open audit directory to sync the reserve's entry: errno \(errno)")
        }
        defer { close(dirFD) }
        do {
            try AuditChainStore.synchronize(dirFD)
        } catch {
            throw AuditStoreError.io("could not sync the reserve's directory entry: \(error)")
        }
    }

    private static func applyNoProtection(_ url: URL) throws {
        #if os(iOS) || os(watchOS) || os(tvOS) || os(visionOS)
        do {
            try FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.none],
                ofItemAtPath: url.path)
        } catch {
            throw AuditStoreError.io("could not set reserve protection class: \(error)")
        }
        #endif
    }
}
