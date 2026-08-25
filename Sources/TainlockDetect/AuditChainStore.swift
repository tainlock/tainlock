// SPDX-License-Identifier: Apache-2.0
//
//  AuditChainStore.swift
//  TainlockDetect
//
//  On-disk, append-only persistence for `SecureAuditLog`: the durable half of
//  the evidence guarantee. Without it the hash chain lives in memory and dies
//  with the process — a crash, jetsam kill, or plain app termination destroys
//  the evidence exactly when it matters most.
//
//  FORMAT CHOICE — length-prefixed records, not SQLite. Both are robust; this
//  one is chosen because every byte of it is auditable in this file. SQLite in
//  WAL mode would bury the torn-write and sync semantics that this store must
//  make EXPLICIT claims about inside a C library driven through unsafe
//  pointers, add a second file lifecycle (WAL + SHM) to reason about under
//  Data Protection, and grow the trusted computing base by orders of
//  magnitude. The needs here are narrow — append, sync, sequential scan — and
//  a ~500-line pure-Swift log meets them with analyzable failure modes.
//
//  ON-DISK LAYOUT. A directory of segment files:
//
//      segment-00000001.tainlockaudit
//      segment-00000002.tainlockaudit         ← newest ("current") segment
//      segment-00000001.tainlockaudit.torn-128 ← quarantined torn bytes, if
//                                                any (`.torn-<offset>`, plus a
//                                                `-<n>` disambiguator on repeat
//                                                tears of the same region)
//      emergency-reserve.tainlockreserve      ← the durability ladder's Tier-2
//                                               spill region (pre-allocated at
//                                               startup; see AuditDurability.swift
//                                               — owned by the log, not this store)
//
//  Every file is a sequence of RECORDS framed as:
//
//      [4-byte big-endian payload length][payload][32-byte SHA-256(payload)]
//
//  The first record of a segment is its header (JSON `SegmentHeader`); each
//  following record is one canonical-JSON `ChainedEntry`. The framing digest
//  is a WRITE-ATOMICITY check (was this record fully persisted?); the entry's
//  own chained hash is the INTEGRITY check (is this the entry that was
//  appended?). The two are deliberately separate: a torn write fails framing,
//  an edit passes framing and fails the chain.
//
//  DURABILITY. Each append is a single write(2) followed by F_FULLFSYNC —
//  fsync(2) alone leaves data in the drive's cache on Apple hardware, and an
//  audit log that loses "synced" records to a power cut is making a false
//  claim. F_FULLFSYNC costs milliseconds per gate decision; that price is the
//  product. Filesystems that reject F_FULLFSYNC fall back to fsync(2) — the
//  strongest promise available there. Segment creation and deletion also sync
//  the DIRECTORY, so a rotation cannot be undone by a crash.
//
//  TRUNCATION vs TAMPERING — the honest distinction recovery draws:
//   • An append-only writer that crashes can tear only the TAIL of the newest
//     segment. Recovery therefore treats an unreadable tail there as
//     TRUNCATION: recoverable-with-loss. The torn bytes are quarantined to a
//     `.torn-<offset>` sidecar (never silently destroyed), the file is trimmed back to
//     its last valid record, and the log continues from the recovered head.
//     Because the gate commits each record BEFORE the guarded body runs, a
//     record lost to a torn write belongs to an action that never executed —
//     truncation loses no evidence of a side effect that happened.
//   • Anything else — a checksum break with intact records after it, a break
//     inside a sealed (non-newest) segment, a chain-hash or back-link
//     mismatch, a segment-index gap, headers that do not commit to their
//     predecessor — cannot be produced by a crash of this writer and is
//     reported as TAMPER-EVIDENT: recovery throws and the store refuses to
//     extend a history it cannot vouch for (fail closed).
//   • Honest limit: any tail-shaped edit is indistinguishable from a crash —
//     deleting bytes from the end of the newest segment, corrupting its
//     final records, or removing the newest segment file entirely (a full
//     segment with no successor is also what lazy rotation leaves behind,
//     so its absence proves nothing). All of these are reported as
//     truncation — or a clean shorter chain — never tamper. Bounding them is
//     the external anchor's job (`SecureAuditLog.configure(anchorSink:)`),
//     exactly as for the in-memory chain; durability narrows the loss window
//     to entries newer than the last anchored head, it does not replace
//     anchoring.
//   • Honest limit (HEAD-shaped, the mirror image): deleting the OLDEST
//     segment file(s) is ALSO reported as `.clean`, not tamper. Retention
//     prunes oldest-first (see ROTATION), so a contiguous run of low-index
//     segments missing from the front is byte-identical to legitimate
//     pruning: no index gap, no back-link mismatch, and the first retained
//     segment's header is necessarily trusted on its own word (there is no
//     surviving predecessor to check it against). The external anchor does
//     NOT bound this — it tracks the chain HEAD, and deleting the oldest
//     segments leaves the head unchanged. A history that must prove its OWN
//     lower bound needs a persisted retention watermark or per-segment
//     anchoring; this store, by design, proves the head is intact and the
//     retained middle is unbroken, not that no old segment was pruned early.
//
//  ROTATION. When the current segment reaches `entriesPerSegment`, a new
//  segment is created whose header commits to the prior segment's last entry
//  hash and next sequence number — so verifiability spans segments: trimming,
//  reordering, or hollowing out an old segment breaks the committed linkage.
//  Segments beyond `maxSegments` are deleted oldest-first; that is loss BY
//  POLICY, visible in the retained genesis header's non-empty `priorHead`.
//
//  SINGLE WRITER. Exactly one store owns a directory at a time, enforced by
//  an advisory flock held for the store's lifetime — a second instance (the
//  app and an App Intents extension both wiring the same path is the
//  realistic accident) fails construction loudly rather than interleaving
//  records. Advisory: it coordinates cooperating instances of this code; it
//  is not a defense against an attacker, who is covered (only) by
//  tamper-evidence + the anchor.
//
//  APPLE STORAGE RULES. Segment files carry
//  `.completeUntilFirstUserAuthentication` (class C): the gate must be able
//  to log while the device is locked — `guardAction` legitimately runs there
//  (policies read `isDeviceLocked`) — and class-A protection would make every
//  locked-state decision unloggable, which the trifecta fail-closed rule
//  would escalate into denial of service. The directory is excluded from
//  iCloud/iTunes backup: audit entries carry intent names and provenance
//  (potentially sensitive), and a chain restored onto another install would
//  diverge from that device's external anchor, manufacturing false tamper
//  alarms. Both choices are enforced, not advisory — failure to apply either
//  throws at creation time.
//

import Foundation
import CryptoKit
import Tainlock

#if canImport(Darwin)
import Darwin
#endif

/// How much history a persistent `SecureAuditLog` retains on disk (and in
/// memory — the loaded chain mirrors the retained segments, so this bounds
/// both).
///
/// **Guarantees:** at least the current segment plus `maxSegments - 1` sealed
/// segments of `entriesPerSegment` entries each are retained; deletion is
/// oldest-first and never touches the current segment. **Does not guarantee:**
/// indefinite retention — pruned history is gone from THIS device (ship
/// evidence off-device via the anchor sink or periodic `exportEvidence()`
/// before it ages out).
public struct AuditRetentionPolicy: Sendable {
    /// Entries per segment before rotation. Clamped to `>= 1`.
    public let entriesPerSegment: Int
    /// Segments retained (including the current one). Clamped to `>= 1`.
    public let maxSegments: Int

    /// - Parameters:
    ///   - entriesPerSegment: rotation threshold (default 512).
    ///   - maxSegments: retained segment count (default 8) — with the
    ///     defaults, up to ~4096 decisions of history.
    public init(entriesPerSegment: Int = 512, maxSegments: Int = 8) {
        self.entriesPerSegment = max(1, entriesPerSegment)
        self.maxSegments = max(1, maxSegments)
    }

    public static let `default` = AuditRetentionPolicy()
}

/// What `SecureAuditLog.init(persistingTo:retention:reserve:)` found on disk. Exposed
/// so the app can react (report truncation to its backend, surface telemetry)
/// — recovery itself needs no action from the caller.
public struct AuditRecovery: Sendable, Equatable {
    /// The distinct ways a persisted chain can come back at init: fresh,
    /// fully verified, or recovered up to a torn tail (truncation — reported
    /// distinctly from tampering, which throws instead of constructing).
    public enum State: Sendable, Equatable {
        /// No prior log existed; a fresh chain was started.
        case freshStart
        /// The persisted chain loaded and verified completely.
        case clean
        /// The newest segment ended in a torn (partially persisted) tail. The
        /// unreadable bytes were quarantined to a `.torn-<offset>` sidecar
        /// (with a `-<n>` disambiguator on repeat tears of the same region —
        /// glob `*.torn-*`, not `*.torn`, when collecting them) and trimmed;
        /// every entry BEFORE the tear verified and was recovered. This is
        /// recoverable-with-loss — distinct from tampering, which throws
        /// ``AuditStoreError/tamperEvident(_:)`` instead of constructing the
        /// log at all. (A deliberate edit confined to the very end of the
        /// newest segment is indistinguishable from a crash and lands here
        /// too; the external anchor is what bounds that loss.)
        case truncatedTail(discardedBytes: Int)
    }

    /// How the persisted chain came back.
    public let state: State
    /// Entries recovered across all retained segments.
    public let recoveredEntries: Int
    /// Retained segment files (including the current one).
    public let segmentCount: Int
}

/// Failures of the persistent audit store. `tamperEvident` is the fail-closed
/// verdict — the store refuses to operate on a chain it cannot vouch for;
/// everything else is an I/O or configuration condition the caller may be
/// able to remedy.
public enum AuditStoreError: Error, Sendable, Equatable {
    /// A filesystem operation failed (create, write, sync, truncate, read).
    case io(String)
    /// The persisted chain shows an edit no crash of this writer can produce.
    /// The store throws rather than appending to a history it cannot vouch
    /// for. Preserve the directory for forensics; a fresh log requires an
    /// explicit new directory — this library never silently discards a
    /// tamper-evident chain.
    case tamperEvident(String)
    /// The segment declares a format version this build does not read.
    case unsupportedFormat(String)
    /// `commit(_:)` was called on a `SecureAuditLog` constructed WITHOUT
    /// persistence: an in-memory log cannot promise durability, and the
    /// `DurableAuditing` contract forbids pretending. Construct the log with
    /// `init(persistingTo:retention:reserve:)` before wiring it as a durable
    /// store.
    case notPersistent
    /// The LAST rung of the durability degradation ladder: the primary store
    /// is unwritable AND the emergency reserve is exhausted or unwritable, so
    /// this entry could not be committed to any stable medium. The message is
    /// specific and actionable by contract — it names the outage, its
    /// classification, how long it has lasted, the reserve state, and the
    /// remediation. On the gate's durable path this is what denies
    /// lethal-trifecta actions (`TainlockError.auditUnavailable`);
    /// non-trifecta actions proceed with in-memory records only.
    case durabilityExhausted(String)
}

/// A raw syscall failure with its errno preserved. Internal plumbing: the
/// degradation ladder in `SecureAuditLog` classifies primary-append failures
/// (transient vs persistent) by errno, and a stringified message cannot carry
/// that reliably. Every path that reaches public API converts this to
/// ``AuditStoreError`` via `asStoreError` — callers outside this file never
/// see it.
struct SyscallError: Error {
    let call: String
    let code: Int32
    var asStoreError: AuditStoreError { .io("\(call) failed: errno \(code)") }
}

/// The file-backed store. Internal by design: `SecureAuditLog` is the only
/// caller (from inside its actor, so this class needs no synchronization of
/// its own), and the public surface stays the log, the policy, the report,
/// and the error.
final class AuditChainStore {
    struct AppendEffect {
        /// Entries removed from disk by retention pruning during this append;
        /// the owning log evicts the same count from its in-memory chain.
        let evictedEntries: Int
    }

    /// Why `append(_:)` refused — split so the degradation ladder in
    /// `SecureAuditLog` can tell "this ENTRY is unstorable" (rethrow, no
    /// episode: the reserve could not store it either) from "the STORE cannot
    /// currently persist anything" (degrade to the emergency reserve).
    enum AppendFailure: Error {
        /// The entry itself is unstorable (oversized, unencodable). Not a
        /// store outage — appending a different entry would succeed.
        case entryRejected(AuditStoreError)
        /// The store cannot currently persist ANY entry (write/sync failure,
        /// wedged, rotation failure). `errnoValue` is the failing syscall's
        /// errno when one was observed, for transient-vs-persistent
        /// classification; `nil` when the failure was not a raw syscall.
        case storeUnavailable(AuditStoreError, errnoValue: Int32?)

        /// True for the entry-specific arm. Lets callers keep the two apart
        /// without re-matching the enum (see `attemptPrimaryRecovery`, where
        /// collapsing them could wedge the degradation ladder across launches).
        var isEntryRejected: Bool {
            if case .entryRejected = self { return true }
            return false
        }
    }

    struct LoadResult {
        let entries: [ChainedEntry]
        /// `prevHash` expected of the first retained entry ("" at genesis).
        let basePrev: String
        /// Sequence of the first retained entry (0 at genesis).
        let baseSequence: UInt64
        let recovery: AuditRecovery
        /// Anomalies that were set aside rather than allowed to stop the
        /// launch. The owning log announces each as a `.securityEvent` on the
        /// next append — the anomaly ends up recorded IN the chain that
        /// continues, which is strictly more than a store that refuses to open
        /// can tell anyone.
        var quarantineNotices: [String] = []
    }

    private struct SegmentHeader: Codable, Equatable {
        let formatVersion: UInt32
        let segmentIndex: UInt64
        let firstSequence: UInt64
        let priorHead: String
    }

    private struct Segment {
        let index: UInt64
        let url: URL
        var entryCount: Int
        var lastHash: String
        var nextSequence: UInt64
    }

    static let formatVersion: UInt32 = 1
    private static let lengthFieldSize = 4
    private static let digestSize = 32
    /// Framing bytes around one record's payload — internal so the emergency
    /// reserve budgets its byte cap with the same arithmetic that frames.
    static let recordOverheadBytes = lengthFieldSize + digestSize
    /// No honest store approaches this: sequences and segment indices start
    /// at 0/1 and grow by one per append/rotation, so a value beyond
    /// `Int64.max` can only be authored bytes. Rejecting it as tamper UP
    /// FRONT keeps every downstream `+ 1` (recovery bookkeeping, rotation
    /// naming, the in-memory mirror in `SecureAuditLog`) trap-free on
    /// hostile input — a crafted near-max value must fail closed as a thrown
    /// `tamperEvident`, never crash the process into a launch loop that
    /// prevents recovery from ever reporting a verdict.
    /// Internal (not private) so `SecureAuditLog.append` refuses to MINT a
    /// sequence at/beyond this bound with the same constant recovery uses to
    /// reject one it READS — two drifting limits would let an append write a
    /// chain the next launch calls tamper.
    static let maxHonestValue = UInt64(Int64.max)
    /// Sequence headroom a recovered header must leave below
    /// ``maxHonestValue`` — the store's own retained window, clamped so an
    /// absurd retention configuration cannot make the bound itself
    /// nonsensical. See the header guard in `scanSegment` for why a near-max
    /// `firstSequence` is a plant rather than a chain.
    ///
    /// Explicitly `UInt64`, NOT the inferred `Int`: on a 32-bit-`Int` platform
    /// (watchOS arm64_32 is a declared target) `1 << 32` as `Int` is a smart
    /// shift that silently evaluates to **0** with no diagnostic, which would
    /// collapse the guard back to its pre-hardening bound on exactly the
    /// platform nobody builds first.
    static let maxSequenceHeadroom: UInt64 = 1 << 32
    /// Sanity cap on a record's declared payload length. Entries are a few
    /// hundred bytes; a length beyond this is torn or forged framing, never a
    /// record this writer produced.
    /// Internal (not private): the emergency reserve enforces the SAME cap on
    /// its own appends, so nothing the reserve acknowledges can later be
    /// refused by the primary at flush time.
    static let maxPayloadBytes = 4 << 20
    /// Absolute floor on how many bytes of segment files ONE recovery will
    /// read into memory, and the basis for the policy-scaled budget in
    /// `recover`.
    ///
    /// Recovery loads every retained segment to re-verify the chain, so the
    /// audit directory's size IS this process's launch-time memory cost.
    /// Honest stores are bounded by rotation + retention at WRITE time; a
    /// planted (or wildly over-retained) directory is not bounded by anything
    /// unless the read path says so, and an unbounded read at launch is an
    /// attacker-aimable jetsam kill that happens BEFORE recovery can report
    /// any verdict — the app then cannot gate, cannot self-heal, and cannot
    /// even tell you why.
    ///
    /// Deliberately NOT reported as tamper: an over-large directory is a
    /// resource condition, not evidence of an edit, and this library does not
    /// manufacture tamper verdicts it cannot support.
    static let minRecoverableBytes = 32 << 20
    /// Per-entry byte allowance used to scale the budget off the retention
    /// policy, so a host that legitimately retains far more history than the
    /// default still loads it. Generous: real entries frame to well under 1 KiB.
    static let recoveryBytesPerEntry = 8 << 10
    private static let filePrefix = "segment-"
    private static let fileExtension = "tainlockaudit"

    private let directory: URL
    private let retention: AuditRetentionPolicy
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder
    private var segments: [Segment] = []
    private var fd: Int32 = -1
    // Held for the store's whole lifetime: an advisory exclusive lock that
    // makes a SECOND writer on the same directory fail at construction
    // instead of interleaving records into the chain. App Intents run in
    // extension processes, so two well-meaning instances (app + extension)
    // are a realistic accident, not a hypothetical. Advisory means it
    // coordinates OUR code; it is not a defense against an attacker.
    private var lockFD: Int32 = -1
    // Set when a failed append could not be rolled back: the file has a
    // trailing record the chain never acknowledged, and appending after it
    // would make honest data unrecoverable (the unlinked record would read
    // as tamper). Every further append refuses until the log is reopened —
    // recovery repairs the tail. Fail closed over limp along.
    private var wedged = false
    // TEST SEAM — set only via `failAppendsForTesting`. A disk-full or
    // Data-Protection-locked primary cannot be produced deterministically in
    // a unit test, and the degradation ladder's behavior under exactly those
    // failures is a documented guarantee that must be provable.
    private var forcedFailures: (remaining: Int, errnoValue: Int32)?

    /// TEST SEAM — internal on purpose (reachable only via `@testable`).
    /// Forces the next `count` appends to fail as `storeUnavailable` with
    /// `errnoValue`, simulating a primary-store outage (disk full = ENOSPC,
    /// Data-Protection-locked = EPERM) so the degradation ladder is provable.
    func failAppendsForTesting(count: Int, errnoValue: Int32) {
        forcedFailures = count > 0 ? (count, errnoValue) : nil
    }

    // TEST SEAM — set only via `rejectAppendsForTesting`. The OTHER arm of
    // `AppendFailure`, and the harder one to produce: `.entryRejected` is
    // unreachable on the reserve-flush path by construction (matching payload
    // caps, enforced contiguity, a deterministic encoder). The recovery
    // branch that handles it is defense-in-depth against exactly that
    // argument being wrong, so it needs a way to be exercised that does not
    // depend on the argument being wrong first.
    private var forcedRejections = 0

    /// TEST SEAM — internal on purpose (reachable only via `@testable`).
    /// Forces the next `count` appends to fail as `entryRejected`, the
    /// entry-specific arm, so the reserve flush's handling of it is provable
    /// rather than argued.
    func rejectAppendsForTesting(count: Int) {
        forcedRejections = max(0, count)
    }

    /// What recovery (or fresh creation) produced; the owning log takes this
    /// exactly once at construction.
    private var loaded: LoadResult

    /// Opens (creating if absent) the store at `directory`, recovering and
    /// verifying any persisted chain. Throws `AuditStoreError.tamperEvident`
    /// when the persisted chain shows a non-crash edit (fail closed), and
    /// `.io`/`.unsupportedFormat` for environmental problems.
    init(directory: URL, retention: AuditRetentionPolicy) throws {
        self.directory = directory
        self.retention = retention
        self.encoder = SecureAuditLog.makeEncoder()
        self.decoder = SecureAuditLog.makeDecoder()
        // Placeholder so `self` is fully initialized before instance methods
        // (createSegment / recover) run; both overwrite it.
        self.loaded = LoadResult(
            entries: [], basePrev: "", baseSequence: 0,
            recovery: AuditRecovery(state: .freshStart, recoveredEntries: 0, segmentCount: 0))

        try Self.createDirectoryExcludedFromBackup(directory)
        var startupNotices: [String] = []
        lockFD = try Self.acquireDirectoryLock(directory, notices: &startupNotices)
        let existing = try Self.listSegmentFiles(in: directory)
        if existing.isEmpty {
            try createSegment(index: 1, firstSequence: 0, priorHead: "")
            loaded = LoadResult(
                entries: [], basePrev: "", baseSequence: 0,
                recovery: AuditRecovery(state: .freshStart, recoveredEntries: 0, segmentCount: 1),
                quarantineNotices: startupNotices)
        } else {
            // `recover` takes the SAME array by reference and returns it in the
            // result, so it already carries the lock-path notices — appending
            // them again here announced every quarantine twice.
            loaded = try recover(existing, notices: &startupNotices)
        }
        // `recover` leaves `fd` untouched unless it had to create a fresh
        // genesis; open the current segment for appending in that case.
        if fd < 0 {
            guard let current = segments.last else {
                throw AuditStoreError.io("no current segment after recovery")
            }
            fd = try Self.openForAppend(current.url)
        }
    }

    deinit {
        if fd >= 0 { close(fd) }
        if lockFD >= 0 { close(lockFD) }   // close releases the flock
    }

    /// Hand the recovery result to the owning log, releasing this copy of the
    /// entries — the log's chain is their home from here on.
    func takeLoaded() -> LoadResult {
        let result = loaded
        loaded = LoadResult(
            entries: [], basePrev: result.basePrev,
            baseSequence: result.baseSequence, recovery: result.recovery)
        return result
    }

    /// Append one already-linked entry: rotate if the current segment is
    /// full, write the record, and push it to stable media before returning.
    /// On throw (always an ``AppendFailure``), nothing was durably appended —
    /// the caller must NOT extend its in-memory chain. Retention pruning is
    /// housekeeping: its failure never fails the append (the entry IS
    /// durable), it just retries on a later rotation.
    func append(_ entry: ChainedEntry) throws -> AppendEffect {
        guard !wedged else {
            throw AppendFailure.storeUnavailable(
                .io("store is wedged: an earlier failed append could not be rolled back;"
                    + " reopen the log to recover"),
                errnoValue: nil)
        }
        if var forced = forcedFailures, forced.remaining > 0 {
            forced.remaining -= 1
            forcedFailures = forced.remaining == 0 ? nil : forced
            throw AppendFailure.storeUnavailable(
                .io("simulated primary store failure: errno \(forced.errnoValue)"),
                errnoValue: forced.errnoValue)
        }
        if forcedRejections > 0 {
            forcedRejections -= 1
            throw AppendFailure.entryRejected(
                .io("simulated entry-specific rejection of sequence \(entry.sequence)"))
        }
        guard let current = segments.last else {
            throw AppendFailure.storeUnavailable(
                .io("store has no current segment"), errnoValue: nil)
        }
        if current.entryCount >= retention.entriesPerSegment {
            // The write-side twin of recovery's segment-index bound. Recovery
            // accepts only indices below `maxHonestValue`, so `current.index`
            // is below it and this `+ 1` cannot overflow — but minting the
            // bound itself would durably create a segment the NEXT launch is
            // required to call tamper, turning a plant this build loaded
            // clean into a permanent, unexplained store failure. Refusing to
            // rotate instead keeps the failure in the medium, where the
            // durability ladder can absorb it and, at reserve exhaustion,
            // deny with a reason a responder can act on.
            guard current.index + 1 < Self.maxHonestValue else {
                throw AppendFailure.storeUnavailable(
                    .io("segment index space is exhausted at \(current.index)"
                        + " — this store cannot rotate any further"),
                    errnoValue: nil)
            }
            do {
                try createSegment(
                    index: current.index + 1,
                    firstSequence: current.nextSequence,
                    priorHead: current.lastHash)
            } catch let error as AuditStoreError {
                throw AppendFailure.storeUnavailable(error, errnoValue: nil)
            }
        }
        let payload: Data
        do {
            payload = try encoder.encode(entry)
        } catch {
            throw AppendFailure.entryRejected(
                .io("could not encode chained entry: \(error)"))
        }
        guard payload.count <= Self.maxPayloadBytes else {
            throw AppendFailure.entryRejected(
                .io("entry payload (\(payload.count) bytes) exceeds the record size cap"))
        }
        // The entry must carry EXACTLY the sequence this store would assign,
        // bounded below the honest maximum. The owning log's `link` always
        // satisfies this; the guard exists for defense-in-depth against any
        // other path handing the store a mis-numbered entry (e.g. adopted
        // reserve content — already contiguity-checked at adoption, but a
        // second, independent refusal here keeps the `+ 1` below trap-free
        // and keeps a mis-numbered record out of the durable chain, where the
        // next launch would have to brand the whole store tamper).
        guard let expecting = segments.last,
              entry.sequence == expecting.nextSequence,
              entry.sequence < Self.maxHonestValue else {
            throw AppendFailure.entryRejected(
                .io("entry sequence \(entry.sequence) does not continue the store"
                    + " (expected \(segments.last?.nextSequence ?? 0)) — refused"))
        }
        // A failed write MUST NOT leave its bytes behind: the chain will
        // never acknowledge this entry, so a torn (or written-but-unsynced)
        // record sitting under a future successful append would read back as
        // tamper — or truncate away valid successors — on the next recovery.
        // Snapshot the size, and roll the file back on any failure; if even
        // the rollback fails, wedge the store so nothing appends after the
        // orphan.
        let sizeBefore: off_t
        do {
            sizeBefore = try currentSegmentSize()
        } catch let error as AuditStoreError {
            throw AppendFailure.storeUnavailable(error, errnoValue: nil)
        }
        do {
            try Self.writeRecord(payload, to: fd)
        } catch {
            // The rollback must be DURABLE, not just in-memory: an unsynced
            // ftruncate can lose the race with page writeback, and a crash
            // then resurrects the unacknowledged record on disk as a fully
            // valid committed entry — evidence for a dispatch that never
            // happened. A rollback that failed OR whose durability is
            // unknown wedges the store. HONEST LIMIT: wedging cannot un-write
            // the orphan. If a fully-written record's sync AND rollback both
            // failed but the bytes later reach media via ordinary writeback,
            // the next launch adopts it as a checksum- and chain-valid
            // committed entry for a dispatch that was never acknowledged —
            // the inherent write-then-fail ambiguity, bounded (like torn
            // tails) by the external anchor.
            if ftruncate(fd, sizeBefore) != 0 {
                wedged = true
            } else if (try? Self.synchronize(fd)) == nil {
                wedged = true
            }
            if let syscall = error as? SyscallError {
                throw AppendFailure.storeUnavailable(
                    syscall.asStoreError, errnoValue: syscall.code)
            }
            throw AppendFailure.storeUnavailable(
                error as? AuditStoreError ?? .io("write failed: \(error)"),
                errnoValue: nil)
        }

        let last = segments.count - 1
        segments[last].entryCount += 1
        segments[last].lastHash = entry.hash
        segments[last].nextSequence = entry.sequence + 1

        var evicted = 0
        while segments.count > retention.maxSegments {
            let victim = segments[0]
            // ENOENT counts as pruned: keeping a phantom segment tracked in
            // memory would leave an index gap on disk that the NEXT launch
            // reads as tamper. Any other failure stops pruning (housekeeping
            // retries on a later rotation) without failing the append.
            guard unlink(victim.url.path) == 0 || errno == ENOENT else { break }
            // Persist THIS removal before untracking the victim or touching
            // the next one: two unlinks with no successful sync between them
            // have no ordering guarantee, and a crash that persists only the
            // second leaves an index gap the next launch must read as tamper.
            // A failed sync therefore STOPS pruning with the victim still
            // tracked — the next round retries it via the ENOENT branch. A
            // resurfacing oldest segment (this round's sync lost in a crash)
            // is the benign direction: recovery tolerates extra old history
            // and retention re-prunes it.
            guard (try? fsyncDirectory()) != nil else { break }
            evicted += victim.entryCount
            segments.removeFirst()
        }
        return AppendEffect(evictedEntries: evicted)
    }

    // MARK: - Recovery

    private func recover(
        _ discovered: [(index: UInt64, url: URL)], notices: inout [String]
    ) throws -> LoadResult {
        // ── What is EVIDENCE, and what is merely IN THE DIRECTORY ────────────
        //
        // The distinction this section draws is the whole point, and getting it
        // wrong in either direction is a security failure:
        //
        //  • A file that cannot be LINKED to the recovered chain is not
        //    evidence this store wrote — it is a plant, or the residue of files
        //    removed outside rotation. Refusing to open over it hands anyone
        //    who can write this directory a PERMANENT denial of every
        //    lethal-trifecta action (`touch segment-00000009.tainlockaudit` was
        //    enough), so those files are set aside and the launch continues.
        //  • A hash or back-link break INSIDE the contiguous chain IS evidence,
        //    and stays fatal. Nothing below relaxes that; the verification loop
        //    further down is untouched.
        //
        // The emergency reserve already reasons this way about its own region
        // — "blocking forensics must never become a way to disable the ladder"
        // — and the segment store had no equivalent. Quarantine preserves the
        // bytes, and every set-aside file is announced in the chain as a
        // `.securityEvent`, so the anomaly is RECORDED rather than merely
        // blocking. That is strictly more than a store that will not open can
        // tell an auditor.
        //
        // Honest limit, stated because it is a real reduction: an index gap is
        // ambiguous by construction — a planted high segment and a deleted
        // middle segment look identical from here — so continuing with the
        // contiguous prefix can set aside GENUINE newer history whose linkage
        // this store can no longer verify. Previously that case refused the
        // launch. It now continues, quarantines the bytes for inspection, and
        // says so in the chain.
        var files = discovered
        var disconnected: [(index: UInt64, url: URL)] = []

        // A filename index beyond any honest rotation cannot have been written
        // by this store — `append` refuses to MINT one at or beyond this bound,
        // so the two limits meet exactly and anything here is authored.
        var kept: [(index: UInt64, url: URL)] = []
        for file in files {
            if file.index >= Self.maxHonestValue {
                disconnected.append(file)
            } else {
                kept.append(file)
            }
        }
        files = kept

        // Retention prunes oldest-first, so surviving indices are contiguous.
        // Keep the contiguous run from the LOWEST index — that is where
        // recovery starts and where the chain's back-links are verifiable —
        // and set aside everything after the first discontinuity.
        var contiguous: [(index: UInt64, url: URL)] = []
        for (position, file) in files.enumerated() {
            if position == 0 || file.index == files[position - 1].index + 1 {
                contiguous.append(file)
            } else {
                disconnected.append(contentsOf: files[position...])
                break
            }
        }
        files = contiguous

        for file in disconnected {
            notices.append(Self.quarantine(
                file.url,
                reason: "segment index \(file.index) does not continue the recovered chain "
                    + "(planted, or the residue of a segment removed outside rotation); it "
                    + "could not be linked, so it was set aside rather than allowed to stop "
                    + "the launch"))
        }

        // Every remaining file must still be a real, openable regular file. One
        // that is not is debris at a canonical name — set it aside too, and
        // re-derive the contiguous prefix, because removing a file from the
        // middle creates a new discontinuity.
        var openable: [(index: UInt64, url: URL)] = []
        for file in files {
            if let probe = try? Self.openRegularFile(file.url, flags: O_RDONLY) {
                close(probe.fd)
                openable.append(file)
            } else {
                notices.append(Self.quarantine(
                    file.url,
                    reason: "a segment at index \(file.index) was not a regular readable file "
                        + "— it was planted, not written by this store"))
            }
        }
        if openable.count != files.count {
            var rederived: [(index: UInt64, url: URL)] = []
            for (position, file) in openable.enumerated()
            where position == 0 || file.index == openable[position - 1].index + 1 {
                rederived.append(file)
            }
            for file in openable where !rederived.contains(where: { $0.index == file.index }) {
                notices.append(Self.quarantine(
                    file.url,
                    reason: "segment index \(file.index) no longer continues the chain once the "
                        + "planted file before it was set aside"))
            }
            files = rederived
        } else {
            files = openable
        }

        // Nothing linkable survived: this is a fresh start over quarantined
        // debris, not a recovery. Handled by the caller's empty-directory path
        // semantics so the store still opens with a genesis segment.
        guard !files.isEmpty else {
            try createSegment(index: 1, firstSequence: 0, priorHead: "")
            return LoadResult(
                entries: [], basePrev: "", baseSequence: 0,
                recovery: AuditRecovery(state: .freshStart, recoveredEntries: 0, segmentCount: 1),
                quarantineNotices: notices)
        }

        var entries: [ChainedEntry] = []
        var basePrev = ""
        var baseSequence: UInt64 = 0
        var discardedBytes = 0
        var prevHash = ""
        var nextSequence: UInt64 = 0

        // Budget the WHOLE recovery, checked before each file is read: the
        // sum of the segment files is what this launch pulls into memory.
        // Scaled off the retention policy (so a host retaining far more than
        // the default still loads it) with an absolute floor (so SHRINKING
        // retention cannot make the store refuse history it wrote itself
        // under the previous, larger policy).
        let budget = Self.recoveryBudget(for: retention)
        var readBytes = 0

        for (position, file) in files.enumerated() {
            let isLast = position == files.count - 1
            // One fd per segment, held for the whole judgement: its size, its
            // bytes, and any trim of its torn tail all refer to the object
            // opened here. `O_RDWR` because `quarantineTornTail` trims through
            // this same descriptor rather than re-resolving the path it just
            // finished judging.
            let (fd, size) = try Self.openRegularFile(file.url, flags: O_RDWR)
            defer { close(fd) }
            // `fstat` BEFORE the read, so an oversized file is refused rather
            // than allocated.
            let fileBytes = Int(clamping: size)
            let (projected, overflowed) = readBytes.addingReportingOverflow(fileBytes)
            guard !overflowed, projected <= budget else {
                throw AuditStoreError.io(
                    "audit directory holds more than this build will load at launch"
                        + " (\(overflowed ? fileBytes : projected) bytes vs a \(budget)-byte"
                        + " budget) — refusing to read it into memory. Archive or relocate the"
                        + " directory (or raise AuditRetentionPolicy) and relaunch.")
            }
            readBytes = projected
            let data = try Self.readFully(
                fd: fd, count: fileBytes, name: file.url.lastPathComponent)
            let scan = try scanSegment(
                data,
                fileIndex: file.index,
                isLast: isLast,
                expectedPriorHead: position == 0 ? nil : prevHash,
                expectedFirstSequence: position == 0 ? nil : nextSequence)
            switch scan {
            case .headerUnreadable:
                // Only reachable for the newest segment (scanSegment throws
                // tamper for sealed ones): a rotation's header write tore.
                // The chain it would have continued lives intact in the prior
                // segment — quarantine the fragment and fall back to it.
                discardedBytes += try quarantineWholeFile(file.url, byteCount: data.count)
            case .parsed(let header, let segmentEntries, let validExtent, let tornBytes):
                if position == 0 {
                    basePrev = header.priorHead
                    baseSequence = header.firstSequence
                }
                if tornBytes > 0 {
                    discardedBytes += try quarantineTornTail(
                        of: file.url, fd: fd, keeping: validExtent, data: data)
                }
                entries.append(contentsOf: segmentEntries)
                prevHash = segmentEntries.last?.hash ?? header.priorHead
                nextSequence = segmentEntries.last.map { $0.sequence + 1 } ?? header.firstSequence
                segments.append(Segment(
                    index: file.index,
                    url: file.url,
                    entryCount: segmentEntries.count,
                    lastHash: prevHash,
                    nextSequence: nextSequence))
            }
        }

        if segments.isEmpty {
            // The only segment's header never became durable: no entry was
            // ever committed, so there is no chain to continue. Start fresh —
            // the quarantined fragment preserves what was found.
            try createSegment(index: 1, firstSequence: 0, priorHead: "")
            return LoadResult(
                entries: [], basePrev: "", baseSequence: 0,
                recovery: AuditRecovery(
                    state: .truncatedTail(discardedBytes: discardedBytes),
                    recoveredEntries: 0,
                    segmentCount: 1),
                quarantineNotices: notices)
        }

        let state: AuditRecovery.State = discardedBytes > 0
            ? .truncatedTail(discardedBytes: discardedBytes)
            : .clean
        return LoadResult(
            entries: entries,
            basePrev: basePrev,
            baseSequence: baseSequence,
            recovery: AuditRecovery(
                state: state,
                recoveredEntries: entries.count,
                segmentCount: segments.count),
            quarantineNotices: notices)
    }

    private enum SegmentScan {
        case parsed(header: SegmentHeader, entries: [ChainedEntry], validExtent: Int, tornBytes: Int)
        /// The header record itself is torn — only ever RETURNED for the
        /// newest segment; for a sealed one the same condition throws.
        case headerUnreadable(reason: String)
    }

    /// Parse and verify one segment. Torn framing is tolerated only at the
    /// tail of the newest segment (returned via `tornBytes`/`headerUnreadable`
    /// for the caller to quarantine); every other irregularity throws
    /// `tamperEvident` — including a checksum-failed record that is FOLLOWED
    /// by an intact one, which an append-only crash cannot produce.
    private func scanSegment(
        _ data: Data,
        fileIndex: UInt64,
        isLast: Bool,
        expectedPriorHead: String?,
        expectedFirstSequence: UInt64?
    ) throws -> SegmentScan {
        func tamper(_ detail: String) -> AuditStoreError {
            .tamperEvident("segment \(fileIndex): \(detail)")
        }

        let headerPayload: Data
        let entriesStart: Int
        switch Self.scanRecord(data, at: 0) {
        case .complete(let payload, let next):
            headerPayload = payload
            entriesStart = next
        case .badDigest(let next):
            if intactRecordFollows(data, from: next) {
                throw tamper("header checksum mismatch with an intact record following"
                    + " — corrupted in place, not torn")
            }
            guard isLast else { throw tamper("header checksum mismatch in a sealed segment") }
            return .headerUnreadable(reason: "header checksum mismatch")
        case .incomplete(let reason):
            guard isLast else { throw tamper("sealed segment header unreadable: \(reason)") }
            return .headerUnreadable(reason: reason)
        }

        let header: SegmentHeader
        do {
            header = try decoder.decode(SegmentHeader.self, from: headerPayload)
        } catch {
            // Checksum-valid but undecodable: these bytes were fully written
            // as they stand — that is an edit (or a writer this build does
            // not know), never a torn append.
            throw tamper("checksum-valid header does not decode: \(error)")
        }
        guard header.formatVersion == Self.formatVersion else {
            throw AuditStoreError.unsupportedFormat(
                "segment \(fileIndex) declares format \(header.formatVersion);"
                    + " this build reads \(Self.formatVersion)")
        }
        guard header.segmentIndex == fileIndex else {
            throw tamper("header claims index \(header.segmentIndex) but the filename says \(fileIndex)")
        }
        if let expectedPriorHead, header.priorHead != expectedPriorHead {
            throw tamper("header does not commit to the prior segment's head")
        }
        if let expectedFirstSequence, header.firstSequence != expectedFirstSequence {
            throw tamper("header sequence \(header.firstSequence) does not continue the prior"
                + " segment (expected \(expectedFirstSequence))")
        }
        // An authored near-max firstSequence would otherwise be ACCEPTED here
        // (a header-only first segment has no entry to contradict it), poison
        // `baseSequence`, and trap the first honest append's `+ 1` — a crash
        // loop, not a verdict. Entry sequences are pinned to this value plus
        // a file-size-bounded count, so this single guard also keeps the
        // per-entry `expectedSequence += 1` walk below trap-free.
        // The bound must match the WRITER's (`SecureAuditLog.link` and
        // `append` both require `< maxHonestValue`) and leave room for the
        // store's own retained window on top. A header that numbers its first
        // entry at or near the ceiling is authored: accepting it poisons
        // `baseSequence`, and every subsequent append then fails the writer's
        // guard with a bare `.io` — a SILENT, permanent denial of every
        // lethal-trifecta action that never reaches the durability ladder at
        // all (nothing is wrong with the medium) and that recovery would
        // otherwise report as `.clean`. Refuse it loudly, as the plant it is.
        let window = retention.entriesPerSegment.multipliedReportingOverflow(
            by: retention.maxSegments)
        // `partialValue` is positive whenever `overflow` is false (both
        // factors are clamped `>= 1`), so the widening conversion is safe.
        let headroom = window.overflow
            ? Self.maxSequenceHeadroom
            : min(UInt64(window.partialValue), Self.maxSequenceHeadroom)
        guard header.firstSequence < Self.maxHonestValue - headroom else {
            throw tamper("header sequence \(header.firstSequence) leaves no room to number the"
                + " store's own retained window — beyond any honest chain")
        }

        var entries: [ChainedEntry] = []
        var prev = header.priorHead
        var expectedSequence = header.firstSequence
        var offset = entriesStart
        scanning: while offset < data.count {
            switch Self.scanRecord(data, at: offset) {
            case .complete(let payload, let next):
                let entry: ChainedEntry
                do {
                    entry = try decoder.decode(ChainedEntry.self, from: payload)
                } catch {
                    throw tamper("checksum-valid record at sequence \(expectedSequence)"
                        + " does not decode: \(error)")
                }
                guard entry.prevHash == prev else {
                    throw tamper("prevHash break at sequence \(expectedSequence)")
                }
                guard entry.sequence == expectedSequence else {
                    throw tamper("record claims sequence \(entry.sequence)"
                        + " where \(expectedSequence) was expected")
                }
                // See `SecureAuditLog.verifyChain`: an empty-payload fallback
                // hashes a preimage the appender could never have written, so a
                // failed re-encode must refuse rather than verify something
                // else. `link` already refuses to APPEND on this failure.
                guard let payloadData = try? encoder.encode(entry.payload) else {
                    throw tamper("payload at sequence \(expectedSequence) could not be "
                        + "re-encoded for verification")
                }
                let recomputed = ChainedEntry.computeHash(
                    sequence: entry.sequence,
                    timestamp: entry.timestamp,
                    payloadData: payloadData,
                    prevHash: prev)
                guard entry.hash == recomputed else {
                    throw tamper("hash mismatch at sequence \(expectedSequence) — entry was modified")
                }
                entries.append(entry)
                prev = entry.hash
                expectedSequence += 1
                offset = next
            case .badDigest(let next):
                guard isLast else {
                    throw tamper("record checksum mismatch at sequence \(expectedSequence)"
                        + " in a sealed segment")
                }
                if intactRecordFollows(data, from: next) {
                    throw tamper("record checksum mismatch at sequence \(expectedSequence)"
                        + " with an intact record following — corrupted in place, not torn")
                }
                break scanning
            case .incomplete(let reason):
                guard isLast else {
                    throw tamper("sealed segment ends mid-record: \(reason)")
                }
                break scanning
            }
        }
        // The header guard above bounds where this segment STARTS; this one
        // bounds where it ENDS. Nothing on the read path limits a segment to
        // `entriesPerSegment` records — that is a WRITE-side rotation rule —
        // so a planted header just under the ceiling followed by enough valid
        // records pushes the recovered next sequence onto the ceiling itself.
        // `link` would then refuse every future append with a bare `.io`,
        // BELOW the durability ladder (nothing is wrong with the medium): a
        // permanent, silent denial of every lethal-trifecta action that
        // recovery would otherwise report as `.clean`.
        let recoveredNext = entries.last.map { $0.sequence + 1 } ?? header.firstSequence
        guard recoveredNext < Self.maxHonestValue - headroom else {
            throw tamper("recovered sequence \(recoveredNext) leaves no room to number the"
                + " store's own retained window — beyond any honest chain")
        }
        return .parsed(
            header: header, entries: entries,
            validExtent: offset, tornBytes: data.count - offset)
    }

    /// After a checksum-failed record, decide torn-vs-tamper by walking the
    /// REMAINING frames, not just the next one: crash garbage cannot produce
    /// a checksum-valid record, so ANY intact record beyond the failure —
    /// even past a RUN of corrupted ones — proves an in-place edit. The walk
    /// continues through `badDigest` frames (their length field still gives a
    /// boundary) and stops where framing itself dies. Honest residual limit:
    /// an edit that destroys FRAMING (not just digests) erases the record
    /// boundaries, no lookahead can resync past it, and that shape is
    /// reported as truncation — bounded by the external anchor, like every
    /// tail-shaped edit.
    private func intactRecordFollows(_ data: Data, from offset: Int) -> Bool {
        var offset = offset
        while offset < data.count {
            switch Self.scanRecord(data, at: offset) {
            case .complete:
                return true
            case .badDigest(let next):
                offset = next
            case .incomplete:
                return false
            }
        }
        return false
    }

    enum RecordScan {
        case complete(payload: Data, next: Int)
        /// Framing is structurally whole but the digest does not match the
        /// payload — torn if nothing valid follows, tamper if something does.
        case badDigest(next: Int)
        /// The bytes at this offset cannot even frame a record.
        case incomplete(reason: String)
    }

    /// Internal (not private): the emergency reserve scans its region with
    /// the same framing walk.
    /// - Note: every index below is taken relative to `data.startIndex`. A
    ///   `Data` slice does NOT rebase its indices, so mixing count-relative
    ///   arithmetic with subscripting traps out of bounds on any slice whose
    ///   `startIndex` is non-zero. Every current caller happens to pass a
    ///   zero-based `Data`, but this is `internal`, is documented as shared
    ///   with the emergency reserve, and takes a bare `Data` — and a trap HERE
    ///   is a crash inside launch-time recovery, the one place this file argues
    ///   must always render a verdict ("a launch-time hang renders no verdict
    ///   at all… the app can neither gate nor explain itself").
    static func scanRecord(_ data: Data, at offset: Int) -> RecordScan {
        let base = data.startIndex
        let remaining = data.count - offset
        guard remaining >= Self.lengthFieldSize else {
            return .incomplete(reason: "partial length prefix (\(remaining) byte(s))")
        }
        var length = 0
        for i in 0..<Self.lengthFieldSize {
            length = (length << 8) | Int(data[base + offset + i])
        }
        guard length > 0, length <= Self.maxPayloadBytes else {
            return .incomplete(reason: "implausible record length \(length)")
        }
        let payloadStart = offset + Self.lengthFieldSize
        let end = payloadStart + length + Self.digestSize
        guard end <= data.count else {
            return .incomplete(reason: "record extends \(end - data.count) byte(s) past end of file")
        }
        let payload = data.subdata(in: payloadStart..<(payloadStart + length))
        let digest = data.subdata(in: (payloadStart + length)..<end)
        guard Data(SHA256.hash(data: payload)) == digest else {
            return .badDigest(next: end)
        }
        return .complete(payload: payload, next: end)
    }

    // MARK: - Quarantine (evidence-preserving repair)

    /// A free sidecar name for bytes quarantined from `url` at `offset`. The
    /// offset distinguishes tears of different regions; the numeric
    /// disambiguator keeps repeat tears of the SAME region — a re-torn append
    /// at a recovered extent, or a re-torn header at a re-created index —
    /// from renaming or writing over an earlier quarantine's bytes: distinct
    /// crashes leave distinct fragments, and this store never silently
    /// destroys anything it found on disk. Single-writer under the directory
    /// lock, so probe-then-create cannot race.
    ///
    /// HONEST LIMIT: preservation is bounded, not unlimited. Repeat tears of
    /// one region get at most ``maxSidecarsPerRegion`` distinct names; past
    /// that the highest-numbered sidecar is REUSED (its bytes overwritten).
    /// Unbounded preservation would let anyone who can rewrite the
    /// (deliberately unprotected) reserve file before each launch make this
    /// library fill the disk on their behalf — and a full disk is itself the
    /// Tier-3 trigger, so the app would become the mechanism of its own
    /// fail-closed denial. Bounding the probe also keeps this walk from
    /// turning into an unbounded `stat` scan at launch.
    static let maxSidecarsPerRegion = 64

    static func availableSidecarURL(for url: URL, offset: Int) -> URL {
        var candidate = url.appendingPathExtension("torn-\(offset)")
        var attempt = 2
        while attempt <= maxSidecarsPerRegion,
              FileManager.default.fileExists(atPath: candidate.path) {
            candidate = url.appendingPathExtension("torn-\(offset)-\(attempt)")
            attempt += 1
        }
        return candidate
    }

    /// Move the torn tail bytes to a `.torn-<offset>` sidecar, trim the
    /// segment back to its last valid record, and sync everything — the
    /// sidecar's data AND its directory entry are durable before the original
    /// is trimmed, so no crash window exists in which the bytes are gone from
    /// both places. This
    /// store never silently destroys anything it found on disk; a quarantine
    /// that cannot complete throws, leaving the original intact.
    private func quarantineTornTail(
        of url: URL, fd: Int32, keeping validExtent: Int, data: Data
    ) throws -> Int {
        let torn = data.subdata(in: validExtent..<data.count)
        let sidecar = Self.availableSidecarURL(for: url, offset: validExtent)
        do {
            try torn.write(to: sidecar, options: [.atomic])
        } catch {
            throw AuditStoreError.io("could not quarantine torn tail: \(error)")
        }
        try Self.applyFileProtection(sidecar)
        try Self.fsyncFile(at: sidecar)
        // The sidecar's directory ENTRY must be durable before the trim, not
        // just its data: the atomic write lands via rename, and a crash that
        // persists the truncate but loses that dentry would erase the bytes
        // from BOTH places. Nothing after the trim mutates the namespace, so
        // no trailing directory sync is needed.
        try fsyncDirectory()
        // Trim THROUGH the descriptor whose bytes were just judged, not
        // through `url`. A path-based `truncate` re-resolves the name, so a
        // symlink swapped in after the read would zero someone else's file —
        // and the one file this must never mistakenly shorten is a live
        // segment holding acknowledged records.
        guard ftruncate(fd, off_t(validExtent)) == 0 else {
            throw AuditStoreError.io("could not trim torn tail: errno \(errno)")
        }
        try Self.mappingSyscalls { try Self.synchronize(fd) }
        return torn.count
    }

    /// Quarantine an entire file whose header never became durable (rename to
    /// a free `.torn-0` sidecar — the same index can tear again after being
    /// re-created, and the earlier fragment must survive) and sync the
    /// directory. Rename preserves the data blocks as-is, so no separate data
    /// sync is needed.
    private func quarantineWholeFile(_ url: URL, byteCount: Int) throws -> Int {
        let sidecar = Self.availableSidecarURL(for: url, offset: 0)
        guard rename(url.path, sidecar.path) == 0 else {
            throw AuditStoreError.io("could not quarantine torn segment: errno \(errno)")
        }
        try fsyncDirectory()
        return byteCount
    }

    // MARK: - Segment lifecycle

    private func createSegment(index: UInt64, firstSequence: UInt64, priorHead: String) throws {
        let url = segmentURL(index: index)
        let header = SegmentHeader(
            formatVersion: Self.formatVersion,
            segmentIndex: index,
            firstSequence: firstSequence,
            priorHead: priorHead)
        // O_APPEND is load-bearing, not habit: every write must be
        // EOF-relative so a rollback ftruncate (see append) can never leave
        // the fd's offset pointing past the truncated end — a plain fd would
        // then write a NUL hole that a later recovery quarantines together
        // with every acknowledged record after it.
        let newFD = open(url.path, O_WRONLY | O_APPEND | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard newFD >= 0 else {
            throw AuditStoreError.io("could not create segment \(index): errno \(errno)")
        }
        do {
            try Self.applyFileProtection(url)
            let payload: Data
            do {
                payload = try encoder.encode(header)
            } catch {
                throw AuditStoreError.io("could not encode segment header: \(error)")
            }
            try Self.mappingSyscalls { try Self.writeRecord(payload, to: newFD) }
            try fsyncDirectory()
        } catch {
            close(newFD)
            unlink(url.path)
            throw error
        }
        if fd >= 0 { close(fd) }
        fd = newFD
        segments.append(Segment(
            index: index, url: url, entryCount: 0,
            lastHash: priorHead, nextSequence: firstSequence))
    }

    private func segmentURL(index: UInt64) -> URL {
        directory.appendingPathComponent(
            Self.filePrefix + String(format: "%08llu", index) + "." + Self.fileExtension)
    }

    private static func listSegmentFiles(in directory: URL) throws -> [(index: UInt64, url: URL)] {
        let names: [String]
        do {
            names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        } catch {
            throw AuditStoreError.io("could not list audit directory: \(error)")
        }
        var files: [(index: UInt64, url: URL)] = []
        for name in names {
            guard name.hasPrefix(filePrefix), name.hasSuffix("." + fileExtension) else { continue }
            let digits = name.dropFirst(filePrefix.count).dropLast(fileExtension.count + 1)
            guard let index = UInt64(digits) else { continue }
            // Only the CANONICAL spelling this store writes counts as a
            // segment. `UInt64("+1")`, `UInt64("1")` and `UInt64("00000001")`
            // all parse to the same index, so an alias name would map two
            // files onto one index — and the contiguity check below would
            // then fire against itself ("segment index gap: 1 → 1"), letting
            // a ZERO-BYTE file permanently brand an honest, fully verifying
            // chain as tamper-evident. Round-tripping through the writer's own
            // formatter accepts exactly what it produces (including indices
            // past 8 digits) and skips the rest.
            guard String(format: "%08llu", index) == digits else { continue }
            files.append((index: index, url: directory.appendingPathComponent(name)))
        }
        return files.sorted { $0.index < $1.index }
    }

    // MARK: - Filesystem primitives

    private static func createDirectoryExcludedFromBackup(_ directory: URL) throws {
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        } catch {
            throw AuditStoreError.io("could not create audit directory: \(error)")
        }
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        var url = directory
        do {
            try url.setResourceValues(values)
        } catch {
            throw AuditStoreError.io("could not exclude audit directory from backup: \(error)")
        }
        // Make the audit directory's OWN entry durable in its parent. Every
        // later sync targets the directory or files inside it; if the mkdir
        // itself never persisted, a first-run crash could vanish the whole
        // store and the next launch would report freshStart — silent loss of
        // evidence for actions that did execute. Once at init, so the cost
        // is nothing.
        let parentFD = open(directory.deletingLastPathComponent().path, O_RDONLY)
        guard parentFD >= 0 else {
            throw AuditStoreError.io("could not open audit directory's parent for fsync: errno \(errno)")
        }
        defer { close(parentFD) }
        try mappingSyscalls { try synchronize(parentFD) }
    }

    /// Class C — writable after first unlock (including while locked), which
    /// is exactly when gate decisions still happen. See the file header for
    /// the full justification. Enforced where Data Protection exists; a
    /// failure to apply it throws rather than silently storing unprotected.
    private static func applyFileProtection(_ url: URL) throws {
        #if os(iOS) || os(watchOS) || os(tvOS) || os(visionOS)
        do {
            try FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                ofItemAtPath: url.path)
        } catch {
            throw AuditStoreError.io("could not set data-protection class: \(error)")
        }
        #endif
    }

    private func currentSegmentSize() throws -> off_t {
        var status = stat()
        guard fstat(fd, &status) == 0 else {
            throw AuditStoreError.io("fstat failed: errno \(errno)")
        }
        return status.st_size
    }

    /// Keep a library-authored notice from growing without bound.
    private static func bounded(_ text: String, limit: Int = 200) -> String {
        text.count <= limit ? text : String(text.prefix(limit)) + "…"
    }

    /// Move a file out of the store's way without deleting it.
    ///
    /// BEST EFFORT AND NON-FATAL, deliberately — the same rule the emergency
    /// reserve applies to its own quarantine: "blocking forensics must never
    /// become a way to disable the ladder". The verdict (this file is not part
    /// of the chain) is unconditional; PRESERVING its bytes is not. If the
    /// rename fails, the file is unlinked instead, and if that fails too the
    /// caller carries on and says so in the notice. An attacker who can make
    /// quarantine fail must not thereby keep the store shut.
    ///
    /// Returns a human-readable description of what happened, for the notice.
    private static func quarantine(_ url: URL, reason: String) -> String {
        let aside = url.deletingLastPathComponent()
            .appendingPathComponent(url.lastPathComponent + ".quarantined")
        // Any prior quarantine of the same name is itself debris; replace it
        // rather than accumulate, so a repeated plant cannot grow the
        // directory without bound.
        _ = unlink(aside.path)
        if rename(url.path, aside.path) == 0 {
            return "\(url.lastPathComponent): \(reason) — preserved as "
                + "\(aside.lastPathComponent)"
        }
        let renameErrno = errno
        if unlink(url.path) == 0 {
            return "\(url.lastPathComponent): \(reason) — could not be preserved "
                + "(rename errno \(renameErrno)); removed so the store could open"
        }
        return "\(url.lastPathComponent): \(reason) — could NOT be set aside "
            + "(rename errno \(renameErrno), unlink errno \(errno)); the store opened anyway "
            + "and this file is still present"
    }

    /// One writer per directory, enforced with an advisory `flock` on a lock
    /// file held for the store's lifetime. A second instance — same process
    /// or another (an App Intents extension alongside the app) — fails its
    /// construction instead of interleaving records into the chain. Advisory:
    /// this coordinates cooperating instances of this code, nothing more.
    private static func acquireDirectoryLock(
        _ directory: URL, notices: inout [String]
    ) throws -> Int32 {
        let url = directory.appendingPathComponent("tainlock-audit.lock")
        // The FIRST file every launch touches, so it is also the first thing a
        // plant can aim at: `openRegularFile` is what keeps a FIFO here from
        // hanging construction forever instead of failing it. See its doc.
        //
        // But failing construction is not good enough either, and that was a
        // real defect: `mkfifo tainlock-audit.lock` in the audit directory made
        // every subsequent launch throw, permanently, and a store that cannot
        // open denies every lethal-trifecta action forever. The lock file holds
        // NO EVIDENCE — it exists only to serialize writers — so a non-regular
        // object at that path is unambiguously debris and is set aside rather
        // than allowed to wedge the store. The emergency reserve already
        // reasons exactly this way about its own region; the segment store
        // simply had no equivalent.
        var lockFD: Int32
        do {
            (lockFD, _) = try Self.openRegularFile(url, flags: O_WRONLY | O_CREAT)
        } catch {
            notices.append(Self.quarantine(
                url, reason: "the writer lock path was not a regular file "
                    + "(\(Self.bounded(String(describing: error)))); it carries no evidence, so it "
                    + "was replaced rather than allowed to wedge the store shut"))
            // One retry only. If a second attempt still cannot get a regular
            // file there, something is wrong that setting a file aside does not
            // explain, and refusing is right.
            (lockFD, _) = try Self.openRegularFile(url, flags: O_WRONLY | O_CREAT)
        }
        guard flock(lockFD, LOCK_EX | LOCK_NB) == 0 else {
            close(lockFD)
            throw AuditStoreError.io(
                "another SecureAuditLog already owns this directory"
                    + " — one writer per audit directory")
        }
        do {
            try applyFileProtection(url)
        } catch {
            close(lockFD)
            throw error
        }
        return lockFD
    }

    /// `O_NOFOLLOW`: recovery has just read and verified this path's CONTENT,
    /// so the fd we append through must be the same kind of object it judged
    /// — never a symlink swapped in at the last moment, which would append
    /// acknowledged records into whatever it points at.
    private static func openForAppend(_ url: URL) throws -> Int32 {
        try openRegularFile(url, flags: O_WRONLY | O_APPEND).fd
    }

    /// How many bytes of segment files one recovery may read: the retention
    /// window scaled by a generous per-entry allowance, never below
    /// ``minRecoverableBytes``. Saturates instead of trapping — an absurd
    /// retention configuration must not make the budget itself wrap.
    /// Internal (not private) so the bound is assertable in tests.
    static func recoveryBudget(for retention: AuditRetentionPolicy) -> Int {
        let window = retention.entriesPerSegment.multipliedReportingOverflow(
            by: retention.maxSegments)
        guard !window.overflow else { return Int.max }
        let scaled = window.partialValue.multipliedReportingOverflow(
            by: Self.recoveryBytesPerEntry)
        guard !scaled.overflow else { return Int.max }
        return max(Self.minRecoverableBytes, scaled.partialValue)
    }

    /// Open a file in the audit directory and judge WHAT WAS OPENED through
    /// the fd itself, never through its path.
    ///
    /// Everything in this directory is attacker-plantable — the same
    /// capability `EmergencyAuditReserve.openRegion` is written against — so a
    /// path-based `stat` decides nothing: it can describe one object while the
    /// `open` that follows gets another. Three defenses, each closing a
    /// distinct plant:
    ///
    /// - `O_NOFOLLOW` refuses a symlink, so sizing, reading, or trimming can
    ///   never be redirected onto a target the check never saw.
    /// - `O_NONBLOCK` keeps the OPEN ITSELF from parking forever on a planted
    ///   FIFO or device node. `open(O_WRONLY)` on a reader-less FIFO blocks
    ///   indefinitely, and a launch that hangs before recovery can report ANY
    ///   verdict is strictly worse than one that refuses: the audit layer is
    ///   down, the app cannot gate, and there is no error saying why. The flag
    ///   is cleared before the fd is returned, so ordinary blocking reads and
    ///   writes behave exactly as they always did.
    /// - The `S_IFREG` check refuses whatever non-file did manage to open.
    ///
    /// The size comes from `fstat` on that same fd, so nothing can grow
    /// between the check and the read.
    private static func openRegularFile(
        _ url: URL, flags: Int32, mode: mode_t = 0o600
    ) throws -> (fd: Int32, size: off_t) {
        let fd = open(url.path, flags | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, mode)
        guard fd >= 0 else {
            throw AuditStoreError.io(
                "could not open \(url.lastPathComponent): errno \(errno)")
        }
        var status = stat()
        guard fstat(fd, &status) == 0 else {
            let code = errno
            close(fd)
            throw AuditStoreError.io(
                "could not stat \(url.lastPathComponent): errno \(code)")
        }
        guard (status.st_mode & S_IFMT) == S_IFREG else {
            close(fd)
            throw AuditStoreError.io(
                "\(url.lastPathComponent) is not a regular file — it was planted,"
                    + " not written by this store")
        }
        let openFlags = fcntl(fd, F_GETFL)
        if openFlags >= 0 { _ = fcntl(fd, F_SETFL, openFlags & ~O_NONBLOCK) }
        return (fd, status.st_size)
    }

    /// Read `count` bytes from `fd` with `pread`, so the read is anchored to
    /// the open file description rather than to a path or a shared offset.
    ///
    /// A short read is honest, not an error: the file shrank under a racing
    /// truncate, and recovery judges the bytes that are really there (a
    /// too-short segment reads as a torn tail, which is already a fail-closed
    /// path) instead of a buffer padded with zeroes it never read.
    private static func readFully(fd: Int32, count: Int, name: String) throws -> Data {
        guard count > 0 else { return Data() }
        var buffer = [UInt8](repeating: 0, count: count)
        var read = 0
        while read < count {
            let n = try buffer.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else {
                    throw AuditStoreError.io("read buffer has no base address")
                }
                return pread(fd, base + read, count - read, off_t(read))
            }
            if n > 0 {
                read += n
            } else if n == 0 {
                break
            } else if errno == EINTR {
                continue
            } else {
                throw AuditStoreError.io("could not read \(name): errno \(errno)")
            }
        }
        buffer.removeLast(count - read)
        return Data(buffer)
    }

    /// Frame and persist one record — [4-byte BE length][payload][SHA-256] —
    /// then push it to stable media. Internal (not private): the emergency
    /// reserve writes the SAME framing so its region is scannable by the same
    /// recovery code. Throws ``SyscallError`` (see `writeFully`).
    static func writeRecord(_ payload: Data, to fd: Int32) throws {
        var record = Data(capacity: lengthFieldSize + payload.count + digestSize)
        withUnsafeBytes(of: UInt32(payload.count).bigEndian) { record.append(contentsOf: $0) }
        record.append(payload)
        record.append(contentsOf: Data(SHA256.hash(data: payload)))
        try writeFully(record, to: fd)
        try synchronize(fd)
    }

    /// Throws ``SyscallError`` (errno preserved) so `append`'s degradation
    /// classification can see WHICH syscall failed; every non-append caller
    /// converts via `mappingSyscalls` / `asStoreError` before the error can
    /// reach public API.
    private static func writeFully(_ data: Data, to fd: Int32) throws {
        try data.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            guard let base = buffer.baseAddress else {
                throw AuditStoreError.io("write buffer has no base address")
            }
            var written = 0
            while written < buffer.count {
                let n = write(fd, base + written, buffer.count - written)
                if n > 0 {
                    written += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    throw SyscallError(call: "write", code: errno)
                }
            }
        }
    }

    /// Push written bytes through to stable media. `F_FULLFSYNC` first —
    /// plain `fsync` leaves data in the drive cache on Apple hardware — with
    /// `fsync` as the honest fallback ONLY on filesystems that reject the
    /// fcntl outright (network mounts). Any other `F_FULLFSYNC` failure fails
    /// the sync: silently downgrading a transient error to drive-cache
    /// durability would quietly weaken the one guarantee this store sells.
    /// Internal (not private): `EmergencyAuditReserve` holds its reserved
    /// region to the SAME sync discipline — degraded durability is still
    /// durability. Throws ``SyscallError`` (see `writeFully`).
    static func synchronize(_ fd: Int32) throws {
        while true {
            if fcntl(fd, F_FULLFSYNC) == 0 { return }
            if errno == EINTR { continue }
            break
        }
        let fullFsyncErrno = errno
        guard fullFsyncErrno == ENOTSUP || fullFsyncErrno == EINVAL || fullFsyncErrno == ENOTTY else {
            throw SyscallError(call: "F_FULLFSYNC", code: fullFsyncErrno)
        }
        while true {
            if fsync(fd) == 0 { return }
            if errno == EINTR { continue }
            throw SyscallError(call: "fsync", code: errno)
        }
    }

    /// Convert a raw ``SyscallError`` into the public ``AuditStoreError`` on
    /// paths that do not need the errno (everything except `append`).
    static func mappingSyscalls<T>(_ body: () throws -> T) throws -> T {
        do { return try body() } catch let syscall as SyscallError {
            throw syscall.asStoreError
        }
    }

    private static func fsyncFile(at url: URL) throws {
        let (fd, _) = try openRegularFile(url, flags: O_WRONLY)
        defer { close(fd) }
        try mappingSyscalls { try synchronize(fd) }
    }

    /// Sync the directory itself so a just-created or just-deleted segment
    /// entry survives a crash — the classic missing step in "durable" logs.
    private func fsyncDirectory() throws {
        // `O_DIRECTORY` is the exact check (ENOTDIR if the path is not one) and
        // `O_NONBLOCK` keeps the open from parking if it is a FIFO.
        let dirFD = open(directory.path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NONBLOCK)
        guard dirFD >= 0 else {
            throw AuditStoreError.io("could not open audit directory for fsync: errno \(errno)")
        }
        defer { close(dirFD) }
        try Self.mappingSyscalls { try Self.synchronize(dirFD) }
    }
}
