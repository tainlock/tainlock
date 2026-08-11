// SPDX-License-Identifier: Apache-2.0
//
//  RulePackInstaller.swift
//  Sentinel
//
//  Cross-launch rule-pack lifecycle: the persisted, monotonic version floor
//  (rollback protection that survives relaunch), the persisted revocation
//  union ("permanently disabled" that actually persists), and staleness
//  detection (starvation — "updates stopped arriving" — made visible instead
//  of silent).
//
//  DESIGN — tighten-only state, persist-before-activate. Every field the
//  installer persists can only ratchet in the stricter direction: the pack
//  floor and revocation-list version only increase, the revoked-key set only
//  grows (a union across every accepted list, so a vendor mistake — a
//  non-cumulative list — can never resurrect a key on-device). State is
//  persisted BEFORE activation, so no pack ever runs ahead of the rollback
//  protection that should outlive it; every failure path leaves state as
//  strict or stricter than before.
//
//  STARVATION, STATED FIRMLY (Principle 2): an attacker who can block pack
//  delivery degrades DETECTION COVERAGE to the built-in baseline (or the
//  last-activated pack) — and that is ALL. Gate and policy semantics are not
//  rule-pack-controlled; no amount of starvation weakens `guardAction`,
//  taint, budgets, or audit. What starvation does cost is coverage against
//  newer attack patterns, which is why it must be VISIBLE: configure
//  `maxPackAge` and check `stalenessReport` (e.g. at launch and periodically)
//  — staleness raises a `.rules`/`pack-stale` diagnostic event (once per
//  episode per instance) and returns a typed report the host can alert on or
//  record as a security event. The staleness clock measures the age of the
//  NEWEST pack content that actually ACTIVATED here: re-installing the same
//  version — the normal at-launch replay, or an attacker serving the current
//  envelope forever — does NOT reset it, and neither does an install whose
//  activation failed, so "the data is old" cannot be masked by "a delivery
//  happened". A reference timestamp in the FUTURE (clock rollback, or a
//  planted state file) is treated as an anomaly and reports STALE rather than
//  healthy — otherwise one forward-dated field silences the alarm forever.
//
//  HONEST LIMITS: the state store is honest storage, NOT tamper-proof — its
//  integrity is the integrity of the host-chosen location, and that cuts in
//  BOTH directions. Loosening: an attacker with write access can delete the
//  state, resetting the floor and dropping the revocation union (deletion is
//  indistinguishable from a first launch and therefore SILENT; only an
//  unreadable-but-present blob is loud). They still cannot forge a pack, and
//  any re-delivered current revocation list restores the union. Wedging: the
//  same attacker can plant an absurd floor or the vendor's own key ID in the
//  revoked set, and because the state is deliberately one-way there is no
//  API that lowers it — pack updates are then refused until the state file
//  is removed or the app updates (detection coverage freezes at what is
//  already loaded; gate semantics are untouched — the same recovery class as
//  a burned version space). Staleness uses the device wall clock: moving it
//  FORWARD ages the state faster (louder, not quieter), and moving it
//  backwards now reports the anomaly instead of reading as fresh — but a
//  clock the attacker controls is still a clock, so this is detection, not
//  prevention. `FileRulePackStateStore` writes atomically (rename) but does
//  NOT fsync: a power cut can lose the most recent raise, leaving the floor
//  one step behind — within that window an older SIGNED pack could replay
//  once. The tighten-only merge is per-writer: the actor serializes
//  in-process, but two PROCESSES sharing one store (an app and its extension)
//  can interleave load/save with no file lock, and one writer's raise can be
//  overwritten by the other's concurrent save. Use one writer per store, or a
//  store implementation that locks.
//

import Foundation

/// The small, tighten-only state ``RulePackInstaller`` persists across
/// launches. A stored artifact: fields are versioned and decode fail-closed
/// (an unreadable or future-versioned blob is treated as corrupt, preserved
/// aside where the store supports it, reported loudly, and tracking restarts
/// — see the installer's honest limits).
public struct RulePackUpdateState: Sendable, Codable, Equatable {
    /// The state schema version this binary understands.
    public static let supportedFormatVersion = 1

    /// Schema version of this blob.
    public var stateFormatVersion: Int
    /// When tracking began (first installer launch) — the staleness reference
    /// until a pack first activates.
    public var created: Date
    /// The rollback floor: the highest pack version ever activated here.
    /// Only ever increases.
    public var minimumPackVersion: UInt64
    /// The highest revocation-list version ever accepted. Only ever increases.
    public var revocationVersion: UInt64
    /// The union of every revoked key ID ever accepted, sorted for a
    /// deterministic encoding. Only ever grows (bounded on load by
    /// ``RulePackLimits/maxPersistedRevokedKeys``).
    public var revokedKeyIDs: [String]
    /// When STRICTLY NEWER pack content last verified and activated — the
    /// staleness reference. Deliberately not refreshed by a same-version
    /// re-install (see the file header).
    public var lastActivation: Date?

    public init(
        stateFormatVersion: Int = RulePackUpdateState.supportedFormatVersion,
        created: Date,
        minimumPackVersion: UInt64 = 0,
        revocationVersion: UInt64 = 0,
        revokedKeyIDs: [String] = [],
        lastActivation: Date? = nil
    ) {
        self.stateFormatVersion = stateFormatVersion
        self.created = created
        self.minimumPackVersion = minimumPackVersion
        self.revocationVersion = revocationVersion
        self.revokedKeyIDs = revokedKeyIDs
        self.lastActivation = lastActivation
    }
}

/// Persistence seam for ``RulePackUpdateState``. Implementations SHOULD be
/// durable across launches and atomic per save, and SHOULD preserve an
/// unreadable blob (move it aside rather than leaving it in place to be
/// overwritten — the revocation union is the one field that cannot be
/// re-derived locally). They hold no secrets (versions, public-key digests,
/// dates) — integrity, not confidentiality, is what matters, and integrity is
/// only as strong as the chosen location (see the installer's honest limits).
public protocol RulePackStateStore: Sendable {
    /// Return the stored state, `nil` if none has ever been saved, or throw
    /// if a stored blob exists but cannot be read or decoded (the installer
    /// reports the reset loudly rather than silently starting fresh).
    func loadState() throws -> RulePackUpdateState?
    /// Persist `state`, replacing any previous state.
    func saveState(_ state: RulePackUpdateState) throws
}

/// File-backed ``RulePackStateStore``: one small JSON file, written
/// atomically (rename — no fsync; see the honest limits in the file header).
/// No file-protection class is applied — the contents are public values, and
/// a protection class would not add the integrity that actually matters here.
///
/// Reads are defensive for an attacker-writable location: only a regular
/// file within ``maxStateBytes`` is decoded, the revoked-ID union is bounded
/// by ``RulePackLimits/maxPersistedRevokedKeys``, and an unreadable or
/// invalid blob is MOVED ASIDE to `<file>.corrupt` (best-effort, preserving
/// the bytes for recovery) before the error is thrown. A missing file and a
/// never-saved store are indistinguishable by design — deletion is the
/// silent reset the honest limits concede.
public struct FileRulePackStateStore: RulePackStateStore {
    /// Cap on the state file size. Far above any legitimate state; a larger
    /// file is not ours.
    public static let maxStateBytes = 1 << 20 // 1 MiB

    public let url: URL

    /// - Parameter url: file location (e.g. inside Application Support).
    ///   Parent directories are created on first save.
    public init(url: URL) {
        self.url = url
    }

    public func loadState() throws -> RulePackUpdateState? {
        // Judged through the FD we hold, never by path: a stat-then-read
        // sequence is a TOCTOU in an attacker-writable directory (swap in a
        // symlink to an arbitrarily large target between the check and the
        // read and `Data(contentsOf:)` follows it). `O_NOFOLLOW` refuses a
        // final symlink outright; `O_NONBLOCK` keeps a planted FIFO from
        // hanging the open (harmless for regular-file reads); the type and
        // the byte bound are enforced on the OPEN descriptor.
        let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        if fd < 0 {
            let code = errno
            if code == ENOENT || code == ENOTDIR {
                return nil // missing — same as never saved
            }
            // Present but unopenable (symlink plant, permissions, …): loud,
            // with the occupant preserved aside so the follow-up fresh save
            // cannot destroy it.
            quarantine()
            throw RulePackError.statePersistenceFailed("state file could not be opened: errno \(code)")
        }
        defer { close(fd) }
        do {
            var status = stat()
            guard fstat(fd, &status) == 0, (status.st_mode & S_IFMT) == S_IFREG else {
                throw RulePackError.statePersistenceFailed("state path is not a regular file")
            }
            let data = try Self.readBounded(fd)
            // Decode failures are re-typed: every failure a host must catch
            // from this API is a `RulePackError`, so a raw `DecodingError`
            // escaping would slip past the documented `catch` (and its
            // description quotes the malformed bytes).
            guard let state = try? JSONDecoder().decode(RulePackUpdateState.self, from: data) else {
                throw RulePackError.statePersistenceFailed("state file is not a decodable state blob")
            }
            guard state.stateFormatVersion == RulePackUpdateState.supportedFormatVersion else {
                throw RulePackError.statePersistenceFailed(
                    "unsupported state format version \(state.stateFormatVersion)")
            }
            guard state.revokedKeyIDs.count <= RulePackLimits.maxPersistedRevokedKeys else {
                throw RulePackError.statePersistenceFailed(
                    "revoked-key union exceeds \(RulePackLimits.maxPersistedRevokedKeys) entries")
            }
            return state
        } catch {
            quarantine()
            throw error
        }
    }

    public func saveState(_ state: RulePackUpdateState) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(state)
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try data.write(to: url, options: [.atomic])
    }

    /// Read the open descriptor to EOF, refusing past ``maxStateBytes`` — the
    /// bound is enforced on the bytes actually read, so a file that grows
    /// after `fstat` cannot outgrow it.
    private static func readBounded(_ fd: Int32) throws -> Data {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = read(fd, &buffer, buffer.count)
            if count == 0 { return data }
            if count < 0 {
                let code = errno
                if code == EINTR { continue }
                throw RulePackError.statePersistenceFailed("state file read failed: errno \(code)")
            }
            data.append(contentsOf: buffer[0..<count])
            guard data.count <= Self.maxStateBytes else {
                throw RulePackError.statePersistenceFailed(
                    "state file exceeds \(Self.maxStateBytes) bytes")
            }
        }
    }

    /// Move an unreadable blob aside so the follow-up fresh save cannot
    /// destroy it. Best-effort: forensics preservation must never become a
    /// way to wedge the store.
    private func quarantine() {
        let aside = url.appendingPathExtension("corrupt")
        try? FileManager.default.removeItem(at: aside)
        try? FileManager.default.moveItem(at: url, to: aside)
    }
}

/// The result of a staleness check: how long since strictly newer pack
/// content last activated (or, if none ever has, since tracking began),
/// measured against the configured maximum. Detection, not prevention — see
/// the file header.
public struct RulePackStalenessReport: Sendable, Equatable {
    /// `true` when a `maxPackAge` is configured and either `age` exceeds it
    /// or the reference timestamp is in the FUTURE (see ``clockAnomaly``) —
    /// an ambiguous clock resolves to the stricter disposition.
    public let isStale: Bool
    /// Seconds since the last new-content activation (or tracking start).
    /// Can be negative if the reference is in the future — reported as-is,
    /// because a clock anomaly is worth seeing, not smoothing over.
    public let age: TimeInterval
    /// The reference timestamp is in the future: the wall clock moved
    /// backwards, or someone planted a forward-dated state file. Either way
    /// the age is not evidence of freshness, so it never reads as healthy —
    /// a configured `maxPackAge` reports stale.
    public let clockAnomaly: Bool
    /// The configured maximum, if any.
    public let maxAge: TimeInterval?
    /// The rule-set version currently in force for this task
    /// (`SentinelRules.activeVersion`; 0 = built-in baseline).
    public let activeVersion: UInt64
    /// The persisted rollback floor.
    public let floorVersion: UInt64
    /// Whether any new-content activation has ever been recorded on this
    /// state. `false` with a large `age` means updates NEVER arrived, not
    /// that they stopped.
    public let hasEverActivated: Bool
}

/// The cross-launch rule-pack lifecycle manager: verifies and activates packs
/// against a PERSISTED monotonic version floor, accumulates root-signed
/// revocations durably, and makes update starvation visible.
///
/// **Guarantees:** the persisted floor only ever rises, and it is persisted
/// BEFORE activation (a persistence failure refuses the pack — state can
/// never lag behind what ran). The revocation set only ever grows. A pack
/// below the floor, or signed by a revoked key, is refused even with a valid
/// signature chain — and every refusal emits a `.rules`/`install-rejected`
/// diagnostic event, so probing is visible. All verification is
/// ``RulePackVerifier``'s — the installer adds persistence and visibility,
/// never a second (weaker) path.
///
/// **Does not guarantee:** state-store integrity against an attacker with
/// write access to it (in EITHER direction — reset or wedge; see the file
/// header), wall-clock honesty for staleness, retraction of an
/// already-active pack when its key is later revoked (revocation gates
/// LOADING; a pack activated before its key was revoked stays in force until
/// the process restarts), or delivery — the host still fetches and supplies
/// every byte (Sentinel has no network code).
///
/// Typical wiring — at launch, re-install the pack bytes the host keeps (the
/// installer's floor makes replaying your own stored envelope safe, an
/// attacker swapping it for an older signed one is exactly what the floor
/// refuses, and a same-version replay does not touch the staleness clock),
/// then check staleness:
///
/// ```swift
/// let installer = try RulePackInstaller(
///     rootPublicKeys: [rootKey],
///     store: FileRulePackStateStore(url: stateURL),
///     maxPackAge: 30 * 24 * 3600)
/// if let list = storedRevocationBytes { try await installer.installRevocationList(list) }
/// if let pack = storedPackBytes { try await installer.install(pack) }
/// let report = await installer.stalenessReport()
/// ```
public actor RulePackInstaller {
    private let trustedPublicKeys: [Data]
    private let rootPublicKeys: [Data]
    private let store: RulePackStateStore
    private let maxPackAge: TimeInterval?
    private let diagnostics: DiagnosticSink?
    /// The global-activation seam. Shipping code always uses
    /// `SentinelRules.activate`; tests inject a recorder so installer logic
    /// is provable without touching the process-wide ratchet.
    private let activate: @Sendable (VerifiedRulePack) throws -> Void
    private var state: RulePackUpdateState
    /// One `pack-stale` event per staleness episode per instance: set when
    /// the event fires, cleared when new content activates. A host polling
    /// `stalenessReport` per request must not flood the sink.
    private var staleAnnounced = false
    /// One `state-reset` notice per instance (see ``stateWasReset``).
    private var resetAnnounced = false

    /// - Parameters:
    ///   - trustedPublicKeys: directly pinned signing keys (format 1), if any.
    ///   - rootPublicKeys: pinned root keys (format 2 + revocation lists), if
    ///     any. At least one key across both lists is required.
    ///   - store: durable state persistence (see ``FileRulePackStateStore``).
    ///   - maxPackAge: seconds after which the absence of NEW pack content is
    ///     reported stale. `nil` disables staleness detection.
    ///   - diagnostics: receives `.rules` lifecycle events (installs,
    ///     rejections, revocations, staleness, state resets). Observability
    ///     only.
    ///   - now: injectable clock for tests.
    ///
    /// Throws ``RulePackError/invalidPublicKey`` for a misconfigured key set
    /// (loud at construction). An unreadable state store does NOT throw: the
    /// floor it held is already lost either way, so the installer restarts
    /// tracking, emits a `.rules`/`state-reset` notice, and persists a fresh
    /// state — silent-vs-loud is the only choice left, and loud wins. (A
    /// store that PRESERVES the unreadable blob, as `FileRulePackStateStore`
    /// does, keeps the old bytes recoverable beside the fresh state.)
    public init(
        trustedPublicKeys: [Data] = [],
        rootPublicKeys: [Data] = [],
        store: RulePackStateStore,
        maxPackAge: TimeInterval? = nil,
        diagnostics: DiagnosticSink? = nil,
        now: Date = Date()
    ) throws {
        try self.init(
            trustedPublicKeys: trustedPublicKeys, rootPublicKeys: rootPublicKeys,
            store: store, maxPackAge: maxPackAge, diagnostics: diagnostics, now: now,
            activate: { try SentinelRules.activate($0) })
    }

    /// Test seam: identical to the public initializer plus an injectable
    /// activation hook. Package-scoped so shipping code cannot substitute a
    /// weaker activation.
    package init(
        trustedPublicKeys: [Data] = [],
        rootPublicKeys: [Data] = [],
        store: RulePackStateStore,
        maxPackAge: TimeInterval? = nil,
        diagnostics: DiagnosticSink? = nil,
        now: Date = Date(),
        activate: @escaping @Sendable (VerifiedRulePack) throws -> Void
    ) throws {
        // Validate the key configuration eagerly — same rule as the verifier:
        // misconfiguration is loud at construction, not a quiet inability to
        // verify later.
        _ = try RulePackVerifier(
            trustedPublicKeys: trustedPublicKeys, rootPublicKeys: rootPublicKeys)
        self.trustedPublicKeys = trustedPublicKeys
        self.rootPublicKeys = rootPublicKeys
        self.store = store
        self.maxPackAge = maxPackAge
        self.diagnostics = diagnostics
        self.activate = activate

        do {
            if let loaded = try store.loadState() {
                let clean = Self.sanitized(loaded)
                self.state = clean.state
                if clean.truncated {
                    self.resetAnnounced = true
                    diagnostics?.emit(.rulesStateReset(reason: "over-cap"))
                }
            } else {
                self.state = RulePackUpdateState(created: now)
                // Best-effort: establish the staleness reference now so
                // "never got an update" ages from first launch, not from
                // whenever a save first succeeds.
                try? store.saveState(self.state)
            }
        } catch {
            // Start tracking from zero IN MEMORY — with no readable state there
            // is no floor to honour — but DO NOT write those zeros back.
            //
            // Writing them back was a rule-pack DOWNGRADE PRIMITIVE. The
            // justification for it ("the floor it held is already lost either
            // way") is true for a corrupt blob and false for a store that
            // merely failed to answer, and `RulePackStateStore` explicitly
            // invites Keychain- and CloudKit-backed implementations: a Keychain
            // store returning `errSecInteractionNotAllowed` on a
            // pre-first-unlock launch, or a network hiccup, is an ordinary
            // TRANSIENT error. One of those used to overwrite an intact floor
            // and an intact revocation union with nothing — after which the
            // device accepted any signed pack ≥ 1 and loaded packs signed by a
            // revoked key.
            //
            // Not persisting costs nothing and recovers by itself: `persist`
            // merges tighten-only against whatever the store can read at the
            // time, so the moment the store answers again the real floor and
            // the real union come back and re-tighten this instance. The only
            // case where the zeros were "already lost" is a genuinely
            // unreadable blob — and there, writing them is not needed either.
            self.state = RulePackUpdateState(created: now)
            self.resetAnnounced = true
            diagnostics?.emit(.rulesStateReset(reason: "unreadable"))
        }
    }

    /// The current tighten-only state (for host telemetry and tests).
    public var currentState: RulePackUpdateState { state }

    /// Whether persisted state was found unreadable and tracking restarted —
    /// the rollback floor and revocation union it held are LOST until
    /// re-learned. Exposed as state, not only as a diagnostic event, because
    /// the sink is optional and defaults to `nil`: without this a host that
    /// wires no sink would take a silent loss of both protections. Latches
    /// once set; a fresh instance re-evaluates.
    public var stateWasReset: Bool { resetAnnounced }

    /// Verify `envelope` against the persisted floor and revocation set,
    /// persist the raised floor, then activate the pack process-wide.
    ///
    /// Order matters and is part of the guarantee: verify → persist the new
    /// floor → activate. A verification failure changes nothing; a
    /// persistence failure throws
    /// ``RulePackError/statePersistenceFailed(_:)`` with nothing activated;
    /// an activation race (another path activated a newer pack first) throws
    /// ``RulePackError/staleVersion(version:required:)`` with the floor
    /// already raised — strictly tighter, never looser. Every refusal emits
    /// a `.rules`/`install-rejected` event before the error propagates.
    ///
    /// The staleness clock advances only for STRICTLY NEWER content that
    /// actually activated — a same-version redelivery (the at-launch replay,
    /// or an attacker looping the current envelope) verifies and succeeds
    /// idempotently without resetting it. Idempotent means idempotent: when
    /// the process-wide rule set is already at or beyond this pack's version,
    /// the global ratchet's refusal is treated as success, not as an error,
    /// because the rules in force are already at least as new.
    @discardableResult
    public func install(_ envelope: Data, now: Date = Date()) throws -> VerifiedRulePack {
        do {
            adoptStoredTightenings()
            let verified = try makeVerifier().verify(
                envelope, minimumVersion: state.minimumPackVersion)
            let isNewContent = verified.version > state.minimumPackVersion

            // The FLOOR is committed before activation: rollback protection
            // must never lag behind what ran. The staleness TIMESTAMP is not
            // committed here — an activation that fails must not leave behind
            // a record that new content arrived (that would reset the
            // starvation clock for a full `maxPackAge` on the strength of an
            // install that never happened).
            var updated = state
            updated.minimumPackVersion = max(updated.minimumPackVersion, verified.version)
            try persist(updated)

            do {
                try activate(verified)
            } catch let error as RulePackError {
                // An equal-or-older refusal from the global ratchet is not a
                // failure of THIS install: the rule set already in force is at
                // least as new as the pack we just verified, so re-delivering
                // the current envelope (the documented at-launch replay, a
                // foreground refresh, a retry) is an idempotent no-op — not a
                // probe worth an `install-rejected` event. A refusal of
                // strictly newer content is a real race and still propagates.
                guard case .staleVersion = error, !isNewContent else { throw error }
            }

            if isNewContent {
                // Stamped only now, after activation actually succeeded. A
                // failure to persist the stamp leaves the clock reading OLDER
                // than reality — the fail-closed direction (it reports stale
                // sooner) — so it must not fail the install that already took
                // effect; `clockStamped: false` makes it visible instead.
                var stamped = state
                stamped.lastActivation = now
                let stampPersisted = (try? persist(stamped)) != nil
                staleAnnounced = false
                diagnostics?.emit(.rulesPackInstalled(
                    version: verified.version, findingCount: verified.findings.count,
                    clockStamped: stampPersisted))
                return verified
            }
            diagnostics?.emit(.rulesPackInstalled(
                version: verified.version, findingCount: verified.findings.count,
                clockStamped: true))
            return verified
        } catch {
            diagnostics?.emit(.rulesInstallRejected(
                artifact: "pack", kind: Self.rejectionLabel(error)))
            throw error
        }
    }

    /// Verify a root-signed revocation list against the persisted list-version
    /// floor and fold its key IDs into the persisted union.
    ///
    /// Redelivery of the current list is idempotent; an older list throws
    /// ``RulePackError/staleRevocationList(version:required:)``. IDs only
    /// ever accumulate — see ``VerifiedRulePackRevocationList/merging(_:)``'s
    /// rationale. Refusals emit a `.rules`/`install-rejected` event.
    @discardableResult
    public func installRevocationList(_ envelope: Data) throws -> VerifiedRulePackRevocationList {
        do {
            adoptStoredTightenings()
            let verified = try makeVerifier().verifyRevocationList(
                envelope, minimumVersion: state.revocationVersion)
            var updated = state
            updated.revocationVersion = max(updated.revocationVersion, verified.version)
            let union = Set(updated.revokedKeyIDs).union(verified.revokedKeyIDs)
            // A union past the cap must NOT refuse the install.
            //
            // Refusing was the previous behaviour, and it handed an attacker a
            // permanent kill-switch wedge: plant `maxPersistedRevokedKeys`
            // well-formed ids into the state file and every future revocation
            // list — including the one revoking the key the attacker is using —
            // throws `.limitExceeded` forever, while pack installs keep
            // succeeding normally. The design names revocation as the ONLY kill
            // switch ("no time-based key expiry ON PURPOSE"), so wedging it
            // shut is as serious as forging a pack.
            //
            // The freshly verified ids are protected through truncation, so the
            // delivery always takes effect; only unauthenticated ids already on
            // disk can be displaced. Over-cap state is announced rather than
            // absorbed silently.
            updated.revokedKeyIDs = union.sorted()
            let bounded = Self.sanitized(updated, protecting: Set(verified.revokedKeyIDs))
            if bounded.truncated {
                announceStateLoss(reason: "revoked-union-over-cap")
            }
            try persist(bounded.state, protecting: Set(verified.revokedKeyIDs))
            diagnostics?.emit(.rulesRevocationInstalled(
                version: verified.version, revokedTotal: updated.revokedKeyIDs.count))
            return verified
        } catch {
            diagnostics?.emit(.rulesInstallRejected(
                artifact: "revocation-list", kind: Self.rejectionLabel(error)))
            throw error
        }
    }

    /// Check the age of the newest installed pack content against
    /// `maxPackAge`. Staleness emits a `.rules`/`pack-stale` notice event —
    /// once per staleness episode per instance — and is returned as a typed
    /// report every time: record it (e.g. as a security event in your audit
    /// trail) so "updates stopped arriving" is an alarm, not a silent
    /// degradation.
    public func stalenessReport(now: Date = Date()) -> RulePackStalenessReport {
        adoptStoredTightenings()
        let reference = state.lastActivation ?? state.created
        let age = now.timeIntervalSince(reference)
        // A reference in the FUTURE is not evidence of freshness — it is a
        // clock rollback or a planted state file. Ambiguity resolves to the
        // stricter disposition (Principle 3): without this, one forward-dated
        // timestamp silences the starvation alarm forever, and because the
        // tighten-merge keeps the latest activation it would never self-heal.
        let clockAnomaly = age < 0
        let isStale = maxPackAge.map { age > $0 || clockAnomaly } ?? false
        let report = RulePackStalenessReport(
            isStale: isStale,
            age: age,
            clockAnomaly: clockAnomaly,
            maxAge: maxPackAge,
            activeVersion: SentinelRules.activeVersion,
            floorVersion: state.minimumPackVersion,
            hasEverActivated: state.lastActivation != nil
        )
        if isStale, !staleAnnounced, let maxPackAge {
            staleAnnounced = true
            diagnostics?.emit(.rulesPackStale(
                ageSeconds: Self.wholeSeconds(age),
                maxAgeSeconds: Self.wholeSeconds(maxPackAge),
                activeVersion: report.activeVersion,
                everActivated: report.hasEverActivated))
        } else if !isStale {
            // Re-arm: an episode can also END without an install by this
            // instance (another writer's newer activation adopted from the
            // store, or a corrected clock). Without this, "once per episode"
            // silently degrades to "once per instance lifetime".
            staleAnnounced = false
        }
        return report
    }

    private func makeVerifier() throws -> RulePackVerifier {
        try RulePackVerifier(
            trustedPublicKeys: trustedPublicKeys,
            rootPublicKeys: rootPublicKeys,
            revokedKeyIDs: Set(state.revokedKeyIDs))
    }

    /// Fold any STRICTER values another writer left in the store into the
    /// in-memory state (tighten-only merge: max versions, union of revoked
    /// IDs, latest activation). Two installers pointed at one store is a host
    /// mistake, but the mistake must never let one instance's stale memory
    /// regress the other's persisted floor. An unREADABLE store is skipped:
    /// there is nothing valid to adopt, corruption was already handled loudly
    /// at init (and quarantined by the store where supported), and refusing
    /// to proceed here would turn a scribbled-on file into an update kill
    /// switch.
    private func adoptStoredTightenings() {
        do {
            guard let onDisk = try store.loadState() else { return }
            let clean = Self.sanitized(onDisk)
            if clean.truncated { announceStateLoss(reason: "over-cap") }
            state = Self.tightest(state, clean.state)
        } catch {
            // Corruption that appears AFTER construction has the same
            // consequence as corruption at launch, so it gets the same notice.
            announceStateLoss(reason: "corrupt")
        }
    }

    /// Announce that persisted protection was lost — once per instance,
    /// because `stalenessReport` may be polled per request and a wedged file
    /// must not become a diagnostic flood.
    private func announceStateLoss(reason: String) {
        guard !resetAnnounced else { return }
        resetAnnounced = true
        diagnostics?.emit(.rulesStateReset(reason: reason))
    }

    /// Re-impose the state invariants the installer OWNS on anything a store
    /// hands back. `FileRulePackStateStore` enforces these too, but the
    /// protocol only SHOULDs them and a host store (Keychain, CloudKit,
    /// sqlite) may not — the bound belongs to the component that documents it.
    ///
    /// Malformed key IDs are DROPPED rather than rejected: an ID that is not a
    /// 64-character hex digest cannot match any real key, so removing it
    /// changes no verdict — while refusing the whole state would let one
    /// scribbled byte become an update kill switch.
    ///
    /// An over-cap union is truncated to the cap (lexicographic prefix, so the
    /// outcome is deterministic rather than arbitrary) and reported as
    /// `truncated`. This is the one sanitation step that can LOSE a real
    /// revocation, so callers announce it: the write path bounds the union, so
    /// a state past the cap did not come from this installer.
    /// - Parameter protecting: ids that must survive truncation no matter what.
    ///   Pass the ids from a freshly VERIFIED revocation list: those are
    ///   vendor-signed and current, while everything already on disk is
    ///   unauthenticated state an attacker may have written.
    private static func sanitized(
        _ state: RulePackUpdateState,
        protecting: Set<String> = []
    ) -> (state: RulePackUpdateState, truncated: Bool) {
        var clean = state
        let ids = Set(state.revokedKeyIDs.map { $0.lowercased() })
            .filter { RulePackVerifier.isWellFormedKeyID($0) }
        guard ids.count > RulePackLimits.maxPersistedRevokedKeys else {
            clean.revokedKeyIDs = ids.sorted()
            return (clean, false)
        }
        // Over the cap. WHICH ids get dropped is a security decision, and
        // taking the lexicographic prefix — what this used to do — made it an
        // attacker's decision: plant `maxPersistedRevokedKeys` well-formed ids
        // that sort below the vendor's real revoked key, and on the next launch
        // the genuine revocation is the one truncated away, then written back
        // over the real state. The revocation the kill switch exists to deliver
        // was destroyed by the act of reading it.
        //
        // Protected ids are kept first, unconditionally. They come from a
        // signature this device just verified; the rest is a file anyone who
        // can write the container can author. Whatever room is left is filled
        // deterministically (sorted) so two launches over the same blob agree.
        let protectedIDs = protecting
            .map { $0.lowercased() }
            .filter { RulePackVerifier.isWellFormedKeyID($0) }
        var keep = Array(Set(protectedIDs).prefix(RulePackLimits.maxPersistedRevokedKeys)).sorted()
        for id in ids.subtracting(keep).sorted()
        where keep.count < RulePackLimits.maxPersistedRevokedKeys {
            keep.append(id)
        }
        clean.revokedKeyIDs = keep.sorted()
        return (clean, true)
    }

    /// The pairwise-stricter combination of two states.
    private static func tightest(
        _ a: RulePackUpdateState, _ b: RulePackUpdateState
    ) -> RulePackUpdateState {
        var merged = a
        merged.minimumPackVersion = max(a.minimumPackVersion, b.minimumPackVersion)
        merged.revocationVersion = max(a.revocationVersion, b.revocationVersion)
        merged.revokedKeyIDs = Set(a.revokedKeyIDs).union(b.revokedKeyIDs).sorted()
        merged.created = min(a.created, b.created)
        switch (a.lastActivation, b.lastActivation) {
        case (let x?, let y?): merged.lastActivation = max(x, y)
        case (nil, let y?): merged.lastActivation = y
        default: break
        }
        return merged
    }

    /// Commit `updated` to the store — merged tighten-only against any
    /// READABLE persisted state, so no save can lower a floor or shrink the
    /// revocation union that another writer legitimately raised (an
    /// unreadable blob holds nothing valid to preserve, and the in-memory
    /// state being written is itself a tighten-superset of everything this
    /// instance has ever adopted) — then adopt the merged state in memory.
    /// On failure the in-memory state is UNCHANGED and the error names the
    /// failure: the caller's operation is refused rather than allowed to
    /// outrun persistence.
    private func persist(
        _ updated: RulePackUpdateState, protecting: Set<String> = []
    ) throws {
        // Every truncation on this path is announced. It used to discard the
        // flag entirely, so a revocation displaced during a WRITE was silent —
        // masked today only because `install`/`installRevocationList` call
        // `adoptStoredTightenings()` first (which does announce) and
        // `announceStateLoss` latches once per instance. That is a coincidence
        // of call order, not a property.
        let bounded = Self.sanitized(updated, protecting: protecting)
        if bounded.truncated { announceStateLoss(reason: "revoked-union-over-cap") }
        var merged = bounded.state
        var onDiskMatches = false
        if let onDisk = try? store.loadState() {
            let onDiskBounded = Self.sanitized(onDisk, protecting: protecting)
            if onDiskBounded.truncated { announceStateLoss(reason: "revoked-union-over-cap") }
            merged = Self.tightest(merged, onDiskBounded.state)
            // The merge unions both sides, so it can re-cross the cap even when
            // each side was inside it. Re-bound the RESULT, still protecting
            // the verified ids — otherwise the write path would hand the store
            // a blob its own reader would have to truncate.
            let rebounded = Self.sanitized(merged, protecting: protecting)
            if rebounded.truncated { announceStateLoss(reason: "revoked-union-over-cap") }
            merged = rebounded.state
            onDiskMatches = (merged == onDisk)
        }
        // Nothing to commit: the store already holds exactly this state (the
        // common no-op replay). Skipping the write keeps a redundant install
        // from rewriting the file on every call.
        guard !onDiskMatches else {
            state = merged
            return
        }
        do {
            try store.saveState(merged)
        } catch {
            // The message is the error's IDENTITY, not its description: a
            // Cocoa file error's description embeds the absolute state-file
            // path (and thus the container/home path), and this string is one
            // hosts log.
            throw RulePackError.statePersistenceFailed(Self.failureLabel(error))
        }
        state = merged
    }

    /// A stable, path-free label for a store failure.
    private static func failureLabel(_ error: Error) -> String {
        if let packError = error as? RulePackError { return rejectionLabel(packError) }
        let nsError = error as NSError
        return "\(nsError.domain) \(nsError.code)"
    }

    /// A `TimeInterval` as whole seconds that can NEVER trap: the state
    /// store is attacker-writable, so a planted date must saturate, not
    /// crash (the "counters never wrap, never trap" rule).
    private static func wholeSeconds(_ interval: TimeInterval) -> Int {
        let rounded = interval.rounded()
        guard rounded.isFinite else { return Int.max }
        if rounded >= Double(Int.max) { return Int.max }
        if rounded <= Double(Int.min) { return Int.min }
        return Int(rounded)
    }

    /// The stable `RulePackError` case label for the `install-rejected`
    /// event — the case name only, never an associated value.
    private static func rejectionLabel(_ error: Error) -> String {
        guard let packError = error as? RulePackError else { return "other" }
        switch packError {
        case .invalidPublicKey: return "invalidPublicKey"
        case .invalidSigningKey: return "invalidSigningKey"
        case .malformedEnvelope: return "malformedEnvelope"
        case .unsupportedEnvelopeFormat: return "unsupportedEnvelopeFormat"
        case .payloadTooLarge: return "payloadTooLarge"
        case .invalidSignature: return "invalidSignature"
        case .malformedPayload: return "malformedPayload"
        case .unsupportedFormatVersion: return "unsupportedFormatVersion"
        case .invalidVersion: return "invalidVersion"
        case .staleVersion: return "staleVersion"
        case .limitExceeded: return "limitExceeded"
        case .noTrustAnchor: return "noTrustAnchor"
        case .invalidCertificate: return "invalidCertificate"
        case .revokedSigningKey: return "revokedSigningKey"
        case .staleRevocationList: return "staleRevocationList"
        case .malformedRevocationList: return "malformedRevocationList"
        case .statePersistenceFailed: return "statePersistenceFailed"
        case .malformedProvenance: return "malformedProvenance"
        case .provenanceMismatch: return "provenanceMismatch"
        case .malformedTransparencyLog: return "malformedTransparencyLog"
        case .transparencyLogIntegrity: return "transparencyLogIntegrity"
        }
    }
}
