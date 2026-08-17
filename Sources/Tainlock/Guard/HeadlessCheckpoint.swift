// SPDX-License-Identifier: Apache-2.0
//
//  HeadlessCheckpoint.swift
//  Tainlock
//
//  The gate's `.confirm` / `.authenticate` dispositions assume a human can be
//  shown something. App Intents code does not always run where that is true:
//  an intent can execute in an EXTENSION process, from Shortcuts in the
//  background, or in an app that is currently backgrounded — contexts with no
//  way to present a confirmation sheet or an authentication prompt.
//
//  The fail-closed rule for that state: a checkpoint that cannot be presented
//  is a checkpoint that FAILED. The gate denies (it never assumes consent),
//  audits the refusal with a `checkpoint-unavailable:` provenance note, and —
//  when a `PendingActionRecording` is wired — leaves a resumable
//  pending-action record the host app can surface in real UI later.
//
//  HONEST LIMITS: availability is self-reported by the host; a host that
//  wrongly reports `.available` in a UI-less context does not weaken the gate
//  (presentation then fails, the host returns `false`, and the gate denies —
//  the flag can only TIGHTEN the outcome, never loosen it), it only loses the
//  distinct audit note and the pending record. And a pending record is a UX
//  affordance, NOT an approval token: resuming means running the intent
//  through the gate again, from scratch, in a context that can present.
//

import Foundation

/// Whether the host can present a human checkpoint (confirmation sheet or
/// device-authentication prompt) right now. Read fresh for every decision, so
/// a host can report `.unavailable` while backgrounded and `.available` once
/// foregrounded again.
public enum CheckpointAvailability: Sendable, Equatable {
    /// A checkpoint can be presented to the user.
    case available
    /// No checkpoint can be presented (extension process, backgrounded app,
    /// headless invocation). A `.confirm`/`.authenticate` disposition in this
    /// state is DENIED fail-closed; `reason` is recorded in the audit entry.
    case unavailable(reason: String)
}

extension TainlockHost {
    /// Default: `.available`. Safe as a default because the flag can only
    /// tighten the gate — `.unavailable` converts a checkpoint into a denial,
    /// while a wrong `.available` still cannot mint consent (the presentation
    /// itself then fails and the host must return `false`, which the gate
    /// already treats as decline / authentication failure, fail closed).
    /// Hosts that can run without UI should override honestly to get the
    /// distinct audit evidence and the resumable pending-action record.
    public var checkpointAvailability: CheckpointAvailability { .available }
}

/// A ready-made ``TainlockHost`` for UI-less contexts (App Intents extension
/// processes, background/headless invocations).
///
/// **Guarantees:** never presents anything and never consents to anything —
/// `requestConfirmation`/`authenticate` are constant `false`, and
/// ``checkpointAvailability`` reports `.unavailable`, so a
/// `.confirm`/`.authenticate` disposition resolves to a fail-closed denial
/// with a `checkpoint-unavailable:` audit note (plus a pending-action record
/// when the gate has a recorder wired). `.allow` and `.deny` dispositions are
/// unaffected — headless *allowed* work still runs.
/// **Does not guarantee:** anything about how the pending action is later
/// surfaced or resumed — that is the host app's UI to build.
public struct HeadlessTainlockHost: TainlockHost {
    private let reason: String
    private let deviceLocked: @Sendable () -> Bool

    /// - Parameters:
    ///   - reason: why no checkpoint can be presented; recorded verbatim in
    ///     the audit entry and the pending-action record.
    ///   - isDeviceLocked: current lock state. No default, same as
    ///     `IntentTainlockHost`: silently reading "unlocked" would disable
    ///     `Rule.requireAuthWhenLocked()`, so the choice must be written —
    ///     and greppable — at the call site.
    public init(
        reason: String = "no UI is available in this context",
        isDeviceLocked: @escaping @Sendable () -> Bool
    ) {
        self.reason = reason
        self.deviceLocked = isDeviceLocked
    }

    public var checkpointAvailability: CheckpointAvailability { .unavailable(reason: reason) }
    public var isDeviceLocked: Bool { deviceLocked() }
    // Constant refusals as defense-in-depth: even a future gate path that
    // skipped the availability check could never extract consent from this host.
    /// Deliberately always `false`: a headless host cannot present a
    /// confirmation sheet, so the gate fails closed (and, when a recorder is
    /// wired, writes a pending-action record). `false` is the fail-closed
    /// answer, not a stub awaiting implementation.
    public func requestConfirmation(summary: String) async -> Bool { false }
    /// Deliberately always `false`: no UI means no authentication prompt can
    /// be presented — the fail-closed answer, not a stub (see
    /// ``requestConfirmation(summary:)``).
    public func authenticate(reason: String) async -> Bool { false }
}

// MARK: - Pending actions (the resumable half of the headless denial)

/// What the gate records when a checkpoint-requiring action is denied because
/// no checkpoint could be presented: everything the host app needs to show
/// the user "this was attempted and needs your review" and to re-run the
/// intent from real UI.
///
/// **Guarantees:** carries only decision-time metadata and the RESOLVED
/// summary (declassified parameters — the same text a confirmation sheet
/// would have shown; never raw untrusted content).
/// **Does not guarantee:** any authority. This is not an approval, a token,
/// or a capability — resuming means invoking the intent again through the
/// full gate, which decides fresh.
///
/// **If you persist it, treat it as sensitive.** The library tells hosts to
/// conform an app-group-persisted store (see ``PendingActionRecording``) and
/// says nothing else about it, which is a gap next to every other persisted
/// artifact here: `AuditChainStore` pins Data Protection class C and excludes
/// itself from backup, and the signing key pins
/// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`. The `summary` is
/// RESOLVED — realistically a recipient address, an amount, a message body —
/// and `provenance` carries the decision's whole chain, so a store for these
/// should pin at least `.completeUntilFirstUserAuthentication`, exclude itself
/// from backup, bound its own size, and drop records the user has dismissed or
/// that have aged out. The record survives the process that was denied; nothing
/// in the gate reaps it.
public struct PendingActionRecord: Sendable, Codable, Equatable {
    /// Unique id, echoed in the denial's `pending-action:` audit note so the
    /// evidence trail and the record cross-reference each other.
    public let id: UUID
    /// When the denial happened. Wall clock, display metadata.
    public let recordedAt: Date
    /// The guarded intent's name — what the host app re-invokes.
    public let intentName: String
    /// The action's declared capabilities at decision time.
    public let capabilities: Capability
    /// The effective incoming trust the decision was computed over (nesting
    /// inheritance included).
    public let incomingTrust: TrustLevel
    /// The checkpoint the policy required and the context could not present:
    /// `"confirm"` or `"authenticate"`.
    public let requiredDisposition: String
    /// The policy rule's reason for requiring the checkpoint.
    public let checkpointReason: String
    /// The resolved-action summary the checkpoint would have shown.
    public let summary: String
    /// Why no checkpoint could be presented (from
    /// ``CheckpointAvailability/unavailable(reason:)``).
    public let unavailableReason: String
    /// The provenance chain the decision carried (developer-supplied plus the
    /// gate's nesting notes).
    public let provenance: [String]

    public init(
        id: UUID = UUID(),
        recordedAt: Date = Date(),
        intentName: String,
        capabilities: Capability,
        incomingTrust: TrustLevel,
        requiredDisposition: String,
        checkpointReason: String,
        summary: String,
        unavailableReason: String,
        provenance: [String] = []
    ) {
        self.id = id
        self.recordedAt = recordedAt
        self.intentName = intentName
        self.capabilities = capabilities
        self.incomingTrust = incomingTrust
        self.requiredDisposition = requiredDisposition
        self.checkpointReason = checkpointReason
        self.summary = summary
        self.unavailableReason = unavailableReason
        self.provenance = provenance
    }
}

/// Receives the pending-action record of every headless checkpoint denial.
/// Wire an implementation into ``Tainlock/init(policy:host:redactor:audit:pendingActions:diagnostics:)``;
/// the shipped ``PendingActionQueue`` is the in-memory default, or conform
/// your own store (app-group file, database) so records survive the extension
/// process that produced them.
///
/// Implementations MUST NOT throw or block indefinitely — recording is a
/// side channel of an already-decided denial, and the denial stands whether
/// or not the record lands.
public protocol PendingActionRecording: Sendable {
    /// Store `pending` for the host app to surface later.
    func record(_ pending: PendingActionRecord) async
}

/// In-memory, bounded pending-action store.
///
/// **Guarantees:** appends are serialized through the actor; the queue is
/// hard-capped (oldest shed first, the loss counted on ``droppedRecords`` —
/// saturating, never wrapping), so a denial flood in a hijacked session
/// cannot grow memory without bound.
/// **Does not guarantee:** durability — records die with the process. An App
/// Intents EXTENSION should conform its own app-group-persisted store
/// instead, or the host app will never see what the extension denied.
public actor PendingActionQueue: PendingActionRecording {
    private var records: [PendingActionRecord] = []
    private let capacity: Int

    /// How many records were shed because the queue exceeded its capacity.
    /// Zero in healthy operation; a nonzero value means the OLDEST pending
    /// actions were silently lost to the cap.
    public private(set) var droppedRecords = 0

    /// - Parameter capacity: maximum retained records. Clamped to `>= 1`.
    public init(capacity: Int = 256) {
        self.capacity = max(1, capacity)
    }

    public func record(_ pending: PendingActionRecord) {
        records.append(pending)
        if records.count > capacity {
            let shed = records.count - capacity
            records.removeFirst(shed)
            droppedRecords.addSaturating(shed)
        }
    }

    /// Every retained record, oldest first.
    public func pending() -> [PendingActionRecord] { records }

    /// Remove and return the record with `id` (e.g. once the host app has
    /// surfaced it), or `nil` if it is not retained.
    @discardableResult
    public func remove(id: UUID) -> PendingActionRecord? {
        guard let index = records.firstIndex(where: { $0.id == id }) else { return nil }
        return records.remove(at: index)
    }

    /// Drop every retained record.
    public func removeAll() { records.removeAll() }
}
