// SPDX-License-Identifier: Apache-2.0
//
//  PendingSessionFindings.swift
//  Tainlock
//
//  The SYNCHRONOUS inbox in front of `ModelSessionTaint` (P55).
//
//  Why it exists. `ModelSessionTaint` is an actor, and one of the places
//  session content is seen cannot await it: Foundation Models' iOS 27
//  `historyTransform` closure is synchronous and non-throwing
//  (PLATFORM_ASSUMPTIONS.md §12 item 4, machine-checked by
//  `fm-historytransform-sync-nonthrowing`). Text a transform sees, and then
//  redacts or fences, must still reach the session ratchet before anything
//  reads it. The hook order puts the transform immediately before the model
//  and before the executor request a `TainlockGuardedModel` screens, so a
//  finding drained only at a later hook would miss the handoff decision of
//  the very inference it came from.
//
//  So the inbox lives INSIDE the session, and every isolated read and write
//  of the session absorbs it first (`ModelSessionTaint.absorbPendingFindings`).
//  A reader never needs to know an inbox exists, and no ordering of hook
//  modifiers can put a reader ahead of a pending finding.
//
//  What an item is: the raw text a synchronous adapter saw, the trust it
//  maps to, an origin, and any injection markers the adapter established
//  itself (a live fence token in content, for instance). The session runs
//  its OWN canonicalize-and-scan on the text when it absorbs it, through the
//  same path as `expose(text:trust:origin:)`. Detection is therefore exactly
//  the session's, not the adapter's.
//
//  Bounded: a hostile transcript must not grow this without limit. Past the
//  item or byte cap an item is DROPPED and counted; absorbing a non-zero
//  drop count raises the session to `.untrusted` with `.inputOversized` —
//  the same "content exceeded the scan bound" signal `ScanInputBudget` uses,
//  which `guardAction` treats as a mandatory confirmation floor. A drop can
//  therefore never pass as clean.
//

import Foundation

/// The bounded, lock-guarded inbox of findings recorded from a synchronous
/// context, absorbed by ``ModelSessionTaint`` before any read.
///
/// **Guarantees:** enqueueing is synchronous and never blocks on the actor;
/// every enqueued item is either absorbed by the next isolated session
/// access or counted as dropped, and a drop is absorbed as `.untrusted`
/// exposure with `.inputOversized`. **Does not guarantee:** that a decision
/// already in flight sees an item enqueued after it captured the session's
/// exposure generation — enqueueing does not advance the generation; the
/// next read does, when it absorbs a first-seen marker.
///
/// `@unchecked Sendable` is justified (per the project rule requiring the
/// justification in a comment): every stored property is read and written
/// only inside `lock`.
package final class PendingSessionFindings: @unchecked Sendable {
    /// One finding a synchronous adapter recorded.
    package struct Item: Sendable, Equatable {
        package let text: String
        package let trust: TrustLevel
        package let origin: String
        package let injectionSignals: Set<InjectionSignal>

        package init(text: String, trust: TrustLevel, origin: String,
                     injectionSignals: Set<InjectionSignal> = []) {
            self.text = text
            self.trust = trust
            self.origin = origin
            self.injectionSignals = injectionSignals
        }
    }

    /// Item cap. A transcript adapter enqueues once per DISTINCT entry, so an
    /// ordinary session stays far below it between two session reads.
    package static let maxItems = 4096
    /// UTF-8 byte cap across queued texts. Each text is also bounded by
    /// `ScanInputBudget` when absorbed; this bounds memory before that.
    package static let maxBytes = 8 * 1024 * 1024

    private let lock = NSLock()
    private var items: [Item] = []
    private var bytes = 0
    private var dropped = 0

    package init() {}

    /// Queue a finding. Past either cap the item is dropped and counted.
    package func enqueue(_ item: Item) {
        let size = item.text.utf8.count
        lock.lock()
        defer { lock.unlock() }
        if items.count >= Self.maxItems || size > Self.maxBytes - bytes {
            dropped.addSaturating(1)
            return
        }
        items.append(item)
        bytes += size
    }

    /// Take everything queued, and the drop count, leaving the inbox empty.
    package func take() -> (items: [Item], dropped: Int) {
        lock.lock()
        defer { lock.unlock() }
        let taken = (items, dropped)
        items = []
        bytes = 0
        dropped = 0
        return taken
    }

    /// Whether anything is queued or was dropped. A fast path for readers.
    package var isEmpty: Bool {
        lock.lock()
        defer { lock.unlock() }
        return items.isEmpty && dropped == 0
    }
}
