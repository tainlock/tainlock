// SPDX-License-Identifier: Apache-2.0
//
//  Canary.swift
//  TainlockDetect
//
//  Honeytokens. Plant an unguessable string into the system prompt / private
//  context the model can see but should never reveal or transmit. If it ever
//  surfaces in OUTPUT, the system prompt leaked. If it surfaces in an OUTBOUND
//  payload, you caught live exfiltration in the act.
//
//  This is DETECTION, never prevention. A determined attacker can strip or
//  re-encode a canary; the value is high-signal early warning, not a guarantee.
//

import Foundation
#if canImport(Security)
import Security
#endif
import Tainlock

/// A planted honeytoken and its metadata.
public struct Canary: Sendable, Equatable, Identifiable {
    /// Short, log-friendly label (e.g. `CNRY-AB12CD`).
    public let id: String
    /// The unguessable value planted in model-visible context.
    public let token: String
    /// Why this canary exists (e.g. "system-prompt", "user-context").
    public let purpose: String
    /// `token`'s UTF-8 bytes and its canonical-collapsed form's bytes,
    /// derived ONCE here: the token is immutable and `firstMatch` runs on the
    /// egress hot path for every outbound payload, so re-deriving them per
    /// check was pure waste. Byte form because detection matching is a byte
    /// scan (see `ByteSearch` — over-match-only, the fail-closed direction).
    let tokenBytes: [UInt8]
    let collapsedTokenBytes: [UInt8]

    init(id: String, token: String, purpose: String) {
        self.id = id; self.token = token; self.purpose = purpose
        self.tokenBytes = Array(token.utf8)
        self.collapsedTokenBytes = Array(TextNormalizer.canonicalCollapsed(token).utf8)
    }
}

/// Thread-safe registry of active canaries and their detection.
///
/// **Honest limit:** canaries are DETECTION, never prevention. A leak is
/// proven only when the planted token survives verbatim (after the same
/// presence-normalization the detector applies — see ``firstMatch(in:)``);
/// a paraphrase, partial quotation, or re-encoding the detector cannot see
/// through evades detection. High-signal early warning, not a guarantee.
///
/// `@unchecked Sendable` is justified: the only mutable state (`canaries`,
/// `evicted`) is accessed exclusively under `lock` (an `NSLock`) —
/// `firstMatch` snapshots the array under the lock and then operates on the
/// immutable copy, so no unguarded mutable state ever escapes. It is
/// intentionally a lock-guarded class rather than an `actor` so that
/// `firstMatch` stays synchronous and `OutputGuard` (a synchronous `Sendable`
/// struct) can call it without becoming `async`.
///
/// Memory (and scan cost) is bounded: at most ``maxActiveCanaries`` canaries
/// are retained — minting past the cap evicts the OLDEST — so a mint flood
/// (a stuck agent loop, a hostile driver) cannot grow the registry without
/// bound, and `firstMatch`, which runs on the egress hot path and is linear in
/// the active count, keeps a fixed cost ceiling. **Honest limit:** an evicted
/// canary is no longer detected — its planted token leaking after eviction
/// goes unseen. Eviction is a visible failure, not a silent one:
/// ``droppedCanaries`` counts it, and it is nonzero only when the app minted
/// far more canaries than it revoked — mint per context, revoke on teardown.
public final class CanaryRegistry: @unchecked Sendable {
    /// Process-wide shared registry. Construct a dedicated `CanaryRegistry()` in
    /// tests or when you need isolated canary scopes.
    public static let shared = CanaryRegistry()

    /// Hard cap on concurrently active canaries (oldest evicted past it).
    /// Far above any sane working set — one canary guards a whole context —
    /// while keeping worst-case registry memory and per-egress scan cost fixed.
    static let maxActiveCanaries = 512

    private let lock = NSLock()
    private var canaries: [Canary] = []
    private var evicted = 0

    public init() {}

    /// How many canaries were evicted (oldest-first) because minting exceeded
    /// ``maxActiveCanaries``. Zero in healthy operation — nonzero means
    /// detection coverage was lost for the evicted tokens; treat it like
    /// `AuditLog.droppedSinkDeliveries`: a health signal to alarm on.
    public var droppedCanaries: Int {
        lock.lock(); defer { lock.unlock() }; return evicted
    }

    /// Mint a canary. The token is cryptographically random and prefixed so it's
    /// recognisable in logs but not guessable. The minted canary is registered
    /// for detection until ``revoke(_:)`` — or until eviction, if the active
    /// set exceeds ``maxActiveCanaries`` (oldest first; see the type docs for
    /// why bounded-with-visible-loss beats unbounded growth here). An evicted
    /// canary is no longer detected — ``droppedCanaries`` counts the loss.
    /// Planting a canary DETECTS a leak after the fact; it prevents nothing.
    @discardableResult
    public func mint(purpose: String) -> Canary {
        let raw = Self.randomToken()
        let c = Canary(id: "CNRY-\(raw.prefix(6))", token: "TAINLOCK-CANARY-\(raw)", purpose: purpose)
        lock.lock()
        canaries.append(c)
        if canaries.count > Self.maxActiveCanaries {
            let shed = canaries.count - Self.maxActiveCanaries
            canaries.removeFirst(shed)
            // Saturating, never trapping/wrapping: pinned at `Int.max` this
            // still reads "canaries were lost", which is all it promises.
            evicted.addSaturating(shed)
        }
        lock.unlock()
        return c
    }

    /// Returns the id of the first active canary appearing in `text`, if any.
    /// Matches both exactly and after canonicalization (invisible-character
    /// strip, NFKC, common-confusable fold, separator/case collapse) so a
    /// re-cased, zero-width-split, or separator-injected token is still caught.
    /// Does NOT see through base64/hex re-encoding — that is `OutputGuard`'s
    /// single-layer decode pass, and even that is best-effort. A leak is
    /// proven only when the token survives verbatim under that normalization:
    /// paraphrase or partial quotation evades detection, and an evicted
    /// canary (see ``droppedCanaries``) is never matched.
    public func firstMatch(in text: String) -> String? {
        lock.lock(); let snapshot = canaries; lock.unlock()
        guard !snapshot.isEmpty else { return nil }
        // Haystacks converted to bytes ONCE, then each canary is a byte scan
        // — token bytes were precomputed at mint (see `Canary`).
        let rawBytes = Array(text.utf8)
        let canonBytes = Array(TextNormalizer.canonicalCollapsed(text).utf8)
        for c in snapshot where ByteSearch.contains(rawBytes, c.tokenBytes)
            || ByteSearch.contains(canonBytes, c.collapsedTokenBytes) {
            return c.id
        }
        return nil
    }

    /// Remove a canary from active detection by id.
    public func revoke(_ id: String) {
        lock.lock(); canaries.removeAll { $0.id == id }; lock.unlock()
    }

    /// A snapshot of currently active canaries.
    public func active() -> [Canary] {
        lock.lock(); defer { lock.unlock() }; return canaries
    }

    private static func randomToken() -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        // SecRandomCopyBytes on Apple platforms; fall back to UUID if unavailable.
        #if canImport(Security)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess {
            return Data(bytes).base64EncodedString()
                .replacingOccurrences(of: "=", with: "")
                .replacingOccurrences(of: "/", with: "")
                .replacingOccurrences(of: "+", with: "")
        }
        #endif
        return UUID().uuidString.replacingOccurrences(of: "-", with: "")
    }
}
