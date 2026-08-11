// SPDX-License-Identifier: Apache-2.0
//
//  SignerFailover.swift
//  SentinelDetect
//
//  A Secure Enclave signing key can stop signing underneath a running app.
//  Apple documents key invalidation for keys BOUND to auth factors via
//  SecAccessControl (`.biometryCurrentSet` enrollment binding; passcode-
//  dependent protection classes vanish when the passcode is removed).
//  Sentinel's signing key deliberately carries NO such binding, so those
//  documented triggers should not apply to it — but "should not" is exactly
//  the kind of platform folklore a failure path must not depend on: a
//  Keychain item can vanish, the enclave-encrypted blob can stop decrypting
//  after a restore, and OS behavior can shift across releases. From this
//  layer every cause looks the same — `signature(for:)` throws — and the
//  response is deliberately TRIGGER-AGNOSTIC: ANY thrown error, of any type,
//  with any code, fails over identically (proven by test against an
//  arbitrary error, not an enumerated one). None of them may crash the
//  process or silently end evidence signing.
//
//  `FailoverSigner` implements the documented response: keep signing (fall
//  back to the software backend, sticky for the process lifetime), and make
//  the transition LOUD (a `SignerFailoverEvent`, emitted exactly once, that
//  the ready-made wiring records as a `.securityEvent` audit entry). Key
//  invalidation can mean tampering OR a perfectly legitimate passcode change
//  — Sentinel cannot tell which, so it surfaces the event and refuses to
//  guess.
//
//  HONEST LIMITS:
//   • Failover trades signature STRENGTH for signing AVAILABILITY, visibly:
//     the evidence packet reports the software backend and a verifier who
//     pinned the enclave key fails the packet closed. That is the design —
//     a downgrade must be a detectable event, never a hidden one.
//   • The fallback key is exactly as extractable as any software key.
//   • Failover is sticky per process; the next launch's
//     `AuditSigners.preferred()` re-mints a fresh Enclave key (the corrupt
//     blob is cleared on load), so hardware signing returns after relaunch —
//     under a NEW key that must be re-enrolled with any pinning verifier.
//

import Foundation
import Sentinel

/// The one-time transition record a ``FailoverSigner`` emits when its primary
/// signer stops signing and the fallback takes over.
public struct SignerFailoverEvent: Sendable, Equatable {
    /// The backend that failed (normally `.secureEnclave`).
    public let fromBackend: SigningBackend
    /// The backend now signing (normally `.software`).
    public let toBackend: SigningBackend
    /// The primary's thrown error, stringified. Diagnostic text, not a
    /// verdict: key invalidation can indicate tampering OR a legitimate
    /// enrollment/passcode change, and this event deliberately does not
    /// claim to know which.
    public let reason: String

    public init(fromBackend: SigningBackend, toBackend: SigningBackend, reason: String) {
        self.fromBackend = fromBackend
        self.toBackend = toBackend
        self.reason = reason
    }
}

/// An ``AuditSigner`` that keeps evidence signing alive across primary-key
/// invalidation by failing over — once, stickily, loudly — to a fallback.
///
/// **Guarantees:** `signature(for:)` never crashes on a primary failure; the
/// first primary failure switches every subsequent property read and
/// signature to the fallback for the life of this instance (no flip-flopping
/// between keys) and emits ``SignerFailoverEvent`` exactly once, even under
/// concurrent signing. Before any failover this signer is transparent: its
/// `backend`/`publicKey` are the primary's, so enrollment pinning against it
/// pins the primary key.
/// **Does not guarantee:** a signature when BOTH signers fail — a fallback
/// failure propagates, because export must fail loudly rather than ship an
/// unsigned-but-plausible packet (see `AuditSigner`). Nor perfectly atomic
/// reads across separate `backend`/`publicKey`/`signature` calls: a caller
/// that reads the key BEFORE signing can, in the rare race where failover
/// lands between the two, pair a fallback signature with the primary's key —
/// which fails verification (fail closed, an availability cost only). Read
/// `backend`/`publicKey` AFTER `signature(for:)`, as
/// `SecureAuditLog.exportEvidence()` does: on that path a signature is always
/// consistent with the subsequently-read key — `signature(for:)` re-checks
/// the flag after a primary success and re-signs with the fallback if a
/// concurrent failover landed mid-sign, so the only residual torn window is a
/// failover arriving between the caller's two calls themselves.
///
/// `@unchecked Sendable` is justified as in `AuditSigners.Cache`: the only
/// mutable state, `failedOver`, is accessed exclusively under `lock`, and the
/// stored signers are themselves `Sendable`.
public final class FailoverSigner: AuditSigner, @unchecked Sendable {
    private let primary: any AuditSigner
    private let fallback: any AuditSigner
    private let onFailover: @Sendable (SignerFailoverEvent) -> Void
    private let lock = NSLock()
    private var failedOver = false

    /// - Parameters:
    ///   - primary: the preferred signer (normally a `SecureEnclaveSigner`).
    ///   - fallback: takes over permanently after the primary's first
    ///     signing failure (normally the persisted software tier —
    ///     ``AuditSigners/resilient(keychainTag:reportingTo:)`` wires that).
    ///   - onFailover: called exactly once, on the transition, from whichever
    ///     signing call detected it. Must not throw; keep it cheap (record
    ///     and return — the ready-made wiring appends an audit entry).
    public init(
        primary: any AuditSigner,
        fallback: any AuditSigner,
        onFailover: @escaping @Sendable (SignerFailoverEvent) -> Void
    ) {
        self.primary = primary
        self.fallback = fallback
        self.onFailover = onFailover
    }

    private var isFailedOver: Bool {
        lock.lock(); defer { lock.unlock() }
        return failedOver
    }

    public var backend: SigningBackend { (isFailedOver ? fallback : primary).backend }
    public var publicKey: Data { (isFailedOver ? fallback : primary).publicKey }

    public func signature(for data: Data) throws -> Data {
        if isFailedOver { return try fallback.signature(for: data) }
        let primarySignature: Data
        do {
            primarySignature = try primary.signature(for: data)
        } catch {
            // Sticky under concurrency: every racer flips the flag, exactly
            // one observes the transition and emits the event.
            lock.lock()
            let firstTransition = !failedOver
            failedOver = true
            lock.unlock()
            if firstTransition {
                onFailover(SignerFailoverEvent(
                    fromBackend: primary.backend,
                    toBackend: fallback.backend,
                    reason: String(describing: error)))
            }
            return try fallback.signature(for: data)
        }
        // A concurrent signing call may have failed — and flipped the sticky
        // flag — while this one was inside the primary. Returning the
        // primary's signature then would pair it with the FALLBACK's
        // backend/publicKey on the documented read-after-sign path: a torn
        // packet that fails verification. Discard the stale signature and
        // re-sign with the fallback instead — consistency over the wasted
        // primary round-trip.
        guard !isFailedOver else { return try fallback.signature(for: data) }
        return primarySignature
    }

    /// The ``AuditEntry`` the ready-made wiring appends for a failover — a
    /// synthetic `.securityEvent` record (library-authored, not a gate
    /// decision) so the transition is visible in the same evidence stream an
    /// auditor already reads. Public so custom `onFailover` hooks can record
    /// the identical shape into their own log.
    public static func securityEventEntry(
        for event: SignerFailoverEvent, at timestamp: Date = Date()
    ) -> AuditEntry {
        AuditEntry(
            timestamp: timestamp,
            intentName: "sentinel.signer.failover",
            capabilities: 0,
            incomingTrust: .trusted, // library-authored content, not an action input
            disposition: "security-event",
            injectionSignals: [],
            provenance: [
                "signing-key failover: \(event.fromBackend.rawValue) → \(event.toBackend.rawValue) "
                    + "— primary signer failed: \(event.reason)",
                "key invalidation can indicate tampering OR a legitimate biometric-enrollment/"
                    + "passcode change — surface and investigate; this event asserts neither",
            ],
            outcome: .securityEvent
        )
    }
}

extension AuditSigners {
    /// ``preferred(keychainTag:)`` hardened against signing-key invalidation:
    /// when the preferred signer is the Secure Enclave, wraps it in a
    /// ``FailoverSigner`` whose fallback is the SAME persisted software tier
    /// `preferred()` itself degrades to, and reports any failover to `audit`
    /// as a `.securityEvent` entry (recorded through the durable path when a
    /// store is wired). When the preferred signer is already software there
    /// is no invalidatable hardware key, and it is returned as-is.
    ///
    /// Construct once and hand the SAME instance to
    /// `SecureAuditLog.configure(signer:)` — failover state is per instance.
    /// The event append is fire-and-forget by necessity (`AuditSigner` is
    /// synchronous); a process that dies immediately after failover may lose
    /// the event but never the failover itself, which the exported packet's
    /// `signingBackend` field still reveals.
    public static func resilient(
        keychainTag: String? = nil, reportingTo audit: AuditLog
    ) -> any AuditSigner {
        resilient(keychainTag: keychainTag) { event in
            Task {
                await audit.appendDurably(FailoverSigner.securityEventEntry(for: event))
            }
        }
    }

    /// The custom-hook variant of ``resilient(keychainTag:reportingTo:)``:
    /// same construction, your `onFailover` instead of the audit-entry
    /// wiring (use `FailoverSigner.securityEventEntry(for:)` to record the
    /// canonical shape wherever your evidence lives).
    public static func resilient(
        keychainTag: String? = nil,
        onFailover: @escaping @Sendable (SignerFailoverEvent) -> Void
    ) -> any AuditSigner {
        let signer = preferred(keychainTag: keychainTag)
        guard signer.backend == .secureEnclave else { return signer }
        #if canImport(CryptoKit) && canImport(Security)
        let tag = keychainTag ?? SecureEnclaveSigner.defaultKeychainTag
        #else
        let tag = keychainTag ?? "sentinel.audit.head-signing-key"
        #endif
        return FailoverSigner(
            primary: signer,
            fallback: softwareTierSigner(tag: tag),
            onFailover: onFailover)
    }
}
