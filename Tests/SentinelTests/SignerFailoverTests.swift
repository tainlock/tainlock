// SPDX-License-Identifier: Apache-2.0
//
//  SignerFailoverTests.swift
//  SentinelTests
//
//  Secure Enclave key invalidation (biometric-enrollment change, passcode
//  reset, undecryptable blob) surfaces here as one thing: the primary
//  signer's `signature(for:)` throws. The documented response — never crash,
//  fall back stickily to software signing, emit the security event exactly
//  once, keep the evidence packet self-consistent — is proven against
//  injected failing signers; no Enclave (or its invalidation) is needed.
//

import Testing
import Foundation
import CryptoKit
@testable import Sentinel
@testable import SentinelDetect

/// A primary signer that claims the Enclave backend and fails on demand —
/// the injectable stand-in for an invalidated hardware key.
private struct InvalidatedKeySigner: AuditSigner {
    struct KeyInvalidated: Error {}
    var backend: SigningBackend { .secureEnclave }
    var publicKey: Data { Data("fake-enclave-public-key".utf8) }
    func signature(for data: Data) throws -> Data { throw KeyInvalidated() }
}

/// A primary whose OUTER signing call succeeds, but only after a nested call
/// on the same ``FailoverSigner`` has failed and flipped the sticky flag —
/// the interleaving of the concurrent-failover race, sequenced on one thread
/// so the test is deterministic. `@unchecked Sendable`: all mutable state is
/// accessed under `lock`.
private final class RacingPrimary: AuditSigner, @unchecked Sendable {
    static let primarySignature = Data("stale-primary-signature".utf8)

    private let lock = NSLock()
    private weak var failover: FailoverSigner?
    private var depth = 0

    var backend: SigningBackend { .secureEnclave }
    var publicKey: Data { Data("racing-primary-key".utf8) }

    /// Hand this fake the FailoverSigner it sits inside (after construction —
    /// the two reference each other).
    func adopt(_ signer: FailoverSigner) {
        lock.lock(); defer { lock.unlock() }
        failover = signer
    }

    func signature(for data: Data) throws -> Data {
        lock.lock()
        depth += 1
        let level = depth
        let signer = failover
        lock.unlock()
        if level == 1 {
            // Mid-sign, the "concurrent" call races in and fails, flipping
            // the wrapper's sticky flag before this call returns success.
            _ = try? signer?.signature(for: Data("concurrent-head".utf8))
            return Self.primarySignature
        }
        throw InvalidatedKeySigner.KeyInvalidated()
    }
}

/// Thread-safe event recorder for the exactly-once assertions.
private final class EventRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [SignerFailoverEvent] = []
    func append(_ event: SignerFailoverEvent) {
        lock.lock(); defer { lock.unlock() }
        recorded.append(event)
    }
    var events: [SignerFailoverEvent] {
        lock.lock(); defer { lock.unlock() }
        return recorded
    }
}

@Suite("FailoverSigner — key invalidation never crashes, never goes dark, never hides")
struct SignerFailoverTests {
    @Test("Primary failure falls back to software, signs successfully, and emits the event once")
    func failoverSignsAndReports() throws {
        let recorder = EventRecorder()
        let fallback = SoftwareSigner()
        let signer = FailoverSigner(
            primary: InvalidatedKeySigner(), fallback: fallback,
            onFailover: { recorder.append($0) })

        let head = Data("chain-head".utf8)
        let signature = try signer.signature(for: head)
        // The fallback's key verifies the signature — logging continued.
        #expect(SigningBackend.software.isValidSignature(signature, for: head, publicKey: fallback.publicKey))

        let event = try #require(recorder.events.first)
        #expect(recorder.events.count == 1)
        #expect(event.fromBackend == .secureEnclave)
        #expect(event.toBackend == .software)
        #expect(event.reason.contains("KeyInvalidated"))

        // Sticky: later signatures go straight to the fallback, no new event.
        _ = try signer.signature(for: head)
        #expect(recorder.events.count == 1)
    }

    @Test("Before failover the signer is transparent: backend and key are the primary's")
    func transparentBeforeFailover() {
        let signer = FailoverSigner(
            primary: InvalidatedKeySigner(), fallback: SoftwareSigner(), onFailover: { _ in })
        #expect(signer.backend == .secureEnclave)
        #expect(signer.publicKey == Data("fake-enclave-public-key".utf8))
    }

    @Test("After failover, backend and publicKey report the fallback — the downgrade is visible, not hidden")
    func downgradeIsVisible() throws {
        let fallback = SoftwareSigner()
        let signer = FailoverSigner(
            primary: InvalidatedKeySigner(), fallback: fallback, onFailover: { _ in })
        _ = try signer.signature(for: Data("h".utf8))
        #expect(signer.backend == .software)
        #expect(signer.publicKey == fallback.publicKey)
    }

    @Test("Concurrent signing across the invalidation emits exactly one event and every signature verifies")
    func concurrentFailoverIsExactlyOnce() async throws {
        let recorder = EventRecorder()
        let fallback = SoftwareSigner()
        let signer = FailoverSigner(
            primary: InvalidatedKeySigner(), fallback: fallback,
            onFailover: { recorder.append($0) })
        let head = Data("head".utf8)
        try await withThrowingTaskGroup(of: Data.self) { group in
            for _ in 0..<16 {
                group.addTask { try signer.signature(for: head) }
            }
            for try await signature in group {
                #expect(SigningBackend.software.isValidSignature(
                    signature, for: head, publicKey: fallback.publicKey))
            }
        }
        #expect(recorder.events.count == 1)
    }

    @Test("A primary success that races a concurrent failover is discarded — the signature always matches the reported key")
    func primarySuccessDuringConcurrentFailoverIsDiscarded() throws {
        // The torn-packet race, made deterministic: while the outer call is
        // "inside the enclave" signing, a second call on the SAME
        // FailoverSigner fails and flips the sticky flag. The outer call's
        // primary signature is now stale — returning it would pair a
        // primary-key signature with the fallback's backend/publicKey on the
        // documented read-after-sign path. The post-success re-check must
        // discard it and re-sign with the fallback.
        let recorder = EventRecorder()
        let fallback = SoftwareSigner()
        let primary = RacingPrimary()
        let signer = FailoverSigner(
            primary: primary, fallback: fallback,
            onFailover: { recorder.append($0) })
        primary.adopt(signer)

        let head = Data("chain-head".utf8)
        let signature = try signer.signature(for: head)

        // Not the primary's bytes: the stale success was thrown away…
        #expect(signature != RacingPrimary.primarySignature)
        // …and what came back verifies under the key the signer now reports.
        #expect(signer.backend == .software)
        #expect(SigningBackend.software.isValidSignature(signature, for: head, publicKey: fallback.publicKey))
        #expect(recorder.events.count == 1)
    }

    @Test("Both signers failing propagates the error — export fails loudly, never ships a bogus signature")
    func doubleFailurePropagates() throws {
        let signer = FailoverSigner(
            primary: InvalidatedKeySigner(),
            fallback: InvalidatedKeySigner(),
            onFailover: { _ in })
        #expect(throws: InvalidatedKeySigner.KeyInvalidated.self) {
            _ = try signer.signature(for: Data("h".utf8))
        }
    }

    @Test("An evidence packet exported across the failover is self-consistent and verifies")
    func exportedPacketStaysConsistent() async throws {
        // The export path reads backend/publicKey AFTER signing (see
        // exportEvidence) — so a failover triggered by the export's own
        // signing call still yields a packet whose fields match its signature.
        let log = SecureAuditLog()
        let signer = FailoverSigner(
            primary: InvalidatedKeySigner(), fallback: SoftwareSigner(), onFailover: { _ in })
        await log.configure(signer: signer)
        try await log.append(sampleAuditEntry("GatedAction"))

        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        #expect(packet.signingBackend == .software)
        #expect(packet.hasValidHeadSignature())
        #expect(packet.verifyChain() == .valid(entries: 1))
    }

    @Test("The security-event audit entry is a synthetic .securityEvent that asserts neither tamper nor benignity")
    func securityEventEntryShape() async throws {
        let event = SignerFailoverEvent(
            fromBackend: .secureEnclave, toBackend: .software, reason: "blob no longer decrypts")
        let entry = FailoverSigner.securityEventEntry(for: event)
        #expect(entry.outcome == .securityEvent)
        #expect(entry.intentName == "sentinel.signer.failover")
        #expect(entry.disposition == "security-event")
        #expect(entry.provenance.contains { $0.contains("secure-enclave-p256 → software-ed25519") })
        #expect(entry.provenance.contains { $0.contains("blob no longer decrypts") })
        #expect(entry.provenance.contains { $0.contains("tampering OR a legitimate") })

        // The transition wiring lands it in the same stream the gate writes:
        // failover during signing, then the event entry in the audit log.
        let audit = AuditLog()
        let signer = FailoverSigner(
            primary: InvalidatedKeySigner(), fallback: SoftwareSigner(),
            onFailover: { _ in }) // deterministic variant of resilient(reportingTo:)
        _ = try signer.signature(for: Data("h".utf8))
        await audit.appendDurably(FailoverSigner.securityEventEntry(for: event))
        let last = try #require(await audit.recent().last)
        #expect(last.outcome == .securityEvent)
    }

    @Test("resilient() always yields a working signer on this host (no Enclave here, so no wrapper)")
    func resilientAlwaysSigns() throws {
        let tag = "sentinel.test.resilient.\(UUID().uuidString)"
        defer {
            #if canImport(CryptoKit) && canImport(Security)
            SecureEnclaveSigner.removePersistedKey(service: tag)
            #endif
            AuditSigners.forgetCached(keychainTag: tag)
        }
        let signer = AuditSigners.resilient(keychainTag: tag, onFailover: { _ in })
        let head = Data("head".utf8)
        let signature = try signer.signature(for: head)
        #expect(signer.backend.isValidSignature(signature, for: head, publicKey: signer.publicKey))
    }
}

#if canImport(CryptoKit) && canImport(Security)
@Suite("Keychain accessibility — the signing key must be reachable where the gate runs")
struct KeychainAccessibilityTests {
    @Test("Signing-key items pin kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly")
    func accessibilityClassIsPinned() {
        // Deliberate drift-lock, mirroring AuditChainStore's class-C file
        // protection: gate decisions (and evidence export) happen while the
        // device is LOCKED after first unlock, so a stricter class would make
        // signing fail exactly where the evidence matters; a migrating class
        // would break device binding. Changing this constant is a
        // THREAT_MODEL.md change — this test makes that impossible to miss.
        #expect(KeychainKeyStore.accessibility as String
            == kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String)
    }
}
#endif
