// SPDX-License-Identifier: Apache-2.0
//
//  AuditSignerTests.swift
//  SentinelTests
//
//  Hardware-rooted head signing must be proven on BOTH sides of the
//  availability gate: on Enclave hardware the P-256 path signs and verifies;
//  without one (simulator, CI, older machines) the software fallback engages
//  and everything still works. Several tests therefore branch on
//  `SecureEnclaveSigner.isSupported` at runtime instead of assuming either
//  environment — the fallback branch is not a lesser test, it IS the
//  graceful-degradation requirement.
//
//  Host caveat: even on Enclave hardware, `AuditSigners.preferred()` lands on
//  the SOFTWARE path inside a plain `swift test` host, because the default
//  Keychain persistence needs an entitled (signed) process. Tests that must
//  pin the hardware path therefore construct
//  `SecureEnclaveSigner(persistence: .ephemeral)` directly, and skips are
//  recorded via `withKnownIssue` rather than silently passing. The Keychain
//  persistence round-trip only runs fully in an app-hosted (entitled) test
//  target — in this host it records a visible known issue.
//

import Testing
import Foundation
import CryptoKit
@testable import Sentinel
@testable import SentinelDetect

// The shared fixture lives in TestSupport.swift; this alias keeps call sites short.
private func sampleEntry(_ name: String) -> AuditEntry { sampleAuditEntry(name) }

/// Ephemeral Enclave signer, or `nil` after recording a VISIBLE known issue
/// when the host reports an Enclave it cannot actually reach — shared by the
/// tests that pin the hardware path, so their skip semantics can't drift.
private func ephemeralEnclaveSigner() -> SecureEnclaveSigner? {
    do {
        return try SecureEnclaveSigner(persistence: .ephemeral)
    } catch {
        withKnownIssue("Enclave reported available but unreachable from this test host",
                       isIntermittent: true) { throw error }
        return nil
    }
}

private extension SecureAuditLog.EvidencePacket {
    /// A copy with the entry list (and optionally the claimed head) swapped
    /// out while keeping the original signature block — the forgery shape
    /// several tests probe.
    func replacing(entries: [ChainedEntry], head: String? = nil) -> Self {
        .init(entries: entries, head: head ?? self.head, priorHead: priorHead,
              signature: signature, signingBackend: signingBackend, publicKey: publicKey,
              deviceIntegrity: nil, exportedAt: exportedAt)
    }
}

// MARK: - Signer backends

@Suite("AuditSigner backends — hardware and software")
struct AuditSignerBackendTests {
    @Test("SoftwareSigner signs and its backend verifies; tampered data fails")
    func softwareRoundtrip() throws {
        let signer = SoftwareSigner()
        let data = Data("chain-head".utf8)
        let sig = try signer.signature(for: data)
        #expect(signer.backend == .software)
        #expect(signer.backend.isValidSignature(sig, for: data, publicKey: signer.publicKey))
        #expect(!signer.backend.isValidSignature(sig, for: Data("forged-head".utf8), publicKey: signer.publicKey))
    }

    @Test("A signature does not verify under a different signer's public key")
    func wrongKeyRejected() throws {
        let a = SoftwareSigner(), b = SoftwareSigner()
        let data = Data("head".utf8)
        let sig = try a.signature(for: data)
        #expect(!a.backend.isValidSignature(sig, for: data, publicKey: b.publicKey))
    }

    @Test("Malformed keys and signatures verify as false, never crash or pass")
    func malformedInputsFailClosed() {
        let junk = Data([0xde, 0xad, 0xbe, 0xef])
        for backend in [SigningBackend.secureEnclave, .software] {
            #expect(!backend.isValidSignature(junk, for: Data("x".utf8), publicKey: junk))
            #expect(!backend.isValidSignature(Data(), for: Data(), publicKey: Data()))
        }
    }

    @Test("Off Enclave hardware, SecureEnclaveSigner refuses to construct")
    func enclaveGateRefusesOffDevice() {
        guard !SecureEnclaveSigner.isSupported else { return }
        #expect(throws: AuditSigningError.enclaveUnavailable) {
            _ = try SecureEnclaveSigner(persistence: .ephemeral)
        }
    }

    @Test("On Enclave hardware, a P-256 head signature verifies offline")
    func enclaveRoundtripWhereAvailable() throws {
        guard SecureEnclaveSigner.isSupported else { return }  // fallback covered elsewhere
        // Ephemeral: no Keychain involvement, so this runs in plain CLI test
        // hosts too; construction failure records a visible known issue
        // rather than silently passing (see the helper).
        guard let signer = ephemeralEnclaveSigner() else { return }
        let data = Data("chain-head".utf8)
        let sig = try signer.signature(for: data)
        #expect(signer.backend == .secureEnclave)
        #expect(signer.backend.isValidSignature(sig, for: data, publicKey: signer.publicKey))
        #expect(!signer.backend.isValidSignature(sig, for: Data("forged".utf8), publicKey: signer.publicKey))
        // The Enclave hands back an X9.63 uncompressed P-256 point (65 bytes)
        // that any external verifier (openssl, a backend) can consume.
        #expect(signer.publicKey.count == 65)
    }

    @Test("preferred() always yields a working signer and degrades honestly")
    func preferredNeverFails() throws {
        // Throwaway tag + cleanup: in an entitled host the default tag is the
        // PRODUCTION key namespace, which tests must never create or touch.
        let tag = "sentinel.tests.preferred-\(UUID().uuidString)"
        defer {
            SecureEnclaveSigner.removePersistedKey(service: tag)
            AuditSigners.forgetCached(keychainTag: tag)
        }
        let signer = AuditSigners.preferred(keychainTag: tag)
        let data = Data("head".utf8)
        let sig = try signer.signature(for: data)
        #expect(signer.backend.isValidSignature(sig, for: data, publicKey: signer.publicKey))
        if !SecureEnclaveSigner.isSupported {
            // No Enclave: the fallback MUST engage rather than fail.
            #expect(signer.backend == .software)
        }
    }

    @Test("preferred() is stable per tag: enrolling and signing can never disagree on the key")
    func preferredIsStablePerTag() {
        let tag = "sentinel.tests.stable-\(UUID().uuidString)"
        defer {
            SecureEnclaveSigner.removePersistedKey(service: tag)
            AuditSigners.forgetCached(keychainTag: tag)
        }
        // The enroll-here, configure-there pattern: both calls MUST yield the
        // same key on every tier, or pinned verification of honest packets
        // fails permanently. This holds even where the Keychain refuses
        // (unentitled hosts) thanks to the in-process cache.
        let enrolled = AuditSigners.preferred(keychainTag: tag)
        let signing = AuditSigners.preferred(keychainTag: tag)
        #expect(enrolled.publicKey == signing.publicKey)
        #expect(enrolled.backend == signing.backend)
        // Distinct tags stay distinct — independent logs get independent keys.
        let otherTag = "sentinel.tests.stable-\(UUID().uuidString)"
        defer {
            SecureEnclaveSigner.removePersistedKey(service: otherTag)
            AuditSigners.forgetCached(keychainTag: otherTag)
        }
        #expect(AuditSigners.preferred(keychainTag: otherTag).publicKey != enrolled.publicKey)
    }

    @Test("Keychain persistence: the same tag restores the same key across instances")
    func keychainPersistenceRoundtrip() throws {
        guard SecureEnclaveSigner.isSupported else { return }
        let tag = "sentinel.tests.audit-key-\(UUID().uuidString)"
        defer { SecureEnclaveSigner.removePersistedKey(service: tag) }
        let first: SecureEnclaveSigner
        do {
            first = try SecureEnclaveSigner(persistence: .keychain(tag: tag))
        } catch let error as AuditSigningError {
            guard case .keychain = error else {
                Issue.record("unexpected non-Keychain failure: \(error)"); return
            }
            // Unentitled host (plain `swift test` on macOS gets -34018). The
            // full round-trip runs in an app-hosted test target; here we
            // record the skip so it can't masquerade as coverage.
            withKnownIssue("data-protection Keychain unavailable to this test host",
                           isIntermittent: true) { throw error }
            return
        }
        // A second init with the same tag must LOAD the stored blob, not mint
        // a new key — this is the restore path the docstring promises.
        let second = try SecureEnclaveSigner(persistence: .keychain(tag: tag))
        #expect(first.publicKey == second.publicKey)
        let data = Data("head".utf8)
        let sig = try second.signature(for: data)
        #expect(first.backend.isValidSignature(sig, for: data, publicKey: first.publicKey))
    }
}

// MARK: - Signed evidence packets

@Suite("SecureAuditLog — hardware-rooted evidence export")
struct SignedEvidenceTests {
    /// Exercises the full export path on the software backend, which runs
    /// everywhere; `enclaveExportRoundtrip` below pins the hardware path.
    /// (Deliberately NOT preferred(): in an entitled host that would mint or
    /// load a key under the production Keychain tag.)
    @Test("Exported packet round-trips: head signature and chain both verify")
    func exportRoundtrip() async throws {
        let log = SecureAuditLog()
        await log.configure(signer: SoftwareSigner())
        for i in 0..<3 { try await log.append(sampleEntry("intent\(i)")) }
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        #expect(packet.hasValidHeadSignature())
        #expect(packet.verifyChain() == .valid(entries: 3))
        #expect(packet.publicKey != nil)
        #expect(packet.signingBackend == .software)  // must match the configured signer exactly
    }

    @Test("On Enclave hardware, the FULL export path round-trips with the hardware backend")
    func enclaveExportRoundtrip() async throws {
        guard SecureEnclaveSigner.isSupported else { return }
        guard let signer = ephemeralEnclaveSigner() else { return }
        let log = SecureAuditLog()
        await log.configure(signer: signer)
        for i in 0..<2 { try await log.append(sampleEntry("intent\(i)")) }
        // DER signature → base64 → JSON → decode → X9.63 key parse: the parts
        // enclaveRoundtripWhereAvailable (signer in isolation) cannot see.
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        #expect(packet.signingBackend == .secureEnclave)
        #expect(packet.hasValidHeadSignature())
        #expect(packet.hasValidHeadSignature(trustedPublicKey: signer.publicKey,
                                             expectedBackend: .secureEnclave))
        #expect(packet.verifyChain() == .valid(entries: 2))
    }

    @Test("A legitimately empty log still exports a verifiable packet")
    func emptyLogExport() async throws {
        let log = SecureAuditLog()
        await log.configure(signer: SoftwareSigner())
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        #expect(packet.head == "")
        #expect(packet.hasValidHeadSignature())
        #expect(packet.verifyChain() == .valid(entries: 0))
    }

    @Test("Stripping ALL entries from a signed packet is caught by verifyChain")
    func strippedEntriesDetected() async throws {
        let log = SecureAuditLog()
        await log.configure(signer: SoftwareSigner())
        for i in 0..<3 { try await log.append(sampleEntry("intent\(i)")) }
        let genuine = try await SecureAuditLog.decodeEvidence(log.exportEvidence())

        // Attacker erases the history but keeps the genuine head + signature.
        let stripped = genuine.replacing(entries: [])
        #expect(stripped.hasValidHeadSignature())  // the head string is untouched…
        guard case .divergedFromAnchor = stripped.verifyChain() else {
            Issue.record("erased history passed chain verification"); return  // …so this must catch it
        }
    }

    @Test("Self-asserted backend/key: a forger passes the embedded check but not the pinned one")
    func forgedKeyRequiresPinning() async throws {
        // The device's enrolled signer, whose public key the verifier recorded
        // out-of-band. Software here — the pinning logic is backend-agnostic,
        // and preferred() would touch the production Keychain tag in an
        // entitled host.
        let enrolled = SoftwareSigner()

        // Attacker with code execution builds a clean forged chain, signs it
        // with THEIR OWN software P-256 key, and labels it Enclave-signed —
        // nothing inside the packet can expose the lie.
        let forgeLog = SecureAuditLog()
        try await forgeLog.append(sampleEntry("forged"))
        let entries = await forgeLog.snapshot()
        let head = await forgeLog.head()
        let attackerKey = P256.Signing.PrivateKey()
        let sig = try attackerKey.signature(for: Data(head.utf8)).derRepresentation
        let forged = SecureAuditLog.EvidencePacket(
            entries: entries, head: head, priorHead: nil,
            signature: sig.base64EncodedString(),
            signingBackend: .secureEnclave,
            publicKey: attackerKey.publicKey.x963Representation.base64EncodedString(),
            deviceIntegrity: nil, exportedAt: Date(timeIntervalSince1970: 3000))

        // Documented limit: the embedded-key check believes the packet's own story.
        #expect(forged.hasValidHeadSignature())
        #expect(forged.verifyChain() == .valid(entries: 1))
        // The pinned check is what catches it (fail closed on key mismatch).
        #expect(!forged.hasValidHeadSignature(trustedPublicKey: enrolled.publicKey,
                                              expectedBackend: enrolled.backend))
    }

    @Test("Pinned verification passes for the genuine key, fails on any mismatch")
    func pinnedVerification() async throws {
        let signer = SoftwareSigner()
        let log = SecureAuditLog()
        await log.configure(signer: signer)
        try await log.append(sampleEntry("x"))
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        #expect(packet.hasValidHeadSignature(trustedPublicKey: signer.publicKey,
                                             expectedBackend: .software))
        // Backend mismatch = claimed downgrade/upgrade → fail closed.
        #expect(!packet.hasValidHeadSignature(trustedPublicKey: signer.publicKey,
                                              expectedBackend: .secureEnclave))
        // Wrong pinned key → fail closed.
        #expect(!packet.hasValidHeadSignature(trustedPublicKey: SoftwareSigner().publicKey,
                                              expectedBackend: .software))
    }

    @Test("Tampering with an entry after signing is detected by chain verification")
    func entryTamperDetected() async throws {
        let log = SecureAuditLog()
        await log.configure(signer: SoftwareSigner())
        for i in 0..<3 { try await log.append(sampleEntry("intent\(i)")) }
        let genuine = try await SecureAuditLog.decodeEvidence(log.exportEvidence())

        var entries = genuine.entries
        let victim = entries[1]
        entries[1] = ChainedEntry(sequence: victim.sequence, timestamp: victim.timestamp,
                                  payload: sampleEntry("TAMPERED"), prevHash: victim.prevHash,
                                  hash: victim.hash)
        let forged = genuine.replacing(entries: entries)
        // The signature still verifies (the head string is untouched) but the
        // chain no longer reaches that head — the packet as a whole fails.
        guard case .broken(let seq, _) = forged.verifyChain() else {
            Issue.record("tampered entry passed chain verification"); return
        }
        #expect(seq == 1)
    }

    @Test("Swapping in a rewritten chain breaks the signed head binding")
    func headSwapDetected() async throws {
        let log = SecureAuditLog()
        await log.configure(signer: SoftwareSigner())
        try await log.append(sampleEntry("genuine"))
        let genuine = try await SecureAuditLog.decodeEvidence(log.exportEvidence())

        // Attacker rebuilds an internally-consistent chain and presents it
        // with the victim's signature block.
        let rewritten = SecureAuditLog()
        try await rewritten.append(sampleEntry("forged"))
        let forgedEntries = await rewritten.snapshot()
        let forged = genuine.replacing(entries: forgedEntries,
                                       head: forgedEntries.last?.hash ?? "")
        #expect(forged.verifyChain() == .valid(entries: 1))  // internally consistent…
        #expect(!forged.hasValidHeadSignature())             // …but not the signed head
    }

    @Test("Signer failure fails the export loudly, never yields an unsigned packet")
    func signerFailureThrows() async throws {
        struct FailingSigner: AuditSigner {
            struct Failed: Error {}
            var backend: SigningBackend { .software }
            var publicKey: Data { Data() }
            func signature(for data: Data) throws -> Data { throw Failed() }
        }
        let log = SecureAuditLog()
        await log.configure(signer: FailingSigner())
        try await log.append(sampleEntry("x"))
        await #expect(throws: FailingSigner.Failed.self) {
            _ = try await log.exportEvidence()
        }
    }
}

// MARK: - Device integrity hook

/// A latch a non-cooperative attestation hook parks on, so a test can ask the
/// only question that matters — did the export return BEFORE the straggler
/// did? — as an ordering fact rather than as a wall-clock budget. A budget
/// measures the machine (and under Thread Sanitizer, at full test parallelism,
/// the machine is slow); the ordering is a property of the code under test and
/// holds at any speed.
///
/// `@unchecked Sendable`: every mutable field is guarded by `lock`, and the
/// parked continuation is resumed outside it.
private final class StragglerLatch: @unchecked Sendable {
    private let lock = NSLock()
    private var parked: CheckedContinuation<Void, Never>?
    private var releaseRequested = false
    private var hookReturned = false

    /// Whether the hook has actually run to completion. Set from inside the
    /// hook before it returns, so anything that awaited the hook is guaranteed
    /// to observe `true`.
    var hookHasReturned: Bool { lock.withLock { hookReturned } }

    /// Park the hook. Resumes immediately if `release()` already ran, so the
    /// two callers can arrive in either order.
    func park(_ continuation: CheckedContinuation<Void, Never>) {
        lock.lock()
        guard !releaseRequested else {
            lock.unlock()
            continuation.resume()
            return
        }
        parked = continuation
        lock.unlock()
    }

    /// Let the hook finish. Idempotent: both the test and the failsafe call it.
    func release() {
        lock.lock()
        releaseRequested = true
        let waiting = parked
        parked = nil
        lock.unlock()
        waiting?.resume()
    }

    func noteHookReturned() { lock.withLock { hookReturned = true } }
}

@Suite("DeviceIntegrityAttesting — best-effort, never blocking")
struct DeviceIntegrityTests {
    @Test("Absent hook: export carries no assertion and everything else works")
    func absentHookBreaksNothing() async throws {
        let log = SecureAuditLog()
        await log.configure(signer: SoftwareSigner())
        try await log.append(sampleEntry("x"))
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        #expect(packet.deviceIntegrity == nil)
        #expect(packet.hasValidHeadSignature())
        #expect(packet.verifyChain() == .valid(entries: 1))
    }

    @Test("The shipped no-op default attests nothing and costs nothing")
    func noOpDefault() async throws {
        let log = SecureAuditLog()
        await log.configure(attestor: NoDeviceIntegrityAttestation())
        try await log.append(sampleEntry("x"))
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        #expect(packet.deviceIntegrity == nil)
        #expect(packet.verifyChain() == .valid(entries: 1))
    }

    @Test("A working hook's assertion is embedded in the packet")
    func assertionEmbedded() async throws {
        struct StubAttestor: DeviceIntegrityAttesting {
            func attest(chainHead: Data) async -> DeviceIntegrityAssertion? {
                DeviceIntegrityAssertion(format: "test-assertion", payload: chainHead,
                                         issuedAt: Date(timeIntervalSince1970: 2000))
            }
        }
        let log = SecureAuditLog()
        await log.configure(attestor: StubAttestor())
        try await log.append(sampleEntry("x"))
        let head = await log.head()
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        let assertion = try #require(packet.deviceIntegrity)
        #expect(assertion.format == "test-assertion")
        #expect(assertion.payload == Data(head.utf8))  // covers the signed head
    }

    @Test("A hung hook is abandoned at the deadline; export still succeeds")
    func hungHookTimesOut() async throws {
        struct HungAttestor: DeviceIntegrityAttesting {
            func attest(chainHead: Data) async -> DeviceIntegrityAssertion? {
                try? await Task.sleep(for: .seconds(60))  // backend never answers
                return DeviceIntegrityAssertion(format: "too-late", payload: Data(),
                                                issuedAt: Date(timeIntervalSince1970: 0))
            }
        }
        let log = SecureAuditLog()
        await log.configure(signer: SoftwareSigner(), attestor: HungAttestor())
        await log.setAttestationDeadline(.milliseconds(50))
        try await log.append(sampleEntry("x"))
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        #expect(packet.deviceIntegrity == nil)         // degraded, not blocked
        #expect(packet.hasValidHeadSignature())        // signing unaffected
    }

    @Test("A hook that IGNORES cancellation still cannot stall the export past the deadline")
    func nonCooperativeHookBounded() async throws {
        struct StubbornAttestor: DeviceIntegrityAttesting {
            let latch: StragglerLatch

            // The naive App Attest shape: a completion handler bridged through
            // a continuation, which never observes task cancellation at all.
            // It answers only when the test says so, which is what turns the
            // assertion below into an ordering claim instead of a stopwatch.
            func attest(chainHead: Data) async -> DeviceIntegrityAssertion? {
                await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                    latch.park(continuation)
                    // Failsafe, not the property under test: without it, a
                    // regression that joined the straggler would hang the suite
                    // forever instead of failing it. A regression therefore
                    // fails at ~5s on `hookHasReturned`, and a correct build
                    // never waits for this at all.
                    DispatchQueue.global().asyncAfter(deadline: .now() + 5) { latch.release() }
                }
                latch.noteHookReturned()
                return DeviceIntegrityAssertion(format: "too-late", payload: Data(),
                                                issuedAt: Date(timeIntervalSince1970: 0))
            }
        }
        let latch = StragglerLatch()
        let log = SecureAuditLog()
        await log.configure(signer: SoftwareSigner(), attestor: StubbornAttestor(latch: latch))
        await log.setAttestationDeadline(.milliseconds(50))
        try await log.append(sampleEntry("x"))
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        // The claim, stated as an ordering rather than a duration: the export
        // finished while the straggler was still outstanding. Without the
        // first-wins latch a task group would join the hook even after the
        // deadline "won", and the export could not have returned before it.
        #expect(!latch.hookHasReturned)
        #expect(packet.deviceIntegrity == nil)
        #expect(packet.hasValidHeadSignature())
        latch.release()  // don't leave a live continuation parked past the test
    }

    @Test("A hook that reports failure (nil) degrades the same way")
    func failingHookDegrades() async throws {
        struct FailingAttestor: DeviceIntegrityAttesting {
            func attest(chainHead: Data) async -> DeviceIntegrityAssertion? { nil }
        }
        let log = SecureAuditLog()
        await log.configure(attestor: FailingAttestor())
        try await log.append(sampleEntry("x"))
        let packet = try await SecureAuditLog.decodeEvidence(log.exportEvidence())
        #expect(packet.deviceIntegrity == nil)
        #expect(packet.verifyChain() == .valid(entries: 1))
    }
}
