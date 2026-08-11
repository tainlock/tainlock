// SPDX-License-Identifier: Apache-2.0
//
//  DeviceAuthenticatorTests.swift
//  SentinelFMTests
//
//  The fail-closed reduction in DeviceOwnerAuthenticator: EVERY way
//  LocalAuthentication can decline to authenticate — biometry unavailable,
//  nothing enrolled, no passcode, user cancel, system cancel, lockout, a
//  plain `false` — must come out `false`, which the gate turns into
//  SentinelError.authenticationFailed. Proven here against injected fake
//  contexts (the internal DeviceAuthenticationContext seam), so no device or
//  enrollment state is needed; the real LAContext conformance is thin glue
//  verified on hardware.
//

#if canImport(LocalAuthentication)
import Testing
import Foundation
import LocalAuthentication
import Sentinel
@testable import SentinelFM

/// Scriptable stand-in for one LAContext round.
private final class FakeAuthContext: DeviceAuthenticationContext, @unchecked Sendable {
    enum Behavior {
        /// `canEvaluatePolicy` says no (biometry unavailable / not enrolled /
        /// no passcode set).
        case cannotEvaluate
        /// `evaluatePolicy` throws (user cancel, system cancel, lockout, …).
        case throwsError(any Error)
        /// `evaluatePolicy` returns without throwing.
        case returns(Bool)
    }

    let behavior: Behavior
    init(_ behavior: Behavior) { self.behavior = behavior }

    func canEvaluate() -> Bool {
        if case .cannotEvaluate = behavior { return false }
        return true
    }

    func evaluate(localizedReason: String) async throws -> Bool {
        switch behavior {
        case .cannotEvaluate:
            Issue.record("evaluate called after canEvaluate returned false — the pre-flight must short-circuit")
            return false
        case .throwsError(let error): throw error
        case .returns(let value): return value
        }
    }
}

/// Counts how many fresh contexts the authenticator requested.
private final class ContextFactory: @unchecked Sendable {
    private let lock = NSLock()
    private var made = 0
    let behavior: FakeAuthContext.Behavior
    init(_ behavior: FakeAuthContext.Behavior) { self.behavior = behavior }
    func make() -> FakeAuthContext {
        lock.lock(); made += 1; lock.unlock()
        return FakeAuthContext(behavior)
    }
    var contextsMade: Int {
        lock.lock(); defer { lock.unlock() }
        return made
    }
}

@Suite("DeviceOwnerAuthenticator — every LocalAuthentication failure resolves to deny")
struct DeviceAuthenticatorTests {
    private func authenticator(_ behavior: FakeAuthContext.Behavior) -> DeviceOwnerAuthenticator {
        DeviceOwnerAuthenticator(makeContext: { FakeAuthContext(behavior) })
    }

    @Test("Cannot evaluate (unavailable / not enrolled / no passcode) → false, without ever prompting")
    func cannotEvaluateDenies() async {
        #expect(await authenticator(.cannotEvaluate).authenticate(reason: "r") == false)
    }

    @Test("User cancel → false, never a silent allow",
          arguments: [LAError.userCancel, .systemCancel, .appCancel, .biometryLockout,
                      .biometryNotEnrolled, .biometryNotAvailable, .passcodeNotSet,
                      .authenticationFailed])
    func thrownLAErrorDenies(code: LAError.Code) async {
        let auth = authenticator(.throwsError(LAError(code)))
        #expect(await auth.authenticate(reason: "r") == false)
    }

    @Test("A non-LAError failure also denies — the reduction is total, not error-code-matched")
    func arbitraryErrorDenies() async {
        struct Weird: Error {}
        #expect(await authenticator(.throwsError(Weird())).authenticate(reason: "r") == false)
    }

    @Test("An LAError-domain code that does not exist yet denies — a future OS shipping a new code cannot fail open")
    func unknownLAErrorCodeDenies() async {
        // The exact background-failure code LocalAuthentication produces in a
        // non-foregrounded App Intent is NOT reference-documented (see
        // PLATFORM_ASSUMPTIONS.md §1). The reduction must therefore hold for
        // any code in LA's own domain, including ones no current SDK defines.
        let futureCode = NSError(domain: LAError.errorDomain, code: -9999)
        #expect(await authenticator(.throwsError(futureCode)).authenticate(reason: "r") == false)
        let foreignDomain = NSError(domain: "com.example.future-auth-subsystem", code: 7)
        #expect(await authenticator(.throwsError(foreignDomain)).authenticate(reason: "r") == false)
    }

    @Test("evaluatePolicy returning false denies; only true allows")
    func returnValueRespected() async {
        #expect(await authenticator(.returns(false)).authenticate(reason: "r") == false)
        #expect(await authenticator(.returns(true)).authenticate(reason: "r") == true)
    }

    @Test("A fresh context per request — a cached prior success cannot satisfy a new gate decision")
    func freshContextPerRequest() async {
        let factory = ContextFactory(.returns(true))
        let auth = DeviceOwnerAuthenticator(makeContext: { factory.make() })
        _ = await auth.authenticate(reason: "first")
        _ = await auth.authenticate(reason: "second")
        #expect(factory.contextsMade == 2)
    }

    @Test("End to end: an authentication failure surfaces as SentinelError.authenticationFailed and the body never runs")
    func gateTurnsFalseIntoDenial() async throws {
        // The full chain the threat model documents: LA cancel → host false →
        // gate denies with audit outcome .failed.
        let audit = AuditLog()
        let auth = authenticator(.throwsError(LAError(.userCancel)))
        struct CancellingHost: SentinelHost {
            let auth: DeviceOwnerAuthenticator
            var isDeviceLocked: Bool { false }
            func requestConfirmation(summary: String) async -> Bool { true }
            func authenticate(reason: String) async -> Bool {
                await auth.authenticate(reason: reason)
            }
        }
        let gate = Sentinel(
            policy: Policy { Rule.authenticateHighStakes() },
            host: CancellingHost(auth: auth),
            audit: audit)
        var bodyRan = false
        do {
            try await gate.guardAction(
                intent: "PayInvoice", capabilities: [.financialTransaction],
                inputs: [.trusted], summary: "Pay invoice #42") { bodyRan = true }
            Issue.record("gate admitted a cancelled authentication")
        } catch let error as SentinelError {
            #expect(error == .authenticationFailed)
        }
        #expect(!bodyRan)
        let entry = try #require(await audit.recent().last)
        #expect(entry.outcome == .failed)
        #expect(entry.disposition == "authenticate")
    }
}
#endif
