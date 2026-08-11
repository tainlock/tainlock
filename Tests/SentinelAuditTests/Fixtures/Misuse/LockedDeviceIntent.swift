// SPDX-License-Identifier: Apache-2.0
// Fixture: SENTA006/SENTA007 — destructive-capability intents and the
// locked-device surface. Not compiled; parsed by tests.
//
// The platform default authenticationPolicy is .alwaysAllowed (runs on a
// locked device; PLATFORM_ASSUMPTIONS.md §14), so a destructive intent that
// declares nothing appears to permit locked-device invocation.
import AppIntents
import Foundation
import Sentinel

// SENTA006: destructive capability, no authenticationPolicy declared — the
// platform default permits locked-device invocation.
struct DeleteArchiveIntent: AppIntent {
    static let title: LocalizedStringResource = "Delete Archive"

    func perform() async throws -> some IntentResult {
        try await sentinel.guardAction(
            intent: "delete-archive",
            capabilities: [.irreversible, .mutatesLocalState],
            inputs: [.userProvided],
            summary: "Delete the archive?"
        ) { _ in try await store.deleteAll() }
        return .result()
    }
}

// SENTA006: the explicit spelling of the same exposure.
struct PayInvoiceIntent: AppIntent {
    static let title: LocalizedStringResource = "Pay Invoice"
    static var authenticationPolicy: IntentAuthenticationPolicy { .alwaysAllowed }

    func perform() async throws -> some IntentResult {
        try await sentinel.guardAction(
            intent: "pay-invoice",
            capabilities: [.financialTransaction],
            inputs: [.userProvided],
            summary: "Pay?"
        ) { _ in try await payments.settle() }
        return .result()
    }
}

// SENTA007: .requiresAuthentication is satisfiable by ANY unlocked device in
// a cross-device invocation — softer hint suggesting the local variant.
struct ArchiveMailboxIntent: AppIntent {
    static let title: LocalizedStringResource = "Archive Mailbox"
    static var authenticationPolicy: IntentAuthenticationPolicy { .requiresAuthentication }

    func perform() async throws -> some IntentResult {
        try await sentinel.guardAction(
            intent: "archive-mailbox",
            capabilities: [.irreversible],
            inputs: [.userProvided],
            summary: "Archive?"
        ) { _ in try await mail.archiveAll() }
        return .result()
    }
}

// Silent: the sanctioned declaration.
struct WipeDeviceIntent: AppIntent {
    static let title: LocalizedStringResource = "Wipe"
    static let authenticationPolicy: IntentAuthenticationPolicy = .requiresLocalDeviceAuthentication

    func perform() async throws -> some IntentResult {
        try await sentinel.guardAction(
            intent: "wipe",
            capabilities: [.irreversible],
            inputs: [.userProvided],
            summary: "Wipe?"
        ) { _ in try await device.wipe() }
        return .result()
    }
}

// Silent: destructive capability but not an intent type — no Siri surface.
struct NotAnIntentHelper {
    func run() async throws {
        try await sentinel.guardAction(
            intent: "helper",
            capabilities: [.irreversible],
            inputs: [.untrusted],
            summary: "?"
        ) { _ in try await store.deleteAll() }
    }
}

// Silent: an intent whose declared capabilities are not destructive.
struct ListTimersIntent: AppIntent {
    static let title: LocalizedStringResource = "List Timers"

    func perform() async throws -> some IntentResult {
        try await sentinel.guardAction(
            intent: "list-timers",
            capabilities: [.readsPrivateData],
            inputs: [.userProvided],
            summary: "List?"
        ) { _ in timers.all() }
        return .result()
    }
}

// Silent (never guess): the policy expression is not statically resolvable.
struct DynamicPolicyIntent: AppIntent {
    static let title: LocalizedStringResource = "Dynamic"
    static var authenticationPolicy: IntentAuthenticationPolicy { AppConfig.intentPolicy }

    func perform() async throws -> some IntentResult {
        try await sentinel.guardAction(
            intent: "dynamic",
            capabilities: [.irreversible],
            inputs: [.userProvided],
            summary: "?"
        ) { _ in try await store.deleteAll() }
        return .result()
    }
}

// Silent (never guess): the capabilities expression is not resolvable.
struct DynamicCapabilitiesIntent: AppIntent {
    static let title: LocalizedStringResource = "Dynamic Caps"

    func perform() async throws -> some IntentResult {
        try await sentinel.guardAction(
            intent: "dynamic-caps",
            capabilities: AppConfig.capabilities,
            inputs: [.userProvided],
            summary: "?"
        ) { _ in try await store.deleteAll() }
        return .result()
    }
}

// Silent: the trifecta shape counts as destructive, but a same-file extension
// declares the local-authentication requirement — the suppress direction.
struct ForwardDigestIntent: AppIntent {
    static let title: LocalizedStringResource = "Forward Digest"

    func perform() async throws -> some IntentResult {
        try await sentinel.guardAction(
            intent: "forward-digest",
            capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
            inputs: [.untrusted],
            budget: BudgetCheck(using: tracker),
            summary: "Forward?"
        ) { _ in try await mail.forward() }
        return .result()
    }
}

extension ForwardDigestIntent {
    static var authenticationPolicy: IntentAuthenticationPolicy { .requiresLocalDeviceAuthentication }
}

// Silent: in a class, `class var` satisfies the protocol's `static var`
// requirement — the declaration must be read, not treated as absent.
final class LogoutEverywhereIntent: AppIntent {
    static let title: LocalizedStringResource = "Log Out Everywhere"
    class var authenticationPolicy: IntentAuthenticationPolicy { .requiresLocalDeviceAuthentication }

    func perform() async throws -> some IntentResult {
        try await sentinel.guardAction(
            intent: "logout-everywhere",
            capabilities: [.crossUserAccess],
            inputs: [.userProvided],
            summary: "Log out?"
        ) { _ in try await sessions.revokeAll() }
        return .result()
    }
}

// Silent (pinned blind spot): the conformance is on the type, but perform()
// and its guardAction capabilities live in a same-file extension the
// capability collector never reads — the candidate has no capabilities, so
// no hint fires. The everyday instance of the joint static/runtime miss
// (ASSUMPTIONS.md A20): if this intent is also never profiled, SENT016 is
// silent too.
struct CloseAccountIntent: AppIntent {
    static let title: LocalizedStringResource = "Close Account"
}

extension CloseAccountIntent {
    func perform() async throws -> some IntentResult {
        try await sentinel.guardAction(
            intent: "close-account",
            capabilities: [.irreversible],
            inputs: [.userProvided],
            summary: "Close?"
        ) { _ in try await account.close() }
        return .result()
    }
}

// SENTA007 via extension: an authenticationPolicy declared in a same-file
// extension is READ, not merely used to suppress — .requiresAuthentication
// here reroutes the default-policy hint to the cross-device one.
struct TransferFundsIntent: AppIntent {
    static let title: LocalizedStringResource = "Transfer Funds"

    func perform() async throws -> some IntentResult {
        try await sentinel.guardAction(
            intent: "transfer-funds",
            capabilities: [.financialTransaction],
            inputs: [.userProvided],
            summary: "Transfer?"
        ) { _ in try await bank.transfer() }
        return .result()
    }
}

extension TransferFundsIntent {
    static var authenticationPolicy: IntentAuthenticationPolicy { .requiresAuthentication }
}
