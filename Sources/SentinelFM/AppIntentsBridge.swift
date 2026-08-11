// SPDX-License-Identifier: Apache-2.0
//
//  AppIntentsBridge.swift
//  SentinelFM
//
//  Bridges App Intents' schema-level protections and Sentinel's gate, in two
//  directions that share one rule — Sentinel only ever TIGHTENS:
//
//   • INBOUND (`IntentSchemaDefaults` → `Rule.schemaFloor`): what the intent's
//     declaration already demands becomes a FLOOR disposition in a
//     strictest-wins policy — it can raise the outcome, and nothing it does
//     can lower what any other rule decided.
//   • OUTBOUND (`IntentControlMapping`): what the gate demands names the
//     Apple control the host must operate — the unconditional
//     `requestConfirmation()`, device-owner authentication, or refusal. The
//     two directions exist so Sentinel's disposition and Apple's control
//     cannot silently disagree: the schema's demands enter the decision, and
//     the decision names the control.
//
//  HONEST LIMITS: the shipping AppIntents SDK (verified against the iOS 27.0
//  swiftinterface; PLATFORM_ASSUMPTIONS.md §14) exposes `authenticationPolicy`
//  but NO per-schema risk metadata — `authenticationPolicy` is a signal about
//  AUTHENTICATION REQUIREMENTS, not a platform risk rating, and nothing here
//  reads or implies a risk score; the `IntentSchemaDefaults` initializer is
//  the seam where richer metadata would be read if Apple ships it
//  (PLATFORM_ASSUMPTIONS.md §14's absence claim is the upgrade trigger), and
//  until then confirmation requirements are declared by the developer.
//  Sentinel cannot set `authenticationPolicy` (a declaration-time static),
//  cannot call `requestConfirmation` (an instance method on the running
//  intent), and cannot gate an intent that never routes through it — the
//  mapping names the control; the HOST operates it (ASSUMPTIONS.md B16). The
//  bridge also cannot verify the developer's declarations — a schema read as
//  "always allowed" that actually deletes data is a misdeclaration the gate
//  cannot see (principle 4).
//

import Foundation
import Sentinel

/// The protections an App Intent's schema/metadata already declares, as a
/// deterministic input to policy composition.
public struct IntentSchemaDefaults: Sendable, Equatable {
    /// The intent runs only after device authentication (App Intents'
    /// `.requiresAuthentication` / `.requiresLocalDeviceAuthentication`).
    public let requiresAuthentication: Bool
    /// The intent's flow always confirms with the user first (developer-
    /// declared; the SDK exposes no schema-level flag for this today).
    public let requiresConfirmation: Bool

    public init(requiresAuthentication: Bool = false, requiresConfirmation: Bool = false) {
        self.requiresAuthentication = requiresAuthentication
        self.requiresConfirmation = requiresConfirmation
    }

    /// The minimum disposition these defaults impose, or `nil` when the
    /// schema imposes none. Authentication outranks confirmation.
    public var floor: Disposition? {
        if requiresAuthentication {
            return .authenticate(reason: "This action requires device authentication.")
        }
        if requiresConfirmation {
            return .confirm(reason: "This action always confirms with you first.")
        }
        return nil
    }

    /// Combine a policy decision with this schema's floor, keeping whichever
    /// is stricter. Sentinel can escalate a schema default; it can never relax
    /// one — `.allow` under a `requiresAuthentication` schema still comes out
    /// `.authenticate`, and a policy `.deny` is never softened by the floor.
    /// Internal on purpose: the production composition path is
    /// ``Rule/schemaFloor(_:)`` inside a strictest-wins policy, and a second
    /// public spelling of the same property would just be more surface a
    /// reviewer has to prove can never weaken a disposition.
    func strengthen(_ disposition: Disposition) -> Disposition {
        guard let floor else { return disposition }
        return Disposition.strictest(disposition, floor)
    }
}

extension Rule {
    /// Contribute an intent's schema defaults to a policy as a floor. Because
    /// policies resolve strictest-wins, adding this rule can only raise the
    /// final disposition — the composition itself enforces "stricter, never
    /// weaker", with no branch that could get it wrong.
    ///
    /// The floor is unconditional: it applies to every action the policy
    /// evaluates, not only the intent whose schema was read. That is safe
    /// (stricter-only), but if one policy gates several tools with differing
    /// schemas, they all inherit this floor — build one policy per intent, or
    /// gate the floor on `context.intentName` yourself, when that is too broad.
    public static func schemaFloor(_ defaults: IntentSchemaDefaults) -> Rule {
        Rule(name: "schemaFloor") { _ in defaults.floor }
    }
}

// MARK: - The outbound mapping (gate demand → Apple control)

/// The App Intents control a gate decision requires the host to operate.
///
/// Deliberately has NO case that carries `ConfirmationConditions` (or any
/// other system-may-skip knob): the conditions form of `requestConfirmation`
/// authorizes the SYSTEM to decide the dialog is unnecessary, and a skippable
/// confirmation is not the confirmation the gate demanded. The skip is
/// unrepresentable here, not merely discouraged — both halves are pinned at
/// compile time: the negative-compile fixture
/// (`SkippableConfirmationCannotBeSpelled.swift`) proves the existing case
/// cannot carry `conditions:`, and the exhaustive switch in
/// `IntentControlMappingTests` M2 stops compiling if a conditions-carrying
/// case is ever added. An app may still use the
/// conditions form for confirmations Sentinel did NOT demand — additive
/// friction is always allowed; substitution never is.
public enum AppIntentsControl: Sendable, Equatable {
    /// `.allow` — the gate demands no checkpoint. The intent's own flow (and
    /// any confirmations the app adds for UX reasons) proceeds unchanged.
    case proceed

    /// `.confirm` — present the UNCONDITIONAL `requestConfirmation()` form
    /// (or the gate host's own sheet) with this reason in the dialog, and
    /// treat anything but an affirmative as a decline.
    case unconditionalConfirmation(reason: String)

    /// `.authenticate` — run device-owner authentication now
    /// (``DeviceOwnerAuthenticator`` / the host's `authenticate`).
    /// `authenticationPolicy` is the DECLARATION-TIME counterpart: it cannot
    /// be applied at decision time, so the runtime mapping is
    /// LocalAuthentication, and declaring `.requiresLocalDeviceAuthentication`
    /// on the intent is the static hardening the SENTA006 lint watches for.
    case deviceAuthentication(reason: String)

    /// `.deny` — do not perform. No Apple control substitutes for a denial:
    /// there is nothing to present, confirm, or authenticate.
    case refuse(reason: String)

    /// Whether this control presents UI the user can satisfy. `refuse` is the
    /// one control that nothing the user does can turn into execution.
    public var isPresentable: Bool {
        switch self {
        case .proceed, .refuse: false
        case .unconditionalConfirmation, .deviceAuthentication: true
        }
    }
}

/// The one deterministic mapping from a gate disposition to the Apple control
/// the host must operate (see ``AppIntentsControl`` for what each case
/// requires and why the skippable confirmation form is unrepresentable).
///
/// **Guarantees:** total (every disposition maps), severity-faithful (a
/// stricter disposition never maps to a weaker control), and reason-
/// preserving (the disposition's reason is carried verbatim — attribution,
/// never part of the verdict). **Does not guarantee:** that the host operates
/// the named control — Sentinel's own gate (`guardAction`) enforces
/// confirm/authenticate/deny through its `SentinelHost` regardless, so this
/// mapping is how an intent's OWN flow (dialogs, early returns) stays
/// consistent with the gate, not a substitute for routing the action through
/// the gate.
public enum IntentControlMapping {
    public static func control(for disposition: Disposition) -> AppIntentsControl {
        switch disposition {
        case .allow:
            .proceed
        case .confirm(let reason):
            .unconditionalConfirmation(reason: reason)
        case .authenticate(let reason):
            .deviceAuthentication(reason: reason)
        case .deny(let reason):
            .refuse(reason: reason)
        }
    }
}

// MARK: - App Intents glue (reads the real schema declaration)

#if canImport(AppIntents)
import AppIntents

@available(iOS 16.0, macOS 13.0, watchOS 9.0, tvOS 16.0, *)
extension IntentSchemaDefaults {
    /// Read the defaults an intent type actually declares. Today that is its
    /// `authenticationPolicy`; a future authentication case Sentinel does not
    /// know resolves to "requires authentication" (fail closed), and
    /// `requiresConfirmation` stays developer-declared via ``init(requiresAuthentication:requiresConfirmation:)``
    /// because the SDK has no schema-level confirmation flag to read.
    public init(reading intent: (some AppIntent).Type) {
        switch intent.authenticationPolicy {
        case .alwaysAllowed:
            self.init(requiresAuthentication: false)
        case .requiresAuthentication, .requiresLocalDeviceAuthentication:
            self.init(requiresAuthentication: true)
        @unknown default:
            self.init(requiresAuthentication: true)
        }
    }
}
#endif

// MARK: - LocalAuthentication glue (maps `.authenticate` to Face ID / passcode)

// Behavior on a real device (biometric prompt, lockout, passcode fallback)
// can only be verified end-to-end on hardware or a simulator with the iOS 26
// SDK; in CI this compiles wherever LocalAuthentication exists and the
// SentinelHost seam is what the cross-platform tests fake.
#if canImport(LocalAuthentication)
import LocalAuthentication

/// Evaluates `.deviceOwnerAuthentication` (biometry with passcode fallback)
/// for a `Disposition.authenticate` outcome. A fresh `LAContext` per request,
/// so a cached prior success cannot satisfy a new gate decision.
///
/// The `reason` the gate hands in is the rule's reason PLUS the resolved
/// action summary (see ``SentinelHost/authenticate(reason:)``), passed as
/// LocalAuthentication's `localizedReason`. HONEST LIMIT: whether that string
/// is rendered at all is platform UI Sentinel does not control — the Face ID
/// / Optic ID biometric prompt does NOT display `localizedReason` (it appears
/// on Touch ID prompts and the passcode-fallback sheet), so on that hardware
/// authentication can succeed without anyone reading the summary. An app that
/// needs a GUARANTEED-visible review must show the summary in its own UI (a
/// custom `SentinelHost.authenticate` that presents it before or alongside
/// the LocalAuthentication call). Also note EVERY summary is bounded before
/// it reaches this prompt: `ToolCallGate` canonicalizes a caller-supplied
/// summary, flattens it to one line, and truncates it (~300 graphemes, with
/// a visible ellipsis); the gate's default summary is truncated per value
/// AND bounded overall. Put the material a reviewer must see — recipient,
/// amount — at the FRONT of a custom summary, never in the tail.
///
/// **Guarantees:** returns `true` only when LocalAuthentication reports the
/// policy evaluated successfully; ANY other outcome — biometry unavailable or
/// not enrolled, no passcode set, user cancel, system cancel, lockout, a
/// thrown `LAError` of any kind, or a plain `false` — resolves to `false`,
/// which the gate turns into a denial (`SentinelError.authenticationFailed`,
/// audit outcome `.failed`). There is no code path from "authentication could
/// not happen" to "allowed": fail closed by construction. **Does not
/// guarantee:** anything LocalAuthentication itself does not — it attests the
/// device owner is present, not that the action is safe.
public struct DeviceOwnerAuthenticator: Sendable {
    // The fail-closed reduction below is the security property; LAContext is
    // the glue. This internal seam swaps the glue so tests can inject every
    // LA failure mode (cannot-evaluate, thrown LAError, false) and prove each
    // reduces to `false` — without a device.
    private let makeContext: @Sendable () -> any DeviceAuthenticationContext

    public init() {
        makeContext = { LAContextEvaluation() }
    }

    /// Test seam: inject a fake context factory. Internal on purpose.
    init(makeContext: @escaping @Sendable () -> any DeviceAuthenticationContext) {
        self.makeContext = makeContext
    }

    /// Run one device-owner authentication round. Returns `true` only when
    /// LocalAuthentication reports success; every other outcome — including
    /// "cannot evaluate" — reduces to `false` (see the type docs for the
    /// fail-closed contract and the `reason` string's visibility limits).
    public func authenticate(reason: String) async -> Bool {
        // A fresh context per request, so a cached prior success cannot
        // satisfy a new gate decision.
        let context = makeContext()
        guard context.canEvaluate() else {
            // Biometry unavailable / not enrolled / no passcode: deny.
            return false
        }
        // Thrown (cancel, lockout, system cancel, …) and `false` both deny.
        return (try? await context.evaluate(localizedReason: reason)) ?? false
    }
}

/// One fresh LAContext round: the `canEvaluatePolicy` pre-flight and the
/// `evaluatePolicy` call `DeviceOwnerAuthenticator` makes on the SAME
/// context. Internal — exists so the authenticator's fail-closed reduction is
/// provable against injected failures.
protocol DeviceAuthenticationContext {
    func canEvaluate() -> Bool
    func evaluate(localizedReason: String) async throws -> Bool
}

/// The production conformance: a real `LAContext`, created per authentication
/// request and used for both calls.
private final class LAContextEvaluation: DeviceAuthenticationContext {
    private let context = LAContext()

    func canEvaluate() -> Bool {
        var unableToEvaluate: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &unableToEvaluate)
    }

    func evaluate(localizedReason: String) async throws -> Bool {
        try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: localizedReason)
    }
}

/// A ready-made ``SentinelHost`` for App Intents: authentication is real
/// (``DeviceOwnerAuthenticator``), while confirmation and lock-state remain
/// injected because both are app-owned (App Intents' `requestConfirmation`
/// dialog or custom UI; `isProtectedDataAvailable` or the app's own tracking).
public struct IntentSentinelHost: SentinelHost {
    private let confirm: @Sendable (String) async -> Bool
    private let deviceLocked: @Sendable () -> Bool
    private let availability: @Sendable () -> CheckpointAvailability
    private let authenticator = DeviceOwnerAuthenticator()

    /// - Parameters:
    ///   - isDeviceLocked: current lock state (`isProtectedDataAvailable`, or
    ///     the app's own tracking). Deliberately has NO default: a host that
    ///     always reads "unlocked" silently disables
    ///     `Rule.requireAuthWhenLocked()`, so that choice must be written —
    ///     and greppable — at the call site (`isDeviceLocked: { false }`).
    ///   - requestConfirmation: present the resolved summary and await yes/no.
    ///   - checkpointAvailability: whether a confirmation sheet / auth prompt
    ///     can be presented right now; read fresh per decision. Defaults to
    ///     `.available` (a foregrounded app). An app whose intents can run
    ///     backgrounded should report `.unavailable` there so the gate denies
    ///     with a resumable pending-action record instead of presenting into
    ///     the void — and an intent running in an EXTENSION process should
    ///     use `HeadlessSentinelHost` instead of this type.
    public init(
        isDeviceLocked: @escaping @Sendable () -> Bool,
        requestConfirmation: @escaping @Sendable (String) async -> Bool,
        checkpointAvailability: @escaping @Sendable () -> CheckpointAvailability = { .available }
    ) {
        self.deviceLocked = isDeviceLocked
        self.confirm = requestConfirmation
        self.availability = checkpointAvailability
    }

    public var isDeviceLocked: Bool { deviceLocked() }

    public var checkpointAvailability: CheckpointAvailability { availability() }

    /// Presents the resolved action summary via the injected closure and
    /// returns the user's yes/no — the gate treats anything but `true` as a
    /// decline, fail closed.
    public func requestConfirmation(summary: String) async -> Bool {
        await confirm(summary)
    }

    /// Delegates to ``DeviceOwnerAuthenticator``: real device-owner
    /// authentication with its fail-closed reduction (any non-success is `false`).
    public func authenticate(reason: String) async -> Bool {
        await authenticator.authenticate(reason: reason)
    }
}
#endif
