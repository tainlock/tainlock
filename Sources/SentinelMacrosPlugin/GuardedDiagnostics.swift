// SPDX-License-Identifier: Apache-2.0
//
//  GuardedDiagnostics.swift
//  SentinelMacrosPlugin
//
//  Diagnostic and fix-it messages for @Guarded. Codes are stable and
//  greppable, in the SENTM range (compile-time), mirroring the runtime
//  Assurance SENT range:
//    SENTM001–003  capability/body consistency warnings (SENT001's cousin)
//    SENTM004      no derivable gate inputs (fail-closed default) warning
//    SENTM1xx      structural errors (the macro cannot expand safely)
//

import SentinelSyntaxLint
import SwiftDiagnostics

struct GuardedDiagnostic: DiagnosticMessage {
    let message: String
    let diagnosticID: MessageID
    let severity: DiagnosticSeverity

    init(_ code: String, _ severity: DiagnosticSeverity, _ message: String) {
        self.message = "\(code): \(message)"
        self.diagnosticID = MessageID(domain: "SentinelMacros", id: code)
        self.severity = severity
    }
}

struct GuardedFixItMessage: FixItMessage {
    let message: String
    let fixItID: MessageID

    init(_ code: String, _ message: String) {
        self.message = message
        self.fixItID = MessageID(domain: "SentinelMacros", id: "\(code).fixit")
    }
}

enum GuardedDiagnostics {
    /// SENTM001/002/003 — the body shows signals of a capability the
    /// developer did not declare. A HINT to verify, never an assertion of
    /// correctness — and a warning, not an error: the lint is a heuristic,
    /// and the developer — not the macro — owns the declaration.
    static func undeclaredCapability(
        code: String, capability: CapabilityName, evidence: [String]
    ) -> GuardedDiagnostic {
        GuardedDiagnostic(code, .warning,
            "the body references \(evidence.map { "'\($0)'" }.joined(separator: ", ")), which "
            + "suggests .\(capability.rawValue), but the declared capabilities do not include it "
            + "— verify. If the effect is real, add .\(capability.rawValue) yourself: @Guarded "
            + "only suggests stricter, it never edits your declaration, and the gate cannot "
            + "protect an effect that is not declared (compile-time cousin of Assurance SENT001). "
            + "This lint sees only literal, inline patterns — it misses helpers, dynamic dispatch, "
            + "and indirect calls, so its silence means nothing: a quiet build is not proof of a "
            + "correct declaration; runtime Assurance remains the backstop.")
    }

    static func addCapabilityFixIt(code: String, capability: CapabilityName) -> GuardedFixItMessage {
        GuardedFixItMessage(code,
            "declare .\(capability.rawValue) (stricter gate — review that it matches what the body does)")
    }

    /// SENTM004 — nothing to derive `inputs:` from and none declared.
    static let noGateInputs = GuardedDiagnostic("SENTM004", .warning,
        "no gate inputs could be derived (no Tainted parameters) and no 'inputs:' argument was "
        + "given — the gate FAILS CLOSED and treats every call as .untrusted, which may deny or "
        + "add friction to benign calls. If the action genuinely consumes no gated values, say so "
        + "deliberately with 'inputs: [.trusted]'; otherwise take Tainted parameters or declare "
        + "the real trust levels.")

    // MARK: Structural errors

    static let notAFunction = GuardedDiagnostic("SENTM100", .error,
        "@Guarded can only be attached to a function or method")

    static let missingBody = GuardedDiagnostic("SENTM101", .error,
        "@Guarded needs a function body to wrap (and to scan for side-effect signals) — it cannot "
        + "be attached to a protocol requirement")

    static func unusableName(_ name: String) -> GuardedDiagnostic {
        GuardedDiagnostic("SENTM102", .error,
            "cannot derive a wrapper name from '\(name)' — the derived name must be an ordinary "
            + "identifier that is not a reserved word (a leading underscore names the wrapper by "
            + "dropping it: '_send' generates 'send', so '_for' would generate the unusable 'for'; "
            + "any other name gains a prefix: 'send' generates 'guardedSend'). Rename the function")
    }

    static let unsupportedParameter = GuardedDiagnostic("SENTM103", .error,
        "@Guarded cannot forward this parameter (inout/consuming/borrowing, variadic, parameter "
        + "packs, @autoclosure, property-wrapped or otherwise attributed, and unnamed parameters "
        + "are not supported) — call Sentinel.guardAction by hand for this function")

    static let mutatingUnsupported = GuardedDiagnostic("SENTM104", .error,
        "@Guarded cannot wrap a mutating, consuming, or borrowing method (the guarded body "
        + "cannot faithfully capture 'self' under that ownership — mutating would capture it "
        + "inout across the async gate) — call Sentinel.guardAction by hand for this function")

    static let intentNotALiteral = GuardedDiagnostic("SENTM105", .error,
        "'intent:' must be a plain string literal (no interpolation) so the audit name is a "
        + "compile-time constant")

    static let unsupportedTaintedShape = GuardedDiagnostic("SENTM106", .error,
        "@Guarded can derive trust only from parameters typed exactly 'Tainted<...>', unqualified "
        + "— optional, collection, or nested Tainted parameters would be silently treated as "
        + "trusted, and a qualified 'AnyBase.Tainted' could be an imposter type reporting its own "
        + "trust (Sentinel's own Tainted is only reachable unqualified: the Sentinel type shadows "
        + "the module name), so both are refused instead (fail closed). Restructure the parameter "
        + "or call Sentinel.guardAction by hand")

    static let missingCapabilities = GuardedDiagnostic("SENTM107", .error,
        "@Guarded requires an explicit 'capabilities:' argument — the developer, not the macro, "
        + "owns the capability declaration")

    /// SENTM109 — a signature declaration shadows a name the generated
    /// wrapper must resolve: the raw function it forwards to, the `Tainted`
    /// type name that drives trust classification, or the `sentinel` gate.
    static func shadowsWrapperReference(kind: String, name: String) -> GuardedDiagnostic {
        GuardedDiagnostic("SENTM109", .error,
            "@Guarded cannot wrap this function: the \(kind) '\(name)' would shadow a name the "
            + "generated wrapper must resolve ('sentinel' reaches the gate, 'Tainted' drives "
            + "trust derivation, 'Swift' qualifies the auto-summary's String(describing:), and "
            + "the raw function's own name is what the wrapper forwards to) — the generated "
            + "code would bind the wrong thing, or worse bind the wrong code silently (a "
            + "generic parameter named like the raw function turns the forwarded call into an "
            + "initializer). Rename it or call Sentinel.guardAction by hand")
    }

    static let sentinelParameterShadowsGate = GuardedDiagnostic("SENTM108", .error,
        "@Guarded cannot wrap a function with a parameter named 'sentinel' — the generated "
        + "wrapper resolves 'sentinel' in the enclosing scope to reach the gate, and this "
        + "parameter would shadow it (a parameter of type Sentinel would silently route the "
        + "action through a caller-supplied gate). Rename the parameter or call "
        + "Sentinel.guardAction by hand")
}
