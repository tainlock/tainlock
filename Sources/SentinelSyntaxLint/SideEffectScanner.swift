// SPDX-License-Identifier: Apache-2.0
//
//  SideEffectScanner.swift
//  SentinelSyntaxLint
//
//  The compile-time cousin of Assurance SENT001: a deterministic, purely
//  syntactic scan of a guarded function's body for identifiers that usually
//  mean a side effect (network, mail/message composition, file writes,
//  purchases). The scan produces SUGGESTIONS — the macro turns a suggestion
//  the developer did not declare into a compile-time warning, never into a
//  silent change of the declared capability set.
//
//  SHARED host-side tooling: this module is linked into the @Guarded macro
//  plugin executable and the sentinel-audit tool executable — never into any
//  product or runtime target — so both tools consult ONE heuristics table
//  instead of two that could drift apart.
//
//  HONEST LIMIT, stated once here and repeated in every diagnostic: this is
//  a table of well-known identifiers matched against syntax. It cannot see
//  dynamic dispatch, indirect calls, helper functions defined elsewhere, or
//  any effect hidden behind an abstraction. A quiet build is NOT proof of a
//  correct declaration; runtime `Assurance` remains the backstop.
//

import SwiftSyntax

/// The capability names the scanner and the declared-set parser share.
/// Mirrors `Sentinel.Capability`'s public members by NAME only — the plugin
/// deliberately does not link the runtime library, so the two lists are kept
/// in sync by `GuardedMacroTests.capabilityNamesMatchRuntime`.
public enum CapabilityName: String, CaseIterable, Hashable, Sendable {
    case readsPrivateData
    case consumesUntrustedContent
    case externalSideEffect
    case mutatesLocalState
    case financialTransaction
    case crossUserAccess
    case irreversible

    /// Compound `Capability` members that expand to several legs.
    public static let compounds: [String: Set<CapabilityName>] = [
        "lethalTrifecta": [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect]
    ]
}

/// One heuristic hit: an identifier in the body that suggests a capability.
public struct SideEffectSignal {
    public let capability: CapabilityName
    /// The identifier that triggered the signal, e.g. `"URLSession"`.
    public let evidence: String
    /// The syntax node the diagnostic should point at.
    public let node: Syntax
}

/// Walks a function body collecting `SideEffectSignal`s in source order,
/// deduplicated by (capability, evidence) with the first occurrence kept —
/// the output is deterministic for a given body, as all macro output must be.
public final class SideEffectScanner: SyntaxVisitor {
    /// Bare references to these well-known types/globals suggest a capability
    /// wherever they appear (constructing or touching them at all is the signal).
    private static let typeReferences: [String: [CapabilityName]] = [
        // Networking.
        "URLSession": [.externalSideEffect],
        "NWConnection": [.externalSideEffect],
        "NWListener": [.externalSideEffect],
        "NWBrowser": [.externalSideEffect],
        // Mail / message / share composition.
        "MFMailComposeViewController": [.externalSideEffect],
        "MFMessageComposeViewController": [.externalSideEffect],
        "UIActivityViewController": [.externalSideEffect],
        "CKShare": [.externalSideEffect],
        // Subprocesses (macOS).
        "Process": [.externalSideEffect],
        // Purchases / payments: money moves off-device, so both legs.
        "SKPaymentQueue": [.financialTransaction, .externalSideEffect],
        "PKPaymentRequest": [.financialTransaction, .externalSideEffect],
        "PKPaymentAuthorizationViewController": [.financialTransaction, .externalSideEffect],
        "PKPaymentAuthorizationController": [.financialTransaction, .externalSideEffect],
    ]

    /// Member names that suggest a capability only when CALLED — plain
    /// property reads of these names are too ambiguous to flag.
    private static let memberCalls: [String: [CapabilityName]] = [
        // URLSession task factories.
        "dataTask": [.externalSideEffect],
        "uploadTask": [.externalSideEffect],
        "downloadTask": [.externalSideEffect],
        "webSocketTask": [.externalSideEffect],
        // File-system writes.
        "write": [.mutatesLocalState],
        "createFile": [.mutatesLocalState],
        "createDirectory": [.mutatesLocalState],
        "removeItem": [.mutatesLocalState],
        "moveItem": [.mutatesLocalState],
        "copyItem": [.mutatesLocalState],
        "replaceItemAt": [.mutatesLocalState],
        // StoreKit 2.
        "purchase": [.financialTransaction, .externalSideEffect],
    ]

    private(set) var signals: [SideEffectSignal] = []
    private var seen: Set<String> = []
    private let deduplicated: Bool

    private init(deduplicated: Bool = true) {
        self.deduplicated = deduplicated
        super.init(viewMode: .sourceAccurate)
    }

    /// Scan a function's parameter types, return type, and body, in source
    /// order. Pure and deterministic: same declaration, same signals.
    /// Parameter types matter because dependency injection is the common
    /// shape for testable code — `func _send(via session: URLSession)`
    /// calling `session.data(for:)` never names URLSession in the body, and
    /// `data` is far too common a member name to table without drowning
    /// developers in false warnings. The return type matters for the same
    /// reason the other type positions do: `-> URLSession` over an opaque
    /// body is a signal, and leaving one annotation position unscanned would
    /// be an accidental way to dodge the lint.
    public static func scan(_ function: FunctionDeclSyntax) -> [SideEffectSignal] {
        let scanner = SideEffectScanner()
        scanner.walk(function.signature.parameterClause)
        if let returnClause = function.signature.returnClause {
            scanner.walk(returnClause)
        }
        if let body = function.body {
            scanner.walk(body)
        }
        return scanner.signals
    }

    /// Scan an arbitrary syntax subtree (the audit plugin's entry point —
    /// a guarded call's trailing closure, a `perform()` body). Same tables,
    /// same determinism, same honest limit as ``scan(_:)``.
    ///
    /// `deduplicated: false` reports EVERY occurrence, not just the first
    /// per (capability, evidence). A caller that filters signals by position
    /// afterwards (the audit's nested-gate scoping does) needs the full
    /// list: with dedup, an occurrence inside a region the caller discards
    /// would shadow — and thereby hide — an identical one outside it.
    public static func scan(
        subtree node: Syntax, deduplicated: Bool = true
    ) -> [SideEffectSignal] {
        let scanner = SideEffectScanner(deduplicated: deduplicated)
        scanner.walk(node)
        return scanner.signals
    }

    public override func visit(_ node: DeclReferenceExprSyntax) -> SyntaxVisitorContinueKind {
        // The TYPE table matches in ANY position — including the member-name
        // slot, so qualified spellings like `Foundation.URLSession.shared`
        // still register. Only the call-only member table below needs
        // position discipline; type names are distinctive enough that a
        // member spelled like one deserves the review anyway.
        if let capabilities = Self.typeReferences[node.baseName.text] {
            record(capabilities, evidence: node.baseName.text, node: Syntax(node))
        }
        return .visitChildren
    }

    // Type-position mentions are as strong a signal as expression references:
    // `let session: URLSession = injected`, `as? NWConnection`, `[CKShare]` all
    // mean the body handles the risky type even though no expression names it.
    // Without these two visits, moving the name into an annotation would be an
    // accidental way to dodge the lint.
    public override func visit(_ node: IdentifierTypeSyntax) -> SyntaxVisitorContinueKind {
        if let capabilities = Self.typeReferences[node.name.text] {
            record(capabilities, evidence: node.name.text, node: Syntax(node))
        }
        return .visitChildren
    }

    public override func visit(_ node: MemberTypeSyntax) -> SyntaxVisitorContinueKind {
        if let capabilities = Self.typeReferences[node.name.text] {
            record(capabilities, evidence: node.name.text, node: Syntax(node))
        }
        return .visitChildren
    }

    public override func visit(_ node: FunctionCallExprSyntax) -> SyntaxVisitorContinueKind {
        if let member = node.calledExpression.as(MemberAccessExprSyntax.self),
           let capabilities = Self.memberCalls[member.declName.baseName.text] {
            record(capabilities, evidence: member.declName.baseName.text, node: Syntax(member.declName))
        }
        return .visitChildren
    }

    private func record(_ capabilities: [CapabilityName], evidence: String, node: Syntax) {
        for capability in capabilities {
            if deduplicated {
                let key = "\(capability.rawValue)|\(evidence)"
                guard seen.insert(key).inserted else { continue }
            }
            signals.append(SideEffectSignal(capability: capability, evidence: evidence, node: node))
        }
    }
}

/// Statically resolve the `capabilities:` argument into a set of names, or
/// `nil` when the expression is not a shape the plugin can evaluate (a stored
/// constant, a function call, …). `nil` means "unknown" and the macro then
/// SKIPS all consistency warnings rather than guessing — a wrong warning
/// teaches developers to ignore right ones.
///
/// Recognized shapes: `[.a, .b]`, `[]`, `.lethalTrifecta`, `[Capability.a]`,
/// `Capability.lethalTrifecta`.
public func parseDeclaredCapabilities(_ expr: ExprSyntax) -> Set<CapabilityName>? {
    if let array = expr.as(ArrayExprSyntax.self) {
        var out: Set<CapabilityName> = []
        for element in array.elements {
            guard let names = parseSingleCapability(element.expression) else { return nil }
            out.formUnion(names)
        }
        return out
    }
    return parseSingleCapability(expr)
}

private func parseSingleCapability(_ expr: ExprSyntax) -> Set<CapabilityName>? {
    guard let member = expr.as(MemberAccessExprSyntax.self) else { return nil }
    if let base = member.base {
        // Allow the fully-qualified spelling `Capability.foo` (and only that);
        // any other base means we cannot know what the member resolves to.
        // Honest limit: a developer-defined type ALSO named `Capability`
        // shadows the real one and this parse cannot tell — the worst that
        // buys is a suppressed consistency WARNING (self-sabotage, and the
        // lint's silence is documented as meaningless); the declared
        // expression still splices into the gate call verbatim, so the
        // compiler — not this parse — decides what the gate receives.
        guard let reference = base.as(DeclReferenceExprSyntax.self),
              reference.baseName.text == "Capability" else { return nil }
    }
    let name = member.declName.baseName.text
    if let single = CapabilityName(rawValue: name) { return [single] }
    if let compound = CapabilityName.compounds[name] { return compound }
    return nil
}
