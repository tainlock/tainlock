// SPDX-License-Identifier: Apache-2.0
//
//  GuardedMacro.swift
//  SentinelMacrosPlugin
//
//  The @Guarded peer-macro expansion. From
//
//      @Guarded(capabilities: [.externalSideEffect])
//      func _send(to recipient: Tainted<String>) async throws -> Receipt { … }
//
//  it generates the guarded sibling the rest of the app calls:
//
//      func send(to recipient: Tainted<String>) async throws -> Receipt {
//          try await sentinel.guardAction(
//              intent: "Mailer.send",
//              capabilities: [.externalSideEffect],
//              inputs: [recipient.trust],
//              provenance: ["guarded-macro: Mailer.send"] + recipient.provenance,
//              canonicalization: recipient.canonicalizationSignals,
//              summary: "Mailer.send — to: [\(recipient.trust) value, masked]"
//          ) {
//              try await _send(to: recipient)
//          }
//      }
//
//  Naming rule: a leading underscore is dropped ('_send' → 'send' — handy for
//  App Intents, where '_perform' generates the required 'perform'); any other
//  name is prefixed ('send' → 'guardedSend').
//
//  Security posture (the part that must not drift):
//   - The macro is ERGONOMICS, not an authority. It emits a plain
//     guardAction call; the runtime gate neither knows nor cares that a macro
//     wrote it, and everything works without the macro.
//   - The declared capability set is spliced into the call VERBATIM. The
//     macro never adds, removes, or reorders capabilities — inconsistencies
//     it can see become warnings (SENTM001–003) with fix-its the developer
//     must accept in their own source.
//   - Derivation is monotone-stricter: derived Tainted trusts are always
//     included; an explicit 'inputs:' can only APPEND levels (the gate takes
//     the worst), and an action with nothing to derive gates as .untrusted
//     (fail closed) unless the developer explicitly claims otherwise.
//

import SentinelSyntaxLint
import SwiftDiagnostics
import SwiftParser
import SwiftSyntax
import SwiftSyntaxBuilder
import SwiftSyntaxMacros

public struct GuardedMacro: PeerMacro {
    public static func expansion(
        of node: AttributeSyntax,
        providingPeersOf declaration: some DeclSyntaxProtocol,
        in context: some MacroExpansionContext
    ) throws -> [DeclSyntax] {
        guard let function = declaration.as(FunctionDeclSyntax.self) else {
            context.diagnose(Diagnostic(node: node, message: GuardedDiagnostics.notAFunction))
            return []
        }
        guard function.body != nil else {
            context.diagnose(Diagnostic(node: function, message: GuardedDiagnostics.missingBody))
            return []
        }

        // — Arguments —
        let arguments = node.arguments?.as(LabeledExprListSyntax.self) ?? []
        func argument(_ label: String) -> ExprSyntax? {
            arguments.first { $0.label?.text == label }?.expression
        }

        guard let capabilitiesExpr = argument("capabilities") else {
            context.diagnose(Diagnostic(node: node, message: GuardedDiagnostics.missingCapabilities))
            return []
        }

        var intentLiteral: String? = nil
        if let expr = argument("intent"), !expr.is(NilLiteralExprSyntax.self) {
            guard let literal = expr.as(StringLiteralExprSyntax.self),
                  literal.representedLiteralValue != nil else {
                context.diagnose(Diagnostic(node: expr, message: GuardedDiagnostics.intentNotALiteral))
                return []
            }
            intentLiteral = literal.trimmedDescription
        }

        var explicitInputs = argument("inputs")
        if let expr = explicitInputs, let array = expr.as(ArrayExprSyntax.self),
           array.elements.isEmpty {
            explicitInputs = nil  // an empty literal derives nothing; same as absent
        }

        var explicitSummary = argument("summary")
        if explicitSummary?.is(NilLiteralExprSyntax.self) == true { explicitSummary = nil }

        // — Wrapper name —
        let originalName = String(function.name.text.filter { $0 != "`" })
        guard let wrapperName = deriveWrapperName(from: originalName) else {
            context.diagnose(Diagnostic(
                node: function.name, message: GuardedDiagnostics.unusableName(originalName)))
            return []
        }

        // — Structural limits the macro refuses instead of miscompiling —
        var structuralErrors: [Diagnostic] = []
        // Ownership modifiers on the METHOD are refused like ownership
        // specifiers on parameters: `mutating` would capture `self` inout
        // across the async gate, and a `consuming`/`borrowing` wrapper's body
        // closure cannot faithfully capture `self` under those rules (a
        // consuming wrapper is a verified miscompile: "missing
        // reinitialization of inout parameter 'self' after consume").
        if let ownership = function.modifiers.first(where: {
            switch $0.name.tokenKind {
            case .keyword(.mutating), .keyword(.consuming), .keyword(.borrowing),
                 .keyword(.__consuming):
                return true
            default:
                return false
            }
        }) {
            structuralErrors.append(Diagnostic(
                node: ownership, message: GuardedDiagnostics.mutatingUnsupported))
        }
        // The generated wrapper resolves `sentinel` (the gate), classifies
        // parameter types by the literal name `Tainted`, qualifies the
        // auto-summary through the module name `Swift`, and forwards to the
        // raw function by its own name. A generic parameter with any of
        // those names would shadow that meaning inside the wrapper —
        // `<Tainted>` makes every `Tainted`-typed parameter a plain generic
        // (bogus `.trust` derivation), `<sentinel>` captures the gate lookup,
        // `<Swift>` captures the summary's module qualification, and a
        // generic named like the raw function turns the forwarded call into
        // a type INITIALIZER (with a matching protocol-required init the
        // wrapper compiles clean and silently runs `init` instead of the
        // guarded body). Refused; never let a signature rebind what the
        // wrapper must mean.
        for generic in function.genericParameterClause?.parameters ?? [] {
            let name = generic.name.text.filter { $0 != "`" }
            if name == "sentinel" || name == "Tainted" || name == "Swift"
                || name == originalName {
                structuralErrors.append(Diagnostic(
                    node: generic,
                    message: GuardedDiagnostics.shadowsWrapperReference(
                        kind: "generic parameter", name: name)))
            }
        }

        var parameters: [ParameterModel] = []
        for parameter in function.signature.parameterClause.parameters {
            // `repeat each T` is a pack the wrapper cannot forward by bare
            // name (both the forwarded call and the auto-summary would need
            // `repeat`/`each` spellings), and a PARAMETER attribute is almost
            // always a property wrapper — copied verbatim it would apply the
            // wrapper TWICE (once on the generated wrapper's parameter, once
            // again inside the raw function), silently changing the value the
            // body receives. Both refused, never gambled on.
            if hasUnsupportedSpecifier(parameter.type) || parameter.ellipsis != nil
                || isAutoclosure(parameter.type)
                || parameter.type.is(PackExpansionTypeSyntax.self)
                || !parameter.attributes.isEmpty {
                structuralErrors.append(Diagnostic(
                    node: parameter, message: GuardedDiagnostics.unsupportedParameter))
                continue
            }
            let internalName = (parameter.secondName ?? parameter.firstName).text
            if internalName == "_" {
                structuralErrors.append(Diagnostic(
                    node: parameter, message: GuardedDiagnostics.unsupportedParameter))
                continue
            }
            // The wrapper reaches its gate by resolving `sentinel` in the
            // enclosing scope. A parameter with that (backtick-insensitive)
            // internal name would shadow it inside the wrapper — at best a
            // baffling compile error in generated code, at worst (a parameter
            // of type Sentinel) the action silently gated by a CALLER-supplied
            // gate instead of the one the type declared. Refuse; never rebind
            // the security authority by accident.
            if internalName.filter({ $0 != "`" }) == "sentinel" {
                structuralErrors.append(Diagnostic(
                    node: parameter, message: GuardedDiagnostics.sentinelParameterShadowsGate))
                continue
            }
            // A parameter named like the raw function shadows the forwarded
            // call inside the wrapper (`_send(to: _send)` would "call" the
            // parameter) — refused for the same reason as `sentinel`.
            if internalName.filter({ $0 != "`" }) == originalName {
                structuralErrors.append(Diagnostic(
                    node: parameter,
                    message: GuardedDiagnostics.shadowsWrapperReference(
                        kind: "parameter", name: originalName)))
                continue
            }
            // `Swift` is the module name qualifying the auto-summary's
            // `Swift.String(describing:)` — a parameter with that internal
            // name rebinds it (a compile error in generated code, and a
            // contrived value with a callable `String` member could even
            // spoof the confirmation summary). Refused like `sentinel`.
            if internalName.filter({ $0 != "`" }) == "Swift" {
                structuralErrors.append(Diagnostic(
                    node: parameter,
                    message: GuardedDiagnostics.shadowsWrapperReference(
                        kind: "parameter", name: "Swift")))
                continue
            }
            let externalName = parameter.firstName.text
            let callLabel = externalName == "_" ? nil : externalName
            switch taintedShape(of: parameter.type) {
            case .unsupported:
                structuralErrors.append(Diagnostic(
                    node: parameter.type, message: GuardedDiagnostics.unsupportedTaintedShape))
            case .tainted:
                parameters.append(ParameterModel(
                    callLabel: callLabel, name: internalName, isTainted: true,
                    isFunctionTyped: isFunctionTyped(parameter.type)))
            case .plain:
                parameters.append(ParameterModel(
                    callLabel: callLabel, name: internalName, isTainted: false,
                    isFunctionTyped: isFunctionTyped(parameter.type)))
            }
        }
        guard structuralErrors.isEmpty else {
            structuralErrors.forEach(context.diagnose)
            return []
        }

        // — Audit identity —
        let typeName = enclosingTypeName(context.lexicalContext)
        let qualifiedName = typeName.map { "\($0).\(wrapperName)" } ?? wrapperName

        // — Consistency scan (warnings only; expansion proceeds regardless) —
        diagnoseCapabilityMismatches(
            declared: capabilitiesExpr, function: function, in: context)

        let taintedParameters = parameters.filter(\.isTainted)
        if taintedParameters.isEmpty && explicitInputs == nil {
            context.diagnose(Diagnostic(node: node, message: GuardedDiagnostics.noGateInputs))
        }

        // — Assemble the wrapper —
        let wrapper = buildWrapper(
            function: function,
            wrapperName: wrapperName,
            qualifiedName: qualifiedName,
            capabilitiesText: capabilitiesExpr.trimmedDescription,
            intentText: intentLiteral ?? "\"\(qualifiedName)\"",
            explicitInputsText: explicitInputs?.trimmedDescription,
            explicitSummaryText: explicitSummary?.trimmedDescription,
            parameters: parameters)
        return [wrapper]
    }
}

// MARK: - Pieces

private struct ParameterModel {
    /// The label used when forwarding the call (`nil` = unlabeled).
    let callLabel: String?
    /// The usable internal name.
    let name: String
    /// Whether the written type is exactly `Tainted<...>`.
    let isTainted: Bool
    /// Whether the written type is a bare function type — the auto-summary
    /// must render a placeholder for these (see `isFunctionTyped`).
    let isFunctionTyped: Bool

    /// The label shown in the auto-generated confirmation summary.
    var display: String { callLabel ?? name }
}

/// `_send` → `send`; `send` → `guardedSend`; anything that would not yield a
/// usable identifier → nil. Validation is delegated to the real parser
/// (`isValidSwiftIdentifier`), which also rejects derived names that collide
/// with a reserved word — `_for` would otherwise generate `func for(...)`,
/// unparseable code the developer never wrote.
private func deriveWrapperName(from originalName: String) -> String? {
    let derived: String
    if originalName.hasPrefix("_") {
        derived = String(originalName.dropFirst())
    } else if let first = originalName.first {
        derived = "guarded" + first.uppercased() + originalName.dropFirst()
    } else {
        return nil
    }
    return derived.isValidSwiftIdentifier(for: .variableName) ? derived : nil
}

private enum TaintedShape { case plain, tainted, unsupported }

/// Exactly the BARE spelling `Tainted<...>` is derivable — no qualified
/// spelling is. `Sentinel.Tainted` cannot even compile in user code (the
/// `Sentinel` TYPE shadows the `Sentinel` module, so the member lookup hits
/// the gate struct), which means every qualified `AnyBase.Tainted` that
/// DOES compile is some other module's type merely named Tainted — an
/// IMPOSTER that would classify as derivable and report whatever `.trust`
/// it likes (fail-OPEN, verified in review). Qualified spellings fall
/// through to the token scan and are refused (fail closed). Any other
/// mention of Tainted in the type — `Tainted<String>?`, `[Tainted<…>]`, a
/// closure over Tainted — would be silently treated as a plain parameter,
/// which prints and gates it as if trusted; refused too.
private func taintedShape(of type: TypeSyntax) -> TaintedShape {
    var base = type
    if let attributed = base.as(AttributedTypeSyntax.self) { base = attributed.baseType }
    if let identifier = base.as(IdentifierTypeSyntax.self), identifier.name.text == "Tainted" {
        return .tainted
    }
    for token in type.tokens(viewMode: .sourceAccurate) where token.text == "Tainted" {
        return .unsupported
    }
    return .plain
}

/// A parameter whose written type is a bare function type (attributes and
/// parentheses stripped: `() -> Void`, `@escaping (Int) -> Bool`,
/// `(() -> Void)`). The auto-summary cannot render these through
/// `String(describing:)` — passing a NON-escaping closure to that generic
/// parameter is a compile error in the generated code — so the summary shows
/// a fixed `(function)` placeholder instead. No information is lost: at
/// runtime `String(describing:)` on any closure prints only `(Function)`.
/// Optional closures (`(() -> Void)?`) are implicitly escaping, describe
/// fine, and stay on the ordinary path.
private func isFunctionTyped(_ type: TypeSyntax) -> Bool {
    var base = type
    while true {
        if let attributed = base.as(AttributedTypeSyntax.self) {
            base = attributed.baseType
        } else if let tuple = base.as(TupleTypeSyntax.self),
                  tuple.elements.count == 1,
                  let only = tuple.elements.first,
                  only.firstName == nil, only.ellipsis == nil {
            base = only.type
        } else {
            break
        }
    }
    return base.is(FunctionTypeSyntax.self)
}

/// `inout` would mutate caller state through the wrapper. The ownership
/// specifiers (`consuming`/`borrowing`, legacy `__owned`/`__shared`) are
/// refused too: whether the generated wrapper's body closure may capture such
/// a parameter is Swift-version-sensitive, and the macro's contract is to
/// refuse what it cannot forward faithfully, never to gamble on compiling.
private func hasUnsupportedSpecifier(_ type: TypeSyntax) -> Bool {
    guard let attributed = type.as(AttributedTypeSyntax.self) else { return false }
    return attributed.specifiers.contains {
        switch $0.as(SimpleTypeSpecifierSyntax.self)?.specifier.tokenKind {
        case .keyword(.inout), .keyword(.consuming), .keyword(.borrowing),
             .keyword(.__owned), .keyword(.__shared):
            return true
        default:
            return false
        }
    }
}

/// An `@autoclosure` parameter cannot be forwarded by bare name — Swift
/// requires calling it (`message()`), which would change evaluation semantics
/// (evaluate once in the wrapper vs. at each use site in the body) — and it
/// would render as a closure, not a value, in the auto-summary. Refused
/// rather than miscompiled.
private func isAutoclosure(_ type: TypeSyntax) -> Bool {
    guard let attributed = type.as(AttributedTypeSyntax.self) else { return false }
    return attributed.attributes.contains {
        $0.as(AttributeSyntax.self)?.attributeName.as(IdentifierTypeSyntax.self)?
            .name.text == "autoclosure"
    }
}

/// The full dotted path of enclosing nominal types (extended types included),
/// for the default audit name — `Outer.Inner.send`, not just `Inner.send`,
/// so two same-named types nested in different outers stay distinguishable in
/// the audit stream. `context.lexicalContext` lists scopes innermost-first;
/// non-type scopes (a local function, an `#if` block) contribute nothing.
private func enclosingTypeName(_ lexicalContext: [Syntax]) -> String? {
    var names: [String] = []
    for scope in lexicalContext {
        if let decl = scope.as(StructDeclSyntax.self) { names.append(decl.name.text) }
        else if let decl = scope.as(ClassDeclSyntax.self) { names.append(decl.name.text) }
        else if let decl = scope.as(EnumDeclSyntax.self) { names.append(decl.name.text) }
        else if let decl = scope.as(ActorDeclSyntax.self) { names.append(decl.name.text) }
        else if let decl = scope.as(ExtensionDeclSyntax.self) {
            // NOT trimmedDescription: that keeps INNER trivia, and this name
            // is spliced into generated STRING LITERALS (intent:/provenance:/
            // summary:). A comment inside the extended type — legal Swift,
            // `extension Foo/* \(oops) */.Bar` — would ride in, where `\(`
            // becomes LIVE interpolation in the audit intent, and a newline
            // (multiline generic argument list) breaks the literal outright.
            // Token text only: comments and newlines cannot survive it.
            names.append(decl.extendedType.tokens(viewMode: .sourceAccurate)
                .map(\.text).joined())
        }
    }
    return names.isEmpty ? nil : names.reversed().joined(separator: ".")
}

/// Compare scanner suggestions against the statically-resolved declared set
/// and emit one warning per missing capability (fix-it offered when the
/// declaration is an array literal the developer can accept an edit to).
/// When two warnings target the same array (a purchase with neither leg
/// declared), each fix-it independently adds its own capability to the
/// ORIGINAL array — applying one and rebuilding regenerates the other
/// against the updated source, so sequential application converges.
private func diagnoseCapabilityMismatches(
    declared capabilitiesExpr: ExprSyntax,
    function: FunctionDeclSyntax,
    in context: some MacroExpansionContext
) {
    // Unknown shape (a stored constant, a computed expression): the macro
    // cannot judge, so it stays silent rather than guessing wrong.
    guard let declared = parseDeclaredCapabilities(capabilitiesExpr) else { return }
    let signals = SideEffectScanner.scan(function)
    let checks: [(CapabilityName, String)] = [
        (.externalSideEffect, "SENTM001"),
        (.mutatesLocalState, "SENTM002"),
        (.financialTransaction, "SENTM003"),
    ]
    for (capability, code) in checks where !declared.contains(capability) {
        let hits = signals.filter { $0.capability == capability }
        guard let first = hits.first else { continue }
        var fixIts: [FixIt] = []
        if let array = capabilitiesExpr.as(ArrayExprSyntax.self) {
            fixIts.append(FixIt(
                message: GuardedDiagnostics.addCapabilityFixIt(code: code, capability: capability),
                changes: [.replace(
                    oldNode: Syntax(array),
                    newNode: Syntax(appending(capability, to: array)))]))
        }
        context.diagnose(Diagnostic(
            node: first.node,
            message: GuardedDiagnostics.undeclaredCapability(
                code: code, capability: capability, evidence: hits.map(\.evidence)),
            fixIts: fixIts))
    }
}

/// `[.a, .b]` → `[.a, .b, .capability]` for the fix-it. Only ever ADDS.
private func appending(_ capability: CapabilityName, to array: ArrayExprSyntax) -> ArrayExprSyntax {
    var elements = Array(array.elements)
    if !elements.isEmpty {
        let lastIndex = elements.count - 1
        if elements[lastIndex].trailingComma == nil {
            elements[lastIndex] = elements[lastIndex]
                .with(\.trailingComma, .commaToken(trailingTrivia: .space))
        }
    }
    elements.append(ArrayElementSyntax(expression: ExprSyntax(".\(raw: capability.rawValue)")))
    return array.with(\.elements, ArrayElementListSyntax(elements))
}

/// Render the peer function. All inputs are validated/derived by the caller;
/// this is pure text assembly, kept in one place so the generated shape is
/// obvious at a glance.
private func buildWrapper(
    function: FunctionDeclSyntax,
    wrapperName: String,
    qualifiedName: String,
    capabilitiesText: String,
    intentText: String,
    explicitInputsText: String?,
    explicitSummaryText: String?,
    parameters: [ParameterModel]
) -> DeclSyntax {
    // Attributes: a safelist, because blindly copying could re-trigger other
    // attached macros on the wrapper. Anything else is dropped (documented).
    let attributeLines = function.attributes.compactMap { element -> String? in
        guard case .attribute(let attribute) = element else { return nil }
        let name = attribute.attributeName.trimmedDescription
        // The canonical qualified spellings of the safelisted names count
        // too — dropping `@_Concurrency.MainActor` would strip the wrapper's
        // isolation (a loud miscompile, but a needless one). Anything else —
        // custom global actors included — stays dropped: syntax cannot tell
        // a global actor from an attached macro, and copying an unknown
        // attribute could re-trigger a macro on the wrapper.
        guard ["available", "MainActor", "discardableResult",
               "_Concurrency.MainActor", "Swift.MainActor"].contains(name) else { return nil }
        return attribute.trimmedDescription
    }
    // Modifiers: verbatim, minus `override` (the wrapper's name overrides
    // nothing) and minus `private`/`fileprivate` — the documented pattern is
    // "hide the raw function, call the guarded name", and a wrapper that
    // inherits `private` from the raw function it wraps would be unreachable
    // from the very code that is supposed to call it. The wrapper then gets
    // the default (internal) access; `public`/`package`/`open` still copy.
    // `mutating` was already rejected as a structural error.
    let modifiers = function.modifiers.compactMap { modifier -> String? in
        switch modifier.name.tokenKind {
        case .keyword(.override), .keyword(.private), .keyword(.fileprivate):
            return nil
        default:
            return modifier.trimmedDescription
        }
    }

    let genericText = function.genericParameterClause?.trimmedDescription ?? ""
    let parametersText = function.signature.parameterClause.trimmedDescription
    let returnText = function.signature.returnClause.map { " \($0.trimmedDescription)" } ?? ""
    let whereText = function.genericWhereClause.map { " \($0.trimmedDescription)" } ?? ""

    // The inner call replays the original's exact effects — `try`/`await`
    // only where the original declares them, so the generated code compiles
    // without "no calls to throwing functions" warnings.
    let isAsync = function.signature.effectSpecifiers?.asyncSpecifier != nil
    let isThrowing = function.signature.effectSpecifiers?.throwsClause != nil
    let callPrefix = (isThrowing ? "try " : "") + (isAsync ? "await " : "")
    let forwardedArguments = parameters
        .map { p in p.callLabel.map { "\($0): \(p.name)" } ?? p.name }
        .joined(separator: ", ")
    let originalCall = "\(callPrefix)\(function.name.text)(\(forwardedArguments))"

    // inputs: — derived Tainted trusts always ride along; an explicit list
    // can only append (the gate takes the worst level, so appending is
    // monotone-stricter and a declared level can never mask a derived one).
    let tainted = parameters.filter(\.isTainted)
    let derivedInputs = tainted.map { "\($0.name).trust" }
    let inputsText: String
    switch (derivedInputs.isEmpty, explicitInputsText) {
    case (true, nil):
        inputsText = "[]"
    case (true, .some(let explicit)):
        inputsText = explicit
    case (false, nil):
        inputsText = "[\(derivedInputs.joined(separator: ", "))]"
    case (false, .some(let explicit)):
        inputsText = "[\(derivedInputs.joined(separator: ", "))] + (\(explicit))"
    }

    var provenanceText = "[\"guarded-macro: \(qualifiedName)\"]"
    for parameter in tainted { provenanceText += " + \(parameter.name).provenance" }

    var canonicalizationText: String?
    if let first = tainted.first {
        var text = "\(first.name).canonicalizationSignals"
        for parameter in tainted.dropFirst() {
            text += ".union(\(parameter.name).canonicalizationSignals)"
        }
        canonicalizationText = text
    }

    // summary: — Tainted values are MASKED (only their trust level shows), so
    // model-readable text can never ride into the confirmation sheet through
    // the auto-summary. Pass `summary:` to show resolved, declassified values.
    let summaryText: String
    if let explicitSummaryText {
        summaryText = explicitSummaryText
    } else if parameters.isEmpty {
        summaryText = "\"\(qualifiedName)\""
    } else {
        let parts = parameters.map { p in
            if p.isTainted {
                return "\(p.display): [\\(\(p.name).trust) value, masked]"
            }
            if p.isFunctionTyped {
                // `String(describing:)` cannot take a non-escaping closure
                // (compile error in generated code) and prints only
                // "(Function)" for escaping ones — a placeholder is both the
                // working and the honest rendering.
                return "\(p.display): (function)"
            }
            // Fully qualified so a parameter named `String` cannot shadow
            // the type out from under the generated summary.
            return "\(p.display): \\(Swift.String(describing: \(p.name)))"
        }
        summaryText = "\"\(qualifiedName) — \(parts.joined(separator: ", "))\""
    }

    var gateArguments = [
        "intent: \(intentText)",
        "capabilities: \(capabilitiesText)",
        "inputs: \(inputsText)",
        "provenance: \(provenanceText)",
    ]
    if let canonicalizationText {
        gateArguments.append("canonicalization: \(canonicalizationText)")
    }
    gateArguments.append("summary: \(summaryText)")

    let attributesText = attributeLines.map { "\($0)\n" }.joined()
    let modifiersText = modifiers.isEmpty ? "" : modifiers.joined(separator: " ") + " "
    let source = """
        \(attributesText)\(modifiersText)func \(wrapperName)\(genericText)\(parametersText) async throws\(returnText)\(whereText) {
            try await sentinel.guardAction(
                \(gateArguments.joined(separator: ",\n        "))
            ) {
                \(originalCall)
            }
        }
        """
    return DeclSyntax("\(raw: source)")
}
