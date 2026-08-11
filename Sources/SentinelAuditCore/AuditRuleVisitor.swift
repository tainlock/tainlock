// SPDX-License-Identifier: Apache-2.0
//
//  AuditRuleVisitor.swift
//  SentinelAuditCore
//
//  One deterministic pass over a parsed source file, producing SENTA
//  findings. Every rule here is the STATIC cousin of a runtime Assurance
//  check, reusing the SentinelSyntaxLint tables the @Guarded macro lints
//  with — one heuristics table, two consumers, no drift.
//
//  Design rules, inherited from the macro lint:
//    - NEVER GUESS: a capabilities expression the parser cannot statically
//      resolve suppresses the capability rules for that call site rather
//      than firing on a guess — a wrong warning teaches developers to
//      ignore right ones.
//    - Findings are hints ("appears to…, verify"), never verdicts.
//    - Identifier matching is byte-exact, like the compiler's own symbol
//      resolution. A confusable-obfuscated identifier is a DIFFERENT symbol
//      to the compiler too, so folding here would hint about code that
//      cannot even resolve; obfuscated self-sabotage is out of scope and
//      documented as such.
//

import Foundation
import SentinelSyntaxLint
import SwiftSyntax

/// Collects SENTA findings over one file. Not reusable across files.
final class AuditRuleVisitor: SyntaxVisitor {
    private let path: String
    private let converter: SourceLocationConverter
    private(set) var findings: [AuditFinding] = []

    /// Member-call names that usually persist data. Deliberately generic
    /// names (`set`, `write`) are tolerable ONLY because SENTA004 also
    /// requires `unsafeValue` in the same call's arguments — the conjunction
    /// is the signal, not the name.
    private static let persistenceSinks: Set<String> = [
        "set", "setValue", "setObject",
        "write", "createFile",
    ]

    /// AppIntents protocol names whose conformances mark a type as an
    /// intent for SENTA005. Exact names, not a suffix match: `*Intent` alone
    /// would also match unrelated app types and produce wrong hints.
    private static let intentProtocolNames: Set<String> = [
        "AppIntent", "AudioPlaybackIntent", "AudioRecordingIntent",
        "AudioStartingIntent", "CameraCaptureIntent", "DeleteIntent",
        "ForegroundContinuableIntent", "LiveActivityIntent", "OpenIntent",
        "PredictableIntent", "ProgressReportingIntent", "SetValueIntent",
        "ShowInAppSearchResultsIntent", "SystemIntent",
        "URLRepresentableIntent", "WidgetConfigurationIntent",
    ]

    init(path: String, converter: SourceLocationConverter) {
        self.path = path
        self.converter = converter
        super.init(viewMode: .sourceAccurate)
    }

    // MARK: - Call-shaped rules (SENTA001/002/003/004)

    override func visit(_ node: FunctionCallExprSyntax) -> SyntaxVisitorContinueKind {
        if let calleeName = Self.calleeBaseName(of: node) {
            switch calleeName {
            case "guardAction":
                checkGuardSite(node)
            case "declassify" where Self.isSentinelDeclassifySpelling(node):
                checkDeclassify(node)
            default:
                if Self.persistenceSinks.contains(calleeName) {
                    checkPersistenceSink(node, sink: calleeName)
                }
            }
        }
        return .visitChildren
    }

    /// SENTA001 + SENTA003: one guarded call site.
    private func checkGuardSite(_ call: FunctionCallExprSyntax) {
        // Resolve the declared capability set; nil means "cannot know" and
        // suppresses BOTH capability rules for this site (never guess).
        guard let capabilitiesExpr = Self.argument(labeled: "capabilities", in: call),
              let declared = parseDeclaredCapabilities(capabilitiesExpr)
        else { return }

        // SENTA003: the trifecta with no budget: argument on the same call.
        // A literal `budget: nil` is spelled-out absence, not a budget.
        let trifecta: Set<CapabilityName> =
            [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect]
        let budgetArgument = Self.argument(labeled: "budget", in: call)
        let hasBudget = budgetArgument != nil
            && budgetArgument?.is(NilLiteralExprSyntax.self) != true
        if trifecta.isSubset(of: declared), !hasBudget {
            record(.trifectaWithoutBudget, at: call,
                message: "Guarded action declares the lethal trifecta but "
                    + "passes no 'budget:' check — a compromised session has "
                    + "no step, spend, or loop cap at this site (runtime "
                    + "cousin: SENT006). Attach a BudgetCheck, or verify the "
                    + "session is bounded elsewhere.")
        }

        // SENTA001: apparent side effects in the guarded body that the
        // declaration does not cover. Signals inside a NESTED guardAction
        // call are that gate's concern, not this one's — filter them out so
        // correctly-nested code does not drown in outer-site hints.
        guard let body = Self.performBody(of: call) else { return }
        let nestedRanges = NestedGuardCallCollector.ranges(in: body, excluding: call)
        // EVERY occurrence, not first-per-name: with dedup, a mention inside
        // a nested gate (about to be filtered out) would shadow — and hide —
        // an identical undeclared one in the outer body.
        // Membership via binary search: the ranges are disjoint and
        // ascending by construction, and the linear `contains(where:)` scan
        // this replaces was O(signals × ranges) — a hostile file with tens
        // of thousands of sibling nested gates inside the 4 MiB bound turned
        // the audit into the very stall the bound exists to prevent (found
        // by adversarial review; the scale test pins the behavior).
        let signals = SideEffectScanner
            .scan(subtree: Syntax(body), deduplicated: false)
            .filter { signal in
                !Self.sortedDisjointRanges(nestedRanges, contain: signal.node.position)
            }
        var evidenceByCapability: [CapabilityName: (nodes: [Syntax], names: [String])] = [:]
        for signal in signals where !declared.contains(signal.capability) {
            var entry = evidenceByCapability[signal.capability] ?? ([], [])
            if !entry.names.contains(signal.evidence) {
                entry.nodes.append(signal.node)
                entry.names.append(signal.evidence)
            }
            evidenceByCapability[signal.capability] = entry
        }
        for (capability, evidence) in evidenceByCapability.sorted(by: { $0.key.rawValue < $1.key.rawValue }) {
            let listed = evidence.names.map(Self.boundedEvidence).joined(separator: ", ")
            let anchor: Syntax = evidence.nodes.first ?? Syntax(call)
            record(.undeclaredCapability, at: anchor, evidence: listed,
                message: "Guarded body appears to touch \(listed) but the "
                    + "declared capabilities do not include "
                    + ".\(capability.rawValue) — an under-declared capability "
                    + "leaves the gate confidently blind (runtime cousin: "
                    + "SENT001). Verify the declaration; if the reference is "
                    + "benign, this hint is wrong and can be ignored.")
        }
    }

    /// SENTA002: `declassify(...)` whose transform returns its input
    /// unchanged. Keys on the exact closure shape (`{ $0 }`, `{ v in v }`,
    /// with or without `return`), so a hit is definitionally an identity
    /// transform — but a transform defined elsewhere and passed by name is
    /// invisible here, which is why this stays a hint with a runtime cousin.
    private func checkDeclassify(_ call: FunctionCallExprSyntax) {
        let transform = Self.argument(labeled: "via", in: call)
            .flatMap { $0.as(ClosureExprSyntax.self) }
            ?? call.trailingClosure
        guard let closure = transform, Self.isIdentityClosure(closure) else { return }
        record(.identityDeclassify, at: closure,
            message: "declassify(…) transform returns its input unchanged — "
                + "an identity transform launders taint without neutralising "
                + "anything (runtime cousin: SENT004). Declassify through a "
                + "strict parse or validation that genuinely reduces the "
                + "value, or keep the taint.")
    }

    /// SENTA004: a persistence-sink call that reads `unsafeValue` anywhere
    /// in the call expression — the receiver counts too, so both
    /// `defaults.set(t.unsafeValue, forKey:)` and
    /// `t.unsafeValue.write(to: url)` register.
    private func checkPersistenceSink(_ call: FunctionCallExprSyntax, sink: String) {
        guard IdentifierPresence.contains("unsafeValue", in: Syntax(call)) else { return }
        // The sanctioned envelope in the same call means the value travels
        // with its label; skip rather than hint against correct code.
        guard !IdentifierPresence.contains("PersistedTaint", in: Syntax(call)) else { return }
        record(.rawTaintedPersistence, at: call, evidence: sink,
            message: "A Tainted value's unsafeValue appears to flow into "
                + "'\(sink)' — raw persistence drops the trust label at the "
                + "session boundary, so untrusted content can return as "
                + "first-party next session (runtime cousin: SENT009). Store "
                + "through PersistedTaint, or re-taint .untrusted on load; "
                + "if this sink is not persistence, the hint is wrong.")
    }

    // MARK: - SENTA006/SENTA007: destructive intents and the locked device

    /// What a type (or same-file extension) declaration says about
    /// `authenticationPolicy`. `unresolvable` means "declared, but the value
    /// is not a statically readable case reference" — never guess, so the
    /// locked-device rules stay silent for it.
    enum AuthenticationPolicyDeclaration {
        case alwaysAllowed
        case requiresAuthentication
        case requiresLocalDeviceAuthentication
        case unresolvable
    }

    private struct IntentTypeCandidate {
        let name: String
        let anchor: TokenSyntax
        let declaredCapabilities: Set<CapabilityName>
        let policy: AuthenticationPolicyDeclaration?
    }

    /// Capabilities that make an intent "destructive" for the locked-device
    /// rules: the standalone high-stakes flags, or the full lethal trifecta.
    /// Mirrors the set `ConsentTier` treats as baseline-high; the mirroring
    /// is by review, not by a compiler edge — this target deliberately does
    /// not link the runtime, so a divergence would be a doc bug to fix, not
    /// a build break.
    private static let destructiveStandalone: Set<CapabilityName> =
        [.irreversible, .financialTransaction, .crossUserAccess]
    private static let lethalTrifecta: Set<CapabilityName> =
        [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect]

    private var intentTypeCandidates: [IntentTypeCandidate] = []
    private var extensionPolicyDeclarations: [String: AuthenticationPolicyDeclaration] = [:]

    override func visit(_ node: StructDeclSyntax) -> SyntaxVisitorContinueKind {
        collectIntentCandidate(
            name: node.name, inheritance: node.inheritanceClause,
            members: node.memberBlock)
        return .visitChildren
    }

    override func visit(_ node: ClassDeclSyntax) -> SyntaxVisitorContinueKind {
        collectIntentCandidate(
            name: node.name, inheritance: node.inheritanceClause,
            members: node.memberBlock)
        return .visitChildren
    }

    override func visit(_ node: ActorDeclSyntax) -> SyntaxVisitorContinueKind {
        collectIntentCandidate(
            name: node.name, inheritance: node.inheritanceClause,
            members: node.memberBlock)
        return .visitChildren
    }

    /// Same-file extensions supply a candidate's `authenticationPolicy` when
    /// the type declaration has none: a local-auth (or unresolvable)
    /// declaration SUPPRESSES the hint, and `.alwaysAllowed` /
    /// `.requiresAuthentication` select which hint fires — an extension can
    /// reroute or silence a warning, but never introduce one on a type that
    /// would otherwise be silent (a destructive candidate with no policy
    /// anywhere already warns). An extension never CREATES a candidate — a
    /// type whose intent conformance and capabilities are split across
    /// extensions is a partial view this scan refuses to hint about (the
    /// perform()-in-extension blind spot, pinned in the fixture and named in
    /// ASSUMPTIONS.md A20).
    override func visit(_ node: ExtensionDeclSyntax) -> SyntaxVisitorContinueKind {
        if let policy = Self.authenticationPolicyDeclaration(in: node.memberBlock) {
            // Match on the last path component, so `extension App.PayIntent`
            // still suppresses a candidate named `PayIntent` — the
            // conservative direction.
            let extended = node.extendedType.trimmedDescription
            let name = extended.split(separator: ".").last.map(String.init) ?? extended
            if extensionPolicyDeclarations[name] == nil {
                extensionPolicyDeclarations[name] = policy
            }
        }
        return .visitChildren
    }

    private func collectIntentCandidate(
        name: TokenSyntax,
        inheritance: InheritanceClauseSyntax?,
        members: MemberBlockSyntax
    ) {
        guard let inheritance,
              inheritance.inheritedTypes.contains(where: { inherited in
                  guard let identifier = inherited.type.as(IdentifierTypeSyntax.self)
                  else { return false }
                  return Self.intentProtocolNames.contains(identifier.name.text)
              })
        else { return }
        intentTypeCandidates.append(IntentTypeCandidate(
            name: name.text,
            anchor: name,
            declaredCapabilities: TypeScopedCapabilityCollector.declaredCapabilities(in: members),
            policy: Self.authenticationPolicyDeclaration(in: members)))
    }

    /// Emit the SENTA006/SENTA007 findings. Called once, after the walk —
    /// the rules need the whole file (a same-file extension can carry the
    /// suppressing declaration), so they cannot fire node-by-node.
    func finalizeTypeScopedFindings() {
        for candidate in intentTypeCandidates {
            guard let evidence = Self.destructiveEvidence(in: candidate.declaredCapabilities)
            else { continue }
            let listed = evidence.map(Self.boundedEvidence).joined(separator: ", ")
            let typeName = Self.boundedEvidence(candidate.name)
            switch candidate.policy ?? extensionPolicyDeclarations[candidate.name] {
            case nil:
                record(.lockedDeviceInvocation, at: candidate.anchor, evidence: listed,
                    message: "Intent '\(typeName)' declares destructive "
                        + "capabilities (\(listed)) and no authenticationPolicy "
                        + "— the platform default is .alwaysAllowed, which "
                        + "permits locked-device invocation (Siri on a locked "
                        + "device; PLATFORM_ASSUMPTIONS.md §14). Declare "
                        + ".requiresLocalDeviceAuthentication if this must not "
                        + "run locked, or verify locked-device invocation is "
                        + "intended. A policy declared in another file is "
                        + "invisible here, and this scan cannot see code paths "
                        + "— runtime SENT016 is the twin that can see the "
                        + "profile but not unexecuted declarations.")
            case .alwaysAllowed:
                record(.lockedDeviceInvocation, at: candidate.anchor, evidence: listed,
                    message: "Intent '\(typeName)' declares destructive "
                        + "capabilities (\(listed)) with an explicit "
                        + ".alwaysAllowed authenticationPolicy — it appears to "
                        + "permit locked-device invocation. Verify that is "
                        + "intended, or declare "
                        + ".requiresLocalDeviceAuthentication (runtime cousin: "
                        + "SENT016).")
            case .requiresAuthentication:
                record(.crossDeviceAuthentication, at: candidate.anchor, evidence: listed,
                    message: "Intent '\(typeName)' declares destructive "
                        + "capabilities (\(listed)) with .requiresAuthentication "
                        + "— in a cross-device invocation ANY unlocked device "
                        + "satisfies it (an unlocked Watch can run it on a "
                        + "locked iPhone; PLATFORM_ASSUMPTIONS.md §14). If the "
                        + "action must not run without unlocking THIS device, "
                        + "declare .requiresLocalDeviceAuthentication — verify.")
            case .requiresLocalDeviceAuthentication, .unresolvable:
                // Sanctioned, or not statically readable — never guess.
                continue
            }
        }
    }

    /// The destructive-capability evidence for the locked-device rules, or
    /// nil when the declared set is not destructive: the standalone
    /// high-stakes flags win outright; failing those, the full trifecta.
    static func destructiveEvidence(in capabilities: Set<CapabilityName>) -> [String]? {
        let standalone = capabilities.intersection(destructiveStandalone)
        if !standalone.isEmpty { return standalone.map(\.rawValue).sorted() }
        if lethalTrifecta.isSubset(of: capabilities) { return ["lethalTrifecta"] }
        return nil
    }

    /// The `authenticationPolicy` a member block declares, or nil when it
    /// declares none. A declaration whose value is anything but a bare (or
    /// `IntentAuthenticationPolicy`-qualified) case reference resolves to
    /// `.unresolvable` — present, unreadable, silent.
    static func authenticationPolicyDeclaration(
        in members: MemberBlockSyntax
    ) -> AuthenticationPolicyDeclaration? {
        for member in members.members {
            guard let variable = member.decl.as(VariableDeclSyntax.self),
                  // `class var` satisfies a protocol's `static var`
                  // requirement in a class — treating it as absent would
                  // emit a false "no authenticationPolicy" hint on a class
                  // that declared one.
                  variable.modifiers.contains(where: {
                      $0.name.tokenKind == .keyword(.static)
                          || $0.name.tokenKind == .keyword(.class)
                  }),
                  variable.bindings.count == 1,
                  let binding = variable.bindings.first,
                  binding.pattern.as(IdentifierPatternSyntax.self)?
                      .identifier.text == "authenticationPolicy"
            else { continue }
            guard let value = Self.declaredValue(of: binding) else { return .unresolvable }
            return Self.resolvedPolicyCase(value) ?? .unresolvable
        }
        return nil
    }

    /// The single expression a stored (`= .x`) or get-only (`{ .x }`,
    /// `{ return .x }`, `{ get { .x } }`) binding yields, or nil for any
    /// other shape.
    private static func declaredValue(of binding: PatternBindingSyntax) -> ExprSyntax? {
        if let initializer = binding.initializer { return initializer.value }
        guard let accessorBlock = binding.accessorBlock else { return nil }
        switch accessorBlock.accessors {
        case .getter(let items):
            return soleExpression(of: items)
        case .accessors(let list):
            let getter = list.first {
                $0.accessorSpecifier.tokenKind == .keyword(.get)
            }
            guard let body = getter?.body else { return nil }
            return soleExpression(of: body.statements)
        }
    }

    private static func soleExpression(of items: CodeBlockItemListSyntax) -> ExprSyntax? {
        guard items.count == 1, let item = items.first else { return nil }
        switch item.item {
        case .expr(let expression): return expression
        case .stmt(let statement): return statement.as(ReturnStmtSyntax.self)?.expression
        case .decl: return nil
        }
    }

    private static func resolvedPolicyCase(
        _ expression: ExprSyntax
    ) -> AuthenticationPolicyDeclaration? {
        guard let member = expression.as(MemberAccessExprSyntax.self) else { return nil }
        if let base = member.base {
            guard base.as(DeclReferenceExprSyntax.self)?
                .baseName.text == "IntentAuthenticationPolicy" else { return nil }
        }
        switch member.declName.baseName.text {
        case "alwaysAllowed": return .alwaysAllowed
        case "requiresAuthentication": return .requiresAuthentication
        case "requiresLocalDeviceAuthentication": return .requiresLocalDeviceAuthentication
        default: return nil
        }
    }

    // MARK: - SENTA005: unguarded AppIntent.perform()

    override func visit(_ node: FunctionDeclSyntax) -> SyntaxVisitorContinueKind {
        guard node.name.text == "perform",
              let body = node.body,
              Self.isInsideIntentType(node)
        else { return .visitChildren }
        // Any gate reference in the body silences the rule: the audit cannot
        // tell which effects run inside the gate, and a hint against a body
        // that DOES gate would be exactly the wrong-warning noise this tool
        // refuses. Indirection (gating in a helper) also silences nothing
        // here — it silences the scan entirely, and the docs say so.
        guard !IdentifierPresence.contains("guardAction", in: Syntax(body)),
              !Self.hasGuardedAttribute(node)
        else { return .visitChildren }
        let signals = SideEffectScanner.scan(subtree: Syntax(body))
        guard !signals.isEmpty else { return .visitChildren }
        let listed = Set(signals.map(\.evidence)).sorted()
            .map(Self.boundedEvidence).joined(separator: ", ")
        record(.unguardedIntentPerform, at: node.name, evidence: listed,
            message: "perform() of an intent type appears to use \(listed) "
                + "with no guardAction or @Guarded in its body — the side "
                + "effect would run ungated (runtime cousins: "
                + "SENT001/SENT002). If gating happens inside a helper, this "
                + "scan cannot see it — verify.")
        return .visitChildren
    }

    // MARK: - Helpers

    private func record(
        _ rule: AuditRule, at node: some SyntaxProtocol,
        evidence: String = "", message: String
    ) {
        let location = converter.location(for: node.positionAfterSkippingLeadingTrivia)
        findings.append(AuditFinding(
            code: rule.rawValue, severity: rule.defaultSeverity,
            message: message, file: path,
            line: location.line, column: location.column,
            evidence: evidence))
    }

    /// Sentinel's `declassify` is a FREE function, so the spellings that can
    /// reach it are the bare call and the module-qualified
    /// `Sentinel.declassify(...)`. A member call on any other base
    /// (`cache.declassify(...)`) is somebody else's API — flagging its
    /// closures would be exactly the wrong-hint noise this tool refuses.
    static func isSentinelDeclassifySpelling(_ call: FunctionCallExprSyntax) -> Bool {
        if call.calledExpression.is(DeclReferenceExprSyntax.self) { return true }
        if let member = call.calledExpression.as(MemberAccessExprSyntax.self) {
            return member.base?.as(DeclReferenceExprSyntax.self)?
                .baseName.text == "Sentinel"
        }
        return false
    }

    /// The callee's base name: `guardAction(...)` and
    /// `sentinel.guardAction(...)` both resolve to `"guardAction"`.
    static func calleeBaseName(of call: FunctionCallExprSyntax) -> String? {
        if let member = call.calledExpression.as(MemberAccessExprSyntax.self) {
            return member.declName.baseName.text
        }
        if let reference = call.calledExpression.as(DeclReferenceExprSyntax.self) {
            return reference.baseName.text
        }
        return nil
    }

    static func argument(labeled label: String, in call: FunctionCallExprSyntax) -> ExprSyntax? {
        call.arguments.first { $0.label?.text == label }?.expression
    }

    /// The guarded body: the `perform:` labeled closure, or the trailing
    /// closure (the two spellings `guardAction`'s signature admits).
    static func performBody(of call: FunctionCallExprSyntax) -> ClosureExprSyntax? {
        if let labeled = argument(labeled: "perform", in: call)?.as(ClosureExprSyntax.self) {
            return labeled
        }
        return call.trailingClosure
    }

    /// True for a closure whose whole body is its own parameter, with or
    /// without an explicit `return`: `{ $0 }`, `{ v in v }`,
    /// `{ v in return v }`, `{ return $0 }`.
    static func isIdentityClosure(_ closure: ClosureExprSyntax) -> Bool {
        guard closure.statements.count == 1,
              let statement = closure.statements.first else { return false }

        let returned: ExprSyntax?
        switch statement.item {
        case .expr(let expression):
            returned = expression
        case .stmt(let stmt):
            returned = stmt.as(ReturnStmtSyntax.self)?.expression
        case .decl:
            returned = nil
        }
        guard let name = returned?.as(DeclReferenceExprSyntax.self)?.baseName.text
        else { return false }

        guard let signature = closure.signature else {
            // Shorthand closure: the only zero-declaration spelling of
            // identity is `$0`.
            return name == "$0"
        }
        guard let parameterName = Self.soleParameterName(of: signature) else {
            return name == "$0"
        }
        return name == parameterName
    }

    private static func soleParameterName(of signature: ClosureSignatureSyntax) -> String? {
        switch signature.parameterClause {
        case .simpleInput(let shorthand):
            guard shorthand.count == 1 else { return nil }
            return shorthand.first?.name.text
        case .parameterClause(let clause):
            guard clause.parameters.count == 1 else { return nil }
            return clause.parameters.first?.firstName.text
        case nil:
            return nil
        }
    }

    /// Whether the INNERMOST type declaration enclosing `perform` conforms
    /// (syntactically, in this very declaration) to a known AppIntents
    /// protocol. The decision is made at the first enclosing type and never
    /// walks past it: a helper type nested inside an intent is not itself an
    /// intent, and flagging its `perform()` would be a wrong hint. The
    /// converse limit is documented too — a conformance declared on another
    /// extension or in another file is invisible here (never guess).
    static func isInsideIntentType(_ node: FunctionDeclSyntax) -> Bool {
        var current: Syntax? = node.parent
        while let syntax = current {
            if let (isTypeDecl, inheritance) = Self.typeDeclInheritance(of: syntax),
               isTypeDecl {
                guard let inheritance else { return false }
                return inheritance.inheritedTypes.contains { inherited in
                    guard let identifier = inherited.type.as(IdentifierTypeSyntax.self)
                    else { return false }
                    return intentProtocolNames.contains(identifier.name.text)
                }
            }
            current = syntax.parent
        }
        return false
    }

    private static func typeDeclInheritance(
        of syntax: Syntax
    ) -> (isTypeDecl: Bool, clause: InheritanceClauseSyntax?)? {
        if let decl = syntax.as(StructDeclSyntax.self) { return (true, decl.inheritanceClause) }
        if let decl = syntax.as(ClassDeclSyntax.self) { return (true, decl.inheritanceClause) }
        if let decl = syntax.as(ActorDeclSyntax.self) { return (true, decl.inheritanceClause) }
        if let decl = syntax.as(EnumDeclSyntax.self) { return (true, decl.inheritanceClause) }
        if let decl = syntax.as(ExtensionDeclSyntax.self) { return (true, decl.inheritanceClause) }
        return nil
    }

    /// Both attribute spellings count: bare `@Guarded` (an identifier type)
    /// and module-qualified `@SentinelMacros.Guarded` (a member type).
    /// Missing the qualified one made SENTA005 warn on correctly guarded
    /// code (found by adversarial review).
    static func hasGuardedAttribute(_ node: FunctionDeclSyntax) -> Bool {
        node.attributes.contains { attribute in
            guard case .attribute(let value) = attribute else { return false }
            if let name = value.attributeName.as(IdentifierTypeSyntax.self) {
                return name.name.text == "Guarded"
            }
            if let member = value.attributeName.as(MemberTypeSyntax.self) {
                return member.name.text == "Guarded"
            }
            return false
        }
    }

    /// Binary-search membership over ranges that are DISJOINT and sorted
    /// ascending (what `NestedGuardCallCollector` produces: it never
    /// descends into a range it recorded). O(log n) per query. Generic so
    /// the boundary semantics are testable with plain `Int` ranges — the
    /// test target deliberately does not import SwiftSyntax.
    static func sortedDisjointRanges<Bound: Comparable>(
        _ ranges: [Range<Bound>], contain position: Bound
    ) -> Bool {
        var low = 0
        var high = ranges.count - 1
        while low <= high {
            let mid = (low + high) / 2
            if position < ranges[mid].lowerBound {
                high = mid - 1
            } else if position >= ranges[mid].upperBound {
                low = mid + 1
            } else {
                return true
            }
        }
        return false
    }

    /// Bound evidence identifiers before they enter a finding: strip
    /// control/format scalars (a report must be safe to print) and cap the
    /// length (a pathological mega-identifier must not become a pathological
    /// report). Detection already happened on the exact identifier; this
    /// shapes only what the report displays.
    static func boundedEvidence(_ identifier: String) -> String {
        let maxLength = 120
        let cleaned = identifier.unicodeScalars.filter { scalar in
            !(scalar.properties.generalCategory == .control
                || scalar.properties.generalCategory == .format)
        }
        var text = String(String.UnicodeScalarView(cleaned))
        if text.count > maxLength {
            text = String(text.prefix(maxLength)) + "…[truncated]"
        }
        return text
    }
}

/// Collects the STATICALLY RESOLVABLE capability declarations inside one
/// type's member block, for the locked-device rules: `capabilities:`
/// arguments of `guardAction` calls and of `@Guarded` attributes. Nested
/// type declarations are skipped — a helper type's declarations are its own,
/// and attributing them to the enclosing intent would over-warn. An
/// unresolvable expression contributes nothing (its capabilities are
/// unknown, and the rules fire only on what IS declared — never a guess).
private final class TypeScopedCapabilityCollector: SyntaxVisitor {
    private var declared: Set<CapabilityName> = []

    private init() {
        super.init(viewMode: .sourceAccurate)
    }

    static func declaredCapabilities(in members: MemberBlockSyntax) -> Set<CapabilityName> {
        let collector = TypeScopedCapabilityCollector()
        collector.walk(members)
        return collector.declared
    }

    override func visit(_ node: FunctionCallExprSyntax) -> SyntaxVisitorContinueKind {
        if AuditRuleVisitor.calleeBaseName(of: node) == "guardAction",
           let expression = AuditRuleVisitor.argument(labeled: "capabilities", in: node),
           let parsed = parseDeclaredCapabilities(expression) {
            declared.formUnion(parsed)
        }
        return .visitChildren
    }

    override func visit(_ node: FunctionDeclSyntax) -> SyntaxVisitorContinueKind {
        for attribute in node.attributes {
            guard case .attribute(let value) = attribute,
                  Self.isGuardedAttribute(value),
                  let arguments = value.arguments?.as(LabeledExprListSyntax.self),
                  let expression = arguments.first(where: { $0.label?.text == "capabilities" })?
                      .expression,
                  let parsed = parseDeclaredCapabilities(expression)
            else { continue }
            declared.formUnion(parsed)
        }
        return .visitChildren
    }

    private static func isGuardedAttribute(_ attribute: AttributeSyntax) -> Bool {
        if let name = attribute.attributeName.as(IdentifierTypeSyntax.self) {
            return name.name.text == "Guarded"
        }
        if let member = attribute.attributeName.as(MemberTypeSyntax.self) {
            return member.name.text == "Guarded"
        }
        return false
    }

    override func visit(_ node: StructDeclSyntax) -> SyntaxVisitorContinueKind { .skipChildren }
    override func visit(_ node: ClassDeclSyntax) -> SyntaxVisitorContinueKind { .skipChildren }
    override func visit(_ node: ActorDeclSyntax) -> SyntaxVisitorContinueKind { .skipChildren }
    override func visit(_ node: EnumDeclSyntax) -> SyntaxVisitorContinueKind { .skipChildren }
}

/// Position ranges of `guardAction` calls nested inside a subtree, used to
/// scope SENTA001 to the signals a given gate is actually responsible for.
///
/// The returned ranges are DISJOINT and ascending by construction: the walk
/// is pre-order (so starts ascend), and a recorded call's children are
/// skipped — a gate nested inside an already-recorded gate lies within the
/// recorded range, so descending could only produce contained duplicates.
/// `AuditRuleVisitor.sortedDisjointRanges(_:contain:)` relies on this.
private final class NestedGuardCallCollector: SyntaxVisitor {
    private var ranges: [Range<AbsolutePosition>] = []
    private let excluded: FunctionCallExprSyntax

    private init(excluding call: FunctionCallExprSyntax) {
        self.excluded = call
        super.init(viewMode: .sourceAccurate)
    }

    static func ranges(
        in body: ClosureExprSyntax, excluding call: FunctionCallExprSyntax
    ) -> [Range<AbsolutePosition>] {
        let collector = NestedGuardCallCollector(excluding: call)
        collector.walk(body)
        return collector.ranges
    }

    override func visit(_ node: FunctionCallExprSyntax) -> SyntaxVisitorContinueKind {
        if node.id != excluded.id,
           AuditRuleVisitor.calleeBaseName(of: node) == "guardAction" {
            ranges.append(node.position..<node.endPosition)
            return .skipChildren
        }
        return .visitChildren
    }
}

/// Byte-exact presence check for one identifier anywhere in a subtree
/// (declaration references, member names, and type positions). Used where a
/// rule needs "does this subtree mention X at all" — deliberately coarse,
/// in the direction that SUPPRESSES hints (fewer wrong warnings), never in
/// a direction that grants anything.
enum IdentifierPresence {
    static func contains(_ identifier: String, in subtree: Syntax) -> Bool {
        let finder = Finder(identifier: identifier)
        finder.walk(subtree)
        return finder.found
    }

    private final class Finder: SyntaxVisitor {
        let identifier: String
        var found = false

        init(identifier: String) {
            self.identifier = identifier
            super.init(viewMode: .sourceAccurate)
        }

        override func visit(_ node: TokenSyntax) -> SyntaxVisitorContinueKind {
            if case .identifier(let text) = node.tokenKind, text == identifier {
                found = true
            }
            return found ? .skipChildren : .visitChildren
        }
    }
}
