// SPDX-License-Identifier: Apache-2.0
//
//  GuardedExpansionTests.swift
//  SentinelMacrosTests
//
//  Expansion-level proof of the macro's contract:
//   - the generated wrapper is the exact guardAction boilerplate,
//   - derived Tainted inputs always ride along (explicit inputs only append),
//   - the declared capability set is spliced VERBATIM — never edited, never
//     downgraded, never questioned when over-declared,
//   - undeclared side-effect signals warn (SENTM001–003) with add-only
//     fix-its, and unknowable declarations stay silent,
//   - the lint's helper-indirection blind spot is pinned as a test — its
//     silence is documented as meaningless, not celebrated as a pass,
//   - shapes the macro cannot wrap faithfully are refused with errors.
//

#if canImport(SentinelMacrosPlugin)
import SentinelSyntaxLint
@testable import SentinelMacrosPlugin
import Sentinel
import SwiftDiagnostics
import SwiftSyntaxMacrosGenericTestSupport
import Testing

@Suite("@Guarded expansion")
struct GuardedExpansionTests {

    // MARK: Wrapper generation

    @Test func underscoredFunctionExpandsToFullGateBoilerplate() {
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect])
            func _sendSummary(to recipient: Tainted<String>, body: Tainted<String>) async throws -> String {
                try await send(recipient, body)
            }
            """#,
            expandedSource: #"""
            func _sendSummary(to recipient: Tainted<String>, body: Tainted<String>) async throws -> String {
                try await send(recipient, body)
            }

            func sendSummary(to recipient: Tainted<String>, body: Tainted<String>) async throws -> String {
                try await sentinel.guardAction(
                    intent: "sendSummary",
                    capabilities: [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect],
                    inputs: [recipient.trust, body.trust],
                    provenance: ["guarded-macro: sendSummary"] + recipient.provenance + body.provenance,
                    canonicalization: recipient.canonicalizationSignals.union(body.canonicalizationSignals),
                    summary: "sendSummary — to: [\(recipient.trust) value, masked], body: [\(body.trust) value, masked]"
                ) {
                    try await _sendSummary(to: recipient, body: body)
                }
            }
            """#
        )
    }

    @Test func nestedTypesQualifyTheIntentWithTheFullPath() {
        // `Outer.Inner.peek`, not `Inner.peek` — two same-named types nested
        // in different outers must stay distinguishable in the audit stream.
        assertGuardedExpansion(
            #"""
            struct Outer {
                struct Inner {
                    @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
                    func _peek() throws -> Int {
                        try read()
                    }
                }
            }
            """#,
            expandedSource: #"""
            struct Outer {
                struct Inner {
                    func _peek() throws -> Int {
                        try read()
                    }

                    func peek() async throws -> Int {
                        try await sentinel.guardAction(
                            intent: "Outer.Inner.peek",
                            capabilities: [.readsPrivateData],
                            inputs: [.trusted],
                            provenance: ["guarded-macro: Outer.Inner.peek"],
                            summary: "Outer.Inner.peek"
                        ) {
                            try _peek()
                        }
                    }
                }
            }
            """#
        )
    }

    @Test func extensionTypeTriviaCannotReachTheGeneratedStringLiterals() {
        // The extended-type name is spliced into generated STRING LITERALS
        // (intent:/provenance:/summary:). Rendering it with trivia intact
        // would let a comment inside the type — legal Swift — carry `\(...)`
        // into those literals as LIVE interpolation (the audit intent would
        // no longer be the verbatim type path), and a multiline generic
        // argument list would break the literal outright. The name is built
        // from token text only, so both are impossible by construction.
        assertGuardedExpansion(
            #"""
            extension Foo/* \(1+1) */.Bar {
                @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
                func _peek() throws -> Int {
                    try read()
                }
            }
            """#,
            expandedSource: #"""
            extension Foo/* \(1+1) */.Bar {
                func _peek() throws -> Int {
                    try read()
                }

                func peek() async throws -> Int {
                    try await sentinel.guardAction(
                        intent: "Foo.Bar.peek",
                        capabilities: [.readsPrivateData],
                        inputs: [.trusted],
                        provenance: ["guarded-macro: Foo.Bar.peek"],
                        summary: "Foo.Bar.peek"
                    ) {
                        try _peek()
                    }
                }
            }
            """#
        )
    }

    @Test func multilineExtendedTypeStaysASingleLineIntent() {
        // A newline inside the extended type must never reach the generated
        // string literal (it would be an unterminated literal — a syntax
        // error in the expansion).
        assertGuardedExpansion(
            #"""
            extension Dictionary<
                String, Int
            > {
                @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
                func _peek() throws -> Int {
                    try read()
                }
            }
            """#,
            expandedSource: #"""
            extension Dictionary<
                String, Int
            > {
                func _peek() throws -> Int {
                    try read()
                }

                func peek() async throws -> Int {
                    try await sentinel.guardAction(
                        intent: "Dictionary<String,Int>.peek",
                        capabilities: [.readsPrivateData],
                        inputs: [.trusted],
                        provenance: ["guarded-macro: Dictionary<String,Int>.peek"],
                        summary: "Dictionary<String,Int>.peek"
                    ) {
                        try _peek()
                    }
                }
            }
            """#
        )
    }

    @Test func nonUnderscoredNameGainsGuardedPrefixAndTypeQualifiedIntent() {
        assertGuardedExpansion(
            #"""
            struct Vault {
                @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
                func unlockRecord(id: Int) throws -> String {
                    try open(id)
                }
            }
            """#,
            expandedSource: #"""
            struct Vault {
                func unlockRecord(id: Int) throws -> String {
                    try open(id)
                }

                func guardedUnlockRecord(id: Int) async throws -> String {
                    try await sentinel.guardAction(
                        intent: "Vault.guardedUnlockRecord",
                        capabilities: [.readsPrivateData],
                        inputs: [.trusted],
                        provenance: ["guarded-macro: Vault.guardedUnlockRecord"],
                        summary: "Vault.guardedUnlockRecord — id: \(Swift.String(describing: id))"
                    ) {
                        try unlockRecord(id: id)
                    }
                }
            }
            """#
        )
    }

    @Test func explicitIntentSummaryAndInputsAppendToDerived() {
        assertGuardedExpansion(
            #"""
            @Guarded(intent: "ReplyIntent", capabilities: .lethalTrifecta, inputs: [.userProvided], summary: "Send the drafted reply?")
            func _reply(draft: Tainted<String>) async throws -> Bool {
                try await transport.deliver(draft)
            }
            """#,
            expandedSource: #"""
            func _reply(draft: Tainted<String>) async throws -> Bool {
                try await transport.deliver(draft)
            }

            func reply(draft: Tainted<String>) async throws -> Bool {
                try await sentinel.guardAction(
                    intent: "ReplyIntent",
                    capabilities: .lethalTrifecta,
                    inputs: [draft.trust] + ([.userProvided]),
                    provenance: ["guarded-macro: reply"] + draft.provenance,
                    canonicalization: draft.canonicalizationSignals,
                    summary: "Send the drafted reply?"
                ) {
                    try await _reply(draft: draft)
                }
            }
            """#
        )
    }

    // MARK: Never downgrade, never edit

    @Test func overDeclaredCapabilitiesPassVerbatimWithNoDiagnostics() {
        // The body shows NO signal for .externalSideEffect or .irreversible.
        // The macro must not question the developer's stricter declaration —
        // suggestions are additive-only, and the spliced set is verbatim.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.externalSideEffect, .irreversible], inputs: [.trusted])
            func _ping() async throws {
                heartbeat()
            }
            """#,
            expandedSource: #"""
            func _ping() async throws {
                heartbeat()
            }

            func ping() async throws {
                try await sentinel.guardAction(
                    intent: "ping",
                    capabilities: [.externalSideEffect, .irreversible],
                    inputs: [.trusted],
                    provenance: ["guarded-macro: ping"],
                    summary: "ping"
                ) {
                    try await _ping()
                }
            }
            """#
        )
    }

    @Test func unresolvableCapabilityExpressionSkipsConsistencyWarnings() {
        // `AppCapabilities.mailer` cannot be statically evaluated, so the
        // macro must stay silent (a wrong warning teaches developers to
        // ignore right ones) — but the expression still splices verbatim.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: AppCapabilities.mailer, inputs: [.trusted])
            func _sync() async throws {
                try await URLSession.shared.upload(for: request, from: payload)
            }
            """#,
            expandedSource: #"""
            func _sync() async throws {
                try await URLSession.shared.upload(for: request, from: payload)
            }

            func sync() async throws {
                try await sentinel.guardAction(
                    intent: "sync",
                    capabilities: AppCapabilities.mailer,
                    inputs: [.trusted],
                    provenance: ["guarded-macro: sync"],
                    summary: "sync"
                ) {
                    try await _sync()
                }
            }
            """#
        )
    }

    // MARK: Consistency warnings (compile-time cousin of Assurance SENT001)

    @Test func networkBodyWithoutExternalSideEffectWarnsAndFixItOnlyAdds() {
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
            func _post() async throws {
                try await URLSession.shared.upload(for: request, from: payload)
            }
            """#,
            expandedSource: #"""
            func _post() async throws {
                try await URLSession.shared.upload(for: request, from: payload)
            }

            func post() async throws {
                try await sentinel.guardAction(
                    intent: "post",
                    capabilities: [.readsPrivateData],
                    inputs: [.trusted],
                    provenance: ["guarded-macro: post"],
                    summary: "post"
                ) {
                    try await _post()
                }
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM001: the body references 'URLSession', which suggests .externalSideEffect, but the declared capabilities do not include it — verify. If the effect is real, add .externalSideEffect yourself: @Guarded only suggests stricter, it never edits your declaration, and the gate cannot protect an effect that is not declared (compile-time cousin of Assurance SENT001). This lint sees only literal, inline patterns — it misses helpers, dynamic dispatch, and indirect calls, so its silence means nothing: a quiet build is not proof of a correct declaration; runtime Assurance remains the backstop.",
                    line: 3,
                    column: 15,
                    severity: .warning,
                    fixIts: [
                        FixItSpec(message: "declare .externalSideEffect (stricter gate — review that it matches what the body does)")
                    ]
                )
            ],
            fixedSource: #"""
            @Guarded(capabilities: [.readsPrivateData, .externalSideEffect], inputs: [.trusted])
            func _post() async throws {
                try await URLSession.shared.upload(for: request, from: payload)
            }
            """#
        )
    }

    @Test func returnTypeAloneTripsTheLint() {
        // The scanner walks every annotation position — parameter types, the
        // RETURN type, and the body. `-> URLSession` over an opaque body is
        // as strong a signal as `let s: URLSession`; leaving the return
        // clause unscanned would be an accidental way to dodge the lint by
        // moving the name into the one unwatched annotation.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
            func _vend() -> URLSession {
                factory()
            }
            """#,
            expandedSource: #"""
            func _vend() -> URLSession {
                factory()
            }

            func vend() async throws -> URLSession {
                try await sentinel.guardAction(
                    intent: "vend",
                    capabilities: [.readsPrivateData],
                    inputs: [.trusted],
                    provenance: ["guarded-macro: vend"],
                    summary: "vend"
                ) {
                    _vend()
                }
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM001: the body references 'URLSession', which suggests .externalSideEffect, but the declared capabilities do not include it — verify. If the effect is real, add .externalSideEffect yourself: @Guarded only suggests stricter, it never edits your declaration, and the gate cannot protect an effect that is not declared (compile-time cousin of Assurance SENT001). This lint sees only literal, inline patterns — it misses helpers, dynamic dispatch, and indirect calls, so its silence means nothing: a quiet build is not proof of a correct declaration; runtime Assurance remains the backstop.",
                    line: 2,
                    column: 17,
                    severity: .warning,
                    fixIts: [
                        FixItSpec(message: "declare .externalSideEffect (stricter gate — review that it matches what the body does)")
                    ]
                )
            ],
            fixedSource: #"""
            @Guarded(capabilities: [.readsPrivateData, .externalSideEffect], inputs: [.trusted])
            func _vend() -> URLSession {
                factory()
            }
            """#
        )
    }

    @Test func sameNetworkCallOneHelperAwayIsInvisibleToTheLint() {
        // THE DOCUMENTED BLIND SPOT, pinned so it can never be forgotten:
        // the lint sees only the annotated declaration's own syntax. The very
        // same URLSession call that fires SENTM001 in the test above goes
        // COMPLETELY SILENT one helper indirection away — here a sibling
        // method; a repository or service object is equally invisible, and
        // that is where real-world I/O almost always lives. The zero
        // diagnostics asserted below is NOT detection working — it is the
        // limitation itself, made permanent and visible, so any future claim
        // that "the macro checks capabilities" has a failing test to argue
        // with if the docs ever drift. Silence from the lint means NOTHING;
        // runtime Assurance (SENT001) is the real backstop.
        assertGuardedExpansion(
            #"""
            struct Poster {
                func postUpdate() async throws {
                    try await URLSession.shared.upload(for: request, from: payload)
                }

                @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
                func _post() async throws {
                    try await postUpdate()
                }
            }
            """#,
            expandedSource: #"""
            struct Poster {
                func postUpdate() async throws {
                    try await URLSession.shared.upload(for: request, from: payload)
                }
                func _post() async throws {
                    try await postUpdate()
                }

                func post() async throws {
                    try await sentinel.guardAction(
                        intent: "Poster.post",
                        capabilities: [.readsPrivateData],
                        inputs: [.trusted],
                        provenance: ["guarded-macro: Poster.post"],
                        summary: "Poster.post"
                    ) {
                        try await _post()
                    }
                }
            }
            """#
            // No `diagnostics:` — the empty default IS the assertion.
        )
    }

    @Test func fileWriteWithoutMutatesLocalStateWarns() {
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [], inputs: [.trusted])
            func _persist() throws {
                try payload.write(to: cacheURL)
            }
            """#,
            expandedSource: #"""
            func _persist() throws {
                try payload.write(to: cacheURL)
            }

            func persist() async throws {
                try await sentinel.guardAction(
                    intent: "persist",
                    capabilities: [],
                    inputs: [.trusted],
                    provenance: ["guarded-macro: persist"],
                    summary: "persist"
                ) {
                    try _persist()
                }
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM002: the body references 'write', which suggests .mutatesLocalState, but the declared capabilities do not include it — verify. If the effect is real, add .mutatesLocalState yourself: @Guarded only suggests stricter, it never edits your declaration, and the gate cannot protect an effect that is not declared (compile-time cousin of Assurance SENT001). This lint sees only literal, inline patterns — it misses helpers, dynamic dispatch, and indirect calls, so its silence means nothing: a quiet build is not proof of a correct declaration; runtime Assurance remains the backstop.",
                    line: 3,
                    column: 17,
                    severity: .warning,
                    fixIts: [
                        FixItSpec(message: "declare .mutatesLocalState (stricter gate — review that it matches what the body does)")
                    ]
                )
            ],
            fixedSource: #"""
            @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
            func _persist() throws {
                try payload.write(to: cacheURL)
            }
            """#
        )
    }

    @Test func purchaseWithoutFinancialTransactionWarns() {
        // .externalSideEffect IS declared, so only the financial leg warns.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.externalSideEffect], inputs: [.trusted])
            func _buy() async throws {
                _ = try await product.purchase()
            }
            """#,
            expandedSource: #"""
            func _buy() async throws {
                _ = try await product.purchase()
            }

            func buy() async throws {
                try await sentinel.guardAction(
                    intent: "buy",
                    capabilities: [.externalSideEffect],
                    inputs: [.trusted],
                    provenance: ["guarded-macro: buy"],
                    summary: "buy"
                ) {
                    try await _buy()
                }
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM003: the body references 'purchase', which suggests .financialTransaction, but the declared capabilities do not include it — verify. If the effect is real, add .financialTransaction yourself: @Guarded only suggests stricter, it never edits your declaration, and the gate cannot protect an effect that is not declared (compile-time cousin of Assurance SENT001). This lint sees only literal, inline patterns — it misses helpers, dynamic dispatch, and indirect calls, so its silence means nothing: a quiet build is not proof of a correct declaration; runtime Assurance remains the backstop.",
                    line: 3,
                    column: 27,
                    severity: .warning,
                    fixIts: [
                        FixItSpec(message: "declare .financialTransaction (stricter gate — review that it matches what the body does)")
                    ]
                )
            ]
        )
    }

    @Test func moduleQualifiedNetworkReferenceStillWarns() {
        // `Foundation.URLSession` puts the type name in member position —
        // the type table must match there too, or qualification becomes an
        // accidental way to dodge the audit.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
            func _mirror() async throws {
                try await Foundation.URLSession.shared.upload(for: request, from: payload)
            }
            """#,
            expandedSource: #"""
            func _mirror() async throws {
                try await Foundation.URLSession.shared.upload(for: request, from: payload)
            }

            func mirror() async throws {
                try await sentinel.guardAction(
                    intent: "mirror",
                    capabilities: [.readsPrivateData],
                    inputs: [.trusted],
                    provenance: ["guarded-macro: mirror"],
                    summary: "mirror"
                ) {
                    try await _mirror()
                }
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM001: the body references 'URLSession', which suggests .externalSideEffect, but the declared capabilities do not include it — verify. If the effect is real, add .externalSideEffect yourself: @Guarded only suggests stricter, it never edits your declaration, and the gate cannot protect an effect that is not declared (compile-time cousin of Assurance SENT001). This lint sees only literal, inline patterns — it misses helpers, dynamic dispatch, and indirect calls, so its silence means nothing: a quiet build is not proof of a correct declaration; runtime Assurance remains the backstop.",
                    line: 3,
                    column: 26,
                    severity: .warning,
                    fixIts: [
                        FixItSpec(message: "declare .externalSideEffect (stricter gate — review that it matches what the body does)")
                    ]
                )
            ]
        )
    }

    @Test func riskyTypeInParameterOrTypePositionStillWarns() {
        // An injected session never names URLSession in the body (and `data`
        // is far too common a member to table) — the TYPE positions are the
        // signal: the parameter annotation and the local `let` annotation.
        // One warning, anchored at the first occurrence in source order.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
            func _adopt(via session: URLSession) async throws {
                let fallback: URLSession = shared
                try await run(session, or: fallback)
            }
            """#,
            expandedSource: #"""
            func _adopt(via session: URLSession) async throws {
                let fallback: URLSession = shared
                try await run(session, or: fallback)
            }

            func adopt(via session: URLSession) async throws {
                try await sentinel.guardAction(
                    intent: "adopt",
                    capabilities: [.readsPrivateData],
                    inputs: [.trusted],
                    provenance: ["guarded-macro: adopt"],
                    summary: "adopt — via: \(Swift.String(describing: session))"
                ) {
                    try await _adopt(via: session)
                }
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM001: the body references 'URLSession', which suggests .externalSideEffect, but the declared capabilities do not include it — verify. If the effect is real, add .externalSideEffect yourself: @Guarded only suggests stricter, it never edits your declaration, and the gate cannot protect an effect that is not declared (compile-time cousin of Assurance SENT001). This lint sees only literal, inline patterns — it misses helpers, dynamic dispatch, and indirect calls, so its silence means nothing: a quiet build is not proof of a correct declaration; runtime Assurance remains the backstop.",
                    line: 2,
                    column: 26,
                    severity: .warning,
                    fixIts: [
                        FixItSpec(message: "declare .externalSideEffect (stricter gate — review that it matches what the body does)")
                    ]
                )
            ],
            fixedSource: #"""
            @Guarded(capabilities: [.readsPrivateData, .externalSideEffect], inputs: [.trusted])
            func _adopt(via session: URLSession) async throws {
                let fallback: URLSession = shared
                try await run(session, or: fallback)
            }
            """#
        )
    }

    @Test func purchaseWithNeitherLegDeclaredWarnsForBoth() {
        // One signal, two undeclared capabilities: a StoreKit purchase is
        // both money movement and an external effect, so BOTH warnings fire,
        // each with its own add-only fix-it.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [], inputs: [.trusted])
            func _checkout() async throws {
                _ = try await product.purchase()
            }
            """#,
            expandedSource: #"""
            func _checkout() async throws {
                _ = try await product.purchase()
            }

            func checkout() async throws {
                try await sentinel.guardAction(
                    intent: "checkout",
                    capabilities: [],
                    inputs: [.trusted],
                    provenance: ["guarded-macro: checkout"],
                    summary: "checkout"
                ) {
                    try await _checkout()
                }
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM001: the body references 'purchase', which suggests .externalSideEffect, but the declared capabilities do not include it — verify. If the effect is real, add .externalSideEffect yourself: @Guarded only suggests stricter, it never edits your declaration, and the gate cannot protect an effect that is not declared (compile-time cousin of Assurance SENT001). This lint sees only literal, inline patterns — it misses helpers, dynamic dispatch, and indirect calls, so its silence means nothing: a quiet build is not proof of a correct declaration; runtime Assurance remains the backstop.",
                    line: 3,
                    column: 27,
                    severity: .warning,
                    fixIts: [
                        FixItSpec(message: "declare .externalSideEffect (stricter gate — review that it matches what the body does)")
                    ]
                ),
                DiagnosticSpec(
                    message: "SENTM003: the body references 'purchase', which suggests .financialTransaction, but the declared capabilities do not include it — verify. If the effect is real, add .financialTransaction yourself: @Guarded only suggests stricter, it never edits your declaration, and the gate cannot protect an effect that is not declared (compile-time cousin of Assurance SENT001). This lint sees only literal, inline patterns — it misses helpers, dynamic dispatch, and indirect calls, so its silence means nothing: a quiet build is not proof of a correct declaration; runtime Assurance remains the backstop.",
                    line: 3,
                    column: 27,
                    severity: .warning,
                    fixIts: [
                        FixItSpec(message: "declare .financialTransaction (stricter gate — review that it matches what the body does)")
                    ]
                ),
            ]
        )
    }

    @Test func closureParameterRendersAsPlaceholderInAutoSummary() {
        // `String(describing:)` cannot take a NON-escaping closure — the
        // naive interpolation is a compile error inside the generated code
        // ("converting non-escaping parameter to generic parameter 'Subject'
        // may allow it to escape"). Function-typed parameters therefore
        // render as a fixed `(function)` placeholder, which is also all that
        // describing an escaping closure would print at runtime.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
            func _transact(step: () -> Void, attempts: Int) async throws {
                run(step, attempts)
            }
            """#,
            expandedSource: #"""
            func _transact(step: () -> Void, attempts: Int) async throws {
                run(step, attempts)
            }

            func transact(step: () -> Void, attempts: Int) async throws {
                try await sentinel.guardAction(
                    intent: "transact",
                    capabilities: [.mutatesLocalState],
                    inputs: [.trusted],
                    provenance: ["guarded-macro: transact"],
                    summary: "transact — step: (function), attempts: \(Swift.String(describing: attempts))"
                ) {
                    try await _transact(step: step, attempts: attempts)
                }
            }
            """#
        )
    }

    @Test func sentinelNamedParameterIsRefusedNotSilentlyRebound() {
        // The wrapper reaches its gate by resolving `sentinel` in the
        // enclosing scope. A parameter with that internal name would shadow
        // it INSIDE the wrapper — and if its type were Sentinel, the action
        // would silently gate through a CALLER-supplied instance instead of
        // the one the type declared. The security authority must never be
        // rebindable by a parameter name, so the shape is refused.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.externalSideEffect], inputs: [.trusted])
            func _route(sentinel: Sentinel) async throws {
                use(sentinel)
            }
            """#,
            expandedSource: #"""
            func _route(sentinel: Sentinel) async throws {
                use(sentinel)
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM108: @Guarded cannot wrap a function with a parameter named 'sentinel' — the generated wrapper resolves 'sentinel' in the enclosing scope to reach the gate, and this parameter would shadow it (a parameter of type Sentinel would silently route the action through a caller-supplied gate). Rename the parameter or call Sentinel.guardAction by hand",
                    line: 2,
                    column: 13,
                    severity: .error
                )
            ]
        )
    }

    @Test func backtickedSentinelParameterIsStillRefused() {
        // `` `sentinel` `` resolves identically to `sentinel` — the backtick
        // spelling must not become a way around the shadow refusal.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.externalSideEffect], inputs: [.trusted])
            func _route(via `sentinel`: Gate) async throws {
                use(`sentinel`)
            }
            """#,
            expandedSource: #"""
            func _route(via `sentinel`: Gate) async throws {
                use(`sentinel`)
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM108: @Guarded cannot wrap a function with a parameter named 'sentinel' — the generated wrapper resolves 'sentinel' in the enclosing scope to reach the gate, and this parameter would shadow it (a parameter of type Sentinel would silently route the action through a caller-supplied gate). Rename the parameter or call Sentinel.guardAction by hand",
                    line: 2,
                    column: 13,
                    severity: .error
                )
            ]
        )
    }

    @Test func variadicParameterIsRefused() {
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [], inputs: [.trusted])
            func _tag(labels: String...) {
                apply(labels)
            }
            """#,
            expandedSource: #"""
            func _tag(labels: String...) {
                apply(labels)
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM103: @Guarded cannot forward this parameter (inout/consuming/borrowing, variadic, parameter packs, @autoclosure, property-wrapped or otherwise attributed, and unnamed parameters are not supported) — call Sentinel.guardAction by hand for this function",
                    line: 2,
                    column: 11,
                    severity: .error
                )
            ]
        )
    }

    @Test func autoclosureParameterIsRefused() {
        // Forwarding an @autoclosure by bare name does not compile (Swift
        // demands `message()`, which would also change evaluation semantics),
        // and the auto-summary would print a closure, not a value. The macro's
        // contract is to refuse what it cannot wrap faithfully — never to
        // emit non-compiling generated code.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [], inputs: [.trusted])
            func _log(_ message: @autoclosure @escaping () -> String) {
                sink(message)
            }
            """#,
            expandedSource: #"""
            func _log(_ message: @autoclosure @escaping () -> String) {
                sink(message)
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM103: @Guarded cannot forward this parameter (inout/consuming/borrowing, variadic, parameter packs, @autoclosure, property-wrapped or otherwise attributed, and unnamed parameters are not supported) — call Sentinel.guardAction by hand for this function",
                    line: 2,
                    column: 11,
                    severity: .error
                )
            ]
        )
    }

    @Test func consumingParameterIsRefused() {
        // Whether the wrapper's body closure may capture a `consuming`
        // parameter is Swift-version-sensitive; the macro refuses rather than
        // gambling on the generated code compiling.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [], inputs: [.trusted])
            func _ship(order: consuming Order) {
                submit(order)
            }
            """#,
            expandedSource: #"""
            func _ship(order: consuming Order) {
                submit(order)
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM103: @Guarded cannot forward this parameter (inout/consuming/borrowing, variadic, parameter packs, @autoclosure, property-wrapped or otherwise attributed, and unnamed parameters are not supported) — call Sentinel.guardAction by hand for this function",
                    line: 2,
                    column: 12,
                    severity: .error
                )
            ]
        )
    }

    @Test func consumingMethodIsRefused() {
        // A `consuming func` wrapper is a verified miscompile ("missing
        // reinitialization of inout parameter 'self' after consume") — the
        // ownership modifiers on the METHOD are refused like the ownership
        // specifiers on parameters.
        assertGuardedExpansion(
            #"""
            struct Envelope {
                @Guarded(capabilities: [.externalSideEffect], inputs: [.trusted])
                consuming func _seal() -> Int {
                    1
                }
            }
            """#,
            expandedSource: #"""
            struct Envelope {
                consuming func _seal() -> Int {
                    1
                }
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM104: @Guarded cannot wrap a mutating, consuming, or borrowing method (the guarded body cannot faithfully capture 'self' under that ownership — mutating would capture it inout across the async gate) — call Sentinel.guardAction by hand for this function",
                    line: 3,
                    column: 5,
                    severity: .error
                )
            ]
        )
    }

    @Test func genericParameterNamedTaintedIsRefused() {
        // `<Tainted>` shadows the name the macro's trust classification keys
        // on: `value: Tainted` here is a plain generic value, but it LOOKS
        // exactly like a derivable parameter, and the wrapper would emit
        // bogus `.trust`/`.provenance` accesses on it. Refused — a signature
        // must not be able to rebind what `Tainted` means to the wrapper.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
            func _pick<Tainted: Sendable>(value: Tainted) -> Tainted {
                value
            }
            """#,
            expandedSource: #"""
            func _pick<Tainted: Sendable>(value: Tainted) -> Tainted {
                value
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM109: @Guarded cannot wrap this function: the generic parameter 'Tainted' would shadow a name the generated wrapper must resolve ('sentinel' reaches the gate, 'Tainted' drives trust derivation, 'Swift' qualifies the auto-summary's String(describing:), and the raw function's own name is what the wrapper forwards to) — the generated code would bind the wrong thing, or worse bind the wrong code silently (a generic parameter named like the raw function turns the forwarded call into an initializer). Rename it or call Sentinel.guardAction by hand",
                    line: 2,
                    column: 12,
                    severity: .error
                )
            ]
        )
    }

    @Test func genericParameterNamedSentinelIsRefused() {
        // `<sentinel>` captures the wrapper's gate lookup — with a suitably
        // shaped protocol constraint the gate would become a CALLER-chosen
        // static. Same refusal as the sentinel-named parameter (SENTM108),
        // through the generic-parameter door.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.externalSideEffect], inputs: [.trusted])
            func _route<sentinel>(x: sentinel) async throws {
                use(x)
            }
            """#,
            expandedSource: #"""
            func _route<sentinel>(x: sentinel) async throws {
                use(x)
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM109: @Guarded cannot wrap this function: the generic parameter 'sentinel' would shadow a name the generated wrapper must resolve ('sentinel' reaches the gate, 'Tainted' drives trust derivation, 'Swift' qualifies the auto-summary's String(describing:), and the raw function's own name is what the wrapper forwards to) — the generated code would bind the wrong thing, or worse bind the wrong code silently (a generic parameter named like the raw function turns the forwarded call into an initializer). Rename it or call Sentinel.guardAction by hand",
                    line: 2,
                    column: 13,
                    severity: .error
                )
            ]
        )
    }

    @Test func parameterNamedLikeTheRawFunctionIsRefused() {
        // `func _send(to _send:)` — inside the wrapper the parameter would
        // shadow the raw function, so the forwarded call `_send(to: _send)`
        // would "call" the parameter. Refused instead of miscompiled.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.externalSideEffect], inputs: [.trusted])
            func _send(to _send: String) async throws {
                deliver(_send)
            }
            """#,
            expandedSource: #"""
            func _send(to _send: String) async throws {
                deliver(_send)
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM109: @Guarded cannot wrap this function: the parameter '_send' would shadow a name the generated wrapper must resolve ('sentinel' reaches the gate, 'Tainted' drives trust derivation, 'Swift' qualifies the auto-summary's String(describing:), and the raw function's own name is what the wrapper forwards to) — the generated code would bind the wrong thing, or worse bind the wrong code silently (a generic parameter named like the raw function turns the forwarded call into an initializer). Rename it or call Sentinel.guardAction by hand",
                    line: 2,
                    column: 12,
                    severity: .error
                )
            ]
        )
    }

    @Test func genericParameterNamedLikeTheRawFunctionIsRefused() {
        // The worst shadow of all: inside the wrapper, a generic parameter
        // named like the raw function makes the forwarded call resolve to
        // the generic TYPE — and with a protocol-required matching init the
        // wrapper compiles CLEAN and silently runs `init` instead of the
        // guarded body (verified in external review: the gate fired, the
        // audit said the intent ran, and the raw body never executed).
        // Refused, never miscompiled — and never mis-run.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
            func _make<_make: ValueInitable>(value: Int) -> _make {
                _make(value: value + 1000)
            }
            """#,
            expandedSource: #"""
            func _make<_make: ValueInitable>(value: Int) -> _make {
                _make(value: value + 1000)
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM109: @Guarded cannot wrap this function: the generic parameter '_make' would shadow a name the generated wrapper must resolve ('sentinel' reaches the gate, 'Tainted' drives trust derivation, 'Swift' qualifies the auto-summary's String(describing:), and the raw function's own name is what the wrapper forwards to) — the generated code would bind the wrong thing, or worse bind the wrong code silently (a generic parameter named like the raw function turns the forwarded call into an initializer). Rename it or call Sentinel.guardAction by hand",
                    line: 2,
                    column: 12,
                    severity: .error
                )
            ]
        )
    }

    @Test func parameterNamedSwiftIsRefused() {
        // The auto-summary qualifies its rendering as `Swift.String(describing:)`
        // precisely so a parameter named `String` cannot shadow the type —
        // which makes `Swift` itself a name the wrapper must resolve. A
        // parameter named `Swift` rebinds it: a compile error in generated
        // code, and a contrived value with a callable `String` member could
        // even spoof the confirmation summary. Refused.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
            func _tag(Swift: Int) -> Int {
                Swift
            }
            """#,
            expandedSource: #"""
            func _tag(Swift: Int) -> Int {
                Swift
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM109: @Guarded cannot wrap this function: the parameter 'Swift' would shadow a name the generated wrapper must resolve ('sentinel' reaches the gate, 'Tainted' drives trust derivation, 'Swift' qualifies the auto-summary's String(describing:), and the raw function's own name is what the wrapper forwards to) — the generated code would bind the wrong thing, or worse bind the wrong code silently (a generic parameter named like the raw function turns the forwarded call into an initializer). Rename it or call Sentinel.guardAction by hand",
                    line: 2,
                    column: 11,
                    severity: .error
                )
            ]
        )
    }

    @Test func genericParameterNamedSwiftIsRefused() {
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
            func _pick<Swift>(value: Swift) -> Int {
                0
            }
            """#,
            expandedSource: #"""
            func _pick<Swift>(value: Swift) -> Int {
                0
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM109: @Guarded cannot wrap this function: the generic parameter 'Swift' would shadow a name the generated wrapper must resolve ('sentinel' reaches the gate, 'Tainted' drives trust derivation, 'Swift' qualifies the auto-summary's String(describing:), and the raw function's own name is what the wrapper forwards to) — the generated code would bind the wrong thing, or worse bind the wrong code silently (a generic parameter named like the raw function turns the forwarded call into an initializer). Rename it or call Sentinel.guardAction by hand",
                    line: 2,
                    column: 12,
                    severity: .error
                )
            ]
        )
    }

    @Test func propertyWrappedParameterIsRefusedNotAppliedTwice() {
        // The parameter clause is copied verbatim, so a property wrapper on a
        // parameter would ride into the generated wrapper and be applied
        // TWICE — once transforming the caller's argument in the wrapper,
        // once again inside the raw function (verified in external review:
        // a doubling wrapper turned 5 into 20 through the guarded path, 10
        // direct) — and the confirmation summary would show a value the body
        // never receives. Refused instead.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
            func _calc(@Doubled x: Int) -> Int {
                x
            }
            """#,
            expandedSource: #"""
            func _calc(@Doubled x: Int) -> Int {
                x
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM103: @Guarded cannot forward this parameter (inout/consuming/borrowing, variadic, parameter packs, @autoclosure, property-wrapped or otherwise attributed, and unnamed parameters are not supported) — call Sentinel.guardAction by hand for this function",
                    line: 2,
                    column: 12,
                    severity: .error
                )
            ]
        )
    }

    @Test func parameterPackIsRefused() {
        // `repeat each T` carries no ellipsis token, so the variadic check
        // alone misses it — and the pack cannot be forwarded by bare name
        // (both the forwarded call and the auto-summary would need
        // `repeat`/`each` spellings). Refused like a variadic.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
            func _bundle<each T>(values: repeat each T) -> Int {
                0
            }
            """#,
            expandedSource: #"""
            func _bundle<each T>(values: repeat each T) -> Int {
                0
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM103: @Guarded cannot forward this parameter (inout/consuming/borrowing, variadic, parameter packs, @autoclosure, property-wrapped or otherwise attributed, and unnamed parameters are not supported) — call Sentinel.guardAction by hand for this function",
                    line: 2,
                    column: 22,
                    severity: .error
                )
            ]
        )
    }

    @Test func foreignQualifiedTaintedIsRefusedAsPossibleImposter() {
        // `FakeKit.Tainted<String>` — a type merely NAMED Tainted, with its
        // own attacker-friendly `.trust` — would classify as derivable and
        // report whatever trust it likes (the fail-OPEN direction; verified
        // in external review to walk a declining host's gate with zero
        // checkpoints). Only the bare spelling derives; EVERY qualified
        // spelling is refused fail-closed.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.externalSideEffect])
            func _post(body: FakeKit.Tainted<String>) async throws -> String {
                try await upload(body)
            }
            """#,
            expandedSource: #"""
            func _post(body: FakeKit.Tainted<String>) async throws -> String {
                try await upload(body)
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM106: @Guarded can derive trust only from parameters typed exactly 'Tainted<...>', unqualified — optional, collection, or nested Tainted parameters would be silently treated as trusted, and a qualified 'AnyBase.Tainted' could be an imposter type reporting its own trust (Sentinel's own Tainted is only reachable unqualified: the Sentinel type shadows the module name), so both are refused instead (fail closed). Restructure the parameter or call Sentinel.guardAction by hand",
                    line: 2,
                    column: 18,
                    severity: .error
                )
            ]
        )
    }

    @Test func evenSentinelQualifiedTaintedIsRefused() {
        // There is no legitimate qualified spelling to carve out: the
        // `Sentinel` TYPE shadows the `Sentinel` module, so
        // `Sentinel.Tainted` cannot compile in user code at all — a
        // qualified Tainted that DOES compile is necessarily someone else's
        // type. The macro therefore refuses the whole shape uniformly
        // rather than trusting any qualifier.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.externalSideEffect])
            func _post(body: Sentinel.Tainted<String>) async throws -> String {
                try await upload(body)
            }
            """#,
            expandedSource: #"""
            func _post(body: Sentinel.Tainted<String>) async throws -> String {
                try await upload(body)
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM106: @Guarded can derive trust only from parameters typed exactly 'Tainted<...>', unqualified — optional, collection, or nested Tainted parameters would be silently treated as trusted, and a qualified 'AnyBase.Tainted' could be an imposter type reporting its own trust (Sentinel's own Tainted is only reachable unqualified: the Sentinel type shadows the module name), so both are refused instead (fail closed). Restructure the parameter or call Sentinel.guardAction by hand",
                    line: 2,
                    column: 18,
                    severity: .error
                )
            ]
        )
    }

    @Test func qualifiedMainActorSpellingSurvivesTheAttributeSafelist() {
        // `@_Concurrency.MainActor` is the same isolation as `@MainActor`;
        // dropping it because the safelist matched only the bare spelling
        // stripped the wrapper's isolation (a needless loud miscompile,
        // verified in external review). The canonical qualified spellings
        // copy through like the bare one.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
            @_Concurrency.MainActor
            func _paint() -> Int {
                7
            }
            """#,
            expandedSource: #"""
            @_Concurrency.MainActor
            func _paint() -> Int {
                7
            }

            @_Concurrency.MainActor
            func paint() async throws -> Int {
                try await sentinel.guardAction(
                    intent: "paint",
                    capabilities: [.mutatesLocalState],
                    inputs: [.trusted],
                    provenance: ["guarded-macro: paint"],
                    summary: "paint"
                ) {
                    _paint()
                }
            }
            """#
        )
    }

    @Test func lethalTrifectaCompoundCoversItsLegs() {
        // `.lethalTrifecta` statically expands to its three legs, so network
        // use must NOT warn about .externalSideEffect.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.lethalTrifecta], inputs: [.untrusted])
            func _relay() async throws {
                try await URLSession.shared.upload(for: request, from: payload)
            }
            """#,
            expandedSource: #"""
            func _relay() async throws {
                try await URLSession.shared.upload(for: request, from: payload)
            }

            func relay() async throws {
                try await sentinel.guardAction(
                    intent: "relay",
                    capabilities: [.lethalTrifecta],
                    inputs: [.untrusted],
                    provenance: ["guarded-macro: relay"],
                    summary: "relay"
                ) {
                    try await _relay()
                }
            }
            """#
        )
    }

    // MARK: Fail-closed inputs default

    @Test func noDerivableInputsWarnsAndFailsClosedToEmpty() {
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.mutatesLocalState])
            func compact(level: Int) async -> Bool {
                defragment(level)
            }
            """#,
            expandedSource: #"""
            func compact(level: Int) async -> Bool {
                defragment(level)
            }

            func guardedCompact(level: Int) async throws -> Bool {
                try await sentinel.guardAction(
                    intent: "guardedCompact",
                    capabilities: [.mutatesLocalState],
                    inputs: [],
                    provenance: ["guarded-macro: guardedCompact"],
                    summary: "guardedCompact — level: \(Swift.String(describing: level))"
                ) {
                    await compact(level: level)
                }
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM004: no gate inputs could be derived (no Tainted parameters) and no 'inputs:' argument was given — the gate FAILS CLOSED and treats every call as .untrusted, which may deny or add friction to benign calls. If the action genuinely consumes no gated values, say so deliberately with 'inputs: [.trusted]'; otherwise take Tainted parameters or declare the real trust levels.",
                    line: 1,
                    column: 1,
                    severity: .warning
                )
            ]
        )
    }

    // MARK: Refused shapes (errors, no expansion)

    @Test func nonFunctionIsRefused() {
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [])
            var cache: Int = 0
            """#,
            expandedSource: #"""
            var cache: Int = 0
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM100: @Guarded can only be attached to a function or method",
                    line: 1,
                    column: 1,
                    severity: .error
                )
            ]
        )
    }

    @Test func mutatingMethodIsRefused() {
        assertGuardedExpansion(
            #"""
            struct Counter {
                @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
                mutating func _bump() {
                    count += 1
                }
            }
            """#,
            expandedSource: #"""
            struct Counter {
                mutating func _bump() {
                    count += 1
                }
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM104: @Guarded cannot wrap a mutating, consuming, or borrowing method (the guarded body cannot faithfully capture 'self' under that ownership — mutating would capture it inout across the async gate) — call Sentinel.guardAction by hand for this function",
                    line: 3,
                    column: 5,
                    severity: .error
                )
            ]
        )
    }

    @Test func inoutParameterIsRefused() {
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [], inputs: [.trusted])
            func _fill(buffer: inout [UInt8]) {
                buffer.append(0)
            }
            """#,
            expandedSource: #"""
            func _fill(buffer: inout [UInt8]) {
                buffer.append(0)
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM103: @Guarded cannot forward this parameter (inout/consuming/borrowing, variadic, parameter packs, @autoclosure, property-wrapped or otherwise attributed, and unnamed parameters are not supported) — call Sentinel.guardAction by hand for this function",
                    line: 2,
                    column: 12,
                    severity: .error
                )
            ]
        )
    }

    @Test func optionalTaintedParameterIsRefusedFailClosed() {
        // `Tainted<String>?` would otherwise be treated as a PLAIN parameter:
        // gated as trusted and printed into the summary. Refusing is the
        // fail-closed behavior.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [.externalSideEffect])
            func _forward(body: Tainted<String>?) async throws {
                try await push(body)
            }
            """#,
            expandedSource: #"""
            func _forward(body: Tainted<String>?) async throws {
                try await push(body)
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM106: @Guarded can derive trust only from parameters typed exactly 'Tainted<...>', unqualified — optional, collection, or nested Tainted parameters would be silently treated as trusted, and a qualified 'AnyBase.Tainted' could be an imposter type reporting its own trust (Sentinel's own Tainted is only reachable unqualified: the Sentinel type shadows the module name), so both are refused instead (fail closed). Restructure the parameter or call Sentinel.guardAction by hand",
                    line: 2,
                    column: 21,
                    severity: .error
                )
            ]
        )
    }

    @Test func reservedWordWrapperNameIsRefused() {
        // '_for' would derive the wrapper name 'for' — generated code the
        // parser itself rejects. Refused up front with a rename instruction.
        assertGuardedExpansion(
            #"""
            @Guarded(capabilities: [], inputs: [.trusted])
            func _for() async throws {
                work()
            }
            """#,
            expandedSource: #"""
            func _for() async throws {
                work()
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM102: cannot derive a wrapper name from '_for' — the derived name must be an ordinary identifier that is not a reserved word (a leading underscore names the wrapper by dropping it: '_send' generates 'send', so '_for' would generate the unusable 'for'; any other name gains a prefix: 'send' generates 'guardedSend'). Rename the function",
                    line: 2,
                    column: 6,
                    severity: .error
                )
            ]
        )
    }

    @Test func interpolatedIntentIsRefused() {
        assertGuardedExpansion(
            #"""
            @Guarded(intent: "run-\(id)", capabilities: [], inputs: [.trusted])
            func _run() async throws {
                work()
            }
            """#,
            expandedSource: #"""
            func _run() async throws {
                work()
            }
            """#,
            diagnostics: [
                DiagnosticSpec(
                    message: "SENTM105: 'intent:' must be a plain string literal (no interpolation) so the audit name is a compile-time constant",
                    line: 1,
                    column: 18,
                    severity: .error
                )
            ]
        )
    }

    // MARK: Plugin ↔ runtime name sync

    @Test func capabilityNamesMatchRuntime() {
        // The plugin deliberately does not link the runtime library, so its
        // name table could silently drift from Sentinel.Capability. This map
        // fails to COMPILE if a plugin name loses its runtime counterpart,
        // and fails the count check if a runtime-known name is missing here.
        let runtime: [CapabilityName: Capability] = [
            .readsPrivateData: .readsPrivateData,
            .consumesUntrustedContent: .consumesUntrustedContent,
            .externalSideEffect: .externalSideEffect,
            .mutatesLocalState: .mutatesLocalState,
            .financialTransaction: .financialTransaction,
            .crossUserAccess: .crossUserAccess,
            .irreversible: .irreversible,
        ]
        #expect(runtime.count == CapabilityName.allCases.count)

        // The runtime's rendering table (Capability.componentNames, used by
        // explain traces / diagnostics / enriched errors) must agree with the
        // same vocabulary: every single-flag set renders as exactly its
        // member name, so all three name tables stay in lockstep.
        for (name, capability) in runtime {
            #expect(capability.componentNames == [name.rawValue])
        }

        // The reverse direction: a capability ADDED to the runtime cannot
        // hide from the plugin. Every representable bit that renders under a
        // name (rather than "unrecognized(0x…)") is a runtime-known flag and
        // must exist in the plugin's table — a new Capability member fails
        // here until CapabilityName (and the scanner tables, if the new
        // capability has detectable signals) learn it.
        for bit in 0..<Int.bitWidth {
            let names = Capability(rawValue: 1 << bit).componentNames
            for name in names where !name.hasPrefix("unrecognized(") {
                #expect(
                    CapabilityName(rawValue: name) != nil,
                    "runtime capability '\(name)' is unknown to the macro plugin")
            }
        }

        let trifectaNames = CapabilityName.compounds["lethalTrifecta"]
        #expect(trifectaNames == [.readsPrivateData, .consumesUntrustedContent, .externalSideEffect])
        let trifecta = (trifectaNames ?? []).reduce(Capability()) { acc, name in
            acc.union(runtime[name] ?? Capability())
        }
        #expect(trifecta == .lethalTrifecta)
    }
}
#endif
