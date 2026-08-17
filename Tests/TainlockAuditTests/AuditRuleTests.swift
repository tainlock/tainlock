// SPDX-License-Identifier: Apache-2.0
//
//  AuditRuleTests.swift
//  TainlockAuditTests
//
//  Fixture-driven proof that each TLKA rule fires on its misuse pattern
//  and stays silent on the sanctioned alternative. The fixtures under
//  Fixtures/ are real files (excluded from compilation) so the same corpus
//  serves these tests AND the CI vacuity check that runs the tool binary
//  against them.
//
//  THE INVARIANTS UNDER TEST (here and in AuditRobustnessTests):
//    I1  Determinism: same source + path → identical findings, identical
//        rendered bytes. No clock, locale, or environment enters a report;
//        TLKA100 reasons are built from stable error domain+code, never
//        localizedDescription. File keys are caller-supplied: root-relative
//        under --root, absolute (by documented fallback) outside it.
//    I2  Bounded input: no file over AuditInputBudget.maxUTF8Bytes is ever
//        parsed — and the refusal is a TLKA100 finding, never a silent
//        skip and never a partial scan (no truncation boundary exists to
//        game).
//    I3  Never guess: an unresolvable capabilities expression suppresses
//        the capability rules at that site rather than firing on a guess.
//    I4  Hint honesty: every rule finding tells the reader to verify;
//        no output ever claims verification or safety.
//    I5  Robustness: pathological Unicode, degenerate graphemes, and
//        arbitrary garbage never crash the audit or produce out-of-range
//        locations; identical findings deduplicate, distinct ones never
//        merge.
//    I6  Read-only: auditing a file does not change its bytes.
//

import Foundation
import TainlockAuditCore
import Testing

/// Locate the fixture corpus relative to this test file.
func fixtureURL(_ relative: String) -> URL {
    URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .appendingPathComponent("Fixtures")
        .appendingPathComponent(relative)
}

func auditFixture(_ relative: String) -> [AuditFinding] {
    SourceAudit.audit(fileAt: fixtureURL(relative), relativePath: relative)
}

@Suite("TLKA rules fire on their fixtures and only there")
struct AuditRuleTests {

    @Test("TLKA001: undeclared capability at a guard site")
    func undeclaredCapability() throws {
        let findings = auditFixture("Misuse/UndeclaredCapability.swift")
        #expect(findings.map(\.code) == ["TLKA001"])
        let finding = try #require(findings.first)
        #expect(finding.severity == .warning)
        #expect(finding.evidence.contains("dataTask"))
        #expect(finding.message.contains("verify") || finding.message.contains("Verify"))
    }

    @Test("TLKA002: identity declassify in every spelling; real parse silent")
    func identityDeclassify() {
        let findings = auditFixture("Misuse/IdentityDeclassify.swift")
        #expect(findings.map(\.code) == Array(repeating: "TLKA002", count: 4))
        #expect(findings.allSatisfy { $0.severity == .error })
        // One hit per laundering spelling, none for the strict parse.
        #expect(findings.map(\.line) == [7, 8, 9, 10])
    }

    @Test("TLKA003: trifecta without budget, compound and explicit legs")
    func trifectaWithoutBudget() {
        let findings = auditFixture("Misuse/TrifectaNoBudget.swift")
        #expect(findings.map(\.code) == ["TLKA003", "TLKA003"])
        // The bounded variant with budget: must stay silent.
        #expect(findings.allSatisfy { $0.line < 25 })
    }

    @Test("TLKA004: unsafeValue into a persistence sink; envelope silent")
    func rawPersistence() {
        let findings = auditFixture("Misuse/RawPersistence.swift")
        #expect(findings.map(\.code) == ["TLKA004", "TLKA004"])
        #expect(Set(findings.map(\.evidence)) == ["set", "write"])
    }

    @Test("TLKA005: unguarded AppIntent.perform(); gated body and non-intent silent")
    func unguardedPerform() throws {
        let findings = auditFixture("Misuse/UnguardedPerform.swift")
        #expect(findings.map(\.code) == ["TLKA005"])
        let finding = try #require(findings.first)
        #expect(finding.evidence.contains("URLSession"))
    }

    @Test("TLKA006/007: destructive intents and the locked-device surface")
    func lockedDeviceExposure() throws {
        let findings = auditFixture("Misuse/LockedDeviceIntent.swift")
        // File order: DeleteArchiveIntent (nothing declared → 006),
        // PayInvoiceIntent (explicit .alwaysAllowed → 006),
        // ArchiveMailboxIntent (.requiresAuthentication → 007),
        // TransferFundsIntent (extension-declared .requiresAuthentication →
        // 007: an extension's policy is READ, not merely used to suppress).
        // Everything else in the fixture — the sanctioned local-auth
        // declaration (static let, and `class var` in a class, which
        // satisfies the protocol's static requirement), the non-intent
        // helper, the non-destructive intent, both never-guess shapes, the
        // extension-declared local-auth, and the perform()-in-extension
        // blind spot (pinned: the collector reads no extension bodies, so a
        // conformance whose capabilities live in an extension earns no hint
        // — ASSUMPTIONS.md A20 names it) — must stay silent.
        #expect(findings.map(\.code) == ["TLKA006", "TLKA006", "TLKA007", "TLKA007"])
        for finding in findings {
            #expect(finding.severity == .warning)
            #expect(finding.message.lowercased().contains("verify"))
        }
        let undeclared = try #require(findings.first)
        #expect(undeclared.message.contains("locked-device"))
        #expect(undeclared.evidence.contains("irreversible"))
        let crossDevice = try #require(findings.last)
        #expect(crossDevice.message.contains("requiresLocalDeviceAuthentication"))
    }

    @Test("clean fixture: zero findings")
    func cleanFixture() {
        #expect(auditFixture("Clean/CleanIntent.swift").isEmpty)
    }

    @Test("I3 never guess: dynamic capabilities suppress the capability rules")
    func dynamicCapabilitiesSuppress() {
        let source = """
            func f(tainlock: Tainlock, caps: Capability) async throws {
                try await tainlock.guardAction(
                    intent: "x", capabilities: caps, inputs: [.untrusted],
                    summary: "?") { _ in
                    _ = URLSession.shared
                }
            }
            """
        #expect(SourceAudit.audit(source: source, path: "dynamic.swift").isEmpty)
    }

    @Test("TLKA001 scoping: a nested gate's signals belong to the nested gate")
    func nestedGuardSignalsAreScoped() {
        let source = """
            func f(tainlock: Tainlock) async throws {
                try await tainlock.guardAction(
                    intent: "outer", capabilities: [.readsPrivateData],
                    inputs: [.userProvided], summary: "?") { _ in
                    try await tainlock.guardAction(
                        intent: "inner", capabilities: [.externalSideEffect],
                        inputs: [.untrusted], summary: "?") { _ in
                        _ = URLSession.shared
                    }
                }
            }
            """
        // The inner gate declares .externalSideEffect, so URLSession is
        // covered where it occurs; the outer site must not re-flag it.
        #expect(SourceAudit.audit(source: source, path: "nested.swift").isEmpty)
    }

    @Test("TLKA001: a nested-gate mention cannot shadow the same API undeclared outside it")
    func nestedMentionDoesNotShadowOuterUse() {
        // Regression (found by adversarial review): first-occurrence dedup
        // recorded only the URLSession INSIDE the nested gate; the nested-
        // range filter then dropped it, hiding the outer, undeclared use.
        let source = """
            func f(tainlock: Tainlock) async throws {
                try await tainlock.guardAction(
                    intent: "outer", capabilities: [.readsPrivateData],
                    inputs: [.untrusted], summary: "?") { _ in
                    try await tainlock.guardAction(
                        intent: "inner", capabilities: [.externalSideEffect],
                        inputs: [.untrusted], summary: "?") { _ in
                        _ = URLSession.shared
                    }
                    _ = URLSession.shared
                }
            }
            """
        let findings = SourceAudit.audit(source: source, path: "shadow.swift")
        #expect(findings.map(\.code) == ["TLKA001"])
        #expect(findings.first?.line == 10)
    }

    @Test("TLKA003: a literal 'budget: nil' is absence, not a budget")
    func nilBudgetIsAbsence() {
        // Regression (found by adversarial review).
        let source = """
            func g(tainlock: Tainlock) async throws {
                try await tainlock.guardAction(
                    intent: "x", capabilities: .lethalTrifecta,
                    inputs: [.untrusted], budget: nil, summary: "?") { _ in
                    await Mailer.send()
                }
            }
            """
        let findings = SourceAudit.audit(source: source, path: "nilbudget.swift")
        #expect(findings.map(\.code) == ["TLKA003"])
    }

    @Test("TLKA005: a helper type nested inside an intent is not itself an intent")
    func nestedHelperTypeIsNotAnIntent() {
        // Regression (found by adversarial review): the conformance walk
        // must stop at the innermost enclosing type, not climb to the
        // intent that happens to contain it.
        let source = """
            import AppIntents
            struct ShareIntent: AppIntent {
                struct Uploader {
                    func perform() async throws {
                        _ = URLSession.shared
                    }
                }
                func perform() async throws -> some IntentResult { .result() }
            }
            """
        #expect(SourceAudit.audit(source: source, path: "helper.swift").isEmpty)
    }

    @Test("TLKA005: the module-qualified @TainlockMacros.Guarded silences the rule too")
    func qualifiedGuardedAttributeSilences() {
        // Regression (found by adversarial review): only the bare `@Guarded`
        // spelling was recognized, so correctly guarded code that qualified
        // the attribute still drew the hint — exactly the wrong-warning
        // noise the tool refuses.
        let source = """
            import AppIntents
            import TainlockMacros
            struct ShareIntent: AppIntent {
                @TainlockMacros.Guarded(capabilities: [.externalSideEffect])
                func perform() async throws -> some IntentResult {
                    _ = URLSession.shared
                    return .result()
                }
            }
            """
        #expect(SourceAudit.audit(source: source, path: "qualifiedguarded.swift").isEmpty)
    }

    @Test("TLKA002 does not fire on a named transform it cannot see into")
    func namedTransformIsInvisibleNotGuessed() {
        let source = """
            func f(t: Tainted<String>) throws {
                _ = try declassify(t, reason: "parser elsewhere", via: strictParse)
            }
            """
        #expect(SourceAudit.audit(source: source, path: "named.swift").isEmpty)
    }

    @Test("I4 honesty: every rule summary and finding message is hint-phrased")
    func honestPhrasing() {
        let forbidden = ["verified safe", "guaranteed safe", "proves", "proof of misuse"]
        for rule in AuditRule.allCases {
            let summary = rule.summary.lowercased()
            for phrase in forbidden {
                #expect(!summary.contains(phrase), "rule \(rule.rawValue)")
            }
        }
        let allFindings = ["Misuse/UndeclaredCapability.swift",
                           "Misuse/IdentityDeclassify.swift",
                           "Misuse/TrifectaNoBudget.swift",
                           "Misuse/RawPersistence.swift",
                           "Misuse/UnguardedPerform.swift",
                           "Misuse/LockedDeviceIntent.swift"].flatMap(auditFixture)
        #expect(!allFindings.isEmpty)
        for finding in allFindings {
            let message = finding.message.lowercased()
            for phrase in forbidden {
                #expect(!message.contains(phrase), "finding \(finding.code)")
            }
            // Every rule hint carries a verification cue or names its limit.
            #expect(message.contains("verif") || message.contains("cousin"),
                    "finding \(finding.code) lacks a verify cue")
        }
    }

    @Test("TLKA002: a foreign member .declassify is not Tainlock's; the qualified spelling is")
    func declassifySpellingDiscipline() {
        // Regression (found by adversarial review): `cache.declassify` is
        // somebody else's API — Tainlock's declassify is a free function.
        let foreign = """
            func h(cache: MyCache) {
                let v = cache.declassify("key") { $0 }
                _ = v
            }
            """
        #expect(SourceAudit.audit(source: foreign, path: "foreign.swift").isEmpty)

        let qualified = """
            func h(t: Tainted<String>) throws {
                let v = try Tainlock.declassify(t, reason: "x") { $0 }
                _ = v
            }
            """
        #expect(SourceAudit.audit(source: qualified, path: "qualified.swift")
            .map(\.code) == ["TLKA002"])
    }

    @Test("hostile filenames and messages are print-safe: control scalars never reach a report")
    func findingFieldsArePrintSafe() {
        // Regression (found by adversarial review): a filename carrying
        // terminal escapes flowed verbatim into the human rendering.
        let finding = AuditFinding(
            code: "TLKA100", severity: .warning,
            message: "File was NOT scanned: unreadable (\u{1B}]0;pwned\u{07}name.swift)",
            file: "evil\u{1B}]0;pwned\u{07}name.swift", line: 1, column: 1,
            evidence: "e\u{0000}vil")
        for field in [finding.message, finding.file, finding.evidence] {
            #expect(!field.unicodeScalars.contains { scalar in
                scalar.properties.generalCategory == .control
                    || scalar.properties.generalCategory == .format
            })
        }
        #expect(finding.file.contains("name.swift"))
    }

    @Test("I6 read-only: auditing a fixture leaves its bytes unchanged")
    func auditDoesNotModifySources() throws {
        let url = fixtureURL("Misuse/IdentityDeclassify.swift")
        let before = try Data(contentsOf: url)
        _ = SourceAudit.audit(fileAt: url, relativePath: "x.swift")
        let after = try Data(contentsOf: url)
        #expect(before == after)
    }
}
