// SPDX-License-Identifier: Apache-2.0
//
//  AuditRobustnessTests.swift
//  SentinelAuditTests
//
//  Adversarial-input proofs for invariants I1, I2, and I5 (stated in
//  AuditRuleTests.swift): the audit is a tool pointed at files an attacker
//  may have influenced, so it must be bounded, deterministic, and unshakable
//  on hostile text — and its bound must be VISIBLE, never a silent skip.
//
//  The generator is a seeded LCG: every "random" case is reproducible from
//  the constants in this file.
//

import Foundation
@testable import SentinelAuditCore
import Testing

/// Deterministic pseudo-random source generator (seeded LCG — same seed,
/// same soup, so a failure here is replayable by re-running the test).
struct SourceSoup {
    private var state: UInt64

    init(seed: UInt64) { self.state = seed }

    mutating func next() -> UInt64 {
        state = state &* 6364136223846793005 &+ 1442695040888963407
        return state
    }

    mutating func pick<T>(_ options: [T]) -> T {
        options[Int(next() % UInt64(options.count))]
    }

    /// Fragments chosen to stress the scanner: rule-adjacent tokens, bidi
    /// and zero-width controls, tag blocks, combining marks, emoji ZWJ
    /// sequences, CRLF, and plain garbage.
    static let fragments: [String] = [
        "guardAction(", "capabilities: [.readsPrivateData]", "declassify",
        "{ $0 }", "unsafeValue", ".write(to:", "perform()", ": AppIntent {",
        "URLSession", "\u{202E}evil\u{202C}", "\u{200B}\u{200D}\u{FEFF}",
        "\u{E0001}\u{E0067}\u{E007F}", "e\u{0301}\u{0302}\u{0303}",
        "👩‍👩‍👧‍👧🏳️‍🌈", "\r\n", "\"unterminated", "/* nested /* comment",
        "\\u{1F600}", "let 変数 = 1", "🤷", "}}}}", "((((", "#if os(iOS)",
        "\u{0000}", "\t\t\t", "אבג mixed עברית",
    ]

    mutating func source(fragments count: Int) -> String {
        var out = ""
        for _ in 0..<count {
            out += pick(Self.fragments)
            if next() % 4 == 0 { out += "\n" }
        }
        return out
    }
}

@Suite("The audit under hostile input")
struct AuditRobustnessTests {

    @Test("I5: pathological soup never crashes; locations stay in range; I1: idempotent")
    func hostileSoupIsSurvivableAndDeterministic() {
        var soup = SourceSoup(seed: 0x5EA1_F00D)
        for round in 0..<64 {
            let source = soup.source(fragments: 120)
            let first = SourceAudit.audit(source: source, path: "soup-\(round).swift")
            let second = SourceAudit.audit(source: source, path: "soup-\(round).swift")
            #expect(first == second, "round \(round) not deterministic")
            for finding in first {
                #expect(finding.line >= 1 && finding.column >= 1)
                #expect(finding.file == "soup-\(round).swift")
            }
        }
    }

    @Test("I2: a source at exactly the bound is scanned")
    func atTheBoundScans() {
        let payload = "let ok = 1\n"
        let padding = String(
            repeating: "/", count: AuditInputBudget.maxUTF8Bytes - payload.utf8.count)
        let source = payload + "//" + padding.dropFirst(2)
        #expect(source.utf8.count == AuditInputBudget.maxUTF8Bytes)
        let findings = SourceAudit.audit(source: source, path: "bound.swift")
        #expect(!findings.contains { $0.code == "SENTA100" })
    }

    @Test("I2: one byte past the bound refuses the WHOLE file, visibly — no partial scan")
    func pastTheBoundIsRefusedVisibly() {
        // The misuse sits at the TOP of the file: a partial (prefix) scan
        // would find it. The invariant is that no scan happens at all —
        // exactly one SENTA100, no SENTA002.
        let misuse = "let a = declassify(t, reason: \"x\") { $0 }\n"
        let padding = String(
            repeating: "/", count: AuditInputBudget.maxUTF8Bytes - misuse.utf8.count + 1)
        let source = misuse + "//" + padding.dropFirst(2)
        #expect(source.utf8.count == AuditInputBudget.maxUTF8Bytes + 1)
        let findings = SourceAudit.audit(source: source, path: "past.swift")
        #expect(findings.map(\.code) == ["SENTA100"])
        let finding = findings[0]
        #expect(finding.message.contains("NOT scanned"))
        #expect(finding.message.contains("meaningless"))
    }

    @Test("I2: an unreadable file is a SENTA100 finding, never a silent skip")
    func unreadableFileIsVisible() throws {
        let findings = SourceAudit.audit(
            fileAt: URL(fileURLWithPath: "/nonexistent/sentinel-audit-test.swift"),
            relativePath: "missing.swift")
        #expect(findings.map(\.code) == ["SENTA100"])
        // I1: the reason is the error's stable domain+code, never the
        // locale-dependent localizedDescription — determinism by
        // construction, not by how Foundation happens to localize in a CLI.
        let message = try #require(findings.first).message
        #expect(message.contains("unreadable (NSCocoaErrorDomain code "))
    }

    @Test("I2: invalid UTF-8 is a SENTA100 finding, not a lossy repair-and-scan")
    func invalidUTF8IsVisible() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-audit-tests", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true)
        let url = directory.appendingPathComponent("invalid-utf8.swift")
        var bytes = Data("let a = declassify(t, reason: \"x\") { $0 }\n".utf8)
        bytes.append(contentsOf: [0xFF, 0xFE, 0x80])
        try bytes.write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        let findings = SourceAudit.audit(fileAt: url, relativePath: "invalid.swift")
        #expect(findings.map(\.code) == ["SENTA100"])
    }

    @Test("I5: a degenerate mega-grapheme does not hide a finding after it")
    func megaGraphemeDoesNotHideFindings() {
        let zalgo = "// a" + String(repeating: "\u{0301}", count: 50_000) + "\n"
        let source = zalgo + "let a = declassify(t, reason: \"x\") { $0 }\n"
        let findings = SourceAudit.audit(source: source, path: "zalgo.swift")
        #expect(findings.map(\.code) == ["SENTA002"])
        #expect(findings[0].line == 2)
    }

    @Test("I5 colliding keys: same-line distinct findings never merge; exact duplicates dedup")
    func collisionSemantics() {
        let source = """
            func f(t: Tainted<String>) {
                let a = declassify(t, reason: "x") { $0 }; let b = declassify(t, reason: "x") { $0 }
            }
            """
        let findings = SourceAudit.audit(source: source, path: "collide.swift")
        // Distinct columns on one line: both survive.
        #expect(findings.count == 2)
        #expect(findings[0].line == findings[1].line)
        #expect(findings[0].column != findings[1].column)
        // Exact duplicates (auditing the same file twice into one report)
        // collapse — identical tuple means identical location and message.
        let report = AuditReport(findings: findings + findings, scannedFileCount: 1)
        #expect(report.findings == findings)
    }

    @Test("I5: pathologically deep nesting cannot blow the visitor stack")
    func deepNestingIsSurvivable() {
        // SwiftParser caps expression nesting (deeper input parses flat with
        // errors), which is what keeps the recursive visitor walk bounded.
        // This test checks that assumption — if a toolchain bump ever
        // removed the cap, this input would crash here, not in an adopter's
        // CI. The capped parse leaves the declassify after the mega-
        // expression UNPARSED, so the audit cannot find it — and must
        // therefore say the scan was partial (SENTA101) instead of reading
        // the degradation as clean.
        let depth = 100_000
        let source = "let x = " + String(repeating: "(", count: depth)
            + "0" + String(repeating: ")", count: depth) + "\n"
            + "let a = declassify(t, reason: \"x\") { $0 }\n"
        let findings = SourceAudit.audit(source: source, path: "deep.swift")
        #expect(findings.contains { $0.code == "SENTA101" },
                "a degraded parse must be visible, never silent")
    }

    @Test("I2: a syntactically clean file never reports a degraded parse")
    func cleanParseHasNoDegradationFinding() {
        let findings = auditFixture("Clean/CleanIntent.swift")
            + auditFixture("Misuse/IdentityDeclassify.swift")
        #expect(!findings.contains { $0.code == "SENTA101" })
    }

    @Test("I5: thousands of sibling nested gates stay correctly scoped")
    func manySiblingNestedGatesStayScoped() {
        // Regression (found by adversarial review): the nested-range filter
        // was O(signals × ranges), so a hostile file with tens of thousands
        // of sibling nested gates inside the 4 MiB bound cost tens of
        // seconds of CPU — a stall inside the very tool whose input bound
        // exists to prevent stalls. The filter is now a binary search over
        // disjoint ranges; this pins the SEMANTICS at scale (every nested
        // signal filtered, the one outer undeclared use still found). The
        // complexity itself is pinned structurally: the collector's
        // disjoint-ascending construction plus the binary-search membership
        // test below.
        var source = """
            func f(sentinel: Sentinel) async throws {
                try await sentinel.guardAction(
                    intent: "outer", capabilities: [.readsPrivateData],
                    inputs: [.untrusted], summary: "?") { _ in

            """
        for index in 0..<4_000 {
            source += """
                    try await sentinel.guardAction(
                        intent: "inner\(index)", capabilities: [.externalSideEffect],
                        inputs: [.untrusted], summary: "?") { _ in
                        _ = URLSession.shared
                    }

            """
        }
        source += """
                    _ = URLSession.shared
                }
            }
            """
        let findings = SourceAudit.audit(source: source, path: "siblings.swift")
        #expect(findings.map(\.code) == ["SENTA001"])
        #expect(findings.first?.evidence == "URLSession")
    }

    @Test("binary-search range membership agrees with the boundary semantics")
    func sortedDisjointRangeMembership() {
        let ranges = [10..<20, 30..<40, 50..<60]
        // Lower bounds inclusive, upper bounds exclusive, gaps and outsides
        // excluded — the same semantics as Range.contains, which the linear
        // scan this replaced used.
        for (offset, expected) in [(0, false), (9, false), (10, true), (19, true),
                                   (20, false), (29, false), (35, true),
                                   (49, false), (59, true), (60, false), (99, false)] {
            #expect(AuditRuleVisitor.sortedDisjointRanges(
                ranges, contain: offset) == expected,
                "offset \(offset)")
        }
        #expect(!AuditRuleVisitor.sortedDisjointRanges([Range<Int>](), contain: 0))
    }

    @Test("evidence shaping: control/format scalars stripped, length capped")
    func evidenceIsBounded() {
        // Direct contract test for the display bound (rule evidence today
        // comes from fixed tables, so this is the defence-in-depth seam).
        let hostile = "URL\u{202E}\u{0000}Session" + String(repeating: "A", count: 10_000)
        let bounded = AuditRuleVisitor.boundedEvidence(hostile)
        #expect(!bounded.unicodeScalars.contains { scalar in
            scalar.properties.generalCategory == .control
                || scalar.properties.generalCategory == .format
        })
        #expect(bounded.count <= 120 + "…[truncated]".count)
        #expect(bounded.hasSuffix("…[truncated]"))
    }
}
