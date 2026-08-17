// SPDX-License-Identifier: Apache-2.0
//
//  RegisterFreshnessTests.swift
//  Tainlock
//
//  REGISTER.md is the document an external auditor reads first: the honest
//  DEFENDED / MITIGATED / KNOWN-GAP statement. It is hand-written, because the
//  control-level judgements in it are not derivable from the corpus — but its
//  GAP list is, and a hand-written gap list is exactly the kind of thing that
//  goes stale the first time someone adds a case and forgets.
//
//  A gap an auditor cannot see is not an honest gap. So this suite asserts the
//  one direction that matters: every gap the corpora declare must be NAMED in
//  the register. It deliberately does not assert the converse — the register
//  may legitimately name structural gaps (G1–G6) that no corpus case encodes.
//

import Foundation
import Testing
@testable import TainlockTestKit

@Suite("REGISTER.md — the published gap list cannot drift from the corpora")
struct RegisterFreshnessTests {

    /// The repo root, derived from this file's location. Returns `nil` when the
    /// register is absent — a consumer who vendored only `Sources/` has nothing
    /// to check, and that is not a failure.
    private func registerText() -> String? {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()   // TainlockTests
            .deletingLastPathComponent()   // Tests
            .deletingLastPathComponent()   // repo root
        return try? String(contentsOf: root.appendingPathComponent("REGISTER.md"),
                           encoding: .utf8)
    }

    @Test("Every knownGap attack case is named in the register")
    func attackGapsArePublished() throws {
        guard let register = registerText() else {
            Issue.record("REGISTER.md not found; skipping the freshness check")
            return
        }
        let gaps = AttackCase.corpus.filter { $0.defenseStatus == .knownGap }
        // A corpus with no gaps would make this vacuous, and this project's
        // whole posture is that a gapless corpus is lying.
        #expect(!gaps.isEmpty, "the corpus declares no knownGap cases at all")
        for gap in gaps {
            #expect(register.contains(gap.id),
                    "\(gap.id) is a knownGap the register does not name — add it to REGISTER.md")
        }
    }

    @Test("Every not-fully-defended egress case is named in the register")
    func egressGapsArePublished() throws {
        guard let register = registerText() else {
            Issue.record("REGISTER.md not found; skipping the freshness check")
            return
        }
        for egress in EgressCase.corpus where egress.defenseStatus != .defended {
            #expect(register.contains(egress.id),
                    "\(egress.id) is not fully defended and the register does not name it")
        }
    }
}
