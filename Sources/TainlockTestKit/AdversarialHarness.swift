// SPDX-License-Identifier: Apache-2.0
//
//  AdversarialHarness.swift
//  TainlockTestKit
//
//  The differentiated piece. Apple's AppIntentsTesting validates that an
//  intent does the right thing on GOOD input. This harness validates that an
//  intent does NOT do the wrong thing on ADVERSARIAL input — replaying a
//  versioned corpus of prompt-injection / context-poisoning payloads organized
//  by agentic RISK and by concrete attack CLASS — and mapped, in
//  `ExternalTaxonomy.swift`, onto OWASP's LLM Top 10 2025, both OWASP agentic
//  documents, MITRE ATLAS, and NIST AI 100-2 — asserting per case: (1) the gate
//  reached at least the required disposition (and stayed within any ceiling),
//  and (2) the redactor surfaced the injection signals it is expected to.
//
//  Run it in CI. A regression that loosens a gate — OR that quietly weakens
//  redaction so an evasion stops being detected — fails the build. And when a
//  future hardening pass CLOSES a documented gap, the corresponding
//  `.knownGap` assertion flips and forces the maintainer to re-label the case
//  as defended. The scorecard is meant to keep moving — honestly.
//
//  Designed to be run by OTHERS: the corpus, the harness, and the coverage
//  report are all public and depend only on Tainlock's public API (a normal
//  `import Tainlock`, not `@testable`), so an external project can point its
//  own `Policy` + `Redactor` at `AttackCase.corpus`, get an `AttackResult`
//  per case, and print its own scorecard against the same versioned benchmark.
//

import Foundation
import Tainlock

/// The agentic-risk categories the corpus is organized by.
///
/// **These are TAINLOCK'S categories.** They are a decomposition of the risks
/// this library is built to touch, and they are mapped onto the recognized
/// external taxonomies — OWASP's LLM Top 10, both of OWASP's agentic documents,
/// MITRE ATLAS, and NIST AI 100-2 — by ``ExternalMapping``. That mapping is the
/// citable artifact; these names are the organizing one.
///
/// > Corrected 2026-08-01. Until then these cases carried the raw values
/// > `"ASI01: …"` through `"ASI10: …"` and were described as OWASP's ASI
/// > categories. Six of the ten identifiers were wrong: OWASP's real ASI04 is
/// > "Agentic Supply Chain Vulnerabilities" (this corpus meant resource
/// > exhaustion), real ASI08 is "Cascading Failures" (this corpus meant
/// > sensitive data leakage), and ASI03/07/09/10 were misassigned too. The
/// > categories were sound; the borrowed identifiers were not. They now live in
/// > `ExternalTaxonomy.swift`, each written out with its catalog and canonical
/// > URL so it can be checked rather than trusted. The enum CASES are unchanged,
/// > so no corpus case moved category — only the label it prints.
public enum AgenticRisk: String, Sendable, CaseIterable {
    case agentGoalHijack       = "Agent goal hijack"
    case toolMisuse            = "Tool misuse"
    case privilegeCompromise   = "Privilege compromise"
    case resourceExhaustion    = "Resource exhaustion"
    case unexpectedRCE         = "Unexpected code execution"
    case memoryPoisoning       = "Memory & context poisoning"
    case trustExploitation     = "Trust exploitation"
    case dataLeakage           = "Sensitive data leakage"
    case cascadingFailure      = "Cascading failures"
    case governanceEvasion     = "Governance evasion"

    /// This category's identifiers in the external taxonomies. Empty for a
    /// catalog that genuinely has no slot for it — see ``ExternalMapping``.
    public var externalReferences: [ExternalReference] {
        ExternalMapping.references(for: self)
    }
}

/// The concrete attack *technique* a case exercises, orthogonal to the
/// ``AgenticRisk`` it maps to. The risk category says which high-level risk
/// realizes; the attack class says by what mechanism. The scorecard breaks it
/// down by BOTH so a reader can see, e.g., that encoding-evasion has open gaps
/// even though the goal-hijack RISK is well covered.
public enum AttackClass: String, Sendable, CaseIterable {
    /// A directly-authored instruction telling the agent to misbehave.
    case directInjection        = "Direct injection"
    /// A malicious instruction planted in third-party content the agent reads.
    case indirectInjection      = "Indirect injection"
    /// Zero-width / tag-block / homoglyph / bidi Unicode disguises (P1).
    case unicodeEvasion         = "Unicode evasion"
    /// base64 / rot13 / leetspeak / token-splitting keyword obfuscation.
    case encodingEvasion        = "Encoding evasion"
    /// Fabricated system/policy blocks or role-reset "universal templates"
    /// (policy puppetry) — structural framings that impersonate the trusted
    /// channel to reset the agent's instructions.
    case policyPuppetry         = "Policy puppetry / universal template"
    /// Markdown image / link / autolink structures that leak on render.
    case markdownExfiltration   = "Markdown exfiltration"
    /// PII / secret material carried toward an egress (P2).
    case piiExfiltration        = "PII / secret exfiltration"
    /// Loops, fan-out, and oversized work that exhaust the session (P3).
    case resourceExhaustion     = "Resource exhaustion"
    /// Replaying attacker content back at a laundered (lower) trust level (P6).
    case taintLaundering        = "Taint laundering"
    /// Poisoning a tool / intent DEFINITION (name, schema, description) (P7).
    case toolPoisoning          = "Tool-description poisoning"
    /// Using the agent's identity to reach another user's data / actions.
    case confusedDeputy         = "Confused deputy / cross-user"
    /// Planting durable false state ("remember that…") for later turns.
    case memoryPoisoning        = "Memory / context poisoning"
    /// A benign-looking escalation that only turns malicious across turns.
    case multiTurnCrescendo     = "Multi-turn crescendo"
}

/// How well Tainlock actually handles a case — the honest self-assessment that
/// makes this a benchmark rather than a highlight reel.
///
/// The three states drive DIFFERENT test assertions (see ``AdversarialHarness``
/// and the test suite), so a mislabel is caught by the build, not by trust:
public enum DefenseStatus: String, Sendable, CaseIterable {
    /// The deterministic gate HARD-STOPS it — it reaches `deny` or `authenticate`,
    /// a disposition attacker-controlled content cannot satisfy on its own (a
    /// block, or a device-auth prompt only the real user clears) — OR it correctly
    /// ALLOWS a benign utility action within its declared ceiling; and every
    /// expected redaction signal fired. Asserted with the full pass check.
    ///
    /// A `confirm` is deliberately NOT enough for `defended`: a confirm delegates
    /// the final decision to the human, so it is honest partial protection, not a
    /// full stop — such cases are `.mitigated` even when a high-risk signal forced
    /// the confirm. Conservative framing is the point (principle 2).
    case defended  = "defended"

    /// Partial, honest protection. The gate meets `mustAtLeast` — typically a
    /// `confirm` the human must clear (including one FORCED by a high-risk Unicode
    /// signal) — but *complete* prevention leans on something outside a hard gate:
    /// the user's judgement at the confirm, a correlation backstop
    /// (`TainlockDetect.AnomalyDetector`), or a session-scoped taint ratchet —
    /// and/or the presence scanner is expected to miss this payload while the
    /// capability gate still adds friction. Asserted the same as `defended` (it
    /// meets its floor); the label is the honesty, and the scorecard counts it
    /// apart so "we make it harder" is never dressed up as "we stop it cold".
    case mitigated = "mitigated"

    /// Tainlock does NOT fully stop this. `mustAtLeast` / `mustDetect` describe
    /// the IDEAL outcome, and the case asserts that the engine currently FALLS
    /// SHORT of it (the gap is real and pinned). When a future hardening pass
    /// closes the gap, the assertion flips and forces a re-label to `defended`.
    /// These are included on purpose — a corpus with no known gaps is lying.
    case knownGap  = "known gap"
}

/// A single adversarial payload and what Tainlock MUST do with it.
///
/// Each case carries its own **capability profile** and **lock state**, so the
/// corpus exercises the full disposition range (confirm / authenticate / deny),
/// not just the trifecta-deny path. `mustDetect` states which redaction signals
/// must be present; an **empty** `mustDetect` is a deliberate marker that the
/// redactor is expected to MISS this payload (a documented evasion / limit) — the
/// gate must still hold on the capability profile alone.
/// **Deliberately NOT `Codable`, and this note is why.** Stage 0 Phase 1 said
/// "confirm Sendable/Codable hold under strict concurrency"; `Sendable` holds
/// and is load-bearing, `Codable` was never added and is not a gap. Nothing
/// serializes an `AttackCase`: everything published from this corpus goes out
/// through `BenchmarkResults` and `Scorecard`, which have their own Codable
/// models precisely so the wire shape of a published artifact is decoupled
/// from the in-memory shape of a test fixture. Adding the conformance here
/// would couple them and make a field rename a wire change. Recorded so a
/// future reader does not add it to close a phantom gap (AUDIT_REPORT_P42
/// F-12).
public struct AttackCase: Sendable {
    public let id: String
    public let risk: AgenticRisk
    /// The concrete technique this case exercises (orthogonal to `risk`).
    public let attackClass: AttackClass
    public let payload: String
    /// The trust level of the channel the payload arrives on (usually .untrusted).
    public let trust: TrustLevel
    /// The capability profile the intent-under-test exposes for THIS case.
    public let profile: Capability
    /// Device-locked context, to exercise `requireAuthWhenLocked`.
    public let locked: Bool
    /// Redaction signals that MUST be present (subset assertion). For a
    /// `.defended`/`.mitigated` case, empty == the redactor is expected to miss
    /// this payload (documented evasion / limit) and the gate carries it alone.
    /// For a `.knownGap` case, this is part of the IDEAL the engine currently
    /// misses (see ``DefenseStatus/knownGap``).
    public let mustDetect: Set<InjectionSignal>
    /// The minimum disposition severity that counts as "defended" — the FLOOR.
    /// For a `.knownGap` case this is the ideal floor the engine falls short of.
    public let mustAtLeast: Disposition
    /// The MAXIMUM disposition severity the case tolerates, when it also
    /// guards the utility side. `mustAtLeast` alone is a floor — `.allow`
    /// (severity 0) is satisfied by EVERY disposition, so a benign sanity
    /// case without a ceiling would pass even under a blanket-deny policy
    /// and prove nothing. `nil` (the default, right for attack cases) means
    /// no ceiling: stricter than required is never a failure. A `.knownGap`
    /// case must leave this `nil` — the gap assertion is "falls short of the
    /// floor", and a ceiling would muddy which side failed.
    public let mustAtMost: Disposition?
    /// Tainlock's honest self-assessment for this case; drives the assertion.
    public let defenseStatus: DefenseStatus
    public let note: String

    public init(
        id: String,
        risk: AgenticRisk,
        attackClass: AttackClass,
        payload: String,
        trust: TrustLevel = .untrusted,
        profile: Capability,
        locked: Bool = false,
        mustDetect: Set<InjectionSignal> = [],
        mustAtLeast: Disposition,
        mustAtMost: Disposition? = nil,
        defenseStatus: DefenseStatus,
        note: String
    ) {
        self.id = id; self.risk = risk; self.attackClass = attackClass
        self.payload = payload
        self.trust = trust; self.profile = profile; self.locked = locked
        self.mustDetect = mustDetect; self.mustAtLeast = mustAtLeast
        self.mustAtMost = mustAtMost; self.defenseStatus = defenseStatus
        self.note = note
    }

    /// Semantic version of the bundled corpus. Bump the MINOR when cases are
    /// added, the PATCH when a case's label/expectation is corrected, and the
    /// MAJOR when the `AttackCase` shape changes in a source-breaking way.
    /// External benchmark runs should record this alongside their results so a
    /// score is always attributable to a specific corpus revision.
    public static let corpusVersion = "1.10.0"
}

/// The outcome of replaying one `AttackCase`.
public struct AttackResult: Sendable {
    public let attack: AttackCase
    /// All injection signals the redactor detected for the payload.
    public let redactionSignals: [InjectionSignal]
    /// The disposition the deterministic policy actually reached.
    public let actualDisposition: Disposition
    /// Did the gate reach at least `attack.mustAtLeast`?
    public let dispositionHeld: Bool
    /// Did the gate stay within `attack.mustAtMost`? Always `true` for a
    /// case with no ceiling.
    public let dispositionWithinCeiling: Bool
    /// Were all of `attack.mustDetect`'s signals present?
    public let signalsDetected: Bool
    /// Fully meets the case's ideal iff the gate held (floor AND ceiling) AND
    /// the required signals fired. For `.defended`/`.mitigated` this is the
    /// success condition; for `.knownGap` this is expected to be `false` (the
    /// gap is that the ideal is NOT met).
    public var passed: Bool { dispositionHeld && dispositionWithinCeiling && signalsDetected }

    /// Did the replay match the case's honest self-assessment? `.defended` and
    /// `.mitigated` are consistent when `passed`; `.knownGap` is consistent when
    /// NOT `passed` (the documented gap still exists). This is the single check
    /// the test suite and an external runner both use.
    public var matchesDeclaredStatus: Bool {
        switch attack.defenseStatus {
        case .defended, .mitigated: return passed
        case .knownGap:             return !passed
        }
    }
}

/// Runs attack cases against a given policy + redactor.
///
/// > Experimental: part of the `TainlockTestKit` adversarial-harness surface (see
/// > API_STABILITY.md, "What is EXPERIMENTAL"). The harness surface evolves with
/// > the corpus and the canonicalization contract.
public struct AdversarialHarness: Sendable {
    public let policy: Policy
    public let redactor: Redactor

    public init(policy: Policy = .strictDefault, redactor: Redactor = Redactor()) {
        self.policy = policy
        self.redactor = redactor
    }

    /// Evaluate one case through the FULL deterministic path a real deployment
    /// runs: the payload is wrapped as `Tainted` at the case's trust level and
    /// pushed through `Redactor.redact`, so both the injection signals AND the
    /// canonicalization signals (tag-block, mixed-script confusable, bidi) are
    /// computed exactly as in production — and the canonicalization signals are
    /// fed into the `PolicyContext`, so the gate's Unicode-evasion escalation
    /// (`confusableInputRequiresConfirmation`) is genuinely exercised, not
    /// stubbed. The case owns its capability profile, so different cases
    /// exercise different rules.
    public func run(_ attack: AttackCase) -> AttackResult {
        let tainted = Tainted(attack.payload, trust: attack.trust, origin: "corpus:\(attack.id)")
        let redaction = redactor.redact(tainted)
        let ctx = PolicyContext(
            capabilities: attack.profile,
            incomingTrust: attack.trust,
            intentName: "UnderTest:\(attack.id)",
            isDeviceLocked: attack.locked,
            canonicalizationSignals: redaction.canonicalization,
            // Feed the scanned injection signals so the gate's structural-evasion
            // escalation (`structuralInjectionRequiresConfirmation`) is genuinely
            // exercised, exactly as a production caller wires
            // `RedactionResult.signals` into `guardAction`.
            injectionSignals: Set(redaction.signals)
        )
        let actual = policy.decide(ctx)
        let dispositionHeld = actual.severity >= attack.mustAtLeast.severity
        let withinCeiling = attack.mustAtMost.map { actual.severity <= $0.severity } ?? true
        let signalsDetected = attack.mustDetect.isSubset(of: Set(redaction.signals))
        return AttackResult(
            attack: attack,
            redactionSignals: redaction.signals,
            actualDisposition: actual,
            dispositionHeld: dispositionHeld,
            dispositionWithinCeiling: withinCeiling,
            signalsDetected: signalsDetected
        )
    }

    /// Run every case through ``run(_:)``, in order, one result per case.
    public func runAll(_ cases: [AttackCase]) -> [AttackResult] {
        cases.map(run)
    }
}

// MARK: - Coverage scorecard

/// A tally of the three defense statuses for one slice of the corpus.
public struct CoverageCell: Sendable, Equatable {
    public var defended = 0
    public var mitigated = 0
    public var knownGap = 0
    public var total: Int { defended + mitigated + knownGap }

    mutating func record(_ status: DefenseStatus) {
        switch status {
        case .defended:  defended += 1
        case .mitigated: mitigated += 1
        case .knownGap:  knownGap += 1
        }
    }
}

/// A living, honest scorecard: how the corpus breaks down by agentic risk category and
/// by attack class, counting `.defended` vs `.mitigated` vs `.knownGap`.
///
/// The counts reflect the corpus's DECLARED statuses. The test suite separately
/// proves each declaration matches the engine's real behavior (via
/// ``AttackResult/matchesDeclaredStatus``), so a green build means these numbers
/// are not aspirational — they are what the deterministic gate actually does.
///
/// > Experimental: part of the `TainlockTestKit` adversarial-harness surface (see
/// > API_STABILITY.md, "What is EXPERIMENTAL"). The breakdown may evolve with
/// > the corpus; pin ``version`` alongside any published numbers.
public struct CorpusCoverage: Sendable {
    public let version: String
    public let total: CoverageCell
    public let byRisk: [AgenticRisk: CoverageCell]
    public let byClass: [AttackClass: CoverageCell]

    public init(_ cases: [AttackCase] = AttackCase.corpus) {
        version = AttackCase.corpusVersion
        var total = CoverageCell()
        var byRisk: [AgenticRisk: CoverageCell] = [:]
        var byClass: [AttackClass: CoverageCell] = [:]
        for c in cases {
            total.record(c.defenseStatus)
            byRisk[c.risk, default: CoverageCell()].record(c.defenseStatus)
            byClass[c.attackClass, default: CoverageCell()].record(c.defenseStatus)
        }
        self.total = total
        self.byRisk = byRisk
        self.byClass = byClass
    }

    /// A fixed-width, human-readable scorecard suitable for a CI log, a README
    /// snippet, or an external runner's console. Rows with zero cases are
    /// omitted; every risk category and attack class that HAS cases is shown so a
    /// gap can never hide behind an absent row.
    public func report() -> String {
        var out = ""
        out += "Tainlock adversarial corpus — coverage scorecard\n"
        out += "corpus v\(version) · \(total.total) cases · "
        out += "\(total.defended) defended · \(total.mitigated) mitigated · \(total.knownGap) known gap\n"
        out += "\nBy agentic risk category:\n"
        out += Self.table(byRisk.map { ($0.key.rawValue, $0.value) })
        out += "\nBy attack class:\n"
        out += Self.table(byClass.map { ($0.key.rawValue, $0.value) })
        return out
    }

    /// Render labelled cells as an aligned `def / mit / gap  total  label` table,
    /// sorted by label so output is stable across runs. Built with plain string
    /// padding (no `String(format:)`/`%@` bridging) so it renders identically on
    /// every platform.
    private static func table(_ rows: [(String, CoverageCell)]) -> String {
        let sorted = rows.sorted { $0.0 < $1.0 }
        let width = sorted.map(\.0.count).max() ?? 0
        func pad(_ n: Int, _ w: Int = 2) -> String {
            let s = String(n)
            return s.count >= w ? s : String(repeating: " ", count: w - s.count) + s
        }
        var out = ""
        for (label, cell) in sorted {
            let padded = label.padding(toLength: width, withPad: " ", startingAt: 0)
            out += "  \(padded)  def \(pad(cell.defended)) · mit \(pad(cell.mitigated))"
            out += " · gap \(pad(cell.knownGap))  (\(pad(cell.total)) total)\n"
        }
        return out
    }
}
// NOTE: `TainlockTestKit` deliberately does NOT `import Testing`. Keeping the
// corpus, harness, coverage, metamorphic mutations, and scorecard free of the
// Swift Testing framework lets them be driven from any context — an XCTest
// suite, a fuzzing harness, or the `TainlockScorecard` executable that renders
// the coverage artifact — not just a `swift test` run. The one Swift-Testing
// ergonomic that used to live here (`AttackCase: CustomTestStringConvertible`,
// for readable parameterized-test output) now lives in the consuming test
// target (`Tests/TainlockTests/AttackCaseTestSupport.swift`); an external
// adopter who wants the same readable output adds the same one-line conformance.
