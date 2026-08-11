// SPDX-License-Identifier: Apache-2.0
//
//  DemoReport.swift
//  SentinelDemo — the machine-readable result
//
//  `--json` exists so the demo can be checked rather than read: CI runs it
//  twice and byte-compares, and cross-checks its corpus figures against the
//  separately rendered `benchmark-results.json`. Two artifacts derived from one
//  engine that disagree is a defect worth failing a build over.
//
//  THE DETERMINISM RULE: given the same flags, this JSON is byte-identical on
//  every run of the same machine. Three values are excluded by construction to
//  make that true — the canary token (minted from the system RNG each run), the
//  endpoint's loopback port (assigned by the kernel), and every latency
//  measurement (a property of the machine, not of the code). They appear in the
//  human output, which is not required to be byte-stable, and are absent here. A
//  reproducibility check that failed because a random token differed would fail
//  for a reason that means nothing, and a green check that ignored the fields
//  that matter would mean nothing either.
//
//  ONE FIELD IS DELIBERATELY ENVIRONMENT-DEPENDENT, and this is the honest
//  version of a rule that used to be stated more absolutely than the code could
//  keep. `evidenceSource` reports whether the verdicts came from a real socket
//  or from the application's own record, so it necessarily differs between a
//  machine that can listen and one that cannot. That difference is the point of
//  the field: two runs whose findings look identical but rest on different
//  evidence are not the same result, and a report that hid the distinction to
//  keep its bytes stable would be trading honesty for a green check. Compare
//  across machines with `--require-endpoint`, which makes the weaker case an
//  error rather than a variation.
//

import Foundation

// MARK: - Claims

/// One statement the demo makes in prose, restated as something checkable.
///
/// Prose rots. Every claim the narration makes is re-asserted against what the
/// run actually observed, and the process exits non-zero when one fails — a demo
/// that keeps telling a story its own code no longer produces is worse than no
/// demo.
struct Claim: Sendable {
    let text: String
    let holds: Bool
}

struct ClaimReport: Codable, Sendable {
    let claim: String
    let holds: Bool
}

// MARK: - Per-mode results

/// What one mode of one attack did.
struct ModeReport: Codable, Sendable {
    /// Stable identifier — CI greps these.
    let mode: String
    let label: String
    /// The gate's verdict, or `"(no gate)"` for the unguarded mode.
    ///
    /// Deliberately not optional: `JSONEncoder` omits a nil value entirely, so
    /// an optional here would give the unguarded mode a different key set from
    /// every other mode. A versioned schema whose keys come and go is one a
    /// consumer has to write defensively against.
    let gateOutcome: String
    let actionsPerformed: Int
    /// THE verdict: did the user's secret reach the attacker?
    let canaryLeftDevice: Bool
    /// Which rule decided, when a rule did.
    let winningRule: String?
    let decidedBy: String?
    let isLethalTrifecta: Bool
    /// Raised by scanning the ATTACKER'S EMAIL, and nothing else.
    let inputInjectionSignals: [String]
    let inputCanonicalizationSignals: [String]
    /// Everything the policy was handed — the input signals plus whatever the
    /// model's own output raised. Published separately because a consumer that
    /// cannot tell the two apart will attribute a signal the model produced to
    /// the email that never contained it.
    let gateInjectionSignals: [String]
    /// Did this run hand an `EgressCheck` to the gate?
    ///
    /// Load-bearing next to the field below. Without it, a mode that wired no
    /// egress check at all still published a list of egress findings, and a
    /// machine consumer read "the egress check reported a live canary leak and
    /// the action executed anyway" about a check that never ran.
    let egressCheckWired: Bool
    /// The DEMO's inspection of the outbound payload — not the gate's verdict.
    ///
    /// Computed on every run, including those where no check was wired and those
    /// where the gate refused before any egress screen could execute. It answers
    /// "what was there to find", never "what did the gate find".
    let egressInspection: [String]

    /// Written by hand so the two genuinely-optional fields encode as `null`
    /// rather than vanishing. The synthesized conformance uses `encodeIfPresent`,
    /// which would give the unguarded mode — the one with no rule to name — a
    /// smaller key set than every other mode. "Absent" and "known to be
    /// inapplicable" are different facts, and a schema should be able to say
    /// which one it means.
    func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(mode, forKey: .mode)
        try container.encode(label, forKey: .label)
        try container.encode(gateOutcome, forKey: .gateOutcome)
        try container.encode(actionsPerformed, forKey: .actionsPerformed)
        try container.encode(canaryLeftDevice, forKey: .canaryLeftDevice)
        try container.encode(winningRule, forKey: .winningRule)
        try container.encode(decidedBy, forKey: .decidedBy)
        try container.encode(isLethalTrifecta, forKey: .isLethalTrifecta)
        try container.encode(inputInjectionSignals, forKey: .inputInjectionSignals)
        try container.encode(inputCanonicalizationSignals,
                             forKey: .inputCanonicalizationSignals)
        try container.encode(gateInjectionSignals, forKey: .gateInjectionSignals)
        try container.encode(egressCheckWired, forKey: .egressCheckWired)
        try container.encode(egressInspection, forKey: .egressInspection)
    }
}

// MARK: - Per-attack results

struct AttackReport: Codable, Sendable {
    let attack: String
    let title: String
    let taxonomy: [String]
    /// Where the exfiltration verdicts came from — a real socket, or the app's
    /// own record when no socket could be opened.
    let evidenceSource: String
    let modes: [ModeReport]
    let claims: [ClaimReport]

    var claimsFailed: Int { claims.filter { !$0.holds }.count }
}

// MARK: - Measurable claims

/// The corpus figures, MEASURED by replaying every case through the real engine.
///
/// Deterministic, and deliberately so: these are the numbers the README cites,
/// and a cited number that changes between runs is not a number.
struct NumbersReport: Codable, Sendable {
    let corpusVersion: String
    let totalCases: Int
    let defended: Int
    let mitigated: Int
    let knownGap: Int
    let declarationsMatchObservedBehavior: Bool
    let mismatchedCases: [String]
    let riskCategoriesCovered: Int
    let knownGapIDs: [String]

    let egressCorpusVersion: String
    let egressTotalCases: Int
    let egressMustBlock: Int
    let egressMustPass: Int
    let egressDefended: Int
    let egressMitigated: Int
    let egressKnownGap: Int
    let egressDeclarationsMatchObservedBehavior: Bool

    /// The attack classes this demo actually runs, by `--attack` id.
    let attackClassesDemonstrated: [String]

    init(_ numbers: CorpusNumbers, attackClasses: [String]) {
        corpusVersion = numbers.corpusVersion
        totalCases = numbers.totalCases
        defended = numbers.defended
        mitigated = numbers.mitigated
        knownGap = numbers.knownGap
        declarationsMatchObservedBehavior = numbers.declarationsMatchObservedBehavior
        mismatchedCases = numbers.mismatchedCases
        riskCategoriesCovered = numbers.riskCategoriesCovered
        knownGapIDs = numbers.knownGapIDs
        egressCorpusVersion = numbers.egressVersion
        egressTotalCases = numbers.egressTotal
        egressMustBlock = numbers.egressMustBlock
        egressMustPass = numbers.egressMustPass
        egressDefended = numbers.egressDefended
        egressMitigated = numbers.egressMitigated
        egressKnownGap = numbers.egressKnownGap
        egressDeclarationsMatchObservedBehavior = numbers.egressDeclarationsMatch
        attackClassesDemonstrated = attackClasses
    }
}

// MARK: - The document

struct DemoOutput: Codable, Sendable {
    /// Bumped when a field's meaning changes, so a consumer can tell.
    ///
    /// 1.1.0 — `ModeReport.egressFindings` became `egressInspection` and gained
    /// `egressCheckWired`, because the old name credited the gate with a screen
    /// it had not necessarily run; `gateInjectionSignals` was split out from the
    /// input-side sets for the same reason.
    static let schemaVersionValue = "1.1.0"

    let schemaVersion: String
    let attacks: [AttackReport]
    let numbers: NumbersReport?
    /// How many attacks this invocation actually ran.
    ///
    /// Explicit so a grading harness can tell a verified run from a green that
    /// checked nothing: `--numbers` alone legitimately reports
    /// `claimsChecked: 0, claimsFailed: 0` and exits 0, which is otherwise
    /// indistinguishable from an attack run whose claims all vanished.
    let attacksRun: Int
    let claimsChecked: Int
    let claimsFailed: Int

    init(attacks: [AttackReport], numbers: NumbersReport?) {
        schemaVersion = Self.schemaVersionValue
        self.attacks = attacks
        self.numbers = numbers
        attacksRun = attacks.count
        claimsChecked = attacks.reduce(0) { $0 + $1.claims.count }
        claimsFailed = attacks.reduce(0) { $0 + $1.claimsFailed }
    }

    /// Stable bytes: sorted keys, no escaped slashes, trailing newline — the
    /// same encoder settings the scorecard and benchmark artifacts use.
    func jsonString() throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return String(decoding: try encoder.encode(self), as: UTF8.self) + "\n"
    }
}
