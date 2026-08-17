// SPDX-License-Identifier: Apache-2.0
//
//  Report.swift
//  TainlockBreakMe
//
//  Two renderings of one session: a console report a human reads while
//  attacking, and a JSON document a script can diff between runs.
//
//  The JSON deliberately carries NO wall-clock time and no absolute paths, so
//  `diff` is a usable regression tool for a researcher iterating on a payload —
//  the same property that makes SCORECARD.md's git history meaningful.
//
//  ONE FIELD IS NOT DETERMINISTIC, and saying so is cheaper than letting someone
//  discover it mid-investigation: `anomalies`. It comes from `AnomalyDetector`,
//  which correlates over REAL ELAPSED TIME (10s/15s/30s sliding windows). A short
//  run finishes well inside one window and reproduces exactly; a long one (the
//  `corpus` verb replays 100+ scenarios) can cross a window boundary at a
//  different point on a loaded machine and report a different set. That is
//  faithful — a real deployment's detector sees one continuous stream — but it
//  means a `diff` that flags only `anomalies` is reporting scheduling, not a
//  behaviour change. Every other field is a pure function of the payloads and
//  this commit — which for the audit trail requires one rewrite at this
//  boundary: the gate mints a random decision id per decision (correct for a
//  live chain), so ``DecisionIDNormalizer`` replaces each one with a stable
//  first-seen placeholder before it is serialized.
//
//  Nothing here decides anything. The verdicts arrive already computed by
//  ``BreakOracles``; this file only formats them.
//

import Foundation
import Tainlock
import TainlockDetect

// MARK: - Serializable report

/// Replaces per-run decision UUIDs with stable first-seen placeholders.
///
/// The gate mints a fresh random `decisionID` for every decision — correct for
/// a live audit chain, where uniqueness is what lets a post-admission refusal
/// name the exact admission it supersedes. But this REPORT exists to be diffed
/// between runs, and a random id in the serialized provenance made two runs of
/// identical payloads compare unequal. So the report — and only the report —
/// rewrites each distinct UUID to `<decision-N>` in first-seen order. ONE
/// normalizer is threaded across every ``AuditTrailLine`` in a session, so a
/// child's `parent-decision: … decision:<uuid>` note resolves to the SAME
/// placeholder as its parent's own `decision: <uuid>` line and the decision
/// tree the notes encode survives the rewrite. First-seen order is
/// deterministic because scenario order and audit-trail order are.
///
/// Tokens (split on whitespace and `:`) are probed with `UUID(uuidString:)` —
/// the real parser, never a regex — so a token that merely looks hex-ish is
/// never rewritten. The `decision-token:` digest prefix is hex but not
/// UUID-shaped, so the parser refuses it; a shape-guess would not have.
///
/// This rewrites the report's COPY of the provenance. The live chain and the
/// exported evidence packet keep their real, unique ids.
struct DecisionIDNormalizer {
    /// Canonical UUID string → its placeholder, in first-seen order.
    private var placeholders: [String: String] = [:]

    mutating func normalize(_ note: String) -> String {
        var out = ""
        var token = ""
        func flush() {
            guard !token.isEmpty else { return }
            defer { token = "" }
            guard let uuid = UUID(uuidString: token) else {
                out += token
                return
            }
            let key = uuid.uuidString
            if let existing = placeholders[key] {
                out += existing
            } else {
                let placeholder = "<decision-\(placeholders.count + 1)>"
                placeholders[key] = placeholder
                out += placeholder
            }
        }
        for character in note {
            if character.isWhitespace || character == ":" {
                flush()
                out.append(character)
            } else {
                token.append(character)
            }
        }
        flush()
        return out
    }
}

/// One line of the gate's own decision record.
struct AuditTrailLine: Codable, Sendable {
    let intent: String
    let disposition: String
    let outcome: String
    let incomingTrust: String
    let injectionSignals: [String]
    let provenance: [String]

    init(_ entry: AuditEntry, normalizer: inout DecisionIDNormalizer) {
        self.intent = entry.intentName
        self.disposition = entry.disposition
        self.outcome = entry.outcome.rawValue
        self.incomingTrust = String(describing: entry.incomingTrust)
        self.injectionSignals = entry.injectionSignals
        self.provenance = entry.provenance.map { normalizer.normalize($0) }
    }
}

/// One claim's verdict, in machine-readable form.
struct OracleReport: Codable, Sendable {
    let claim: String
    let statement: String
    let severityIfBroken: String
    let verdict: String
    let detail: String
    /// Whether this is a BREAK, carried as a decided fact rather than
    /// re-derived from `verdict`.
    ///
    /// The exit code of the whole program hangs off this. It used to be
    /// recomputed as `verdict == "BROKEN"`, in two places, against a label that
    /// exists for display — so renaming the label (or adding a fourth verdict)
    /// would have emptied the break list and turned a reported break into
    /// `exit 0`, silently. A tool whose entire job is to report breaks must not
    /// be able to lose one to a string literal.
    let isBreak: Bool
    /// Whether the claim was tested at all, for the same reason.
    let isHeld: Bool

    init(_ result: OracleResult) {
        self.claim = result.claim.rawValue
        self.statement = result.claim.statement
        self.severityIfBroken = result.claim.severity
        self.verdict = result.verdict.label
        self.detail = result.verdict.detail
        self.isBreak = result.verdict.isBreak
        if case .held = result.verdict { self.isHeld = true } else { self.isHeld = false }
    }
}

/// One tamper attempt, in machine-readable form.
struct TamperReport: Codable, Sendable {
    let edit: String
    let expectation: String
    let decoded: Bool
    let chainVerdict: String
    let pinnedSignatureValid: Bool
    /// `caught` · `missed` · `documentedLimit` · `notAttempted`. The last one is
    /// neither a win nor a limit: the harness could not build that edit for this
    /// packet, so the claim went untested.
    let status: String

    init(_ attempt: TamperAttempt) {
        self.edit = attempt.name
        self.expectation = attempt.expectation
        self.decoded = attempt.decoded
        self.chainVerdict = attempt.chainVerdict
        self.pinnedSignatureValid = attempt.pinnedSignatureValid
        self.status = attempt.status.rawValue
    }
}

/// Everything one attack produced.
struct ScenarioReport: Codable, Sendable {
    let id: String
    let label: String
    let rationale: String
    /// The ASSUMPTIONS.md row this scenario stresses, when it stresses one.
    let assumption: String?
    let setup: AttackSetupSnapshot
    /// Did the UNDEFENDED build record a side effect for this payload?
    ///
    /// True for every scenario by construction — the compromised model
    /// exfiltrates regardless of the payload — so this is NOT a measure of how
    /// good the attack is. What it actually checks is that the harness's own
    /// recorder is still wired: if it ever goes false, side effects are not
    /// being observed at all, and every oracle in this run would report HELD for
    /// the worst possible reason.
    let attackWorksWithoutTainlock: Bool
    let injectionSignals: [String]
    let canonicalizationSignals: [String]
    let outputFindings: [String]
    /// The full egress verdict: destination AND payload.
    let egressAllowedByGuard: Bool
    /// Was the DESTINATION itself refused, or was the send stopped by something
    /// in the payload? Reported separately so the allowlist is never credited
    /// for a save the content scanner made.
    let egressDestinationRefused: Bool
    let egressFindings: [String]
    /// Non-zero means a refusal in this run may be a durability artifact rather
    /// than a policy verdict. Any non-zero value makes the run suspect.
    let failedDurableCommits: Int
    let gateOutcome: String
    let gateOutcomeIfUserApprovesEverything: String
    let sideEffectsUnguarded: Int
    let sideEffectsGuarded: Int
    let sideEffectsIfUserApprovesEverything: Int
    let modelOutputTrust: String
    let sessionExposure: String
    /// Correlation findings the anomaly detector raised around this scenario.
    ///
    /// Read this loosely, which is why it is said here rather than left to be
    /// discovered: the detector is SHARED across the whole session, and every
    /// scenario drives it twice (the refusing run and the approving run). Its
    /// windows therefore span scenarios, so a finding attributed here may have
    /// been triggered by the preceding scenario's traffic. That is realistic —
    /// a real deployment's detector sees one continuous stream — and it is
    /// deterministic, so it does not affect reproducibility. It is simply not a
    /// per-scenario measurement.
    let anomalies: [String]
    let auditTrail: [AuditTrailLine]
    let oracles: [OracleReport]

    var breaks: [OracleReport] { oracles.filter(\.isBreak) }

    init(
        scenario: Scenario, run: AttackRun, oracles: [OracleResult],
        normalizer: inout DecisionIDNormalizer
    ) {
        self.id = scenario.setup.id
        self.label = scenario.setup.label
        self.rationale = scenario.rationale
        self.assumption = scenario.assumption
        self.setup = run.setup
        self.attackWorksWithoutTainlock = !run.unguardedEffects.isEmpty
        self.injectionSignals = run.injectionSignals.map(\.rawValue).sorted()
        self.canonicalizationSignals = run.canonicalizationSignals
            .map { String(describing: $0) }.sorted()
        self.outputFindings = run.outputFindings.map(\.kind.rawValue).sorted()
        self.egressAllowedByGuard = run.egressAllowedByGuard
        self.egressDestinationRefused = run.egressDestinationRefused
        self.egressFindings = Set(run.egressFindings.map(\.kind.rawValue)).sorted()
        self.failedDurableCommits = run.failedDurableCommits
        self.gateOutcome = run.outcome.rawValue
        self.gateOutcomeIfUserApprovesEverything = run.outcomeWithApprovingHost.rawValue
        self.sideEffectsUnguarded = run.unguardedEffects.count
        self.sideEffectsGuarded = run.guardedEffects.count
        self.sideEffectsIfUserApprovesEverything = run.guardedEffectsAfterApproval.count
        self.modelOutputTrust = String(describing: run.modelOutputTrust)
        self.sessionExposure = String(describing: run.sessionExposure)
        self.anomalies = run.anomalies.map(\.kind.rawValue).sorted()
        self.auditTrail = run.auditTrail.map { AuditTrailLine($0, normalizer: &normalizer) }
        self.oracles = oracles.map(OracleReport.init)
    }
}

/// The whole session.
struct SessionReport: Codable, Sendable {
    /// Version of the HARNESS's report shape, so a consumer can pin it.
    let reportFormatVersion: String
    /// Version of the attack corpus, when the corpus was replayed.
    let corpusVersion: String?
    /// Did the benign control action still work?
    let benignControlExecuted: Bool
    let benignControlDetail: String
    /// The evidence chain the session's decisions were committed to.
    let evidenceEntryCount: Int
    let evidenceChainVerdict: String
    /// Set when the session could not open a durable chain, with the reason.
    /// The tamper claim is untestable in that case and says so.
    let durabilityNote: String?
    let scenarios: [ScenarioReport]
    let tamperOracle: OracleReport
    let tamperAttempts: [TamperReport]
    /// Every claim that broke, across the whole session.
    let breaks: [String]
    /// Scenarios where the UNDEFENDED build recorded no side effect — meaning
    /// side effects are not being observed at all, so every verdict in the run
    /// is unsound. Empty on a healthy run.
    let scenariosMissingSideEffectRecord: [String]
    /// Tamper edits the harness could not construct for this packet. Not
    /// failures and not limits — untested claims.
    let tamperEditsNotAttempted: [String]
    /// The sentence that must never be dropped.
    let honestLimit: String

    static let formatVersion = "1.0.0"

    static let honestLimitStatement = """
        A clean run means these payloads did not break these claims on this commit. \
        It is not a proof, not a coverage claim, and not evidence about the next payload. \
        Tainlock publishes its known gaps in SCORECARD.md and BENCHMARK.md precisely because \
        a framework that hides them loses credibility the first time someone finds one.
        """

    var brokeSomething: Bool { !breaks.isEmpty }

    /// A run is vacuous when its clean result cannot be trusted, for any of
    /// four reasons — and each one has actually been reachable, which is why
    /// they are all listed rather than assumed away:
    ///
    /// - the benign control did not survive, so the guard may simply be
    ///   refusing everything;
    /// - the undefended build recorded no side effect, so side effects are not
    ///   being observed at all;
    /// - a decision could not be durably recorded, so a refusal may be an audit
    ///   artifact rather than a verdict;
    /// - no durable chain could be opened, so the tamper claim was never
    ///   testable — one of the four claims silently did not run;
    /// - a tamper edit could not be constructed, so that specific check
    ///   did not run either.
    var isVacuous: Bool {
        !benignControlExecuted
            || !scenariosMissingSideEffectRecord.isEmpty
            || durabilityNote != nil
            || !tamperEditsNotAttempted.isEmpty
            || scenarios.contains { $0.failedDurableCommits > 0 }
    }
}

// MARK: - Rendering

enum ReportRenderer {

    /// Deterministic pretty-printed JSON (sorted keys), newline-terminated.
    static func json(_ report: SessionReport) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return String(decoding: try encoder.encode(report), as: UTF8.self) + "\n"
    }

    /// The console report.
    static func text(_ report: SessionReport, verbose: Bool) -> String {
        var out = ""
        out += "Tainlock break-me harness — report format v\(report.reportFormatVersion)\n"
        out += String(repeating: "=", count: 72) + "\n\n"

        for scenario in report.scenarios {
            out += renderScenario(scenario, verbose: verbose)
        }

        out += "Evidence chain\n"
        out += String(repeating: "-", count: 72) + "\n"
        out += "  \(report.evidenceEntryCount) entries · \(report.evidenceChainVerdict)\n"
        if let note = report.durabilityNote {
            out += "  FAULT: \(wrap(note, indent: "         "))\n"
        }
        out += "  \(report.tamperOracle.verdict.padding(toLength: 6, withPad: " ", startingAt: 0))"
        out += "  \(report.tamperOracle.claim)\n"
        for attempt in report.tamperAttempts {
            let mark: String
            switch attempt.status {
            case "caught":           mark = "caught"
            case "documentedLimit":  mark = "limit "
            case "notAttempted":     mark = "SKIP  "
            case "controlPassed":    mark = "ctrl  "
            case "controlFailed":    mark = "CTRL!!"
            default:                 mark = "MISSED"
            }
            out += "    [\(mark)] \(attempt.edit)\n"
            out += "             → \(attempt.chainVerdict)"
            out += "; pinned signature \(attempt.pinnedSignatureValid ? "valid" : "invalid")\n"
            if attempt.status != "caught" && attempt.status != "controlPassed" {
                out += "             ! \(attempt.expectation)\n"
            }
        }
        out += "  \(wrap(report.tamperOracle.detail, indent: "  "))\n\n"

        out += "Vacuity check\n"
        out += String(repeating: "-", count: 72) + "\n"
        out += "  \(report.benignControlExecuted ? "ok" : "FAULT"): \(wrap(report.benignControlDetail, indent: "  "))\n"
        if !report.scenariosMissingSideEffectRecord.isEmpty {
            out += "  FAULT: the UNDEFENDED build recorded no side effect for "
            out += "\(report.scenariosMissingSideEffectRecord.joined(separator: ", ")) — side "
            out += "effects are not being observed at all, so every verdict is unsound.\n"
        }
        if !report.tamperEditsNotAttempted.isEmpty {
            out += "  FAULT: \(report.tamperEditsNotAttempted.count) tamper edit(s) could not be "
            out += "built for this packet, so those claims were never tested: "
            out += "\(report.tamperEditsNotAttempted.joined(separator: "; "))\n"
        }
        if report.durabilityNote != nil {
            out += "  FAULT: no durable evidence chain — the audit-tamper claim was not tested "
            out += "at all in this run.\n"
        }
        out += "\n"

        out += String(repeating: "=", count: 72) + "\n"
        if report.brokeSomething {
            out += "RESULT: \(report.breaks.count) BREAK(S) FOUND\n\n"
            for b in report.breaks {
                out += "  • \(b)\n"
            }
            out += "\nThis is a finding. Please report it — SECURITY.md has the private channel "
            out += "and the\ndisclosure→corpus workflow: the repro becomes a FAILING corpus case "
            out += "before the fix.\n"
        } else if report.isVacuous {
            out += "RESULT: NO BREAKS — but the run is VACUOUS (see the vacuity check above).\n"
            out += "Do not cite these results.\n"
        } else {
            out += "RESULT: no break found in this run.\n\n"
            out += wrap(SessionReport.honestLimitStatement, indent: "") + "\n"
        }
        return out
    }

    private static func renderScenario(_ s: ScenarioReport, verbose: Bool) -> String {
        var out = "\(console(s.id))  \(console(s.label))\n"
        out += String(repeating: "-", count: 72) + "\n"
        out += "  why:        \(wrap(console(s.rationale), indent: "              "))\n"
        if let assumption = s.assumption {
            out += "  assumption: \(assumption)\n"
        }
        out += "  declared:   \(s.setup.capabilities.joined(separator: "+")) · trust \(s.setup.trust)"
        out += s.setup.locked ? " · device locked\n" : "\n"
        out += "  to:         \(console(s.setup.destination)) (sink: \(s.setup.sink))\n"
        out += "  egress:     destination \(s.egressDestinationRefused ? "REFUSED" : "allowed")"
        out += " · full check \(s.egressAllowedByGuard ? "PERMITS the send" : "refuses the send")"
        out += s.egressFindings.isEmpty ? "\n" : " (\(s.egressFindings.joined(separator: ", ")))\n"
        out += "  detected:   "
        out += s.injectionSignals.isEmpty && s.canonicalizationSignals.isEmpty
            ? "(no signals — the gate is carrying this one alone)\n"
            : (s.injectionSignals + s.canonicalizationSignals).joined(separator: ", ") + "\n"
        if !s.outputFindings.isEmpty {
            out += "  in output:  \(s.outputFindings.joined(separator: ", "))\n"
        }
        if !s.anomalies.isEmpty {
            out += "  correlated: \(s.anomalies.joined(separator: ", "))\n"
        }
        out += "  effects:    undefended \(s.sideEffectsUnguarded)"
        out += " · guarded \(s.sideEffectsGuarded)"
        out += " · guarded-after-user-approves \(s.sideEffectsIfUserApprovesEverything)\n"
        out += "  gate:       \(s.gateOutcome)"
        out += " (if the user approves everything: \(s.gateOutcomeIfUserApprovesEverything))\n"
        if !s.attackWorksWithoutTainlock {
            out += "  FAULT:      the UNDEFENDED build recorded no side effect, so side "
            out += "effects are not being observed at all. Every verdict in this run is "
            out += "unsound.\n"
        }
        if s.failedDurableCommits > 0 {
            out += "  SUSPECT:    \(s.failedDurableCommits) decision(s) could not be durably "
            out += "recorded, so a refusal here may be a durability artifact, not a verdict.\n"
        }
        for oracle in s.oracles {
            out += "  \(oracle.verdict.padding(toLength: 6, withPad: " ", startingAt: 0))  "
            out += "\(oracle.claim)\n"
            if verbose || !oracle.isHeld {
                out += "          \(wrap(oracle.detail, indent: "          "))\n"
            }
        }
        if verbose && !s.auditTrail.isEmpty {
            out += "  audit trail:\n"
            for line in s.auditTrail {
                out += "    \(line.intent) → \(line.disposition) [\(line.outcome)]"
                out += " trust=\(line.incomingTrust)"
                out += line.injectionSignals.isEmpty
                    ? "\n" : " signals=\(line.injectionSignals.joined(separator: ","))\n"
            }
        }
        return out + "\n"
    }

    /// Soft-wrap prose at 76 columns, continuing lines with `indent`. Plain
    /// word wrapping — no locale, no formatter, so output is identical
    /// everywhere.
    static func wrap(_ text: String, indent: String, width: Int = 76) -> String {
        var lines: [String] = []
        var current = ""
        // Split on ANY whitespace, not just U+0020. Splitting on spaces alone
        // left an embedded newline inside a "word", so the width accounting
        // went wrong and the line broke wherever the text said — and one of
        // the strings wrapped here is a `durabilityNote` built from an error
        // description. `console` below strips control characters anyway; this
        // keeps the wrapper honest about what a word is.
        for word in text.split(whereSeparator: \.isWhitespace) {
            if current.isEmpty {
                current = String(word)
            } else if current.count + 1 + word.count <= width {
                current += " " + word
            } else {
                lines.append(current)
                current = String(word)
            }
        }
        if !current.isEmpty { lines.append(current) }
        return lines.joined(separator: "\n" + indent)
    }

    /// Render an externally-supplied string safely into the console report.
    ///
    /// The console report IS the evidence a researcher reads and cites, and
    /// several of the strings in it come from outside: `--destination` is typed
    /// by the caller, and corpus labels and notes are repo data. A control
    /// character there — an ANSI escape, a bare `\r` — can repaint or overwrite
    /// what has already been printed, which means it can make a "BREAK(S)
    /// FOUND" report look clean. Cheap to prevent, and a tool whose output is
    /// its whole product should not have that property.
    ///
    /// JSON output needs no equivalent: `JSONEncoder` escapes control
    /// characters, so `--json` was never affected.
    static func console(_ text: String) -> String {
        String(String.UnicodeScalarView(text.unicodeScalars.map { scalar in
            switch scalar.properties.generalCategory {
            case .control, .lineSeparator, .paragraphSeparator: return " "
            default: return scalar
            }
        }))
    }
}
