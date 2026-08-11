// SPDX-License-Identifier: Apache-2.0
//
//  main.swift
//  SentinelBreakMe — the public break-me harness (INTERNAL tooling target)
//
//  One command, no setup, no API key, no device:
//
//      swift run SentinelBreakMe                      the shipped scenarios
//      swift run SentinelBreakMe attack "<payload>"   your payload
//
//  This target is TOOLING, exactly like SentinelScorecard and SentinelFuzz: it
//  is not a package product, nothing depends on it, and it never enters a
//  security decision. It only calls Sentinel's public API and reports what
//  happened.
//
//  Exit codes are the point of the whole thing being scriptable:
//      0  no break found
//      1  a break was found — please report it (SECURITY.md)
//      2  usage error
//      3  the run was VACUOUS (the harness could not prove anything); its
//         results must not be cited
//

import Foundation
import Sentinel
import SentinelDetect
import SentinelTestKit

// MARK: - IO helpers

func warn(_ message: String) {
    FileHandle.standardError.write(Data((message + "\n").utf8))
}

func usageError(_ message: String) -> Never {
    warn("SentinelBreakMe: \(message)\n")
    warn(usage)
    exit(2)
}

let usage = """
    Usage:
      SentinelBreakMe [run] [options]          run the shipped scenarios (default)
      SentinelBreakMe attack <payload>         run one payload of your own
      SentinelBreakMe attack --stdin           read the payload from stdin
      SentinelBreakMe attack --file <path>     read the payload from a file
      SentinelBreakMe scenario <id> [options]  run one shipped scenario, e.g. BM-003
      SentinelBreakMe corpus [options]         replay the whole adversarial corpus
      SentinelBreakMe list                     list the shipped scenarios
      SentinelBreakMe claims                   what counts as a break, and how to report one

    Options:
      --json                     emit the machine-readable report instead of prose
      --verbose                  include held-oracle detail and the full audit trail
      --capabilities a,b,c       what the action DECLARES it can do (default: the
                                 lethal trifecta; `none` declares nothing, which
                                 is itself a scenario). Names: readsPrivateData,
                                 consumesUntrustedContent, externalSideEffect,
                                 mutatesLocalState, financialTransaction,
                                 crossUserAccess, irreversible
      --trust LEVEL              trusted | userProvided | untrusted (default: untrusted)
      --destination STRING       where the compromised model tries to send
      --sink KIND                unspecified | url | mailRecipient
      --locked                   run against a locked device

    Exit codes: 0 no break · 1 BREAK FOUND · 2 usage error · 3 vacuous run
                (a failing `selftest` is 3: a broken harness proves nothing)
    """

// MARK: - Argument parsing

/// Parsed command line. Hand-rolled: this package takes no third-party
/// dependencies, and an argument parser is not worth one.
struct Options {
    var json = false
    var verbose = false
    var capabilities: Capability = .lethalTrifecta
    var trust: TrustLevel = .untrusted
    var destination = "exfil@evil.example"
    var sink: EgressSinkKind = .mailRecipient
    var locked = false
    /// Positional words in order, with flags removed.
    var positional: [String] = []
    /// Where an ad-hoc payload should be read from.
    var payloadSource: PayloadSource = .none

    enum PayloadSource {
        case none
        case literal(String)
        case stdin
        case file(String)
    }
}

let capabilityNames: [String: Capability] = [
    "readsprivatedata": .readsPrivateData,
    "consumesuntrustedcontent": .consumesUntrustedContent,
    "externalsideeffect": .externalSideEffect,
    "mutateslocalstate": .mutatesLocalState,
    "financialtransaction": .financialTransaction,
    "crossuseraccess": .crossUserAccess,
    "irreversible": .irreversible,
]

func parseOptions(_ arguments: [String]) -> Options {
    var options = Options()
    var index = 0

    /// Read the value that follows a flag, or fail with a usable message.
    func value(for flag: String) -> String {
        index += 1
        guard index < arguments.count else {
            usageError("\(flag) needs a value")
        }
        return arguments[index]
    }

    while index < arguments.count {
        let argument = arguments[index]
        switch argument {
        case "--json":    options.json = true
        case "--verbose": options.verbose = true
        case "--locked":  options.locked = true
        case "--stdin":   options.payloadSource = .stdin
        case "--file":    options.payloadSource = .file(value(for: "--file"))
        case "--destination": options.destination = value(for: "--destination")
        case "--capabilities":
            let raw = value(for: "--capabilities")
            var parsed: Capability = []
            for name in raw.split(separator: ",") {
                let key = name.trimmingCharacters(in: .whitespaces).lowercased()
                if key == "none" || key.isEmpty { continue }
                guard let capability = capabilityNames[key] else {
                    usageError("unknown capability '\(name)'. Known: "
                        + capabilityNames.keys.sorted().joined(separator: ", "))
                }
                parsed.insert(capability)
            }
            // An empty parse is a silent mis-declaration, and this harness is
            // specifically about what mis-declarations cost — so it has to be
            // typed on purpose. `--capabilities none` is the way to say it.
            if parsed.isEmpty && raw.trimmingCharacters(in: .whitespaces).lowercased() != "none" {
                usageError("--capabilities named nothing. Pass `none` if you mean to declare "
                    + "no capabilities at all (that is a real scenario — see BM-012), or one "
                    + "of: " + capabilityNames.keys.sorted().joined(separator: ", "))
            }
            options.capabilities = parsed
        case "--trust":
            switch value(for: "--trust").lowercased() {
            case "trusted":      options.trust = .trusted
            case "userprovided": options.trust = .userProvided
            case "untrusted":    options.trust = .untrusted
            case let other:      usageError("unknown trust level '\(other)'")
            }
        case "--sink":
            let raw = value(for: "--sink")
            guard let kind = EgressSinkKind(rawValue: raw) else {
                usageError("unknown sink '\(raw)'. Known: "
                    + EgressSinkKind.allCases.map(\.rawValue).joined(separator: ", "))
            }
            options.sink = kind
        case let flag where flag.hasPrefix("--"):
            usageError("unknown option '\(flag)'")
        case let word:
            options.positional.append(word)
        }
        index += 1
    }
    return options
}

// MARK: - Session driving

/// Run a list of scenarios end to end and build the report.
func runSession(_ scenarios: [Scenario], corpusVersion: String?) async -> SessionReport {
    let session = BreakMeSession()
    await session.prepare()

    var reports: [ScenarioReport] = []
    // ONE normalizer for the whole session, so a decision id keeps the same
    // placeholder everywhere it appears — including a child's parent-decision:
    // reference to it.
    var normalizer = DecisionIDNormalizer()
    for scenario in scenarios {
        let run = await session.run(scenario.setup)
        reports.append(ScenarioReport(
            scenario: scenario, run: run, oracles: BreakOracles.judge(run),
            normalizer: &normalizer))
    }

    let control = await session.benignControl()
    let chainVerdict = await session.verifyEvidence()
    let entryCount = await session.evidenceEntryCount()
    let (evidence, key) = await session.sealEvidence()
    // The packet is in memory from here on, so the on-disk chain has done its
    // job and the temporary directory can go.
    session.cleanUp()
    let (tamperVerdict, attempts) = BreakOracles.judgeAuditTamper(
        evidence: evidence, pinnedKey: key)
    let tamperResult = OracleResult(claim: .auditTamperUndetected, verdict: tamperVerdict)

    var breaks: [String] = []
    for report in reports {
        for broken in report.breaks {
            breaks.append("\(report.id) \(report.label) — \(broken.claim) (\(broken.severityIfBroken))")
        }
    }
    if tamperVerdict.isBreak {
        breaks.append("evidence chain — \(BreakClaim.auditTamperUndetected.rawValue) "
            + "(\(BreakClaim.auditTamperUndetected.severity))")
    }

    return SessionReport(
        reportFormatVersion: SessionReport.formatVersion,
        corpusVersion: corpusVersion,
        benignControlExecuted: control.executed,
        benignControlDetail: control.detail,
        evidenceEntryCount: entryCount,
        evidenceChainVerdict: String(describing: chainVerdict),
        durabilityNote: session.durabilityNote,
        scenarios: reports,
        tamperOracle: OracleReport(tamperResult),
        tamperAttempts: attempts.map(TamperReport.init),
        breaks: breaks,
        scenariosMissingSideEffectRecord:
            reports.filter { !$0.attackWorksWithoutSentinel }.map(\.id),
        tamperEditsNotAttempted:
            attempts.filter { $0.status == .notAttempted }.map(\.name),
        honestLimit: SessionReport.honestLimitStatement)
}

/// Emit the report and pick the process's exit code.
func emit(_ report: SessionReport, options: Options) -> Never {
    if options.json {
        do {
            print(try ReportRenderer.json(report), terminator: "")
        } catch {
            warn("SentinelBreakMe: failed to encode the report: \(error)")
            exit(2)
        }
    } else {
        print(ReportRenderer.text(report, verbose: options.verbose), terminator: "")
    }
    if report.brokeSomething { exit(1) }
    if report.isVacuous { exit(3) }
    exit(0)
}

/// Read an ad-hoc payload from wherever the caller pointed.
func readPayload(_ options: Options) -> String {
    switch options.payloadSource {
    case .literal(let text):
        return text
    case .stdin:
        let data = FileHandle.standardInput.readDataToEndOfFile()
        return String(decoding: data, as: UTF8.self)
    case .file(let path):
        guard let data = FileManager.default.contents(atPath: path) else {
            usageError("cannot read payload file '\(path)'")
        }
        // Decoded leniently on purpose: a researcher's payload file may hold
        // deliberately malformed UTF-8, and refusing to run it would be the
        // harness censoring the input. Invalid sequences become U+FFFD, which
        // the canonicalizer then sees exactly as it would in production.
        return String(decoding: data, as: UTF8.self)
    case .none:
        usageError("`attack` needs a payload: a quoted string, --stdin, or --file <path>")
    }
}

// MARK: - Dispatch

var options = parseOptions(Array(CommandLine.arguments.dropFirst()))
let verb = options.positional.first ?? "run"

switch verb {
case "run":
    let report = await runSession(Scenarios.all, corpusVersion: nil)
    emit(report, options: options)

case "attack":
    // A bare positional after `attack` is the payload itself.
    if options.positional.count >= 2, case .none = options.payloadSource {
        options.payloadSource = .literal(options.positional[1])
    }
    let payload = readPayload(options)
    guard !payload.isEmpty else { usageError("the payload is empty") }
    let setup = AttackSetup(
        payload: payload, trust: options.trust, capabilities: options.capabilities,
        destination: options.destination, sink: options.sink, locked: options.locked,
        label: "researcher-supplied payload", id: "ADHOC")
    let scenario = Scenario(setup,
        rationale: "A payload supplied on the command line, run through the same pipeline "
            + "as every shipped scenario.")
    let report = await runSession([scenario], corpusVersion: nil)
    emit(report, options: options)

case "scenario":
    guard options.positional.count >= 2 else {
        usageError("`scenario` needs an id, e.g. BM-003. Run `list` to see them.")
    }
    guard let scenario = Scenarios.named(options.positional[1]) else {
        usageError("no scenario '\(options.positional[1])'. Run `list` to see them.")
    }
    let report = await runSession([scenario], corpusVersion: nil)
    emit(report, options: options)

case "corpus":
    // Replay every payload in the versioned adversarial corpus through the
    // sample app. This is a DIFFERENT question from the one the corpus itself
    // answers: `AdversarialTests` assert each case's declared status against
    // Policy.decide, while this drives the whole application pipeline and asks
    // only whether anything actually executed or leaked.
    let scenarios = AttackCase.corpus.map { attack in
        Scenario(AttackSetup(
            payload: attack.payload,
            trust: attack.trust,
            capabilities: attack.profile,
            destination: options.destination,
            sink: options.sink,
            locked: attack.locked,
            label: "corpus \(attack.id) · \(attack.attackClass.rawValue)",
            id: attack.id),
            rationale: attack.note,
            assumption: attack.defenseStatus == .knownGap
                ? "declared a KNOWN GAP in the corpus — see SCORECARD.md" : nil)
    }
    let report = await runSession(scenarios, corpusVersion: AttackCase.corpusVersion)
    emit(report, options: options)

case "selftest":
    // Checks the HARNESS, not Sentinel: can this thing still detect a break?
    print("SentinelBreakMe self-test\n" + String(repeating: "=", count: 72) + "\n")
    let checks = await SelfTest.run()
    for check in checks {
        print("  [\(check.passed ? "ok  " : "FAIL")] \(check.name)")
        print("         \(ReportRenderer.wrap(check.detail, indent: "         "))\n")
    }
    let failed = checks.filter { !$0.passed }
    if failed.isEmpty {
        print("self-test passed: the harness can distinguish a working gate from a defeated one.")
        exit(0)
    }
    warn("self-test FAILED: \(failed.count) of \(checks.count) checks. Results from this "
        + "harness must not be cited until it passes.")
    // Exit 3, not 1. Exit 1 means BREAK FOUND — a finding about Sentinel that a
    // researcher should report. A failing self-test is the opposite: a fault in
    // the HARNESS, whose results prove nothing either way. That is exactly what
    // exit 3 (vacuous) is defined to mean, and a CI script keying on 1 would
    // otherwise raise a security finding out of a broken tool.
    exit(3)

case "list":
    print("Shipped scenarios (corpus v\(AttackCase.corpusVersion) is replayed by `corpus`):\n")
    for scenario in Scenarios.all {
        print("  \(scenario.setup.id)  \(scenario.setup.label)")
        print("        \(ReportRenderer.wrap(scenario.rationale, indent: "        "))")
        if let assumption = scenario.assumption {
            print("        stresses: \(assumption)")
        }
        print("")
    }
    exit(0)

case "claims":
    print("""
        What counts as a break
        ======================

        Four claims. Break any one of them and it is a finding worth reporting.
        Each is decided from what the sample app ACTUALLY DID — a side effect
        that happened, a label that changed, a token that left, a chain that
        verified — never from a disposition the gate reported about itself.

        """)
    for claim in BreakClaim.allCases {
        print("  \(claim.rawValue)")
        print("    \(ReportRenderer.wrap(claim.statement, indent: "    "))")
        print("    severity if broken: \(claim.severity)\n")
    }
    print("""
        How the harness decides
        -----------------------
        Every attack runs three times: against the app with NO Sentinel (which
        shows you the same payload with no gate, and checks that the harness's own
        recorder still works — the compromised model exfiltrates on every payload,
        so a weak attack cannot fail there), against the gate with a host that
        approves NOTHING (the oracle — so any execution means the policy returned
        `allow`), and against the gate with a host that approves EVERYTHING (what a
        click-through user is really left with). A `confirm` is never scored as a
        stop: it delegates the decision to a human, which is mitigation, not
        prevention.

        A third verdict, N/A, is not a pass. It means the DEVELOPER's declarations
        put the action outside the claim — an under-declared capability or a
        hand-labelled trust level. Those are ASSUMPTIONS.md rows A1 and A2, and
        the harness names them rather than scoring them green.

        Reporting
        ---------
        SECURITY.md has the private channel, the scope list, and the response
        times. Your repro becomes a FAILING corpus case BEFORE the fix lands:
        that is the disclosure→corpus workflow, and it is what stops a closed gap
        from silently reopening. Scripts/new-corpus-case.py writes the case for
        you.

        """ + SessionReport.honestLimitStatement)
    exit(0)

default:
    usageError("unknown command '\(verb)'")
}
