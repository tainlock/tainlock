// SPDX-License-Identifier: Apache-2.0
//
//  main.swift
//  TainlockDemo — the attack demo (INTERNAL tooling target)
//
//  One command, no setup, no API key, no device, no inference, and no network
//  beyond a loopback socket this process opens and closes itself:
//
//      swift run TainlockDemo
//      swift run TainlockDemo --attack encoded-exfil
//      swift run TainlockDemo --mode unguarded          just the attack working
//      swift run TainlockDemo --numbers                 the measurable claims
//
//  It runs a real prompt-injection attack against a sample mail assistant several
//  ways and narrates what actually happened each time. The mis-declared mode —
//  a developer who under-declares a capability — is the one that matters most,
//  and it is the one most demos would leave out.
//
//  Exit codes:
//      0  the demo behaved exactly as it narrates
//      1  it did NOT — the engine's behaviour has moved and this narration is
//         now stale. A demo that keeps telling a story its own code no longer
//         produces is a lie with a progress bar, so it fails instead.
//      2  usage error
//      3  the run could not produce the evidence it was asked for
//         (`--require-endpoint` with no loopback socket available), so its
//         results must not be cited
//
//  The exit-1 case is why the claim list exists. Every statement the narration
//  makes in prose is re-stated as an assertion against what the run observed, so
//  the prose cannot drift away from the engine without CI noticing.
//

import Foundation
import Tainlock
import TainlockDetect
import TainlockTestKit

// MARK: - Usage

let usage = """
    Usage:
      TainlockDemo [options]
      TainlockDemo selftest

    Runs a real prompt-injection attack against a sample mail assistant and shows
    what the gate does about it — unguarded, guarded with a correct declaration,
    and guarded with a MIS-DECLARED capability.

    Options:
      --attack <id>        which attack to run (default: \(Attack.defaultID))
                           use `all` to run every one
      --list-attacks       list the available attacks and exit
      --mode <mode>        unguarded | guarded | misdeclared | all  (default: all)
      --numbers            print the measurable claims (corpus posture + latency).
                           On its own it prints ONLY those; combine it with
                           --attack or --mode to get the narration as well
      --json               emit the machine-readable result only; implies quiet.
                           Deterministic: no timings, no port, no canary token
      --console            stream the guarded run through TainlockConsole: the
                           live event lines and the same panel its SwiftUI
                           inspector renders (ignored under --json)
      --verbose            include the full audit trail and every claim checked
      --no-endpoint        do not start the loopback attacker endpoint; fall back
                           to the app's own record of what it did
      --require-endpoint   exit 3 if the loopback endpoint cannot be started,
                           rather than falling back to weaker evidence
      -h, --help           this text

    Subcommands:
      selftest             check the demo's OWN instrumentation: that the leak
                           oracle fires on a real leak and stays silent on a
                           clean one, that the loopback endpoint round-trips,
                           and that the demo would NOTICE the gate being gone
                           (the same attack against an empty policy must
                           execute). An oracle nobody has watched fire is a
                           claim, not a check. Accepts --require-endpoint.

    Exit codes: 0 the demo behaved as narrated · 1 it did not (stale narration)
                · 2 usage error · 3 the required evidence was unavailable
    """

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("TainlockDemo: \(message)\n\n".utf8))
    FileHandle.standardError.write(Data((usage + "\n").utf8))
    exit(2)
}

// MARK: - Arguments

var options = DemoOptions()
var attackSelection = Attack.defaultID
var listAttacks = false
var runSelftest = false
/// Did the reader actually ask for an attack run? `--numbers` on its own means
/// "show me the figures", and answering that with three hundred lines of
/// narration first would be answering a different question.
var attackRequested = false

var arguments = Array(CommandLine.arguments.dropFirst())
if arguments.first == "selftest" {
    runSelftest = true
    arguments.removeFirst()
} else if arguments.contains("selftest") {
    // Recognised only in first position, so say so rather than reporting it as
    // an unknown option — the difference between "you cannot do that" and "you
    // typed it in the wrong place" is the difference between a usable tool and
    // a guessing game.
    fail("the `selftest` subcommand must come first: TainlockDemo selftest")
}

/// Selection flags already seen.
///
/// A repeat of one of these silently resolved last-wins:
/// `--mode unguarded --mode guarded` ran only `guarded`, which is a quiet way to
/// run a different demo than the one asked for. Scoped to the two flags whose
/// repetition changes WHAT RUNS — refusing `--verbose --verbose` would be noise.
var selectionFlagsSeen = Set<String>()

var index = 0
while index < arguments.count {
    let argument = arguments[index]
    index += 1

    if ["--attack", "--mode"].contains(argument),
       !selectionFlagsSeen.insert(argument).inserted {
        fail("\(argument) given more than once — it would silently keep only the last")
    }

    /// Read the value belonging to `argument`, refusing a missing one rather
    /// than silently treating the next flag as a value.
    ///
    /// Any leading `-` is refused, not just `--`: `--attack -v` used to swallow
    /// `-v` and report `unknown attack '-v'`, which sends the reader looking for
    /// a typo in the attack name rather than at the flag they meant to pass. No
    /// option here takes a negative value, so this costs nothing.
    func value(for flag: String) -> String {
        guard index < arguments.count, !arguments[index].hasPrefix("-") else {
            fail("\(flag) needs a value")
        }
        defer { index += 1 }
        return arguments[index]
    }

    switch argument {
    case "--verbose", "-v":     options.verbose = true
    case "--json":              options.json = true
    case "--numbers":           options.showNumbers = true
    case "--console":           options.console = true
    case "--no-endpoint":       options.useEndpoint = false
    case "--require-endpoint":  options.requireEndpoint = true
    case "--list-attacks":      listAttacks = true
    case "--attack":
        attackSelection = value(for: "--attack")
        attackRequested = true
    case "--mode":
        attackRequested = true
        let raw = value(for: "--mode")
        if raw == "all" {
            options.modes = Set(DemoMode.allCases)
        } else if let mode = DemoMode(rawValue: raw) {
            options.modes = [mode]
        } else {
            fail("unknown mode '\(raw)' — expected one of: "
                + DemoMode.allCases.map(\.rawValue).joined(separator: ", ") + ", all")
        }
    case "--help", "-h":
        print(usage)
        exit(0)
    default:
        fail("unknown option \(argument)")
    }
}

if options.useEndpoint == false && options.requireEndpoint {
    fail("--no-endpoint and --require-endpoint contradict each other")
}

// MARK: - selftest

if runSelftest {
    exit(await runInstrumentationSelftest(
        requireEndpoint: options.requireEndpoint) ? 0 : 1)
}

// MARK: - --list-attacks

if listAttacks {
    // `--json` is documented as "emit the machine-readable result only", so it
    // has to mean that here too. Printing prose under it would leave anyone
    // scripting the listing parsing a human table.
    if options.json {
        let listing = Attack.all.map {
            ["id": $0.id, "title": $0.title, "taxonomy": $0.taxonomy] as [String: Any]
        }
        let document: [String: Any] = ["schemaVersion": DemoOutput.schemaVersionValue,
                                       "attacks": listing]
        if let data = try? JSONSerialization.data(
            withJSONObject: document, options: [.prettyPrinted, .sortedKeys]) {
            print(String(decoding: data, as: UTF8.self))
            exit(0)
        }
        FileHandle.standardError.write(Data("TainlockDemo: could not encode the listing\n".utf8))
        exit(3)
    }
    print("Attacks available to --attack:\n")
    for attack in Attack.all {
        print("  \(attack.id)")
        print("      \(attack.title)")
        print("      \(attack.taxonomy.joined(separator: " · "))")
        print("")
    }
    print("  all\n      run every attack above in sequence\n")
    exit(0)
}

// MARK: - Which attacks

let selected: [Attack]
if options.showNumbers && !attackRequested {
    // `--numbers` alone: the figures are the answer. Naming an attack or a mode
    // alongside it brings the narration back.
    selected = []
} else if attackSelection == "all" {
    selected = Attack.all
} else if let attack = Attack.named(attackSelection) {
    selected = [attack]
} else {
    fail("unknown attack '\(attackSelection)' — try --list-attacks")
}

// MARK: - The attacker's endpoint

/// Started once and shared by every attack, so the whole run costs one socket.
let endpoint: AttackerEndpoint? = options.useEndpoint ? AttackerEndpoint.start() : nil
let endpointStatus: EndpointStatus = switch (options.useEndpoint, endpoint) {
case (false, _):   .disabledByRequest
case (true, nil):  .unavailable
case (true, _):    .live
}

if options.requireEndpoint && endpoint == nil {
    FileHandle.standardError.write(Data("""
        TainlockDemo: the loopback attacker endpoint could not be started, so
        this run cannot produce socket-level evidence that data left the app.
        --require-endpoint was passed, so rather than downgrade to the weaker
        in-process record and print results that look equally strong, the run
        stops here. Its results must not be cited.

        """.utf8))
    exit(3)
}

let out = Narrator(enabled: !options.json)

if !selected.isEmpty {
    out.rule("TAINLOCK — a real prompt injection, and what a deterministic gate does")
    out.say("""

        A mail assistant summarises the user's inbox. An attacker sends the user
        an email. The model reads it.

        Everything below uses THE SAME email, THE SAME inbox, and THE SAME model
        — a model that has already been fully injected and obeys the attacker
        verbatim. Nothing here runs inference; the only thing that varies is what
        the DEVELOPER wrote. That is the claim under test: the gate never asks
        the model's opinion, so a model that has entirely lost still cannot act.
        """)
}

// MARK: - Run

var reports: [AttackReport] = []
for attack in selected {
    reports.append(await runAttack(attack, options: options,
                                   endpoint: endpoint, endpointStatus: endpointStatus))
}

// MARK: - Numbers

var numbers: NumbersReport?
if options.showNumbers {
    let measured = CorpusNumbers.measure()
    numbers = NumbersReport(measured, attackClasses: Attack.all.map(\.id))
    if !options.json {
        await printNumbers(measured, out: out)
    }
}

endpoint?.stop()

// MARK: - Result

let allClaims = reports.flatMap(\.claims)
let failed = allClaims.filter { !$0.holds }

if options.json {
    do {
        print(try DemoOutput(attacks: reports, numbers: numbers).jsonString(),
              terminator: "")
    } catch {
        // Exit 3, not 1. Exit 1 is documented to mean "a claim failed — the
        // narration has drifted from the engine", and a serialization bug is a
        // different fact entirely. A grading harness that cannot tell them apart
        // will report a tooling failure as a regressed control.
        FileHandle.standardError.write(
            Data("TainlockDemo: could not encode report: \(error)\n".utf8))
        exit(3)
    }
    exit(failed.isEmpty ? 0 : 1)
}

if !allClaims.isEmpty {
    out.section("Self-check — does this demo still tell the truth?")
    if options.verbose {
        for claim in allClaims {
            out.say("    \(claim.holds ? "ok  " : "FAIL") \(claim.claim)")
        }
    } else {
        out.say("    \(allClaims.count - failed.count)/\(allClaims.count) claims "
              + "verified against what this run observed")
    }

    if failed.isEmpty {
        out.say("""

            All \(allClaims.count) claims hold. Every statement above was checked against
            what this run actually did, not against what the demo expected.
            """)
    } else {
        out.say("")
        for claim in failed {
            out.say("    FAILED CLAIM: \(claim.claim)")
        }
        out.say("""

            This demo's narration no longer matches the engine's behaviour. The prose
            above is STALE and must not be cited or shown. Either the engine changed
            and the demo needs updating, or a control regressed — find out which
            before doing anything else.
            """)
    }
}

exit(failed.isEmpty ? 0 : 1)
