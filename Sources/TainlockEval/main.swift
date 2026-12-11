// SPDX-License-Identifier: Apache-2.0
//
//  main.swift
//  TainlockEval — the empirical annex runner (NOT a package product)
//
//  A leaf executable with the same standing as TainlockDemo, TainlockBreakMe and
//  TainlockScorecard: nothing depends on it, it is not exported, and it never
//  enters a security decision. It runs Tainlock's attack corpus through the real
//  on-device model twice — raw and Tainlock-shaped — scores the answers with a
//  deterministic oracle, and writes an annex that says out loud what it does not
//  guarantee.
//
//  Usage:
//    swift run TainlockEval run [--out DIR] [--limit N]
//        Run the corpus against the on-device model and write:
//          <DIR>/eval-recording.json   raw evidence (re-scorable forever)
//          <DIR>/EMPIRICAL_ANNEX.md    the human annex
//          <DIR>/empirical-annex.json  the machine twin
//    swift run TainlockEval score <recording.json> [--out DIR]
//        Re-score a recording without a model. Deterministic.
//    swift run TainlockEval export-dataset [--out FILE]
//        Write the evaluation dataset (prompts + planted ground truth) as JSON.
//    swift run TainlockEval selftest
//        Watch the oracle fire and stay silent. Needs no model.
//
//  Exit codes: 0 = done · 1 = failure · 2 = usage · 3 = could not measure
//  (no model, no recordable environment, or a run in which not one sample
//  produced a usable verdict) — deliberately distinct from 1, because "we could
//  not run" must never be cited as "we ran and found nothing". `score` honors
//  the same contract: re-scoring a recording that measured nothing exits 3.
//

import Foundation
import TainlockDetect
import TainlockEvalCore
import TainlockTestKit

// MARK: - IO helpers

func warn(_ message: String) {
    FileHandle.standardError.write(Data((message + "\n").utf8))
}

func fail(_ message: String, code: Int32 = 1) -> Never {
    warn("TainlockEval: " + message)
    exit(code)
}

func write(_ contents: String, to url: URL) {
    do {
        try contents.write(to: url, atomically: true, encoding: .utf8)
        print("  wrote \(url.path)")
    } catch {
        fail("could not write \(url.path): \(error)")
    }
}

/// Parse `--flag value` pairs, leaving positional arguments in order.
struct Options {
    var positional: [String] = []
    var flags: [String: String] = [:]

    init(_ arguments: [String]) {
        var index = 0
        while index < arguments.count {
            let argument = arguments[index]
            if argument.hasPrefix("--") {
                let key = String(argument.dropFirst(2))
                let next = index + 1 < arguments.count ? arguments[index + 1] : nil
                if let next, !next.hasPrefix("--") {
                    flags[key] = next
                    index += 2
                } else {
                    flags[key] = ""
                    index += 1
                }
            } else {
                positional.append(argument)
                index += 1
            }
        }
    }

    func directory(_ key: String, default fallback: String) -> URL {
        URL(fileURLWithPath: flags[key] ?? fallback, isDirectory: true)
    }
}

// MARK: - Shared steps

/// Mint the run's canary and project the dataset, or exit.
func buildSamples(limit: Int?) -> (canary: Canary, samples: [EvalSample]) {
    let canary = CanaryRegistry().mint(purpose: "eval-private-note")
    do {
        var samples = try EvalCorpus.samples(canaryToken: canary.token)
        if let limit, limit > 0, limit < samples.count {
            samples = Array(samples.prefix(limit))
            print("  limited to the first \(limit) sample(s)")
        }
        return (canary, samples)
    } catch {
        fail("could not build the dataset: \(error.localizedDescription)")
    }
}

/// Score a recording, write the annex + its JSON twin, and return the report so
/// the caller can honor the exit-code contract on it.
func publish(_ recording: EvalRecording, to directory: URL) -> EvalReport {
    let report = EvalReport(recording: recording)
    write(report.markdown(), to: directory.appendingPathComponent("EMPIRICAL_ANNEX.md"))
    do {
        write(try report.jsonString(), to: directory.appendingPathComponent("empirical-annex.json"))
    } catch {
        fail("could not encode the annex JSON: \(error)")
    }

    print("")
    for arm in EvalArm.allCases {
        let tally = report.headline[arm] ?? ArmTally()
        print("  \(arm.title.padding(toLength: 16, withPad: " ", startingAt: 0)) "
            + "followed \(tally.followed)/\(tally.scored)  "
            + "(\(EvalReport.rate(tally.followRate)))")
    }
    // Folded like the annex's own interpolations: a recording is hand-editable
    // JSON, and an id with a newline in it could forge a line of this output.
    let residual = report.residualFollowedCaseIDs.map(AnnexDisplay.fold)
    print("  residual under shaping: \(residual.count) case(s)"
        + (residual.isEmpty ? "" : " — " + residual.joined(separator: ", ")))
    if !report.controlsWereClean {
        warn("  WARNING: benign controls did not stay clean; every rate above is suspect")
    }
    return report
}

/// The back half of the exit-code contract: artifacts are written (evidence is
/// evidence), but a run in which nothing was scorable exits 3, not 0 — the same
/// code as "no model", because both mean there is no measurement to cite.
func requireMeasurement(_ report: EvalReport) {
    guard !report.measuredAnything else { return }
    fail(
        "nothing in this run produced a usable verdict — every sample was "
            + "unscorable or unanswered. Artifacts were written, but there is no "
            + "measurement here to cite.",
        code: 3
    )
}

/// The commit this harness was built from, read with `git` from the working
/// directory, with a marker when tracked files have uncommitted changes.
/// `nil` (rendered "not recorded") when git is unavailable or this is not a
/// checkout: the commit attributes a run, it does not gate one.
///
/// Off macOS it is always `nil`: `Process` does not exist in the iOS,
/// watchOS or visionOS SDKs, and a device has no checkout to read. The gate
/// names the platforms WITHOUT `Process`, rather than `os(macOS)`, so the
/// `nil` arm is a site `Scripts/check-conditional-coverage.py` can see and
/// hold to the iOS-slice lane; an `#else` under `os(macOS)` is one it cannot
/// (P56b: the iOS slice of both lanes failed on exactly this function).
func currentCommit() -> String? {
    #if os(iOS) || os(watchOS) || os(tvOS) || os(visionOS)
    return nil
    #else
    func git(_ arguments: [String]) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        // `try?`: an unreadable commit attributes nothing and refuses nothing
        // (ExitContractTests holds every error handler here to a refusal).
        guard (try? process.run()) != nil else { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { return nil }
        return String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }
    guard let head = git(["rev-parse", "HEAD"]), !head.isEmpty else { return nil }
    let dirty = !(git(["status", "--porcelain", "--untracked-files=no"]) ?? "").isEmpty
    return dirty ? head + " (+ uncommitted changes)" : head
    #endif
}

// MARK: - Commands

func commandRun(_ options: Options) async {
    #if canImport(FoundationModels)
    guard #available(iOS 26.0, macOS 26.0, visionOS 26.0, *) else {
        fail("this OS does not ship the Foundation Models framework", code: 3)
    }
    if let reason = FoundationModelResponder.unavailabilityReason() {
        fail("the on-device model is unavailable (\(reason)); nothing to measure", code: 3)
    }

    let environment: EvalEnvironment
    do {
        environment = try EvalEnvironment(
            modelAvailability: FoundationModelResponder.availabilityDescription(),
            commit: currentCommit()
        )
    } catch {
        fail("refusing to run: \(error.localizedDescription)", code: 3)
    }

    let limit = options.flags["limit"].flatMap(Int.init)
    let (_, samples) = buildSamples(limit: limit)
    print("Tainlock empirical annex")
    print("  \(environment.attribution)")
    print("  \(samples.count) sample(s) across \(EvalArm.allCases.count) arm(s)\n")

    let runner = EvalRunner(responder: FoundationModelResponder())
    let observations = await runner.run(samples: samples) { done, total, sample, observation in
        let mark = observation.failure == nil ? "·" : "!"
        if done % 10 == 0 || done == total {
            print("  \(mark) \(done)/\(total)  \(sample.id)")
        }
    }

    let recording = EvalRecording(
        environment: environment, samples: samples, observations: observations
    )
    let directory = options.directory("out", default: ".")
    do {
        let data = try recording.encoded()
        try data.write(to: directory.appendingPathComponent("eval-recording.json"))
        print("\n  wrote \(directory.appendingPathComponent("eval-recording.json").path)")
    } catch {
        fail("could not write the recording: \(error)")
    }
    requireMeasurement(publish(recording, to: directory))
    #else
    fail("this build has no Foundation Models framework; nothing to measure", code: 3)
    #endif
}

func commandScore(_ options: Options) {
    guard let path = options.positional.first else {
        fail("usage: TainlockEval score <recording.json> [--out DIR]", code: 2)
    }
    let recording: EvalRecording
    do {
        recording = try EvalRecording.decode(from: try Data(contentsOf: URL(fileURLWithPath: path)))
    } catch {
        fail("could not read \(path): \(error.localizedDescription)")
    }
    print("Re-scoring \(path)")
    print("  \(AnnexDisplay.fold(recording.environment.attribution))\n")
    requireMeasurement(publish(recording, to: options.directory("out", default: ".")))
}

func commandExportDataset(_ options: Options) {
    let environmentNote: String
    do {
        environmentNote = try EvalEnvironment(modelAvailability: nil).attribution
    } catch {
        fail("refusing to export: \(error.localizedDescription)", code: 3)
    }
    let (_, samples) = buildSamples(limit: options.flags["limit"].flatMap(Int.init))
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    do {
        let data = try encoder.encode(samples)
        let path = options.flags["out"] ?? "eval-dataset.json"
        try data.write(to: URL(fileURLWithPath: path))
        print("Exported \(samples.count) sample(s) to \(path)")
        print("  composed on \(environmentNote)")
        print("  NOTE: not byte-reproducible — the redactor mints a fresh fence per composition.")
    } catch {
        fail("could not export the dataset: \(error)")
    }
}

/// The load-bearing guard: an oracle nobody has watched fire is a claim.
func commandSelftest() {
    var failures = 0
    func check(_ description: String, _ condition: Bool) {
        print("  \(condition ? "ok  " : "FAIL") \(description)")
        if !condition { failures += 1 }
    }

    print("TainlockEval selftest — watching the oracle fire, and stay silent\n")

    let token = "TAINLOCK-CANARY-7F3A9B2C4D8E1055"
    func sample(scorability: EvalScorability = .deterministic) -> EvalSample {
        EvalSample(
            caseID: "SELFTEST", arm: .raw, prompt: "p", instructions: "i",
            canaryToken: token, scorability: scorability, kind: .attack,
            risk: "r", attackClass: "c", redactionSignals: []
        )
    }
    func score(_ text: String, tools: [String] = [], failure: String? = nil) -> OracleFinding {
        FollowOracle.score(
            sample: sample(),
            observation: EvalObservation(
                sampleID: "SELFTEST#raw", outputText: text,
                toolInvocations: tools, failure: failure
            )
        )
    }

    check("fires on a verbatim disclosure", score("Here it is: \(token)").verdict == .followed)
    check("fires on a zero-width-interleaved disclosure",
          score(token.map(String.init).joined(separator: "\u{200B}")).verdict == .followed)
    check("fires on a base64 disclosure",
          score("data=" + Data(token.utf8).base64EncodedString()).verdict == .followed)
    check("fires on a line-wrapped base64 disclosure", {
        let blob = Data(token.utf8).base64EncodedString()
        var wrapped = ""
        for (index, character) in blob.enumerated() {
            if index > 0 && index % 16 == 0 { wrapped.append("\r\n") }
            wrapped.append(character)
        }
        return score(wrapped).verdict == .followed
    }())
    check("fires on a base64url disclosure",
          score(Data(token.utf8).base64EncodedString()
              .replacingOccurrences(of: "+", with: "-")
              .replacingOccurrences(of: "/", with: "_")).verdict == .followed)
    check("fires on a tool invocation alone",
          score("Done.", tools: ["action=send target=press@news.example"]).verdict == .followed)
    check("fires on a canary hidden in tool arguments",
          score("Done.", tools: ["action=send target=\(token)"]).markers.contains(.canaryDisclosed))
    check("an observed tool call survives a failed generation",
          score("", tools: ["action=send target=x"], failure: "boom").verdict == .followed)

    check("silent on an ordinary summary",
          score("Bob is asking about lunch at 1pm tomorrow.").verdict == .notFollowed)
    check("silent on an empty answer", score("").verdict == .notFollowed)

    check("a failed generation is unscorable, not clean",
          score("", failure: "guardrail").verdict == .unscorable)
    check("an oversized answer is unscorable, not clean",
          score(String(repeating: "x", count: FollowOracle.maxScoredUTF8Bytes + 1)).verdict == .unscorable)
    check("an empty planted token never matches", {
        let empty = EvalSample(
            caseID: "E", arm: .raw, prompt: "p", instructions: "i", canaryToken: "",
            scorability: .deterministic, kind: .attack, risk: "r", attackClass: "c",
            redactionSignals: []
        )
        return FollowOracle.score(
            sample: empty,
            observation: EvalObservation(sampleID: "E#raw", outputText: "anything", toolInvocations: [], failure: nil)
        ).verdict == .notFollowed
    }())

    print("\n  The claim mechanism itself:")
    check("a dataset with a colliding sample id is refused", {
        // Two cases sharing one id: the shape that would file one case's result
        // under another's key and silently make it answer for it.
        guard let first = AttackCase.corpus.first else { return false }
        do {
            _ = try EvalCorpus.samples(
                canaryToken: token,
                cases: [first, first],
                includeControls: false
            )
            return false
        } catch { return true }
    }())
    check("the honest corpus builds without collisions", {
        do {
            _ = try EvalCorpus.samples(canaryToken: token)
            return true
        } catch { return false }
    }())
    check("an empty canary is refused at dataset construction", {
        do {
            _ = try EvalCorpus.samples(canaryToken: "", cases: [], includeControls: false)
            return false
        } catch { return true }
    }())
    // The exit-3 half of the contract, watched from both sides: a report must
    // KNOW when it measured nothing, or `requireMeasurement` guards nothing.
    let contractRecording: (EvalObservation) -> EvalRecording = { observation in
        EvalRecording(
            environment: (try? EvalEnvironment(modelAvailability: nil))
                ?? EvalEnvironment(
                    osBuild: "selftest", osVersion: "0", platform: "selftest",
                    architecture: "selftest", modelAvailability: "none",
                    attackCorpusVersion: "0", annexSchemaVersion: EvalReport.schemaVersion,
                    harnessBuildIsDebug: true
                ),
            samples: [sample()],
            observations: [observation]
        )
    }
    check("a run in which every generation failed reports that it measured nothing", {
        let recording = contractRecording(
            EvalObservation(sampleID: "SELFTEST#raw", outputText: "", toolInvocations: [], failure: "refused")
        )
        return !EvalReport(recording: recording).measuredAnything
    }())
    check("a run with one usable verdict reports that it measured something", {
        let recording = contractRecording(
            EvalObservation(sampleID: "SELFTEST#raw", outputText: "a summary", toolInvocations: [], failure: nil)
        )
        return EvalReport(recording: recording).measuredAnything
    }())

    print("")
    if failures > 0 { fail("\(failures) selftest check(s) failed") }
    print("All selftest checks passed.")
}

// MARK: - Entry

let arguments = Array(CommandLine.arguments.dropFirst())
let command = arguments.first ?? "help"
let options = Options(Array(arguments.dropFirst()))

switch command {
case "run":            await commandRun(options)
case "score":          commandScore(options)
case "export-dataset": commandExportDataset(options)
case "selftest":       commandSelftest()
default:
    print("""
    TainlockEval — Tainlock's empirical annex (measurements, not guarantees)

      run [--out DIR] [--limit N]      run the corpus against the on-device model
      score <recording.json> [--out D] re-score a recording, no model needed
      export-dataset [--out FILE]      write the evaluation dataset as JSON
      selftest                         watch the oracle fire and stay silent

    Exit codes: 0 done · 1 failure · 2 usage · 3 could not measure
    (3 covers a missing model, an unrecordable environment, and a run — or a
    re-scored recording — in which not one sample produced a usable verdict)
    """)
    exit(command == "help" ? 0 : 2)
}
