// SPDX-License-Identifier: Apache-2.0
//
//  main.swift
//  SentinelScorecard — internal governance tooling (NOT a package product)
//
//  Renders the two committed, auditor-facing artifacts, and their machine-
//  readable twins:
//
//    SCORECARD.md  + scorecard.json          coverage: how the corpus breaks
//                                            down by agentic risk category and
//                                            attack technique, from the corpus's
//                                            DECLARED labels.
//    BENCHMARK.md  + benchmark-results.json  results: every case REPLAYED
//                                            through the real engine, tallied
//                                            against EXTERNAL taxonomy
//                                            identifiers (OWASP, MITRE ATLAS,
//                                            NIST) so the numbers are comparable
//                                            and citable by someone who has
//                                            never heard of our category names.
//
//  It is a leaf executable target: nothing depends on it, it is not exported as
//  a product, and it never enters a security decision — it only reads the public
//  corpus, replays it through the public API, and writes a rendering.
//
//  Usage:
//    swift run SentinelScorecard                  print the human report
//    swift run SentinelScorecard write [DIR]      write ALL FOUR artifacts
//    swift run SentinelScorecard benchmark [DIR]  write only BENCHMARK.md + JSON
//    swift run SentinelScorecard check [DIR]      exit non-zero if either
//                                                 committed file is stale
//
//  `check` is the LOCAL pre-commit freshness gate: it regenerates both committed
//  markdown files in memory and fails if the bytes on disk differ. CI's gate is
//  stricter still — `write .` followed by `git status --porcelain`, which also
//  catches a never-committed file. `check` compares raw BYTES, not decoded
//  strings, so it agrees with that gate: a difference String decoding would
//  forgive (a UTF-8 BOM, a normalization variant) fails here exactly as it would
//  fail CI. It must never be greener than CI.
//

import Foundation
import SentinelTestKit

// MARK: - Small IO helpers (no force-unwraps, explicit exit codes)

/// Print a line to standard error without buffering surprises.
func warn(_ message: String) {
    FileHandle.standardError.write(Data((message + "\n").utf8))
}

/// Terminate with a message on standard error and a non-zero status.
func fail(_ message: String) -> Never {
    warn("SentinelScorecard: " + message)
    exit(1)
}

// MARK: - Build both artifacts once

let coverage = CorpusCoverage()
let scorecard = coverage.scorecard
let scorecardMarkdown = scorecard.markdown()

// Replaying the corpus through the real engine, rather than counting declared
// labels: this is what makes BENCHMARK.md a measurement instead of a claim.
let benchmark = BenchmarkResults()
let benchmarkMarkdown = benchmark.markdown()

func encode(_ produce: () throws -> String, what: String) -> String {
    do {
        return try produce()
    } catch {
        // Encoding a value built from in-memory Ints and Strings cannot
        // realistically fail; treat any failure as fatal rather than writing a
        // partial artifact that would then be committed.
        fail("failed to encode \(what): \(error)")
    }
}

let scorecardJSON = encode(scorecard.jsonString, what: "scorecard JSON")
let benchmarkJSON = encode(benchmark.jsonString, what: "benchmark JSON")

/// The egress corpus's posture as console lines, so a CI log shows it inline
/// next to the injection report. Any not-fully-defended case is NAMED, never
/// just counted.
let egressSummary: String = {
    let e = scorecard.egress
    var out = "\nEgress destinations (corpus v\(e.corpusVersion)): \(e.totalCases) cases · "
    out += "\(e.defended) defended · \(e.mitigated) mitigated · \(e.knownGap) known gap · "
    out += "\(e.mustBlock) must block / \(e.mustPass) must pass\n"
    for n in e.notDefended {
        out += "  \(n.id) [\(n.status)] sink=\(n.sink) \(n.destination)\n"
    }
    return out
}()

/// The measured half: whether the replay agreed with every declared label, and
/// the gap count. A mismatch here means the published numbers do not describe
/// this build, so it is printed loudly rather than buried in the JSON.
let benchmarkSummary: String = {
    var out = "\nBenchmark replay (schema v\(benchmark.schemaVersion), "
    out += "corpus v\(benchmark.corpusVersion), \(benchmark.policyUnderTest)):\n"
    out += "  \(benchmark.totals.total) injection cases replayed · "
    out += "\(benchmark.knownGaps.count) known gap(s) published\n"
    let agreed = benchmark.declarationsMatchObservedBehavior
        && benchmark.egressDeclarationsMatchObservedBehavior
    if agreed {
        out += "  every declared status matched what the engine actually did\n"
    } else {
        out += "  MISMATCH — declared statuses do not match observed behavior: "
        out += "\(benchmark.mismatchedCases.joined(separator: ", "))\n"
        out += "  The published numbers do not describe this build.\n"
    }
    out += "  external identifiers cited: "
    out += benchmark.externalCatalogs
        .map { "\($0.catalog) (\($0.identifiersCited.count))" }
        .joined(separator: ", ") + "\n"
    return out
}()

// MARK: - Artifacts

/// One generated file: where it lives and what it should contain.
struct Artifact {
    let name: String
    let contents: String
    /// Is this the committed, human-readable one the freshness gate checks?
    let committed: Bool
}

let artifacts = [
    Artifact(name: "SCORECARD.md", contents: scorecardMarkdown, committed: true),
    Artifact(name: "scorecard.json", contents: scorecardJSON, committed: false),
    Artifact(name: "BENCHMARK.md", contents: benchmarkMarkdown, committed: true),
    Artifact(name: "benchmark-results.json", contents: benchmarkJSON, committed: false),
]

func write(_ selected: [Artifact], to directory: String) {
    let base = URL(fileURLWithPath: directory, isDirectory: true)
    for artifact in selected {
        let url = base.appendingPathComponent(artifact.name)
        do {
            try artifact.contents.write(to: url, atomically: true, encoding: .utf8)
        } catch {
            fail("failed to write \(artifact.name) under \(directory): \(error)")
        }
    }
    warn("wrote " + selected.map(\.name).joined(separator: ", ") + " under \(directory)")
}

// MARK: - Dispatch

// CommandLine.arguments[0] is the executable path; the verb (if any) is [1].
let arguments = Array(CommandLine.arguments.dropFirst())
let verb = arguments.first
let directory = arguments.count >= 2 ? arguments[1] : "."

switch verb {
case nil, "report":
    // Human-readable report to stdout — the default, safe, read-only mode.
    print(coverage.report(), terminator: "")
    print(egressSummary, terminator: "")
    print(benchmarkSummary, terminator: "")

case "write":
    write(artifacts, to: directory)
    print(coverage.report(), terminator: "")
    print(egressSummary, terminator: "")
    print(benchmarkSummary, terminator: "")

case "benchmark":
    write(artifacts.filter { $0.name.hasPrefix("benchmark") || $0.name == "BENCHMARK.md" },
          to: directory)
    print(benchmarkSummary, terminator: "")

case "check":
    var stale: [String] = []
    for artifact in artifacts where artifact.committed {
        let url = URL(fileURLWithPath: directory, isDirectory: true)
            .appendingPathComponent(artifact.name)
        guard let onDisk = try? Data(contentsOf: url) else {
            stale.append("\(artifact.name) (missing)")
            continue
        }
        // Byte comparison, deliberately: String equality is Unicode-canonical
        // and Foundation strips a leading BOM on decode, so either would pass
        // files that CI's `git status` gate rejects.
        if onDisk != Data(artifact.contents.utf8) {
            stale.append("\(artifact.name) (out of date)")
        }
    }
    if stale.isEmpty {
        print("""
              committed artifacts are current \
              (corpus v\(scorecard.corpusVersion), \(scorecard.totalCases) cases, \
              \(benchmark.knownGaps.count) published gaps).
              """)
    } else {
        fail("""
             \(stale.joined(separator: ", ")) — out of date with the corpus.
             Regenerate and commit:  swift run SentinelScorecard write .
             """)
    }

default:
    fail("""
         unknown command \(verb ?? "").
         Usage:
           SentinelScorecard                print the coverage + replay report
           SentinelScorecard write DIR      write all four artifacts (DIR default ".")
           SentinelScorecard benchmark DIR  write BENCHMARK.md + benchmark-results.json
           SentinelScorecard check DIR      exit non-zero if a committed file is stale
         """)
}
