// SPDX-License-Identifier: Apache-2.0
//
//  main.swift
//  SentinelConformance — internal governance tooling (NOT a package product)
//
//  The conformance-suite runner and level-report emitter (CONFORMANCE.md).
//  Same standing as SentinelScorecard: a leaf executable target — nothing
//  depends on it, it is not exported as a product, and it never enters a
//  security decision. All logic lives in SentinelTestKit
//  (ConformanceHarness, ConformanceLevelReport) so tests drive it directly;
//  this file is IO and exit codes.
//
//  Usage:
//    swift run SentinelConformance vectors [FILE]      replay the conformance
//        vectors (default Conformance/vectors-v1.json) through the real
//        engine; exit 1 on any violation or vacuous vector.
//    swift run SentinelConformance report DIR [--json] [--require L1|L2|L3]
//        evaluate the well-known artifacts in DIR — sentinel-audit.json,
//        benchmark-results.json, conformance-attestation.json (each
//        optional; absence is reported, not an error) — and print the level
//        report. With --require, exit 1 unless that level is satisfied.
//
//  Exit codes: 0 success · 1 vectors failed / required level unmet · 2 usage.
//

import Foundation
import SentinelTestKit

func warn(_ message: String) {
    FileHandle.standardError.write(Data((message + "\n").utf8))
}

func usage() -> Never {
    warn("""
    SentinelConformance: unknown or incomplete command.
    Usage:
      SentinelConformance vectors [FILE]                       replay the vector suite
      SentinelConformance report DIR [--json] [--require LVL]  emit the level report
    """)
    exit(2)
}

let arguments = Array(CommandLine.arguments.dropFirst())

switch arguments.first {
case "vectors":
    let path = arguments.count >= 2 ? arguments[1] : "Conformance/vectors-v1.json"
    // Bounded read (cap + 1 bytes): the loader's own size cap then refuses an
    // over-limit file without this process ever holding all of it in memory.
    guard let bytes = boundedFileRead(atPath: path, limit: ConformanceVectorFile.maxFileBytes) else {
        warn("SentinelConformance: cannot read \(path)")
        exit(1)
    }
    let file: ConformanceVectorFile
    do {
        file = try ConformanceVectorFile.load(from: bytes)
    } catch {
        warn("SentinelConformance: vector file refused: \(error.localizedDescription)")
        exit(1)
    }
    let report = await ConformanceHarness(engine: .sentinel).run(file)
    print("conformance vectors v\(file.version) (spec \(file.specVersion)): "
        + "\(report.vectorsRun) vectors, \(report.expansionsRun) engine consultations")
    for failure in report.failures {
        print("  FAIL [\(failure.groupID)/\(failure.vectorID)] \(failure.detail)")
    }
    for id in report.vacuousVectorIDs {
        print("  VACUOUS \(id) — an abstract signal class had no concrete member")
    }
    if report.passed && report.vacuousVectorIDs.isEmpty {
        print("every vector held against the real engine.")
        exit(0)
    }
    warn("SentinelConformance: \(report.failures.count) violation(s), "
        + "\(report.vacuousVectorIDs.count) vacuous — this build does not pass its vectors.")
    exit(1)

case "report":
    guard arguments.count >= 2 else { usage() }
    let directory = URL(fileURLWithPath: arguments[1], isDirectory: true)
    var wantsJSON = false
    var required: String?
    var index = 2
    while index < arguments.count {
        switch arguments[index] {
        case "--json":
            wantsJSON = true
        case "--require":
            index += 1
            guard index < arguments.count, ["L1", "L2", "L3"].contains(arguments[index]) else {
                usage()
            }
            required = arguments[index]
        default:
            usage()
        }
        index += 1
    }

    // Bounded reads: `evaluate` fails the leg of anything over
    // `maxArtifactBytes`, and this process never holds more than one byte
    // past that cap per artifact — a hostile artifact cannot memory-exhaust
    // the tool before the cap is even consulted.
    func artifact(_ name: String) -> Data? {
        boundedFileRead(
            atPath: directory.appendingPathComponent(name).path,
            limit: ConformanceLevelReport.maxArtifactBytes)
    }
    let report = ConformanceLevelReport.evaluate(
        auditReport: artifact("sentinel-audit.json"),
        benchmarkResults: artifact("benchmark-results.json"),
        attestation: artifact("conformance-attestation.json"))

    if wantsJSON {
        do {
            print(try report.jsonString(), terminator: "")
        } catch {
            warn("SentinelConformance: failed to encode the report: \(error)")
            exit(1)
        }
    } else {
        print(report.text(), terminator: "")
    }

    if let required {
        let satisfied = report.levels.first(where: { $0.id == required })?.satisfied == true
        if !satisfied {
            warn("SentinelConformance: required level \(required) is not satisfied.")
            exit(1)
        }
    }
    exit(0)

default:
    usage()
}
