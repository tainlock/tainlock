// SPDX-License-Identifier: Apache-2.0
//
//  main.swift
//  SentinelFuzz — internal fuzzing tooling (NOT a package product)
//
//  A seeded, property-based fuzz harness for Sentinel's parsers and
//  canonicalizer. It exists because `SentinelTestKit` deliberately does not
//  import Testing: the corpus, the harness, and now this fuzzer can be driven
//  from ANY context — an executable, a fuzzer, XCTest — not only a `swift test`
//  run. This is that fuzzer.
//
//  WHAT IT IS, HONESTLY: seeded generative fuzzing with assertion ORACLES. It
//  draws inputs from hand-written adversarial distributions and checks
//  properties the source files actually document. It is NOT coverage-guided
//  fuzzing: there is no instrumentation, no corpus evolution, no test-case
//  minimization, and no sanitizer-driven feedback. libFuzzer
//  (`-sanitize=fuzzer`) is not reachable from a plain SwiftPM target here, and
//  wiring it in would add tooling the runtime-TCB rule keeps out of this
//  package. What this harness gives instead is determinism (a seed replays a
//  run), reproducibility (a failing input is written to `fuzz-artifacts/` and
//  `replay`ed byte-for-byte), and oracles stronger than "it did not crash".
//
//  It never enters a security decision: it only reads public/package API and
//  asserts. Nothing in the package depends on it.
//
//  Usage:
//    swift run SentinelFuzz [--seconds N] [--iterations N] [--seed HEX]
//                           [--target NAME] [--max-case-seconds N]
//                           [--artifacts DIR] [--quiet]
//    swift run SentinelFuzz replay <artifact.json>
//    swift run SentinelFuzz replay <base64> --target NAME [--generator LABEL]
//    swift run SentinelFuzz targets
//

import Foundation

let usage = """
    SentinelFuzz — seeded generative fuzzing of Sentinel's parsers and canonicalizer.

    Usage:
      SentinelFuzz [options]                     run the fuzzing loop
      SentinelFuzz replay <artifact.json>        re-run one recorded failing case
      SentinelFuzz replay <base64> --target N    re-run raw bytes against one target
      SentinelFuzz targets                       list the target names

    Options:
      --seconds N            wall-clock budget (default 5)
      --iterations N         maximum cases (default unbounded within --seconds)
      --seed HEX             64-bit seed in hex (default: derived from the clock)
      --target NAME          run only this target (default: all, round-robin)
      --max-case-seconds N   per-case time cap (default 5); exceeding it is a failure
      --artifacts DIR        where failing cases are written (default fuzz-artifacts)
      --quiet                suppress the success summary

    Exit codes: 0 all oracles held · 1 an oracle was violated (see the artifact) ·
                2 a usage error. `replay` exits 1 when the violation REPRODUCES.
    """

/// Parse a `--flag value` command line. Returns nil on a malformed flag.
func parseOptions(_ arguments: [String]) -> [String: String]? {
    var flags: [String: String] = [:]
    var index = 0
    while index < arguments.count {
        let argument = arguments[index]
        guard argument.hasPrefix("--") else { return nil }
        let key = String(argument.dropFirst(2))
        if key == "quiet" {
            flags[key] = "1"
            index += 1
            continue
        }
        guard index + 1 < arguments.count else { return nil }
        flags[key] = arguments[index + 1]
        index += 2
    }
    return flags
}

func fail(_ message: String) -> Never {
    FuzzIO.error("SentinelFuzz: " + message)
    exit(2)
}

let arguments = Array(CommandLine.arguments.dropFirst())

switch arguments.first {
case "help", "--help", "-h":
    FuzzIO.out(usage)
    exit(0)

case "targets":
    FuzzIO.out(FuzzTargets.names.joined(separator: "\n"))
    exit(0)

case "replay":
    guard arguments.count >= 2 else { fail("replay needs an artifact path or base64 payload") }
    let subject = arguments[1]
    guard let flags = parseOptions(Array(arguments.dropFirst(2))) else {
        fail("malformed options after `replay`\n\n" + usage)
    }
    // Reject unknown flags here exactly as the run path does — a typo like
    // `--generater` must be an error, never a silently ignored no-op.
    let knownReplayFlags: Set<String> = ["target", "generator"]
    for key in flags.keys where !knownReplayFlags.contains(key) {
        fail("unknown option --\(key) after `replay`\n\n" + usage)
    }
    if FileManager.default.fileExists(atPath: subject) {
        do {
            exit(FuzzDriver.replay(try ArtifactStore.read(subject)))
        } catch {
            fail("could not read artifact \(subject): \(error)")
        }
    }
    // Raw base64: a single part, against an explicitly named target.
    guard let targetName = flags["target"] else {
        fail("replaying raw base64 needs --target NAME (known: "
            + FuzzTargets.names.joined(separator: ", ") + ")")
    }
    guard let input = FuzzInput.fromBase64(
        [subject], generator: flags["generator"] ?? "replay/raw") else {
        fail("`\(subject)` is neither an existing file nor valid base64")
    }
    // `capSeconds: nil` — raw bytes carry no recorded threshold, so `replay`
    // applies the target's default cap rather than running unbounded.
    let artifact = FuzzArtifact(
        target: targetName, generator: input.generator, seedHex: "REPLAY",
        iteration: 0, oracle: "(replayed from base64)", detail: "(none recorded)",
        elapsedSeconds: 0, capSeconds: nil,
        partsBase64: input.base64Parts, rendering: input.rendering())
    exit(FuzzDriver.replay(artifact))

default:
    guard let flags = parseOptions(arguments) else {
        fail("malformed options\n\n" + usage)
    }

    let knownFlags: Set<String> = [
        "seconds", "iterations", "seed", "target", "max-case-seconds", "artifacts", "quiet",
    ]
    for key in flags.keys where !knownFlags.contains(key) {
        fail("unknown option --\(key)\n\n" + usage)
    }

    let seed: UInt64
    if let raw = flags["seed"] {
        guard let parsed = UInt64(raw.hasPrefix("0x") ? String(raw.dropFirst(2)) : raw, radix: 16)
        else { fail("--seed expects a hexadecimal 64-bit value, got `\(raw)`") }
        seed = parsed
    } else {
        // Clock-derived, then PRINTED — an exploration run is reproducible the
        // moment it reports anything.
        seed = UInt64(bitPattern: Int64(Date().timeIntervalSince1970 * 1_000_000))
            ^ 0x5DEE_CE66_D8CB_1234
    }

    var targets = FuzzTargets.all
    if let name = flags["target"] {
        guard let only = FuzzTargets.named(name) else {
            fail("unknown target `\(name)` (known: " + FuzzTargets.names.joined(separator: ", ") + ")")
        }
        targets = [only]
    }

    func positiveDouble(_ key: String, default fallback: Double) -> Double {
        guard let raw = flags[key] else { return fallback }
        // `isFinite` matters: `Double("inf")` parses and is > 0, but an infinite
        // budget or per-case cap would silently disable a time bound.
        guard let parsed = Double(raw), parsed > 0, parsed.isFinite else {
            fail("--\(key) expects a positive finite number, got `\(raw)`")
        }
        return parsed
    }

    let iterations: Int
    if let raw = flags["iterations"] {
        guard let parsed = Int(raw), parsed > 0 else {
            fail("--iterations expects a positive integer, got `\(raw)`")
        }
        iterations = parsed
    } else {
        iterations = Int.max
    }

    let options = FuzzOptions(
        seed: seed,
        seconds: positiveDouble("seconds", default: 5),
        iterations: iterations,
        maxCaseSeconds: positiveDouble("max-case-seconds",
                                       default: FuzzDefaults.maxCaseSeconds),
        artifactDirectory: flags["artifacts"] ?? ArtifactStore.directoryName,
        quiet: flags["quiet"] != nil)

    exit(FuzzDriver(options: options, targets: targets).run())
}
