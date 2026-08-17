// SPDX-License-Identifier: Apache-2.0
//
//  Artifacts.swift
//  TainlockFuzz — internal fuzzing tooling (NOT a package product)
//
//  A failing case is only useful if it comes back. Every violation writes a
//  self-contained artifact under `fuzz-artifacts/` that `replay` re-runs
//  against the same target — the failing-case-first workflow SECURITY.md
//  describes, applied to fuzzing rather than to a disclosure.
//

import Foundation

/// A reproducible record of one failing case.
///
/// **Guarantees:** `partsBase64` is the exact input the target saw, so
/// `TainlockFuzz replay <artifact>` reproduces the run without re-running the
/// generator (and therefore without depending on generator or toolchain
/// stability). `rendering` is escaped to printable ASCII, so a terminal-hostile
/// payload — bidi controls, escape sequences, megabytes of noise — can be read
/// in a CI log safely.
///
/// **Does not guarantee:** that the case is MINIMAL. There is no shrinker; the
/// artifact is the input as generated, which for the large size classes can be
/// hundreds of kilobytes.
struct FuzzArtifact: Codable {
    let target: String
    let generator: String
    let seedHex: String
    let iteration: Int
    let oracle: String
    let detail: String
    let elapsedSeconds: Double
    /// The per-case time cap that was in force when this case ran
    /// (`--max-case-seconds` × the target's `caseTimeMultiplier`).
    ///
    /// Recorded because the TIME oracles are the only ones `replay` cannot
    /// reconstruct from the input bytes alone: without the cap, a replay has
    /// no threshold to compare against and would report a still-slow case as
    /// fixed. Optional so artifacts written before this field existed still
    /// decode — `replay` falls back to the default base cap for the target.
    let capSeconds: Double?
    let partsBase64: [String]
    let rendering: [String]

    var input: FuzzInput? {
        FuzzInput.fromBase64(partsBase64, generator: generator)
    }
}

enum ArtifactStore {
    /// Where artifacts land. Git-ignored; uploaded by CI on failure.
    static let directoryName = "fuzz-artifacts"

    /// Write `artifact` and return the path, or `nil` if it could not be
    /// written (a failure to persist must never mask the finding itself — the
    /// caller still prints the full reproduction line).
    static func write(_ artifact: FuzzArtifact, directory: String = directoryName) -> String? {
        let base = URL(fileURLWithPath: directory, isDirectory: true)
        let name = "\(artifact.target)-\(artifact.seedHex)-\(artifact.iteration).json"
        let url = base.appendingPathComponent(name)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        do {
            try FileManager.default.createDirectory(
                at: base, withIntermediateDirectories: true)
            try encoder.encode(artifact).write(to: url, options: .atomic)
            return url.path
        } catch {
            return nil
        }
    }

    static func read(_ path: String) throws -> FuzzArtifact {
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        return try JSONDecoder().decode(FuzzArtifact.self, from: data)
    }
}
