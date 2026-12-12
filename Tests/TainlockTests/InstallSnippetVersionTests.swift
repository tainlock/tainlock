// SPDX-License-Identifier: Apache-2.0
//
//  InstallSnippetVersionTests.swift
//  TainlockTests — every documented install line names this build's version
//
//  P52-F16: README.md said `from: "0.2.0"`, GettingStarted.md `from: "0.1.0"`,
//  and VERIFYING.md `exact: "X.Y.Z"`, for one package. An adopter's first
//  copy-paste depended on which page they opened. This pins every documented
//  `.package(url:…, from:/exact:…)` line to `TainlockVersion.library`, the one
//  version string the package itself declares.
//
//  It pins CONSISTENCY, not resolvability: whether a tag exists is a fact
//  about the remote, which a test of the tree cannot see. The documents'
//  wording beside each snippet is true before and after a release is tagged. Same freshness discipline as
//  `ReadmeNumbersTests`, beside which it sits.
//

import Foundation
import Testing
@testable import Tainlock

@Suite("Install snippets name this build's version")
struct InstallSnippetVersionTests {

    /// The repo root, found by walking up to `Package.swift` (bounded), for
    /// the reason `ReadmeNumbersTests.repositoryRoot` gives: a fixed count of
    /// parent hops goes silently blind when the file moves.
    private static let repositoryRoot: URL? = {
        var directory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<12 {
            if FileManager.default.fileExists(
                atPath: directory.appendingPathComponent("Package.swift").path) {
                return directory
            }
            let parent = directory.deletingLastPathComponent()
            if parent == directory { break }
            directory = parent
        }
        return nil
    }()

    /// Every document that shows an adopter an install line.
    static let documents = [
        "README.md",
        "Sources/Tainlock/Tainlock.docc/GettingStarted.md",
        "VERIFYING.md",
    ]

    /// The versions named by every `.package(url: "…", from:/exact: "…")` in `text`.
    static func documentedVersions(in text: String) throws -> [String] {
        let pattern = try NSRegularExpression(
            pattern: #"\.package\(url:\s*"[^"]+",\s*(?:from|exact):\s*"([^"]*)"\)"#)
        return pattern.matches(in: text, range: NSRange(text.startIndex..., in: text))
            .compactMap { Range($0.range(at: 1), in: text).map { String(text[$0]) } }
    }

    @Test("Every documented install line names TainlockVersion.library",
          arguments: documents)
    func installLineMatchesLibraryVersion(_ document: String) throws {
        let root = try #require(Self.repositoryRoot, "repository root not found")
        let text = try String(contentsOf: root.appendingPathComponent(document), encoding: .utf8)
        let versions = try Self.documentedVersions(in: text)
        // Non-vacuous: a document whose snippet was reworded past the pattern
        // would otherwise pass with nothing checked.
        #expect(!versions.isEmpty, "\(document) shows no install line this test can read")
        for version in versions {
            #expect(version == TainlockVersion.library,
                    "\(document) installs \"\(version)\"; this build is \(TainlockVersion.library)")
        }
    }

    @Test("The reader fires on the drift it exists to catch")
    func readerSeesDrift() throws {
        // The exact pre-P54 spellings: each must be READ, so a wrong one fails.
        let old = """
            .package(url: "https://github.com/tainlock/tainlock.git", from: "0.1.0")
            .package(url: "https://github.com/tainlock/tainlock.git", exact: "X.Y.Z")
            """
        #expect(try Self.documentedVersions(in: old) == ["0.1.0", "X.Y.Z"])
        #expect(try Self.documentedVersions(in: "no snippet here").isEmpty)
    }
}
