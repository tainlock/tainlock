// SPDX-License-Identifier: Apache-2.0
//
//  ReadmeNumbersTests.swift
//  TainlockTests — the README's published figures must be the engine's figures
//
//  The README leads with numbers, and `swift run TainlockDemo --numbers` prints
//  the same numbers from the same replay. Two renderings of one truth is one
//  rendering too many unless something checks they agree — otherwise the README
//  drifts the first time the corpus grows, and the most-read document in the
//  repository quietly becomes the least accurate one.
//
//  So this suite regenerates the marked block from `BenchmarkResults` — the
//  MEASURED source, which replays every case through the real engine — and
//  requires the committed README to say exactly that. It is the same freshness
//  discipline the CI scorecard gate applies to SCORECARD.md, and the same reason
//  `RegisterFreshnessTests` exists.
//
//  A failure here is never "the test is stale". It means the README is claiming
//  something this build does not do.
//

import Foundation
import Testing
@testable import Tainlock
@testable import TainlockTestKit

@Suite("README measured numbers")
struct ReadmeNumbersTests {

    /// ONE corpus replay for the whole suite — see the note on
    /// `BenchmarkExportTests.shared`. The export is deterministic, so sharing
    /// changes nothing an assertion can observe.
    static let shared = BenchmarkResults()

    /// The repo root: the nearest ancestor of this file containing `Package.swift`.
    ///
    /// Found by walking up rather than by counting `deletingLastPathComponent()`
    /// calls. A fixed count is silently wrong the moment the file moves — and
    /// silently wrong here meant every test in this suite returned having
    /// asserted NOTHING, which Swift Testing reports as passed. A freshness gate
    /// that disables itself on a directory rename, while still printing a green
    /// tick over an unchecked README, is worse than no gate.
    private static let repositoryRoot: URL? = {
        var directory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        // Bounded: an unbounded walk would climb to `/` looking for a file that
        // is not there.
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

    /// A repository file's contents. `nil` only when the repository itself
    /// cannot be located; a file missing from a repository that IS located is a
    /// failure, and every caller requires it as one.
    private static func repositoryFile(_ name: String) -> String? {
        guard let repositoryRoot else { return nil }
        return try? String(contentsOf: repositoryRoot.appendingPathComponent(name),
                           encoding: .utf8)
    }

    private static let beginMarker = "<!-- BEGIN MEASURED NUMBERS"
    private static let endMarker = "<!-- END MEASURED NUMBERS -->"

    /// The block the README must contain, between its markers.
    private static func measuredBlock(_ results: BenchmarkResults) -> String {
        let matched = results.declarationsMatchObservedBehavior
            && results.egressDeclarationsMatchObservedBehavior
        // Hoisted: a closure's braces inside string interpolation ends the
        // interpolation early.
        let riskCategories = results.byRisk.filter { $0.tally.total > 0 }.count
        return """
            | Measurement | Result |
            |---|---|
            | Adversarial corpus (**v\(results.corpusVersion)**) | \
            **\(results.totals.total)** cases replayed — \
            **\(results.totals.defended)** defended · \
            **\(results.totals.mitigated)** mitigated · \
            **\(results.totals.knownGap)** known gap |
            | Egress corpus (**v\(results.egressCorpusVersion)**) | \
            **\(results.egressTotals.total)** cases replayed — \
            **\(results.egressMustBlock)** must block · \
            **\(results.egressMustPass)** must pass — \
            **\(results.egressTotals.defended)** defended · \
            **\(results.egressTotals.mitigated)** mitigated · \
            **\(results.egressTotals.knownGap)** known gap |
            | Declared status vs. observed behaviour | \
            **\(matched ? "every case matched" : "MISMATCHED — see BENCHMARK.md")** |
            | Agentic risk categories covered | **\(riskCategories)** |
            """
    }

    @Test("every published figure is the figure the engine produces")
    func publishedFiguresMatchTheEngine() throws {
        let readme = try #require(Self.repositoryFile("README.md"), """
            README.md could not be read from the repository root. This suite is \
            the README's freshness gate; skipping would report a green tick over \
            an unchecked document.
            """)
        guard let start = readme.range(of: Self.beginMarker),
              let end = readme.range(of: Self.endMarker, range: start.upperBound..<readme.endIndex)
        else {
            Issue.record("""
                README.md no longer contains the measured-numbers markers. They are \
                what keeps the published figures tied to the corpus — restore \
                '\(Self.beginMarker) ... \(Self.endMarker)' around the numbers table.
                """)
            return
        }

        // Everything after the opening comment closes, up to the end marker.
        let region = readme[start.upperBound..<end.lowerBound]
        guard let commentEnd = region.range(of: "-->") else {
            Issue.record("the measured-numbers opening comment is unterminated")
            return
        }
        let published = region[commentEnd.upperBound...]
            .trimmingCharacters(in: .whitespacesAndNewlines)

        let results = Self.shared
        let expected = Self.measuredBlock(results)

        #expect(published == expected, """
            README.md's measured-numbers block disagrees with what this build \
            actually does. The README is wrong, not this test — replace the block \
            between the markers with:

            \(expected)

            Published instead:

            \(published)
            """)
    }

    @Test("every known gap is named in the README")
    func everyKnownGapIsNamed() throws {
        let readme = try #require(Self.repositoryFile("README.md"), """
            README.md could not be read from the repository root. This suite is \
            the README's freshness gate; skipping would report a green tick over \
            an unchecked document.
            """)
        let results = Self.shared

        // BOTH directions are checked against the same scoped sentence. The
        // forward check used to search the whole document, so a gap ID deleted
        // from the published list but surviving anywhere else — a code block,
        // another section — satisfied it while the converse had nothing to say,
        // and the published list could silently go short.
        let named = try Self.gapIDsNamedIn(readme)

        for gap in results.knownGaps {
            #expect(named.contains(gap.id), """
                Known gap \(gap.id) (\(gap.why)) is not named in README.md's gap \
                list. A gap an auditor cannot see is not an honest gap — add it to \
                the list beside the numbers table, or remove the case if it is no \
                longer a gap.
                """)
        }

        // The converse: the README must not still be naming a gap that has since
        // been closed, which would understate the posture just as dishonestly.
        let live = Set(results.knownGaps.map(\.id))
        for claimed in named where !live.contains(claimed) {
            Issue.record("""
                README.md names \(claimed) as a known gap, but the corpus no longer \
                reports it as one. Remove it — a stale gap list is not a safe \
                direction to be wrong in, it just makes the document untrustworthy.
                """)
        }
    }

    /// Corpus-style identifiers (`ABC-001`) appearing in the README's known-gap
    /// sentence. Scoped to that sentence so unrelated identifiers elsewhere in
    /// the document are not mistaken for gap claims.
    ///
    /// Throws rather than returning empty when the anchor is missing. Returning
    /// `[]` made this the quietest failure in the suite: reword one sentence in
    /// the README and the converse check goes dark permanently, so a gap that
    /// has since been CLOSED can stay published forever under a green build.
    private static func gapIDsNamedIn(_ readme: String) throws -> Set<String> {
        let anchor = "known gaps are **named**"
        let sentence = try #require(readme.range(of: anchor), """
            README.md no longer contains the anchor '\(anchor)', which is what \
            scopes the published known-gap list. This check cannot run without it \
            — restore the phrase or update this test deliberately.
            """)
        let close = try #require(
            readme.range(of: ")", range: sentence.upperBound..<readme.endIndex),
            "the README's known-gap list is not closed by ')'")

        let text = String(readme[sentence.upperBound..<close.lowerBound])
        let pattern = try NSRegularExpression(pattern: "[A-Z]{3}-[0-9]{3}")
        let matches = pattern.matches(in: text, range: NSRange(text.startIndex..., in: text))
        let ids = Set(matches.compactMap { Range($0.range, in: text).map { String(text[$0]) } })

        #expect(!ids.isEmpty, """
            the README's known-gap sentence names no gap identifiers at all. \
            Either the list was emptied or its format changed; both directions of \
            the gap check would otherwise pass over nothing.
            """)
        return ids
    }

    /// Small counts as the README spells them.
    ///
    /// The prose says "The nine known gaps" and "demonstrates **three**" in the
    /// same paragraphs as byte-checked tables, and nothing read those words. A
    /// tenth gap would render `**10** known gap` in the table while the sentence
    /// beside it still said "nine" — both under a green build, in the document
    /// most readers judge the project by.
    private static func spelled(_ count: Int) -> String {
        let words = ["zero", "one", "two", "three", "four", "five", "six",
                     "seven", "eight", "nine", "ten", "eleven", "twelve"]
        return count < words.count ? words[count] : String(count)
    }

    @Test("the counts the README spells out in prose are the real counts")
    func spelledCountsAreCorrect() throws {
        let readme = try #require(Self.repositoryFile("README.md"),
                                  "README.md could not be read from the repository root")
        let results = Self.shared

        let gaps = results.knownGaps.count
        #expect(readme.contains("The \(Self.spelled(gaps)) known gaps are **named**"), """
            README.md should say "The \(Self.spelled(gaps)) known gaps are **named**" \
            — the corpus reports \(gaps). The table's figure and the sentence beside \
            it have to agree.
            """)

        let attacks = try #require(
            Self.repositoryFile("Sources/TainlockDemo/Attacks.swift"),
            "the demo's attack registry could not be read")
        let registry = try NSRegularExpression(
            pattern: #"static let all: \[Attack\] = \[([^\]]*)\]"#)
        let listed = try #require(
            registry.firstMatch(in: attacks,
                                range: NSRange(attacks.startIndex..., in: attacks))
                .flatMap { Range($0.range(at: 1), in: attacks) }
                .map { attacks[$0] },
            "Attacks.swift no longer declares `static let all: [Attack] = [...]`")
        let shipped = listed
            .split(separator: ",")
            .filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            .count

        #expect(readme.contains("demonstrates **\(Self.spelled(shipped))**"), """
            README.md should say "demonstrates **\(Self.spelled(shipped))**" — the \
            demo ships \(shipped) attacks.
            """)
    }

    @Test("the attacks the README advertises are the attacks the demo ships")
    func advertisedAttacksExist() throws {
        let readme = try #require(Self.repositoryFile("README.md"),
                                  "README.md could not be read from the repository root")
        let attacks = try #require(
            Self.repositoryFile("Sources/TainlockDemo/Attacks.swift"),
            "the demo's attack registry could not be read")

        // The demo target is an executable, so its registry cannot be imported
        // here. Reading the ids out of its source is the honest alternative to
        // maintaining a second copy of the list that could disagree with both.
        //
        // Indentation-insensitive on purpose: pinned to exactly eight leading
        // spaces, re-indenting two of three literals left ONE id matched, and a
        // `!shipped.isEmpty` guard is perfectly happy with one. The count is
        // cross-checked below so a shrinking match set is caught rather than
        // shrugged at.
        let pattern = try NSRegularExpression(pattern: #"(?m)^\s*id: "([a-z-]+)","#)
        let shipped = Set(pattern.matches(
            in: attacks, range: NSRange(attacks.startIndex..., in: attacks)
        ).compactMap { match in
            Range(match.range(at: 1), in: attacks).map { String(attacks[$0]) }
        })

        // The registry's own list is the authority on how many there should be.
        // Two independent readings of one file that disagree means this test has
        // stopped seeing part of it.
        let registry = try NSRegularExpression(
            pattern: #"static let all: \[Attack\] = \[([^\]]*)\]"#)
        let listed = try #require(
            registry.firstMatch(in: attacks,
                                range: NSRange(attacks.startIndex..., in: attacks))
                .flatMap { Range($0.range(at: 1), in: attacks) }
                .map { attacks[$0] },
            "Attacks.swift no longer declares `static let all: [Attack] = [...]`")
        let registeredCount = listed
            .split(separator: ",")
            .filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            .count

        #expect(shipped.count == registeredCount, """
            Attacks.swift registers \(registeredCount) attacks but only \
            \(shipped.count) id literal(s) were found. This test reads ids by \
            pattern, so a mismatch means it has gone partially blind — the \
            unmatched attacks are checked against the README in neither direction.
            """)

        for id in shipped {
            #expect(readme.contains("--attack \(id)") || readme.contains("`\(id)`"),
                    "the demo ships attack '\(id)' but the README never mentions it")
        }

        // And nothing advertised that does not exist: a README promising
        // `--attack foo` that exits 2 is worse than one that says nothing.
        let advertised = try NSRegularExpression(pattern: #"--attack ([a-z-]+)"#)
        for match in advertised.matches(
            in: readme, range: NSRange(readme.startIndex..., in: readme)) {
            guard let range = Range(match.range(at: 1), in: readme) else { continue }
            let id = String(readme[range])
            guard id != "all" else { continue }
            #expect(shipped.contains(id),
                    "README advertises `--attack \(id)`, which the demo does not ship")
        }
    }
}
