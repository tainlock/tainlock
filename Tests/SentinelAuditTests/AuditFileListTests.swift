// SPDX-License-Identifier: Apache-2.0
//
//  AuditFileListTests.swift
//  SentinelAuditTests
//
//  The CLI's input-resolution helpers, factored into SentinelAuditCore
//  precisely so these tests can exist: both helpers sit on the path by which
//  a gate is defused (an entry that resolves to the wrong path becomes a
//  SENTA100 warning, and warnings do not trip the default --fail-on error).
//

import SentinelAuditCore
import Testing

@Suite("Audit file-list resolution")
struct AuditFileListTests {

    @Test("a CRLF-authored --files-from list yields the same paths as a Unix one")
    func crlfListParsesLikeUnix() {
        // Regression (found by adversarial review): the untrimmed '\r' made
        // every entry an unreadable-file finding — warning severity — and
        // quietly defused a --fail-on error gate.
        let unix = "Sources/A.swift\nSources/B.swift\n"
        let windows = "Sources/A.swift\r\nSources/B.swift\r\n"
        #expect(AuditFileList.parse(unix) == ["Sources/A.swift", "Sources/B.swift"])
        #expect(AuditFileList.parse(windows) == AuditFileList.parse(unix))
    }

    @Test("blank and whitespace-only lines are dropped; surrounding whitespace trimmed")
    func blankLinesAndWhitespace() {
        let list = "\n  \t \nSources/A.swift\n\n  Sources/B.swift  \n"
        #expect(AuditFileList.parse(list) == ["Sources/A.swift", "Sources/B.swift"])
        #expect(AuditFileList.parse("").isEmpty)
    }

    @Test("order and duplicates are preserved for the caller to deduplicate")
    func orderAndDuplicatesPreserved() {
        let list = "b.swift\na.swift\nb.swift\n"
        #expect(AuditFileList.parse(list) == ["b.swift", "a.swift", "b.swift"])
    }

    @Test("fileKey: relative under the root, with or without a trailing slash")
    func fileKeyRelativizes() {
        for root in ["/repo/pkg", "/repo/pkg/"] {
            #expect(AuditFileList.fileKey(
                forAbsolutePath: "/repo/pkg/Sources/A.swift", rootPath: root)
                == "Sources/A.swift")
        }
    }

    @Test("fileKey: a file outside the root keeps its absolute path (documented fallback)")
    func fileKeyOutsideRootStaysAbsolute() {
        #expect(AuditFileList.fileKey(
            forAbsolutePath: "/elsewhere/X.swift", rootPath: "/repo/pkg")
            == "/elsewhere/X.swift")
    }

    @Test("fileKey: a sibling directory sharing the root's name prefix does not relativize")
    func fileKeyPrefixIsPathAware() {
        // "/repo/pkg-extras" starts with "/repo/pkg" as a STRING but is not
        // under it as a PATH; the slash-terminated comparison must refuse.
        #expect(AuditFileList.fileKey(
            forAbsolutePath: "/repo/pkg-extras/X.swift", rootPath: "/repo/pkg")
            == "/repo/pkg-extras/X.swift")
    }
}
