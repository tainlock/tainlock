// SPDX-License-Identifier: Apache-2.0
//
//  ConsoleSourceRulesTests.swift
//  SentinelConsoleTests
//
//  Source-level pins for the console's two structural claims, in the style
//  of ReadmeNumbersTests (the target cannot assert these about itself at
//  runtime, so its source is read):
//
//  1. RENDERS, NEVER MINTS: `DiagnosticEvent`'s initializer is
//     package-scoped and SentinelConsole lives in the package, so the
//     compiler alone cannot forbid the console from constructing events.
//     This test does: no console source constructs a DiagnosticEvent or a
//     Field — the console's whole input is events others emitted.
//
//  2. OUT-OF-PATH: no console source imports SentinelDetect, touches
//     Tainted values (`unsafeValue`), or names the gate's entry point —
//     there is nothing in the target a security decision could pass
//     through.
//

import Foundation
import Testing

@Suite("Console source rules")
struct ConsoleSourceRulesTests {

    private static var consoleSourceDirectory: URL {
        // Tests/SentinelConsoleTests/…  →  Sources/SentinelConsole
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()   // ConsoleSourceRulesTests.swift
            .deletingLastPathComponent()   // SentinelConsoleTests
            .deletingLastPathComponent()   // Tests
            .appendingPathComponent("Sources/SentinelConsole")
    }

    private static func consoleSources() throws -> [(name: String, text: String)] {
        let files = try FileManager.default
            .contentsOfDirectory(at: consoleSourceDirectory, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "swift" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        return try files.map { ($0.lastPathComponent, try String(contentsOf: $0, encoding: .utf8)) }
    }

    @Test("The console renders events; no source file ever constructs one")
    func consoleNeverMintsEvents() throws {
        let sources = try Self.consoleSources()
        #expect(!sources.isEmpty)
        for (name, text) in sources {
            #expect(!text.contains("DiagnosticEvent("),
                "\(name) constructs a DiagnosticEvent — the console must only consume them")
            #expect(!text.contains("DiagnosticEvent.Field("),
                "\(name) constructs an event Field — same rule")
            #expect(!text.contains(".gateRecord("), "\(name) reaches an event factory")
        }
    }

    @Test("The console imports no detection/evidence module and touches no tainted value")
    func consoleStaysOutOfPath() throws {
        for (name, text) in try Self.consoleSources() {
            #expect(!text.contains("import SentinelDetect"),
                "\(name) imports SentinelDetect — the console consumes self-describing events only")
            #expect(!text.contains("unsafeValue"),
                "\(name) reads a Tainted payload — nothing tainted may reach a rendering")
            #expect(!text.contains("guardAction"),
                "\(name) names the gate — the console must stay out of the decision path")
            #expect(!text.contains("declassify"),
                "\(name) touches the declassification surface")
        }
    }
}
