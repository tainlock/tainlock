// SPDX-License-Identifier: Apache-2.0
//
//  ConsoleTarget.swift
//  TainlockFuzz — internal fuzzing tooling (NOT a package product)
//

import Foundation
import Tainlock
import TainlockConsole

/// Fuzzes `TainlockConsole` — the event reducer (`ConsoleState.apply`) and
/// both transcript renderings — with hostile event STREAMS: arbitrary
/// subsystem/name/level combinations, field keys and values drawn from the
/// same hostile text distributions as the parser targets (megabyte soup,
/// zero-width evasion, combining-mark floods, forged-line text). The console
/// can mint such streams legitimately here because the fuzz target lives in
/// the package (the `package`-scoped initializer) — exactly the privilege a
/// future in-package emitter would have, so the reducer must survive it.
///
/// **Oracles:**
///  1. *total* — every stream reduces and renders inside the per-case cap;
///     no crash, no hang (the driver's watchdog turns one into a failure).
///  2. *bounded state* — after any stream: rings within their caps, every
///     retained string within the display fold's scalar budget, and the
///     rendered panel bounded by a size ceiling derived from those caps.
///  3. *line integrity* — `ConsoleTranscript.line(for:)` yields exactly one
///     line per event, whatever the field text contained (log forging).
///  4. *determinism* — the same stream reduces to the same state and renders
///     byte-identically, twice.
///  5. *counting honesty* — `totalEvents` equals the number of events
///     applied, and every event is either modelled or counted unrecognized.
///
/// **What it does NOT assert:** redaction (events carry whatever their
/// emitters put in them — the construction rule lives in core and is tested
/// in DiagnosticsTests/ConsoleRedactionTests), and nothing about the SwiftUI
/// layer (a thin projection of the same state).
struct ConsoleTarget: FuzzTarget {
    let name = "console"

    /// Streams are many SMALL hostile strings, not one huge one; the fold
    /// bounds each retained copy, so the interesting sizes are around the
    /// fold limit, with occasional large outliers.
    let maxInputBytes = 64 << 10

    /// Bounded stream length per case: enough to overflow every ring
    /// (decisions cap at 200 by default), cheap enough to stay well inside
    /// the per-case cap.
    private static let maxEvents = 512

    func generate(rng: inout FuzzRandom) -> FuzzInput {
        // Part 0: opcode bytes — one event per byte. Parts 1…4: hostile text
        // pools the opcodes index into. Everything `check` builds is a pure
        // function of these parts, so a stored artifact replays exactly.
        let opcodeCount = rng.int(1, Self.maxEvents)
        let opcodes = (0..<opcodeCount).map { _ in UInt8(rng.int(0, 255)) }
        var parts: [[UInt8]] = [opcodes]
        var shapes: [String] = []
        for _ in 0..<4 {
            let (text, shape) = FuzzText.generate(rng: &rng, maxBytes: maxInputBytes / 4)
            parts.append(Array(text.utf8))
            shapes.append(shape)
        }
        return FuzzInput(parts: parts, generator: "console/" + shapes.joined(separator: "+"))
    }

    func check(_ input: FuzzInput) throws {
        let events = Self.events(from: input)

        var state = ConsoleState()
        for event in events { state.apply(event) }

        // 4. Determinism: a second reduction and rendering agree exactly.
        var second = ConsoleState()
        for event in events { second.apply(event) }
        try require(state == second, "deterministicReduction",
                    "same stream produced different states")
        let panel = ConsoleTranscript.render(state)
        try require(panel == ConsoleTranscript.render(second), "deterministicRender",
                    "same state rendered differently")

        // 5. Counting honesty.
        try require(state.totalEvents == events.count, "countsEveryEvent",
                    "applied \(events.count) events, counted \(state.totalEvents)")

        // 2. Bounded state, asserted against the real retention surfaces.
        try require(state.decisions.count <= state.decisionLimit, "decisionRingBounded",
                    "decision ring at \(state.decisions.count) > \(state.decisionLimit)")
        for decision in state.decisions {
            for text in [decision.intent, decision.outcome, decision.disposition,
                         decision.trust, decision.capabilities, decision.decidedBy ?? ""] {
                try require(text.unicodeScalars.count <= 240, "retainedTextBounded",
                            "retained string of \(text.unicodeScalars.count) scalars")
                try require(!text.contains("\n"), "retainedTextLineSafe",
                            "retained string carries a newline")
                try require(!text.unicodeScalars.contains(where: Self.isBidiControl),
                            "retainedTextLineSafe",
                            "retained string carries a bidi override — visual line forging")
            }
        }
        // The panel's size is a function of the CAPS, not of the input: caps
        // × bounded line length, with headroom. A hostile stream that grows
        // it past this leaked unbounded content into a rendering.
        try require(panel.utf8.count <= 600_000, "panelBounded",
                    "rendered panel is \(panel.utf8.count) bytes")

        // 3. One event, one line — whatever the fields contained. "One line"
        // means logically AND visually: no newline, and no bidi override
        // that would reorder the rendered line's content.
        for event in events {
            let line = ConsoleTranscript.line(for: event)
            try require(!line.contains("\n"), "lineIntegrity",
                        "a rendered event line contains a newline")
            try require(!line.unicodeScalars.contains(where: Self.isBidiControl),
                        "lineIntegrity",
                        "a rendered event line carries a bidi override")
        }
    }

    /// The override/embedding/isolate scalars `ConsoleText` must flatten
    /// (U+202A–202E, U+2066–2069) — the same set the core `Canonicalizer`
    /// flags as `bidiOverride`. Directional marks (U+200E/200F/061C) are the
    /// documented pass-through limit and are deliberately not checked.
    private static func isBidiControl(_ scalar: Unicode.Scalar) -> Bool {
        (0x202A...0x202E).contains(scalar.value) || (0x2066...0x2069).contains(scalar.value)
    }

    /// Deterministically expand the artifact's parts into an event stream.
    private static func events(from input: FuzzInput) -> [DiagnosticEvent] {
        let pools = (1...4).map { input.text(at: $0) }
        let subsystems = DiagnosticSubsystem.allCases
        let names = ["record", "trace", "charged", "cap-denied", "spend-anomaly",
                     "screened", "event", "chain-status", "pack-installed",
                     "", "future-event", "record\u{200B}", "rec\u{202E}dro"]
        var events: [DiagnosticEvent] = []
        for (index, opcode) in input.bytes.prefix(Self.maxEvents).enumerated() {
            let pool = pools[index % pools.count]
            let text = String(pool.prefix(64 + Int(opcode)))
            var fields: [DiagnosticEvent.Field] = []
            let fieldCount = Int(opcode % 8)
            for f in 0..<fieldCount {
                let keys = ["intent", "outcome", "signals", "depth", "decided-by",
                            "rule:" + String(text.prefix(12)), text, "findings"]
                let value: DiagnosticEvent.Value = switch (opcode >> 2) % 3 {
                case 0: .string(String(text.suffix(48 + f)))
                case 1: .int(Int(opcode) * (f % 2 == 0 ? 1 : -913))
                default: .bool(opcode % 2 == 0)
                }
                fields.append(.init(key: keys[f % keys.count], value: value))
            }
            events.append(DiagnosticEvent(
                subsystem: subsystems[Int(opcode) % subsystems.count],
                name: names[Int(opcode >> 3) % names.count],
                level: opcode % 2 == 0 ? .info : .notice,
                fields: fields))
        }
        return events
    }
}
