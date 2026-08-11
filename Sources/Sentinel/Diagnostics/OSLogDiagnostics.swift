// SPDX-License-Identifier: Apache-2.0
//
//  OSLogDiagnostics.swift
//  Sentinel
//
//  The batteries-included sink: forwards diagnostic events to the unified
//  logging system (os.Logger), one category per subsystem, plus an
//  OSSignposter event per emission so gate/egress/budget/anomaly activity
//  lines up on an Instruments timeline.
//
//  Why every interpolation is `privacy: .public`: unified logging redacts
//  dynamic strings by default, which is the right default for arbitrary app
//  data — but DiagnosticEvent is redaction-safe BY CONSTRUCTION (package-
//  scoped initializer; fields carry labels, names, counts, and booleans
//  only, never payloads), so marking these fields public discloses nothing
//  the audit log does not already record, and keeps the events legible in
//  Console/log-collect output. If a future field could ever carry user
//  content, the fix is to keep it out of the event (the construction rule),
//  not to rely on os_log redaction.
//

#if canImport(os)
import os

/// A ``DiagnosticSink`` backed by the unified logging system.
///
/// **Guarantees:** non-blocking (os_log buffers in-process), deterministic
/// rendering (`name` + `renderedFields`), levels mapped `info → .info`
/// (memory-only by default) and `notice → .default` (persisted). Safe to
/// leave enabled in release: events contain no payloads by construction.
/// **Does not guarantee:** durable capture — unified logging is a ring
/// buffer under the OS's retention rules; the audit log, not this sink, is
/// the evidence surface.
public struct OSLogDiagnosticSink: DiagnosticSink {
    private let loggers: [DiagnosticSubsystem: Logger]
    private let signposter: OSSignposter

    /// - Parameter subsystem: the os.Logger subsystem identifier to log
    ///   under; defaults to `"dev.sentinel.diagnostics"`. Categories are the
    ///   Sentinel subsystem names (`gate`, `egress`, `anomaly`, `budget`).
    public init(subsystem: String = "dev.sentinel.diagnostics") {
        var loggers: [DiagnosticSubsystem: Logger] = [:]
        for sub in DiagnosticSubsystem.allCases {
            loggers[sub] = Logger(subsystem: subsystem, category: sub.rawValue)
        }
        self.loggers = loggers
        self.signposter = OSSignposter(subsystem: subsystem, category: "signposts")
    }

    public func emit(_ event: DiagnosticEvent) {
        // Constructed exhaustively in init; the fallback exists only to keep
        // this total without a force-unwrap.
        let logger = loggers[event.subsystem] ?? Logger()
        let level: OSLogType = event.level == .notice ? .default : .info
        logger.log(
            level: level,
            "\(event.name, privacy: .public) \(event.renderedFields, privacy: .public)")
        // Signpost names must be static; the subsystem discriminates, the
        // message carries the specifics.
        switch event.subsystem {
        case .gate:
            signposter.emitEvent("gate", "\(event.name, privacy: .public) \(event.renderedFields, privacy: .public)")
        case .egress:
            signposter.emitEvent("egress", "\(event.name, privacy: .public) \(event.renderedFields, privacy: .public)")
        case .anomaly:
            signposter.emitEvent("anomaly", "\(event.name, privacy: .public) \(event.renderedFields, privacy: .public)")
        case .budget:
            signposter.emitEvent("budget", "\(event.name, privacy: .public) \(event.renderedFields, privacy: .public)")
        case .rules:
            signposter.emitEvent("rules", "\(event.name, privacy: .public) \(event.renderedFields, privacy: .public)")
        case .audit:
            signposter.emitEvent("audit", "\(event.name, privacy: .public) \(event.renderedFields, privacy: .public)")
        }
    }
}
#endif
