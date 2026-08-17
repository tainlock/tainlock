// SPDX-License-Identifier: Apache-2.0
//
//  TainlockAuditPlugin.swift
//  TainlockAuditPlugin
//
//  The `swift package tainlock-audit` command: collect the package's source
//  files, hand them to TainlockAuditTool, and propagate its verdict as the
//  process exit code so CI can gate on it.
//
//  This plugin declares NO permissions. Where SwiftPM sandboxes plugins —
//  macOS, unless the user passes --disable-sandbox; hosts without sandbox
//  support run plugins unconfined — the sandbox refuses any write outside
//  the plugin work directory, so there "the audit never modifies the audited
//  package" is enforced, not promised by this code. Elsewhere the property
//  rests on TainlockAuditTool opening sources read-only. A relative --output
//  is resolved into the plugin work directory and its final location
//  printed.
//
//  Options (before any `--` are consumed here, everything else is forwarded
//  to the tool):
//    --target <name>   audit only the named target(s); repeatable.
//                      Default: every source-module target in the package.
//    --format, --fail-on, --output   forwarded to TainlockAuditTool.
//

import Foundation
import PackagePlugin

@main
struct TainlockAuditPlugin: CommandPlugin {
    func performCommand(context: PluginContext, arguments: [String]) async throws {
        var extractor = ArgumentExtractor(arguments)
        let targetFilters = extractor.extractOption(named: "target")
        var forwarded = extractor.remainingArguments

        // Resolve which targets to audit. An unknown --target name is a hard
        // error, not an empty scan: an audit that silently scanned nothing
        // would read as clean.
        let sourceTargets = context.package.targets.compactMap { $0 as? SourceModuleTarget }
        let selected: [SourceModuleTarget]
        if targetFilters.isEmpty {
            selected = sourceTargets
        } else {
            let byName = Dictionary(uniqueKeysWithValues: sourceTargets.map { ($0.name, $0) })
            selected = try targetFilters.map { name in
                guard let target = byName[name] else {
                    throw PluginError.unknownTarget(name)
                }
                return target
            }
        }

        var files: [String] = []
        for target in selected {
            for file in target.sourceFiles(withSuffix: "swift") where file.type == .source {
                files.append(file.url.path)
            }
        }
        files.sort()
        guard !files.isEmpty else {
            throw PluginError.nothingToAudit
        }

        let workDirectory = context.pluginWorkDirectoryURL
        let listURL = workDirectory.appendingPathComponent("tainlock-audit-files.txt")
        try files.joined(separator: "\n").write(to: listURL, atomically: true, encoding: .utf8)

        // Resolve a relative --output into the sandbox-writable work
        // directory (the package directory is deliberately not writable).
        // Every occurrence is rewritten — the tool honors the LAST one, so
        // rewriting only the first would print a location nothing wrote to.
        var reportLocation: String?
        var index = forwarded.startIndex
        while index < forwarded.endIndex {
            if forwarded[index] == "--output", index + 1 < forwarded.endIndex {
                let requested = forwarded[index + 1]
                if !requested.hasPrefix("/") {
                    forwarded[index + 1] = workDirectory
                        .appendingPathComponent(requested).path
                }
                reportLocation = forwarded[index + 1]
                index += 2
            } else {
                index += 1
            }
        }

        let tool = try context.tool(named: "TainlockAuditTool")
        let process = Process()
        process.executableURL = tool.url
        process.arguments = ["--files-from", listURL.path,
                             "--root", context.package.directoryURL.path]
            + forwarded
        try process.run()
        process.waitUntilExit()

        if let reportLocation, process.terminationStatus != 2 {
            print("tainlock-audit: report written to \(reportLocation)")
        }
        switch process.terminationStatus {
        case 0:
            return
        case 1:
            // The report (above) is the evidence; this error is only what
            // turns it into a nonzero `swift package` exit for CI gates.
            throw PluginError.findingsAtOrAboveThreshold
        default:
            throw PluginError.toolFailed(process.terminationStatus)
        }
    }
}

enum PluginError: Error, CustomStringConvertible {
    case unknownTarget(String)
    case nothingToAudit
    case findingsAtOrAboveThreshold
    case toolFailed(Int32)

    var description: String {
        switch self {
        case .unknownTarget(let name):
            return "no source-module target named '\(name)' in this package"
        case .nothingToAudit:
            return "the selected targets contain no Swift source files — "
                + "refusing to report a clean audit over nothing"
        case .findingsAtOrAboveThreshold:
            return "tainlock-audit found misuse-shape hints at or above the "
                + "--fail-on threshold (see the report above; hints are "
                + "things to verify, not verdicts)"
        case .toolFailed(let status):
            return "TainlockAuditTool exited with status \(status)"
        }
    }
}
