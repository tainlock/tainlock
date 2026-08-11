// SPDX-License-Identifier: Apache-2.0
//
//  MacroTestSupport.swift
//  SentinelMacrosTests
//
//  Bridges swift-syntax's framework-agnostic macro assertions into Swift
//  Testing (this package never uses XCTest). The plugin module is importable
//  only when building for the host, hence the canImport guard.
//

#if canImport(SentinelMacrosPlugin)
import SentinelMacrosPlugin
import SwiftSyntaxMacroExpansion
import SwiftSyntaxMacros
import SwiftSyntaxMacrosGenericTestSupport
import Testing

/// The macro under test, as the expansion engine sees it.
let guardedMacros: [String: MacroSpec] = ["Guarded": MacroSpec(type: GuardedMacro.self)]

/// `assertMacroExpansion` with failures routed to `Issue.record`, so a
/// mismatch points at the calling test line.
func assertGuardedExpansion(
    _ originalSource: String,
    expandedSource: String,
    diagnostics: [DiagnosticSpec] = [],
    applyFixIts: [String]? = nil,
    fixedSource: String? = nil,
    fileID: StaticString = #fileID,
    filePath: StaticString = #filePath,
    line: UInt = #line,
    column: UInt = #column
) {
    assertMacroExpansion(
        originalSource,
        expandedSource: expandedSource,
        diagnostics: diagnostics,
        macroSpecs: guardedMacros,
        applyFixIts: applyFixIts,
        fixedSource: fixedSource,
        failureHandler: { spec in
            Issue.record(
                Comment(rawValue: spec.message),
                sourceLocation: SourceLocation(
                    fileID: spec.location.fileID,
                    filePath: spec.location.filePath,
                    line: spec.location.line,
                    column: spec.location.column
                )
            )
        },
        fileID: fileID,
        filePath: filePath,
        line: line,
        column: column
    )
}
#endif
