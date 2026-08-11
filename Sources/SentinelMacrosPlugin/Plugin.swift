// SPDX-License-Identifier: Apache-2.0
//
//  Plugin.swift
//  SentinelMacrosPlugin
//
//  The compiler-plugin entry point. This executable runs inside the Swift
//  compiler on the build host; it is never linked into a shipping binary, so
//  swift-syntax stays a compile-time-only dependency outside the runtime TCB.
//

import SwiftCompilerPlugin
import SwiftSyntaxMacros

@main
struct SentinelMacrosCompilerPlugin: CompilerPlugin {
    let providingMacros: [Macro.Type] = [
        GuardedMacro.self
    ]
}
