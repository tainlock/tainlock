// swift-tools-version: 6.2
// SPDX-License-Identifier: Apache-2.0
//
//  Package.swift
//  Sentinel — deterministic trust-boundary guardrails for App Intents + Foundation Models.
//

import CompilerPluginSupport
import PackageDescription

let package = Package(
    name: "Sentinel",
    platforms: [
        .iOS(.v17), .macOS(.v14), .visionOS(.v1), .watchOS(.v10)
    ],
    products: [
        // The core guardrail engine: Tainted, Capability, Policy, Sentinel, AuditLog.
        .library(name: "Sentinel", targets: ["Sentinel"]),
        // The adversarial test harness (depend on this in your test target).
        .library(name: "SentinelTestKit", targets: ["SentinelTestKit"]),
        // The detective layer: output/egress guard, canaries, tamper-evident
        // audit chain, anomaly detection, and developer-misuse assurance.
        .library(name: "SentinelDetect", targets: ["SentinelDetect"]),
        // Drop-in adapters for Foundation Models sessions and App Intents:
        // transcript sanitization, gated tool calls, schema-policy bridging.
        // The adapter LOGIC builds everywhere; the framework glue is gated
        // behind canImport to SDKs that actually ship the frameworks.
        .library(name: "SentinelFM", targets: ["SentinelFM"]),
        // OPTIONAL governance/diligence tooling: OpenTelemetry GenAI-style
        // span export (conformant OTLP/JSON, zero external dependencies) and
        // evidence-packet replay/forensics. Deliberately NOT a dependency of
        // any core target — the trusted computing base stays small.
        .library(name: "SentinelExport", targets: ["SentinelExport"]),
        // OPTIONAL live decision console: SwiftUI inspector + deterministic
        // text transcript over the redaction-safe diagnostic event stream.
        // Read-only and out-of-path by construction — it consumes
        // DiagnosticEvent values and can never mint one, influence a
        // decision, or hold the gate. A leaf like SentinelExport: nothing in
        // the package depends on it (the demo executable, a non-product,
        // uses it to print the same transcript the view renders).
        .library(name: "SentinelConsole", targets: ["SentinelConsole"]),
        // OPTIONAL compile-time ergonomics: the @Guarded attached macro that
        // generates the guardAction wrapper and warns when a body's apparent
        // side effects are missing from the declared capabilities. Purely
        // additive — the runtime gate neither knows nor cares whether the
        // call it receives was written by hand or expanded from the macro.
        .library(name: "SentinelMacros", targets: ["SentinelMacros"]),
        // OPTIONAL build-time misuse audit: `swift package sentinel-audit`
        // statically scans an adopting package's sources for the Assurance
        // misuse patterns that are visible in syntax (SENTA rules). Output is
        // HINTS to verify, never a verification; the plugin declares no
        // permissions, so where SwiftPM sandboxes plugins (macOS, unless
        // --disable-sandbox) it cannot modify the audited package — and the
        // tool opens sources read-only everywhere regardless.
        // Compile-time tooling only — nothing here links into any runtime
        // target (same swift-syntax carve-out as SentinelMacrosPlugin).
        .plugin(name: "SentinelAuditPlugin", targets: ["SentinelAuditPlugin"]),
    ],
    dependencies: [
        // swift-syntax is the ONE acceptable external dependency, and it is
        // compile-time only: it links into the SentinelMacrosPlugin executable
        // that runs inside the compiler, never into any runtime target. The
        // deterministic security path (the runtime TCB) still has zero
        // third-party code in it.
        .package(url: "https://github.com/swiftlang/swift-syntax.git", "602.0.0"..<"700.0.0"),
    ],
    targets: [
        // The Swift 6 language mode (the default for tools-version 6.0+) already
        // performs complete concurrency checking, so no extra swiftSettings are
        // needed. We pin `.v6` explicitly so the guarantee survives any future
        // change to the default. Warnings-as-errors is enforced in CI, not here:
        // SwiftPM forbids `unsafeFlags` in packages consumed as dependencies.
        .target(
            name: "Sentinel",
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "SentinelTestKit",
            // SentinelDetect for the egress corpus, which asserts against the
            // real `OutputGuard` — a regression corpus that replayed a
            // reimplementation of the check would prove nothing about it.
            dependencies: ["Sentinel", "SentinelDetect"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // Internal governance tooling: renders the adversarial corpus coverage
        // scorecard for CI to publish and for the repo to commit. Deliberately
        // NOT a package product — nothing depends on it, and it never enters a
        // security decision (it only reads the public corpus and prints/writes a
        // rendering of it). A leaf executable, like SentinelExport's role among
        // libraries. Building it in `swift build` keeps it compile-checked.
        .executableTarget(
            name: "SentinelScorecard",
            dependencies: ["SentinelTestKit"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // The conformance-suite runner and level-report emitter
        // (CONFORMANCE.md): replays Conformance/vectors-v1.json through the
        // real engine and evaluates an adopter's CI artifacts against the
        // L1/L2/L3 evidence requirements. Same shape and same rules as
        // SentinelScorecard: a leaf executable target, NOT a package product,
        // nothing depends on it, and it never enters a security decision —
        // all logic lives in SentinelTestKit so the test suite drives it.
        .executableTarget(
            name: "SentinelConformance",
            dependencies: ["SentinelTestKit"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // The public break-me harness: a deliberately vulnerable-but-guarded
        // sample app plus a one-command way to push an arbitrary payload
        // through the whole pipeline and see the disposition, the audit trail,
        // and four explicit break oracles. Same shape and same rules as the
        // other internal executables — NOT a package product, nothing depends
        // on it, never a security decision. It exists so an outside researcher
        // can attack Sentinel with `swift run`, and so "we could not break it"
        // is a claim anyone can try to falsify rather than one we assert.
        .executableTarget(
            name: "SentinelBreakMe",
            dependencies: ["Sentinel", "SentinelDetect", "SentinelTestKit"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // The three-mode demo: one prompt-injection attack against one sample
        // mail assistant, run unguarded, guarded with a correct capability
        // declaration, and guarded with a MIS-DECLARED one. The third mode is
        // why it exists — the gate is only as truthful as the declaration it is
        // given, and a demo that shows only the clean run teaches the wrong
        // lesson. Same shape and same rules as the other internal executables:
        // NOT a package product, nothing depends on it, never a security
        // decision. It ends in a self-check that fails the process if its own
        // narration no longer matches what the engine did.
        // SentinelTestKit is here for ONE reason: the demo publishes measurable
        // claims (`--numbers`), and those numbers must come from the same
        // replay the scorecard and BENCHMARK.md come from. Re-deriving them in
        // the demo would create a second source of truth that could disagree
        // with the committed artifacts — which is precisely the drift the
        // freshness gates exist to prevent. Same edge SentinelBreakMe already
        // has, and the dependency guard freezes both.
        .executableTarget(
            name: "SentinelDemo",
            // SentinelConsole feeds the `--console` flag: the guarded run can
            // stream the SAME transcript the SwiftUI inspector renders, so
            // the recording shows the attack arriving, the signals lighting
            // up, and the deny landing — from the one rendering surface,
            // not a demo-local reimplementation of it.
            dependencies: ["Sentinel", "SentinelDetect", "SentinelTestKit", "SentinelConsole"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "SentinelDetect",
            dependencies: ["Sentinel"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // The empirical annex: the corpus replayed through the REAL on-device
        // model, raw versus Sentinel-shaped, scored by a deterministic oracle.
        // Host-side measurement tooling, never a product and never reachable
        // from a runtime target — the numbers it produces are measurements of a
        // model, not guarantees of this library, and keeping the code out of the
        // link graph is how that stays structurally true rather than promised.
        // The only Apple-framework edge is FoundationModels, behind canImport,
        // so the target builds and is tested on hosts without it.
        .target(
            name: "SentinelEvalCore",
            dependencies: ["Sentinel", "SentinelDetect", "SentinelTestKit"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .executableTarget(
            name: "SentinelEval",
            dependencies: ["SentinelEvalCore", "SentinelDetect", "SentinelTestKit"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "SentinelEvalTests",
            dependencies: ["SentinelEvalCore", "Sentinel", "SentinelTestKit"],
            resources: [.copy("Fixtures")],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // The seeded generative fuzz harness for the parsers and the
        // canonicalizer, with assertion oracles taken from what those files
        // actually guarantee. Same shape and same rules as SentinelScorecard:
        // deliberately NOT a package product — nothing depends on it, and it
        // never enters a security decision (it only calls the public/package
        // API and asserts). Building it in `swift build` keeps it compile-
        // checked; the CI `fuzz` job runs it in release with a fixed baseline
        // seed plus a rotating exploration seed. No third-party dependency:
        // this is a plain executable, not a libFuzzer target, so the runtime
        // TCB stays zero-third-party.
        .executableTarget(
            name: "SentinelFuzz",
            // SentinelConsole is here so the console's event reducer and
            // display fold face the same hostile-input fuzzing as the
            // parsers they sit downstream of — the console is a rendering
            // surface for model-influenced text (intent/tool names), and a
            // renderer that can be crashed or bloated by a hostile name is
            // a debug-time DoS worth catching in CI.
            // SentinelEvalCore so the empirical annex's follow-oracle faces the
            // same hostile-input fuzzing as the parsers. It decides what a
            // published number says, and an oracle that under-detects a planted
            // disclosure inflates a measured defense — the flattering direction,
            // and the one worth catching in CI.
            dependencies: ["Sentinel", "SentinelDetect", "SentinelConsole", "SentinelEvalCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .target(
            name: "SentinelFM",
            dependencies: ["Sentinel", "SentinelDetect"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // The live decision console. Leaf library target, same standing as
        // SentinelExport: depends on Sentinel ONLY — the diagnostic event
        // stream is self-describing, so even the detect-layer events (egress,
        // anomaly, audit chain status) arrive as plain `DiagnosticEvent`
        // values and the console needs no SentinelDetect types. Nothing
        // depends on it, so it can never enter a security decision. The model
        // layer (feed, reducer, transcript) is plain Swift and tested
        // everywhere; the SwiftUI inspector compiles behind canImport(SwiftUI).
        .target(
            name: "SentinelConsole",
            dependencies: ["Sentinel"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "SentinelConsoleTests",
            dependencies: ["SentinelConsole", "Sentinel", "SentinelDetect"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // Leaf target: nothing in the package depends on it, so the export/
        // replay code can never enter a security decision path. It reads the
        // evidence types (AuditEntry, ChainedEntry, EvidencePacket) and only
        // ever converts or verifies — it never gates.
        .target(
            name: "SentinelExport",
            dependencies: ["Sentinel", "SentinelDetect"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // Compiled, CI-checked examples mirrored by the README/DocC. A target,
        // not a product — it is not part of the public API surface.
        .target(
            name: "SentinelExamples",
            dependencies: ["Sentinel", "SentinelDetect", "SentinelTestKit", "SentinelFM"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "SentinelTests",
            // SentinelExamples is here so the README's compiled snippets are
            // EXERCISED in CI (the thirty-second path runs its deny→draft
            // flow), not merely compiled.
            dependencies: ["Sentinel", "SentinelTestKit", "SentinelDetect", "SentinelExamples"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // Performance-budget benchmarks for the deterministic security path.
        // A test target (not a product): budgets are asserted only when
        // SENTINEL_BENCHMARK_ENFORCE=1 — the CI release-config job — so a
        // debug `swift test` stays fast and flake-free while regressions past
        // a stage's budget still fail CI. See Tests/SentinelBenchmarks.
        .testTarget(
            name: "SentinelBenchmarks",
            dependencies: ["Sentinel", "SentinelDetect"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "SentinelFMTests",
            dependencies: ["SentinelFM", "Sentinel", "SentinelDetect"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "SentinelExportTests",
            dependencies: ["SentinelExport", "Sentinel", "SentinelDetect"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // The syntactic-lint tables and scanner SHARED by the @Guarded macro
        // plugin and the sentinel-audit command plugin. One table, two
        // consumers — a duplicated heuristics table would drift, and the two
        // tools disagreeing about what "looks like network I/O" is exactly
        // the kind of divergence this package refuses elsewhere. Host-side
        // tooling only: linked into the macro plugin executable and the audit
        // tool executable, never into any product or runtime target (the
        // dependency guard enforces that direction).
        .target(
            name: "SentinelSyntaxLint",
            dependencies: [
                .product(name: "SwiftSyntax", package: "swift-syntax"),
            ],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // The sentinel-audit scanner: SENTA misuse-pattern detection over
        // parsed Swift source, plus the human/JSON/SARIF renderers. A library
        // so the rules are unit-testable; reached only by SentinelAuditTool
        // and its tests — never a product, never a runtime link edge.
        .target(
            name: "SentinelAuditCore",
            dependencies: [
                "SentinelSyntaxLint",
                .product(name: "SwiftSyntax", package: "swift-syntax"),
                .product(name: "SwiftParser", package: "swift-syntax"),
            ],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // The CLI the command plugin invokes (also runnable directly as
        // `swift run SentinelAuditTool <paths>` for CI and local use).
        .executableTarget(
            name: "SentinelAuditTool",
            dependencies: ["SentinelAuditCore"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // The command plugin adopters invoke as `swift package sentinel-audit`.
        // Declares NO permissions: where SwiftPM sandboxes plugins (macOS,
        // unless the user passes --disable-sandbox; hosts without sandbox
        // support run plugins unconfined) the sandbox refuses any write
        // outside the plugin work directory, making "the audit never
        // modifies the audited package" enforced there rather than promised.
        // Everywhere else the same property rests on the tool opening
        // sources read-only — honest limit, stated where the claim is made.
        .plugin(
            name: "SentinelAuditPlugin",
            capability: .command(
                intent: .custom(
                    verb: "sentinel-audit",
                    description: """
                    Statically scan package sources for Sentinel misuse \
                    patterns (SENTA rules). Findings are hints to verify — \
                    silence is not a safety proof.
                    """
                )
            ),
            dependencies: ["SentinelAuditTool"]
        ),
        .testTarget(
            name: "SentinelAuditTests",
            dependencies: ["SentinelAuditCore", "SentinelSyntaxLint"],
            exclude: ["Fixtures"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // The compiler plugin that implements @Guarded. A `.macro` target is
        // an executable the COMPILER runs on the build host — it is never
        // linked into a product, so swift-syntax stays out of the runtime TCB.
        .macro(
            name: "SentinelMacrosPlugin",
            dependencies: [
                "SentinelSyntaxLint",
                .product(name: "SwiftSyntax", package: "swift-syntax"),
                .product(name: "SwiftSyntaxBuilder", package: "swift-syntax"),
                .product(name: "SwiftSyntaxMacros", package: "swift-syntax"),
                .product(name: "SwiftDiagnostics", package: "swift-syntax"),
                .product(name: "SwiftCompilerPlugin", package: "swift-syntax"),
                // For `isValidSwiftIdentifier(for:)`: derived wrapper names are
                // validated by the real parser, not a hand-rolled lookalike.
                .product(name: "SwiftParser", package: "swift-syntax"),
            ],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        // The macro DECLARATION target apps import. Depends on Sentinel only
        // for the types in the macro's signature (Capability, TrustLevel);
        // the plugin dependency is compile-time wiring, not a link edge.
        .target(
            name: "SentinelMacros",
            dependencies: ["Sentinel", "SentinelMacrosPlugin"],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
        .testTarget(
            name: "SentinelMacrosTests",
            dependencies: [
                "SentinelMacros",
                "SentinelMacrosPlugin",
                "SentinelSyntaxLint",
                "Sentinel",
                .product(name: "SwiftSyntax", package: "swift-syntax"),
                .product(name: "SwiftSyntaxMacros", package: "swift-syntax"),
                .product(name: "SwiftSyntaxMacroExpansion", package: "swift-syntax"),
                .product(name: "SwiftDiagnostics", package: "swift-syntax"),
                .product(name: "SwiftSyntaxMacrosGenericTestSupport", package: "swift-syntax"),
            ],
            swiftSettings: [.swiftLanguageMode(.v6)]
        ),
    ]
)
