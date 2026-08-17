// SPDX-License-Identifier: Apache-2.0
//
//  GuardedCompileSurfaceTests.swift
//  TainlockMacrosTests
//
//  Shapes that are easy to break in a macro and hard to notice: each type or
//  function here is a REAL expansion the compiler must accept, and each test
//  drives the generated wrapper end to end. If a future change to the
//  template stops one of these compiling, the build of this file fails —
//  that is the point.
//
//   - static methods resolving a static gate (arbitrary-named peers are
//     forbidden at GLOBAL scope by Swift itself, so members — instance or
//     static — are the supported surface; that limit is documented),
//   - a protocol requirement witnessed by the generated wrapper (the
//     `_perform` → `perform` App Intents pattern, minus the SDK),
//   - an actor, whose generated wrapper mutates actor state without hops,
//   - @MainActor isolation, both type-level and function-level,
//   - generics with a where clause flowing through the wrapper.
//

import Tainlock
import TainlockMacros
import Testing

private struct SurfaceHost: TainlockHost {
    var isDeviceLocked: Bool { false }
    func requestConfirmation(summary: String) async -> Bool { true }
    func authenticate(reason: String) async -> Bool { true }
}

// 1. Static methods: the wrapper stays static, resolves a static gate, and
//    generics + where clauses flow through unchanged.
private enum Toolbox {
    static let tainlock = Tainlock(host: SurfaceHost())

    @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
    private static func _snapshot(count: Int) -> [Int] {
        Array(repeating: 0, count: count)
    }

    @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
    private static func _smallest<T: Sendable>(of items: [T]) -> T? where T: Comparable {
        items.min()
    }

    @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
    private static func _tidy() {
        // Zero parameters, Void return, synchronous, non-throwing: the
        // wrapper still becomes `async throws` and forwards effect-free.
    }
}

// 1b. Methods declared in an EXTENSION: the lexical context walks to the
//     extended type for the default audit name ("Toolbox.peek").
extension Toolbox {
    @Guarded(capabilities: [.readsPrivateData], inputs: [.trusted])
    private static func _peek() -> Int { 3 }
}

// 2. Protocol requirement witnessed by the generated wrapper.
private protocol Performing {
    func perform() async throws -> String
}

private struct Job: Performing {
    let tainlock: Tainlock

    @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
    private func _perform() async throws -> String { "done" }
}

// 2b. An actor: the wrapper is isolated to the instance like any other
//     member, and the guarded body touches actor state without hops (the
//     gate runs the body in the caller's isolation).
private actor Ledger {
    let tainlock: Tainlock
    private var entries: [String] = []
    init(tainlock: Tainlock) { self.tainlock = tainlock }

    @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
    private func _append(entry: String) -> Int {
        entries.append(entry)
        return entries.count
    }
}

// 2c. Effect and ownership shapes that must keep compiling through the
//     template: typed throws (the wrapper erases to plain `throws` — the
//     gate can add its own errors, so the wrapper cannot promise the
//     original's narrower type), a `sending` parameter forwarded through the
//     non-escaping perform closure, and a NON-escaping closure parameter —
//     the shape that once broke the auto-summary (`String(describing:)`
//     rejects a non-escaping closure), now rendered as `(function)`.
private struct EffectShapes {
    let tainlock: Tainlock

    @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
    private func _push(count: Int) throws(CancellationError) -> Int {
        count + 1
    }

    @Guarded(capabilities: [.externalSideEffect], inputs: [.trusted])
    private func _ship(payload: sending [String]) async throws -> Int {
        payload.count
    }

    @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
    private func _transact(step: () -> Int) async throws -> Int {
        step()
    }

    // A `rethrows` original: the wrapper erases to plain `async throws` (the
    // gate can add its own errors, so the narrower promise cannot survive)
    // and forwards with `try` — probed clean in external review, pinned here.
    @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
    private func _apply(op: () throws -> Int) rethrows -> Int {
        try op()
    }

}

// 2d. An `isolated` actor parameter: the wrapper keeps the isolation
//     parameter and the guarded body touches the actor without hops.
private actor Metronome {
    private(set) var ticks = 0
    func tick() { ticks += 1 }
}

private struct Conductor {
    let tainlock: Tainlock

    @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
    private func _advance(on metronome: isolated Metronome) async throws -> Int {
        metronome.tick()
        return metronome.ticks
    }
}

// 3a. Type-level @MainActor isolation.
@MainActor
private final class Screen {
    let tainlock: Tainlock
    init(tainlock: Tainlock) { self.tainlock = tainlock }

    @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
    private func _refresh() -> Int { 41 + 1 }
}

// 3b. Function-level @MainActor (copied to the wrapper via the safelist).
private struct Panel {
    let tainlock: Tainlock

    @Guarded(capabilities: [.mutatesLocalState], inputs: [.trusted])
    @MainActor private func _paint() -> Int { 7 }
}

@Suite("@Guarded compile surface")
struct GuardedCompileSurfaceTests {

    @Test func staticWrapperIsCallableOnTheType() async throws {
        let zeros = try await Toolbox.snapshot(count: 3)
        #expect(zeros == [0, 0, 0])
    }

    @Test func generatedWrapperWitnessesProtocolRequirement() async throws {
        let job: any Performing = Job(tainlock: Tainlock(host: SurfaceHost()))
        let result = try await job.perform()
        #expect(result == "done")
    }

    @Test func actorIsolatedMethodCompilesAndRuns() async throws {
        let ledger = Ledger(tainlock: Tainlock(host: SurfaceHost()))
        let count = try await ledger.append(entry: "first")
        #expect(count == 1)
    }

    @Test @MainActor func mainActorIsolatedTypeCompilesAndRuns() async throws {
        let screen = Screen(tainlock: Tainlock(host: SurfaceHost()))
        let value = try await screen.refresh()
        #expect(value == 42)
    }

    @Test @MainActor func mainActorAttributedMethodCompilesAndRuns() async throws {
        let panel = Panel(tainlock: Tainlock(host: SurfaceHost()))
        let value = try await panel.paint()
        #expect(value == 7)
    }

    @Test func genericWrapperPreservesGenericsAndWhereClause() async throws {
        let smallest = try await Toolbox.smallest(of: [3, 1, 2])
        #expect(smallest == 1)
    }

    @Test func voidSynchronousFunctionWrapsCleanly() async throws {
        try await Toolbox.tidy()
    }

    @Test func extensionDeclaredWrapperIsCallable() async throws {
        let value = try await Toolbox.peek()
        #expect(value == 3)
    }

    @Test func typedThrowsOriginalWrapsToPlainThrows() async throws {
        let shapes = EffectShapes(tainlock: Tainlock(host: SurfaceHost()))
        let value = try await shapes.push(count: 41)
        #expect(value == 42)
    }

    @Test func sendingParameterForwardsThroughTheGate() async throws {
        let shapes = EffectShapes(tainlock: Tainlock(host: SurfaceHost()))
        let count = try await shapes.ship(payload: ["a", "b"])
        #expect(count == 2)
    }

    @Test func nonEscapingClosureParameterForwardsAndRuns() async throws {
        let shapes = EffectShapes(tainlock: Tainlock(host: SurfaceHost()))
        let value = try await shapes.transact(step: { 9 })
        #expect(value == 9)
    }

    @Test func rethrowsOriginalWrapsToPlainThrowsAndRuns() async throws {
        let shapes = EffectShapes(tainlock: Tainlock(host: SurfaceHost()))
        let value = try await shapes.apply(op: { 9 })
        #expect(value == 9)
    }

    @Test func isolatedParameterKeepsIsolationThroughTheWrapper() async throws {
        let conductor = Conductor(tainlock: Tainlock(host: SurfaceHost()))
        let metronome = Metronome()
        let ticks = try await conductor.advance(on: metronome)
        #expect(ticks == 1)
    }
}
