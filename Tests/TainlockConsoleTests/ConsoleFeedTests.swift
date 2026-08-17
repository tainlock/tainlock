// SPDX-License-Identifier: Apache-2.0
//
//  ConsoleFeedTests.swift
//  TainlockConsoleTests
//
//  The feed's contract: emit reduces synchronously and never blocks or
//  reorders per observer; streams prime with the current snapshot; the
//  multiplexer forwards in order; concurrent emitters lose nothing.
//

import Foundation
import Testing
import Tainlock
@testable import TainlockConsole

private func gateRecord(_ intent: String, outcome: String = "allowed") -> DiagnosticEvent {
    DiagnosticEvent(subsystem: .gate, name: "record", level: .info, fields: [
        .init(key: "intent", value: .string(intent)),
        .init(key: "outcome", value: .string(outcome)),
    ])
}

@Suite("TainlockConsoleFeed")
struct ConsoleFeedTests {

    @Test("emit reduces into currentState synchronously")
    func emitReduces() {
        let feed = TainlockConsoleFeed()
        feed.emit(gateRecord("One"))
        feed.emit(gateRecord("Two", outcome: "denied"))
        let state = feed.currentState
        #expect(state.decisions.map(\.intent) == ["One", "Two"])
        #expect(state.outcomeCounts == ["allowed": 1, "denied": 1])
    }

    @Test("states() primes with the current snapshot before any live event")
    func streamPrimes() async {
        let feed = TainlockConsoleFeed()
        feed.emit(gateRecord("BeforeSubscribe"))
        var iterator = feed.states().makeAsyncIterator()
        let first = await iterator.next()
        #expect(first?.decisions.map(\.intent) == ["BeforeSubscribe"])
    }

    @Test("Observed snapshots are monotonic — a later snapshot never shows fewer events")
    func snapshotsAreMonotonic() async {
        let feed = TainlockConsoleFeed()
        let observer = Task {
            var seen: [Int] = []
            for await state in feed.states() {
                seen.append(state.totalEvents)
                if state.totalEvents >= 100 { break }
            }
            return seen
        }
        // Let the observer register before the burst; the primed snapshot
        // guarantees it misses nothing either way.
        await Task.yield()
        for i in 0..<100 { feed.emit(gateRecord("intent-\(i)")) }
        let seen = await observer.value
        #expect(seen == seen.sorted(), "snapshots regressed: \(seen)")
        #expect(seen.last == 100)
    }

    @Test("Concurrent emitters lose no events (the reduction is one critical section)")
    func concurrentEmitsAreLossless() async {
        let feed = TainlockConsoleFeed(decisionLimit: 2000)
        await withTaskGroup(of: Void.self) { group in
            for worker in 0..<8 {
                group.addTask {
                    for i in 0..<100 { feed.emit(gateRecord("w\(worker)-\(i)")) }
                }
            }
        }
        let state = feed.currentState
        #expect(state.totalEvents == 800)
        #expect(state.decisions.count == 800)
        #expect(state.outcomeCounts["allowed"] == 800)
    }

    @Test("A cancelled observer stops receiving; the feed keeps reducing")
    func observerCancellation() async {
        let feed = TainlockConsoleFeed()
        let observer = Task {
            for await _ in feed.states() { }
        }
        observer.cancel()
        _ = await observer.value
        for i in 0..<10 { feed.emit(gateRecord("after-\(i)")) }
        #expect(feed.currentState.totalEvents == 10)
    }

    @Test("MultiplexDiagnosticSink forwards every event to every sink, in order")
    func multiplexForwards() {
        let a = TainlockConsoleFeed()
        let b = TainlockConsoleFeed()
        let multiplexed = MultiplexDiagnosticSink([a, b])
        multiplexed.emit(gateRecord("One"))
        multiplexed.emit(gateRecord("Two"))
        #expect(a.currentState.decisions.map(\.intent) == ["One", "Two"])
        #expect(b.currentState.decisions.map(\.intent) == ["One", "Two"])
    }
}
