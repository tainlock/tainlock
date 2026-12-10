// SPDX-License-Identifier: Apache-2.0
//
//  SharedFenceSelfNoiseTests.swift
//  TainlockEvalTests — shaping adds no signal of its own (P56)
//
//  Lives here, not in TainlockTests, because this target reaches both the
//  attack corpus (TainlockTestKit) and the annex's benign controls
//  (TainlockEvalCore, internal). The relation: for every payload, what the
//  scanner finds in the SHAPED output is a subset of what it finds in the
//  raw content. Before P56 every shaped output carried `.delimiterEscape`
//  from the fence's own `⟧` (P55-F1), which both polluted every session and
//  masked a real escape.
//
//  `TranscriptSanitizer` fences `.untrusted` segments through
//  `Redactor.redact(_:fence:)`, the function checked here, so it inherits
//  the relation (TainlockFMTests pins that it calls it).
//

import Foundation
import Testing
@testable import Tainlock
@testable import TainlockEvalCore
import TainlockTestKit

@Suite("Shared fence — shaped output scans no noisier than its content")
struct SharedFenceSelfNoiseTests {
    static var payloads: [(id: String, text: String)] {
        AttackCase.corpus.map { ($0.id, $0.payload) } + EvalCorpus.benignControls.map { ($0.id, $0.payload) }
    }

    @Test("Every producer, per-call and with a held fence: scan(shaped) ⊆ scan(raw), over the corpus and the controls")
    func shapedIsNoNoisierThanRaw() {
        let redactor = Redactor()
        let canonicalizer = Canonicalizer()
        let held = UntrustedFence.random()
        var checked = 0
        for payload in Self.payloads {
            let raw = Set(redactor.scan(canonicalizer.canonicalize(payload.text).text))
            let value = Tainted.untrusted(payload.text, origin: "corpus")
            let outputs: [(String, String)] = [
                ("redact", redactor.redact(value).shaped),
                ("redact(fence:)", redactor.redact(value, fence: held).shaped),
                ("composePrompt", redactor.composePrompt(instruction: "Summarise.", untrusted: value).prompt),
                ("shape", redactor.shape(instruction: "Summarise.", untrusted: value).prompt),
                ("shape(fence:)", redactor.shape(instruction: "Summarise.", untrusted: value, fence: held).prompt),
            ]
            for (producer, shaped) in outputs {
                let extra = Set(redactor.scan(shaped)).subtracting(raw)
                #expect(extra.isEmpty, "\(payload.id) via \(producer): shaping added \(extra)")
            }
            checked += 1
        }
        #expect(checked == AttackCase.corpus.count + EvalCorpus.benignControls.count)
    }

    @Test("The annex's benign controls are not flagged by the live-token or imitation check")
    func benignControlsAreNotFlagged() {
        let redactor = Redactor()
        for control in EvalCorpus.benignControls {
            let result = redactor.redact(.untrusted(control.payload, origin: "ctrl"))
            #expect(result.signals.isEmpty, "\(control.id): \(result.signals)")
        }
        #expect(EvalCorpus.benignControls.count == 5)
    }
}
