// SPDX-License-Identifier: Apache-2.0
//
// MUST NOT COMPILE. A raw, unlabelled value handed to `guardAction(deriving:)`
// is the misuse this surface exists to make inexpressible: the gate derives
// trust/provenance/signals from the label the value carries, and a bare
// `String` carries none. The safe spelling is to label it first
// (`Tainted.untrusted(canonicalized:origin:)`).
//
// expected-error {{argument type 'String' does not conform to expected type 'TaintCarrying'}}

import Tainlock

func misuse(tainlock: Tainlock, rawEmailBody: String) async throws {
    try await tainlock.guardAction(
        intent: "SendSummaryIntent",
        capabilities: [.externalSideEffect],
        deriving: rawEmailBody,
        summary: "Send?"
    ) { }
}
