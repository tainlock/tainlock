// SPDX-License-Identifier: Apache-2.0
//
// MUST NOT COMPILE. The gate cannot be called with no input declaration at
// all: either list the labelled values (`deriving:` — requires at least one)
// or spell the trust levels by hand (`inputs:` — where an empty list is the
// deliberate, fail-closed "nothing gated" statement). A call with neither is
// the "forgot to thread the inputs" shape, and it must not compile rather
// than silently resolve to something.
//
// expected-error {{missing argument for parameter 'inputs' in call}}

import Tainlock

func misuse(tainlock: Tainlock) async throws {
    try await tainlock.guardAction(
        intent: "SendSummaryIntent",
        capabilities: [.externalSideEffect],
        summary: "Send?"
    ) { }
}
