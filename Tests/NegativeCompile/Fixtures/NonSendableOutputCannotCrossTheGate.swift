// SPDX-License-Identifier: Apache-2.0
//
// MUST NOT COMPILE. `guardAction`'s `Output: Sendable` requirement holds for
// the `deriving:` overloads exactly as for the base ones: a guarded body
// cannot smuggle a non-Sendable result across the gate's isolation seam.
//
// expected-error {{type 'UnsendableReceipt' does not conform to the 'Sendable' protocol}}

import Tainlock

final class UnsendableReceipt { var note = "" }

func misuse(tainlock: Tainlock, body: Tainted<String>) async throws -> UnsendableReceipt {
    try await tainlock.guardAction(
        intent: "SendSummaryIntent",
        capabilities: [.externalSideEffect],
        deriving: body,
        summary: "Send?"
    ) { UnsendableReceipt() }
}
