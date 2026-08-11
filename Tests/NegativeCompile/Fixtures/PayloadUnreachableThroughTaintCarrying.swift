// SPDX-License-Identifier: Apache-2.0
//
// MUST NOT COMPILE. `TaintCarrying` is the LABEL surface of a value — trust,
// provenance, canonicalization signals — and deliberately has no payload
// requirement, so the gate (or anything else holding the erased value) can
// never read the wrapped content through it. This fixture pins that the
// payload accessor is structurally absent, not merely discouraged.
//
// expected-error {{value of type 'any TaintCarrying' has no member 'unsafeValue'}}

import Sentinel

func misuse(carrier: any TaintCarrying) -> String {
    carrier.unsafeValue
}
