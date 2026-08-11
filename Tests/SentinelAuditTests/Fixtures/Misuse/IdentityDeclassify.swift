// SPDX-License-Identifier: Apache-2.0
// Fixture: SENTA002 — declassification whose transform is the identity, in
// each spelling the rule keys on. Not compiled; parsed by tests.
import Sentinel

func launder(_ tainted: Tainted<String>) throws {
    let a = declassify(tainted, reason: "trust me") { $0 }
    let b = declassify(tainted, reason: "still trust me") { value in value }
    let c = declassify(tainted, reason: "explicit return") { return $0 }
    let d = declassify(tainted, reason: "named + return") { raw in return raw }
    _ = (a, b, c, d)
}

func honest(_ tainted: Tainted<String>) throws {
    // A real parse — must NOT fire.
    let parsed = try declassify(tainted, reason: "strict single-address parse") { raw in
        try StrictAddress(parsing: raw)
    }
    _ = parsed
}
