// SPDX-License-Identifier: Apache-2.0
// Fixture: SENTA004 — a Tainted payload unwrapped and persisted raw, in the
// argument position and in the receiver position. Not compiled.
import Foundation
import Sentinel

func remember(_ note: Tainted<String>, defaults: UserDefaults, url: URL) throws {
    defaults.set(note.unsafeValue, forKey: "agent-memory")
    try Data(note.unsafeValue.utf8).write(to: url)
}

func rememberProperly(_ note: Tainted<String>, url: URL) throws {
    // Through the envelope — must NOT fire.
    try JSONEncoder().encode(PersistedTaint(note)).write(to: url)
}
