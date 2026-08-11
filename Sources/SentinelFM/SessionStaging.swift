// SPDX-License-Identifier: Apache-2.0
//
//  SessionStaging.swift
//  SentinelFM
//
//  Maps the session worst-trust rule (`ModelSessionTaint`) onto STAGED
//  session lifecycles: an agent flow that runs as a sequence of model
//  sessions, each continuing from the context the previous one built.
//
//  NAMING NOTE / honest limits (version-scoped; PLATFORM_ASSUMPTIONS.md §10,
//  machine-checked): under the iOS 26.x SDKs the "Dynamic Profile" session
//  primitive floated after WWDC 2026 does not exist — no profile, stage, or
//  session-lifecycle API of any kind (verified against 26.5, 2026-08); the
//  continuation seam is a follow-on `LanguageModelSession(transcript:)`.
//  The iOS 27.0 beta 4 interface DOES ship `LanguageModelSession.DynamicProfile`
//  with `onActivate`/`onDeactivate` observers (verified 2026-08-09) — the
//  first real lifecycle events to hang inheritance on, an adapter that can
//  only be built once the package compile-verifies against a 27 SDK. Until
//  then the taint mapping is an EXPLICIT call — the one manual step is:
//  whenever a new session inherits a prior session's context, derive its
//  taint with ``ModelSessionTaint/stage(inheriting:label:)`` instead of
//  creating a fresh one.
//
//  Principle 1 holds: inheritance is deterministic bookkeeping in plain
//  Swift — a snapshot of the parent's ratchet copied into the child's floor.
//

import Foundation
import Sentinel

extension ModelSessionTaint {
    /// Create the taint for a new session STAGE that inherits a prior
    /// session's context (in the shipping SDK: a new session built from the
    /// prior session's transcript, or any host-defined stage transition that
    /// carries context forward).
    ///
    /// The child starts FLOORED at the parent's exposure as of this call and
    /// carries the parent's accumulated canonicalization and injection
    /// signals — context that crosses a stage boundary keeps its worst trust
    /// and its evidence. Taint never resets on a transition: there is no API
    /// to create an inheriting stage at a lower floor, and the child's own
    /// ratchet only ever rises from there. The inheritance is recorded in the
    /// child's ``exposureLog`` (naming the parent), so an auditor can walk
    /// the stage chain.
    ///
    /// **Guarantees:** deterministic; the child's exposure starts at exactly
    /// the parent's exposure at snapshot time; the parent's signal sets at
    /// snapshot time are subsets of the child's; inheritance composes
    /// transitively across any number of stages. **Does not guarantee:**
    /// visibility of parent inputs recorded AFTER this call (snapshot
    /// semantics — create the stage when the transition happens, not before),
    /// or anything about context the developer carries between sessions
    /// WITHOUT calling this (the developer is part of the threat model; a
    /// fresh `ModelSessionTaint` defaults to the stricter `.untrusted` floor,
    /// so forgetting the call fails toward over-tainting, not laundering —
    /// unless the fresh session is explicitly floored `.trusted`, which is
    /// the same deliberate, greppable claim it always is).
    ///
    /// - Parameters:
    ///   - parent: the session whose context the new stage continues from.
    ///   - label: the new stage's name for provenance/audit entries.
    public static func stage(
        inheriting parent: ModelSessionTaint,
        label: String
    ) async -> ModelSessionTaint {
        let snapshot = await parent.snapshot()
        let child = ModelSessionTaint(label: label, floor: snapshot.exposure)
        // The floor already sets the exposure; this records the transition
        // itself (origin names the parent) and carries both signal classes,
        // which a floor alone cannot.
        await child.expose(
            to: snapshot.exposure,
            origin: "stage-transition: inherited context from session '\(parent.label)'",
            signals: snapshot.signals,
            injectionSignals: snapshot.injectionSignals
        )
        return child
    }
}
