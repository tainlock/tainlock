// SPDX-License-Identifier: Apache-2.0
//
//  ToolCallingPosture.swift
//  TainlockFM
//
//  The coarse tool-calling kill-switch for iOS/macOS 27's
//  `GenerationOptions.ToolCallingMode`. That mode is a per-REQUEST posture
//  with exactly three values — allowed, required, disallowed (verified
//  against the 27.2 swiftinterface, first against 27.0 beta 4;
//  machine-checked by the `fm-tool-calling-mode-exactly-three-modes` claim) — and NOT a per-call
//  decision. The 27 SDKs' per-call point is `onToolCall`, a documented
//  pre-execution veto with no verdict type, which Tainlock's experimental
//  `tainlockGatedToolCalls` adapter routes through `ToolCallGate`
//  (PLATFORM_ASSUMPTIONS.md §12 item 4). The stronger per-call gate is
//  `GuardedTool`; this rule only answers the coarser question
//  "should this request offer the model any tools at all?"
//

import Tainlock

/// Deterministic derivation of a session's tool-calling posture from its
/// taint state — the input a host feeds to the SDK's coarse
/// `ToolCallingMode` knob.
///
/// **Guarantees:** the verdict is a pure function of (exposure, injection
/// markers, this configuration); a session carrying any ESCALATING
/// injection marker is `.disallowed` under EVERY configuration — the marker
/// rule is not a knob, so no host wiring can turn evidence of active
/// injection into tool access; the verdict vocabulary cannot express
/// `.required` (forcing the model to call a tool is never a security
/// posture), so no code path here can emit it.
///
/// **Does not guarantee:** enforcement — the posture only means anything on
/// requests whose `GenerationOptions` actually carry it (the platform
/// enforces the mode; Tainlock computes it), and it is no substitute for
/// the per-call gate: a `.allowed` request still routes every invocation
/// through `GuardedTool`. A session that stops offering tools mid-turn does
/// not retract calls already in flight.
public struct SessionToolPosture: Sendable, Equatable {
    /// The two expressible postures. Deliberately not the SDK type and
    /// deliberately two-valued: `ToolCallingMode.required` exists in the
    /// SDK but is unrepresentable here by construction.
    public enum Verdict: String, Sendable, Equatable, CaseIterable {
        /// Tools may be offered; per-call gating still applies to each use.
        case allowed
        /// No tools on this request — the kill-switch position.
        case disallowed
    }

    /// Disallow tools once the session's exposure reaches this level.
    /// `nil` (the default) means exposure alone never trips the switch —
    /// tainted sessions are ordinary life for an assistant that reads mail,
    /// and their tool calls are individually gated; the unconditional
    /// marker rule below covers the evidence-of-attack case.
    public let disallowWhenExposureAtLeast: TrustLevel?

    public init(disallowWhenExposureAtLeast: TrustLevel? = nil) {
        self.disallowWhenExposureAtLeast = disallowWhenExposureAtLeast
    }

    /// The posture for a session in the given state. Pure and total.
    public func verdict(
        exposure: TrustLevel,
        injectionSignals: Set<InjectionSignal>
    ) -> Verdict {
        if !injectionSignals.isDisjoint(with: InjectionSignal.escalating) {
            return .disallowed
        }
        if let threshold = disallowWhenExposureAtLeast, exposure >= threshold {
            return .disallowed
        }
        return .allowed
    }

    /// ``verdict(exposure:injectionSignals:)`` over a live session's
    /// one-hop-consistent snapshot.
    public func verdict(for session: ModelSessionTaint) async -> Verdict {
        let snapshot = await session.snapshot()
        return verdict(
            exposure: snapshot.exposure,
            injectionSignals: snapshot.injectionSignals)
    }
}
