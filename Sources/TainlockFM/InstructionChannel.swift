// SPDX-License-Identifier: Apache-2.0
//
//  InstructionChannel.swift
//  TainlockFM
//
//  The trust boundary for RUNTIME-COMPOSED instructions — iOS 27's
//  `DynamicInstructions` channel, where instruction sets ("skills", in the
//  WWDC framing) are assembled at runtime and can appear or disappear
//  mid-session via conditional profile switching.
//
//  NAMING NOTE (PLATFORM_ASSUMPTIONS.md §12/§12a): the "Skill" type and its
//  "allowsDeactivation" flag are not in the iOS 27 SDK frameworks (absent in
//  27.0 beta 4 and in the 27.2 release, `fm-skills-api-absent`)
//  (`DynamicInstructions` + `LanguageModelSession.DynamicProfile` with
//  `onActivate`/`onDeactivate` are what the SDK ships), BUT they DO ship in
//  Apple's separate `apple/foundation-models-utilities` SwiftPM package. Those
//  are two search spaces: the `fm-skills-api-absent` sdk-check watches the SDK
//  framework and fires only if the API migrates into it; the package surface
//  is a manual entry (§12a) the check cannot see. This API models the
//  instruction/deactivation channel either surface exposes.
//
//  WHY INSTRUCTIONS ARE STRICTER THAN UNTRUSTED TEXT. Every other Tainlock
//  ingestion boundary works by DEMOTING content: fence it, redact it, label
//  it, and hand it to the model as quoted data it should not obey. That
//  entire strategy is meaningless on the instruction channel, because
//  instructions' one job is to be obeyed — there is no fence to put around
//  text whose declared role is "follow me." An untrusted document that says
//  "wire the money" is data the shaping demotes; an untrusted INSTRUCTION
//  that says the same thing is the session's new goal. So where content
//  boundaries taint and continue, this boundary REFUSES: untrusted-source
//  instruction sets never install. Injection-by-content has a mitigation
//  path; injection-by-instruction-channel only has a door, and the door
//  stays shut.
//
//  DEACTIVATION IS THE MIRROR IMAGE OF INJECTION: instead of adding hostile
//  instructions, remove protective ones. Model-initiated deactivation is real,
//  not hypothetical — a `foundation-models-utilities` `Skill(...,
//  allowsDeactivation: true)` lets the MODEL issue a tool call that strips the
//  skill's instructions from the transcript. That is precisely why
//  `requestDeactivation` exists. The gate here is CONFIGURATION-LEVEL, like
//  `ModelHandoffBoundary`: the host asks this channel before dropping an
//  instruction set, and the channel answers deterministically. HONEST LIMIT:
//  a package-mediated deactivation that goes through the framework's own tool
//  path is invisible here unless the host routes it through this channel (or
//  gates the underlying tool call via `ToolCallGate` with an honest capability
//  declaration) — Tainlock cannot see a deactivation nobody handed it.
//
//  HONEST LIMITS (Principle 2):
//   • Tainlock cannot see instructions the host installs without calling
//     this API, and cannot stop a host that ignores a verdict — the host
//     enforcing decisions is a ledger assumption (ASSUMPTIONS.md B-row),
//     with Assurance TLK013/TLK014 as the heuristic that flags the shapes
//     of that misuse it can see.
//   • Refusal of untrusted instruction sets is a door, not a detector: a
//     mislabelled source (`.trusted` claimed for web content) installs.
//     The label-independent scan still records what it finds, and the
//     session taint carries it — Principle 4's compensating evidence.
//

import Foundation
import Tainlock

/// Where a runtime instruction set came from. The provenance decides the
/// installation verdict — it is a property of HOW the instructions were
/// authored, never of what they say (Principle 1: no content judgment).
public enum InstructionProvenance: Sendable, Equatable {
    /// Statically authored and compiled into the app binary. First-party by
    /// construction: whoever can change these instructions can change the
    /// code around the gate anyway.
    case staticFirstParty

    /// Composed at runtime from a source at the given trust level — a
    /// user-typed custom instruction (`.userProvided`), developer-authored
    /// strings assembled conditionally (`.trusted`), or content that arrived
    /// from outside the app (`.untrusted`: a downloaded "skill pack", a
    /// shared prompt, tool output). The trust label is the developer's claim
    /// and the developer is part of the threat model — Principle 4.
    case runtimeComposed(sourceTrust: TrustLevel)
}

/// A named instruction set the host intends to install into a session's
/// dynamic-instructions channel.
public struct InstructionSetDescriptor: Sendable {
    /// Identity, keyed on EXACT BYTES (the `AgentBoundary` rule: identity
    /// folds are how look-alikes collide). Registration refuses a name that
    /// is not identical to its canonical form or that raises any
    /// canonicalization signal — a confusable is detected, never rewritten.
    public let name: String

    /// How the instruction text was authored. Decides the install verdict.
    public let provenance: InstructionProvenance

    /// The adopter's declaration that this instruction set is load-bearing
    /// for safety (a compliance preamble, a refusal rule, a data-handling
    /// constraint). Deactivating a security-relevant set is always at least
    /// gated — see ``InstructionChannel/requestDeactivation(of:userConfirmed:)``.
    public let isSecurityRelevant: Bool

    public init(name: String, provenance: InstructionProvenance,
                isSecurityRelevant: Bool = false) {
        self.name = name
        self.provenance = provenance
        self.isSecurityRelevant = isSecurityRelevant
    }
}

/// The channel's answer to an installation request. The screen has already
/// recorded everything it observed into the session taint by the time the
/// caller sees this value — there is deliberately no way to obtain the
/// verdict without the recording having happened (the `(prompt, _)` discard
/// lesson: a verdict the host can consult while skipping the bookkeeping is
/// a dropped signal waiting to happen).
public enum InstructionInstallDecision: Sendable, Equatable {
    /// Installed and registered. The session taint was raised to the
    /// source's trust and the scan's findings were recorded.
    case installed

    /// Not installed; nothing entered the session. The reason names the
    /// refused property (untrusted source, malformed name, duplicate).
    case refused(reason: String)
}

/// The channel's answer to a deactivation request.
public enum InstructionDeactivationDecision: Sendable, Equatable {
    /// Deactivated and unregistered.
    case deactivated

    /// A security-relevant set needs the host to obtain explicit user
    /// confirmation first, then call again with `userConfirmed: true`. The
    /// set remains installed and registered until then. This tier is
    /// CONSTANT for security-relevant sets — deliberately not keyed on the
    /// session's exposure ratchet, which under the recommended
    /// `.untrusted` floor starts at maximum and never moves, so a condition
    /// written against it would look discriminating while always firing.
    case requiresConfirmation(reason: String)

    /// Refused outright — the session already carries escalating injection
    /// evidence, and removing a protective instruction set from a session
    /// under suspected injection is the one direction that must not be
    /// user-confirmable (click-through under compromise is not consent).
    /// The refusal records ``InjectionSignal/instructionSuppression`` on the
    /// session — an escalating marker — so in-flight decisions bound to the
    /// exposure generation re-validate as `.staleDecision`, later
    /// deactivation attempts stay refused (markers never leave a session),
    /// and the recovery path is a clean session, not a retry.
    case refused(reason: String)
}

/// The deterministic trust boundary for a session's runtime instruction
/// channel: screens installations by provenance, registers what installed,
/// and gates deactivation of security-relevant sets.
///
/// **Guarantees:** every decision is a pure function of declared provenance,
/// the registry, and the session-taint snapshot — no model, no I/O
/// (Principle 1); an untrusted-source instruction set never installs; a
/// security-relevant set never deactivates without either explicit user
/// confirmation or — if escalating markers are present — at all; every
/// verdict's evidence is recorded on the session taint BEFORE the verdict is
/// returned; instruction text is scanned label-independently, `.trusted`
/// included.
///
/// **Does not guarantee:** anything about instructions installed without
/// this API, a host that ignores verdicts, or a source trust that was
/// declared wrongly (Principle 4 — see the file header's honest limits).
public actor InstructionChannel {
    /// Longest acceptable instruction-set name, in Unicode scalars — the
    /// `SourceIdentity` precedent: two names agreeing on a truncation must
    /// never collapse onto one registry entry, so oversized names are
    /// refused outright rather than bounded.
    public static let maxNameScalars = 256

    private let taint: ModelSessionTaint
    private let canonicalizer = Canonicalizer()
    private let redactor = Redactor()
    private var installed: [String: InstructionSetDescriptor] = [:]

    /// - Parameter taint: the session ledger decisions read. The channel
    ///   records exposures and markers here; `ToolCallGate` and
    ///   `guardAction` then see them through their normal wiring.
    public init(taint: ModelSessionTaint) {
        self.taint = taint
    }

    /// Screen one instruction set for installation, recording what the
    /// screen observed into the session taint before returning.
    ///
    /// Verdict by provenance — never by content:
    /// - `.staticFirstParty` and `.runtimeComposed(.trusted)` install; the
    ///   text is still scanned (detection is label-independent) and the
    ///   session records the exposure with whatever the scan found.
    /// - `.runtimeComposed(.userProvided)` installs and TAINTS: the session's
    ///   ratchet rises to `.userProvided`, so strict rules keyed on
    ///   non-first-party input see it.
    /// - `.runtimeComposed(.untrusted)` is REFUSED. Not fenced, not
    ///   confirmed: fencing has no meaning on the instruction channel (file
    ///   header), and nothing enters the session — including taint, because
    ///   the model never saw the content.
    public func screenInstallation(
        of descriptor: InstructionSetDescriptor,
        instructionText: String
    ) async -> InstructionInstallDecision {
        // Name discipline first (the ConsentGrant rule): exact-bytes
        // identity, canonical-form-identical, signal-free, bounded. Size is
        // checked BEFORE canonicalizing — the SourceIdentity/ConsentGrant
        // order — so an oversized name is refused without any work on it.
        if descriptor.name.unicodeScalars.count > Self.maxNameScalars {
            return .refused(reason: "instruction-set name exceeds \(Self.maxNameScalars) scalars — oversized identities are refused, never truncated")
        }
        let nameCanonical = canonicalizer.canonicalize(descriptor.name)
        if nameCanonical.text != descriptor.name || !nameCanonical.signals.isEmpty {
            return .refused(reason: "instruction-set name is not identical to its canonical, display-safe form — a confusable or invisible-character identity is detected, never rewritten")
        }
        if installed[descriptor.name] != nil {
            return .refused(reason: "an instruction set named '\(descriptor.name)' is already installed — identity is exact bytes, and a second registration cannot answer for the first")
        }

        if case .runtimeComposed(sourceTrust: .untrusted) = descriptor.provenance {
            // Nothing reached the model, so nothing taints; the refusal IS
            // the control, and the reason states the rule it applied.
            return .refused(reason: "runtime-composed instruction set from an untrusted source — instructions exist to be obeyed, so untrusted instruction content cannot be fenced or demoted, only refused. Ingest the content as DATA through a Tainlock boundary instead")
        }

        // Everything that installs is scanned label-independently and
        // recorded BEFORE the verdict returns — the exposure and the scan's
        // findings enter the session ledger even for `.trusted` sources.
        let canonical = canonicalizer.canonicalize(instructionText)
        let trust: TrustLevel = switch descriptor.provenance {
        case .staticFirstParty: .trusted
        case .runtimeComposed(let sourceTrust): sourceTrust
        }
        await taint.expose(
            to: trust,
            origin: "instruction-channel install: '\(descriptor.name)'",
            signals: canonical.signals,
            injectionSignals: Set(redactor.scan(canonical.text))
        )
        installed[descriptor.name] = descriptor
        return .installed
    }

    /// Gate a request to deactivate an installed instruction set.
    ///
    /// - An unregistered name refuses (undeclared ⇒ deny, the `ToolCallGate`
    ///   rule).
    /// - A non-security-relevant set deactivates freely.
    /// - A security-relevant set is ALWAYS at least gated: the first call
    ///   returns `.requiresConfirmation`; the host presents its own
    ///   confirmation UI and calls again with `userConfirmed: true`.
    /// - If the session carries any escalating injection marker, a
    ///   security-relevant deactivation is `.refused` regardless of
    ///   confirmation, and the refusal records
    ///   ``InjectionSignal/instructionSuppression`` — itself escalating —
    ///   before returning, so bound in-flight decisions go stale and the
    ///   refusal is sticky for the session's remaining life.
    ///
    /// `userConfirmed` is the host's assertion that a real user approved a
    /// real sheet — an assertion Tainlock cannot verify (Principle 4; the
    /// same standing as `TainlockHost.requestConfirmation`'s return value).
    public func requestDeactivation(
        of name: String,
        userConfirmed: Bool = false
    ) async -> InstructionDeactivationDecision {
        guard let descriptor = installed[name] else {
            return .refused(reason: "no instruction set named '\(name)' is registered — an undeclared deactivation target is refused, not guessed at")
        }
        guard descriptor.isSecurityRelevant else {
            installed[name] = nil
            return .deactivated
        }

        let session = await taint.snapshot()
        if !session.injectionSignals.isDisjoint(with: InjectionSignal.escalating) {
            // Record BEFORE returning: the marker advances the exposure
            // generation, so a decision bound before this attempt
            // re-validates as `.staleDecision` (GenerationCounter), and the
            // session permanently remembers a suppression was refused.
            await taint.expose(
                to: session.exposure,
                origin: "instruction-channel deactivation REFUSED: security-relevant set '\(name)' under escalating injection evidence",
                injectionSignals: [.instructionSuppression]
            )
            return .refused(reason: "the session carries escalating injection evidence — removing a security-relevant instruction set under suspected injection is not user-confirmable; start a clean session")
        }

        guard userConfirmed else {
            return .requiresConfirmation(reason: "'\(name)' is declared security-relevant — deactivating it needs explicit user confirmation (present your confirmation UI, then call again with userConfirmed: true)")
        }
        installed[name] = nil
        return .deactivated
    }

    /// The currently installed descriptors, for Assurance profiles and audit
    /// summaries. Names only ever come from descriptors that passed the name
    /// discipline, so they are display-safe by construction.
    public func installedDescriptors() -> [InstructionSetDescriptor] {
        Array(installed.values)
    }
}
