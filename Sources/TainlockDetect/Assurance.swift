// SPDX-License-Identifier: Apache-2.0
//
//  Assurance.swift
//  TainlockDetect
//
//  The detective layer pointed at the DEVELOPER'S OWN MISTAKES — which is
//  where most real breaches originate. The gate trusts the capabilities and
//  trust levels the developer declares; if those are wrong, the gate is
//  confidently blind. Assurance catches the common misconfigurations at
//  build/debug time, before they ship.
//
//  These are STATIC, deterministic checks over a declared intent profile.
//  They cannot catch every misuse (full taint enforcement would need compiler
//  integration), and they say so. They catch the frequent, dangerous ones.
//

import Foundation
import Tainlock

/// A declared description of an intent, supplied by the developer (or, later,
/// synthesized by a macro) so Assurance can reason about it without running it.
public struct IntentProfile: Sendable {
    /// The intent's name, echoed back in any findings.
    public let name: String
    /// The capabilities the developer declared for the intent.
    public let declaredCapabilities: Capability
    /// Trust levels of the inputs the developer passes to the gate.
    public let inputTrust: [TrustLevel]
    /// Did the developer attach a policy that can produce confirm/auth/deny?
    public let hasActivePolicy: Bool
    /// Does the action perform network / external I/O? (Static fact the dev or
    /// a build plugin asserts — e.g. "this intent imports URLSession".)
    public let performsNetworkIO: Bool
    /// Did any untrusted input get declassified without a real transform?
    public let hasIdentityDeclassify: Bool
    /// The `ResourceBudget` governing the intent's sessions (the one whose
    /// `BudgetTracker` the developer attaches via `BudgetCheck`), if any.
    /// Assurance inspects the caps themselves, so an "empty" budget with no
    /// cap set counts as no budget — declaring one is not the same as
    /// enforcing one.
    public let resourceBudget: ResourceBudget?
    /// Can the intent be invoked from a context with no UI — an App Intents
    /// EXTENSION process, Shortcuts in the background, a headless host?
    /// (Static fact the developer asserts, like `performsNetworkIO`.)
    public let reachableWithoutUI: Bool
    /// Is a headless checkpoint path configured for those contexts: a host
    /// whose `checkpointAvailability` reports honestly (e.g.
    /// `HeadlessTainlockHost`) AND a `PendingActionRecording` wired into the
    /// gate, so an unpresentable confirm/authenticate denies with a
    /// resumable record instead of vanishing?
    public let hasHeadlessCheckpointPath: Bool
    /// Does the intent (or the feature it serves) persist agent-derived or
    /// untrusted-derived content across sessions — a "memory", a note, a
    /// cached summary the agent will read back later? (Static fact the
    /// developer asserts, like `performsNetworkIO`.)
    public let persistsDerivedContent: Bool
    /// Is that persistence routed through a taint-preserving envelope
    /// (`PersistedTaint`), so the trust level and provenance are stored with
    /// the value and restored on read?
    public let usesTaintPreservingStorage: Bool
    /// Does the intent consume text the host extracted from media — OCR over
    /// images/screenshots, PDF text, audio transcripts? (Static fact the
    /// developer asserts.)
    public let consumesMediaExtractedText: Bool
    /// Does the intent's session declare a token-denominated budget
    /// (`TainlockFM.TokenBudget` with at least one cap set)?
    public let declaresTokenBudget: Bool
    /// Is a deterministic platform token-counting API available to enforce it
    /// (`SystemLanguageModel.tokenCount(for:)`, iOS 26.4+)? (Static fact the
    /// developer asserts for the deployment target — availability, not a
    /// promise about counts.)
    public let hasDeterministicTokenCounting: Bool
    /// Can this intent's parameters arrive from OUTSIDE the process — another
    /// app, another device, a Shortcuts/Handoff invocation, a system surface?
    /// (Static fact the developer asserts, like `performsNetworkIO`.)
    public let receivesCrossBoundaryParameters: Bool
    /// Are those arrivals opened through `ProvenanceVerifier` (or
    /// unconditionally re-tainted `.untrusted` on arrival), so a remote
    /// sender's trust claim is verified rather than believed?
    public let verifiesArrivalProvenance: Bool
    /// Does the intent's session install instruction sets composed at
    /// RUNTIME (iOS 27 `DynamicInstructions` / the WWDC "skills" framing —
    /// anything beyond instructions compiled into the binary)? (Static fact
    /// the developer asserts, like `performsNetworkIO`.)
    public let installsRuntimeComposedInstructions: Bool
    /// Are those installations routed through
    /// `TainlockFM.InstructionChannel` (or an equivalent that declares each
    /// set's `InstructionProvenance`), so an untrusted-source instruction
    /// set is refused rather than obeyed?
    public let declaresInstructionProvenance: Bool
    /// Does the session ever DEACTIVATE an installed instruction set
    /// mid-session (conditional profile switching, a host toggle)?
    public let usesInstructionDeactivation: Bool
    /// Is at least one installed instruction set marked
    /// `isSecurityRelevant`, so the deactivation gate has something to
    /// protect?
    public let marksAnyInstructionSetSecurityRelevant: Bool
    /// Is the session's transcript COMPACTED — completed tool calls
    /// dropped, a rolling window applied, or older history summarized into
    /// a single entry (the `foundation-models-utilities` history modifiers,
    /// or any host-defined transform that removes or rewrites entries)?
    /// (Static fact the developer asserts, like `performsNetworkIO`.)
    public let compactsSessionHistory: Bool
    /// Does taint survive those compactions: ONE `ModelSessionTaint` kept
    /// across every transform, summaries folded back through
    /// `ingestSummary`, and any session rebuilt from a compacted transcript
    /// staged via `ModelSessionTaint.stage(inheriting:)`?
    public let carriesTaintAcrossCompaction: Bool
    /// Does the intent's App Intents declaration require device
    /// authentication — an `authenticationPolicy` of `.requiresAuthentication`
    /// or `.requiresLocalDeviceAuthentication` (e.g.
    /// `IntentSchemaDefaults(reading:).requiresAuthentication`)? `nil` means
    /// the developer did not supply it, and the schema-alignment checks stay
    /// silent rather than guess. This is a signal about AUTHENTICATION
    /// REQUIREMENTS the platform will enforce — NOT a platform risk rating;
    /// AppIntents ships no schema risk metadata (PLATFORM_ASSUMPTIONS.md §14).
    public let schemaRequiresAuthentication: Bool?

    public init(
        name: String,
        declaredCapabilities: Capability,
        inputTrust: [TrustLevel],
        hasActivePolicy: Bool,
        performsNetworkIO: Bool,
        hasIdentityDeclassify: Bool = false,
        resourceBudget: ResourceBudget? = nil,
        reachableWithoutUI: Bool = false,
        hasHeadlessCheckpointPath: Bool = false,
        persistsDerivedContent: Bool = false,
        usesTaintPreservingStorage: Bool = false,
        consumesMediaExtractedText: Bool = false,
        declaresTokenBudget: Bool = false,
        hasDeterministicTokenCounting: Bool = false,
        receivesCrossBoundaryParameters: Bool = false,
        verifiesArrivalProvenance: Bool = false,
        installsRuntimeComposedInstructions: Bool = false,
        declaresInstructionProvenance: Bool = false,
        usesInstructionDeactivation: Bool = false,
        marksAnyInstructionSetSecurityRelevant: Bool = false,
        compactsSessionHistory: Bool = false,
        carriesTaintAcrossCompaction: Bool = false,
        schemaRequiresAuthentication: Bool? = nil
    ) {
        self.name = name
        self.declaredCapabilities = declaredCapabilities
        self.inputTrust = inputTrust
        self.hasActivePolicy = hasActivePolicy
        self.performsNetworkIO = performsNetworkIO
        self.hasIdentityDeclassify = hasIdentityDeclassify
        self.resourceBudget = resourceBudget
        self.reachableWithoutUI = reachableWithoutUI
        self.hasHeadlessCheckpointPath = hasHeadlessCheckpointPath
        self.persistsDerivedContent = persistsDerivedContent
        self.usesTaintPreservingStorage = usesTaintPreservingStorage
        self.consumesMediaExtractedText = consumesMediaExtractedText
        self.declaresTokenBudget = declaresTokenBudget
        self.hasDeterministicTokenCounting = hasDeterministicTokenCounting
        self.receivesCrossBoundaryParameters = receivesCrossBoundaryParameters
        self.verifiesArrivalProvenance = verifiesArrivalProvenance
        self.installsRuntimeComposedInstructions = installsRuntimeComposedInstructions
        self.declaresInstructionProvenance = declaresInstructionProvenance
        self.usesInstructionDeactivation = usesInstructionDeactivation
        self.marksAnyInstructionSetSecurityRelevant = marksAnyInstructionSetSecurityRelevant
        self.compactsSessionHistory = compactsSessionHistory
        self.carriesTaintAcrossCompaction = carriesTaintAcrossCompaction
        self.schemaRequiresAuthentication = schemaRequiresAuthentication
    }
}

/// One developer-misconfiguration finding (a `TLKxxx` rule hit).
public struct AssuranceFinding: Sendable, Equatable, Hashable, Codable {
    /// Whether the finding blocks (`error`) or merely warns.
    public enum Severity: String, Sendable, Equatable, Hashable, Codable { case warning, error }
    /// Stable rule code, e.g. `"TLK001"`.
    public let code: String
    public let severity: Severity
    /// Human-readable explanation of the misconfiguration.
    public let message: String
    /// The intent profile this finding refers to.
    public let intent: String

    public init(code: String, severity: Severity, message: String, intent: String) {
        self.code = code
        self.severity = severity
        self.message = message
        self.intent = intent
    }
}

/// Static self-check for developer misuse: deterministic checks
/// (TLK001–TLK017) over declared ``IntentProfile``s, catching the common
/// misconfigurations that leave the gate confidently blind — the developer is
/// part of the threat model.
///
/// **Honest limit:** an empty findings list is NOT a proof of safety. These
/// checks catch known misuse patterns, not every possible misconfiguration
/// (full taint enforcement would need compiler integration).
public enum Assurance {
    /// Audit a set of intent profiles. Returns findings; an empty result means
    /// no misconfiguration was detected (NOT a proof of safety — stated plainly).
    public static func audit(_ profiles: [IntentProfile]) -> [AssuranceFinding] {
        var out: [AssuranceFinding] = []

        for p in profiles {
            // TLK001: network I/O but external side effect NOT declared →
            // the gate can never fire for the most dangerous capability.
            if p.performsNetworkIO && !p.declaredCapabilities.contains(.externalSideEffect) {
                out.append(.init(code: "TLK001", severity: .error,
                    message: "Performs network I/O but does not declare .externalSideEffect — the egress gate cannot protect this intent.",
                    intent: p.name))
            }

            // TLK002: external side effect declared but no active policy →
            // nothing will ever gate it.
            if p.declaredCapabilities.contains(.externalSideEffect) && !p.hasActivePolicy {
                out.append(.init(code: "TLK002", severity: .error,
                    message: "Declares .externalSideEffect but has no active policy — actions run ungated.",
                    intent: p.name))
            }

            // TLK003: consumes untrusted content but never marks any input
            // untrusted → taint tracking is a no-op.
            if p.declaredCapabilities.contains(.consumesUntrustedContent)
                && !p.inputTrust.contains(.untrusted) {
                out.append(.init(code: "TLK003", severity: .warning,
                    message: "Declares .consumesUntrustedContent but no input is marked .untrusted — verify provenance labelling.",
                    intent: p.name))
            }

            // TLK004: an untrusted input was declassified via an identity
            // transform → taint laundered without neutralising it. The classic
            // silent bypass. Fires on `hasIdentityDeclassify` ALONE: the flag
            // already means an untrusted value was identity-declassified, so the
            // laundered result may reach the gate as `.trusted` with NO residual
            // `.untrusted` label in `inputTrust` — gating the check on a
            // surviving `.untrusted` input would silence it in exactly the
            // COMPLETE-laundering case it exists to catch (the more thorough the
            // laundering, the less the old conjunct would have fired).
            if p.hasIdentityDeclassify {
                out.append(.init(code: "TLK004", severity: .error,
                    message: "Untrusted input declassified via an identity transform — taint laundered without sanitisation.",
                    intent: p.name))
            }

            // TLK007: an input is marked .untrusted but .consumesUntrustedContent
            // is NOT declared — the dangerous mirror of TLK003. `isLethalTrifecta`
            // requires that capability, so `Rule.denyLethalTrifecta` can never
            // fire for this intent: a real private-data + untrusted-content +
            // external-send action is silently downgraded from deny to a one-tap
            // confirm. Error, not warning: this is the same class of gate-blinding
            // under-declaration that TLK001 treats as an error, and it is fully
            // computable from data already in the profile.
            if p.inputTrust.contains(.untrusted)
                && !p.declaredCapabilities.contains(.consumesUntrustedContent) {
                out.append(.init(code: "TLK007", severity: .error,
                    message: "An input is marked .untrusted but .consumesUntrustedContent is not declared — denyLethalTrifecta can never fire for this intent, downgrading a lethal-trifecta deny to a confirm.",
                    intent: p.name))
            }

            // TLK005: the lethal trifecta declared but policy absent.
            if p.declaredCapabilities.isLethalTrifecta && !p.hasActivePolicy {
                out.append(.init(code: "TLK005", severity: .error,
                    message: "Lethal trifecta capabilities with no active policy — highest-risk intent is unprotected.",
                    intent: p.name))
            }

            // TLK006: the lethal trifecta with no enforced resource budget.
            // The riskiest sessions are exactly where a hijacked agent loops
            // or spends without bound (LLM10:2025 / ASI02); without a cap-setting
            // BudgetTracker nothing enforces a limit — and a budget with
            // every cap unset enforces nothing, so it counts as absent.
            // Warning, not error: the policy gate is still the boundary — a
            // budget bounds the damage rate.
            if p.declaredCapabilities.isLethalTrifecta
                && !(p.resourceBudget?.enforcesAnyCap ?? false) {
                out.append(.init(code: "TLK006", severity: .warning,
                    message: "Lethal trifecta capabilities with no enforced resource budget — a compromised session has no step, spend, or loop cap. Attach a BudgetTracker whose ResourceBudget sets at least one cap.",
                    intent: p.name))
            }

            // TLK008: a lethal-trifecta intent reachable from a UI-less
            // context (extension, background) with no headless checkpoint
            // path. The gate still fails closed there — an unpresentable
            // confirm/authenticate DENIES — but with a host that never
            // reports availability and no pending-action recorder, the denial
            // is indistinguishable from any other refusal and unresumable:
            // the user never learns their high-stakes action was silently
            // dropped. Warning, not error: the boundary holds either way —
            // what is missing is the evidence and the recovery path.
            if p.declaredCapabilities.isLethalTrifecta
                && p.reachableWithoutUI && !p.hasHeadlessCheckpointPath {
                out.append(.init(code: "TLK008", severity: .warning,
                    message: "Lethal-trifecta intent is reachable from a UI-less context without a headless checkpoint path — a confirm/authenticate disposition there can only deny, invisibly and unresumably. Use a host that reports checkpointAvailability honestly (e.g. HeadlessTainlockHost) and wire a PendingActionRecording so the denial leaves a resumable record.",
                    intent: p.name))
            }

            // TLK009: derived content persisted RAW — the memory-poisoning
            // laundering seam. A value that was .untrusted this session comes
            // back next session as a plain string with no label; whatever
            // trust the loading code assigns, it assigns blind, and the gate
            // then reasons from a fabricated label. Warning, not error: the
            // flag cannot see a loading path that honestly re-taints
            // everything as .untrusted (a sound, if coarse, alternative to
            // the envelope).
            if p.persistsDerivedContent && !p.usesTaintPreservingStorage {
                out.append(.init(code: "TLK009", severity: .warning,
                    message: "Persists agent-/untrusted-derived content without a taint-preserving envelope — provenance is lost at the session boundary, so content that was .untrusted this session can return as first-party next session (memory-poisoning laundering). Store it through PersistedTaint, or re-taint everything as .untrusted on load.",
                    intent: p.name))
            }

            // TLK010: media-extracted text consumed but no input is marked
            // .untrusted — the multimodal cousin of TLK003. OCR/transcript
            // output is untrusted content that took a detour through pixels;
            // treating it as first-party because the extraction ran on-device
            // blinds the gate to the classic image-borne injection. Warning,
            // like TLK003: the declaration may simply be stale.
            if p.consumesMediaExtractedText && !p.inputTrust.contains(.untrusted) {
                out.append(.init(code: "TLK010", severity: .warning,
                    message: "Consumes text extracted from media (OCR, PDF text, transcripts) but no input is marked .untrusted — extracted text is not first-party content. Route it through MediaBoundary.ingest (or label it .untrusted) so the gate can see it.",
                    intent: p.name))
            }

            // TLK011: a token budget is declared but no deterministic
            // platform token-counting API backs it — the cap is honestly
            // UNENFORCEABLE. Tainlock will not estimate token counts (a
            // guessed count is a guessed security limit, Principle 1), so an
            // unbacked budget enforces nothing; this warning is what keeps
            // that from being silent. Warning, not error: the intent may be
            // correctly bounded by other caps, and the declaration may simply
            // predate the deployment-target bump that would back it.
            // TLK012: parameters that can arrive from a remote/cross-app
            // source are used at .trusted with no provenance-envelope
            // verification — a remote sender's claim is being believed, not
            // checked. HEURISTIC, honestly labelled: this check sees the
            // declared profile, not actual data flow, so the .trusted input
            // may be an unrelated local constant. Warning, never error.
            // Keyed on .trusted DELIBERATELY, not .userProvided: believing a
            // remote ".userProvided" claim is still a belief, but that label
            // remains attacker-reachable to the strict rules (the trifecta
            // deny fires at .userProvided and above), so the gate-blinding
            // belief — the one worth a finding — is .trusted.
            if p.receivesCrossBoundaryParameters
                && p.inputTrust.contains(.trusted)
                && !p.verifiesArrivalProvenance {
                out.append(.init(code: "TLK012", severity: .warning,
                    message: "Heuristic: an intent parameter that can arrive from a cross-app/cross-device source is used at .trusted without provenance-envelope verification — a remote sender's trust claim is taken on faith. Open arrivals through ProvenanceVerifier (an absent or unverifiable envelope enters .untrusted), or label the parameter honestly. This check keys on the declared profile, not observed data flow.",
                    intent: p.name))
            }

            // TLK013: runtime-composed instructions installed with no
            // declared provenance — the instruction-channel cousin of
            // TLK009's laundering seam. Instructions exist to be OBEYED, so
            // an unscreened install is not "content the shaping will fence";
            // it is the session's new goal, invisibly. HEURISTIC, honestly
            // labelled: this check sees the declared profile, not the actual
            // install path. Warning, never error.
            if p.installsRuntimeComposedInstructions && !p.declaresInstructionProvenance {
                out.append(.init(code: "TLK013", severity: .warning,
                    message: "Heuristic: the session installs runtime-composed instruction sets with no declared provenance — an untrusted-source instruction set would be obeyed, not fenced. Route installs through InstructionChannel.screenInstallation (untrusted sources are refused; user-provided sources taint the session) or declare each set's InstructionProvenance. This check keys on the declared profile, not observed installs.",
                    intent: p.name))
            }

            // TLK014: instruction deactivation in use, but no installed set
            // is marked security-relevant — the suppression gate
            // (InstructionChannel.requestDeactivation) can never fire, the
            // TLK002 shape transposed to the instruction channel. If none of
            // the deactivatable sets is load-bearing this is fine, which is
            // exactly why it is a warning the developer confirms, never an
            // error.
            if p.usesInstructionDeactivation && !p.marksAnyInstructionSetSecurityRelevant {
                out.append(.init(code: "TLK014", severity: .warning,
                    message: "Heuristic: the session deactivates instruction sets mid-session but none is marked isSecurityRelevant — the deactivation gate has nothing to protect, so a suppressed safety preamble would drop silently. Mark load-bearing sets security-relevant (deactivating them then requires user confirmation, and is refused under escalating injection evidence), or confirm none is load-bearing.",
                    intent: p.name))
            }

            // TLK015: the intent's own declaration demands device
            // authentication, but the Tainlock profile declares no ACTION
            // capability — the platform will authenticate an action the gate
            // believes cannot act, which is the under-declaration shape that
            // leaves the gate confidently blind (the developer who demanded
            // authentication already judged this intent worth protecting).
            // The schema signal is `authenticationPolicy` and nothing more —
            // an authentication requirement, not a risk rating; nil means
            // unknown and fires nothing (never guess). HEURISTIC, honestly
            // labelled: the declaration may be stale, or the authentication
            // may protect data disclosure the profile's read-side flags
            // already cover. Warning, never error.
            let actionCapabilities: Capability = [
                .externalSideEffect, .mutatesLocalState,
                .financialTransaction, .crossUserAccess, .irreversible,
            ]
            if p.schemaRequiresAuthentication == true
                && p.declaredCapabilities.intersection(actionCapabilities).isEmpty {
                out.append(.init(code: "TLK015", severity: .warning,
                    message: "Heuristic: the intent's App Intents declaration requires device authentication, but the Tainlock profile declares no action capability (externalSideEffect, mutatesLocalState, financialTransaction, crossUserAccess, irreversible) — the gate cannot demand what the platform's own declaration implies is worth authenticating. Verify the capability declaration; it may be stale or under-declared.",
                    intent: p.name))
            }

            // TLK016: destructive capabilities declared while the App
            // Intents declaration permits invocation WITHOUT device
            // authentication — and the platform default (.alwaysAllowed)
            // runs on a LOCKED device, so physical possession suffices to
            // invoke this intent via Siri. Deliberately a PAIR with the
            // static TLKA006 lint, not a duplicate: the lint sees source
            // declarations (including on code paths that never execute) but
            // misses anything declared in another file or behind
            // indirection; this check sees the declared runtime profile but
            // only for intents the developer profiled, and only when the
            // code actually runs an audit. Each catches what the other
            // cannot — do not remove one as redundant. `false` here is the
            // developer asserting the schema does NOT require
            // authentication; nil is unknown and fires nothing. And the
            // signal is a Bool, so `.requiresAuthentication` and
            // `.requiresLocalDeviceAuthentication` both read `true`: the
            // cross-device weakness (TLKA007's shape) is structurally
            // invisible to this check — only the lint sees it, and only
            // when the policy expression is statically resolvable
            // (ASSUMPTIONS.md A20 names the joint miss).
            let destructive: Capability = [
                .irreversible, .financialTransaction, .crossUserAccess,
            ]
            if p.schemaRequiresAuthentication == false
                && (p.declaredCapabilities.isLethalTrifecta
                    || !p.declaredCapabilities.intersection(destructive).isEmpty) {
                out.append(.init(code: "TLK016", severity: .warning,
                    message: "Heuristic: destructive capabilities are declared while the intent's App Intents declaration permits invocation without device authentication — the platform default (.alwaysAllowed) runs on a locked device, so this intent appears invocable via Siri with physical possession alone. Declare .requiresLocalDeviceAuthentication on the intent (and wire Rule.schemaFloor), or verify locked-device invocation is intended. Static twin: TLKA006 (tainlock-audit).",
                    intent: p.name))
            }

            // TLK017: transcript compaction with no declared taint
            // carry-forward — the compaction-laundering seam. A summary of
            // untrusted content re-enters the transcript as clean-looking
            // text, and a session rebuilt from the compacted transcript with
            // a FRESH taint starts blind to everything the old session read
            // (the one hole the session-scoped ratchet cannot close by
            // itself). Whether summarization fires is attacker-influenceable,
            // so carry-forward that is conditional on "the summarizer ran" is
            // the same bug. HEURISTIC, honestly labelled: this check sees the
            // declared profile, not the actual compaction path. Warning,
            // never error. It OVER-WARNS for hosts on foundation-models-
            // utilities 1.1.0+, where rollingWindow/droppingCompletedToolCalls
            // are per-inference views that remove nothing from the session
            // (PLATFORM_ASSUMPTIONS.md §12b); kept, because hosts on older
            // package versions still get the history-rewriting behaviour and
            // this check cannot tell which version is linked.
            if p.compactsSessionHistory && !p.carriesTaintAcrossCompaction {
                out.append(.init(code: "TLK017", severity: .warning,
                    message: "Heuristic: the session's history is compacted (dropped tool calls, rolling window, or summarization) with no declared taint carry-forward — a summary of untrusted content re-enters as clean-looking first-party text, and a session rebuilt from the compacted transcript starts blind (compaction laundering; the trigger is attacker-influenceable, so carry-forward must be unconditional). Keep one ModelSessionTaint across every transform, record each pass via recordCompaction, fold summaries back with ingestSummary, and derive any follow-on session's taint with ModelSessionTaint.stage(inheriting:). This check keys on the declared profile, not observed compaction.",
                    intent: p.name))
            }

            if p.declaresTokenBudget && !p.hasDeterministicTokenCounting {
                out.append(.init(code: "TLK011", severity: .warning,
                    message: "Declares a token budget but no deterministic token-counting API is available (SystemLanguageModel.tokenCount(for:) needs iOS 26.4+). The cap is unenforceable and will NOT be estimated — raise the deployment target, or drop the declaration and bound the session with ResourceBudget caps instead.",
                    intent: p.name))
            }
        }
        return out
    }

    /// Convenience: did the audit find any errors (vs warnings)?
    public static func hasBlockingErrors(_ findings: [AssuranceFinding]) -> Bool {
        findings.contains { $0.severity == .error }
    }
}
