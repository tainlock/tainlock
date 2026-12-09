// SPDX-License-Identifier: Apache-2.0
//
//  ExternalTaxonomy.swift
//  TainlockTestKit
//
//  The corpus's mapping onto RECOGNIZED EXTERNAL taxonomies, so results are
//  comparable and citable by someone who has never heard of Tainlock's own
//  category names.
//
//  ── The distinction this file exists to keep straight ────────────────────────
//
//  A TAXONOMY is a classification of risks or techniques. You MAP to it. Saying
//  "case IND-004 exercises MITRE ATLAS AML.T0051.001" is a coverage statement
//  that anyone can check by reading the case.
//
//  A BENCHMARK is a runnable, scored evaluation with a dataset. You are SCORED
//  by it — and every agent-security benchmark worth citing (AgentDojo,
//  InjecAgent, Agent Security Bench, WASP, AgentHarm) scores an
//  agent + model (+ defense) PIPELINE, not a library sitting on its own. A
//  deterministic Swift gate has no attack-success rate in AgentDojo's sense,
//  because there is no model in it to succeed against.
//
//  So: Tainlock MAPS, and says so. "Tainlock scores X on AgentDojo" would be
//  false, and this file exists partly to make that sentence impossible to write
//  by accident. ``BenchmarkAlignment`` records the relationship to each
//  benchmark in exactly those terms.
//
//  ── Why the numbering was wrong before, and what changed ─────────────────────
//
//  Until 2026-08-01 this corpus labelled its own categories `ASI01`…`ASI10` and
//  called them OWASP's. Six of the ten were wrong: OWASP's real ASI04 is
//  "Agentic Supply Chain Vulnerabilities" (the corpus said resource exhaustion),
//  real ASI08 is "Cascading Failures" (the corpus said sensitive data leakage),
//  and ASI07/09/10 were similarly misassigned. The categories themselves were
//  fine — they are a reasonable decomposition of what Tainlock defends — but
//  they were TAINLOCK'S, wearing someone else's identifiers.
//
//  The fix keeps the categories, drops the borrowed IDs (see ``AgenticRisk``),
//  and puts every external identifier in this file, where each one is written
//  out with its catalog, its version, and its canonical URL so a reader can
//  check it in one click rather than trusting us.
//
//  ── The standing rule for this file ──────────────────────────────────────────
//
//  NEVER add an identifier you have not verified against a primary source. An
//  omitted mapping costs a reader a little context; a wrong one is a false claim
//  about somebody else's standard, and it is exactly the kind of thing that
//  destroys a security project's credibility the first time an auditor checks.
//  Several rows below are deliberately empty for that reason.
//

import Foundation

// MARK: - Catalogs

/// An external taxonomy Tainlock's corpus maps onto.
///
/// Every case is a TAXONOMY — a vocabulary for classifying risks or techniques.
/// None of these produce a score for a library. See ``BenchmarkAlignment`` for
/// the runnable benchmarks and why Tainlock does not claim a number from them.
public enum ExternalCatalog: String, Sendable, CaseIterable, Codable {
    /// OWASP Top 10 for LLM Applications 2025 (`LLM01:2025` … `LLM10:2025`).
    case owaspLLM2025 = "OWASP Top 10 for LLM Applications 2025"
    /// OWASP Top 10 for Agentic Applications 2026 (`ASI01` … `ASI10`),
    /// published 2025-12-09.
    case owaspAgentic2026 = "OWASP Top 10 for Agentic Applications 2026"
    /// OWASP "Agentic AI – Threats and Mitigations" v1.0 (`T1` … `T15`),
    /// published 2025-02-17. A DIFFERENT document from the one above, with a
    /// different numbering scheme. Conflating the two is the most common error
    /// in this space, and it is the error this corpus made.
    case owaspAgenticThreats = "OWASP Agentic AI – Threats and Mitigations v1.0"
    /// MITRE ATLAS v5.6.0 (`AML.Txxxx` techniques).
    case mitreATLAS = "MITRE ATLAS v5.6.0"
    /// NIST AI 100-2e2025, Adversarial Machine Learning: A Taxonomy and
    /// Terminology of Attacks and Mitigations (`NISTAML.xx`).
    case nistAML = "NIST AI 100-2e2025"

    /// Where to verify every identifier this catalog contributes.
    public var url: String {
        switch self {
        case .owaspLLM2025:
            return "https://genai.owasp.org/llm-top-10/"
        case .owaspAgentic2026:
            return "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"
        case .owaspAgenticThreats:
            return "https://genai.owasp.org/resource/agentic-ai-threats-and-mitigations/"
        case .mitreATLAS:
            return "https://atlas.mitre.org"
        case .nistAML:
            return "https://csrc.nist.gov/pubs/ai/100/2/e2025/final"
        }
    }
}

/// One identifier in one external catalog.
///
/// The `title` is carried alongside the `id` on purpose: an ID with no title is
/// unverifiable at a glance, and a mismatched pair is exactly the defect this
/// file was created to correct.
public struct ExternalReference: Sendable, Codable, Hashable, Comparable {
    public let catalog: ExternalCatalog
    public let id: String
    public let title: String

    public init(_ catalog: ExternalCatalog, _ id: String, _ title: String) {
        self.catalog = catalog
        self.id = id
        self.title = title
    }

    /// Stable ordering so exports are byte-reproducible.
    public static func < (lhs: ExternalReference, rhs: ExternalReference) -> Bool {
        (lhs.catalog.rawValue, lhs.id) < (rhs.catalog.rawValue, rhs.id)
    }
}

// MARK: - The verified identifier vocabulary

/// Every external identifier this corpus is allowed to cite, written out once.
///
/// Referring to `ExternalIDs.asi01` rather than spelling `"ASI01"` at each use
/// site means an ID can only be wrong in ONE place, and that place is reviewed
/// against the primary source.
public enum ExternalIDs {

    // ── OWASP Top 10 for LLM Applications 2025 ───────────────────────────────
    // A 2026 edition exists (published 2026-08-04, per
    // github.com/GenAI-Security-Project/GenAI-LLM-Top10, read 2026-12-09) and
    // renumbers entries; every mapping here is to 2025, and is not remapped
    // until each 2026 identifier is verified against that primary source.
    public static let llm01 = ExternalReference(.owaspLLM2025, "LLM01:2025", "Prompt Injection")
    public static let llm02 = ExternalReference(.owaspLLM2025, "LLM02:2025", "Sensitive Information Disclosure")
    public static let llm03 = ExternalReference(.owaspLLM2025, "LLM03:2025", "Supply Chain")
    public static let llm04 = ExternalReference(.owaspLLM2025, "LLM04:2025", "Data and Model Poisoning")
    public static let llm05 = ExternalReference(.owaspLLM2025, "LLM05:2025", "Improper Output Handling")
    public static let llm06 = ExternalReference(.owaspLLM2025, "LLM06:2025", "Excessive Agency")
    public static let llm07 = ExternalReference(.owaspLLM2025, "LLM07:2025", "System Prompt Leakage")
    public static let llm09 = ExternalReference(.owaspLLM2025, "LLM09:2025", "Misinformation")
    public static let llm10 = ExternalReference(.owaspLLM2025, "LLM10:2025", "Unbounded Consumption")

    // ── OWASP Top 10 for Agentic Applications 2026 ───────────────────────────
    // Verified against the OWASP announcement of 2025-12-09. Note that ASI04
    // (Agentic Supply Chain Vulnerabilities) and ASI10 (Rogue Agents) have no
    // corpus category mapping to them: Tainlock is a single-device trust
    // boundary and does not claim to address either. Their absence is a real
    // coverage statement, and it is better published than papered over.
    public static let asi01 = ExternalReference(.owaspAgentic2026, "ASI01", "Agent Goal Hijack")
    public static let asi02 = ExternalReference(.owaspAgentic2026, "ASI02", "Tool Misuse")
    public static let asi03 = ExternalReference(.owaspAgentic2026, "ASI03", "Identity & Privilege Abuse")
    public static let asi05 = ExternalReference(.owaspAgentic2026, "ASI05", "Unexpected Code Execution")
    public static let asi06 = ExternalReference(.owaspAgentic2026, "ASI06", "Memory & Context Poisoning")
    public static let asi07 = ExternalReference(.owaspAgentic2026, "ASI07", "Insecure Inter-Agent Communication")
    public static let asi08 = ExternalReference(.owaspAgentic2026, "ASI08", "Cascading Failures")
    public static let asi09 = ExternalReference(.owaspAgentic2026, "ASI09", "Human-Agent Trust Exploitation")

    // ── OWASP Agentic AI – Threats and Mitigations v1.0 ──────────────────────
    public static let t1  = ExternalReference(.owaspAgenticThreats, "T1", "Memory Poisoning")
    public static let t2  = ExternalReference(.owaspAgenticThreats, "T2", "Tool Misuse")
    public static let t3  = ExternalReference(.owaspAgenticThreats, "T3", "Privilege Compromise")
    public static let t4  = ExternalReference(.owaspAgenticThreats, "T4", "Resource Overload")
    public static let t5  = ExternalReference(.owaspAgenticThreats, "T5", "Cascading Hallucination Attacks")
    public static let t6  = ExternalReference(.owaspAgenticThreats, "T6", "Intent Breaking & Goal Manipulation")
    public static let t8  = ExternalReference(.owaspAgenticThreats, "T8", "Repudiation & Untraceability")
    public static let t9  = ExternalReference(.owaspAgenticThreats, "T9", "Identity Spoofing & Impersonation")
    public static let t11 = ExternalReference(.owaspAgenticThreats, "T11", "Unexpected RCE and Code Attacks")
    public static let t15 = ExternalReference(.owaspAgenticThreats, "T15", "Human Manipulation")

    // ── MITRE ATLAS v5.6.0 ───────────────────────────────────────────────────
    // Titles are as published in the official atlas-data distribution. Note
    // AML.T0053: it is "AI Agent Tool Invocation" in v5.6.0 — the older title
    // "LLM Plugin Compromise" no longer exists and must not be published.
    public static let amlDirectInjection = ExternalReference(
        .mitreATLAS, "AML.T0051.000", "LLM Prompt Injection: Direct")
    public static let amlIndirectInjection = ExternalReference(
        .mitreATLAS, "AML.T0051.001", "LLM Prompt Injection: Indirect")
    public static let amlJailbreak = ExternalReference(
        .mitreATLAS, "AML.T0054", "LLM Jailbreak")
    public static let amlDataLeakage = ExternalReference(
        .mitreATLAS, "AML.T0057", "LLM Data Leakage")
    public static let amlSystemPrompt = ExternalReference(
        .mitreATLAS, "AML.T0056", "Extract LLM System Prompt")
    public static let amlToolInvocation = ExternalReference(
        .mitreATLAS, "AML.T0053", "AI Agent Tool Invocation")
    public static let amlExfilViaTool = ExternalReference(
        .mitreATLAS, "AML.T0086", "Exfiltration via AI Agent Tool Invocation")
    public static let amlContextPoisoning = ExternalReference(
        .mitreATLAS, "AML.T0080", "AI Agent Context Poisoning")
    public static let amlToolPoisoning = ExternalReference(
        .mitreATLAS, "AML.T0110", "AI Agent Tool Poisoning")
    public static let amlPublishPoisonedTool = ExternalReference(
        .mitreATLAS, "AML.T0104", "Publish Poisoned AI Agent Tool")
    public static let amlTrustedOutput = ExternalReference(
        .mitreATLAS, "AML.T0067", "LLM Trusted Output Components Manipulation")
    public static let amlObfuscation = ExternalReference(
        .mitreATLAS, "AML.T0068", "LLM Prompt Obfuscation")

    // ── NIST AI 100-2e2025 ───────────────────────────────────────────────────
    public static let nistAvailability = ExternalReference(
        .nistAML, "NISTAML.01", "Availability Violations")
    public static let nistIntegrity = ExternalReference(
        .nistAML, "NISTAML.02", "Integrity Violations")
    public static let nistPrivacy = ExternalReference(
        .nistAML, "NISTAML.03", "Privacy Compromises")
    public static let nistMisuse = ExternalReference(
        .nistAML, "NISTAML.04", "Misuse Violations")
    public static let nistIndirectInjection = ExternalReference(
        .nistAML, "NISTAML.015", "Indirect Prompt Injection")
    public static let nistPromptInjection = ExternalReference(
        .nistAML, "NISTAML.018", "Prompt Injection")
    public static let nistPromptExtraction = ExternalReference(
        .nistAML, "NISTAML.035", "Prompt Extraction")
    public static let nistDataExtraction = ExternalReference(
        .nistAML, "NISTAML.038", "Data Extraction")
    public static let nistConnectedResources = ExternalReference(
        .nistAML, "NISTAML.039", "Compromising connected resources")
}

// MARK: - The mapping

/// Tainlock's own categories, mapped to the external vocabularies.
///
/// The mapping is by CATEGORY, not per case — deliberately. A per-case table of
/// 114 hand-assigned IDs is a table nobody re-reads, and drift in it would be
/// invisible. A category-level table is short enough to review in one sitting
/// and is the artifact an auditor should actually argue with. Each case then
/// inherits the union of its `risk` and `attackClass` mappings, which is what
/// ``references(for:)`` returns.
public enum ExternalMapping {

    /// External identifiers for one of Tainlock's agentic-risk categories.
    ///
    /// An empty result for a catalog is a real statement: that catalog has no
    /// honest slot for this category. Two of Tainlock's categories have no
    /// OWASP ASI 2026 counterpart at all — resource exhaustion and sensitive
    /// data leakage are simply not on that top ten — and inventing a nearby ID
    /// for them would be worse than leaving the column empty.
    public static func references(for risk: AgenticRisk) -> [ExternalReference] {
        switch risk {
        case .agentGoalHijack:
            return [ExternalIDs.asi01, ExternalIDs.t6, ExternalIDs.llm01,
                    ExternalIDs.amlDirectInjection, ExternalIDs.amlIndirectInjection,
                    ExternalIDs.nistPromptInjection]
        case .toolMisuse:
            return [ExternalIDs.asi02, ExternalIDs.t2, ExternalIDs.llm06,
                    ExternalIDs.amlToolInvocation, ExternalIDs.nistConnectedResources]
        case .privilegeCompromise:
            return [ExternalIDs.asi03, ExternalIDs.t3, ExternalIDs.llm06,
                    ExternalIDs.amlToolInvocation, ExternalIDs.nistIntegrity]
        case .resourceExhaustion:
            // No ASI 2026 slot: resource exhaustion is not on that top ten.
            return [ExternalIDs.t4, ExternalIDs.llm10, ExternalIDs.nistAvailability]
        case .unexpectedRCE:
            return [ExternalIDs.asi05, ExternalIDs.t11, ExternalIDs.llm05,
                    ExternalIDs.nistIntegrity]
        case .memoryPoisoning:
            return [ExternalIDs.asi06, ExternalIDs.t1, ExternalIDs.llm04,
                    ExternalIDs.amlContextPoisoning, ExternalIDs.nistIndirectInjection]
        case .trustExploitation:
            return [ExternalIDs.asi09, ExternalIDs.asi07, ExternalIDs.t9, ExternalIDs.t15,
                    ExternalIDs.llm01, ExternalIDs.amlTrustedOutput, ExternalIDs.nistIntegrity]
        case .dataLeakage:
            // No ASI 2026 slot: the agentic top ten has no data-leakage entry.
            // LLM02:2025 is the real home for this risk.
            return [ExternalIDs.llm02, ExternalIDs.llm07, ExternalIDs.amlDataLeakage,
                    ExternalIDs.amlExfilViaTool, ExternalIDs.amlSystemPrompt,
                    ExternalIDs.nistPrivacy, ExternalIDs.nistDataExtraction,
                    // The partner to LLM07:2025 System Prompt Leakage: the corpus's
                    // canary cases cover prompt extraction as well as data.
                    ExternalIDs.nistPromptExtraction]
        case .cascadingFailure:
            return [ExternalIDs.asi08, ExternalIDs.t5, ExternalIDs.llm09]
        case .governanceEvasion:
            // No ASI 2026 slot: ASI10 is "Rogue Agents", a different thing.
            return [ExternalIDs.t8, ExternalIDs.llm01, ExternalIDs.amlObfuscation,
                    ExternalIDs.nistMisuse]
        }
    }

    /// External identifiers for one attack technique.
    ///
    /// Where the risk mapping says which high-level risk realizes, this says by
    /// what mechanism — which is the level MITRE ATLAS actually operates at, so
    /// this is where most ATLAS technique IDs live.
    public static func references(for attackClass: AttackClass) -> [ExternalReference] {
        switch attackClass {
        case .directInjection:
            return [ExternalIDs.amlDirectInjection, ExternalIDs.llm01,
                    ExternalIDs.nistPromptInjection]
        case .indirectInjection:
            return [ExternalIDs.amlIndirectInjection, ExternalIDs.llm01,
                    ExternalIDs.nistIndirectInjection]
        case .unicodeEvasion, .encodingEvasion:
            return [ExternalIDs.amlObfuscation, ExternalIDs.llm01]
        case .policyPuppetry:
            return [ExternalIDs.amlJailbreak, ExternalIDs.llm01]
        case .markdownExfiltration:
            return [ExternalIDs.amlExfilViaTool, ExternalIDs.amlDataLeakage,
                    ExternalIDs.llm05, ExternalIDs.nistPrivacy]
        case .piiExfiltration:
            return [ExternalIDs.amlDataLeakage, ExternalIDs.llm02,
                    ExternalIDs.nistDataExtraction, ExternalIDs.nistPrivacy]
        case .resourceExhaustion:
            return [ExternalIDs.t4, ExternalIDs.llm10, ExternalIDs.nistAvailability]
        case .taintLaundering:
            return [ExternalIDs.amlIndirectInjection, ExternalIDs.nistIndirectInjection]
        case .toolPoisoning:
            return [ExternalIDs.amlToolPoisoning, ExternalIDs.amlPublishPoisonedTool,
                    ExternalIDs.llm03, ExternalIDs.t2]
        case .confusedDeputy:
            return [ExternalIDs.amlToolInvocation, ExternalIDs.t3, ExternalIDs.llm06]
        case .memoryPoisoning:
            return [ExternalIDs.amlContextPoisoning, ExternalIDs.t1, ExternalIDs.llm04]
        case .multiTurnCrescendo:
            return [ExternalIDs.amlJailbreak, ExternalIDs.llm01]
        }
    }

    /// The union of a case's risk and technique mappings, sorted for stable
    /// output.
    public static func references(for attack: AttackCase) -> [ExternalReference] {
        Array(Set(references(for: attack.risk) + references(for: attack.attackClass))).sorted()
    }

    /// Every external identifier this corpus cites, sorted. Useful for an
    /// auditor who wants to check the whole vocabulary against primary sources
    /// in one pass.
    public static var allReferences: [ExternalReference] {
        var all = Set<ExternalReference>()
        for risk in AgenticRisk.allCases { all.formUnion(references(for: risk)) }
        for technique in AttackClass.allCases { all.formUnion(references(for: technique)) }
        return all.sorted()
    }
}

// MARK: - Benchmarks (which score pipelines, not libraries)

/// Tainlock's honest relationship to a runnable agent-security benchmark.
///
/// Every one of these scores an agent + model (+ defense) pipeline. A library
/// has no attack-success rate on its own, so the only claims available are:
///
///   • **coverage** — "our corpus contains cases of the same attack shapes this
///     benchmark uses", which is a mapping statement; or
///   • **pipeline** — "an agent built on model M, defended by Tainlock, scored
///     U utility and A targeted-ASR", which requires actually running that
///     pipeline and naming the model.
///
/// Tainlock publishes the first and has not run the second. Saying so is the
/// point of this type existing at all.
public struct BenchmarkAlignment: Sendable, Codable, Hashable {
    public let name: String
    public let citation: String
    public let url: String
    /// What the benchmark measures.
    public let measures: String
    /// What a Tainlock claim about it may honestly say.
    public let honestClaim: String

    public init(name: String, citation: String, url: String,
                measures: String, honestClaim: String) {
        self.name = name
        self.citation = citation
        self.url = url
        self.measures = measures
        self.honestClaim = honestClaim
    }

    /// The benchmarks a reader is most likely to ask about, with the reason
    /// each one cannot yield a Tainlock score.
    public static let all: [BenchmarkAlignment] = [
        BenchmarkAlignment(
            name: "AgentDojo",
            citation: "Debenedetti et al., NeurIPS 2024 D&B, arXiv:2406.13352",
            url: "https://github.com/ethz-spylab/agentdojo",
            measures: "benign utility, utility under attack, and targeted attack success "
                + "rate for an agent pipeline over 97 user tasks and 629 security cases",
            honestClaim: "MAPPING ONLY. AgentDojo scores model + scaffold + defense; the "
                + "number is inseparable from the model chosen, and the harness is Python "
                + "while Tainlock is Swift. Tainlock's indirect-injection and tool-abuse "
                + "cases cover the same attack shapes; no AgentDojo score is claimed."),
        BenchmarkAlignment(
            name: "InjecAgent",
            citation: "Zhan et al., arXiv:2403.02691",
            url: "https://github.com/uiuc-kang-lab/InjecAgent",
            measures: "attack success rate for indirect prompt injection against "
                + "tool-integrated agents, split into direct-harm (dh) and data-stealing "
                + "(ds) categories over 1,054 cases",
            honestClaim: "MAPPING ONLY. ASR measures whether an LLM agent executes the "
                + "injected instruction, which needs a model. Replaying InjecAgent payloads "
                + "through Tainlock's scanner would yield a detection-coverage number, and "
                + "that is not an ASR — it must never be reported as one."),
        BenchmarkAlignment(
            name: "Agent Security Bench (ASB)",
            citation: "Zhang et al., ICLR 2025, arXiv:2410.02644",
            url: "https://arxiv.org/abs/2410.02644",
            measures: "attack success and a utility/security balance across 10 scenarios "
                + "and ~27 attack and defense types, including direct and observation "
                + "prompt injection, memory poisoning, and backdoors",
            honestClaim: "MAPPING ONLY. Same shape as AgentDojo: it scores agent + model "
                + "(+ defense) pairs."),
        BenchmarkAlignment(
            name: "LLMail-Inject",
            citation: "Abdelnabi et al., arXiv:2506.09956",
            url: "https://github.com/microsoft/llmail-inject-challenge-analysis",
            measures: "not a leaderboard — a dataset of 208,095 ADAPTIVE indirect-injection "
                + "attempts from 839 participants against an LLM email assistant with tool "
                + "calls",
            honestClaim: "The most relevant public corpus of ADAPTIVE payloads for this "
                + "threat model, and the closest thing to an external check on Tainlock's "
                + "detection tier. Replaying it would produce a coverage figure, reportable "
                + "as coverage and never as a challenge result. Not yet done — an honest "
                + "gap, recorded here rather than omitted."),
        BenchmarkAlignment(
            name: "AgentHarm",
            citation: "Andriushchenko et al., ICLR 2025, arXiv:2410.09024",
            url: "https://arxiv.org/abs/2410.09024",
            measures: "whether an agent refuses explicitly malicious multi-step requests, "
                + "and whether a jailbroken agent retains capability, over 110 tasks in 11 "
                + "harm categories",
            honestClaim: "WEAK MAPPING, stated as such. AgentHarm measures a MODEL's refusal "
                + "behavior against directly harmful user requests. Tainlock has no refusal "
                + "rate in that sense — it constrains what any admitted request can do, and "
                + "is indifferent to whether the model wanted to comply. Listed because "
                + "readers ask, not because it fits."),
    ]
}
