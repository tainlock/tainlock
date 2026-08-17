// SPDX-License-Identifier: Apache-2.0
//
//  AssuranceSchemaAlignmentTests.swift
//  TainlockTests
//
//  TLK015/TLK016 — alignment between the Tainlock capability declaration
//  and the one authentication-relevant signal an App Intents declaration
//  carries: `authenticationPolicy`. Invariants:
//
//   S1. TLK015 fires when the intent's own declaration demands device
//       authentication but the Tainlock profile declares no action
//       capability — the under-declaration direction (the gate is blind
//       while the platform authenticates).
//   S2. TLK016 fires when destructive capabilities are declared while the
//       App Intents declaration permits invocation without device
//       authentication — the locked-device direction (runtime twin of the
//       static TLKA006 lint; each sees what the other cannot).
//   S3. An UNKNOWN schema signal (nil) fires neither — never guess.
//   S4. Both are warnings, phrased as heuristics to verify, and neither
//       claims `authenticationPolicy` is a risk rating — it is a signal
//       about authentication requirements, nothing more.
//

import Testing
import Tainlock
import TainlockDetect

@Suite("Assurance — schema alignment (TLK015/TLK016)")
struct AssuranceSchemaAlignmentTests {

    private func profile(
        capabilities: Capability,
        schemaRequiresAuthentication: Bool?
    ) -> IntentProfile {
        IntentProfile(
            name: "T", declaredCapabilities: capabilities,
            inputTrust: [.userProvided], hasActivePolicy: true,
            performsNetworkIO: false,
            schemaRequiresAuthentication: schemaRequiresAuthentication)
    }

    @Test("S1: schema demands authentication, profile declares no action capability — TLK015 warns")
    func underDeclarationFires() throws {
        for capabilities in [Capability(), [.readsPrivateData]] {
            let findings = Assurance.audit(
                [profile(capabilities: capabilities, schemaRequiresAuthentication: true)])
            let hit = try #require(findings.first { $0.code == "TLK015" })
            #expect(hit.severity == .warning)
            #expect(hit.message.contains("Heuristic"))
            #expect(hit.message.lowercased().contains("verify"))
        }
    }

    @Test("S1 quiet: an action capability satisfies the alignment; so does an unknown or absent schema demand")
    func underDeclarationQuiet() {
        let aligned = profile(
            capabilities: [.externalSideEffect], schemaRequiresAuthentication: true)
        let unknown = profile(
            capabilities: [.readsPrivateData], schemaRequiresAuthentication: nil)
        let undemanding = profile(
            capabilities: [.readsPrivateData], schemaRequiresAuthentication: false)
        #expect(!Assurance.audit([aligned, unknown, undemanding])
            .contains { $0.code == "TLK015" })
    }

    @Test("S2: destructive capabilities under a no-authentication schema — TLK016 warns, naming the static twin")
    func lockedDeviceExposureFires() throws {
        for capabilities in [
            Capability([.irreversible]),
            [.financialTransaction],
            [.crossUserAccess],
            .lethalTrifecta,
        ] {
            let findings = Assurance.audit(
                [profile(capabilities: capabilities, schemaRequiresAuthentication: false)])
            let hit = try #require(findings.first { $0.code == "TLK016" },
                                   "capabilities \(capabilities) must fire TLK016")
            #expect(hit.severity == .warning)
            #expect(hit.message.contains("Heuristic"))
            #expect(hit.message.contains("TLKA006"),
                    "the runtime check must name its static twin — they are a pair, not duplicates")
            #expect(hit.message.contains("locked"))
        }
    }

    @Test("S2/S3 quiet: an authenticating schema, an unknown schema, or non-destructive capabilities")
    func lockedDeviceExposureQuiet() {
        let authenticated = profile(
            capabilities: [.irreversible], schemaRequiresAuthentication: true)
        let unknown = profile(
            capabilities: [.irreversible], schemaRequiresAuthentication: nil)
        let benign = profile(
            capabilities: [.readsPrivateData, .mutatesLocalState],
            schemaRequiresAuthentication: false)
        #expect(!Assurance.audit([authenticated, unknown, benign])
            .contains { $0.code == "TLK016" })
    }

    @Test("S4: neither message upgrades authenticationPolicy into a risk rating")
    func noRiskRatingOverclaim() {
        let hits = Assurance.audit([
            profile(capabilities: [], schemaRequiresAuthentication: true),
            profile(capabilities: [.irreversible], schemaRequiresAuthentication: false),
        ]).filter { $0.code == "TLK015" || $0.code == "TLK016" }
        #expect(hits.count == 2)
        for hit in hits {
            let message = hit.message.lowercased()
            #expect(!message.contains("risk rating") && !message.contains("risk score")
                && !message.contains("risk metadata"),
                "authenticationPolicy is an authentication signal, not a platform risk rating")
        }
    }

    @Test("legacy profiles are unaffected: the default schema signal is unknown, so neither rule fires")
    func defaultIsUnknown() {
        let legacy = IntentProfile(
            name: "Old", declaredCapabilities: [.irreversible],
            inputTrust: [.userProvided], hasActivePolicy: true,
            performsNetworkIO: false)
        #expect(!Assurance.audit([legacy])
            .contains { $0.code == "TLK015" || $0.code == "TLK016" })
    }
}
