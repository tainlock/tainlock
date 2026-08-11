// SPDX-License-Identifier: Apache-2.0
//
//  TestSupport.swift
//  SentinelTests
//
//  Shared fixtures. One definition of the canonical AuditEntry shape so the
//  audit-log and signer suites can't drift apart when AuditEntry changes.
//

import Foundation
@testable import Sentinel

/// The canonical denied-intent fixture used across the audit-log suites.
func sampleAuditEntry(_ name: String) -> AuditEntry {
    AuditEntry(timestamp: Date(timeIntervalSince1970: 1000), intentName: name, capabilities: 0,
               incomingTrust: .untrusted, disposition: "deny",
               injectionSignals: [], provenance: [], outcome: .denied)
}
