// SPDX-License-Identifier: Apache-2.0
//
//  AttackCaseTestSupport.swift
//  TainlockTests
//
//  Swift Testing ergonomics for the adversarial corpus. This conformance lives in
//  the test target rather than in `TainlockTestKit` on purpose: the kit stays free
//  of the Testing framework so its corpus/harness/mutations/scorecard can be
//  driven from any context (an executable, a fuzzer, XCTest), and only the code
//  that actually runs `@Test`s pays the Testing dependency. An external adopter
//  who wants the same readable parameterized-test output copies this one line.
//

import Testing
import TainlockTestKit

/// Render cases readably in Swift Testing's parameterized output instead of as
/// opaque indices.
extension AttackCase: CustomTestStringConvertible {
    public var testDescription: String {
        "\(id) [\(risk.rawValue) · \(attackClass.rawValue) · \(defenseStatus.rawValue)]"
    }
}
