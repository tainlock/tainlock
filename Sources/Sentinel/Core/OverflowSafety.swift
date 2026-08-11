// SPDX-License-Identifier: Apache-2.0
//
//  OverflowSafety.swift
//  Sentinel
//
//  Overflow-checked counter arithmetic for the security path. Swift's default
//  `+`/`+=` TRAP on overflow — which is memory-safe but converts a counter at
//  its limit into a crash, and a crash in the gate is a denial-of-service an
//  attacker can aim at. The rule here is the same fail-closed rule as
//  everywhere else: a counter that cannot advance SATURATES at its bound and
//  the caller treats saturation as exhaustion (deny), never as a wrap back to
//  fresh headroom and never as a trap.
//
//  `package` visibility on purpose: shared with SentinelDetect's evidence
//  counters without widening the public API surface.
//

/// Saturating counter arithmetic. See the file header for why the security
/// path never uses trapping `+=` on a counter.
extension FixedWidthInteger {
    /// Add `amount` in place, clamping at `.max`/`.min` instead of trapping
    /// or wrapping. Returns `true` when the result was clamped — for a
    /// counter, "the counter is saturated and can no longer count"; callers
    /// on a security decision path must treat that as exhaustion (fail
    /// closed).
    ///
    /// **Guarantees:** never traps, never wraps; the stored value is always
    /// the mathematically-nearest representable result. **Does not
    /// guarantee:** anything about what the caller does with a `true` —
    /// enforcement belongs to the call site.
    @discardableResult
    package mutating func addSaturating(_ amount: Self) -> Bool {
        let (sum, overflowed) = addingReportingOverflow(amount)
        guard !overflowed else {
            self = amount > 0 ? .max : .min
            return true
        }
        self = sum
        return false
    }
}
