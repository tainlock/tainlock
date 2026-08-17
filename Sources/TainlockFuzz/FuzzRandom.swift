// SPDX-License-Identifier: Apache-2.0
//
//  FuzzRandom.swift
//  TainlockFuzz — internal fuzzing tooling (NOT a package product)
//
//  The seeded core of the harness. Everything a run generates comes from this
//  one generator, so a printed seed is a complete description of the input
//  sequence a run produced.
//

import Foundation

/// A deterministic, seedable pseudo-random generator (SplitMix64).
///
/// **Guarantees:** the same seed yields the same sequence of draws within one
/// build of this executable, so the seed printed at start-up (and on every
/// failure) reproduces the run locally. Every helper here draws only through
/// ``next()``, so the consumption pattern is fixed by this file, not by the
/// standard library.
///
/// **Does not guarantee:** cross-toolchain or cross-version reproducibility of
/// the *derived* inputs — a change to a generator in this target changes what a
/// given seed produces. That is exactly why every failure ALSO writes the
/// failing input BYTES to `fuzz-artifacts/`: `replay` reproduces from the
/// bytes, never from the seed. It is also not a cryptographic generator and
/// must never be used for anything but test-input selection.
struct FuzzRandom: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) {
        self.state = seed
    }

    mutating func next() -> UInt64 {
        state = state &+ 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }

    /// A value in `0..<upperBound` (0 when `upperBound <= 0`). Modulo bias is
    /// irrelevant for input selection and is accepted for determinism.
    mutating func below(_ upperBound: Int) -> Int {
        guard upperBound > 0 else { return 0 }
        return Int(next() % UInt64(upperBound))
    }

    /// A value in the closed range `low...high` (clamped when inverted).
    mutating func int(_ low: Int, _ high: Int) -> Int {
        guard high > low else { return low }
        return low + below(high - low + 1)
    }

    /// True with probability `probability` (quantized to 1/1024).
    mutating func chance(_ probability: Double) -> Bool {
        let scaled = Int((probability * 1024).rounded())
        return below(1024) < scaled
    }

    /// A uniformly chosen element, or `nil` for an empty collection. Callers
    /// pass constant, non-empty pools and supply a fallback with `??`, so the
    /// nil arm is unreachable in practice — and no force-unwrap appears.
    mutating func element<T>(_ xs: [T]) -> T? {
        guard !xs.isEmpty else { return nil }
        return xs[below(xs.count)]
    }

    /// The index of a weighted choice. Returns 0 for an empty/zero table.
    mutating func weighted(_ weights: [Int]) -> Int {
        let total = weights.reduce(0) { $0 + max(0, $1) }
        guard total > 0 else { return 0 }
        var roll = below(total)
        for (index, weight) in weights.enumerated() {
            roll -= max(0, weight)
            if roll < 0 { return index }
        }
        return weights.count - 1
    }

    /// A size drawn from a heavily small-biased distribution, capped at
    /// `maxBytes`. Pathological sizes stay in the mix (they are where an O(n²)
    /// regression shows up) but stay rare, so one run still covers many shapes.
    mutating func size(maxBytes: Int) -> Int {
        let cap = max(1, maxBytes)
        switch weighted([12, 40, 28, 14, 6]) {
        case 0: return below(2)                      // empty / 1 byte
        case 1: return int(1, min(cap, 256))
        case 2: return int(1, min(cap, 4 << 10))
        case 3: return int(1, min(cap, 64 << 10))
        default: return int(1, cap)                  // up to the full cap
        }
    }

    /// 32 deterministic bytes, for key material derived from a case's own seed.
    mutating func bytes(_ count: Int) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(max(0, count))
        var word: UInt64 = 0
        for i in 0..<max(0, count) {
            if i % 8 == 0 { word = next() }
            out.append(UInt8(truncatingIfNeeded: word >> UInt64((i % 8) * 8)))
        }
        return out
    }
}
