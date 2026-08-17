// SPDX-License-Identifier: Apache-2.0
//
//  TainlockVersion.swift
//  Tainlock
//
//  The programmatic version surface. Two numbers move independently and mean
//  different things, so both are exposed:
//
//   • `library` — the package's semantic version. Governs SOURCE compatibility
//     of the public API (see API_STABILITY.md): a stable symbol's signature
//     changes only across a MAJOR bump.
//   • `policyFormat` — the on-the-wire `PolicyDocument` format version. Governs
//     compatibility of SERIALIZED policies (see SPEC.md): a document stamped at
//     this version loads without migration; older ones migrate if a migrator
//     ships; newer ones are refused (`PolicyFormatError.tooNew`).
//
//  The two are decoupled on purpose: many library releases can share one policy
//  format, and a policy format could in principle outlive a major library bump.
//  A host that persists policies or evidence should record `policyFormat`
//  alongside them so a later load knows what it is reading.
//

/// Tainlock's version constants. See API_STABILITY.md (source/API stability) and
/// SPEC.md (the wire-format versioning contract).
public enum TainlockVersion {
    /// The package's semantic version (`MAJOR.MINOR.PATCH`). Source-stability of
    /// the public API is governed by the MAJOR component per API_STABILITY.md.
    public static let library = "0.2.0"

    /// The current `PolicyDocument` wire-format version this build reads and
    /// writes. Equal to ``PolicyDocument/currentFormatVersion``; surfaced here so
    /// callers can stamp/verify persisted policies without importing the type.
    public static let policyFormat = PolicyDocument.currentFormatVersion
}
