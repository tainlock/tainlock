// SPDX-License-Identifier: Apache-2.0
//
//  AuditFileList.swift
//  SentinelAuditCore
//
//  Pure input-resolution helpers for the CLI, kept here (not in main.swift)
//  so they are unit-testable: both have already carried a gate-defusing bug
//  class — a CRLF-authored file list turned every entry unreadable, and an
//  unreadable file is only a warning — so they get pinned tests, not
//  main-only code.
//

import Foundation

/// Path bookkeeping for the audit CLI. Pure functions of their inputs —
/// nothing here touches the filesystem.
public enum AuditFileList {
    /// Parse a `--files-from` list: one path per line. Splitting is on
    /// `Character.isNewline` — NOT on `"\n"`, because Swift treats `"\r\n"`
    /// as ONE character, so a `"\n"` split leaves a Windows-authored (CRLF)
    /// multi-line list as a single bogus entry; either way the wrong paths
    /// become unreadable-file findings (severity warning) that quietly
    /// defuse a `--fail-on error` gate. Entries are additionally trimmed of
    /// surrounding whitespace; empty lines are dropped. Order and duplicates
    /// are preserved; the caller deduplicates across all input sources.
    public static func parse(_ contents: String) -> [String] {
        contents.split(omittingEmptySubsequences: true, whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    /// The finding key for a file: its path relative to the root when it
    /// lives under the root (with `/` separators, suitable for SARIF),
    /// otherwise the absolute path unchanged. Both paths must already be
    /// standardized by the caller. The absolute-path fallback is deliberate
    /// and documented where the determinism claim is made: a file outside
    /// `--root` has no meaningful relative spelling, and inventing one
    /// (`../../...`) would be worse for every SARIF consumer.
    public static func fileKey(forAbsolutePath absolutePath: String, rootPath: String) -> String {
        let prefix = rootPath.hasSuffix("/") ? rootPath : rootPath + "/"
        if absolutePath.hasPrefix(prefix) {
            return String(absolutePath.dropFirst(prefix.count))
        }
        return absolutePath
    }
}
