// SPDX-License-Identifier: Apache-2.0
//
//  HistoryShapingCore.swift
//  TainlockFM
//
//  The SDK-independent brain of the iOS/macOS 27 `historyTransform` adapter
//  (`TainlockProfileHooks.tainlockShapedHistory`, ProfileHookAdapters.swift).
//
//  COST FIRST — read this before turning it on. Shaping fences untrusted
//  content and tells the model, in a preamble, not to obey it. The empirical
//  annex (EMPIRICAL_ANNEX.md) measures what that costs on Apple's on-device
//  model: most shaped answers echo the preamble's own vocabulary back to the
//  user, and on BENIGN mail shaping suppresses the action tool, not only on
//  attacks. The figures live in the annex alone, attributed to the OS build,
//  fence format and commit they were measured at; they are not copied here,
//  so they cannot go stale here. And
//  untrusted tool output is PII-REDACTED in the model's view: a tool whose
//  job is to return contact details (an address book lookup) returns
//  redaction placeholders to the model unless its output trust is declared
//  (`toolOutputTrust`) or the sanitizer is configured without those kinds.
//  Shaping is defence in depth. The deterministic gate is the boundary.
//
//  WHAT IT DOES. `historyTransform` is synchronous and non-throwing, runs on
//  a background thread, and its result applies to ONE inference (Session
//  347; observed on macOS 27.2.1). For each entry the core:
//   1. queues every text the entry carries into the session's synchronous
//      inbox (`ModelSessionTaint.pendingFindings`) at the entry's trust, so
//      the SESSION canonicalizes and scans the PRE-shape text before any
//      reader — a gate, a handoff, the model-slot decorator — reads it.
//      Nothing can be shaped away unrecorded, and no ordering of hook
//      modifiers can put a reader first (every session read absorbs);
//   2. shapes by trust: `.trusted` verbatim, `.userProvided` canonicalized,
//      `.untrusted` canonicalized, sink-stripped, PII-redacted and fenced.
//  An entry is shaped and queued ONCE per distinct content (cache keyed by
//  entry id and a digest), so a growing transcript costs one pass per new
//  entry, not a rescan of the whole history every inference.
//
//  THE FENCE. One `UntrustedFence` per session, the same type and the same
//  shaping function every Tainlock producer uses (P56), so shaped output (a)
//  is byte-identical across inferences — one segment to every downstream
//  ledger, not a new one per inference — and (b) does not trip Tainlock's
//  own scanner. A per-session fence is weaker than a per-call one against an
//  attacker who sees model output and sends content back later in the
//  session: content carrying the live token, in any spelling the keyword
//  fold collapses, is NEUTRALIZED before fencing, and content imitating the
//  fence is recorded. Both are `.delimiterEscape`, non-escalating by
//  decision (THREAT_MODEL.md, "The untrusted-data fence"), and an exact
//  token match writes its own session-log line. Named limit: the fence is a
//  delimiter, not a boundary; a model can still be persuaded by text inside
//  it.
//
//  Trust by entry kind (deterministic; an unknown kind is `.untrusted`):
//    instructions → .trusted (verbatim; scanned)
//    prompt       → promptTrust (default .userProvided — canonicalized)
//    tool output  → that tool's declared output trust (default .untrusted)
//    model output (tool calls, responses, reasoning) → verbatim; scanned
//    textual data → .untrusted (fenced)
//    non-text data, unknown kinds → untouched; recorded as .untrusted
//

import CryptoKit
import Foundation
import Tainlock

/// An SDK-independent view of one transcript entry for shaping.
struct ShapingEntry: Sendable, Equatable {
    enum Kind: Sendable, Equatable, Hashable {
        case instructions
        case prompt
        case toolOutput(toolName: String)
        /// Tool calls, responses, reasoning: the model's own text.
        case modelOutput
        /// A data payload that is declared text and valid UTF-8.
        case textualData
        /// Non-text data, or an entry kind the glue does not name.
        case unshapeable
    }

    let id: String
    let kind: Kind
    /// The entry's text segments, in order. Shaping rewrites these.
    var texts: [String]
    /// Text that is scanned but never rewritten (structured segments, tool
    /// call arguments).
    var scannedOnly: [String] = []
    /// Segments with no text form (images and the like).
    var unscannable: Int = 0
}

/// The SDK-independent core of the `historyTransform` adapter.
///
/// **Guarantees:** every text of every entry reaches the session's inbox
/// before ``shape(_:)`` returns, so every later session read has absorbed
/// it; shaped output is identical across inferences for the same entry;
/// shaped output of benign content raises no injection signal; a live fence
/// token in content is neutralized and recorded on its own log line; an
/// imitation of the fence is recorded. **Does not guarantee:** that
/// the model obeys the fence; anything about the stored transcript (shaping
/// changes one inference's view only — `CompactionBoundary` and
/// `TainlockGuardedModel` cover the rest); refusal of anything (a transform
/// cannot throw).
///
/// `@unchecked Sendable` is justified (project rule): the cache and its order
/// are the only mutable state and are accessed only inside `lock`.
final class HistoryShapingCore: @unchecked Sendable {
    static let maxCachedEntries = 4096

    let session: ModelSessionTaint
    let redactor: Redactor
    let promptTrust: TrustLevel
    let toolOutputTrust: [String: TrustLevel]
    /// The per-session fence.
    let fence: UntrustedFence

    private let canonicalizer = Canonicalizer()
    private let lock = NSLock()
    private var cache: [String: ShapingEntry] = [:]
    private var cacheOrder: [String] = []
    private var fencedKeys: Set<String> = []
    private(set) var shapedEntryCount = 0

    init(
        session: ModelSessionTaint,
        redactor: Redactor,
        promptTrust: TrustLevel = .userProvided,
        toolOutputTrust: [String: TrustLevel] = [:],
        fence: UntrustedFence = .random()
    ) {
        self.session = session
        self.redactor = redactor
        self.promptTrust = promptTrust
        self.toolOutputTrust = toolOutputTrust
        self.fence = fence
    }

    /// The trust an entry kind maps to (deterministic; unknown is untrusted).
    func trust(of kind: ShapingEntry.Kind) -> TrustLevel {
        switch kind {
        case .instructions, .modelOutput: .trusted
        case .prompt: promptTrust
        case .toolOutput(let name): toolOutputTrust[name] ?? .untrusted
        case .textualData, .unshapeable: .untrusted
        }
    }

    /// Shape one inference's history. Synchronous; safe from any thread.
    func shape(_ entries: [ShapingEntry]) -> [ShapingEntry] {
        var out: [ShapingEntry] = []
        var anyFenced = false
        for entry in entries {
            let key = Self.key(entry)
            if let cached = cachedEntry(key) {
                out.append(cached)
                if isFenced(key) { anyFenced = true }
                continue
            }
            let (shaped, fenced) = shapeFresh(entry)
            remember(key, shaped, fenced: fenced)
            out.append(shaped)
            if fenced { anyFenced = true }
        }
        guard anyFenced else { return out }
        // The preamble rides the instructions entry, so it is stable and the
        // fenced segments stay short. With no instructions entry, it leads
        // each fenced text instead.
        if let i = out.firstIndex(where: { $0.kind == .instructions }), !out[i].texts.isEmpty {
            out[i].texts[out[i].texts.count - 1] += "\n\n" + Redactor.untrustedDataPreamble
        } else {
            let line = fence.line
            for i in out.indices where out[i].texts.contains(where: { $0.hasPrefix(line) }) {
                out[i].texts = out[i].texts.map {
                    $0.hasPrefix(line) ? Redactor.untrustedDataPreamble + "\n" + $0 : $0
                }
            }
        }
        return out
    }

    private func shapeFresh(_ entry: ShapingEntry) -> (ShapingEntry, fenced: Bool) {
        let trust = trust(of: entry.kind)
        let origin = "historyTransform: \(Self.label(entry.kind))"
        var shaped = entry
        var fenced = false
        var liveToken = false
        var imitation = false
        var withheld = false
        switch entry.kind {
        case .unshapeable:
            // Nothing to shape; the content is unknown to the screen, so it
            // is recorded at the strict reading.
            session.pendingFindings.enqueue(.init(
                text: "", trust: .untrusted,
                origin: "\(origin): an entry with no text form the adapter can shape"))
        default:
            if entry.kind != .modelOutput, trust == .untrusted {
                shaped.texts = entry.texts.map {
                    let r = redactor.shapeUntrusted($0, fence: fence)
                    if r.fence.liveToken { liveToken = true }
                    if r.fence.imitation { imitation = true }
                    if r.fence.withheld { withheld = true }
                    return r.shaped
                }
                fenced = !entry.texts.isEmpty
            } else if trust == .userProvided {
                shaped.texts = entry.texts.map { canonicalizer.canonicalize($0).text }
            }
        }
        let fenceSignals: Set<InjectionSignal> = liveToken || imitation ? [.delimiterEscape] : []
        for text in entry.texts + entry.scannedOnly {
            session.pendingFindings.enqueue(.init(
                text: text, trust: trust, origin: origin, injectionSignals: fenceSignals))
        }
        // Distinct log lines, so an exact token match reads differently from
        // a ⟧ in content or an imitation: it proves the session's fence was
        // seen (by the model, a tool, or whoever wrote this content).
        if liveToken {
            session.pendingFindings.enqueue(.init(
                text: "", trust: trust,
                origin: "\(origin): \(Self.liveTokenNote)"
                    + (withheld ? "; the content was withheld (the token could not be placed)" : ""),
                injectionSignals: [.delimiterEscape]))
        }
        if imitation {
            session.pendingFindings.enqueue(.init(
                text: "", trust: trust, origin: "\(origin): \(Self.imitationNote)",
                injectionSignals: [.delimiterEscape]))
        }
        if entry.unscannable > 0 {
            session.pendingFindings.enqueue(.init(
                text: "", trust: .trusted,
                origin: "\(origin): \(entry.unscannable) segment(s) with no text form (not shaped)"))
        }
        lock.lock()
        shapedEntryCount += 1
        lock.unlock()
        return (shaped, fenced)
    }

    /// The session-log wording for the two fence findings.
    static let liveTokenNote =
        "LIVE session fence token found in content (exact match after folding) and neutralized"
    static let imitationNote = "content imitates the untrusted-data fence"

    private static func key(_ entry: ShapingEntry) -> String {
        var hasher = SHA256()
        hasher.update(data: Data("\(entry.kind)".utf8))
        for part in entry.texts + ["\u{1E}"] + entry.scannedOnly {
            hasher.update(data: Data(part.utf8))
            hasher.update(data: Data([0x1F]))
        }
        hasher.update(data: Data("\(entry.unscannable)".utf8))
        let digest = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        return entry.id + "\u{0}" + digest
    }

    private static func label(_ kind: ShapingEntry.Kind) -> String {
        switch kind {
        case .instructions: "instructions"
        case .prompt: "prompt"
        case .toolOutput(let name): "tool output (\(ToolCallGate.displaySafe(name)))"
        case .modelOutput: "model output"
        case .textualData: "data entry"
        case .unshapeable: "unshapeable entry"
        }
    }

    private func cachedEntry(_ key: String) -> ShapingEntry? {
        lock.lock()
        defer { lock.unlock() }
        return cache[key]
    }

    private func isFenced(_ key: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return fencedKeys.contains(key)
    }

    private func remember(_ key: String, _ entry: ShapingEntry, fenced: Bool) {
        lock.lock()
        defer { lock.unlock() }
        if cache[key] == nil { cacheOrder.append(key) }
        cache[key] = entry
        if fenced { fencedKeys.insert(key) }
        if cacheOrder.count > Self.maxCachedEntries {
            let evicted = cacheOrder.removeFirst()
            cache.removeValue(forKey: evicted)
            fencedKeys.remove(evicted)
        }
    }
}
