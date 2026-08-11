// SPDX-License-Identifier: Apache-2.0
//
//  Guarded.swift
//  SentinelMacros
//
//  The @Guarded attached macro: makes the SAFE path the EASY path by
//  generating the Sentinel.guardAction wrapper a developer would otherwise
//  write by hand, and by warning at COMPILE TIME when a function body shows
//  side-effect signals its declared capabilities do not cover — the
//  compile-time cousin of Assurance SENT001, aimed at the biggest human-error
//  risk in the whole system: mis-declared capabilities and trust.
//
//  This module is OPTIONAL and additive. Nothing in Sentinel depends on it;
//  every guarantee the gate makes holds identically for hand-written
//  guardAction calls. The macro's swift-syntax dependency is compile-time
//  only (it links into the compiler plugin, never into your app).
//

import Sentinel

/// Generates a gate-wrapped sibling of the function it is attached to.
///
/// What the macro is for, in order:
/// 1. **Boilerplate**: the `guardAction` wrapper (intent, derived taint,
///    masked summary) is generated instead of hand-written — every line of
///    that wrapper is a line nobody can mistype.
/// 2. **Forcing the declaration**: `capabilities:` has no default and is
///    never inferred — you must state, at the declaration site, what the
///    action can do. The macro will not guess, complete, or "detect" the set;
///    a macro sees only syntax and cannot know what your code actually does.
/// 3. A distant third: a **best-effort lint** (SENTM001–003) over literal,
///    inline patterns that HINTS when the body visibly contradicts the
///    declaration. Its absence of output means nothing — see honest limits.
///
/// ## Naming
/// A leading underscore is dropped: `_send` generates `send` (so an App
/// Intent can declare `_perform` and receive the required `perform`). Any
/// other name gains a prefix: `send` generates `guardedSend`. Give the raw
/// function the tightest access you can (typically `private`) so callers
/// reach for the guarded name. The wrapper copies the raw function's
/// modifiers EXCEPT `private`/`fileprivate` (a wrapper nobody can call would
/// defeat its purpose — it gets the default, internal, access instead; a
/// `public`/`package` declaration copies through).
///
/// ## What the wrapper does
/// The generated function has the same signature (made `async throws`) and
/// routes the call through `Sentinel.guardAction`:
/// - `intent:` — the `intent:` argument if given (a plain string literal),
///   else `"EnclosingType.wrapperName"` (nested types spell the full path:
///   `"Outer.Inner.wrapperName"`);
/// - `capabilities:` — your declaration, spliced VERBATIM (see below);
/// - `inputs:`/`provenance:`/`canonicalization:` — derived from every
///   parameter typed exactly `Tainted<...>` (its `.trust`, `.provenance`,
///   and `.canonicalizationSignals`). An explicit `inputs:` argument is
///   APPENDED to the derived list — the gate takes the worst level, so
///   appending can only hold or raise strictness, never lower it;
/// - `summary:` — the `summary:` argument if given, else an auto-generated
///   sheet in which Tainted values are MASKED (only the trust level shows),
///   so untrusted text can never ride into the confirmation UI through the
///   macro, and closure parameters render as a fixed `(function)`
///   placeholder. Pass `summary:` when the user should see resolved values.
///
/// The wrapper resolves `sentinel` in the enclosing scope — provide a
/// `Sentinel` instance as an instance property, a static property, or a
/// global with that name (a `static`/global function needs a static or
/// global gate).
///
/// ## Fail-closed defaults
/// With no `Tainted` parameters and no `inputs:` argument the wrapper passes
/// `inputs: []`, which the gate treats as `.untrusted` (it cannot tell "no
/// gated values" from "forgot to pass them") — and the macro warns
/// (SENTM004). If the action genuinely consumes no gated values, state it
/// deliberately with `inputs: [.trusted]`, exactly as you would by hand.
///
/// ## The best-effort consistency lint (SENTM001–003)
/// The parameter types, return type, and body are scanned for well-known
/// side-effect identifiers (`URLSession`, `NWConnection`, mail/message
/// composers, file writes, StoreKit purchases, …) — in expression position,
/// in type position (`let s: URLSession`, `as? NWConnection`, `-> URLSession`),
/// and in injected-dependency parameters. A signal whose capability is missing from a statically-readable
/// declaration produces a WARNING phrased as a hint to verify — never a claim
/// that the declaration is wrong, and never, in any output, a claim that a
/// declaration is verified or complete — with a fix-it. The macro never edits
/// the declaration itself: the fix-it must be accepted by you, in your source,
/// visible in your diff — suggestions are stricter-only, and a capability
/// you declared is never questioned or removed (extra declarations only make
/// the gate stricter).
///
/// ## Honest limits — read before relying on this
/// - The lint is a STATIC HEURISTIC over a fixed identifier table, applied to
///   the annotated declaration's own syntax ONLY. A macro cannot resolve
///   types, follow a call into another function, or see through indirection —
///   the very same `URLSession` call that warns inline is INVISIBLE one
///   helper away (a helper method, a repository, a service object), which is
///   where real-world I/O almost always lives. The ABSENCE of a warning
///   therefore means NOTHING about safety: silence is not a pass, and a quiet
///   build is not a verified capability set. The lint reduces obvious
///   inline mis-declaration; runtime `Assurance` (SENT001–SENT010) remains
///   the real backstop, and the gate itself remains the boundary. (This blind
///   spot is pinned by a dedicated test so it stays visible.)
/// - The macro is NOT a security authority. The original function stays
///   exactly as callable as you declared it — hiding it is your job (make it
///   `private`, keep the underscore convention greppable in review).
/// - Attributes on the original are copied to the wrapper only from a
///   safelist (`@available`, `@MainActor`, `@discardableResult`, including
///   the qualified `_Concurrency.MainActor`/`Swift.MainActor` spellings);
///   others — including other attached macros — are deliberately dropped
///   rather than re-triggered. A custom global-actor attribute is dropped
///   too (syntax cannot tell a global actor from a macro): the wrapper then
///   fails to compile against the isolated raw function — a loud error, not
///   a silent isolation change; call the gate by hand there.
/// - Functions the macro cannot wrap faithfully (mutating/consuming/
///   borrowing methods; inout, variadic, parameter-pack, property-wrapped/
///   attributed, or unnamed parameters — a property wrapper copied verbatim
///   would apply TWICE; optional/nested/qualified `Tainted` parameter
///   types; names whose derived
///   wrapper would be a reserved word, like `_for`; signature names that
///   shadow what the wrapper must resolve — a parameter or generic parameter
///   named `sentinel` or `Swift` or like the raw function, a generic
///   parameter named `Tainted` — which could silently rebind the gate, the
///   trust derivation, or the forwarded call itself) are refused with an
///   error instead of being miscompiled — call `Sentinel.guardAction` by
///   hand there.
/// - Trust derivation is SYNTACTIC: only parameters spelled exactly
///   `Tainted<...>`, unqualified, derive. A typealias of `Tainted` is
///   invisible to the macro — such a parameter is treated as plain, its
///   trust is NOT derived (with nothing else derivable the wrapper still
///   fails closed to `inputs: []`), and the auto-summary renders it through
///   its description, which `Tainted` masks. Spell `Tainted` out on guarded
///   signatures. The same blindness applies to a typealias of a function
///   type: the parameter misses the `(function)` summary placeholder and the
///   generated `String(describing:)` then fails to compile for non-escaping
///   closures — a loud error, not a silent hole; spell the function type out
///   or pass `summary:`. The inverse blindness exists too: derivation
///   matches the NAME `Tainted`, not the resolved type — a different type
///   also named `Tainted`, shadowing Sentinel's at file scope, would
///   classify as derivable and report whatever `.trust` it likes. The macro
///   refuses every QUALIFIED spelling (`AnyBase.Tainted` — Sentinel's own
///   Tainted is only ever reachable unqualified, because the `Sentinel` type
///   shadows the module name, so a qualified spelling that compiles is
///   someone else's type), but name resolution belongs to the compiler, not
///   the macro: do not shadow `Tainted` in files that use @Guarded.
/// - METHODS ONLY (instance or static, in a type or extension): Swift
///   forbids peer macros from introducing arbitrary names at global scope,
///   so a top-level `@Guarded` function fails to compile with that compiler
///   error. Wrap top-level actions by hand.
/// - The wrapper inherits `guardAction`'s `Output: Sendable` requirement: a
///   function whose return type is not `Sendable` will not compile guarded —
///   same as the hand-written call.
/// - `floor:`, `binding:`, `budget:`, and `egress:` are not expressible
///   through the macro; actions that need them (which is every action with a
///   mutable outbound payload) should call the gate by hand.
@attached(peer, names: arbitrary)
public macro Guarded(
    intent: String? = nil,
    capabilities: Capability,
    inputs: [TrustLevel] = [],
    summary: String? = nil
) = #externalMacro(module: "SentinelMacrosPlugin", type: "GuardedMacro")
