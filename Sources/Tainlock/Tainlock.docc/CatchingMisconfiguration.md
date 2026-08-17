# Catching misconfiguration before it ships

Run `swift package tainlock-audit` in CI to statically scan your sources for
the misuse patterns that blind the gate — before runtime, before review,
before your users.

## Overview

The gate trusts what you declare: the capabilities, the trust labels, the
budget. Wrong declarations make it confidently blind — which is why the
developer is part of Tainlock's threat model. Runtime `Assurance`
checks (TLK001–TLK012, in `TainlockDetect`) catch declared-profile
misconfiguration when code runs; the `tainlock-audit` command plugin moves
the statically-visible subset of that net to the earliest possible moment:
your build.

```console
$ swift package tainlock-audit --fail-on warning
```

The plugin scans every source-module target (or just the ones you name with
`--target`), parses each Swift file, and reports **hints** — places where a
known misuse shape appears in syntax:

- **TLKA001** — a `guardAction` body that appears to touch a side-effect
  API (URLSession, payment queues, file writes, …) its declared
  `capabilities:` do not cover. The static cousin of runtime TLK001, using
  the same identifier table as the `@Guarded` macro's lint.
- **TLKA002** — `declassify(…) { $0 }`: a declassification whose transform
  returns its input unchanged, laundering taint without neutralising
  anything (runtime cousin TLK004). The one rule precise enough to default
  to `error`.
- **TLKA003** — a guard site declaring the lethal trifecta with no
  `budget:` check attached (runtime cousin TLK006).
- **TLKA004** — a `Tainted` value's `unsafeValue` flowing into a
  persistence sink (`set`, `write`, `createFile`, …) without the
  `PersistedTaint` envelope (runtime cousin TLK009).
- **TLKA005** — an `AppIntent`'s `perform()` that uses side-effect APIs
  with no `guardAction` or `@Guarded` anywhere in its body.
- **TLKA100** — a file the audit could **not** scan (over the 4 MiB input
  bound, unreadable, or not valid UTF-8). Surfaced as a finding on purpose:
  an unscanned file must never look like a scanned-and-clean one.
- **TLKA101** — a file that parsed with syntax errors, so only what parsed
  was scanned. Same rationale: a partial scan must never read as a clean
  one. Code that compiles never trips this — it parses by definition.

## Wiring it into CI

Exit codes gate merges: `0` means no finding at or above the `--fail-on`
threshold (`error` by default; `warning` is stricter; `never` disables the
findings gate), `1` means findings, `2` means usage error — including a run in which
*no file was actually scanned* (every input refused as TLKA100): an audit
that learned nothing refuses to hand CI the same exit code as a clean one.

```yaml
- name: Tainlock misuse audit
  run: swift package tainlock-audit --fail-on warning
```

For GitHub code scanning, render SARIF 2.1.0 (`--format sarif`) and upload
it; `--format json` is the stable-shaped machine report. Both renderings are
byte-deterministic for a given source tree, so diffing two CI runs is
meaningful. The plugin declares no permissions — where SwiftPM sandboxes
plugins (macOS, unless `--disable-sandbox` is passed; hosts without plugin
sandboxing run plugins unconfined) the sandbox refuses any write outside the
plugin work directory, so there the audit cannot modify the package it
scans; elsewhere the same property rests on the tool opening sources
read-only.

## What silence does NOT mean

The audit is a static heuristic over syntax. It cannot resolve types, follow
calls, or see dynamic dispatch — the very same `URLSession` call is
invisible one helper away, which is where real-world I/O usually lives. A
capabilities expression it cannot statically read suppresses the capability
rules at that site rather than firing on a guess, because a wrong warning
teaches you to ignore right ones.

So: every finding is a hint to **verify**, never a verdict; an empty report
is **not** a safety proof; and no output of this tool ever says "verified
safe". Keep the runtime checks in place — they see the declared profiles the
static scan cannot — and treat the audit as the cheap, early net in front of
them, not a replacement.
