# CLAUDE.md — Tainlock

Instructions for AI coding agents working in this repository. The project's
design is in [ARCHITECTURE.md](ARCHITECTURE.md) and its contribution rules are
in [CONTRIBUTING.md](CONTRIBUTING.md). This file adds only what is specific to
an agent; every project rule is stated in one of those two files.

## Read first, in this order

1. [ARCHITECTURE.md](ARCHITECTURE.md): the four principles, the module map
   (what each file guarantees and what it does not), the nesting and
   concurrency semantics, and what CI does and does not compile.
2. [CONTRIBUTING.md](CONTRIBUTING.md): the build and test commands, the
   required checklist, and the same-commit rules.
3. Before changing a control: [REGISTER.md](REGISTER.md) and
   [ASSUMPTIONS.md](ASSUMPTIONS.md), then the control's rows in
   [THREAT_MODEL.md](THREAT_MODEL.md).

## How to act

- If a change would violate one of the four principles, stop and tell the
  maintainer rather than proceeding.
- If a claim and the code disagree, make the code safer or the claim humbler,
  and tell the maintainer which you did.
- Never state an SDK-shape claim without the SDK version it was verified
  under. Do not guess at an SDK API you cannot compile; say so instead.
- Tests use Swift Testing (`@Test`, `@Suite`, `#expect`, `#require`), never
  XCTest.
- Select a toolchain per command with `DEVELOPER_DIR`, and give a second
  toolchain its own `--scratch-path`. Never change the system default Xcode.
- "Verified" means the warnings-as-errors build, the full suite and the iOS
  Simulator build, on both toolchains (CONTRIBUTING.md, Build & test). Report
  any row you did not run as not run.
- Generated artifacts (`BENCHMARK.md`, `SCORECARD.md`, `EMPIRICAL_ANNEX.md`)
  are regenerated, never hand-edited. Figures from the empirical annex are not
  copied into code or other documents; point to the annex instead.
