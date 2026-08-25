#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tainlock release/CI toolchain agreement guard (F-11).

`release.yml` runs the gate that blesses a tag: the dependency guard, a
warnings-as-errors build of every target including tests, the full suite, and
a release build. If that gate runs on a different toolchain from the one CI
verifies `main` with, a release is blessed by a strictly WEAKER test run than
the branch was — and nothing in the job output says so, because the FM /
App Intents glue is behind `canImport(FoundationModels)` and simply compiles
to nothing on an older SDK.

That is not hypothetical. Commit 3826756 moved CI to macOS 26 / Xcode 26.4.1
"for FoundationModels `tokenCount(for:)` SDK" and did not move `release.yml`,
which sat on `macos-15` with `xcode-version: latest-stable` under a step
*named* "Select Xcode 26" — a name-versus-behaviour divergence of exactly the
kind this project's review discipline flags in its own source.

The invariants, each proven by --self-test before the real check runs in CI:

  1. Every macOS job in both workflows declares the SAME `runs-on` image, with
     one explicitly enumerated exception: lanes that exist precisely to run a
     different toolchain (`ALLOWED_DIVERGENCE`). An exception must be named
     here, which is the point — a divergence someone chose is fine, one that
     happened is what this catches.
  2. Every `xcode-version:` selection in both workflows is an exact version.
     A floating selector (`latest-stable`, `latest`, `^26`) is refused: it
     resolves to whatever the runner image ships that day, so the toolchain a
     release was gated on is not recoverable from the repository.
  3. Every `xcode-version:` in both workflows matches the pinned version,
     again modulo the named exceptions.
  4. A step whose NAME claims a version must select that version. "Select
     Xcode 26" pinning `latest-stable` reads as a pin to everyone who greps
     for one.

Jobs are skipped by NON-Apple runner prefix (`ubuntu`, `windows`,
`self-hosted`) rather than by "not `macos-*`", because GitHub's Xcode-preview
images carry labels like `xcode-27` that are macOS runners under a name that
does not say so — a `macos` prefix filter would wave the lane whose toolchain
matters most straight past this guard. Jobs are never skipped by job NAME.

Honest limit: this compares what the two workflows ASK FOR. What a runner
actually gives is a different question, checked in-job by
`Scripts/check-conditional-coverage.py --verify-toolchain` for the lanes
where it matters. This is TOOLING, never a runtime security decision.

Usage:
  Scripts/check-release-toolchain.py               # check this checkout
  Scripts/check-release-toolchain.py --self-test   # prove the guard fires
"""

import argparse
import re
import sys
from pathlib import Path

WORKFLOWS = (".github/workflows/ci.yml", ".github/workflows/release.yml")

NON_APPLE_RUNNERS = ("ubuntu", "windows", "self-hosted")

PINNED_IMAGE = "macos-26"
PINNED_XCODE = "26.4.1"

# Lanes that run a different toolchain ON PURPOSE. Each entry is a job id and
# the reason, so a reader can weigh it; an unnamed divergence fails.
ALLOWED_DIVERGENCE = {
    "decorator-sdk27": (
        "the SDK-27 model-slot decorator is gated on an overlay Xcode 26.x "
        "does not ship, so this lane exists to run a different toolchain "
        "(preview image `xcode-27`); its pin is owned and asserted by "
        "Scripts/check-conditional-coverage.py"
    ),
}

JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
RUNS_ON = re.compile(r"^    runs-on:\s*(\S+)\s*$")
STEP_NAME = re.compile(r"^\s*-\s*name:\s*(.+?)\s*$")
XCODE = re.compile(r"^\s+xcode-version:\s*(\S+)\s*$")
FLOATING = re.compile(r"^(latest|latest-stable|[~^><=]|\d+\.x)", re.IGNORECASE)
# "Select Xcode 26.4.1" / "Select Xcode 26" — a version claim in a step name.
NAME_VERSION = re.compile(r"[Xx]code[ _-]*(\d+(?:\.\d+)*)")


def scan(text: str):
    """Per-job: runner, and every (step name, xcode selection) pair."""
    jobs, current, in_jobs, last_name = {}, None, False, None
    for line in text.splitlines():
        if re.match(r"^jobs:\s*$", line):
            in_jobs = True
            continue
        if not in_jobs:
            continue
        if re.match(r"^\S", line):
            break
        job = JOB.match(line)
        if job:
            current = job.group(1)
            jobs[current] = {"runs-on": None, "selections": []}
            last_name = None
            continue
        if current is None:
            continue
        runs_on = RUNS_ON.match(line)
        if runs_on:
            jobs[current]["runs-on"] = runs_on.group(1).strip("'\"")
            continue
        name = STEP_NAME.match(line)
        if name:
            last_name = name.group(1).strip("'\"")
            continue
        xcode = XCODE.match(line)
        if xcode:
            jobs[current]["selections"].append(
                (last_name or "<unnamed step>", xcode.group(1).strip("'\"")))
    return jobs


def check(workflows, image=PINNED_IMAGE, xcode=PINNED_XCODE,
          allowed=ALLOWED_DIVERGENCE):
    """workflows: {path: parsed}. Returns a list of failure strings."""
    failures = []
    for path, jobs in sorted(workflows.items()):
        for job, spec in sorted(jobs.items()):
            runner = spec["runs-on"]
            if runner is None:
                if spec["selections"]:
                    failures.append(
                        f"{path}:{job} selects an Xcode but declares no runs-on")
                continue
            # Skip by NON-Apple runner, never by "not macos-*": GitHub's
            # Xcode-preview images carry labels like `xcode-27` that are macOS
            # runners under a name that does not say so, and a filter keyed on
            # the `macos` prefix would wave exactly the lane whose toolchain
            # matters most straight past this guard.
            if any(runner.startswith(prefix) for prefix in NON_APPLE_RUNNERS):
                continue
            exempt = job in allowed
            if runner != image and not exempt:
                failures.append(
                    f"{path}:{job} runs on `{runner}`; ci.yml and release.yml are "
                    f"pinned to `{image}`. A release gated on a different image is "
                    f"gated on different SDKs than main was verified with")
            for step, version in spec["selections"]:
                if FLOATING.match(version):
                    failures.append(
                        f"{path}:{job} step `{step}` selects `{version}` — a floating "
                        f"selector resolves to whatever the image ships that day, so "
                        f"the toolchain a release was gated on is not recoverable "
                        f"from this repository. Pin an exact version")
                    continue
                if version != xcode and not exempt:
                    failures.append(
                        f"{path}:{job} step `{step}` selects Xcode `{version}`, pinned "
                        f"as `{xcode}`")
                claimed = NAME_VERSION.search(step)
                if claimed and not version.startswith(claimed.group(1)):
                    failures.append(
                        f"{path}:{job} step is named `{step}` but selects `{version}` — "
                        f"a step name that claims a version reads as a pin to anyone "
                        f"who greps for one")
    return failures


def run_check(root: Path):
    workflows = {}
    for name in WORKFLOWS:
        path = root / name
        if not path.exists():
            print(f"release-toolchain guard FAILED:\n\n  - {name} does not exist")
            return 1
        workflows[name] = scan(path.read_text(encoding="utf-8"))
    failures = check(workflows)
    if failures:
        print("release/CI toolchain agreement guard FAILED:\n")
        for failure in failures:
            print(f"  - {failure}")
        print(f"\nBoth workflows are pinned to {PINNED_IMAGE} / Xcode {PINNED_XCODE}. "
              f"A deliberate divergence goes in ALLOWED_DIVERGENCE with its reason.")
        return 1
    total = sum(len(j["selections"]) for w in workflows.values() for j in w.values())
    print(f"release/CI toolchain agreement: {len(workflows)} workflows, "
          f"{sum(len(w) for w in workflows.values())} jobs, {total} Xcode selections — "
          f"all on {PINNED_IMAGE} / {PINNED_XCODE} except "
          f"{len(ALLOWED_DIVERGENCE)} named divergence(s).")
    return 0


def self_test():
    """Prove the guard fires. A guard nobody has watched fail is a claim."""
    failures = []

    def expect(name, condition):
        if not condition:
            failures.append(name)

    good = (
        "jobs:\n"
        "  build-test:\n"
        "    runs-on: macos-26\n"
        "    steps:\n"
        "      - name: Select Xcode 26.4.1\n"
        "        with:\n"
        "          xcode-version: '26.4.1'\n"
        "  governance:\n"
        "    runs-on: ubuntu-latest\n"
    )
    parsed = scan(good)
    expect("runner parsed", parsed["build-test"]["runs-on"] == "macos-26")
    expect("selection parsed with its step name",
           parsed["build-test"]["selections"] == [("Select Xcode 26.4.1", "26.4.1")])
    expect("ubuntu job carries no selection", parsed["governance"]["selections"] == [])
    expect("an agreeing pair passes",
           check({"ci.yml": parsed, "release.yml": parsed}) == [])

    # Invariant 1 — the exact F-11 shape: release.yml left behind on macos-15.
    behind = scan(good.replace("macos-26", "macos-15"))
    expect("a divergent runner image fails",
           any("gated on different SDKs" in f
               for f in check({"ci.yml": parsed, "release.yml": behind})))

    # Invariant 2 — the other half of F-11: a floating selector.
    floating = scan(good.replace("xcode-version: '26.4.1'", "xcode-version: latest-stable"))
    expect("latest-stable fails",
           any("floating selector" in f for f in check({"release.yml": floating})))
    for selector in ("latest", "^26", "26.x", "~26.4"):
        drift = scan(good.replace("xcode-version: '26.4.1'", f"xcode-version: {selector}"))
        expect(f"`{selector}` fails", check({"release.yml": drift}) != [])

    # Invariant 3 — an exact but wrong version.
    wrong = scan(good.replace("'26.4.1'", "'26.6'").replace("Select Xcode 26.4.1", "Select Xcode 26.6"))
    expect("a mismatched exact version fails",
           any("pinned as `26.4.1`" in f for f in check({"release.yml": wrong})))

    # Invariant 4 — F-11's name-versus-behaviour half, with the version RIGHT.
    misnamed = scan(good.replace("Select Xcode 26.4.1", "Select Xcode 25"))
    expect("a step name claiming the wrong version fails",
           any("reads as a pin" in f for f in check({"release.yml": misnamed})))
    # "Select Xcode 26" pinning 26.4.1 is a PREFIX and must stay legal.
    prefix = scan(good.replace("Select Xcode 26.4.1", "Select Xcode 26"))
    expect("a version prefix in the step name is fine",
           check({"release.yml": prefix}) == [])

    # The named divergence is honored, and only for the named job.
    diverged = scan(
        "jobs:\n"
        "  decorator-sdk27:\n"
        "    runs-on: xcode-27\n"
        "    steps:\n"
        "      - name: Check the pin\n"
        "        with:\n"
        "          xcode-version: '27.0'\n")
    expect("a named divergence passes", check({"ci.yml": diverged}) == [])
    unnamed = scan(
        "jobs:\n"
        "  some-new-lane:\n"
        "    runs-on: xcode-27\n")
    expect("an UNnamed divergence fails", check({"ci.yml": unnamed}) != [])

    # A job selecting an Xcode with no runner at all is malformed, not skipped.
    orphan = scan("jobs:\n  x:\n    steps:\n      - name: n\n        with:\n          xcode-version: '26.4.1'\n")
    expect("a selection with no runs-on fails",
           any("declares no runs-on" in f for f in check({"ci.yml": orphan})))

    # Degenerate input: the scan reports, it never hangs or raises.
    try:
        for text in ["jobs:\n" + "  a:\n" * 20_000, "jobs:\n  a:\n    runs-on: " + "x" * 100_000,
                     "jobs:\n" + "      - name: n\n" * 20_000, "‮jobs:\n  a:\n"]:
            scan(text)
    except Exception as error:  # noqa: BLE001 — the assertion is "never raises"
        failures.append(f"degenerate input raised {error!r}")

    if failures:
        print("release-toolchain guard self-test FAILED:")
        for name in failures:
            print(f"  {name}")
        return 1
    print("release-toolchain guard self-test passed.")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", nargs="?", default=".", help="repository root")
    parser.add_argument("--self-test", action="store_true",
                        help="prove the guard fires on violations")
    args = parser.parse_args()
    if args.self_test:
        sys.exit(self_test())
    sys.exit(run_check(Path(args.root).resolve()))


if __name__ == "__main__":
    main()
