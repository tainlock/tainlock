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
  5. The SECOND toolchain is a pin too, not an exemption (P53 Item 5). Jobs
     named in `SECOND_TOOLCHAIN_JOBS` must run on `SECOND_IMAGE` and select
     exactly `SECOND_XCODE` — the released Xcode 27 whose SDK compiles the
     SDK-27-gated files the primary pin compiles to nothing.
  6. `release.yml` gates on BOTH toolchains: it has at least one job on each
     pin, and every job on the primary pin `needs:` every job on the second.
     A 27 gate that staging does not wait for would run beside the release,
     not before it — a red that blesses nothing and blocks nothing.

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

# The second pin: the released Xcode 27 (P52-F4). Its in-job half — that the
# runner actually GAVE build 27B52 — is asserted by
# Scripts/check-conditional-coverage.py --verify-toolchain xcode27.
SECOND_IMAGE = "xcode-27"
SECOND_XCODE = "27.2"

# Jobs that run the second toolchain. Each entry is a job id and the reason;
# a job on any other image or Xcode fails, here as on the primary pin.
SECOND_TOOLCHAIN_JOBS = {
    "build-test-xcode27": (
        "ci.yml's blocking released-SDK-27 lane: the SDK-27-gated files "
        "compile to nothing under Xcode 26.x, so main must also be built and "
        "tested where they compile"
    ),
    "gate-xcode27": (
        "release.yml's matching gate, so a tag is blessed on the same two "
        "toolchains main was verified with"
    ),
}

RELEASE_WORKFLOW = ".github/workflows/release.yml"

JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
RUNS_ON = re.compile(r"^    runs-on:\s*(\S+)\s*$")
NEEDS = re.compile(r"^    needs:\s*(.+?)\s*$")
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
            jobs[current] = {"runs-on": None, "selections": [], "needs": set()}
            last_name = None
            continue
        if current is None:
            continue
        runs_on = RUNS_ON.match(line)
        if runs_on:
            jobs[current]["runs-on"] = runs_on.group(1).strip("'\"")
            continue
        needs = NEEDS.match(line)
        if needs:
            jobs[current]["needs"] = {
                n.strip().strip("'\"") for n in needs.group(1).strip("[]").split(",")
                if n.strip()}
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
          second=SECOND_TOOLCHAIN_JOBS, second_image=SECOND_IMAGE,
          second_xcode=SECOND_XCODE, release_path=RELEASE_WORKFLOW):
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
            on_second = job in second
            want_image, want_xcode = ((second_image, second_xcode) if on_second
                                      else (image, xcode))
            if runner != want_image:
                failures.append(
                    f"{path}:{job} runs on `{runner}`; it is pinned to "
                    f"`{want_image}`. A release gated on a different image is "
                    f"gated on different SDKs than main was verified with")
            for step, version in spec["selections"]:
                if FLOATING.match(version):
                    failures.append(
                        f"{path}:{job} step `{step}` selects `{version}` — a floating "
                        f"selector resolves to whatever the image ships that day, so "
                        f"the toolchain a release was gated on is not recoverable "
                        f"from this repository. Pin an exact version")
                    continue
                if version != want_xcode:
                    failures.append(
                        f"{path}:{job} step `{step}` selects Xcode `{version}`, pinned "
                        f"as `{want_xcode}`")
                claimed = NAME_VERSION.search(step)
                if claimed and not version.startswith(claimed.group(1)):
                    failures.append(
                        f"{path}:{job} step is named `{step}` but selects `{version}` — "
                        f"a step name that claims a version reads as a pin to anyone "
                        f"who greps for one")

    # Invariant 6: the release gates on both toolchains, in order.
    release = workflows.get(release_path)
    if release is not None:
        apple = {j: spec for j, spec in release.items()
                 if spec["runs-on"] and not any(spec["runs-on"].startswith(p)
                                                for p in NON_APPLE_RUNNERS)}
        primary = [j for j in apple if j not in second]
        secondary = [j for j in apple if j in second]
        if not primary or not secondary:
            failures.append(
                f"{release_path} does not gate on both toolchains: "
                f"{len(primary)} job(s) on `{image}`, {len(secondary)} on "
                f"`{second_image}`. A tag must be blessed where main is verified")
        for job in primary:
            missing = sorted(set(secondary) - release[job]["needs"])
            if missing:
                failures.append(
                    f"{release_path}:{job} does not `needs:` {missing} — the "
                    f"Xcode 27 gate would run beside the release instead of "
                    f"before it")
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
        print(f"\nBoth workflows are pinned to {PINNED_IMAGE} / Xcode {PINNED_XCODE}, "
              f"plus {SECOND_IMAGE} / Xcode {SECOND_XCODE} for the jobs named in "
              f"SECOND_TOOLCHAIN_JOBS.")
        return 1
    total = sum(len(j["selections"]) for w in workflows.values() for j in w.values())
    print(f"release/CI toolchain agreement: {len(workflows)} workflows, "
          f"{sum(len(w) for w in workflows.values())} jobs, {total} Xcode selections — "
          f"on {PINNED_IMAGE} / {PINNED_XCODE}, or on the second pin "
          f"{SECOND_IMAGE} / {SECOND_XCODE} for {len(SECOND_TOOLCHAIN_JOBS)} named "
          f"job(s); release.yml gates on both.")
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
           check({"ci.yml": parsed, "release.yml": parsed},
                 release_path="<no release workflow in this fixture>") == [])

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

    # Invariant 5: the second toolchain is a PIN, honored only for named jobs.
    second_ok = (
        "jobs:\n"
        "  build-test-xcode27:\n"
        "    runs-on: xcode-27\n"
        "    steps:\n"
        "      - name: Select Xcode 27.2\n"
        "        with:\n"
        "          xcode-version: '27.2'\n")
    expect("a named second-pin job on the second pin passes",
           check({"ci.yml": scan(second_ok)}) == [])
    expect("a named second-pin job on the WRONG 27 build fails",
           any("pinned as `27.2`" in f for f in check({"ci.yml": scan(
               second_ok.replace("'27.2'", "'27.1'").replace("Xcode 27.2", "Xcode 27.1"))})))
    expect("a named second-pin job on the primary image fails",
           any("pinned to `xcode-27`" in f for f in check({"ci.yml": scan(
               second_ok.replace("runs-on: xcode-27", "runs-on: macos-26"))})))
    unnamed = scan(
        "jobs:\n"
        "  some-new-lane:\n"
        "    runs-on: xcode-27\n")
    expect("an UNnamed job on the second image fails", check({"ci.yml": unnamed}) != [])

    # Invariant 6: release.yml gates on both toolchains, and staging waits.
    release_ok = scan(
        "jobs:\n"
        "  gate-xcode27:\n"
        "    runs-on: xcode-27\n"
        "    steps:\n"
        "      - name: Select Xcode 27.2\n"
        "        with:\n"
        "          xcode-version: '27.2'\n"
        "  stage-release:\n"
        "    needs: [gate-xcode27]\n"
        "    runs-on: macos-26\n"
        "    steps:\n"
        "      - name: Select Xcode 26.4.1\n"
        "        with:\n"
        "          xcode-version: '26.4.1'\n")
    expect("a release gated on both toolchains, in order, passes",
           check({RELEASE_WORKFLOW: release_ok}) == [])
    no_gate = {j: v for j, v in release_ok.items() if j != "gate-xcode27"}
    expect("a release with no Xcode 27 gate fails",
           any("does not gate on both toolchains" in f
               for f in check({RELEASE_WORKFLOW: no_gate})))
    unordered = {j: dict(v) for j, v in release_ok.items()}
    unordered["stage-release"]["needs"] = set()
    expect("a release whose staging does not wait for the 27 gate fails",
           any("would run beside the release" in f
               for f in check({RELEASE_WORKFLOW: unordered})))
    expect("`needs: a` (scalar form) parses like the list form",
           scan("jobs:\n  s:\n    needs: gate-xcode27\n    runs-on: macos-26\n"
                )["s"]["needs"] == {"gate-xcode27"})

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
