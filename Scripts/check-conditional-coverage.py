#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tainlock conditional-compilation coverage guard (F-17).

A green CI badge says "everything compiled". That is only true of the code
whose compilation conditions the CI runners actually satisfy. Tainlock's CI
builds every target for the **macOS host**, so a `#if os(iOS)` branch, or a
file gated on an SDK the pinned Xcode does not ship, compiles to NOTHING —
silently, with no job output saying so. AUDIT_REPORT_P51.md F-17 found two
such files (`GuardedLanguageModel.swift` and its test, 268 lines) that no CI
job built at all.

This guard makes that class of blind spot impossible to reintroduce silently.
It does NOT compile anything: it asserts that every conditional-compilation
site whose condition a macOS host build does not satisfy is MAPPED to a named
CI job that does satisfy it — or is recorded here as deliberately uncovered
WITH a reason. A documented unverified branch is acceptable; a silently
unverified one is not.

The invariants, each proven by --self-test before the real check runs in CI:

  1. Every (file, non-host condition) pair found in the tracked Swift sources
     appears in COVERAGE. A NEW conditional site is a FAILURE until someone
     writes down which lane compiles it — the point of the guard: a future
     addition is caught rather than discovered by an audit.
  2. Every COVERAGE entry still corresponds to a real site. A stale entry
     fails, so the table cannot rot into a list of lanes for code that is
     gone — which would make the map read as coverage it no longer provides.
  3. Every lane naming a CI job resolves to a job that EXISTS in ci.yml.
     Deleting or renaming the job that compiles a gated file fails here.
  4. Every lane's pinned runner image and Xcode selection MATCH what ci.yml
     declares for that job. This is the F-11 failure mode caught at the lane
     level: a lane whose toolchain silently drifts stops verifying the thing
     it was added to verify, and nothing else in the repository would notice.
  5. A condition naming a platform `Package.swift` does not declare is
     resolved as `unsupported-platform` and must NOT claim a lane — there is
     no honest lane for a slice the package refuses to support. The declared
     platform set is read from Package.swift, never hardcoded here.
  6. `#if` inside a string literal or a comment is NOT a site (the scan keys
     on a directive at the start of a line), so test data that quotes Swift
     source cannot manufacture a phantom coverage requirement.

`--verify-toolchain LANE` is the in-job half of invariant 4: run inside the
lane's own job, it compares the toolchain that ACTUALLY resolved against the
pin recorded here and fails on any difference. Invariant 4 checks what the
workflow ASKS for; this checks what the runner GAVE. The `decorator-sdk27`
lane rides a preview runner image whose contents GitHub may change without
notice, so asking is not the same as receiving.

Honest limits, stated rather than implied:

  * Coverage is per COMPILATION, not per execution. A lane that builds a file
    proves it compiles on that slice; it does not prove its tests ran there.
    The `covers` note on each lane says which it is.
  * The scan is syntactic. A condition assembled through a `-D` flag, or a
    file excluded from a target in Package.swift, is invisible to it.
  * This is TOOLING, never a runtime security decision.

Usage:
  Scripts/check-conditional-coverage.py                    # check this checkout
  Scripts/check-conditional-coverage.py --self-test        # prove the guard fires
  Scripts/check-conditional-coverage.py --verify-toolchain decorator-sdk27
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# The conditions a macOS host build does NOT satisfy.
#
# `os(macOS)` is deliberately absent: the host build satisfies it, so it is
# not a blind spot. `canImport(FoundationModels)` is likewise absent — it is
# TRUE from SDK 26, which every CI job already pins. The SDK-27 discriminator
# is the _CoreSpotlight_FoundationModels overlay (see GuardedLanguageModel's
# file header for why that overlay and not the plain framework).
# ---------------------------------------------------------------------------
NON_HOST_CONDITIONS = (
    "os(iOS)",
    "os(watchOS)",
    "os(tvOS)",
    "os(visionOS)",
    "canImport(_CoreSpotlight_FoundationModels)",
    # ANY module-version gate (`canImport(M, _version: x.y)`). The token is the
    # generic spelling on purpose: a versioned gate exists precisely because
    # some SDKs fail it, and the host lane's pinned SDK is the likeliest to.
    # GuardedLanguageModel's P52-F2 arms are gated on FoundationModels 2.1.14
    # (the 27.2 SDK), which no 26.x host and no 27.0-beta lane satisfies.
    "_version:",
)

# A compiler directive only counts at the start of a line. `"#if os(iOS)"`
# sitting inside a string literal (AuditRobustnessTests.swift feeds exactly
# that to a parser as hostile input) is data, not a compilation site.
DIRECTIVE = re.compile(r"^[ \t]*#(?:if|elseif)\b(.*)$")

# `.iOS(.v17)` / `.macOS(.v14)` in Package.swift's platforms: list.
PLATFORM_DECL = re.compile(r"\.(iOS|macOS|visionOS|watchOS|tvOS)\(\s*\.v")

CONDITION_PLATFORM = {
    "os(iOS)": "iOS",
    "os(watchOS)": "watchOS",
    "os(tvOS)": "tvOS",
    "os(visionOS)": "visionOS",
}


class Lane:
    """A named build lane: a CI job plus the toolchain it is pinned to."""

    def __init__(self, job, runner, xcode_version=None, xcode_build=None,
                 covers="", preview=False):
        self.job = job
        self.runner = runner
        self.xcode_version = xcode_version   # what ci.yml asks setup-xcode for
        self.xcode_build = xcode_build       # what the runner must actually give
        self.covers = covers
        self.preview = preview


# ---------------------------------------------------------------------------
# The lane table. ONE source of truth for which job compiles which slice and
# on what toolchain; ci.yml is checked against it, not the other way round.
# ---------------------------------------------------------------------------
LANES = {
    "platform-slices": Lane(
        job="platform-slices",
        runner="macos-26",
        xcode_version="26.4.1",
        covers="builds every target for the iOS Simulator slice (compile only, "
               "no test execution: the suites run on the host lane)",
    ),
    "decorator-sdk27": Lane(
        job="decorator-sdk27",
        runner="xcode-27",
        xcode_build="27A5228h",
        covers="builds AND tests the SDK-27-gated model-slot decorator",
        preview=True,
    ),
}

# Verdicts that are not a lane. Each must carry a reason a reader can weigh.
UNCOVERED_REASONS = {
    "sdk-27.2-no-lane-yet": (
        "the arms that render SDK 27.2's typed data payloads (P52-F2) compile "
        "only against FoundationModels 2.1.14, the 27.2 SDK; the only 27 lane "
        "is pinned to 27.0 beta 4 (2.0.6x), where they compile away. Verified "
        "by named local toolchain only (Xcode 27.2, build 27B52) until a lane "
        "on a released Xcode 27 exists — P53 Item 5 is that lane"
    ),
    "display-string-only": (
        "the branch produces a display string for the empirical annex's "
        "environment record and reaches no decision, no persisted format, and "
        "no security control; the platform it names is declared in "
        "Package.swift but has no CI lane, and adding two more simulator "
        "destinations to verify a string literal would buy fragility, not "
        "assurance"
    ),
}

# ---------------------------------------------------------------------------
# COVERAGE — every (file, condition) site in the tracked sources, mapped to
# the lane that compiles it or to an UNCOVERED_REASONS key prefixed
# "documented:". A site absent from here fails the guard.
#
# On the two TainlockDetect entries: the gate is a four-platform disjunction
# guarding ONE branch body (the Data Protection class). The iOS slice
# compiles that body, which is the whole of the security content, so the
# watchOS/visionOS arms of the same disjunction need no separate lane — they
# select the identical code. `os(tvOS)` is absent from the map on purpose:
# Package.swift declares no tvOS platform, so invariant 5 resolves it as
# unsupported and refuses to let any lane claim it.
# ---------------------------------------------------------------------------
COVERAGE = {
    "Sources/TainlockDetect/AuditChainStore.swift": {
        "os(iOS)": "platform-slices",
        "os(watchOS)": "platform-slices",
        "os(visionOS)": "platform-slices",
    },
    "Sources/TainlockDetect/AuditDurability.swift": {
        "os(iOS)": "platform-slices",
        "os(watchOS)": "platform-slices",
        "os(visionOS)": "platform-slices",
    },
    "Sources/TainlockEvalCore/EvalEnvironment.swift": {
        "os(iOS)": "platform-slices",
        "os(visionOS)": "documented:display-string-only",
        "os(watchOS)": "documented:display-string-only",
    },
    "Sources/TainlockEvalCore/FoundationModelResponder.swift": {
        "canImport(_CoreSpotlight_FoundationModels)": "decorator-sdk27",
    },
    "Sources/TainlockFM/GuardedLanguageModel.swift": {
        "os(iOS)": "decorator-sdk27",
        "os(visionOS)": "decorator-sdk27",
        "canImport(_CoreSpotlight_FoundationModels)": "decorator-sdk27",
        "_version:": "documented:sdk-27.2-no-lane-yet",
    },
    "Tests/TainlockFMTests/GuardedLanguageModelTests.swift": {
        "os(iOS)": "decorator-sdk27",
        "os(visionOS)": "decorator-sdk27",
        "canImport(_CoreSpotlight_FoundationModels)": "decorator-sdk27",
        "_version:": "documented:sdk-27.2-no-lane-yet",
    },
}


def tracked_swift_files(root: Path):
    """Swift files git tracks. The index is the authority, not the filesystem."""
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "*.swift"],
        capture_output=True, check=True, text=True).stdout
    return sorted(p for p in out.split("\0") if p)


def sites_in(text: str):
    """Non-host conditions appearing in `#if`/`#elseif` directives."""
    found = set()
    for line in text.splitlines():
        match = DIRECTIVE.match(line)
        if not match:
            continue
        condition = match.group(1)
        for token in NON_HOST_CONDITIONS:
            if token in condition:
                found.add(token)
    return found


def declared_platforms(root: Path):
    """The platforms Package.swift declares — read, never assumed."""
    text = (root / "Package.swift").read_text(encoding="utf-8")
    start = text.find("platforms:")
    if start < 0:
        return set()
    end = text.find("],", start)
    return set(PLATFORM_DECL.findall(text[start:end if end > 0 else len(text)]))


def ci_jobs(workflow_text: str):
    """Job id -> {runs-on, xcode-version} as ci.yml declares them.

    A line-oriented read rather than a YAML parse: PyYAML is not in the
    runner-image baseline this job runs on, and adding a dependency to a
    governance guard would contradict SUPPLY_CHAIN.md's own rule.
    """
    jobs, current = {}, None
    in_jobs = False
    for line in workflow_text.splitlines():
        if re.match(r"^jobs:\s*$", line):
            in_jobs = True
            continue
        if not in_jobs:
            continue
        if re.match(r"^\S", line):        # a new top-level key ends jobs:
            break
        job = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if job:
            current = job.group(1)
            jobs[current] = {"runs-on": None, "xcode-version": None}
            continue
        if current is None:
            continue
        runs_on = re.match(r"^    runs-on:\s*(\S+)\s*$", line)
        if runs_on:
            jobs[current]["runs-on"] = runs_on.group(1).strip("'\"")
        xcode = re.match(r"^\s+xcode-version:\s*(\S+)\s*$", line)
        if xcode and jobs[current]["xcode-version"] is None:
            jobs[current]["xcode-version"] = xcode.group(1).strip("'\"")
    return jobs


def check(root: Path, files, jobs, platforms, coverage=None, lanes=None):
    """The invariants, as a pure function of the tables handed in.

    The tables are parameters, not globals, so --self-test can replay a
    deliberately broken one without the real repository's entries leaking
    into the fixture and manufacturing failures of their own.
    """
    coverage = COVERAGE if coverage is None else coverage
    lanes = LANES if lanes is None else lanes
    failures = []
    seen = {}

    for path in files:
        try:
            text = (root / path).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as error:
            failures.append(f"{path}: unreadable ({error}) — cannot be declared covered")
            continue
        found = sites_in(text)
        if found:
            seen[path] = found
        mapped = coverage.get(path, {})
        for token in sorted(found):
            platform = CONDITION_PLATFORM.get(token)
            unsupported = platform is not None and platform not in platforms
            lane = mapped.get(token)
            if lane is None:
                if unsupported:
                    continue  # invariant 5: no lane is owed for an undeclared platform
                failures.append(
                    f"{path}: `{token}` is compiled by no declared lane. Add it to "
                    f"COVERAGE in {Path(__file__).name} — naming the CI job that "
                    f"compiles it, or `documented:<reason>` if it is knowingly uncovered")
                continue
            if unsupported and not lane.startswith("documented:"):
                failures.append(
                    f"{path}: `{token}` claims lane `{lane}`, but Package.swift does "
                    f"not declare that platform — no lane can honestly compile it")

    # Invariant 2: no stale entries.
    for path, mapped in coverage.items():
        found = seen.get(path, set())
        if not (root / path).exists():
            failures.append(f"COVERAGE names {path}, which no longer exists")
            continue
        for token in sorted(mapped):
            if token not in found:
                failures.append(
                    f"COVERAGE claims a lane for `{token}` in {path}, but no such "
                    f"conditional remains there — a stale entry reads as coverage")

    # Invariants 3 and 4: the lanes resolve, and their toolchains have not drifted.
    for name, lane in sorted(lanes.items()):
        declared = jobs.get(lane.job)
        if declared is None:
            failures.append(
                f"lane `{name}` names CI job `{lane.job}`, which ci.yml does not "
                f"define — the code it covers is compiled by nothing")
            continue
        if declared["runs-on"] != lane.runner:
            failures.append(
                f"lane `{name}`: ci.yml runs job `{lane.job}` on "
                f"`{declared['runs-on']}`, pinned here as `{lane.runner}`")
        if lane.xcode_version and declared["xcode-version"] != lane.xcode_version:
            failures.append(
                f"lane `{name}`: ci.yml selects Xcode `{declared['xcode-version']}` "
                f"for job `{lane.job}`, pinned here as `{lane.xcode_version}`")

    # Every documented: verdict must name a reason that exists.
    for path, mapped in coverage.items():
        for token, lane in sorted(mapped.items()):
            if lane.startswith("documented:"):
                key = lane.split(":", 1)[1]
                if key not in UNCOVERED_REASONS:
                    failures.append(
                        f"{path}: `{token}` is uncovered under reason `{key}`, which "
                        f"UNCOVERED_REASONS does not define — an undocumented gap")
            elif lane not in lanes:
                failures.append(f"{path}: `{token}` names unknown lane `{lane}`")

    return failures


def run_check(root: Path):
    files = tracked_swift_files(root)
    workflow = (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    failures = check(root, files, ci_jobs(workflow), declared_platforms(root))
    if failures:
        print("conditional-compilation coverage guard FAILED:\n")
        for failure in failures:
            print(f"  - {failure}")
        print("\nSee CLAUDE.md and THREAT_MODEL.md for what the green badge covers.")
        return 1
    sites = sum(len(v) for v in COVERAGE.values())
    lanes = ", ".join(f"{n} -> {l.job}" for n, l in sorted(LANES.items()))
    print(f"conditional-compilation coverage: {sites} sites across "
          f"{len(COVERAGE)} files, all mapped. Lanes: {lanes}")
    return 0


def verify_toolchain(lane_name: str):
    """Invariant 4's in-job half: what the runner GAVE, not what CI asked for."""
    lane = LANES.get(lane_name)
    if lane is None:
        print(f"::error::unknown lane `{lane_name}`")
        return 1
    try:
        version = subprocess.run(["xcodebuild", "-version"],
                                 capture_output=True, check=True, text=True).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"::error::lane `{lane_name}`: no usable Xcode on this runner ({error})")
        return 1
    build = re.search(r"Build version (\S+)", version)
    resolved = build.group(1) if build else "<unreported>"
    print(version.strip())
    if lane.xcode_build and resolved != lane.xcode_build:
        print(f"::error::lane `{lane_name}` resolved Xcode build `{resolved}`, pinned "
              f"as `{lane.xcode_build}`. The lane that verifies this code has drifted "
              f"onto a different toolchain; re-verify the SDK claims, then move the "
              f"pin in {Path(__file__).name} deliberately.")
        return 1
    print(f"lane `{lane_name}`: toolchain matches the pin ({resolved}).")
    return 0


def self_test():
    """Prove the guard fires. A guard nobody has watched fail is a claim."""
    import tempfile

    failures = []

    def expect(name, condition):
        if not condition:
            failures.append(name)

    # Invariant 6: a directive inside a string literal is not a site.
    expect("string-literal #if is not a site",
           sites_in('let cases = ["#if os(iOS)", "x"]\n') == set())
    expect("real directive is a site", sites_in("#if os(iOS)\n") == {"os(iOS)"})
    expect("indented directive is a site", sites_in("    #elseif os(watchOS)\n") == {"os(watchOS)"})
    expect("disjunction yields every token",
           sites_in("#if os(iOS) || os(tvOS)\n") == {"os(iOS)", "os(tvOS)"})
    expect("os(macOS) is not a blind spot", sites_in("#if os(macOS)\n") == set())
    expect("plain canImport(FoundationModels) is not a blind spot",
           sites_in("#if canImport(FoundationModels)\n") == set())
    expect("the SDK-27 overlay is",
           sites_in("#if canImport(_CoreSpotlight_FoundationModels)\n")
           == {"canImport(_CoreSpotlight_FoundationModels)"})
    expect("a module-version gate is, whatever module or version it names",
           sites_in("#if canImport(FoundationModels, _version: 2.1.14)\n") == {"_version:"}
           and sites_in("    #elseif canImport(AppIntents, _version: 9)\n") == {"_version:"})

    # ci.yml parsing.
    workflow = (
        "jobs:\n"
        "  build-test:\n"
        "    runs-on: macos-26\n"
        "      - name: Select Xcode 26\n"
        "        with:\n"
        "          xcode-version: '26.4.1'\n"
        "  decorator-sdk27:\n"
        "    runs-on: xcode-27\n"
    )
    parsed = ci_jobs(workflow)
    expect("job runner parsed", parsed["build-test"]["runs-on"] == "macos-26")
    expect("job xcode parsed", parsed["build-test"]["xcode-version"] == "26.4.1")
    expect("second job parsed", parsed["decorator-sdk27"]["runs-on"] == "xcode-27")
    expect("a job's xcode does not leak into the next",
           parsed["decorator-sdk27"]["xcode-version"] is None)

    # The source-side failure modes, each replayed against a scratch tree with
    # its OWN tables — the real COVERAGE/LANES never enter a fixture, so a
    # fixture verdict is about the fixture and nothing else.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "Package.swift").write_text(
            "let package = Package(\n  platforms: [\n"
            "    .iOS(.v17), .macOS(.v14), .visionOS(.v1), .watchOS(.v10)\n  ],\n)\n")
        platforms = declared_platforms(root)
        expect("platforms read from Package.swift",
               platforms == {"iOS", "macOS", "visionOS", "watchOS"})
        expect("tvOS is not declared", "tvOS" not in platforms)

        jobs = {"platform-slices": {"runs-on": "macos-26", "xcode-version": "26.4.1"},
                "decorator-sdk27": {"runs-on": "xcode-27", "xcode-version": None}}
        lanes = {"platform-slices": Lane(job="platform-slices", runner="macos-26",
                                         xcode_version="26.4.1"),
                 "decorator-sdk27": Lane(job="decorator-sdk27", runner="xcode-27",
                                         xcode_build="27A5228h")}

        def write(path, text):
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
            return path

        def verdict(files, coverage, these_jobs=None, these_lanes=None):
            return check(root, files, these_jobs or jobs, platforms,
                         coverage=coverage, lanes=these_lanes or lanes)

        def fires(name, needle, files, coverage, these_jobs=None, these_lanes=None):
            expect(name, any(needle in f
                             for f in verdict(files, coverage, these_jobs, these_lanes)))

        # 1. An unmapped new site fails — the guard's whole reason to exist.
        thing = write("Sources/New/Thing.swift", "#if os(iOS)\nlet x = 1\n#endif\n")
        fires("an unmapped conditional site fails",
              "compiled by no declared lane", [thing], {})

        # 2. A site on a platform Package.swift does not declare owes no lane.
        only = write("Sources/New/Only.swift", "#if os(tvOS)\n#endif\n")
        expect("an undeclared platform owes no lane", verdict([only], {}) == [])

        # ... and must not be able to CLAIM one.
        fires("an undeclared platform cannot claim a lane",
              "no lane can honestly compile it",
              [only], {only: {"os(tvOS)": "platform-slices"}})

        # 3. A stale COVERAGE entry fails.
        gone = write("Sources/New/Gone.swift", "let x = 1\n")
        fires("a stale COVERAGE entry fails", "a stale entry reads as coverage",
              [gone], {gone: {"os(iOS)": "platform-slices"}})

        # 4. A lane whose job vanished from ci.yml fails: the code it covered is
        #    then compiled by nothing, which is F-17 itself.
        fires("a vanished CI job fails", "compiled by nothing",
              [], {}, these_jobs={"platform-slices": jobs["platform-slices"]})

        # 5. Toolchain drift on a lane fails — the F-11 shape, caught per lane.
        drifted = {"platform-slices": {"runs-on": "macos-15", "xcode-version": "26.4.1"},
                   "decorator-sdk27": {"runs-on": "xcode-27", "xcode-version": None}}
        fires("a drifted runner image fails", "pinned here as `macos-26`",
              [], {}, these_jobs=drifted)
        drifted["platform-slices"] = {"runs-on": "macos-26",
                                      "xcode-version": "latest-stable"}
        fires("a drifted Xcode selection fails", "pinned here as `26.4.1`",
              [], {}, these_jobs=drifted)

        # 6. A `documented:` verdict naming no reason is an undocumented gap.
        doc = write("Sources/New/Doc.swift", "#if os(visionOS)\n#endif\n")
        fires("an undefined uncovered-reason fails", "an undocumented gap",
              [doc], {doc: {"os(visionOS)": "documented:no-such-reason"}})

        # ... and an unknown lane name is not a lane.
        fires("an unknown lane name fails", "names unknown lane",
              [doc], {doc: {"os(visionOS)": "no-such-lane"}})

        # 7. The clean cases pass, so nothing above passes vacuously.
        expect("a documented gap with a real reason passes",
               verdict([doc], {doc: {"os(visionOS)": "documented:display-string-only"}}) == [])
        expect("a mapped site passes",
               verdict([thing], {thing: {"os(iOS)": "platform-slices"}}) == [])

    # Hostile/degenerate input: the scan reports, it never hangs or raises.
    try:
        for text in ["#if " * 20_000, "#" * 100_000, "#if os(iOS" + ")" * 50_000,
                     "‮#if os(iOS)", "#if\n" * 50_000]:
            sites_in(text)
    except Exception as error:  # noqa: BLE001 — the assertion is "never raises"
        failures.append(f"hostile input raised {error!r}")

    if failures:
        print("conditional-coverage guard self-test FAILED:")
        for name in failures:
            print(f"  {name}")
        return 1
    print("conditional-coverage guard self-test passed.")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", nargs="?", default=".", help="repository root")
    parser.add_argument("--self-test", action="store_true",
                        help="prove the guard fires on violations")
    parser.add_argument("--verify-toolchain", metavar="LANE",
                        help="assert the resolved Xcode matches the lane's pin")
    args = parser.parse_args()
    if args.self_test:
        sys.exit(self_test())
    if args.verify_toolchain:
        sys.exit(verify_toolchain(args.verify_toolchain))
    sys.exit(run_check(Path(args.root).resolve()))


if __name__ == "__main__":
    main()
