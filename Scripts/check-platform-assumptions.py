#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tainlock SDK drift check.

PLATFORM_ASSUMPTIONS.md is the project's most perishable artifact: it records
what the Apple SDKs do and do not ship, and both historical errors in it were
staleness errors — a correct absence finding went version-stale in one SDK
cycle, and an API was assumed that Apple never shipped. This tool makes that
staleness a CI failure instead of a discovery.

It reads the MACHINE-READABLE claim blocks embedded in PLATFORM_ASSUMPTIONS.md
(fenced ```sdk-check blocks — see FORMAT below) and re-verifies each claim
against the CURRENT toolchain's shipped swiftinterface files. A claim that no
longer holds fails loudly, naming the assumption, the SDK it was last verified
under, and exactly what changed.

What this tool GUARANTEES: every parsed claim was re-checked against the
swiftinterface bytes of the SDK this host resolves, and every entry it could
NOT check is counted and named — the summary always states how many entries
are manual-only and how many claims were out of scope for this SDK. It never
implies coverage it does not have.

What it does NOT guarantee: a green run is not proof the prose is right — only
that the enumerated patterns still hold. "No per-call hook exists" is checked
as absence of the enumerated candidate spellings, not as a universal proof;
manual entries (behavioral claims with no swiftinterface form) are not checked
at all. This is drift DETECTION for API-shape claims, nothing more.

This script is TOOLING, not runtime code: it never enters a security decision
and is excluded from the runtime TCB (SUPPLY_CHAIN.md classifies it with the
other Scripts/ guards, deliberately).

FORMAT — a claim block is a fenced code block tagged `sdk-check` inside an
entry (an `## ` heading section) of PLATFORM_ASSUMPTIONS.md:

    ```sdk-check
    claim: fm-tool-calling-mode-shape        # unique id, kebab-case
    module: FoundationModels                 # framework module name
    platform: ios                            # ios | macos (default ios)
    verified-sdk: 27.0                       # SDK the claim was last verified
                                             # under — the field whose absence
                                             # caused both historical errors
    since-sdk: 27.0                          # optional: presence applies only
                                             # at/after this SDK; older hosts
                                             # report the claim out of scope.
                                             # Absent this key, `verified-sdk`
                                             # is the floor: a claim is never
                                             # VERIFIED against an SDK older
                                             # than it was verified under (an
                                             # absence there is not evidence).
    expect: present                          # present | absent
    match: struct ToolCallingMode            # literal substring, repeatable
    regex: static let (allowed|required)     # regex alternative, repeatable
    ```

Semantics: `expect: present` requires EVERY match/regex to appear in EVERY
public swiftinterface of the module; `expect: absent` requires that NO
match/regex appears in ANY of them. At least one match or regex is required.
An unknown key, a missing required key, or a duplicate claim id makes the
block UNPARSEABLE — reported as a failure, never silently skipped (a typo must
not quietly stop verifying an assumption). Entries with no block are counted
and reported as manual.

Usage:
  Scripts/check-platform-assumptions.py                # current toolchain
  Scripts/check-platform-assumptions.py --developer-dir /path/to/Xcode.app/Contents/Developer
  Scripts/check-platform-assumptions.py --self-test    # prove the check fires
                                                       # on fixtures (CI runs
                                                       # this first)

Exit codes: 0 = all in-scope claims verified (manual/out-of-scope counts
printed), 1 = drift or unparseable claim, 2 = harness broken (toolchain or
document unqueryable — never reported as green).
Stdlib only; requires python3 and (for the real run) an Xcode toolchain.
"""

import argparse
import os
import plistlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

DOCUMENT = "PLATFORM_ASSUMPTIONS.md"
FENCE_TAG = "sdk-check"

REQUIRED_KEYS = {"claim", "module", "verified-sdk", "expect"}
OPTIONAL_KEYS = {"platform", "since-sdk", "match", "regex"}
KNOWN_KEYS = REQUIRED_KEYS | OPTIONAL_KEYS

PLATFORM_SDK_NAMES = {"ios": "iphoneos", "macos": "macosx"}

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_HARNESS = 2


class HarnessError(Exception):
    """The check itself could not run — toolchain or document unqueryable.

    Distinct from drift on purpose: a harness that cannot query the SDK must
    exit 2 (loud, red), never report the assumptions as verified.
    """


# --- Claim model ------------------------------------------------------------

class Claim:
    def __init__(self, claim_id, module, platform, verified_sdk, since_sdk,
                 expect, matches, regexes, entry_title, line):
        self.claim_id = claim_id
        self.module = module
        self.platform = platform
        self.verified_sdk = verified_sdk
        self.since_sdk = since_sdk
        self.expect = expect
        self.matches = matches
        self.regexes = regexes
        self.entry_title = entry_title
        self.line = line


class ParseFailure:
    def __init__(self, entry_title, line, reason):
        self.entry_title = entry_title
        self.line = line
        self.reason = reason


def parse_document(text):
    """Extract entries, claims, and parse failures from the document.

    Returns (entry_titles, claims, failures, manual_entry_titles). A block
    that fails to parse lands in `failures` — never dropped: an unparseable
    claim is an assumption nobody is watching, which is the failure mode this
    tool exists to close.
    """
    entry_titles = []
    claims = []
    failures = []
    entries_with_claims = set()
    seen_ids = {}

    current_entry = "(preamble)"
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        heading = re.match(r"^##\s+(.*\S)\s*$", line)
        if heading:
            current_entry = heading.group(1)
            entry_titles.append(current_entry)
            i += 1
            continue
        fence = re.match(r"^\s*```" + re.escape(FENCE_TAG) + r"\s*$", line)
        if fence:
            block_start = i + 1
            block_lines = []
            i += 1
            while i < len(lines) and not re.match(r"^\s*```\s*$", lines[i]):
                block_lines.append(lines[i])
                i += 1
            if i >= len(lines):
                failures.append(ParseFailure(
                    current_entry, block_start,
                    "unterminated ```sdk-check block"))
                break
            i += 1  # closing fence
            result = parse_block(block_lines, current_entry, block_start)
            if isinstance(result, ParseFailure):
                failures.append(result)
                entries_with_claims.add(current_entry)
            else:
                prior = seen_ids.get(result.claim_id)
                if prior is not None:
                    failures.append(ParseFailure(
                        current_entry, block_start,
                        f"duplicate claim id '{result.claim_id}' "
                        f"(first defined at line {prior})"))
                else:
                    seen_ids[result.claim_id] = block_start
                    claims.append(result)
                entries_with_claims.add(current_entry)
            continue
        i += 1

    manual = [t for t in entry_titles if t not in entries_with_claims]
    return entry_titles, claims, failures, manual


def parse_block(block_lines, entry_title, line):
    """Parse one sdk-check block. Returns a Claim or a ParseFailure."""
    fields = {}
    matches = []
    regexes = []
    for offset, raw in enumerate(block_lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Strip a trailing "  # comment" but never touch '#' inside a value
        # that isn't preceded by whitespace (regexes may contain '#').
        stripped = re.sub(r"\s+#\s.*$", "", stripped)
        m = re.match(r"^([a-z-]+):\s*(.*\S)\s*$", stripped)
        if not m:
            return ParseFailure(entry_title, line + offset,
                                f"unparseable line: {raw.strip()!r}")
        key, value = m.group(1), m.group(2)
        if key not in KNOWN_KEYS:
            return ParseFailure(
                entry_title, line + offset,
                f"unknown key '{key}' — a typo here would silently stop "
                f"verifying the assumption, so it is refused")
        if key == "match":
            matches.append(value)
        elif key == "regex":
            try:
                regexes.append(re.compile(value))
            except re.error as exc:
                return ParseFailure(entry_title, line + offset,
                                    f"invalid regex {value!r}: {exc}")
        elif key in fields:
            return ParseFailure(entry_title, line + offset,
                                f"duplicate key '{key}'")
        else:
            fields[key] = value

    missing = REQUIRED_KEYS - fields.keys()
    if missing:
        return ParseFailure(entry_title, line,
                            f"missing required key(s): {', '.join(sorted(missing))}")
    if fields["expect"] not in ("present", "absent"):
        return ParseFailure(entry_title, line,
                            f"expect must be 'present' or 'absent', "
                            f"got {fields['expect']!r}")
    platform = fields.get("platform", "ios")
    if platform not in PLATFORM_SDK_NAMES:
        return ParseFailure(entry_title, line,
                            f"platform must be one of "
                            f"{sorted(PLATFORM_SDK_NAMES)}, got {platform!r}")
    if not matches and not regexes:
        return ParseFailure(entry_title, line,
                            "a claim needs at least one match: or regex: line")
    for version_key in ("verified-sdk", "since-sdk"):
        value = fields.get(version_key)
        if value is not None and parse_version(value) is None:
            return ParseFailure(entry_title, line,
                                f"{version_key} must be a dotted version, "
                                f"got {value!r}")
    return Claim(
        claim_id=fields["claim"],
        module=fields["module"],
        platform=platform,
        verified_sdk=fields["verified-sdk"],
        since_sdk=fields.get("since-sdk"),
        expect=fields["expect"],
        matches=matches,
        regexes=regexes,
        entry_title=entry_title,
        line=line,
    )


def parse_version(text):
    """'27.0' -> (27, 0); None if not a dotted integer version."""
    if not re.match(r"^\d+(\.\d+)*$", text):
        return None
    return tuple(int(part) for part in text.split("."))


# --- SDK resolution ---------------------------------------------------------

class SDKResolver:
    """Resolves (platform -> SDK path + version) via xcrun, or from a fixture
    root when --interface-root is given (the self-test path)."""

    def __init__(self, developer_dir=None, interface_root=None,
                 sdk_path=None):
        self.developer_dir = developer_dir
        self.interface_root = interface_root
        self.sdk_path = sdk_path
        self._cache = {}

    def resolve(self, platform):
        if platform in self._cache:
            return self._cache[platform]
        if self.interface_root is not None:
            root = Path(self.interface_root)
            if not root.is_dir():
                raise HarnessError(
                    f"interface root {root} does not exist or is not a "
                    f"directory")
            version_file = root / "sdk-version.txt"
            version = (version_file.read_text().strip()
                       if version_file.is_file() else "unknown")
            resolved = (root, version)
        elif self.sdk_path is not None:
            resolved = self._resolve_explicit_sdk(platform)
        else:
            resolved = self._resolve_via_xcrun(platform)
        self._cache[platform] = resolved
        return resolved

    def _resolve_explicit_sdk(self, platform):
        """--sdk-path mode: read the SDK's own SDKSettings.plist. No xcrun —
        this is how a not-yet-licensed or not-selected Xcode (a beta) is
        queried. The SDK must actually be for the claim's platform; a
        mismatch is harness breakage, never a silent cross-platform check."""
        sdk_path = Path(self.sdk_path)
        settings_file = sdk_path / "SDKSettings.plist"
        if not settings_file.is_file():
            raise HarnessError(
                f"{sdk_path} has no SDKSettings.plist — not an Apple SDK")
        try:
            with open(settings_file, "rb") as handle:
                settings = plistlib.load(handle)
        except Exception as exc:
            raise HarnessError(f"cannot parse {settings_file}: {exc}")
        canonical = str(settings.get("CanonicalName", ""))
        version = str(settings.get("Version", "")).strip()
        if not version:
            raise HarnessError(f"{settings_file} has no Version")
        expected_prefix = PLATFORM_SDK_NAMES[platform]
        if not canonical.startswith(expected_prefix):
            raise HarnessError(
                f"--sdk-path SDK is {canonical or 'unidentified'}, but a "
                f"claim needs platform {platform!r} ({expected_prefix})")
        frameworks = sdk_path / "System" / "Library" / "Frameworks"
        if not frameworks.is_dir():
            raise HarnessError(
                f"SDK at {sdk_path} has no System/Library/Frameworks — not "
                f"a queryable Apple SDK")
        return sdk_path, version

    def _resolve_via_xcrun(self, platform):
        sdk_name = PLATFORM_SDK_NAMES[platform]
        env = dict(os.environ)
        if self.developer_dir is not None:
            env["DEVELOPER_DIR"] = self.developer_dir
        path = self._xcrun(["--sdk", sdk_name, "--show-sdk-path"], env)
        version = self._xcrun(["--sdk", sdk_name, "--show-sdk-version"], env)
        sdk_path = Path(path)
        if not sdk_path.is_dir():
            raise HarnessError(f"xcrun returned a non-existent SDK path: {path}")
        frameworks = sdk_path / "System" / "Library" / "Frameworks"
        if not frameworks.is_dir():
            raise HarnessError(
                f"SDK at {path} has no System/Library/Frameworks — not a "
                f"queryable Apple SDK")
        return sdk_path, version

    @staticmethod
    def _xcrun(args, env):
        try:
            proc = subprocess.run(["xcrun"] + args, capture_output=True,
                                  text=True, env=env, timeout=120)
        except FileNotFoundError:
            raise HarnessError("xcrun not found — no Xcode toolchain on this host")
        except subprocess.TimeoutExpired:
            raise HarnessError(f"xcrun {' '.join(args)} timed out")
        if proc.returncode != 0:
            raise HarnessError(
                f"xcrun {' '.join(args)} failed: "
                f"{proc.stderr.strip() or proc.stdout.strip()}")
        return proc.stdout.strip()

    def interface_files(self, platform, module):
        """Public swiftinterface files for a module, or [] if the module has
        none in this SDK. Private/package interfaces are excluded: the claims
        are about the public API contract."""
        root, _ = self.resolve(platform)
        if self.interface_root is not None:
            candidate = root / f"{module}.swiftinterface"
            return [candidate] if candidate.is_file() else []
        module_dir = (root / "System" / "Library" / "Frameworks" /
                      f"{module}.framework" / "Modules" /
                      f"{module}.swiftmodule")
        if not module_dir.is_dir():
            return []
        return sorted(
            f for f in module_dir.glob("*.swiftinterface")
            if not f.name.endswith(".private.swiftinterface")
            and not f.name.endswith(".package.swiftinterface"))


# --- Verification -----------------------------------------------------------

class Verdict:
    VERIFIED = "VERIFIED"
    DRIFT = "DRIFT"
    OUT_OF_SCOPE = "OUT-OF-SCOPE"


class ClaimResult:
    def __init__(self, claim, verdict, detail):
        self.claim = claim
        self.verdict = verdict
        self.detail = detail


def verify_claim(claim, resolver):
    sdk_path, sdk_version = resolver.resolve(claim.platform)
    current = parse_version(sdk_version)
    if current is None:
        # A resolved SDK whose version does not parse cannot be scoped, and a
        # claim that cannot be scoped must not be checked: an absence claim
        # verified under a newer SDK would otherwise VERIFY green against an
        # unversioned (and possibly older) SDK — the exact false confidence
        # this tool exists to refuse. Fail closed to HARNESS-BROKEN rather than
        # silently proceeding without version scoping.
        raise HarnessError(
            f"resolved SDK version {sdk_version!r} for module "
            f"'{claim.module}' is not a dotted version — the harness cannot "
            f"scope claims against an unversioned SDK")

    # A claim is only re-verifiable against an SDK at or after the version it
    # was scoped for: `since-sdk` when the claim version-scopes a presence, and
    # otherwise `verified-sdk`. Absence (or presence) in an SDK OLDER than the
    # one the claim was verified under is NOT evidence for the claim — P35's
    # lesson exactly: a name absent in 26.5 shipped in 27.0. Below the floor the
    # claim is out of scope here, counted and named, never folded into green.
    # (`since-sdk`/`verified-sdk` both parse — validated at load; see
    # parse_block.)
    floor = parse_version(claim.since_sdk or claim.verified_sdk)
    if current < floor:
        if claim.since_sdk is not None:
            detail = (f"applies at/after SDK {claim.since_sdk}; this host "
                      f"resolves {sdk_version} — NOT verified here")
        else:
            observed = "absence" if claim.expect == "absent" else "presence"
            detail = (f"this host resolves SDK {sdk_version}, older than SDK "
                      f"{claim.verified_sdk} the claim was verified under — "
                      f"{observed} in an older SDK is not evidence for this "
                      f"claim; NOT verified here")
        return ClaimResult(claim, Verdict.OUT_OF_SCOPE, detail)

    files = resolver.interface_files(claim.platform, claim.module)
    if not files:
        # A module that vanished (or never existed here) is drift either way:
        # even for an absent-claim, absence-because-the-module-is-gone is not
        # the state the entry describes. Fail closed, ask for human eyes.
        return ClaimResult(
            claim, Verdict.DRIFT,
            f"no public swiftinterface for module '{claim.module}' in SDK "
            f"{sdk_version} at {sdk_path} — the claim cannot be re-verified "
            f"as written; re-verify the entry")

    problems = []
    for path in files:
        try:
            text = path.read_text(errors="replace")
        except OSError as exc:
            raise HarnessError(f"cannot read {path}: {exc}")
        if claim.expect == "present":
            for needle in claim.matches:
                if needle not in text:
                    problems.append(f"expected substring {needle!r} MISSING "
                                    f"from {path.name}")
            for pattern in claim.regexes:
                if not pattern.search(text):
                    problems.append(f"expected pattern /{pattern.pattern}/ "
                                    f"MISSING from {path.name}")
        else:
            for needle in claim.matches:
                if needle in text:
                    problems.append(f"forbidden substring {needle!r} FOUND "
                                    f"in {path.name}")
            for pattern in claim.regexes:
                hit = pattern.search(text)
                if hit:
                    problems.append(f"forbidden pattern /{pattern.pattern}/ "
                                    f"FOUND in {path.name} "
                                    f"(matched {hit.group(0)!r})")

    if not problems:
        return ClaimResult(
            claim, Verdict.VERIFIED,
            f"holds against SDK {sdk_version}")

    scope_hint = (
        f"claim was last verified under SDK {claim.verified_sdk}; this host "
        f"resolves {sdk_version}"
        + (" — likely version drift: re-verify, then update the entry's "
           "prose and its verified-sdk (or version-scope the claim)"
           if sdk_version != claim.verified_sdk else
           " — same SDK version: either the interface changed in place or "
           "the claim was wrong when recorded"))
    return ClaimResult(claim, Verdict.DRIFT,
                       "; ".join(problems) + ". " + scope_hint)


# --- Reporting --------------------------------------------------------------

def run_check(document_path, resolver, out=sys.stdout):
    try:
        text = Path(document_path).read_text()
    except OSError as exc:
        raise HarnessError(f"cannot read {document_path}: {exc}")

    entry_titles, claims, failures, manual = parse_document(text)
    if not entry_titles:
        raise HarnessError(
            f"{document_path} contains no '## ' entries — wrong file?")

    results = [verify_claim(claim, resolver) for claim in claims]

    drift = [r for r in results if r.verdict == Verdict.DRIFT]
    out_of_scope = [r for r in results if r.verdict == Verdict.OUT_OF_SCOPE]
    verified = [r for r in results if r.verdict == Verdict.VERIFIED]

    print(f"SDK drift check over {document_path}", file=out)
    for result in results:
        print(f"  [{result.verdict}] {result.claim.claim_id} "
              f"({result.claim.module}, {result.claim.platform}, "
              f"expect {result.claim.expect}) — {result.detail}", file=out)
        if result.verdict == Verdict.DRIFT:
            print(f"      entry: {result.claim.entry_title!r} "
                  f"(line {result.claim.line})", file=out)
    for failure in failures:
        print(f"  [UNPARSEABLE] entry {failure.entry_title!r} "
              f"line {failure.line}: {failure.reason}", file=out)

    print(f"\n  entries: {len(entry_titles)} total, "
          f"{len(entry_titles) - len(manual)} with machine-checkable claims, "
          f"{len(manual)} manual", file=out)
    if manual:
        print(f"  manual entries were NOT verified by this tool "
              f"(review by hand):", file=out)
        for title in manual:
            print(f"    - {title}", file=out)
    print(f"  claims: {len(claims)} parsed — {len(verified)} verified, "
          f"{len(drift)} drift, {len(out_of_scope)} out of scope for this "
          f"SDK; {len(failures)} unparseable block(s)", file=out)
    if out_of_scope:
        print(f"  out-of-scope claims were NOT verified here — they activate "
              f"when the toolchain reaches their since-sdk", file=out)

    if drift or failures:
        print(f"\nFAIL: the document and the SDK disagree (or a claim is "
              f"unreadable). A red drift check gates a release until the "
              f"assumption is re-verified and the docs updated "
              f"(RELEASING.md).", file=out)
        return EXIT_DRIFT
    print(f"\nOK: every in-scope claim re-verified against the current "
          f"toolchain. This does not verify manual or out-of-scope entries.",
          file=out)
    return EXIT_OK


# --- Self-test --------------------------------------------------------------

FIXTURE_INTERFACE = """\
// fixture swiftinterface — hand-written for the self-test, not Apple's
public struct Foo {
  public init()
}
public struct ToolMode {
  public static let allowed: ToolMode
  public static let disallowed: ToolMode
}
"""

# P52-F3 — the claims that pin the Transcript case lists, and a hand-written
# copy of the 27.2 bodies they pin (spelled as the 27.2 interface spells them:
# `::`-qualified, four-space members, availability lines between cases).
TRANSCRIPT_CASE_CLAIMS = (
    "fm-transcript-entry-cases",
    "fm-transcript-segment-cases",
    "fm-transcript-attachment-cases",
)

TRANSCRIPT_FIXTURE_272 = """\
// fixture swiftinterface — hand-written for the self-test from the 27.2
// (27B52) FoundationModels interface, not Apple's file
extension FoundationModels::Transcript {
  @nonexhaustive public enum Entry : Swift::Sendable, Swift::Identifiable, Swift::Equatable {
    case instructions(FoundationModels::Transcript.FoundationModels::Instructions)
    case prompt(FoundationModels::Transcript.FoundationModels::Prompt)
    case toolCalls(FoundationModels::Transcript.FoundationModels::ToolCalls)
    case toolOutput(FoundationModels::Transcript.FoundationModels::ToolOutput)
    case response(FoundationModels::Transcript.FoundationModels::Response)
    @available(iOS 27.0, macOS 27.0, visionOS 27.0, watchOS 27.0, *)
    @available(tvOS, unavailable)
    case reasoning(FoundationModels::Transcript.FoundationModels::Reasoning)
    @available(iOS 27.2, macOS 27.2, visionOS 27.2, watchOS 27.2, *)
    @available(tvOS, unavailable)
    case data(FoundationModels::Transcript.FoundationModels::DataEntry)
    public static func == (a: FoundationModels::Transcript.FoundationModels::Entry, b: FoundationModels::Transcript.FoundationModels::Entry) -> Swift::Bool
  }
}
extension FoundationModels::Transcript {
  @nonexhaustive public enum Segment : Swift::Sendable, Swift::Identifiable, Swift::Equatable {
    case text(FoundationModels::Transcript.FoundationModels::TextSegment)
    case structure(FoundationModels::Transcript.FoundationModels::StructuredSegment)
    @available(iOS 27.0, macOS 27.0, visionOS 27.0, watchOS 27.0, *)
    @available(tvOS, unavailable)
    case attachment(FoundationModels::Transcript.FoundationModels::AttachmentSegment)
    @available(macOS 26.0, iOS 26.0, watchOS 27.0, visionOS 26.0, *)
    @available(tvOS, unavailable)
    public typealias ID = Swift::String
  }
}
extension FoundationModels::Transcript {
  @nonexhaustive public enum Attachment : Swift::Sendable, Swift::Equatable {
    case image(FoundationModels::Transcript.FoundationModels::ImageAttachment)
    @available(iOS 27.2, macOS 27.2, visionOS 27.2, watchOS 27.2, *)
    @available(tvOS, unavailable)
    case data(FoundationModels::Transcript.FoundationModels::DataAttachment)
    public static func == (a: FoundationModels::Transcript.FoundationModels::Attachment, b: FoundationModels::Transcript.FoundationModels::Attachment) -> Swift::Bool
  }
}
"""

# One removal per claim — each a line that exists in the fixture exactly once.
TRANSCRIPT_REMOVALS = (
    ("fm-transcript-entry-cases",
     "    case prompt(FoundationModels::Transcript.FoundationModels::Prompt)\n"),
    ("fm-transcript-segment-cases",
     "    case structure(FoundationModels::Transcript.FoundationModels::StructuredSegment)\n"),
    ("fm-transcript-attachment-cases",
     "    case image(FoundationModels::Transcript.FoundationModels::ImageAttachment)\n"),
)


def transcript_case_claim_blocks():
    """The real document's Transcript case-list claim blocks, verbatim, keyed
    by claim id — so the self-test replays what CI checks, not a copy."""
    try:
        text = (Path(__file__).resolve().parent.parent / DOCUMENT).read_text()
    except OSError:
        return {}
    blocks = {}
    for match in re.finditer(r"```sdk-check\n(.*?)\n```", text, re.S):
        body = match.group(1)
        claim = re.search(r"^claim: (\S+)$", body, re.M)
        if claim and claim.group(1) in TRANSCRIPT_CASE_CLAIMS:
            blocks[claim.group(1)] = body
    return blocks


def fixture_doc(block):
    return f"""# Platform assumptions (fixture)

## 1. A checkable entry

Prose stays.

```sdk-check
{block}
```

## 2. A manual entry

No claim block on purpose.
"""


def self_test():
    """Prove the check fires. Each case names the property it pins; a guard
    nobody has watched fail is a claim, not a check."""
    failures = []

    def transcript_case(name, doc_text, interface_text, expect_exit,
                        expect_in_output):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "interfaces"
            root.mkdir()
            (root / "FoundationModels.swiftinterface").write_text(interface_text)
            (root / "sdk-version.txt").write_text("27.2\n")
            doc = Path(tmp) / DOCUMENT
            doc.write_text(doc_text)
            import io
            buffer = io.StringIO()
            try:
                code = run_check(doc, SDKResolver(interface_root=str(root)),
                                 out=buffer)
            except HarnessError as exc:
                code = EXIT_HARNESS
                print(f"HARNESS-BROKEN: {exc}", file=buffer)
            output = buffer.getvalue()
            if code != expect_exit or expect_in_output not in output:
                failures.append(f"{name}: expected exit {expect_exit} with "
                                f"{expect_in_output!r}, got {code}\n{output}")
            else:
                print(f"  self-test PASS: {name}")

    def case(name, doc_text, expect_exit, interface_present=True,
             expect_in_output=None, developer_dir=None, interface_root=None,
             sdk_version="26.5"):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            doc = tmp_path / DOCUMENT
            doc.write_text(doc_text)
            if interface_root is None:
                root = tmp_path / "interfaces"
                if interface_present:
                    root.mkdir()
                    (root / "FixtureKit.swiftinterface").write_text(
                        FIXTURE_INTERFACE)
                    (root / "sdk-version.txt").write_text(sdk_version + "\n")
                resolver_root = str(root)
            else:
                resolver_root = interface_root
            import io
            buffer = io.StringIO()
            try:
                resolver = SDKResolver(developer_dir=developer_dir,
                                       interface_root=resolver_root)
                code = run_check(doc, resolver, out=buffer)
            except HarnessError as exc:
                code = EXIT_HARNESS
                print(f"HARNESS-BROKEN: {exc}", file=buffer)
            output = buffer.getvalue()
            if code != expect_exit:
                failures.append(f"{name}: expected exit {expect_exit}, "
                                f"got {code}\n{output}")
            elif expect_in_output and expect_in_output not in output:
                failures.append(f"{name}: expected output to contain "
                                f"{expect_in_output!r}\n{output}")
            else:
                print(f"  self-test PASS: {name}")

    accurate_present = ("claim: fixture-foo-present\nmodule: FixtureKit\n"
                        "verified-sdk: 26.5\nexpect: present\n"
                        "match: public struct Foo")
    case("an accurate present-claim passes",
         fixture_doc(accurate_present), EXIT_OK, expect_in_output="VERIFIED")

    lying_absent = ("claim: fixture-foo-absent\nmodule: FixtureKit\n"
                    "verified-sdk: 26.5\nexpect: absent\n"
                    "match: public struct Foo")
    case("a fixture asserting a present symbol is absent FAILS",
         fixture_doc(lying_absent), EXIT_DRIFT, expect_in_output="DRIFT")

    missing_symbol = ("claim: fixture-bar-present\nmodule: FixtureKit\n"
                      "verified-sdk: 26.5\nexpect: present\n"
                      "match: public struct Bar")
    case("a present-claim whose symbol is gone FAILS",
         fixture_doc(missing_symbol), EXIT_DRIFT, expect_in_output="MISSING")

    accurate_absent = ("claim: fixture-bar-absent\nmodule: FixtureKit\n"
                       "verified-sdk: 26.5\nexpect: absent\n"
                       "match: public struct Bar")
    case("an accurate absent-claim passes",
         fixture_doc(accurate_absent), EXIT_OK, expect_in_output="VERIFIED")

    shape_regex = ("claim: fixture-mode-shape\nmodule: FixtureKit\n"
                   "verified-sdk: 26.5\nexpect: present\n"
                   "match: public struct ToolMode\n"
                   r"regex: static let (allowed|disallowed): ToolMode")
    case("a regex shape-claim verifies",
         fixture_doc(shape_regex), EXIT_OK, expect_in_output="VERIFIED")

    unknown_key = ("claim: fixture-typo\nmodule: FixtureKit\n"
                   "verified-sdk: 26.5\nexpect: present\n"
                   "matches: public struct Foo")
    case("an unparseable block (typo'd key) is reported, never skipped",
         fixture_doc(unknown_key), EXIT_DRIFT,
         expect_in_output="UNPARSEABLE")

    missing_field = ("claim: fixture-no-sdk\nmodule: FixtureKit\n"
                     "expect: present\nmatch: public struct Foo")
    case("a block missing verified-sdk is refused — that field's absence is "
         "what caused both historical errors",
         fixture_doc(missing_field), EXIT_DRIFT,
         expect_in_output="verified-sdk")

    duplicate = fixture_doc(accurate_present) + f"""
```sdk-check
{accurate_present}
```
"""
    case("a duplicate claim id is refused",
         duplicate, EXIT_DRIFT, expect_in_output="duplicate claim id")

    newer = ("claim: fixture-future\nmodule: FixtureKit\n"
             "verified-sdk: 27.0\nsince-sdk: 27.0\nexpect: present\n"
             "match: public struct Shipped27")
    case("a since-sdk claim newer than this SDK is out of scope, not green-"
         "verified and not a failure",
         fixture_doc(newer), EXIT_OK, expect_in_output="OUT-OF-SCOPE")

    vanished = ("claim: fixture-module-gone\nmodule: GoneKit\n"
                "verified-sdk: 26.5\nexpect: absent\nmatch: anything")
    case("a vanished module is drift even for an absent-claim (fail closed)",
         fixture_doc(vanished), EXIT_DRIFT,
         expect_in_output="no public swiftinterface")

    stale_absent = ("claim: fixture-future-absent\nmodule: FixtureKit\n"
                    "verified-sdk: 27.0\nexpect: absent\n"
                    "match: public struct Bar")
    case("an absence claim verified under a newer SDK than this host is out of "
         "scope, never a false VERIFIED — a stale --sdk-path cannot go green",
         fixture_doc(stale_absent), EXIT_OK, sdk_version="26.5",
         expect_in_output="OUT-OF-SCOPE")

    case("an unparseable resolved SDK version is HARNESS-BROKEN, never scoped "
         "away silently",
         fixture_doc(accurate_present), EXIT_HARNESS, sdk_version="26.5b4",
         expect_in_output="not a dotted version")

    case("an unqueryable interface root is HARNESS-BROKEN, never green",
         fixture_doc(accurate_present), EXIT_HARNESS,
         interface_root="/nonexistent/tainlock-self-test",
         expect_in_output="HARNESS-BROKEN")

    # P52-F3: the Transcript case-list claims, replayed VERBATIM from the
    # real document against a hand-written copy of the 27.2 enum bodies.
    # The accurate copy must verify (so the removals below cannot pass
    # vacuously), and each copy with ONE case removed must fire its claim —
    # the removal shape is P52-F1 exactly (beta 4's `Segment.custom` gone in
    # 27.2), and nothing watched for it. A claim missing from the document
    # fails here too: the self-test cannot be satisfied by deleting the
    # claims it exists to prove.
    transcript_claims = transcript_case_claim_blocks()
    for claim_id in TRANSCRIPT_CASE_CLAIMS:
        if claim_id not in transcript_claims:
            failures.append(f"{claim_id}: claim block missing from {DOCUMENT} "
                            f"— the P52-F3 guard has nothing to replay")
    if len(transcript_claims) == len(TRANSCRIPT_CASE_CLAIMS):
        blocks = "\n```\n\n```sdk-check\n".join(
            transcript_claims[c] for c in TRANSCRIPT_CASE_CLAIMS)
        doc = fixture_doc(blocks)
        transcript_case("the real Transcript case-list claims verify against "
                        "an accurate 27.2 fixture", doc,
                        TRANSCRIPT_FIXTURE_272, EXIT_OK, "3 verified, 0 drift")
        for claim_id, removed in TRANSCRIPT_REMOVALS:
            mutated = TRANSCRIPT_FIXTURE_272.replace(removed, "", 1)
            if mutated == TRANSCRIPT_FIXTURE_272:
                failures.append(f"fixture has no line {removed!r} to remove")
                continue
            transcript_case(f"{claim_id} FIRES when one case is removed "
                            f"({removed.strip()})", doc, mutated, EXIT_DRIFT,
                            f"[DRIFT] {claim_id}")
        added = TRANSCRIPT_FIXTURE_272.replace(
            "    case attachment(FoundationModels::Transcript.FoundationModels::AttachmentSegment)\n",
            "    case attachment(FoundationModels::Transcript.FoundationModels::AttachmentSegment)\n"
            "    case custom(any FoundationModels::Transcript.FoundationModels::CustomSegment)\n", 1)
        transcript_case("fm-transcript-segment-cases FIRES when a case is added "
                        "(beta 4's `custom`, the other direction)", doc, added,
                        EXIT_DRIFT, "[DRIFT] fm-transcript-segment-cases")

    manual_only = """# Platform assumptions (fixture)

## 1. Manual entry one

## 2. Manual entry two
"""
    case("a document with only manual entries passes but says so",
         manual_only, EXIT_OK, expect_in_output="2 manual")

    if failures:
        print("\nSELF-TEST FAILURES:")
        for failure in failures:
            print(f"  {failure}")
        return EXIT_DRIFT
    print("\nself-test: all cases behaved as documented")
    return EXIT_OK


# --- Entry point ------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Re-verify PLATFORM_ASSUMPTIONS.md's machine-readable "
                    "claims against the current toolchain's swiftinterfaces.")
    parser.add_argument("--self-test", action="store_true",
                        help="run the fixture suite proving the check fires")
    parser.add_argument("--document", default=None,
                        help=f"path to {DOCUMENT} (default: repo root, "
                             f"resolved relative to this script)")
    parser.add_argument("--developer-dir", default=None,
                        help="DEVELOPER_DIR override — query a different "
                             "Xcode (e.g. a beta) without xcode-select")
    parser.add_argument("--sdk-path", default=None,
                        help="query this SDK directory directly (no xcrun; "
                             "works on an unlicensed beta Xcode); the SDK's "
                             "SDKSettings.plist supplies the version, and a "
                             "platform mismatch with a claim is refused")
    parser.add_argument("--interface-root", default=None,
                        help="fixture mode: resolve <root>/<Module>."
                             "swiftinterface instead of an SDK (self-test "
                             "uses this)")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(self_test())

    document = args.document
    if document is None:
        document = Path(__file__).resolve().parent.parent / DOCUMENT

    try:
        resolver = SDKResolver(developer_dir=args.developer_dir,
                               interface_root=args.interface_root,
                               sdk_path=args.sdk_path)
        sys.exit(run_check(document, resolver))
    except HarnessError as exc:
        print(f"HARNESS-BROKEN: {exc}", file=sys.stderr)
        print("The toolchain could not be queried; the assumptions were NOT "
              "verified. This is not a pass.", file=sys.stderr)
        sys.exit(EXIT_HARNESS)


if __name__ == "__main__":
    main()
