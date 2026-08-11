#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sentinel documentation link guard.

Asserts that every RELATIVE link in the tracked Markdown docs points at a file
git actually tracks, so the governance/audit reading path (AUDIT_GUIDE.md →
REGISTER.md → ASSUMPTIONS.md → …) can never silently dangle.

The invariants, each proven by --self-test before the real check runs in CI:

  1. Every relative link target in a tracked .md file resolves — after
     %-decoding, `<...>` unwrapping, and dropping a `#fragment` — to a path in
     `git ls-files` (file, or directory containing a tracked file). The git
     index is the authority, NOT the local filesystem: gitignored generated
     twins (scorecard.json, benchmark-results.json, …) exist locally but not
     in a fresh checkout, and the index is case-exact where APFS is not, so a
     casing typo that "works on my machine" still fails here.
  2. A relative target escaping the repository root (`../…`) fails.
  3. Links inside fenced code blocks and inline code spans are NOT judged —
     they are examples, not navigation.
  4. Hostile or degenerate text (unbalanced brackets, pathological Unicode,
     very long lines) is scanned in bounded linear passes; the checker
     reports, it never hangs or crashes.
  5. A Markdown file that does not decode as UTF-8 is itself a failure
     (fail closed — an unreadable doc cannot be declared link-clean).

Honest limits, stated rather than implied: external URLs (any scheme:) and
mailto: are SKIPPED — fetching them would make CI nondeterministic; fragment
anchors are NOT validated against headings (`file.md#gone` passes if file.md
is tracked); only inline `[text](target)` links are parsed — reference-style
definitions are out of scope. This script is TOOLING, not runtime code: it
never enters a security decision.

Usage:
  Scripts/check-doc-links.py               # check this checkout
  Scripts/check-doc-links.py --self-test   # prove the guard fires
"""

import argparse
import posixpath
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path

# One link per match, non-greedy, no nesting: linear on hostile input.
INLINE_LINK = re.compile(r"!?\[[^\]]*\]\(([^()\s]*(?:\([^()\s]*\))?[^()\s]*)\)")
INLINE_CODE = re.compile(r"`[^`]*`")
FENCE = re.compile(r"^\s*(```|~~~)")
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def link_targets(text: str):
    """Yield raw link targets from Markdown, skipping fenced/inline code."""
    in_fence = False
    for line in text.splitlines():
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for match in INLINE_LINK.finditer(INLINE_CODE.sub("`code`", line)):
            yield match.group(1)


def resolve(target: str, md_path: str):
    """Return (kind, resolved) where kind is 'skip', 'path', or 'invalid'."""
    dest = target.strip()
    if dest.startswith("<") and dest.endswith(">"):
        dest = dest[1:-1]
    if not dest or dest.startswith("#"):
        return ("skip", "")  # in-page anchor; heading targets are out of scope
    if SCHEME.match(dest):
        return ("skip", "")  # external URL / mailto — never fetched
    dest = urllib.parse.unquote(dest.split("#", 1)[0])
    if not dest:
        return ("skip", "")
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(md_path), dest))
    if joined == ".." or joined.startswith("../"):
        return ("invalid", dest)
    return ("path", joined)


def check_markdown(md_path: str, text: str, tracked: set):
    """Return violations for one file as (target, reason) pairs."""
    tracked_dirs = {posixpath.dirname(p) for p in tracked if posixpath.dirname(p)}
    violations = []
    for target in link_targets(text):
        kind, resolved = resolve(target, md_path)
        if kind == "skip":
            continue
        if kind == "invalid":
            violations.append((target, "escapes the repository root"))
            continue
        candidate = resolved.rstrip("/") if resolved != "/" else resolved
        if candidate in tracked or candidate in tracked_dirs or candidate == ".":
            continue
        violations.append((target, f"{resolved!r} is not a git-tracked file or directory"))
    return violations


def run_check(root: Path) -> int:
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        check=True, capture_output=True,
    ).stdout
    tracked = {p.decode("utf-8") for p in out.split(b"\0") if p}
    md_files = sorted(p for p in tracked if p.endswith(".md"))
    failures = []
    for rel in md_files:
        path = root / rel
        if not path.exists():  # tracked but deleted in the working tree
            continue
        try:
            text = path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            failures.append((rel, "(file)", "not valid UTF-8"))
            continue
        for target, reason in check_markdown(rel, text, tracked):
            failures.append((rel, target, reason))
    if failures:
        print(f"doc-link check FAILED ({len(failures)} broken links):")
        for rel, target, reason in failures:
            print(f"  {rel}: [{target}] {reason}")
        return 1
    print(f"doc-link check passed ({len(md_files)} Markdown files).")
    return 0


# ---------------------------------------------------------------------------
# Self-test: every invariant, exercised on hostile inputs. CI runs this BEFORE
# the real check — a guard nobody has watched fail is a claim.
# ---------------------------------------------------------------------------

def self_test() -> int:
    failures = []

    def expect(name, cond):
        if not cond:
            failures.append(name)

    tracked = {"README.md", "docs/GUIDE.md", "Scripts/sign-release.sh", "A B.md"}

    def broken(md_path, text):
        return check_markdown(md_path, text, tracked)

    # Invariant 1: resolution against the tracked set, case-exact.
    expect("valid link passes", not broken("README.md", "[g](docs/GUIDE.md)"))
    expect("missing target fails", broken("README.md", "[g](docs/MISSING.md)"))
    expect("case mismatch fails", broken("README.md", "[g](docs/guide.md)"))
    expect("untracked-but-local name fails", broken("README.md", "[g](scorecard.json)"))
    expect("directory link passes", not broken("README.md", "[s](Scripts/)"))
    expect("relative-from-subdir passes", not broken("docs/GUIDE.md", "[r](../README.md)"))
    expect("fragment is dropped, file judged",
           not broken("README.md", "[g](docs/GUIDE.md#anything)"))
    expect("percent-encoded space resolves", not broken("README.md", "[a](A%20B.md)"))
    expect("angle-bracketed target resolves", not broken("README.md", "[a](<A B.md>)"))

    # Invariant 2: escaping the repository root fails.
    expect("root escape fails", broken("README.md", "[x](../secrets.md)"))

    # Invariant 3: code is not navigation.
    expect("fenced block ignored",
           not broken("README.md", "```\n[x](nope.md)\n```\n"))
    expect("inline code span ignored", not broken("README.md", "`[x](nope.md)`"))
    expect("link after code span still judged",
           broken("README.md", "`ok` then [x](nope.md)"))

    # Skips: external URLs, mailto, bare anchors.
    for name, text in [
        ("https skipped", "[x](https://example.com/missing)"),
        ("mailto skipped", "[x](mailto:security@example.com)"),
        ("anchor skipped", "[x](#local-heading)"),
        ("image url skipped", "![x](https://example.com/img.png)"),
    ]:
        expect(name, not broken("README.md", text))

    # Invariant 4: hostile/degenerate input completes and never raises.
    hostile = [
        "[" * 10_000,
        "]" * 10_000 + "(x)" * 5_000,
        "[a](" + "b" * 100_000 + ")",
        "[\u200b\u202e\u0301](docs/GUIDE.md)",  # zero-width, bidi override, bare combining mark
        "[a](docs/GUIDE.md" + ")" * 5_000,
        "```",  # unterminated fence
    ]
    try:
        for text in hostile:
            check_markdown("README.md", text, tracked)
    except Exception as error:  # noqa: BLE001 — the assertion is "never raises"
        failures.append(f"hostile input raised {error!r}")

    if failures:
        print("doc-link guard self-test FAILED:")
        for name in failures:
            print(f"  {name}")
        return 1
    print("doc-link guard self-test passed.")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", nargs="?", default=".", help="repository root")
    parser.add_argument("--self-test", action="store_true", help="prove the guard fires on violations")
    args = parser.parse_args()
    if args.self_test:
        sys.exit(self_test())
    sys.exit(run_check(Path(args.root).resolve()))


if __name__ == "__main__":
    main()
