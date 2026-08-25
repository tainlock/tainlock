#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tainlock governance-doc citation guard (F-16).

AUDIT_REPORT_P42.md F-16 found five documents saying "Assurance TLK001/002 are
the best-effort backstop" for a failure those two rules structurally cannot
see. Nothing was wrong with the rules and nothing was wrong with the ledger's
DETAIL — ASSUMPTIONS.md B11 says "None of these see a transport that was
simply never declared" — the claim was correct once and then flattened into a
reassuring summary in five places. That is a class, not an incident: **a
citation that reads as coverage but is not.** This guard attacks the class
from the two directions a script can actually decide.

**Check 0 — a code may be cited as PROPOSED, and only while it stays that
way.** `PROPOSED_CODES` names reserved-but-unimplemented rules, with the
reason. Such a code is exempt from check 1 — an honest ledger row does say
"static rule TLKA008 is proposed, not built" — but the guard asserts it is
genuinely not wired as a live rule, so the exemption cannot outlive the
proposal.

**Check 1 — every cited code exists and is exercised.** Every `TLKnnn` /
`TLKAnnn` / `TLKMnnn` reference in THREAT_MODEL.md, COMPLIANCE.md,
ASSUMPTIONS.md and REGISTER.md must name a code that appears in `Sources/`
(it is real) AND in `Tests/` (something exercises it). A doc that cites a
deleted rule, a typo'd code, or a diagnostic nothing tests is asserting
coverage nobody checks.

**Check 2 — a summary may not promise what its own detail denies.** For each
ASSUMPTIONS.md entry, if the detail's `**Compensating control**` paragraph
denies coverage ("none", "no ... is proposed", "none of these see"), the
summary table's mitigation cell for that id must say so too. This is F-16's
exact mechanism, stated mechanically: B11's summary read "TLK001/002
(best-effort)" while its detail four hundred lines below read "None of these
see a transport that was simply never declared." Both rows still exist; now
they cannot disagree in that direction.

**Why the GENERAL form was not attempted.** The prompt's general form is
"fail when a documented limit or mitigation cell names a TLK code that has no
test exercising *the specific condition being claimed*." That is not
mechanically decidable: it needs the claim in a doc cell and the condition a
test exercises to be compared as *meanings*, and the only tools available for
that are a natural-language matcher (which would be a heuristic that
fabricates verdicts about security coverage) or a hand-maintained claim→test
mapping (which is one more artifact that can go stale in exactly the way this
guard exists to catch — a mapping nobody re-derives IS the flattened
summary). Principle 1's spirit applies to the tooling too: a guard that
guesses is worse than a narrower guard that decides.

**What this therefore does NOT catch, stated plainly.** A code that exists,
is tested, and is cited for a condition it cannot detect passes check 1 —
which is F-16 itself, if F-16 had been introduced without the detail row
contradicting it. Check 2 catches the sub-case where the repository already
contains the accurate statement elsewhere, which is the sub-case F-16 was.
The residue is a human review obligation and is named here rather than
implied: when you cite a TLK code as a mitigation, say what failure it
backstops, and check that is the failure in the cell.

This is TOOLING, never a runtime security decision.

Usage:
  Scripts/check-assurance-citations.py               # check this checkout
  Scripts/check-assurance-citations.py --self-test   # prove the guard fires
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

DOCS = ("THREAT_MODEL.md", "COMPLIANCE.md", "ASSUMPTIONS.md", "REGISTER.md")

# Codes that are RESERVED and deliberately unimplemented. A doc may cite one —
# an honest ledger row says "static rule TLKA008 is proposed, not built" — but
# it must not be citable as coverage, so each entry carries the reason and the
# guard asserts the code is genuinely NOT wired as a live rule. The moment
# someone implements it, the assertion below fails and they must move it out of
# this table, at which point check 1's "must be tested" rule applies. That
# ratchet is the point: a proposal cannot quietly become a citation.
#
# This table exists because the guard's own first run on B20 flagged TLKA008 —
# correctly. The fix is to make "proposed" a thing the guard understands, not
# to loosen the rule that a cited code must be real and tested.
PROPOSED_CODES = {
    "TLKA008": (
        "a trapping/blocking TainlockHost conformer (F-19). Design in "
        "Sources/TainlockAuditCore/TLKA008-PROPOSAL.md; the contract it would "
        "enforce is documented on the protocol; ASSUMPTIONS B20 records the gap"
    ),
}

# `case foo = "TLKA008"` — how a live rule declares its code. A reserved code
# appearing this way is implemented, whatever the table says.
def wired_as_rule(root: Path, code: str) -> bool:
    out = subprocess.run(
        ["git", "-C", str(root), "grep", "-l", "-E", f'= *"{code}"', "--", "*.swift"],
        capture_output=True, text=True).stdout
    return bool(out.strip())

# TLK001 (Assurance) / TLKA001 (audit-tool lint) / TLKM001 (macro diagnostic).
CODE = re.compile(r"\bTLK[AM]?\d{3}\b")

# A "TLK001/002" citation names two codes; the second is written bare.
PAIR = re.compile(r"\b(TLK[AM]?)(\d{3})((?:/\d{3})+)\b")

# `| B11 | claim | DIRECTION | mitigation |` in the Summary table.
SUMMARY_ROW = re.compile(r"^\|\s*(?:\*\*)?([A-F]\d{1,2})(?:\*\*)?\s*\|(.*)\|\s*$")

# `#### B11 — Every model handoff is routed through guardHandoff`
DETAIL_HEAD = re.compile(r"^#{3,4}\s+([A-F]\d{1,2})\s+[—-]")

CONTROL_FIELD = re.compile(r"^\*\*Compensating control\*\*\s*[—-]\s*(.*)$")

# Phrases in which a detail paragraph DENIES that anything covers the gap.
# Deliberately literal: a fuzzy matcher here would invent verdicts about
# security coverage, which is the one thing this repository's tooling does not do.
DENIALS = (
    "none of these",
    "none beyond",
    "honestly none",
    "none —",
    "none -",
    "none in-process",
    "is proposed",          # "...and no 'bare model used' heuristic is proposed"
    "there is no runtime signal",
    "no such check",
)

# What a summary cell must contain to count as carrying the same denial.
DENIAL_MARKERS = ("none", "no assurance", "no check", "no runtime signal")


def expand_codes(text: str):
    """Codes cited in `text`, expanding the `TLK001/002` shorthand."""
    found = set(CODE.findall(text))
    for prefix, first, rest in PAIR.findall(text):
        found.add(prefix + first)
        for tail in rest.strip("/").split("/"):
            found.add(prefix + tail)
    return found


def codes_in_tree(root: Path, subdir: str):
    """Codes appearing in tracked Swift sources under `subdir`."""
    out = subprocess.run(
        ["git", "-C", str(root), "grep", "-hoE", r"TLK[AM]?[0-9]{3}", "--", f"{subdir}/*.swift"],
        capture_output=True, text=True).stdout
    return set(out.split())


def parse_assumptions(text: str):
    """(summary mitigation cell, detail compensating-control text) per id."""
    summary, detail = {}, {}
    for line in text.splitlines():
        row = SUMMARY_ROW.match(line)
        if row and row.group(1) not in summary:
            cells = [c.strip() for c in row.group(2).split("|")]
            if cells:
                summary[row.group(1)] = cells[-1]
    current = None
    collecting = False
    for line in text.splitlines():
        head = DETAIL_HEAD.match(line)
        if head:
            current, collecting = head.group(1), False
            continue
        if current is None:
            continue
        field = CONTROL_FIELD.match(line)
        if field:
            detail[current] = field.group(1)
            collecting = True
            continue
        if collecting:
            if line.startswith("**") or line.startswith("#"):
                collecting = False
            elif line.strip():
                detail[current] += " " + line.strip()
    return summary, detail


def check_citations(cited, in_sources, in_tests, proposed=None, is_wired=None):
    proposed = PROPOSED_CODES if proposed is None else proposed
    failures = []
    for code in sorted(cited):
        if code in proposed:
            # Cited but reserved. The only thing to assert is that it is still
            # unimplemented — a code that got built while sitting in this table
            # would be exempt from the tested-ness rule for no reason.
            if is_wired is not None and is_wired(code):
                failures.append(
                    f"{code} is listed as PROPOSED but is wired as a live rule in "
                    f"Sources/ — remove it from PROPOSED_CODES so the "
                    f"exists-and-is-tested rule applies to it")
            continue
        if code not in in_sources:
            failures.append(
                f"{code} is cited in the governance docs but appears nowhere in "
                f"Sources/ — a citation naming a rule that does not exist reads "
                f"as coverage and is none")
        elif code not in in_tests:
            failures.append(
                f"{code} is cited in the governance docs and exists in Sources/, "
                f"but nothing under Tests/ exercises it — the docs promise a check "
                f"no test has watched fire")
    return failures


def check_summary_agreement(summary, detail):
    failures = []
    for ident, control in sorted(detail.items()):
        low = control.lower()
        if not any(phrase in low for phrase in DENIALS):
            continue
        cell = summary.get(ident)
        if cell is None:
            failures.append(
                f"ASSUMPTIONS.md {ident}: the detail denies coverage but the id has "
                f"no summary row — the ledger's summary is what most readers see")
            continue
        if not any(marker in cell.lower() for marker in DENIAL_MARKERS):
            failures.append(
                f"ASSUMPTIONS.md {ident}: the Compensating-control detail denies that "
                f"anything covers this gap, but the summary row promises "
                f"`{cell[:90]}` — this is F-16's mechanism: a precise limit stated "
                f"once and flattened where it is summarized")
    return failures


def run_check(root: Path):
    cited = set()
    for name in DOCS:
        cited |= expand_codes((root / name).read_text(encoding="utf-8"))
    failures = check_citations(cited, codes_in_tree(root, "Sources"),
                               codes_in_tree(root, "Tests"),
                               is_wired=lambda code: wired_as_rule(root, code))
    summary, detail = parse_assumptions((root / "ASSUMPTIONS.md").read_text(encoding="utf-8"))
    if not summary or not detail:
        failures.append("ASSUMPTIONS.md: parsed no summary rows or no detail entries — "
                        "the structure moved and this guard is checking nothing")
    failures += check_summary_agreement(summary, detail)
    if failures:
        print("governance-doc citation guard FAILED:\n")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"governance-doc citations: {len(cited)} codes cited across {len(DOCS)} docs, "
          f"all real and exercised; {len(detail)} assumption details agree with their "
          f"summary rows.")
    return 0


def self_test():
    """Prove the guard fires. A guard nobody has watched fail is a claim."""
    failures = []

    def expect(name, condition):
        if not condition:
            failures.append(name)

    # Citation extraction, including the `TLK001/002` shorthand F-16 was written in.
    expect("plain code found", expand_codes("see TLK009") == {"TLK009"})
    expect("pair shorthand expands",
           expand_codes("Assurance TLK001/002 are the backstop") == {"TLK001", "TLK002"})
    expect("triple shorthand expands",
           expand_codes("TLKA005/006/007") == {"TLKA005", "TLKA006", "TLKA007"})
    expect("macro prefix kept", expand_codes("TLKM107") == {"TLKM107"})
    expect("a non-code is not a code", expand_codes("TLK12 and TLKX001") == set())

    # Check 1's two failure modes, and its clean case.
    sources, tests = {"TLK001", "TLK002", "TLKM107"}, {"TLK001", "TLK002"}
    expect("a cited code that exists nowhere fails",
           any("appears nowhere in Sources/" in f
               for f in check_citations({"TLK999"}, sources, tests)))
    expect("a cited code nothing tests fails",
           any("nothing under Tests/ exercises it" in f
               for f in check_citations({"TLKM107"}, sources, tests)))
    expect("a real, tested code passes",
           check_citations({"TLK001", "TLK002"}, sources, tests) == [])

    # A RESERVED code may be cited and is exempt from the tested-ness rule...
    reserved = {"TLKA008": "proposed, not built"}
    expect("a proposed code may be cited",
           check_citations({"TLKA008"}, sources, tests, proposed=reserved,
                           is_wired=lambda _: False) == [])
    # ... but only while it stays unimplemented. Build it and the exemption
    # must be removed, or it would dodge the tested-ness rule forever.
    expect("a proposed code that got implemented fails",
           any("wired as a live rule" in f for f in
               check_citations({"TLKA008"}, sources, tests, proposed=reserved,
                               is_wired=lambda _: True)))
    # An unlisted code gets no exemption.
    expect("an unlisted code is still judged",
           check_citations({"TLKA009"}, sources, tests, proposed=reserved,
                           is_wired=lambda _: False) != [])

    # Check 2 — the F-16 shape, replayed as it actually read before the fix.
    flattened = (
        "| B11 | Every model handoff is routed through `guardHandoff` | OPEN | "
        "TLK001/002 (best-effort); `requiresOnDeviceOnly` preemption |\n"
        "\n"
        "#### B11 — Every model handoff is routed through `guardHandoff`\n"
        "\n"
        "**Direction** — OPEN.\n"
        "\n"
        "**Compensating control** — `Assurance` TLK001/002 flag network I/O with\n"
        "no declared external effect (both best-effort). None of these see a\n"
        "transport that was simply never declared.\n"
        "\n"
        "**Source** — somewhere.\n"
    )
    summary, detail = parse_assumptions(flattened)
    expect("summary row parsed", "B11" in summary)
    expect("detail control parsed and multi-line", "None of these see" in detail.get("B11", ""))
    expect("the pre-fix F-16 text fails",
           any("F-16's mechanism" in f for f in check_summary_agreement(summary, detail)))

    # ... and the corrected text passes, so nothing above passes vacuously.
    corrected = flattened.replace(
        "| OPEN | TLK001/002 (best-effort); `requiresOnDeviceOnly` preemption |",
        "| OPEN | **none detects a bypassed transport**; `requiresOnDeviceOnly` preemption |")
    summary, detail = parse_assumptions(corrected)
    expect("the corrected text passes", check_summary_agreement(summary, detail) == [])

    # A detail that claims real coverage is not forced to say "none".
    covered = (
        "| B3 | Media extraction is faithful | DETECTION | unconditional taint |\n"
        "#### B3 — Media extraction is faithful\n"
        "**Compensating control** — every media ingest is tainted `.untrusted`.\n")
    summary, detail = parse_assumptions(covered)
    expect("a genuinely covered assumption is not flagged",
           check_summary_agreement(summary, detail) == [])

    # A denial with no summary row at all is also a failure.
    orphan = ("#### B99 — Something\n"
              "**Compensating control** — honestly none beyond documentation.\n")
    summary, detail = parse_assumptions(orphan)
    expect("a denial with no summary row fails",
           any("no summary row" in f for f in check_summary_agreement(summary, detail)))

    # Degenerate input: the parser reports, it never hangs or raises.
    try:
        for text in ["|" * 100_000, "#### B1 —\n" * 20_000, "**Compensating control** —",
                     "‮#### B1 — x\n", "| B1 |" + "x" * 200_000 + "|"]:
            parse_assumptions(text)
            expand_codes(text)
    except Exception as error:  # noqa: BLE001 — the assertion is "never raises"
        failures.append(f"degenerate input raised {error!r}")

    if failures:
        print("governance-doc citation guard self-test FAILED:")
        for name in failures:
            print(f"  {name}")
        return 1
    print("governance-doc citation guard self-test passed.")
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
