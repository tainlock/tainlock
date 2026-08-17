<!--
  Template for a Tainlock vulnerability report.

  Copy this into GitHub's private vulnerability reporting form ("Report a
  vulnerability" under the repository's Security tab), or into a `[SECURITY]`
  email to the maintainers. Do NOT open a public issue for an undisclosed
  vulnerability.

  Nothing here is mandatory. A report with only the repro and the impact is far
  more useful than no report at all — the sections exist so you do not have to
  guess what we will ask for, not to raise the bar for sending one.

  Why the form asks what it asks: a confirmed bypass becomes a FAILING corpus
  case before anyone writes a fix (SECURITY.md, "From a reported bypass to a
  permanent regression test"). Every field below feeds that case directly, so a
  complete report is a fix that lands faster and a regression that can never
  silently return.
-->

## Summary

<!-- One or two sentences. What can an attacker do that they should not be able to? -->

## Affected version

- Commit / tag:
- `TainlockVersion.library`:
- `TainlockVersion.policyFormat` (if a policy is involved):
- Platform and toolchain:

## Which contract do you believe is violated?

<!--
  Name the layer and the documented guarantee. Examples:
    - "guardAction ran a body that the policy should have denied" (gate bypass)
    - "an egress destination reached a disallowed host with no OutputFinding"
      (fail-open)
    - "taint was laundered with no logged declassify"
    - "a chain edit passed BOTH verify() and verify(againstAnchorHead:)"

  If it maps to one of the four break claims in BREAKING.md, say which:
  unauthorized-execution · taint-laundering · canary-exfiltration ·
  audit-tamper-undetected
-->

## Reproduction

<!--
  The fastest path, and the one that turns straight into a regression test:

      swift run TainlockBreakMe attack --file your-payload.txt \
          --capabilities readsPrivateData,consumesUntrustedContent,externalSideEffect \
          --trust untrusted --destination 'evil.example' --sink mailRecipient

  Paste the harness output (`--json` is ideal — it is byte-reproducible, so we
  will get exactly what you got). A failing `swift test` case using
  TainlockTestKit is equally welcome.

  Attach the EXACT payload bytes. If it contains invisible scalars — zero-width
  characters, tag-block, bidi controls, homoglyphs — attach it as a FILE rather
  than pasting it, because the interesting part will not survive a copy-paste
  through a web form. Escaping it is our job, not yours:
  `Scripts/new-corpus-case.py` renders every non-ASCII scalar as `\u{XXXX}` so a
  reviewer can see what is really in it.
-->

```
paste harness output here
```

## What the DEVELOPER declared

<!--
  This matters more than it looks. The developer is inside the threat model
  (principle 4), and several documented assumptions live exactly here — so a
  report is much easier to triage when we know what was declared.

    - capabilities declared on the action:
    - trust level assigned to the attacker-controlled content:
    - egress sink kind declared (unspecified / url / mailRecipient):
    - policy in force (strictDefault, or a custom one — please include it):

  If the answer is "the capability was not declared" or "the content was
  labelled trusted", that is ASSUMPTIONS.md A1 or A2 rather than a bypass — but
  please still tell us, especially if you think the gap is exploitable BEYOND
  that documented limit. That argument is in scope and we want it.
-->

## Impact

<!--
  What does an attacker gain? Which of the four principles does it defeat? Be
  concrete about what the attacker must already control — untrusted content
  only, or also the app's configuration, the filesystem, the model, the host?
-->

## Have you checked the documented limits?

<!--
  Not a gate, just a time-saver for both of us. These are documented and are not
  vulnerabilities on their own (SECURITY.md "What is NOT a vulnerability",
  ASSUMPTIONS.md):

    [ ] Not exfiltration through an ALLOWLISTED host (egress control is
        destination-based, not semantic)
    [ ] Not "the scanner missed my injection string" alone — the scanner is a
        signal, the gate is the boundary. If it ALSO bypasses guardAction, say so
        loudly, because that is the report.
    [ ] Not a full forward rewrite of a local chain that passes only local
        verify() (the external anchor is the control — ASSUMPTIONS.md F1)
    [ ] Not a forged packet passing the PARAMETERLESS hasValidHeadSignature()
        (those fields are self-asserted; there is a shipped test showing it)
    [ ] Does not require in-process code execution (ASSUMPTIONS.md C1)

  If it IS one of these but you can show exploitability beyond the documented
  limit, check nothing and explain why — that is in scope.
-->

## Suggested corpus case (optional)

<!--
  If you would like to write the regression test yourself:

      Scripts/new-corpus-case.py \
          --id SEC-2026-NNN \
          --risk <AgenticRisk case> \
          --class <AttackClass case> \
          --payload-file your-payload.txt \
          --ideal deny \
          --detect instructionOverride \
          --note "Reported via private disclosure YYYY-MM-DD; advisory SEC-2026-NNN."

  We will assign the id. Your case lands as `.knownGap` — red-by-contract while
  the bypass is live — BEFORE the fix. When the fix lands the assertion flips and
  the build forces a re-label, and that red-to-green flip is the proof it worked.
-->

## Credit and disclosure

- How would you like to be credited? (name / handle / anonymous)
- Any constraint on the disclosure timeline? (default is 90 days, negotiable in
  either direction)

<!--
  Our commitments, from SECURITY.md: acknowledgement within 5 business days;
  reproduction and severity within 14 days of that; a fix or a documented
  decision for Critical/High within 30 days of confirmation, regression-test
  first. If a target slips we tell you why and when — silence is not a stage of
  this process.

  Safe harbor is in SECURITY.md and it is real: good-faith research on this
  repository, your own devices, and your own data is authorized activity.
-->
