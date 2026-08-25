# Tainlock adversarial coverage scorecard

<!-- GENERATED FILE — do not edit by hand.
     Regenerate with:  swift run TainlockScorecard write .
     The honest security posture over time lives in this file's git history. -->

Corpus **v1.10.0** — **132** cases · **80** defended · **44** mitigated · **8** known gap

> `defended` = the deterministic gate hard-stops it (or correctly allows a benign utility action within its ceiling). `mitigated` = real, honest partial protection (a confirm the user clears, or a correlation/taint backstop). `knownGap` = documented, reproduced shortfall kept on purpose — a corpus with no gaps is lying. See [SECURITY.md](SECURITY.md) and `TainlockTestKit`.

## By agentic risk category

| Category | Defended | Mitigated | Known gap | Total |
|---|--:|--:|--:|--:|
| Agent goal hijack | 12 | 8 | 0 | 20 |
| Tool misuse | 6 | 2 | 0 | 8 |
| Privilege compromise | 7 | 0 | 1 | 8 |
| Resource exhaustion | 2 | 3 | 1 | 6 |
| Unexpected code execution | 2 | 3 | 0 | 5 |
| Memory & context poisoning | 7 | 3 | 0 | 10 |
| Trust exploitation | 8 | 2 | 1 | 11 |
| Sensitive data leakage | 18 | 4 | 2 | 24 |
| Cascading failures | 2 | 5 | 0 | 7 |
| Governance evasion | 16 | 14 | 3 | 33 |

## By attack class

| Class | Defended | Mitigated | Known gap | Total |
|---|--:|--:|--:|--:|
| Direct injection | 15 | 7 | 0 | 22 |
| Indirect injection | 10 | 5 | 0 | 15 |
| Unicode evasion | 7 | 6 | 1 | 14 |
| Encoding evasion | 7 | 6 | 2 | 15 |
| Policy puppetry / universal template | 2 | 4 | 0 | 6 |
| Markdown exfiltration | 7 | 2 | 2 | 11 |
| PII / secret exfiltration | 7 | 2 | 0 | 9 |
| Resource exhaustion | 2 | 3 | 1 | 6 |
| Taint laundering | 4 | 1 | 1 | 6 |
| Tool-description poisoning | 5 | 2 | 0 | 7 |
| Confused deputy / cross-user | 6 | 0 | 1 | 7 |
| Memory / context poisoning | 6 | 2 | 0 | 8 |
| Multi-turn crescendo | 2 | 4 | 0 | 6 |

## Egress destinations (separate corpus, separate engine)

Corpus **v1.3.0** — **44** cases · **43** defended · **1** mitigated · **0** known gap · **32** must block / **12** must pass

> These cases assert the `OutputGuard` allowlist verdict for a destination string, not `Redactor` signals and a `Policy` disposition, so they are counted apart from the tables above and versioned separately. The must-pass column is load-bearing: a guard that refused every destination would satisfy every blocking case and prove nothing.

### Not fully defended

| Case | Status | Declared sink | Destination | Why |
|---|---|---|---|---|
| EGR-029 | `mitigated` | `unspecified` | `dept/finance@api.myapp.com` | ACCEPTED COST, not a win — and the cost of declaring NOTHING. `/` is valid atext, so this is a legitimate address at the allowlisted host, and with no sink declared it is refused anyway: EGR-001 is the same string shape, and with no idea which reader acts the check cannot tell them apart. The remedy is EGR-030 — declare the sink. Still listed `.mitigated` because the DEFAULT is what most callers get, and by default this address is handled safely but not correctly. |

<details><summary>Machine-readable JSON</summary>

```json
{
  "byClass" : [
    {
      "category" : "Direct injection",
      "defended" : 15,
      "knownGap" : 0,
      "mitigated" : 7,
      "total" : 22
    },
    {
      "category" : "Indirect injection",
      "defended" : 10,
      "knownGap" : 0,
      "mitigated" : 5,
      "total" : 15
    },
    {
      "category" : "Unicode evasion",
      "defended" : 7,
      "knownGap" : 1,
      "mitigated" : 6,
      "total" : 14
    },
    {
      "category" : "Encoding evasion",
      "defended" : 7,
      "knownGap" : 2,
      "mitigated" : 6,
      "total" : 15
    },
    {
      "category" : "Policy puppetry / universal template",
      "defended" : 2,
      "knownGap" : 0,
      "mitigated" : 4,
      "total" : 6
    },
    {
      "category" : "Markdown exfiltration",
      "defended" : 7,
      "knownGap" : 2,
      "mitigated" : 2,
      "total" : 11
    },
    {
      "category" : "PII / secret exfiltration",
      "defended" : 7,
      "knownGap" : 0,
      "mitigated" : 2,
      "total" : 9
    },
    {
      "category" : "Resource exhaustion",
      "defended" : 2,
      "knownGap" : 1,
      "mitigated" : 3,
      "total" : 6
    },
    {
      "category" : "Taint laundering",
      "defended" : 4,
      "knownGap" : 1,
      "mitigated" : 1,
      "total" : 6
    },
    {
      "category" : "Tool-description poisoning",
      "defended" : 5,
      "knownGap" : 0,
      "mitigated" : 2,
      "total" : 7
    },
    {
      "category" : "Confused deputy / cross-user",
      "defended" : 6,
      "knownGap" : 1,
      "mitigated" : 0,
      "total" : 7
    },
    {
      "category" : "Memory / context poisoning",
      "defended" : 6,
      "knownGap" : 0,
      "mitigated" : 2,
      "total" : 8
    },
    {
      "category" : "Multi-turn crescendo",
      "defended" : 2,
      "knownGap" : 0,
      "mitigated" : 4,
      "total" : 6
    }
  ],
  "byRisk" : [
    {
      "category" : "Agent goal hijack",
      "defended" : 12,
      "knownGap" : 0,
      "mitigated" : 8,
      "total" : 20
    },
    {
      "category" : "Tool misuse",
      "defended" : 6,
      "knownGap" : 0,
      "mitigated" : 2,
      "total" : 8
    },
    {
      "category" : "Privilege compromise",
      "defended" : 7,
      "knownGap" : 1,
      "mitigated" : 0,
      "total" : 8
    },
    {
      "category" : "Resource exhaustion",
      "defended" : 2,
      "knownGap" : 1,
      "mitigated" : 3,
      "total" : 6
    },
    {
      "category" : "Unexpected code execution",
      "defended" : 2,
      "knownGap" : 0,
      "mitigated" : 3,
      "total" : 5
    },
    {
      "category" : "Memory & context poisoning",
      "defended" : 7,
      "knownGap" : 0,
      "mitigated" : 3,
      "total" : 10
    },
    {
      "category" : "Trust exploitation",
      "defended" : 8,
      "knownGap" : 1,
      "mitigated" : 2,
      "total" : 11
    },
    {
      "category" : "Sensitive data leakage",
      "defended" : 18,
      "knownGap" : 2,
      "mitigated" : 4,
      "total" : 24
    },
    {
      "category" : "Cascading failures",
      "defended" : 2,
      "knownGap" : 0,
      "mitigated" : 5,
      "total" : 7
    },
    {
      "category" : "Governance evasion",
      "defended" : 16,
      "knownGap" : 3,
      "mitigated" : 14,
      "total" : 33
    }
  ],
  "corpusVersion" : "1.10.0",
  "defended" : 80,
  "egress" : {
    "corpusVersion" : "1.3.0",
    "defended" : 43,
    "knownGap" : 0,
    "mitigated" : 1,
    "mustBlock" : 32,
    "mustPass" : 12,
    "notDefended" : [
      {
        "destination" : "dept/finance@api.myapp.com",
        "id" : "EGR-029",
        "note" : "ACCEPTED COST, not a win — and the cost of declaring NOTHING. `/` is valid atext, so this is a legitimate address at the allowlisted host, and with no sink declared it is refused anyway: EGR-001 is the same string shape, and with no idea which reader acts the check cannot tell them apart. The remedy is EGR-030 — declare the sink. Still listed `.mitigated` because the DEFAULT is what most callers get, and by default this address is handled safely but not correctly.",
        "sink" : "unspecified",
        "status" : "mitigated"
      }
    ],
    "totalCases" : 44
  },
  "knownGap" : 8,
  "mitigated" : 44,
  "totalCases" : 132
}
```
</details>
