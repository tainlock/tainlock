# Findings assigned after AUDIT_REPORT_P51

> `AUDIT_REPORT_P51.md` closed with its own git-status section and its own
> counts. Findings discovered after it closed cannot be appended there without
> falsifying both, so they live here. This file continues the same **F-** number
> space — F-1 … F-16 in `AUDIT_REPORT_P42.md`, F-17 … F-19 assigned in prior
> sessions, F-20 … F-25 in `AUDIT_REPORT_P51.md` — starting at **F-26**.
>
> This is a findings ledger, not a posture statement. For what Tainlock
> guarantees today read [`REGISTER.md`](REGISTER.md) first, then
> [`ASSUMPTIONS.md`](ASSUMPTIONS.md) and [`THREAT_MODEL.md`](THREAT_MODEL.md).

---

## F-26 · MEDIUM · A latency-budget breach silently suppressed the linear-time DoS guard

**Found:** 2026-09-02, investigating CI run 32859179744.

**What was wrong.** The `performance-budget` job runs two enforcement steps,
deliberately separated so two timing suites do not perturb each other. A GitHub
Actions step defaults to `if: success()`, so the second step — *Enforced
benchmarks — worst-case linearity (release)* — was skipped whenever the first
one failed.

In run 32859179744 the first step failed `scan-ascii-4k` by 8 % (2.16 ms
against a 2.00 ms budget) and the linearity step never executed. `REGISTER.md`
D16 names that step as the evidence for the control against "the scanning
pipeline itself stalled or memory-exhausted by a large hostile input — the
guardrail as the denial-of-service". D16 therefore published a control that
rendered **no verdict at all** on the commit under suspicion, and the run's
red badge attributed the failure entirely to a latency budget.

The ordering of harm is what makes this worse than the breach that exposed it.
A latency budget answers *is this fast enough on this runner* — a calibration
question, and the calibration was itself wrong (F-27). The linearity step
answers *is the cost linear in the attacker's input* — a security question, and
the only automated answer to it: `RegexWorstCaseTests`' assertions are live
under `TAINLOCK_BENCHMARK_ENFORCE=1` on a release build, which happens in that
step and nowhere else. The cheaper, noisier guard was able to switch off the
load-bearing one.

**Fix.** `if: ${{ !cancelled() }}` on the linearity step, with the reasoning
recorded at the site so it is not removed as noise. The job still fails if
either step fails; both now always render a verdict. `!cancelled()` rather than
`always()` on purpose — an operator cancelling a run means stop, and a
cancelled job should not keep spending a runner on timings nobody will read.

**Not fixed, and named rather than left implicit.** The same shape exists in
other jobs, and it is not uniformly a defect:

* `red-team` runs three *independent* security suites in sequence — adversarial
  corpus + metamorphic, the empirical-annex oracle, and the rotating-seed
  invariant properties. A failure in the first suppresses verdicts from the
  other two. This is the same class as F-26 and is a candidate for the same
  fix; it is left alone here because widening a CI change beyond the reported
  defect is the maintainer's call, not this change's.
* `break-me`, `demo`, `governance`, `supply-chain` and `sdk-drift` all run a
  **self-test first, then the real check**. There the suppression is correct and
  must stay: a guard whose self-test failed has not earned the right to report
  a verdict. Do not "fix" those.
