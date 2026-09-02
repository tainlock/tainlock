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

---

## F-27 · LOW (latency) · The encoding-chain marker gate was 30 % of every injection scan, and the docstring said it was cheap

**Found:** 2026-09-02, attributing the `scan-ascii-4k` cost after F-26.

**What was wrong.** `Redactor.scan` calls `EncodingChain.decode` on every input.
On clean content the peel decodes nothing and returns after the marker gate,
which is what both docstrings said: "clean content decodes nothing and pays
only the marker scan", and "sweeping first costs one guarded scalar pass on
clean text".

Both sentences were true and both were misleading, because neither said what
that pass cost. The gate is `TextNormalizer.stripInvisibles` →
`Canonicalizer.sweep`, whose guard asks `needsSweep` about every scalar, and
`needsSweep` reached Unicode property tables **twice per scalar**
(`isDefaultIgnorableCodePoint` and `generalCategory`). On the 4 KB clean-ASCII
benchmark fixture that is ~8,000 property lookups to decide that nothing needs
decoding.

Measured by same-commit ablation: **261 µs of an 876 µs scan — 30 %**, the
single largest line item, larger than every needle scan in the library put
together (144 µs across 144 full-haystack passes). For comparison, F-18's
bounded-gap matcher — the change that actually tripped the budget — costs
31 µs. The cheap-sounding claim was hiding eight times the cost of the change
everyone was looking at.

**Fix.** An ASCII early-out in `Canonicalizer.needsSweep` and
`isStrippableInvisible`. It is exact BY CONSTRUCTION, the same argument
`TextNormalizer.isPureASCII` already rests on and the only kind of fast path
CLAUDE.md permits: every scalar the sweep removes or decodes lives above
U+007F — bidi controls at U+202A–E / U+2066–9, the tag block at
U+E0000–E007F, and `Default_Ignorable_Code_Point` / `Cf` / U+2800, none of
which Unicode assigns below U+0080. It is content-determined and unclaimable:
the check reads the scalar's own value, so no label, flag, or declaration can
route hostile text around it, and any non-ASCII scalar takes the full
predicate unchanged.

`asciiIsNeverSwept` enumerates all 128 ASCII scalars against the observable
behaviour of `sweepText`, so the construction argument is checked rather than
asserted; `nonASCIIInvisiblesStillSwept` is its counterweight, so an early-out
that fired on everything could not pass the enumeration vacuously.

**Measured result** (same fixture, same machine, min of 3 interleaved rounds,
release): `scan` 877–885 µs → 622–625 µs, **−29 %**. That is ~8× what F-18
added. Full suite green: 1,671 tests, 213 suites, 1 pre-existing known issue.

**Both docstrings now state the cost** rather than implying it away — that is
the claim-vs-code half of this finding, and it is the half that let the cost
sit unexamined through several audits.

**Not claimed.** This changes no verdict. Every signal, every span and every
disposition is byte-identical before and after; the security property the gate
buys — that the marker is read on the SWEPT view, so a zero-width-split blob
cannot claim the skip — is untouched.

---

## F-28 · MEDIUM · The DoS guard's own self-check was too short to measure, and F-26 is how anyone found out

**Found:** 2026-09-02, in the first CI run after F-26 — the first run in which
the linearity step executed alongside a failing sibling.

**What was wrong.** `RegexWorstCaseTests` asserts that fourteen compiled-in
patterns grow no faster than 8× over a 4× input step. Those assertions are
vacuous unless the ratio they use can be shown to REJECT genuinely super-linear
work, which is what `growthTripwireDetectsQuadratic` exists to demonstrate: it
runs a deliberately O(n²) body and requires the measured ratio to exceed the
same ceiling.

It measured **5.30×** and failed — a quadratic stage that the tripwire did not
reject. Not a code defect: the body is a plain byte loop that touches no
Tainlock code, the same build measures **16.28×** locally, and the three
previous CI runs measured **14.73×, 15.42× and 16.47×**. The stage had not
changed. The measurement had failed.

The cause is sizing. The check used a 1 KiB small input, where one iteration is
~40 µs and fifteen of them span well under a millisecond — short enough that a
single scheduler slice on a shared runner moves the MEDIAN rather than just the
tail. Inflate the small median ~3× and a 16× ratio reads as 5×.

**Why this is MEDIUM and not a flake to re-run.** A flaky self-check is worse
than no self-check. Its entire job is to stop fourteen linear-time assertions —
`REGISTER.md` D16's evidence, the guardrail-as-DoS control — from being
vacuous. An oracle that maintainers learn to re-run until it goes green has
stopped being an oracle, which is the precise failure the harness header warns
about for the p99 ceilings.

**Fix.** Size the samples so scheduling noise is a small fraction of them:
4 KiB / 16 KiB at 40 iterations instead of 1 KiB / 4 KiB at 15. The 4× step,
the shared `growthCeiling`, and the median statistic are all deliberately
unchanged — this check has to vouch for the SAME ratio, at the SAME step,
against the SAME ceiling the real assertions use. Widening the step to 8× would
make it pass comfortably and mean nothing: a LINEAR stage grows 8× over an 8×
input, which is the ceiling itself. Measured after the change: **15.99×**, and
the suite's wall clock is unchanged at ~28 s because the 16 KiB regex fixtures
already dominated it.

**Residual, stated rather than fixed.** The discrimination margin is 16×
measured against an 8× ceiling, so a 2× inflation of the small median still
produces a false failure. Sizing reduces that probability; it does not
eliminate it. If it flakes again the answer is a longer sample, never a looser
ceiling — the ceiling is shared with the assertions this exists to defend.

**What this says about F-26.** This failure was present before F-26 and
invisible because of it: run 32859179744's budget breach skipped this step
entirely, so the last verdict anyone had from the DoS guard was from 2026-08-11.
F-26 was filed as a structural defect on the argument that a suppressed guard
is worse than the breach that suppresses it. The very next run produced the
evidence.
