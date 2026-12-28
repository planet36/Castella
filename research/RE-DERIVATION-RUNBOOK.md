<!--
SPDX-FileCopyrightText: Steven Ward
SPDX-License-Identifier: MPL-2.0
-->

# Re-deriving the cryptanalysis figures (the standing procedure)

Every *cryptanalytic* figure quoted in [SPEC.md](../SPEC.md)'s Evidence section, in
[README.md](README.md)'s findings, and in [VERIFYING-CLAIMS.md](VERIFYING-CLAIMS.md) comes
out of a program in this directory or in `tests/`.  This runbook says which program, what to
run, how long it takes, and what the output should say.  README.md's *performance* findings
are the one class it leaves out (§0).  VERIFYING-CLAIMS.md maps each *claim* to the evidence
a skeptical reader should check, and this runbook is for whoever has to *refresh* the
figures.

It was extracted from
[CRYPTO-SECURITY-CLAIMS-PLAN.md](../CRYPTO-SECURITY-CLAIMS-PLAN.md), where it was § 10.
That number now belongs to the plan's closed-by-decision register, so an old pointer to it
leads somewhere else.

It was written from a full re-derivation on 2026-08-01/02, which took ~13 hours of machine
time on 8 threads and **refuted four published figures**.  Treat a refresh as maintenance
that is expected to find things, not as a formality.

§1, §2, and §4 run from the repository root (paths begin `research/` or `tests/`), and §3
and §7 run from `research/`, whose blocks open with the `cd`.  §1's two `./`-prefixed rows
are compiled binaries, so they too run from `research/`, and each says so.

Timings and peak memory in §1–§6 are from that run (8 threads, 7.7 GiB, no swap) **except
where a line carries a later date of its own**.  The machine has had 15 GiB since
2026-08-03.  The HiGHS figures in §2, and §3's imported patterns and shell probes, were
measured between 2026-08-04 and 2026-08-08.  §7's are from the runs recorded in
VERIFYING-CLAIMS.md, with the sub-minute ones re-measured on 2026-08-09.

**Budgets here span seconds to six hours**, with §2's `-t 21600` cells and §3's four-hour
shell probes at the long end.

The two solvers also spend `-t` differently.  In `permute-min-active-sboxes.py` it is the
limit **per round count**, so solve one cell at a time with `--min-rounds R -r R` when the
budget matters.  `permute-trail-search.py` has no
`--min-rounds`, and there `-t` is the limit per solver **call** (stage A, stage B, and each
`--cluster` check get one apiece), so wall time is a multiple of it.
`--cluster-time-limit` bounds the enumeration separately.

**Two standing rules apply to anything here that solves.**  Launch it under `nice -n 19`
(the benchmarks are the exception, never the solvers), and keep at most 8 solver processes
running at once, trail search and MILP sharing that one budget.  `nice` does not substitute
for the cap.  Shed load by killing, never by `SIGSTOP`.  z3's `-t` is wall-clock, and
a stopped process keeps burning it.

`research/permute-trail-ceilings.bash` follows both rules and also caps concurrency by
memory, because `-M` is **per process** and a batch needs N × M inside RAM.  The 8 is a
ceiling, not a target.  Memory binds lower for the long shell probes, where that script
holds the batch to four on a 15 GiB machine.

## 0. Which program owns which figure

A figure whose program is missing from this table is a figure nobody knows how to
re-derive.

**One class is missing on purpose.**  README.md's *performance* findings (Duplex throughput,
the folded permute, and the interleaved cch pair) come from the compiled `*-benchmark.cpp`
and `*-verify.cpp` programs, driven by `run-benchmarks.bash` and `run-research.sh`
(README.md's Usage section, which also gives `BENCHMARK_REPS`).  They measure speed rather
than support a security claim, so they need an otherwise idle machine and the core pinning
`run-benchmarks.bash` does, not a solver budget.  That is why the `nice -n 19` rule exempts
them, and why nothing in this file should run during one.

| program | figures it owns | where |
|---|---|---|
| `research/spec-conformance.py` | none of its own (it is the independent model the KATs are checked against) | §1 |
| `research/permute-min-active-sboxes.py` | A(r), the proven active-S-box optima behind every trail floor | §2 |
| `research/permute-trail-search.py` | the bit-level trail ceilings and the r = 1 cluster | §3 |
| `research/permute-trail-ceilings.bash` | regenerates the recorded r = 3…8 ceilings from the two shell levers | §3 |
| `research/trail-model-crossvalidate.py` | no figure (it checks the trail model against the KAT-verified one) | §1 |
| `tests/duplex-diff-fuzz.py` | no figure (it fuzzes the Duplex API differentially against the spec model) | §1, §4 |
| `research/permute-num_rounds.cpp`, `research/permute-num_rounds-avalanche_matrix.cpp` | the **diffusion floor of 3 rounds**, one of the three inputs to every `R*` | §7 |
| `research/permute-structural-probes.cpp` | symmetry-class escape, fixed-point screen, round-constant and slide-resistance screens | §1, §7 |
| `research/permute-invariant-subspaces.py` | the exhaustive census of layer-wise invariant byte-aligned subspaces (690,880 / 85 / 0 …), and the round-constant criterion's dimensions (1976 at 6 rounds and 2031 at 8, of 2048), and its second stage, which decides 8 rounds | §1, §7 |
| `research/permute-zero_sum-probes.cpp` | random-cube zero-sum reach (structural at 1 round, nothing from 2) | §1, §7 |
| `research/permute-division-property.py` | the 1-round byte-aligned and 2-round 2^128 integral distinguishers, the full-width one-bit check of the row ∪ column cube (`--max-bits`), and the **sponge reach of 2**, an input to every `R*` (`--sponge`), which is 3 at `C` = 2 on the strength of `aes_enc-uniformity-verify.cpp` | §1, §7 |
| `research/permute-multiplicity-verify.py` | the inside-out zero-sums, 3 rounds from one block and 4 from a row and a column (`--rowcol`) | §1, §7 |
| `research/permute-truncated-differential-verify.py` | the 4-round truncated differential through the sponge: its two sampled rates, the reduced-width counts, and the pairs and queries at each capacity | §7 |
| `research/permute-zero_sum-analog-verify.cpp` | both 4-round inside-out zero-sums exhaustively, the 6-round one by exact counting and by enumerating both halves of its 2^896 form, the cube of every rate block at 2 and 3 rounds by exact counting, and the space a 7th round would need, on a 4-bit-cell analog | §7 |
| `research/permute-sponge_reach-analog-verify.cpp` | the cube of every rate block by enumeration, through 4 rounds on a 3-bit-cell analog and through 3 on the 4-bit-cell one, which is the analog evidence on whether the sponge reach extends a round | §7 |
| `research/permute-sponge-reach-geometry-verify.py` | the cube of every rate block over 3 rounds by exact counting, on an analog with the real 16-block geometry at 4-bit, 5-bit, and 6-bit cells, which is the analog evidence on the 3-round question at each of `C` = 4, 6, and 8 | §7 |
| `research/aes_enc-uniformity-verify.cpp` | the two real-AES uniformity facts the 6-round zero-sum's 2^896 form rests on, by exhaustive enumeration | §7 |
| `research/permute-degree-bound.py` | the degree bound (2043 after 2 rounds), and degree-based zero-sum reach 4 rounds | §1 |
| `research/duplex-prng-stream.cpp` + PractRand | the statistical smoke test (16 GiB, no anomalies) | §7 |
| `research/simd_compress_aes_enc-num_rounds.cpp` | cch's per-input diffusion figure (~50% at 3 AES rounds), the evidence for a non-claim | §7 |

[VERIFYING-CLAIMS.md](VERIFYING-CLAIMS.md) maps each *claim* to its commands and holds the
interpretation rules, which this runbook does not repeat.

## 1. Run these cheap, deterministic checks first (< 5 min total)

Start with this preflight, whose five lines each name the section that stops working
without it:

```bash
python3 -c 'import z3; print("z3", z3.get_version_string())'  # §1, §3  Arch: python-z3-solver
~/.venvs/pulp/bin/python3 -c 'import pulp, highspy'           # §1, §2  the venv, built below
pkg-config --exists benchmark && echo 'benchmark ok'          # §1, §7  the compiled probes
command -v RNG_test                                           # §7 only PractRand, external
free -h                                                       # -M is per process; see §6
```

| Command | Purpose | Expected |
|---|---|---|
| `python3 research/spec-conformance.py` | SPEC.md is complete and unambiguous, because an independent from-the-spec model reproduces every KAT | `91 KATs verified, 0 failed`, 4.2 s |
| `python3 research/permute-degree-bound.py --self-test` | S-box δ_i, γ = 7, and the pinned bound values on AES-128 and Castella | `self-test OK` |
| `python3 research/permute-degree-bound.py` | The algebraic-degree table quoted in SPEC.md | zero-sum reach 6 + 6 = 12 AES rounds = 4.00 Castella rounds |
| `python3 research/permute-trail-search.py --self-test` | S-box/DDT/aesenc model checks | `self-test OK` |
| `python3 research/permute-division-property.py --self-test` | division-property model checks | `self-test: OK`, 0.4 s |
| `python3 research/permute-multiplicity-verify.py --self-test` | the controls behind the multiplicity argument | `self-test: OK`, 6 s |
| `python3 research/permute-multiplicity-verify.py` | premises A1–A7 on the real state, plus the reduced-width reach table | `forward 2-round zero-sum: CONFIRMED`, `inside-out, best over the 3 cubes measured (row, col, diag): 3 round(s)`, 4.4 s |
| `python3 research/permute-invariant-subspaces.py --self-test` | the census machinery | `self-test: OK`, 0.1 s |
| `python3 research/permute-invariant-subspaces.py` | the exhaustive layer-wise byte-aligned subspace census, and the round-constant criterion | `no invariant subspace exists in any class decided here`, after `undecided at the claimed 8 rounds` in section 6 and `no common invariant` at 8 rounds in section 7, 1.4 min |
| `./permute-structural-probes -n 10000` (in `research/`) | symmetry-class escape, fixed points, round constants, slide screen | `all pass/fail checks passed`, 0.3 s |
| `./permute-zero_sum-probes -n 1` (in `research/`) | random-cube zero-sum reach | `all pass/fail checks passed`, 8 s |
| `python3 research/trail-model-crossvalidate.py` | `permute_model.py` models `P` a **third** time, beside the C++ and spec-conformance.py.  This compares its difference propagation with the KAT-verified one at r = 1..6, and `make -C research test` also runs it | `240 state pairs verified, 0 failed`, 0.8 s |
| `make -C tests duplex-diff-driver && python3 tests/duplex-diff-fuzz.py` | Duplex API vs the spec model at the pinned seed | 200 programs, 325 squeezes, 0 failed, 1.6 s |
| `for a in 1 2 3 4; do <pulp> research/permute-min-active-sboxes.py -N 16 -a "$a" -r 1; done` | MILP validation against the published AES bounds | 1, 5, 9, 25, all `optimal`, 6 s (2026-08-09, under HiGHS; CBC takes 25 s) |

Everything above except the last row and the two compiled ones runs on the system
`python3`.  The trail-search rows and `permute-division-property.py` need z3 (Arch
`python-z3-solver`).  `trail-model-crossvalidate.py` and `permute-invariant-subspaces.py`
do not, because they take the layer machinery from `permute_model.py`, which is pure
standard library.  `permute-multiplicity-verify.py` needs only the standard library and
`spec-conformance.py`.  `permute-truncated-differential-verify.py` needs numpy (Arch
`python-numpy`) as well.

The two `./`-prefixed rows need `make -C research` first.  It links google-benchmark into
every binary in that directory except the `*-verify` programs, so the probes need it
installed even though they benchmark nothing.

`<pulp>` is `~/.venvs/pulp/bin/python3`.  **The MILP script needs the venv** because PuLP
has no Arch package and pip refuses to install into the system Python.  HiGHS does have one
(`highs` plus `python-highspy`), so on Arch either route works for the solver, but PuLP
still needs the venv:

```bash
python3 -m venv ~/.venvs/pulp && ~/.venvs/pulp/bin/pip install pulp highspy
```

**Install `highspy` one way or the other**, since §2 shows it is not optional in practice.
The pip wheel vendors its own `libhighs.so.1`, whereas the Arch `python-highspy` links
against the system one and so also needs `highs` installed.

## 2. MILP: minimum active S-boxes

**Read the `status` column on every row.**  Only `optimal` is a lower bound and hence a
security bound.  `NOT proven` is an incumbent, which bounds the minimum from *above*, and
four figures recorded from incumbents (at N=16, A(3) = 133, A(4) = 225, A(5) = 243, and
A(6) = 290) have since been refuted.  Re-verification is **one-directional**, so a re-run
*below* the recorded value refutes it and one *above* proves nothing.

**Use HiGHS, not CBC.**  It is the largest lever in this runbook.  CBC never proved N=16
above r=3 at any limit up to 90 minutes.  HiGHS proves r=3 in **16 s** against CBC's 1.2 h,
single-threaded, with a 0% gap and without the `gapAbs` trick, and then closes r=4, r=5, and
r=6 outright.  The timings below are HiGHS's.  The script picks HiGHS whenever `highspy` is
importable, and `--solver cbc` forces CBC.  **Before spending an hour on a larger `-t`,
spend five minutes on a different solver.**

`--threads` defaults to all cores, though HiGHS runs this model on one whatever it is given.
Output is line-buffered, so a long run redirected to a file can be watched with `tail -f`.
[README.md](README.md#interpreting-the-results) explains the `status` column and the
`DP bound`.

```bash
# Table 1 (a = 3).  N=2 and N=4 prove everywhere, and N=8 proves through r=3 only.
<pulp> research/permute-min-active-sboxes.py -N 2 -a 3 -r 4                       # 44 s,  all proven
<pulp> research/permute-min-active-sboxes.py -N 4 -a 3 -r 4                       # 2m15,  all proven
<pulp> research/permute-min-active-sboxes.py -N 8 -a 3 -r 4 -t 600                # 13m30, r=4 NOT proven (135)
# Cross-solver check.  It re-proves a cell with the OTHER branch-and-bound on an
# identical model, so a disagreement means a solver bug rather than a modeling one.
# (Section 1's AES row checks the model.)  r=3 is the deepest cell CBC can close.  It
# takes 16 s under HiGHS and ~1.2 h under CBC, and both must print 129 / optimal.
<pulp> research/permute-min-active-sboxes.py -N 16 -a 3 --min-rounds 3 -r 3 -t 7200 --solver cbc
<pulp> research/permute-min-active-sboxes.py -N 16 -a 3 --min-rounds 3 -r 3 -t 600  --solver highs

# N=16 under HiGHS: the whole column proves, in ~45 min for the set.
<pulp> research/permute-min-active-sboxes.py -N 16 -a 3 --min-rounds 1 -r 6 -t 2400
#   r=1..3 seconds; r=4 PROVEN 165 (4.4 min); r=5 PROVEN 234 (10.7 min);
#   r=6 PROVEN 270 (26.5 min)
# Under --solver cbc the same r=3 cell needs -t 7200 (72m) and r>=4 never proves.

# r = 5, one cell at a time
<pulp> research/permute-min-active-sboxes.py -N 2  -a 3 --min-rounds 5 -r 5 -t 3300 # 12m, PROVEN 101
<pulp> research/permute-min-active-sboxes.py -N 4  -a 3 --min-rounds 5 -r 5 -t 3300 # 38m, PROVEN 114
<pulp> research/permute-min-active-sboxes.py -N 8  -a 3 --min-rounds 5 -r 5 -t 3300 # 55m, incumbent 182
<pulp> research/permute-min-active-sboxes.py -N 16 -a 3 --min-rounds 5 -r 5 -t 3300 # covered above (PROVEN 234)

# r = 7 and r = 8 close too, but need well over 2 h.  Budget 6 h and walk away.
<pulp> research/permute-min-active-sboxes.py -N 16 -a 3 --min-rounds 7 -r 7 -t 21600 # PROVEN 354 (2.1 h)
<pulp> research/permute-min-active-sboxes.py -N 16 -a 3 --min-rounds 8 -r 8 -t 21600 # PROVEN 390 (4.0 h)
# Both were first run at -t 7200 and reported gaps of 9% and 28%.  r=7 needed 2.1 h,
# so it was cut off 57 SECONDS before closing.  A duality gap is not a progress bar, so
# do not infer remaining time from it.

# Table 2 (N = 16, varying a).  Feeds the AES_NUM_ROUNDS = 3 argument.
<pulp> research/permute-min-active-sboxes.py -N 16 -a 2 --min-rounds 2 -r 2 -t 900  # 12 s, PROVEN 25
<pulp> research/permute-min-active-sboxes.py -N 16 -a 2 --min-rounds 3 -r 4 -t 1650 # 28m, r=3 PROVEN 105, r=4 incumbent 200
<pulp> research/permute-min-active-sboxes.py -N 16 -a 2 --min-rounds 5 -r 5 -t 3300 # 55m, incumbent 450
<pulp> research/permute-min-active-sboxes.py -N 16 -a 2 --min-rounds 6 -r 6 -t 3300 # 55m, incumbent 452
<pulp> research/permute-min-active-sboxes.py -N 16 -a 4 --min-rounds 2 -r 2 -t 900  # 1m,  PROVEN 50
<pulp> research/permute-min-active-sboxes.py -N 16 -a 4 --min-rounds 3 -r 4 -t 1650 # 55m, incumbents 75, 100
<pulp> research/permute-min-active-sboxes.py -N 16 -a 4 --min-rounds 5 -r 5 -t 3300 # 55m, incumbent 125
```

## 3. Bit-level trail search

**Reproducing a recorded trail needs z3 4.16 in its own virtual environment.**  The
system z3 has been 5.3.3 since 2026-12-25, and it lands on different trails than most
of the figures below were recorded with, so under it these recipes reach a ceiling of
the same quality rather than the same trail.  Pinning the version restores the trail.

```bash
cd research
VENV=/path/to/z3-4.16-venv        # outside the tracked tree, wherever scratch output goes
python3 -m venv "$VENV"
"$VENV"/bin/pip install z3-solver==4.16.0.0
"$VENV"/bin/python permute-trail-search.py --self-test     # must print "self-test OK"
```

Give the interpreter an ABSOLUTE path.  A relative one makes Python 3.14 print two
`sys.prefix` RuntimeWarning lines into every log, which a marker grep then has to skip.
The script takes z3 as a plain `import`, so the interpreter is the whole switch and no
argument below changes.

Verified 2026-12-28: under 4.16 the recipe table's r = 3 sweep, which is
`-A 129 --patterns 13 --random-seed 11`, returned 841 at pattern 13, the recorded
figure, in 22.1 min at exit 0, where 5.3.3 returns 890.  That covers the sweep
step only.  The descent to 824 and the enumeration to 823 have not been re-run under
4.16, so the recorded chain is reproduced at its first step and untested at the other
two.

```bash
cd research
python3 permute-trail-search.py -r 1 --patterns 1 -t 600 --cluster 5000            # 4.3 min, 131 MB (z3 5.3.3); weight 54 proven + cluster 837 / 2^-51.75
python3 permute-trail-search.py -r 2 --patterns 1 -t 600 --no-minimize --print-trail -M 4000  # 38 s, 291 MiB (2026-10-18); weight 302
python3 permute-trail-search.py -r 3 --patterns 1 -t 600 --no-minimize --print-trail -M 4000  # weight 903 against A=129
python3 permute-trail-search.py -r 4 --patterns 1 -t 900 --no-minimize --print-trail -M 4000  # weight 1154 against A=165
python3 permute-trail-search.py -r 5 --patterns 1 -t 3300 --no-minimize -M 4000    # 55m, stage A times out with no result

# Soundness gate for --fresh-instances, at r = 1, the one round count where the
# enumeration closes.  It must return the SAME 837 trails as the r = 1 command above
# and report complete.  Budget 1.3 h (z3 5.3.3), because the flag rebuilds the model
# per trail.  That rebuild is why the flag is required above r = 1 and costly at r = 1
# (README.md's notes compare the two).  Run this when the flag's behavior is in doubt,
# never as part of a routine refresh.
python3 permute-trail-search.py -r 1 --patterns 1 -t 600 --encoding rows \
    --cluster 5000 --fresh-instances --cluster-time-limit 12000

# r = 2 is the one round count whose recorded ceiling is NOT what its command above
# prints.  That search returns 302, and the recorded ceiling is 293, which the shell
# machinery of r >= 3 found by a different route.
#
# A bisection of the cap over that
# trail's own differential reached 294, and enumerating the cap-294 shell (500 trails,
# 6 h, INCOMPLETE) turned up five at 293.  Rather than re-run either, confirm the 293
# directly with this one-shot probe, in ~4 min and 320 MB:
python3 permute-trail-search.py -r 2 --patterns 1 -t 900 -M 1500 --no-minimize \
    --weight-encoding totalizer --cluster 1 --cluster-shell -9
# The totalizer is required here.  Under the pb default the shells return NOTHING at
# r = 2, missing even the weight-302 trail that provably satisfies them.  Lower the
# shell to descend, and raise it to refute.  Caps 292 (-10) and 290 time out, while caps
# 285, 280, 275, and 270 come back UNSAT and COMPLETE in 1.5-2.4 min, so this
# differential's own minimum is in [286, 293].  At r = 2 refutation is the cheap
# direction and satisfiability the expensive one, the inverse of every other round count.

# The best r=3/r=4 TRAILS come from sweeps, not single patterns (2026-08-02).  Neither
# weight below is the recorded ceiling.  The shell block at the end of this section
# produces those, starting from the trail a sweep finds.
python3 permute-trail-search.py -r 3 -A 129 --patterns 8 --no-minimize -t 600 -M 1200  # 19m, 865 MB; 8/8 realizable, best 891
python3 permute-trail-search.py -r 4 -A 165 --patterns 8 --no-minimize -t 600 -M 1200  # 21m, 858 MB; only 3/8 reachable, best 1153

# The WIDER sweeps below find the 841 and 1151 the shell block descends from, where the
# 8-pattern runs above stop at 891 and 1153.  Sweep --random-seed as parallel processes
# and take the lightest.  Raise --patterns only with FRESH seeds, because stage A
# enumerates from pattern 1 every run, so a swept seed repeats all of it before reaching
# anything new.
#
# Budget by elapsed time, not by the printed per-pattern solve times.  Those cover
# check() alone, and the untimed model build before each is the larger share (~1.7 min per
# pattern at r = 3 against a printed ~8 s).  Keep each batch inside the 8-process cap.
for K in 0 1 2 3 4 5 6 7; do    # r = 4, ~50 min wall: five trails tie at 1151
    python3 permute-trail-search.py -r 4 -A 165 --patterns 16 --random-seed "$K" \
        --no-minimize -t 600 -M 1200 > "r4-seed$K.txt" &
done; wait
for K in 8 9 10 11 12 13 14 15; do  # r = 3, ~5.5 h wall: 841 at seed 11, pattern 13
    python3 permute-trail-search.py -r 3 -A 129 --patterns 32 --random-seed "$K" \
        --no-minimize -t 600 -M 900 > "r3-seed$K.txt" &
done; wait                      # seed 16 completes that sweep; run it in a second batch
grep -h 'best characteristic' r3-seed*.txt r4-seed*.txt
# The r = 4 shape run at r = 3 (seeds 0..7 at --patterns 16) gives 846 in ~35 min,
# which the 841 sweep above superseded.  At r >= 5 the sweeps are seed-only, because
# --patterns has nothing to enumerate when the one pattern comes from a file.

# r = 5 succeeds at narrow widths, where N=16 fails at every target (2026-08-02).
python3 permute-trail-search.py -N 2 -r 5 --patterns 1 -t 900 --no-minimize --print-trail -M 1200  # 2m, 626 MB; [606, 705]
python3 permute-trail-search.py -N 4 -r 5 --patterns 1 -t 900 --no-minimize --print-trail -M 1200  # ~2m; [684, 791]

# N=16 at r>=5 needs its pattern from the MILP, since stage A still returns none at
# r=5 (2026-08-04) and was skipped rather than retried at r=6..8.  THE FOUR
# PATTERNS ARE ALREADY COMMITTED as patterns/pat-r5.json .. pat-r8.json (see
# patterns/README.md).
#
# The --pattern-file lines run straight off a clean checkout, and the --dump-pattern
# lines are the REFRESH, not a prerequisite.  Run those only when the MILP model itself
# has changed.  They overwrite tracked files, so review that diff like any other, and
# they cost ~6.5 h of MILP for the set.
#
# Afterwards check `proven_optimal` in each file.  Only `true` licenses 6*A as a floor,
# and the 600 s default -t silently yields an incumbent at every one of these cells.
<pulp> permute-min-active-sboxes.py --min-rounds 5 -r 5 -t 3600 --dump-pattern patterns/pat-r5.json  # 10.7 min, proven 234
python3 permute-trail-search.py -r 5 --pattern-file patterns/pat-r5.json --no-minimize --random-seed 5 -M 2500  # 3m; trail 1633

# The same two commands at r = 6, 7, and 8 (2026-08-05).  Raise -t past the MILP's own
# solve times of 26.5 min, 2.1 h, and 4.0 h, since the 600 s default cuts all three
# off.  The '{r}' in --dump-pattern is required when solving more than one round count,
# and each round count replaces it.  HiGHS uses one core on this model, so running the
# three round counts as concurrent processes costs nothing over this sequential form.
<pulp> permute-min-active-sboxes.py --min-rounds 6 -r 8 -t 21600 --dump-pattern 'patterns/pat-r{r}.json'
python3 permute-trail-search.py -r 6 --pattern-file patterns/pat-r6.json --no-minimize --random-seed 2 -M 3500   # 4m; trail 1887
python3 permute-trail-search.py -r 7 --pattern-file patterns/pat-r7.json --no-minimize --random-seed 8 -M 3500   # 4m; trail 2473
python3 permute-trail-search.py -r 8 --pattern-file patterns/pat-r8.json --no-minimize --random-seed 1 -M 3500   # 5m; trail 2725

# Every weight above is the best trail a SWEEP found, and none is the recorded
# ceiling.  Both levers that produce the ceilings are scripted, and the script is the
# route to prefer.  It carries the recipe table below, the nice -n 19, and the
# concurrency and -M sizing (r = 4, r = 5, and r = 8 need 4000), and it logs to results/.
bash permute-trail-ceilings.bash -d 3 4 5 6 7 8   # descent    (--cluster 1)
bash permute-trail-ceilings.bash -e 3 4 5 6 7 8   # enumerate  (--cluster 500), the default
bash permute-trail-ceilings.bash -n -e 6          # print the command instead of running it
PYTHON="$VENV"/bin/python bash permute-trail-ceilings.bash -e 3   # reproduce; $VENV set above
#
# THE RECIPE.  The seed and the pattern count record which sweep run won, and nothing
# else in the repository derives them.  K is relative to that trail's own weight.
# Without them only two of the six ceilings can be reproduced.
#   r  pattern source                       seed  --patterns    K   sweep  descent  enum
#   3  -A 129                                 11      13      -17    841     824    823
#   4  -A 165                                  2      11      -30   1152    1122   1121
#   5  --pattern-file patterns/pat-r5.json     5     inert    -30   1633    1603   1602
#   6  --pattern-file patterns/pat-r6.json     2     inert    -30   1887    1857   1855
#   7  --pattern-file patterns/pat-r7.json     8     inert    -25   2473    2448   2446
#   8  --pattern-file patterns/pat-r8.json     1     inert    -29   2727    2698   2690
# The `enum` column is the recorded ceiling.  Its r = 6 and r = 7 entries come from the
# 2026-12-26 re-run under z3 5.3.3, whose sweeps found 1886 and 2475 rather than the
# 1887 and 2473 in the `sweep` column, so those two rows mix the two z3 versions.  The
# r = 4 and r = 8 rows are wholly z3 5.3.3, from the 2026-12-27 descent, and both need
# -M 4000, which permute-trail-ceilings.bash sets per recipe for them (see the memory
# note below).  The r = 3 and r = 5 rows are wholly 4.16, since under 5.3.3 the same two
# round counts reached only 859 and 1602, which falls short and ties.  Reproducing
# either needs the 4.16 virtual environment at the top of this section, under which the
# r = 3 sweep step is confirmed to come back.  At
# r = 3 and r = 4 --patterns N means
# "stop at the Nth pattern stage A enumerates", so it SELECTS the winning pattern
# instead of requesting more of them.  From r = 5 up it is inert, because the file
# holds exactly one pattern.
#
# What the script runs.  The descent (2026-08-06) re-runs the winning command with
# --cluster 1, a NEGATIVE --cluster-shell K, and --weight-encoding totalizer (required,
# since the pb default returns nothing here).  That pins the trail's input/output
# differential and asks for a lighter characteristic inside the same pattern.  Every
# ceiling from r = 3 to r = 8 rests on it.  Run it AFTER the sweep, which supplies the
# differential to pin.  README.md in this directory has the full detail.
python3 permute-trail-search.py -r 3 -A 129 --patterns 13 --random-seed 11 --no-minimize --encoding rows --weight-encoding totalizer -t 14400 -M 2000 --cluster 1 --cluster-shell -17 --cluster-time-limit 14400  # 841 -> 824, 23.2 min
python3 permute-trail-search.py -r 6 --pattern-file patterns/pat-r6.json --random-seed 2 --no-minimize --encoding rows --weight-encoding totalizer -t 3600 -M 2500 --cluster 1 --cluster-shell -30 --cluster-time-limit 3600  # 1887 -> 1857, 7.7 min
# The other four have exactly this shape, with the seed and K from their row of the
# table.  r = 4's descent took 49.3 min.
#
# Those two lines are the runs as they happened, so their budgets differ from the
# script's defaults (-t and --cluster-time-limit 14400, -M 2500, overridable by
# TIME_LIMIT and MEM).  The recipe itself is identical.  The script's header records
# which z3 version reproduces the table and which only reaches an equivalent ceiling.
# Check with
# `bash permute-trail-ceilings.bash -n -d 3` rather than assuming either is stale.
#
# A negative shell returning UNSAT is COMPLETE for that differential.  A timeout is
# `unknown` and bounds nothing, and some timeouts are budget artifacts rather than
# walls: r = 3's cap 824 timed out at 3600 s and solved in 23.2 min at 14,400 s.
#
# THEN ENUMERATE THE SHELL THE DESCENT STALLED IN, which produces the recorded
# ceilings.  Use the same command with --cluster 500 --fresh-instances -t 14400.  A
# --cluster 1 probe takes z3's first answer, which is the heaviest its bound allows, so
# asking an ALREADY-SATISFIED cap for many trails reaches lighter ones than probing
# below it.
#
# It improved all six: 824 -> 823, 1125 -> 1123, 1603 -> 1602,
# 1857 -> 1856, 2448 -> 2447, 2705 -> 2699, and the 2026-12-26 re-run under z3 5.3.3
# took r = 6 and r = 7 one bit further still, to 1855 and 2446.  On 2026-12-27 it paid
# 1122 -> 1121 and 2698 -> 2690, the second of those 8 bits below its own cap, which is
# the largest single gain this step has produced.  r = 3 is the case to cite.  Its cap 823 had
# timed out TWICE, once at the full 14,400 s, and the 824 shell then yielded a weight-823
# trail, so `unknown` is never evidence of absence.
#
# Give r = 5 -M 4000.  At 2500 it ends `unknown: max. memory exceeded` after ONE trail,
# 2.4 h into its 14,400 s, so it is memory-bound rather than time-bound.
#
# Give r = 4 and r = 8 -M 4000 too, at the deeper caps.  On 2026-12-27 their descents at
# 2500 ended `unknown: max. memory exceeded` after 2.8 h and 1.5 h, each with hours of
# its 14,400 s unspent, and the identical caps at 4000 came back sat and went on to beat
# both recorded ceilings.  ALWAYS read reason_unknown before calling a cap a wall, since
# a memory `unknown` and a timeout `unknown` are indistinguishable by elapsed time and
# only the second is an argument for a longer budget.
#
# All six ended INCOMPLETE, which costs a ceiling nothing but voids their DP sums.
# Three returned their best trail last, which looked budget-limited, but re-running all
# six on 2026-08-08, three at double the budget, moved NO ceiling.
```

`-A` is the question being asked, not a tuning knob.  At r = 3, the search solves `-A 129`
in 0.7 s but times out on `-A 120` after 900 s, and at r = 4 `-A 165` takes 34 s while
`-A 150` times out.  These probes establish "≤ X" well and "> X" not at all.  That is why
the r = 4 target bisection and the five smaller targets at r = 5 (both in README.md's
trail-search results) returned nothing usable.  **`-A` is a lever only where the true
minimum is within reach of the search, not a difficulty dial.**

The z3 runs are single-threaded, so on 8 cores several `-A` values can be probed in
parallel.  Those two ran that way, five and four at a time under `-M 1200` each, with
total resident memory near 2 GB.  Read results **from the output files**, not from a
runner's progress reporting, because a probe that has printed nothing may still be inside
its stage-A budget.

## 4. Deep differential fuzz

```bash
python3 tests/duplex-diff-fuzz.py -n 400000 --seed 0x1   # 40 min, 1.5 GB, 639,947 squeezes
```

It runs ~150 programs/s, linear in `-n`.  Memory grows with the run and reached 1.5 GB at
400,000, so the 40 minutes bound a sweep here rather than the 15 GiB.  It covers what KAT.txt
structurally cannot: split adds, both `*_encoded` entry points, explicit padding, and
successive squeezes.

## 5. The queued follow-up runs of 2026-08-02

The re-derivation queued six follow-up runs, and all six were run in August 2026.
[README.md](README.md) records what each returned.  The CBC dual-bound runs, the `gapAbs`
closure of r = 3, and the CBC r = 6 bracket are in its MILP conclusions.  The smaller `-A`
targets and narrow widths at r = 5, the minimization null result, the `--patterns 8`
sweeps, and the r = 4 target bisection are in its trail-search results.  Their commands
are in §2 and §3.

`hash-programs/plot-results.py` stays out of the re-derivation on purpose.  It is a viewer,
not a measurement, it needs CSVs from the `benchmark.*.bash` scripts first, and no
documented number depends on it.

## 6. Resource notes

* **Memory was not the constraint on the 2026-08-01/02 runs, but it is one on the shell
  probes in §3.**  Across all 28 runs of the 2026-08 re-derivation, the peak was 1.5 GB (the
  fuzzer), and no solver run exceeded 892 MB, against the 7.7 GiB the machine had then.
  (That 892 MB was an r = 4 `rows` probe on the since-withdrawn 225-box pattern, not a
  command in this file.)  Two things have changed since.

  The 6.38 GiB figure recorded elsewhere came from the `witness` encoding, which `rows`, now
  the default, replaces at ~1/7th the memory.  But `rows` bounds the *encoding*, not the
  run.  A single `check()` accumulates learned clauses for its whole `-t`, so **`-M` is the
  only thing that caps a long probe**.  The multi-hour shell probes added in 2026-08-06/08
  reach ~2 GB each, where the searches quoted in §3 peaked at 99–865 MB.

  Since `-M` is per process, a parallel batch needs N × M inside RAM.  Eight at `-M 2500`
  left 1.8 GiB of 15 free, and r = 5 wants `-M 4000` because it is memory-bound at 2500.
  For everything above §3's shell block, more RAM buys *parallelism* and deeper fuzz sweeps,
  not reach, since z3 is single-threaded and 7 of 8 cores idle during every trail search.
  For the shell block itself, RAM decides the process count, and the ceiling recipes were
  sized against it.
* **Change solver before lengthening a time limit, and measure the gap before either.**  An
  unchanged incumbent says nothing about whether more time would prove a cell, because
  proving is a dual-side question.  A dual bound is worth recording from any timed-out run,
  but it moves in discrete jumps and slows sharply near the end, so extrapolating it is
  optimistic.

  HiGHS closed in seconds what CBC could not close in hours, so treat a stalled dual bound
  as ambiguous between a hard problem and a weak solver, and settle that cheaply before
  budgeting hours.  [README.md](README.md#conclusions) has the measurements.  No cell at
  N=16, a=3 is open any more, and above r=8 nothing has been attempted, so superadditivity
  remains the only source there.

## 7. Diffusion, structural, algebraic and statistical evidence

§1–§6 cover the trail line (the MILP floors and the bit-level ceilings) because that is
what the 2026-08-01/02 re-derivation was about.  The rest of the evidence base is not
optional to re-derive.  **The diffusion floor and the sponge reach are inputs to every
`R*`, and full diffusion also sizes the `+ 3` margin term**
([CRYPTO-SECURITY-CLAIMS-PLAN.md](../CRYPTO-SECURITY-CLAIMS-PLAN.md) § 4.3 step 3).  A
refresh that skips this section leaves the shipped round counts resting on figures nobody
re-checked.  §1 already has the cheap members, and this section has the rest, with the
budgets they want.

[VERIFYING-CLAIMS.md](VERIFYING-CLAIMS.md) §§ 3, 10, 11, 12, and 15 hold the expected
outputs, the figures that must reproduce exactly, and the interpretation rules, so read the
results there.  The rule that matters most is that for the division property **UNSAT
("balanced") proves a distinguisher while SAT proves nothing at all**, so every "not
balanced" means "not provable by this model".  This section holds only the procedure and
the clock.

```bash
cd research && make    # links google-benchmark into every binary here but the *-verify ones

# The diffusion floor of 3 rounds, which binds R* at every capacity but C = 8.  In the
# N=16 table r=1 reads ~3.1% (one block), r=2 ~49.8% with skewed higher moments, and
# r>=3 50.0% with clean ones.  The second program corroborates it per output bit.
./permute-num_rounds -n 120
./permute-num_rounds-avalanche_matrix -n 100

# The structural probes, also in section 1 because they are cheap.
./permute-structural-probes -n 10000              # 0.3 s
./permute-zero_sum-probes -n 1                    # 8 s
python3 permute-invariant-subspaces.py            # 1.4 min

# The division-property model.  Budget ~1.5 h for the set.  Only the first two are
# gates, and a model that proved everything balanced would pass the first alone.
python3 permute-division-property.py --validate            # ~17 min; AES Square, 3 rounds
python3 permute-division-property.py --validate --inverse  # ~13 min; gates P^-1 AT 2 ROUNDS
python3 permute-division-property.py -r 1 -c byte --count  # ~7 min; all 2048 bits balanced
python3 permute-division-property.py -r 2 -c block --count # ~50 min; the 2^128 distinguisher
python3 permute-division-property.py --inside-out 0 1 -c block   # <1 s; MUST report a zero-sum

# The sponge reach.  C = 2 decides every capacity when it finds nothing.  r = 2 MUST
# report a balanced rate bit, which the block cube already implies.  Do not run r = 3
# as a scan.  One bit builds in 3.5 min, peaks at 7.6 GiB, and did not resolve within
# 8 h (2026-10-29), and a verdict needs all 1792 rate bits.  At C = 2, r = 3 is
# settled without the scan, by the forward half of the 2^896 zero-sum
# (VERIFYING-CLAIMS.md § 11), so the reach there is 3.
python3 permute-division-property.py --sponge 2 -r 2  # 3.3 min, 2.3 GB peak

# The sponge reach on the analogs, by enumeration.  The last case is the one that
# asks for a 4th round, 96 cubes of 2^36 at 44 s each.  The program uses every
# core for 2.4 h, so run it alone and under nice.  -o saves each cube as it
# finishes, and the same command resumes from that file.  -q keeps to the 2^24
# cubes and takes 4 s.
nice -n 19 ./permute-sponge_reach-analog-verify -o sponge-reach-analog.jsonl   # 2.4 h

# The sponge reach on the analog with the real geometry, by exact counting.
# --quick keeps to the 4-bit and 5-bit cells and takes 3.7 min.  A 6-bit case
# takes 6 min, and the whole run 1.2 h on one core, peaking at 2.5 GiB.  Each
# case is saved as it finishes, to a checkpoint file under results/, and the
# same command resumes from that file.  It needs numpy.
nice -n 19 python3 permute-sponge-reach-geometry-verify.py   # 1.2 h

# The inside-out zero-sums.  Part A checks the premises on the real state.  Part B
# brute-forces the reach at reduced width, and its table must be IDENTICAL at
# --reduced 2 and 3.  --rowcol adds the 4-round cube, at --reduced 2 only.
python3 permute-multiplicity-verify.py            # 4.4 s
python3 permute-multiplicity-verify.py --reduced 3 # ~35 min
python3 permute-multiplicity-verify.py --rowcol --skip-full-width   # 6.5 min
./permute-zero_sum-analog-verify                  # 3.3 min (~10 s with -q, skipping 2^32 cases)
./aes_enc-uniformity-verify                       # 2.2 min

# Do not run --inside-out 2 2 -c rowcol at full width.  No target block is
# trivially balanced at 2 rounds, so it is 4096 solves, and the per-bit cost was
# flat over block 0 (2026-10-29).  Forward took 21.2 min a bit at 2.7 GiB, backward
# 9.4 and 11.0 min at 3.5 GiB, each after a 2.1-2.2 min build.  That is at least
# 1070 h serial.  --max-bits 1 checks block 0 bit 0 of each half instead, the
# figure research/README.md quotes.  The first command MUST report both halves
# balanced, and its control, the column without the row, MUST NOT.
python3 permute-division-property.py --inside-out 2 2 -c rowcol --max-bits 1 -t 3600
#   35 min, 3.5 GiB
python3 permute-division-property.py -r 2 -c matrix-column --max-bits 1 -t 7200
#   1.3 h, 4.5 GiB

# The 4-round truncated differential.  Part A samples the argument's two rates on the
# real state, and Part B counts the whole event at widths 2 and 3.  It needs numpy.
# Every run MUST end "0 did not".  Each unit is checkpointed under results/, so a
# rerun reprints from there in seconds.
python3 permute-truncated-differential-verify.py --quick    # 7 s
python3 permute-truncated-differential-verify.py            # 8.4 min, 1.8 GiB
# The deeper draw behind README.md's full-width table.
python3 permute-truncated-differential-verify.py --full-width-seed 2 --samples 268435456 --widths
#   1.3 h, 0.3 GiB

# Statistical smoke test.  PractRand is external and runs ~2.3 s/GiB multithreaded, so
# ~36 s per stream, 0.6 GiB.
./duplex-prng-stream -C 4 -r 8 | \
    RNG_test stdin64 -tf 2 -te 0 -tlmin 256MB -tlmax 16GB -multithreaded
./duplex-prng-stream -C 4 -r 3 | \
    RNG_test stdin64 -tf 2 -te 0 -tlmin 256MB -tlmax 16GB -multithreaded
# The weakest stream, run longer.  It shows one "unusual" at 8 and 16 GiB that is gone from
# 32 GiB on.  7.4 min, 0.9 GiB.
./duplex-prng-stream -C 2 -r 3 | \
    RNG_test stdin64 -tf 2 -te 0 -tlmin 256MB -tlmax 256GB -multithreaded

# cch's non-claim rests on a measurement too: per-input diffusion at 3 AES rounds.
./simd_compress_aes_enc-num_rounds -n 100         # ~50% per input from 3 AES rounds; instant
```

[VERIFYING-CLAIMS.md](VERIFYING-CLAIMS.md) § 11 describes three traps in that set that have
each cost time once already.  They are the inverse gate at 2 rounds, the slow per-block cost
of `-r 2 -c block --count`, and `--reduced 3` as a control that should change nothing.

## 8. Where a refreshed figure has to land

Producing the number is half the job.  **Every figure this file re-derives is published in
more than one document, so fixing one copy is not fixing the figure.**  Grep the value
across all of these before calling it refreshed, and sweep the prose around each hit, since
it states the conclusion the figure was supporting.

| document | what it carries |
|---|---|
| [SPEC.md](../SPEC.md) | the Evidence section, the claimed `(C, R*)` instances, and the margin rationale |
| [README.md](README.md) | the record: the models, the caveats, and the full result tables |
| [VERIFYING-CLAIMS.md](VERIFYING-CLAIMS.md) | the expected outputs and the rules for reading them |
| [CHALLENGES.md](../CHALLENGES.md) | the published bracket table and the round counts each challenge is set at |
| [patterns/README.md](patterns/README.md) | `A(r)`, the solve times, and each pattern's `proven_optimal` |
| [CRYPTO-SECURITY-CLAIMS-PLAN.md](../CRYPTO-SECURITY-CLAIMS-PLAN.md) | § 4.3's `A(r)` row and the floors derived from it |
| [hash-programs/README.md](../hash-programs/README.md) | the default `--rounds=8` in its sample digest line and its benchmark claims, which name the round count they were measured at |
| [include/castella-duplex.hpp](../include/castella-duplex.hpp) | `Duplex::get_num_rounds_claimed`, which returns `R*` = 8 at every capacity |
| [hash-programs/castella.cpp](../hash-programs/castella.cpp) | the `--help` text, which takes both the claimed round count and the program's default from the header's function |
| [hash-programs/test-correctness.bash](../hash-programs/test-correctness.bash) | the assertions that pin the default `--rounds`, and three known-answer digests computed at it |
| [permute-division-property.py](permute-division-property.py) | its docstring and `--sponge` help, which say what the sponge scan decides and where the open question starts |
| [permute-degree-bound.py](permute-degree-bound.py) | the report's closing lines, which state the claimed round count |
| [AGENTS.md](../AGENTS.md) | Key Constraints states `R*` = 8, the `floor + 3` bound on it, and the bound's value at each capacity, as instructions that get acted on, so a stale value there is worse than a stale sentence |

Two of those bite in particular.  A changed ceiling or floor moves the brackets **and** the
bar a challenge has to clear, so CHALLENGES.md is a correctness target rather than a
narrative one, and an unreachable target published there is worse than a stale sentence.
And a figure whose *status label* changes (`optimal` ⇄ incumbent) has to change label
everywhere, because only `optimal` is a security bound.

**This table is the only list of these targets.**
[ADVERSARIAL-REVIEW-PLAN.md](../ADVERSARIAL-REVIEW-PLAN.md) § 7 keeps the same requirement
as a standing audit item but defers to this table, because the copy it once carried fell a
document behind.  What § 7 does own is the throughput figures (`hash-programs/README.md`,
`README.md`, `AGENTS.md`, and `research/README.md`), which §0 excludes from this file.  Add
a new carrier here, not there.
