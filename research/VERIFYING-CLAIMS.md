<!--
SPDX-FileCopyrightText: Steven Ward
SPDX-License-Identifier: MPL-2.0
-->

# Verifying the security claims

This is the guide for a skeptical user who wants to reproduce every piece of evidence behind the [security claims in SPEC.md](../SPEC.md#security-claims-and-non-claims).  [README.md](README.md) in this directory holds the models, caveats, and full result tables, and this file holds the mapping **claim → evidence → how to read the output**.

When a figure has to be *re-derived* rather than checked, [RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) is the procedure, with the commands and the budgets each run wants.  This file writes out a command only when it is cheap enough to run on the spot.  For the solver-backed evidence (§4, §5, §11, §13) it gives the expected result and the rules for reading it, and cites the runbook section that produces it.

**No security-relevant claim may appear in this repository's documentation without a row in the table below.**  Each row is either backed by commands that reproduce its evidence or explicitly labeled a *conjecture* (supported by evidence, never provable) or *evidence pending*.

## Summary

| # | claim (stated in SPEC.md) | kind | how to verify |
|---|---------------------------|------|----------------|
| 1 | The flat sponge claim (level `64·C` bits) | conjecture | not verifiable, only falsifiable by attack (§1) |
| 2 | The spec, the C++, and the KAT file agree | executable | §2 |
| 3 | Full bit diffusion of `P` needs 3 rounds | executable | §3 |
| 4 | Trail bounds: A = 9/45/129/165/234/270/354/390 solved at r = 1..8, covering every shipped round count | executable (solver) + arithmetic | §4 |
| 5 | 3 AES rounds per Castella round is the right count | executable (solver) + structural argument | §5 |
| 6 | `R*`, the strengths table, and the SHA-3 mapping | arithmetic | §6 |
| 7 | Mode reductions (duplex→sponge, tree→node, MAC) | proof | §7 |
| 8 | Fast paths never change a digest | executable | §8 |
| 9 | No PRNG forward secrecy unless `forget()` is called | non-claim, and executable for `forget()` | §9 |
| 10 | Structural probes: subspace escape, fixed-point screen, round-constant properties, slide-resistance screen, and the exact invariant-subspace search (exhaustive over every byte-aligned subspace that each layer maps onto a coset of itself, with a round-constant criterion that decides 8 rounds and nothing at 6) | executable | §10 |
| 11 | Zero-sum (cube) probes (random cubes), and the bit-based division property for chosen cubes: a 1-round distinguisher needing exactly one byte, and a 2-round one at 2^128, plus the independently verified even-multiplicity argument behind them, which gives inside-out zero-sums of 3 rounds from one block and 4 from a row and a column, and a uniformity construction reaching 6 from one fixed byte, whose forward half is a 3-round distinguisher through the sponge at `C` = 2 | executable | §11 |
| 12 | PractRand statistical smoke test of the PRNG stream | executable (external tool) | §12 |
| 13 | Trail tightness (r=1 bound proven tight, r=2 through r=8 bracketed on solved floors) and first-order differential clustering | executable (solver) | §13 |
| 14 | Rebound-attack resistance of the default rounds | evidence pending (the margin argument is withdrawn) | §14 |
| 15 | Algebraic-degree bound and zero-sum / integral distinguisher reach | executable | §15 |
| 16 | r≥2 trail tightness, and the r≥5 ceilings that each rest on a single imported MILP pattern | evidence pending | §16 |
| 17 | A truncated differential distinguishes a 3-round instance through the sponge at every capacity, and a 4-round one at `C` = 2, which sets the attack reach | executable | §17 |

The C++ programs need the repository toolchain (GCC 14+ and `make`), and building `research/` also needs [google-benchmark](https://github.com/google/benchmark).  The nine scripts need Python 3 and the following:

| script | needs |
|---|---|
| `spec-conformance.py` | nothing beyond Python 3 |
| `permute-degree-bound.py` | nothing beyond Python 3 |
| `permute-multiplicity-verify.py` | nothing beyond Python 3 (it imports `spec-conformance.py` and solves nothing) |
| `permute-min-active-sboxes.py` | [PuLP](https://pypi.org/project/PuLP/) and [highspy](https://pypi.org/project/highspy/), with the venv recipe in [RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 1.  Without highspy, `--solver` defaults to CBC, which ships with PuLP but proves nothing above r = 3, so install highspy.  HiGHS is packaged on Arch (`highs` + `python-highspy`) but PuLP is not, so the venv is required either way |
| `permute-trail-search.py` | the [z3](https://github.com/Z3Prover/z3) solver (Arch `python-z3-solver`) |
| `trail-model-crossvalidate.py` | nothing beyond Python 3 (its layer machinery comes from `permute_model.py`) |
| `permute-invariant-subspaces.py` | nothing beyond Python 3, for the same reason (it solves nothing itself) |
| `permute-division-property.py` | z3 |
| `permute-truncated-differential-verify.py` | [numpy](https://numpy.org/) (Arch `python-numpy`), and it imports `spec-conformance.py` |

All commands run from `research/` unless noted.

## 1. The claim itself cannot be verified — only falsified

The flat sponge claim is a conjecture, which no program output can establish.  Any attack on a claimed instance cheaper than the generic bound *falsifies* it, which is exactly what it is for.  [CHALLENGES.md](../CHALLENGES.md) publishes concrete reduced-round targets and the grand (claim-falsifying) challenge.  Everything below verifies the **evidence** offered in the claim's support and the **reductions** that transfer it to the modes, and none of it proves the claim.

## 2. The spec, the implementation, and the KATs agree

The proofs and bounds are about the *specified* constructions, and this row shows the shipped code computes them.

```bash
python3 spec-conformance.py     # independent pure-Python implementation of SPEC.md
```

It must print `../tests/KAT.txt: 91 KATs verified, 0 failed` and exit 0, in seconds.  `make test` runs this from `research/`.  The command above is the quick check after any spec or KAT change.

```bash
make test                       # at the repository root
```

This runs the fixed tests (pinned duplex/tree KATs, constraint enforcement, squeeze distinctness), the KAT file checker, the randomized thread/split digest-equivalence tests, the folded-vs-generic permute comparison, the differential fuzzer, the 31 example digests, the 141-assertion CLI script (which includes the keyed-MAC round trips), and finally research's three Python scripts (the spec-conformance script above, the trail-model cross-validation, and the invariant-subspace self-test).  Every suite must report success.  (The Python steps need `python3`.)

## 3. Full bit diffusion at 3 rounds

```bash
./permute-num_rounds -n 120
./permute-num_rounds-avalanche_matrix -n 100    # corroborating statistics
```

In the `## N=16` table, `μ` is the mean number of output bits flipped by a one-bit input change (ideal: 1024, half the 2048-bit state), and `diff.%` is the same as a percentage.  Expect 1 round at ~3.1% (one block diffused), 2 rounds at ~49.8% but with skewed higher moments (`γ₁`, `γ₂` far from 0), and 3 rounds and beyond at 50.0% with `ε` < 0.1 and clean higher moments.  The avalanche-matrix program confirms per-bit uniformity.

## 4. Trail bounds (the `R*` floors)

The MILP model proves lower bounds on differentially active AES S-boxes per characteristic, and `A` active S-boxes bound any characteristic's probability by `2^−6·A` and any linear trail's correlation by `2^−3·A`.  [README.md](README.md#findings-minimum-active-s-boxes-in-castellapermute) has the model, the assumptions, and the scope caveats (single characteristics only, so necessary but not sufficient).

```bash
# validation: r=1 is pure AES, so this must print the published bounds 1, 5, 9, 25
for a in 1 2 3 4; do python3 permute-min-active-sboxes.py -N 16 -a "$a" -r 1; done
```

The claimed floors themselves are a solver run rather than a check, and [RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 2 has the commands and the budgets.  Expect every row `optimal`, with `A` = 45/129/165/234/270 at r=2..6 (~45 min for the set) and 354/390 at r=7 and r=8, which need 2.1 h and 4.0 h and are worth running separately.  highspy is required in practice, since under CBC only r<=3 ever proves, and r=3 alone takes 1.2 h there against 16 s under HiGHS.

Only rows whose status is `optimal` are valid bounds, and `NOT proven` is an upper bound on the minimum that yields no security statement.  **Check the status column on every row.**  Four figures that stood in these documents (`N=16, a=3` at r=3, 4, 5, and 6) were timed-out incumbents recorded as optima or as the best known, and cheaper solutions later refuted all four.

**When a cell will not close, change solver before changing `-t`.**  CBC could not prove `N=16` above r=3 at any limit up to 90 minutes, and its dual bound decayed from 98% of the incumbent at r=3 to 57% at r=4 and under 5% at r=6, which looked like a relaxation weakening with depth.  It was a property of CBC.  HiGHS closes r=3 in 16 s with a 0% gap, single-threaded, and goes on to close r=4, r=5, and r=6.  A dual bound that will not move is evidence about the solver at least as much as about the problem.

## 5. Three AES rounds per Castella round

Both comparison columns are solver runs too, in [RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 2's Table 2, ~4 h for the set in sequence, or about an hour with the seven runs in parallel.  Expect `a` = 4 to follow exactly 25·r and to report `NOT proven` from r=3 on (the status column again).  Expect `a` = 2 to prove through r=3 (5, 25, and 105 against `a` = 3's 9, 45, and 129), with incumbents above that, where r=4, 5, and 6 each run out the full `-t`.

The two comparisons rest on different things, and only one of them is proven.

Against **a = 2**, the case is proven and direct.  Compared at equal transposes, a = 3 is ahead at every round count both columns close (9, 45, and 129 against 5, 25, and 105), so more AES rounds between transposes buy more active S-boxes per transpose.  No equal-AES-budget comparison is supported by proven data, and no a = 2 figure above r = 3 is published to reproduce.

Against **a = 4**, the proven points run the *other* way.  At r = 1 and r = 2, the only cells a = 4 has closed, it beats a = 3 (25 against 9, 50 against 45), as 33% more AES work should.  From r = 3 on, this reverses, with a = 4's counts following exactly 25·r (≤ 75, ≤ 100, ≤ 125), because the AES 4-round hourglass trail re-concentrates to one byte before every transpose, so the transpose never engages.  Those r ≥ 3 figures are incumbents, so this is a **structural regularity holding at every measured round count, not a solver proof**, and the summary row above is not labeled as proven.  [README.md](README.md#conclusions) has the full statement.

## 6. The arithmetic: `R*`, strengths, SHA-3 mapping

This is pencil and paper from the rows above, with the derivations written out in SPEC.md.  The trail floor for claimed level `b` is the smallest `r` with `6·A ≥ 2b`, and every input is now a solved `A`, giving r = 2/3/4/5/6/7/8 for b ≤ 135/387/495/702/810/1062/1170.  The bound max(diffusion floor, trail floor, sponge reach, attack reach) + 3 then gives **7/6/6/8 for `C` = 2/4/6/8, and the published `R*` of 8 meets it in every row**.  The diffusion floor is 3 (§3), and the sponge reach is 2, or 3 at `C` = 2 (§11), so the sponge reach raises no row.  The attack reach is 3, or 4 at `C` = 2 (§17), so it raises the `C` = 2 row's binding floor from 3 to 4.  The `+ 3` is a fixed margin sized by full diffusion, so verifying the rationale means checking §3, §11, and §17 too, not only the floors.  A sponge-interface distinguisher or an attack reaching 6 rounds would oblige 9 at every capacity where it works, and nothing reaching 5 or fewer obliges a change.

One cell of that arithmetic has no slack and is worth checking on its own.  `C` = 6 is the only row where `2b/6` lands on an integer, so it needs `A(3) ≥ 128` and gets **129**, clearing by one active S-box where the other rows round up and clear by 2, 43, and 63.  At `A(3)` = 127, its trail floor would be 4 and its bound 7.  Nothing there is unsound, since 129 is a converged optimum and the deepest cell both MILP solvers close independently.  But it is the figure most exposed to being derived rather than chosen, which is why SPEC.md names `C` = 6, not `C` = 8, as the row to re-examine first if the revision trigger fires.

Four rounds support a solved **495** bits, 17 bits short of 512, so the 512-bit floor is r = 5.  No further solving can revisit that, because `A(4) = 165` is exact.

The strengths table is the generic random-sponge bounds capped by output length, and the SHA-3 table is capacity and output-length matching.  The `castella` program's capacity rule (smallest even `C` with `16·C ≥ 2n`) is `num_digest_bytes_to_capacity_blocks` in [../hash-programs/castella.cpp](../hash-programs/castella.cpp), exercised across digest sizes by the CLI test script.

## 7. Read the mode reductions, which are proofs

The duplex-is-a-sponge argument, the tree-collision reduction, and the MAC argument are in [SPEC.md § Proven mode reductions](../SPEC.md#proven-mode-reductions), and verifying them means checking the reasoning, not running code.  Some corroboration that the implementation matches the objects the proofs describe is machine-checkable.  The KATs and conformance script (§2) cover the duplex and tree, and the CLI script's keyed round trips cover the MAC framing.  The equivalence tests confirm the tree digest is independent of threading and `add()` granularity, as the decodability argument requires.

## 8. Fast paths never change a digest

The VAES/x2/folded paths and the generic paths are claimed bit-identical.  That is an *implementation-equivalence* claim, with no separate cryptographic object to analyze:

```bash
sh run-research.sh    # includes permute_inv-verify, permute_x2-verify, duplex_x2-verify, cch_x2-verify
```

plus the randomized equivalence tests in `make test`.  Each program must print a `passed: N …` line naming what it compared and exit 0.  At the default `-n`, `permute_x2-verify` reports 14,008 comparisons, `duplex_x2-verify` 22,400 squeeze comparisons, `cch_x2-verify` 2000 digest comparisons, and `permute_inv-verify` 6528 round trips, each scaling linearly with `-n` (`run-research.sh` passes much larger counts).  A mismatch aborts on the assertion instead, so a missing line is itself the failure signal.  (`permute_inv-verify` also round-trips the folded forward path through the unchanged generic inverse.)

`Castella::permute_folded` against `Castella::permute_generic` is the one comparison that runs both paths in a single build, so it does not depend on the KATs as an intermediary:

```bash
cd ../tests && make permute-equivalence && ./permute-equivalence
```

It must print `passed: 2176 comparisons of permute_folded against permute_generic` (every supported state size × every round count × 32 random states).  `make test` also runs it.  On a build without VAES it reports that `permute` *is* `permute_generic` there, so the comparison proves nothing.

## 9. The PRNG forward-secrecy non-claim

There is nothing to verify without `forget()`, because it is a non-claim, documented so nobody assumes otherwise.  `permute_inv-verify` in §8 demonstrates the fact that makes it necessary, that `P` is invertible.

`forget()` is the exception the non-claim names, and its part is executable.  SPEC.md defines it as `squeeze(16R)` followed by `add` of the bytes returned, and the differential fuzzer checks the C++ member against that definition in the Python model:

```bash
cd ../tests && make duplex-diff-driver && python3 duplex-diff-fuzz.py
```

It must print `200 programs, 325 squeezes verified, 0 failed`.  The pinned run calls `forget` 136 times across 97 programs.  `make test` also runs it.  The erasure itself needs no run, since absorbing the outer state's own bytes zeroizes it.

## 10. Structural probes and the exact invariant-subspace search

```bash
./permute-structural-probes -n 10000
```

It must print `all pass/fail checks passed` and exit 0 (~0.3 s).  Probe 1's tables must show zero subspace re-entries at every round count, residual-structure means near the printed random-model expectations, and in-subspace avalanche ≈ 1024 bits from 3 rounds.  Probes 2 and 3 must print only PASS lines, covering the fixed-point screen, the round constants (seed value, nonzero, distinct, and no shifted predecessors), and the **slide-resistance screen**.

That screen checks that no whole-round shift relates two rounds' constants by a fixed XOR difference, ruling out an affine self-similar schedule, the precondition for a slide with or without a twist.  [README.md](README.md#findings-structural-probes-of-castellapermute) has the results and scope caveats.  The probes cover the transpose's natural symmetry classes, and the slide screen closes the constant-schedule route to a slide but not rebound-style attacks.

The sampling in probe 1 is superseded, for invariant subspaces, by an exhaustive computation:

```bash
python3 permute-invariant-subspaces.py
python3 permute-invariant-subspaces.py --self-test
```

It must print `no invariant subspace exists in any class decided here` and exit 0 (~1.5 min).  The figures that must reproduce exactly are 690,880 two-dimensional affine subspaces of F₂⁸ with **85** having an affine S-image, **0** of those preserving their direction space, **0** at dimension 3, **0** MixColumns-compatible 1-dimensional column labelings, a single-byte support closure of **256**, **0 of 48** on each class's `round constants lying in the class` line (one 16-block constant layer per round and AES round), and a forced closure of **2048** for all seven classes.  Section 6 must print **0 of 255** constant S-box components, **23** as the sums the linear layers need, and a `dim W` of 896, 1264, 1624, **1976**, 2008, **2031**, and 2045 at 3 to 9 rounds and 2048 from 10 to 16, with `undecided at the claimed 8 rounds`.  The program pins those dimensions, so a different value exits 1.  Section 7 must print `no common invariant` at 8 and 9 rounds, each with **1** component, at equation ranks of **2032 of 2032** and **2046 of 2046**, and `not run` from 3 to 7 rounds.  An undecided row there exits 1.

The `[control: … 2 rounds 128]` figures beside the first two classes are the positive control.  With the round constants zeroed, the two block classes *are* invariant, at dimension 128, and a control reading 2048 there would mean the closure test had no power.  The third class deliberately prints `[control: 1 round 2048, 2 rounds 2048]`.  ShiftRows and MixColumns break the symmetric-matrix class rather than the constants, so zeroing them controls nothing.  Read a 2048 as a failure only on the two block classes.

[README.md](README.md#findings-exact-invariant-subspace-search-over-castellapermute) has the results, the DDT cross-check behind the 85, and the scope.  The search is exhaustive over the byte-aligned subspaces that every layer maps onto a coset of themselves, and every coset of one, exact but offset-sampled for the seven symmetry classes, and it does not cover subspaces that are neither.  A byte-aligned subspace invariant under `P` but not layer by layer is not covered either, and trivial 2-point ones exist for any permutation of this width.  The fixed-point case (the empty support) remains the screen above, since exhausting it is infeasible.

## 11. Zero-sum (cube) probes

```bash
./permute-zero_sum-probes -n 1
```

It must print `all pass/fail checks passed` and exit 0 (~9 s).  The 1-round rows must show the two explained structural zero-sums, exactly 1920 surviving bits for single-block (the positive control) and all 2048 for spread, and every row from 2 rounds on must be 0.  A surviving bit at 3+ rounds is a zero-sum distinguisher of the reduced-round permutation and fails the run.  [README.md](README.md#findings-zero-sum-cube-probes-of-castellapermute) has the results and the scope, which is black-box random cubes up to k = 16 only.

Those rows measure **random** cubes.  A chosen, structured cube does better on both, which the bit-based division property decides rather than samples:

```bash
python3 permute-division-property.py --self-test
python3 permute-multiplicity-verify.py --self-test     # 6 s
python3 permute-multiplicity-verify.py                # 4.4 s
```

The solver runs the expectations below read (`--validate` with and without `--inverse`, `-r 1 -c byte --count`, and `-r 2 -c block --count`) and the brute-force `permute-multiplicity-verify.py --reduced 3` are in [RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 7, with their budgets.

`--validate` must reproduce AES's Square distinguisher in **both** directions, `128/128 balanced` at 3 rounds and a reachable bit at 4.  Only the pair is evidence, since a model that proved everything balanced would satisfy the first alone.

`--validate --inverse` gates the `P⁻¹` layers the same way but **at 2 rounds, not 3**, and that asymmetry is expected.  `aes_round` is SB, SR, MC and ends on a linear layer, while `inv_aes_round` is MC⁻¹, SR⁻¹, SB⁻¹ and ends on an S-box, and a division property crosses a linear layer untouched but never survives an S-box.  Measured, AES⁻¹ is 128/128 at 1 and 2 rounds and 0/128 at 3.  "Fixing" that constant back to 3 makes the gate fail.

`-r 1 -c byte` must then report **all 2048 output bits balanced**, where the C++ probe's random cube of the same dimension leaves 1920.  `-r 1 --bits 7` and `-r 1 -c scattered` must both report *not* balanced, which pins the result to byte alignment rather than to cube size.

At `-r 2`, the cube matters.  `byte`, `column`, `--bits 64`, and `--bits 96` are all not balanced, and `-c block --count` reports **all 2048 output bits balanced** across all 16 target blocks, a 2-round integral distinguisher with 2^128 data.  Budget ~50 min for that one.  Per-block cost ranges from ~2.0 to ~11.7 min on an idle machine, depending on which of round 1's output bytes feeds round 2, and that ~6× spread is structural, the same busy or idle, so a block taking minutes longer than its neighbors is not stuck.

This result does not need the model either, because the README's three-step proof is exact at every step and needs no Square distinguisher.  Remember that UNSAT ("balanced") proves a distinguisher, while SAT proves nothing at all, so every "not balanced" is "not provable by this model".

`--inside-out FWD BWD` propagates **one** middle-state cube in both directions, transposing it for the backward half.  The two directions read a bit-set differently, forward as the middle state and backward as one transpose past it, so without that step the same bit-set names a *row* of the byte matrix forward and a *column* backward.  `--self-test` is the regression, failing if the backward half would read the cube untransposed.  (The individually meaningful backward run is `-r 2 -c block --inverse`, ~37 min.)

**At 1 round, a half whose cube reaches beyond the target's block is decided without solving.**  A `block` cube's backward half puts one byte of the cube in every block, so the other 120 cube bits cannot reach any one target, and each value of the target's inputs repeats 2^120 times.  No division trail can carry those bits, so **`--inside-out 0 1 -c block` must report a zero-sum in under a second**, every block marked `120 cube bits cannot reach it`.  `--inside-out 2 1 -c block` then certifies the 3-round zero-sum at the cost of its forward half, the `-r 2 -c block` scan above.

**Through the sponge interface the reach is 2, or 3 at `C` = 2, the figures SPEC.md's margin counts.**  `--sponge 2 -r 1` must report a balanced rate bit without solving, and `--sponge 2 -r 2` must report one by solving, block 0 bit 0, in about 3.5 min.  Both follow from the `block` cube, which lies in the rate, so a failure means the sponge geometry is wrong.  `--self-test` checks that geometry against the transpose.

The 3 at `C` = 2 comes from an argument and one program, not from this scan.  The argument is the forward half of the 2^896 construction, which needs four whole free blocks on an AES diagonal.  ShiftRows sends positions 4·((`c` + `r`) mod 4) + `r` to column `c`, so the diagonals are {0, 5, 10, 15}, {3, 4, 9, 14}, {2, 7, 8, 13}, and {1, 6, 11, 12}.  At `C` = 2, the rate is blocks 0 to 13 and the last two bytes of block 13 hold the suffix and the pad, so message bytes fill all four blocks of {1, 6, 11, 12} and of no other diagonal.  At `C` ≥ 4, blocks 12 to 15 are capacity, and every diagonal has one of them.  `./aes_enc-uniformity-verify` (below) decides the fact the argument rests on, that three AES rounds from a free diagonal leave every byte uniform.

`./permute-sponge_reach-analog-verify` (RE-DERIVATION-RUNBOOK.md § 7, 2.4 h, or 4 s with `-q` for the 2^24 cubes alone) puts both open questions to analogs by enumeration.  With one capacity block on the 3-bit-cell analog, the rows at 2 and 3 rounds must read `zero-sum`, and the row at 4 rounds must read `not balanced` at rank 36.  With two capacity blocks, the 4-bit rows must read `zero-sum` at 2 rounds and `not balanced` at rank 32 at 3.  The 3-bit rows there must read `zero-sum`, `partly`, and `not balanced` at 2, 3, and 4 rounds.  It must end `passed:`.  A `not balanced` row bounds the cube technique on that analog and nothing more.  So the table supports a reach of 3 at `C` = 2 and of 2 at `C` ≥ 4, and it closes neither question.

`python3 permute-sponge-reach-geometry-verify.py` (RE-DERIVATION-RUNBOOK.md § 7, 1.2 h, or 3.7 min with `--quick` for the 4-bit and 5-bit cells alone) puts the 3-round question to an analog with the real geometry, where 12, 10, and 8 rate blocks are the shapes of `C` = 4, 6, and 8.  Each cell width must first report that counting equals enumeration.  The rows with 14 rate blocks must read `zero-sum` at every width, which is the `C` = 2 result above.  At 4-bit cells, every row must read `zero-sum`.  At 5-bit cells, the rows with 12 rate blocks must read `zero-sum`, and those with 10, 8, and 1 must read `not balanced`.  At 6-bit cells, every row below 14 rate blocks must read `not balanced`.  It must end `33 expectations held, 0 did not`, or `22 expectations held, 0 did not` with `--quick`.  Only the rows with 14 rate blocks follow from an argument, and the others pin what seeds 1 and 2 gave.  A `not balanced` row is one capacity value whose sum is nonzero, which gives no rank and bounds the cube technique on that analog and nothing more.  So the table supports a reach of 2 at each of `C` = 4, 6, and 8, and it closes no question.

`permute-multiplicity-verify.py` checks the argument those results rest on, and it must exit 0.  Its Part A decides the premises on the real 16×16 state against `spec-conformance.py`.  One round is the transpose of a block-local AES phase (200 random states), and a block-0 cube moves exactly 16 of the 256 output bytes, all at byte 0.  The block map is a bijection (the S-box is a permutation, and `aesenc`'s post-SubBytes tail is F2-affine of **rank 128/128**, where the rank is exact and only the affinity is sampled).  The multiplicity is 2^120 and even, and the 1-round byte cube zeroes all 256 output bytes exhaustively over its 2^8 states.

Part B then sets the argument aside and sums actual XORs at reduced width, where a full-block cube is enumerable.  The reach table must come out **identical at `--reduced 2` and `--reduced 3`**, which is the point of paying 35 min for the second.  A row cube gives forward 2 / backward 1, a column 1 / 2, and a diagonal 1 / 1, so the best inside-out reach from one cube is **3**, from a row or a column.

`--rowcol --skip-full-width` (6.5 min) adds a `rowcol` row, which must read forward 2 / backward 2, an inside-out reach of **4**.  `./permute-zero_sum-analog-verify` (3.3 min, or about 10 s with `-q`) checks row ∪ column and every block's AES diagonal exhaustively on a 4-bit-cell analog that keeps ShiftRows.  It also enumerates the two halves of the 2^896 six-round construction, `diag-rows` forward and `column-cols` backward, which must each read `zero-sum` at 3 rounds and `not balanced` at 4.  Its second table sums the cube of every rate block over the rate outputs only.  Every row there must read `zero-sum` except two capacity blocks at 3 rounds, which must read `not balanced` at rank 32.  Its third table counts the 6-round one-fixed-cell construction exactly.  There the rows at 3 AES rounds must read `zero-sum` with cells uniform `yes`, and the controls at 4 AES rounds must read `not balanced` and `no`.  Its fourth table measures the space a 7th round would need, which must have dimension 60 at 0 AES rounds, more than 0 at 1, and 0 at 2 or more and for the random permutation.  It must end `passed:`.  `./aes_enc-uniformity-verify` (2.2 min) decides on real AES rounds the two facts the 2^896 form rests on.  Its rows at 3 rounds must read 16 uniform bytes for a free diagonal forward and a free column inverse, and every other row's verdict must read `not`.  It must end `passed:`.

Four controls must all hold:

* The round constants must be irrelevant (balanced with them on and with them zeroed).
* A random bijective S-box must still balance, so the argument really does not use AES.
* A **non-bijective 2-to-1** S-box must still balance, so the mechanism is the *parity* of the multiplicity, not bijectivity.
* An S-box with one collision and one unreachable value (254 odd preimage counts) must break the zero-sum at a single round.

That last control is what makes the test capable of failing at all, so if it ever passes, the failure is in the test.

[README.md](README.md#findings-bit-based-division-property-of-castellapermute) has the results, the structural proof behind the 2-round case, and the scope.  The 1-round case is also checkable without the model at all, from 2^8 states, since XORing the permutation over one varying byte zeroes the whole 2048-bit output.

## 12. Statistical smoke test (PractRand)

This needs [PractRand](https://pracrand.sourceforge.net/)'s `RNG_test`, an external tool that no repo script runs:

```bash
./duplex-prng-stream -C 4 -r 8 | RNG_test stdin64 -tf 2 -te 0 -tlmin 256MB -tlmax 16GB -multithreaded
./duplex-prng-stream -C 4 -r 3 | RNG_test stdin64 -tf 2 -te 0 -tlmin 256MB -tlmax 16GB -multithreaded
./duplex-prng-stream -C 2 -r 3 | RNG_test stdin64 -tf 2 -te 0 -tlmin 256MB -tlmax 256GB -multithreaded
```

Each `-C 4` run must report `no anomalies` at every checkpoint (recorded runs: 770 test results through 16 GiB for both, ~2.3 s/GiB).  The `-C 2 -r 3` run must report one `unusual` on `[Low8/64]DC6-9x1Bytes-1` at 8 and 16 GiB, and `no anomalies` at every other checkpoint through 256 GiB (915 test results there).  The streams are deterministic, so any other flag is a change, and one that grows with the data would be a real bias.  Read it as a smoke test only, since passing means nothing cryptographically, while a failure at 3+ rounds would be a real distinguisher.  [README.md](README.md#findings-practrand-statistical-smoke-test-of-the-duplex-prng) has the findings.

## 13. Trail tightness and differential clustering

The §4 MILP bounds are *lower* bounds on active S-boxes.  This row checks from the other side whether real bit-level characteristics attain the bound, and measures first-order clustering.  It needs the z3 solver (Arch `python-z3-solver`).

```bash
python3 permute-trail-search.py --self-test          # model self-checks, <1 s

# permute_model.py IS a third implementation of P, and this compares it with the
# KAT-verified one in spec-conformance.py over 240 random state pairs, r=1..6.
# It takes 0.8 s, needs no z3, and `make -C research test` runs it too.
python3 trail-model-crossvalidate.py
```

The trail runs themselves are in [RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 3, with the per-round-count commands, their `-t` and `-M`, and the two shell levers, which [permute-trail-ceilings.bash](permute-trail-ceilings.bash) wraps together with the seed and shell offset each recorded ceiling needs.  What the output has to say is below.

At r=1, the search must minimize to weight 54 = 6·A and print `optimal for this pattern` (the byte-level bound is exact for one round), and the cluster must then enumerate 837 characteristics with total DP 2<sup>−51.8</sup> (`complete`).  The weight 54 and the `complete` are the guaranteed part.  The count and total come from z3 5.3.3 (histogram 54:1, 59:72, 62:6, 63:758, 2<sup>−51.75</sup>, 4.3 min wall), and they reproduce only while z3's default variable ordering stays the same.  Which weight-54 differential the search lands on is a solver choice.  z3 4.16 landed on one with 1048 summing to 2<sup>−51.66</sup>, and an earlier run under a different model found 847 summing to 2<sup>−51.8</sup>.  Expect a gain near 2 bits over the 2<sup>−54</sup> single trail.

r=2 finds a realizable trail of weight 302.  The recorded ceiling is the lighter **293** a cluster shell returns on that same trail's differential (`--cluster 1 --cluster-shell -9 --weight-encoding totalizer`, ~4 min), so the bracket is [270, 293], not a solved minimum.  Bisecting the cap reaches only 294, with 292 timing out.  The 293 was first seen inside an enumeration of the already-satisfied cap-294 shell, and the runbook's one-shot probe reproduces it directly.

The single-pattern runs return weight 903 at r=3 and 1154 at r=4, real characteristics, each re-propagated in Python and checked against the DDT.  Both round counts have **solved floors** (§4).  A(3) = 129 gives 6·A = 774, and A(4) = 165, converged under HiGHS, gives 990 (it was 828, from the superadditive A(1) + A(3) = 138).  The recorded brackets are **[774, 823]** and **[990, 1121]**, and r=5 through r=8 are bracketed too, at **[1404, 1602]**, **[1620, 1855]**, **[2124, 2446]**, and **[2340, 2690]**.

None of the six ceilings is what a single trail-search run prints.  Each is the end of three steps: a `--random-seed` sweep for a good trail, a descent of that trail's own weight shell, and an enumeration of the last shell the descent satisfied.  Those took r=3 and r=4 from 841 and 1151 through 824 and 1125 to **823** and 1123, and r=5 through r=8 from 1633, 1887, 2473, and 2725 through 1603, 1857, 2448, and 2705 to **1602**, 1856, 2447, and 2699.  The r=6 and r=7 ceilings then fell one bit further, to **1855** and **2446**, when the same three steps were re-run on 2026-12-26 under z3 5.3.3, which finds different trails than the 4.16 the rest were recorded under.  Running the descent step that the 2026-12-26 batch had skipped, at `-M` 4000 on 2026-12-27, then took r=4 and r=8 to **1121** and **2690**, from 5.3.3 sweeps of 1152 and 2727 through descents that stalled at satisfied caps of 1122 and 2698.  [RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 3 has the step-by-step recipe and the seed and shell offset each ceiling needs, and README.md has what changed with the solver version.

Three properties of the result matter here:

* **The third step is not optional polish.**  At r=3, the descent asked cap 823 directly and timed out twice, once with the full 14,400 s, and the enumeration of the satisfied 824 shell then returned a weight-823 trail.
* **Seeds are worth little.**  The sweeps spanned only 1633–1638, 1887–1890, 2473–2478, and 2725–2729, 3–5 bits against the 18–37 the shell then bought.
* **All six enumerations ended `INCOMPLETE`**, which costs a ceiling nothing but means none of their `DP(differential | pattern)` sums may be quoted.  Three returned their best trail last, which looked like a budget limit, yet re-running all six on 2026-08-08, three at double the budget, moved **not one ceiling**, so do not expect a longer run to.  A larger `-M` is a different matter.  At `-M` 2500 the r=4 and r=8 descents of 2026-12-27 ended `unknown: max. memory exceeded` with hours of their budget unspent, and the identical caps at 4000 came back `sat`.

From r=5 up, the activity pattern is imported rather than searched, because stage A has never returned one at that width and r = 5, and it was skipped rather than retried at r = 6, 7, and 8.

**Do not re-solve those four patterns to check a ceiling, because they are committed** as `patterns/pat-r5.json` … `pat-r8.json` ([patterns/README.md](patterns/README.md)).  The trail-search commands run straight off a clean checkout, and without those files the r ≥ 5 half of the bracket table does not reproduce at all.  Re-deriving the set costs ~6.5 h of MILP and is a *refresh* rather than a verification, which is the runbook's job.

Which trail a run lands on is otherwise solver luck (r=2 runs have returned 302, 313, 314, and 315, and the 416 r=3 trails ranged 841–903, 21 of the first 128 landing on exactly 903), so only r = 1's result, a proven minimum, is guaranteed to reproduce from a single run, and the recorded ceilings come from the recipe above.

Dropping `--no-minimize` shows the other side of that because the minimization reports `unknown` however long it is given.  At r=2, that was measured three ways (`witness` to 60 min, `rows` to 30 min, and a totalizer weight bound to 30 min), and at r=3 and r=4 it returns `unknown: canceled` after 1200 s each, leaving 903 and 1154 standing.  Across the r=3 seed sweep, 31 further attempts at 600 s each yielded 0 improvements.  That is *why* every ceiling above r=1 is a ceiling rather than a minimum.  Budget several GiB and an hour for that, and pass `-M` (see the README) so an overrun ends the call instead of the process.

The tightness and clustering results remain conservative for the claim, since where a proven floor exists a real trail never falls below it, and 2 bits of clustering is immaterial against the r=2 floor of 270.  [README.md](README.md#findings-bit-level-trail-search-and-clustering-in-castellapermute) has the results, the encoding-choice lesson, and the scope.

## 14. Rebound-attack resistance is not modeled

There is nothing to run, and no argument to read.  The margin argument this section pointed to is withdrawn, because it priced a truncated outbound by its active S-boxes, a bound that holds for a characteristic only.  [README.md](README.md#analysis-rebound-attack-resistance-margin-argument-of-2026-07-20-withdrawn-2026-11-11) has the withdrawal, the one-round example that refutes the price, and what a replacement would compute.  The inputs it used, `A(1)` = 9 through `A(4)` = 165, remain converged MILP optima (§4), and they remain bounds on characteristics.

## 15. Algebraic-degree bound and zero-sum reach

The degree of `P` governs higher-order / integral / zero-sum distinguishers.  This bound is computed from the AES S-box's measured coordinate-product degrees and needs no solver or package.

```bash
python3 permute-degree-bound.py --self-test   # δ_i, γ=7, and the pinned bounds
python3 permute-degree-bound.py               # the AES echo + the Castella table
```

The self-test must pass.  It asserts δ_1..7 = 7, γ = 7, and the recursion's values on AES-128 (< 127 through round 4, full at round 5) and on Castella.  The Castella table shows the degree upper bound at 2043 after 2 rounds and full at 3, so a Boura–Canteaut zero-sum reaches at most 4 of the 6 default rounds, 2 each way.  This is an **upper** bound on degree, which bounds the distinguisher's reach and does not prove security beyond it.  As with Keccak's full-round zero-sums, the flat claim concedes permutation zero-sums, so this is characterization, not a claim requirement.  [README.md](README.md#findings-algebraic-degree-bound-and-zero-sum-reach) has the details and the Keccak contrast.

## 16. Evidence pending

Three items are pending.  The first is trail tightness at r ≥ 2, where the §13 minimization times out and leaves brackets rather than minima.  The second is the tightness of the r ≥ 5 trail-search **ceilings** for N = 16, each of which rests on a single imported MILP pattern.  The third is rebound resistance, which has no model since §14's margin argument was withdrawn.  SPEC.md's Evidence section also names four analyses that were never made, which are a meet-in-the-middle preimage attack, an estimate of a collision or a preimage through the sponge at reduced rounds, any analysis of the keyed construction beyond the reduction, and a test of `P` against the structural distinguishers found for reduced-round AES since 2017.  None has a program here, so each is absent rather than pending.

The integral distinguishers are no longer pending, since §11 establishes the 2-round one-directional distinguisher and the inside-out zero-sums through 6 rounds.  Read the reach as **≥ 6 with no upper bound claimed**, because §15's 4 caps only a *degree-based* construction.  The sponge reach, the figure SPEC.md's margin counts, is 2, or 3 at `C` = 2.

Forward alone, r = 3 is reached, though not by the model.  Both the single-block cube (~1.8 h of solve) and the larger `two-blocks` cube (2^256 data, ~2.4 h) return **SAT**, which certifies no *full* 2048-bit zero-sum for those cubes and, being the weak direction, says nothing about `P`.  The forward half of the 2^896 construction is a 3-round forward zero-sum over a 2^512 cube (§11), which the model has not been given.  Partial balance on output bits past the first stays untried, since the scan stops at the first SAT unless `--count` is passed.  `--sponge 2 -r 3` did not resolve as a scan, and §11's argument settles it at `C` = 2, where the reach is 3.  It is open at `C` ≥ 4, where the 4-bit analog finds no balanced combination at 3 rounds, and the analog with the real geometry finds no zero-sum at 6-bit cells (§11).  Whether anything reaches 4 rounds at `C` = 2 is open as well, and the 3-bit analog finds nothing there.

The MILP floor is no longer pending at any shipped round count.  A(r) is a converged optimum from r = 1 to r = 8 (9, 45, 129, 165, 234, 270, 354, and 390), closed under HiGHS after CBC had stalled (§4).  Superadditivity survives only above r = 8.

What remains open is the trail search's upper end.  At r = 2 the failed minimization is a failure to *find*, not only to refute, because a weight-293 characteristic exists in the very pattern the minimization gives up on.  Refutation is not the hard part there either, since capping the weight below that differential's minimum is refuted in ~2 min, four times over.  The minimization loop differs in tightening one persistent solver rather than rebuilding the instance with its bound in place.

At r = 5, as at r = 6, 7, and 8, where stage A was skipped rather than retried, the ceiling comes from importing the MILP's pattern, since stage A still returns nothing at N = 16.  It timed out at 30 and 55 min on the old incumbent target, at 900 s on each of five smaller targets, at 3000 s on the solved 234 under a totalizer encoding, and at 900 s on each of eight z3 seeds.  So neither the target, nor the encoding, nor the search order is the missing lever, and the totalizer is measurably worse (r = 4 stage A takes 33.7 s under `PbEq` and times out at 600 s under a totalizer).  The seeds rule out luck, since all eight gave up at exactly 900 s.

The failure is sensitive to *width*, because the same r = 5 search returns a pattern in under a second at N = 2 and N = 4, bracketing those narrower permutations at [606, 705] and [684, 791].  That localizes the obstacle to the cardinality constraint over N = 16's 3840 activity variables (480 at N = 2), though not to how that constraint is encoded.

What stays open from r = 5 through r = 8 is that each ceiling rests on a *single* minimal pattern imported from the MILP (§13).  The MILP cannot enumerate alternate optima, so no second pattern has been tried above r = 4.

**This is disclosed, not planned.  Work on the ceilings was closed as a priority on 2026-08-08**, after the last batch of shell enumerations, three re-run at double the budget, moved none of the six.  The upgrade to z3 5.3.3 reopened it cheaply rather than overturned it.  Re-running the recorded chain on 2026-12-26, and then descending on 2026-12-27 the four differentials that run had left heavier, moved four of the six ceilings.

A tighter ceiling would buy characterization rather than margin, since every round count through r = 8 is bracketed and every floor under it is a converged optimum.  [CRYPTO-SECURITY-CLAIMS-PLAN.md](../CRYPTO-SECURITY-CLAIMS-PLAN.md) § 5 and § 10 record that closure, and [RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 3 with [permute-trail-ceilings.bash](permute-trail-ceilings.bash) records how the ceilings regenerate, for anyone reopening this with a new idea rather than a longer clock.  Until a row moves out of this section, SPEC.md's Evidence section discloses the corresponding gap ("necessary, not sufficient").

## 17. The truncated differential and the attack reach

```bash
python3 permute-truncated-differential-verify.py --quick   # 7 s
```

It must end `40 expectations held, 0 did not` and exit 0.  The default run takes 8.4 min and must end `163 expectations held, 0 did not` ([RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 7).

Part A samples the real permutation.  Its two rates must each be within 2% of 2^−8, and no column of `D` may be all zero.  Part B counts the whole event at reduced widths 2 and 3, and three kinds of row matter.

* The 3-round structures must read near 255 and 65,535 times chance with every block seen.  That is the 3-round distinguisher.
* The 4-round structures must read near 2.97 and 6.95 with every block seen, and near 1.0077 and 1.0233 through the rate.  That is the 4-round one.
* Every control, one round later or with random inputs, must read near 1.

Part C prints the full-width figures and measures nothing.  Only its `C` = 2 row counts toward the attack reach at 4 rounds.  The rows for `C` = 4, 6, and 8 are an excess of 2^−16 or less, which holds only if the last round matches a random permutation that closely, and no run here can confirm that.  A passing run therefore supports an attack reach of 3 at every capacity and 4 at `C` = 2.  It says nothing about 5 rounds beyond this one construction.
