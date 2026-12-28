<!--
SPDX-FileCopyrightText: Steven Ward
SPDX-License-Identifier: MPL-2.0
-->

# Castella Cryptographic Security Claims — Plan

A plan for establishing verifiable **cryptographic** security claims for Castella, in the
style of the SHA-3 competition and current best practice for permutation-based designs.
This is strictly about cryptanalytic strength (collisions, preimages, distinguishers,
forgery), **not** software security.  Implementation attacks, memory safety, side
channels, and parsers are covered by [ADVERSARIAL-REVIEW-PLAN.md](ADVERSARIAL-REVIEW-PLAN.md)
and are out of scope here.

---

## 0. Framing: claims, proofs, and evidence are three different things

The SHA-3 competition model is **not** "calculate the security level."  A primitive's
strength cannot be computed.  What the Keccak team did, and what current best practice
remains, is a three-layer structure:

1. **A security claim** (conjecture, stated as a falsifiable contract).  Keccak's is the
   *flat sponge claim*: "no attack succeeds with less workload than the generic attacks
   against a random sponge of capacity *c*."  The claim is the challenge issued to
   cryptanalysts, and it is deliberately *not* a proof.
2. **Proven mode reductions** (theorems, conditional on the claim).  Sponge/duplex
   indifferentiability, the duplexing lemma, and Sakura-style tree soundness are *proofs*
   that the **mode** adds no weakness, because they reduce every construction's security
   to the permutation's.  These are the only parts that can be *established* in the
   mathematical sense.
3. **Evidence** (accumulated, never finished).  Bounds on differential/linear trails,
   diffusion measurements, structural-distinguisher searches, third-party cryptanalysis,
   and, most importantly, the *absence* of attacks over time.  Evidence supports the claim
   but never proves it.

Every deliverable in this plan belongs to exactly one of these layers, and the
documentation must never let a reader mistake one layer for another.  In particular,
Castella has had **no external cryptanalysis**.  Until it does, the claim is a target, and
the honest posture ("do not use where security matters") stays.

---

## 1. Scope: what is a cryptanalytic target, and what is not

| construction | target? | why |
|---|---|---|
| `Castella::permute` (`P`) | **yes, the primitive** | All cryptanalysis ultimately lands here.  Public, keyless, invertible. |
| `Castella::Duplex` | **yes, as a mode over `P`** | Security = generic sponge/duplex bounds (proven) + strength of `P` (claimed).  The duplexing lemma reduces duplex security to sponge security, so one claim covers hash, XOF, and duplex PRNG usage. |
| `Castella::DuplexTree` | **mode argument only** | Sakura-style soundness: the final-node stream is unambiguously decodable, so any tree collision yields a node collision.  Establish this as a short *proof*, not by cryptanalysis.  The tree inherits the node's claim (with `CV_LEN = 16·C` ≥ twice the security target, the CVs never undercut it). |
| Keyed MAC (`--key-file`) | **mode argument only** | KMAC-structure argument: PRF security ≈ min(key length, claimed level).  Needs a short written reduction to the duplex claim, plus the domain-separation checks. |
| `DuplexX2`, `permute_x2`, folded `permute`, `compress_castella_hash_x2` | **no** | Execution-level paths that are bit-identical to the reference path.  The correct claim is *implementation equivalence*, already verified (`research/*-verify.cpp`, `equivalence-tests.cpp`).  There is no separate cryptographic object to analyze. |
| Compress-Castella (`cch`) | **no, excluded by declaration** | SPEC.md already states it is non-cryptographic and why (the 16 lanes are independent between mixes, so collision resistance is capped at roughly 2^68 whatever the digest length).  No claim is possible; the deliverable is only to keep this disclaimer prominent. |
| `http-prng-service` | **no new claims** | A *usage* of the duplex PRNG, not a construction.  It inherits the duplex claim.  One genuine mode-level item does surface here (see §5.6, backtracking resistance). |

In sum, there is **one primitive claim** (on `P`, expressed through the sponge capacity) and
there are **three short mode arguments** (duplex/sponge, tree, and MAC).  Everything else is
either equivalence (already tested) or explicitly out of scope.

---

## 2. The security claim (the central deliverable)

### 2.1 Statement

**SHIPPED.  SPEC.md's "The security claim" is the authoritative wording, and the draft below
is what it was written from, kept for the notes under it.**  Three differences are worth
knowing before quoting this one rather than that one.  The shipped claim says *rate and
capacity* rather than capacity alone, it names prediction alongside collision, preimage,
second preimage, and distinguishing, and it drops the "negligible term," which is
unnecessary once the claim is made about the duplex instances rather than about `P`.

Adopt a **flat sponge claim**, parameterized by capacity, for the Castella duplex at the
full round count committed to in the claim:

> **Claim (draft).**  For capacity `C` blocks (capacity `c = 128·C` bits) and `num_rounds =
> R*` (see §4.3), the success probability of any attack on the Castella duplex does not
> exceed the success probability of the same attack on a random sponge with the same
> capacity, plus a negligible term.  Equivalently: the claimed security level is
> **`c/2 = 64·C` bits** against all attacks (collision, preimage, second preimage, output
> distinguishing), capped by the output-length bounds in §3.

Notes on the form of the claim:

* **Flat, not hermetic.**  A flat claim is made about the *sponge instance*, not about `P`
  being ideal.  This sidesteps the non-claim already in SPEC.md ("`P` is not claimed to be
  a random permutation") and matches Keccak's practice.  Any concrete permutation has
  trivial distinguishers (it is efficiently invertible, and it has some fixed structure),
  and the claim is that none of them translate into an attack on the sponge better than
  generic.
* **The claim names its parameters.**  It covers specific `(C, R*)` pairs (§4.3), the
  committed suffix/N/S framing, and nothing else.  Reduced-round instances are explicitly
  *not* covered, because they exist to be attacked (§5.7).
* **Breaking the claim is a result, not a catastrophe.**  Following Keccak, if an attack
  beats the claimed bound, the claim was false and the parameters get revised.  Say this
  in the spec.  It is what makes the claim credible rather than boastful.

### 2.2 Where it lives

**SHIPPED.**  SPEC.md's "Security claims and non-claims" has these layers now, written
from the instruction that follows.  Rewrite SPEC.md's "Security claims and non-claims" into
three clearly-labeled layers (§0): **Claim** (the flat sponge claim and the table in §3),
**Proven mode reductions** (sponge/duplex generic bounds, tree soundness, and MAC framing,
each with its short argument or a pointer to it), and **Evidence** (the MILP/diffusion
results, with their stated limits).  The existing candid non-claims stay verbatim.

---

## 3. Security strengths (the calculable part)

These follow *generically* from the claim, so this table is arithmetic, not analysis.  For
an `n`-byte digest with capacity `C` blocks, MAC key `K`, and MAC tag length `L` bytes (all
values in bits):

| property | claimed strength |
|---|---|
| collision resistance | min(4·n, 64·C) |
| preimage resistance | min(8·n, 64·C) |
| second-preimage resistance | min(8·n, 64·C) |
| keyed (MAC) forgery | min(8·\|K\|, 8·L, 64·C) |
| keyed (MAC) key recovery | min(8·\|K\|, 64·C) |
| XOF/PRNG output distinguishing | 64·C |

Forgery and key recovery are separate rows because they are capped differently.  A forger
may simply guess the tag, so forgery is additionally bounded by the tag length `8·L`,
which key recovery is not.  An earlier revision of this table gave both as
min(8·|K|, 64·C) and so overstated forgery resistance for short tags.  SPEC.md carries the
two-row form, and this one now agrees with it.

The `castella` program's capacity rule (smallest even `C` with `16·C ≥ 2n` bytes)
guarantees `64·C ≥ 8n`, so for its default parameter derivation the output-length bounds
dominate and the table collapses to the familiar SHA-3 shape: **collision = 4n, preimage
= 2nd preimage = 8n bits** for an `n`-byte digest.

The deliverables are **all shipped**:

* this table in SPEC.md ("Security strengths (generic bounds)")
* the derivation of each row from the flat claim, citing Bertoni et al., *Cryptographic
  sponge functions*, for the generic bounds
* the MAC rows' reduction, which grew from the sketch this section asked for into the full
  argument in SPEC.md's "The keyed construction is a MAC"

---

## 4. Equivalence to SHA3-224/256/384/512

### 4.1 Capacity is the security parameter — rounds are not

SHA3-`d` is Keccak with capacity `c = 2d` bits, and its security levels (collision `d/2`,
preimage `d`, 2nd preimage `d`) come **entirely from `c` and `d`**.  The round count (24)
appears nowhere in the security claim, because it is safety margin backing the claim.  The
question "how many rounds for SHA3-`d` equivalence" therefore splits into a calculable
part (capacity/output mapping, §4.2) and a judgment-plus-evidence part (round margin,
§4.3).

### 4.2 The capacity mapping (exact)

Castella capacities are `128·C` bits, `C` ∈ {2, 4, 6, 8}.  Matching SHA3-`d` requires
capacity ≥ `2d` and an `n = d/8`-byte digest:

| target | SHA-3 capacity | Castella | Castella capacity | claim levels (coll / pre / 2nd-pre) |
|---|---|---|---|---|
| SHA3-224 | 448 | `C=4`, n=28 | 512 | 112 / 224 / 224 — matches |
| SHA3-256 | 512 | `C=4`, n=32 | 512 | 128 / 256 / 256 — matches exactly |
| SHA3-384 | 768 | `C=6`, n=48 | 768 | 192 / 384 / 384 — matches exactly |
| SHA3-512 | 1024 | `C=8`, n=64 | 1024 | 256 / 512 / 512 — matches exactly |

(`C=2` covers SHA3-224's *collision* level but falls short of its 224-bit preimage level,
so SHA3-224 also maps to `C=4`.)  The `castella` program's `16·C ≥ 2n` rule already
produces exactly this mapping, which README.md's "Capacity and Rate" section now states.

### 4.3 The round count `R*` (methodology, not a formula)

No round count can be *calculated* to "equal" SHA-3, because SHA-3's own margin is
conjectural (24 rounds vs. best practical collision attacks reaching ~6 rounds of the
permutation).  The honest procedure has four steps:

1. **Floor from proven trail bounds.**  A claimed level of `b` bits needs every differential
   characteristic below ~2^−2b, i.e., 6·A ≥ 2b, with `A` from the MILP table
   (research/README.md, `N=16`, `a=3`).  **Every input is now a solved optimum through
   r = 8.**  A = 9, 45, 129, 165, 234, 270, 354, and 390 at r = 1…8, and superadditivity
   (`A(a+b) ≥ A(a)+A(b)`) composes them beyond.  So 6·A ≥ 2b is reached at **r=2** for
   b ≤ 135, **r=3** for b ≤ 387, **r=4** for b ≤ 495, **r=5** for b ≤ 702, **r=6** for
   b ≤ 810, **r=7** for b ≤ 1062, and **r=8** for b ≤ 1170.  That puts the 128-, 256-, and
   512-bit floors at r = 2, 3, and 5.  Linear trails (correlation ≤ 2^−3·A) give the same
   floors.  These are necessary conditions only (single characteristics, with no clustering
   or structural coverage).

   The 512-bit floor of r=5 is now settled from both sides and cannot move.  Four rounds
   support exactly 495 bits, 17 short of 512, and `A(4) = 165` is a converged optimum, not
   a bound, so no further solving can revisit it.

   *Superseded 2026-08-02, twice in one day.*  This step first read r=3 for b ≤ 399 (A=133)
   and r=4 for b ≤ 675 (A=225), both timed-out incumbents mislabeled as optima.  It was then
   corrected to superadditive floors of 138/174 at r = 4/5, which were sound but loose by
   20% and 34%.  The solved values above replace them.

   The 512-bit floor itself moved once.  Under A(4) = 225, it sat at **r=4**
   (6·225 = 1350 ≥ 1024), and refuting that figure is what pushed it to r=5 and created the
   `C` = 8 margin exception in step 4.  The additive policy adopted in step 3 has since
   dissolved that exception, with no round count changing.  Solving A(4) = 165 has now
   fixed the floor there permanently.
2. **Floor from diffusion.**  Full bit diffusion needs r=3 (empirical, corroborated by
   avalanche statistics).
3. **Margin against the unknown.  RESOLVED 2026-08-08, AMENDED 2026-10-29, EXTENDED
   2026-11-11, and MADE A LOWER BOUND 2026-11-13.  The policy is now `R* = 8` at every
   capacity, bounded below by
   `max(diffusion floor, trail floor, sponge reach, attack reach) + 3`**, additive in
   rounds, with the `+ 3` a fixed margin sized by full bit diffusion.  The sponge reach is
   the longest reach of any known distinguisher through the sponge interface, currently 2,
   and 3 at `C` = 2, where the forward half of the 2^896 zero-sum fits in the rate.  The
   attack reach is 3, and 4 at `C` = 2, from the truncated differential measured on
   2026-11-12.  The bound is 7/6/6/8.  Until 2026-11-13, the policy was `R*` itself, and it
   reproduced the four round counts then shipped (6/6/6/8) with no exceptional row.

   It is written up in SPEC.md's margin rationale, including the disclosures below.
   Re-evaluate as results arrive.  A sponge-interface distinguisher reaching `k` rounds
   obliges `R*` ≥ `k` + 3 at every capacity where it works, so with `R*` at 8, only one
   reaching 6 rounds obliges a change, to 9.

   *The per-capacity reading was adopted on 2026-11-10.*  SPEC.md's commitment read "at
   every capacity" until a 3-round result that works at `C` = 2 alone showed that the
   reach depends on the rate.  A distinguisher that works at one capacity also works at
   every smaller one.

   *The attack reach was added on 2026-11-11.*  It is the most rounds of any instance on
   which a known attack beats the generic bound, and an attack on a `k`-round instance
   obliges `R*` ≥ `k` + 3 at that instance's capacity.  A design review had pointed out
   that a probabilistic attack counted only through the trail floor, so a collision below
   the generic cost on a 5-round instance would have obliged nothing.  None was known
   then, so the input bound no row, and nothing shipped changed.

   *`R*` was set at 8 on 2026-11-13.*  A truncated differential was measured that
   distinguishes a 3-round instance through the sponge at every capacity and a 4-round
   instance at `C` = 2, which under the policy as it stood obliged 7 at `C` = 2.  The
   maintainer set `R*` at 8 at every capacity instead and made the policy a lower bound.  A
   change of `R*` alters the `castella` program's default digests, and at 8 no result short
   of 6 rounds obliges another.  The even count is a preference and rests on no evidence.
   On the same day, the attack reach was restricted to a demonstrated advantage, which
   excludes the 4-round figures at `C` = 4, 6, and 8.  That restriction was adopted after
   the figures it excludes, and it moves no round count, since 8 meets the bound even with
   them counted.

   *What the amendment changed, and why.*  As adopted, the `+ 3` was the longest reach of
   any known distinguisher against `P`, then the 3-round inside-out zero-sum, counted by
   reach alone and including middle-state constructions.  On 2026-10-28, a 4-round
   inside-out zero-sum was found (row ∪ column, 2^248), which under that wording obliged
   7/7/7/9.  The maintainer judged that it leaves the duplex secure, for the reason that
   keeps Keccak-`f`'s full-round zero-sums from bearing on SHA-3, and amended the policy
   openly instead of honoring the trigger as written.

   Two further changes came with it.  The margin no longer tracks a measured reach, since
   the reach it tracked stopped counting, and is sized instead by full diffusion, which
   also gives 3.  And `C` = 8 now moves only once the sponge reach passes its trail floor
   of 5, where the old trigger raised it to 9 at any 4-round distinguisher.  SPEC.md
   records all three changes.

   *Why additive rather than the ratio policy this step used to propose* (`R* ≥ 2× the
   highest round count reached by any known attack or distinguisher stronger than
   generic`).  A ratio makes the absolute margin scale with whatever it multiplies, so
   anchoring on the trail floor, as step 4 did, gives more protection to the capacity whose
   bound is weaker, which is backwards.  Attacks advance round by round.  Note the old
   example policy in this step was never the problem: at a known reach of 3 it demands
   `R* ≥ 6`, which every shipped row already met.  The `C=8` exception came from step 4
   applying `2×` to the *floor* instead.

   *The comparison with Keccak that this step used to make is not like-for-like.*  Keccak's
   ~3–4× is against practical attacks reaching ~6 rounds, while the sponge reach of 2 here,
   or 3 at `C` = 2, is a distinguisher needing 2^128 data, or 2^512, not a break of the
   sponge.  SPEC.md states both sides.  Practical attacks on Castella reach 3 rounds since
   2026-11-13, so the ratio against attacks of practical cost is about 2.7×, thinner than
   Keccak's, while the sponge reach counts a distinguisher of any cost.  Zero-sums reach
   full-round Keccak-`f`, and here they reach 6 of `P`'s 8 claimed rounds.  Keccak's claim
   declines to count them, as this one does.  Do not present any ratio of `R*` to a reach as
   comparable to a SHA-3 figure.
4. **Publish per-C recommended `(C, R*)` pairs** in SPEC.md as *the claimed instances*.
   This is **done, and the margin question that hung over this step is CLOSED (2026-08-08).
   The round counts stay at 6/6/6/8 and the rationale was rewritten** under step 3's adopted
   policy `R* = binding floor + 3`.  `C=8` is no longer an exception to anything.

   | `C` | claimed `b` | needs `A ≥` | trail floor | sponge reach | binding floor | shipped `R*` | `R*` − floor |
   |---|---|---|---|---|---|---|---|
   | 2 | 128 | 43 | r=2 | r=3 | r=3 (diffusion) | 6 | **+3** |
   | 4 | 256 | 86 | r=3 | r=2 | r=3 | 6 | **+3** |
   | 6 | 384 | 128 | r=3 | r=2 | r=3 | 6 | **+3** |
   | 8 | 512 | 171 | **r=5** | r=2 | r=5 | 8 | **+3** |

   *This table is the state of 2026-08-08.  Since 2026-11-13, `R*` is 8 in every row, the
   attack reach makes the binding floor 4 at `C` = 2, and `R*` − floor is 4, 5, 5, and 3
   (step 3).*

   *How it was decided, since the reasoning is easy to lose.*  The prior framing here was
   that a margin policy "has to say what it measures, and the two natural answers disagree."
   Writing `L(r) = 3·A(r)` for the largest level `r` rounds support, the shipped rows give
   margins **in bits** of 6.33× / 3.16× / 2.11× / **2.29×** (so `C`=8 is the
   second-*strongest* row and `C`=6 the weakest).  Margins **in rounds** are 2.00× / 2.00× /
   2.00× / **1.60×** (so `C`=8 is the only row below policy).  Those figures are still
   correct, and every `L(R*)` in them is a solved optimum.

   **Adopting the bits reading was rejected anyway**, on two grounds.  It is the metric
   that happens to flatter the row under question, which a reader is entitled to be
   suspicious of.  And it is the wrong metric for the purpose, since doubling a
   *differential* bound buys nothing against the rebound, integral, and algebraic attacks
   the margin exists to cover.  The additive rounds rule keeps the conservative metric and
   needs no exception, which is why it won.

   **Disclose in SPEC.md, and it does:**

   * that the `+ 3` rule was recognized *after* the round counts were chosen
   * that it replaced a `2 ×` floor rule, and why that rule was defective
   * that the sponge reach is a *known* reach with no upper bound claimed on the true one
   * the commitment, `R*` ≥ `k` + 3 for a `k`-round sponge-interface distinguisher
   * the 2026-10-29 amendment, and the result that prompted it
   * the attack reach, added on 2026-11-11

   **The thinnest margin in this table is not `C` = 8 but `C` = 6's floor.**  That row
   needs `A(3) ≥ 128` and gets **129**, so it clears by one S-box, 6 bits out of the 768
   the level requires.  `C` = 6 is the only row where `2b/6` is an integer exactly.  The
   other three round up, so they clear by 2, 43, and 63 boxes.  One box lower still, at
   `A(3)` = 127, this row's trail floor would be r=4 and its `R*` 7 rather than the
   shipped 6.

   This is safe because `A(3) = 129` is now proven by two independent solvers, but it is
   the tightest quantity in the whole analysis, and it is *derived* rather than
   chosen.  **It is now stated in SPEC.md's margin rationale too**, which is where a reader
   of the claim will meet it.

   **DECIDED 2026-08-08: `R*` stays 6/6/6/8 and will not be raised.**  A standing intent
   recorded here on 2026-08-03, to revisit the shipped values upward at every capacity
   rather than only at `C` = 8, was resolved against once the margin question above was
   settled, since every row meets the adopted policy and none is an exception.

   The decision is not a claim that more rounds would be worthless.  It is that nothing in
   the present evidence obliges them, and the cost is high.  `num_rounds` is absorbed into
   the duplex initialization string, so **changing a shipped `R*` changes every digest at
   that capacity**, which makes it a format decision, not only a margin one.
   `tests/KAT.txt`, the pinned digests in `tests/tests.cpp` and
   `hash-programs/test-correctness.bash`, `Duplex::get_num_rounds_claimed` in
   `include/castella-duplex.hpp`, and the `--help` texts all move with it, as does every
   document on the [runbook's § 8
   list](research/RE-DERIVATION-RUNBOOK.md#8-where-a-refreshed-figure-has-to-land).

   **What would reopen it is evidence, not preference.**  That evidence is the commitment
   published in SPEC.md and CHALLENGES.md, under which a sponge-interface distinguisher
   reaching 4 rounds obliges `R*` = 7 at each of `C` = 2, 4, and 6 where it works, as does
   an attack that beats the generic bound on a 4-round instance, at that instance's
   capacity.  At that point, `C` = 6 deserves the first look, for the floor reason in the
   paragraph above, not `C` = 8.

   **SUPERSEDED 2026-11-13.**  The evidence arrived, as a 4-round attack at `C` = 2, and the
   decision above no longer stands.  `R*` is 8 at every capacity (step 3).  The change went
   past the commitment's 7 by preference, so that it need not be repeated, and SPEC.md says
   so.  Fewer digests moved than the paragraph above expected.  Only default-round runs
   changed, three of them pinned in `hash-programs/test-correctness.bash`, and nothing in
   `tests/KAT.txt` or `tests/tests.cpp`, whose vectors name their round counts.

   **One property of the commitment is worth stating rather than discovering later, which
   is that it bounds reach, not data complexity.**  A 4-round sponge-interface
   distinguisher needing 2^1776 queries would oblige the same digest change as a practical
   one.  That is deliberate conservatism.  A future revision that wants to qualify it
   further should do so explicitly and say why, as the 2026-10-29 amendment did, not by
   quietly reading it more narrowly.

   **What counts as a distinguisher for the margin was agreed on 2026-10-29**, and SPEC.md's
   margin rationale states the definition.  The trail search forced the question.  Its
   characteristics are lighter than the 2048-bit state through r = 6, so under the
   reach-alone reading they would have put the longest known reach at 6 rounds.  Later
   the same day, the definition was narrowed to properties reachable through the sponge
   interface (step 3).

**SHIPPED.**  SPEC.md's security claim carries the claimed-instances table, giving
`(C, R*)` with each row's capacity and claimed level, beside the SHA-3 mapping table that
gives the digest sizes.  It also carries the margin rationale and states that other
parameterizations are supported by the code but **not covered by the claim**.

---

## 5. The evidence program

This section lists what exists, what is missing, and what to add, ordered roughly by value.

**Status: every item below has been built.**  This list was written as a program of work
and is kept in its original order and wording, with each item's outcome and current home
recorded under it, so it now reads as the account of what the evidence *is*, not of what
it should be.

[research/VERIFYING-CLAIMS.md](research/VERIFYING-CLAIMS.md) is the user-facing map from
each claim to its commands, research/README.md holds the models and the full result
tables, and [research/RE-DERIVATION-RUNBOOK.md](research/RE-DERIVATION-RUNBOOK.md) is the
procedure for re-deriving the figures.

**What is still open is recorded in VERIFYING-CLAIMS.md § 16, not here**, and one whole
line of it is closed by decision rather than by result.  Pushing the trail-search
*ceilings* any further (more seeds, more patterns, deeper shells, or alternate MILP optima
above r = 4) **was closed on 2026-08-08**, and § 10 carries that decision along with what
reopened the line on 2026-12-26 and what still stands.  The ceilings bracket every
shipped round count already, and every floor under them is a converged optimum, so what
a tighter ceiling would buy is characterization, not margin.

1. **Existing (keep and cite).**  These are the MILP active-S-box lower bounds
   (differential + linear, proven optimal), diffusion round counts, avalanche-matrix
   statistics, and the a=3 vs. a=4 hourglass rationale.  Already reproducible
   (research/README.md gives exact commands).

   **DONE**, and the MILP has moved a long way since.  A(r) is a converged optimum at every
   r = 1…8, covering every shipped round count (§4.3 step 1).  Of the a=3 vs. a=2
   comparison, only the equal-AES-budget form did *not* survive re-derivation, since it
   rested on figures at 4 and 6 rounds that are respectively refuted and unconfirmed.  The
   equal-transpose form is proven through r = 3 (9, 45, and 129 against 5, 25, and 105),
   and SPEC.md states both.
2. **Trail tightness (new).**  The MILP is a lower bound, so find *actual* best
   characteristics with a SAT/SMT or bit-level MILP search (e.g., a CryptoSMT-style model
   of 3 AES rounds + transpose) to see how far real trails sit above the byte-level bound.
   Closes the "relaxation gap" caveat.

   **DONE** in `research/permute-trail-search.py`, with VERIFYING-CLAIMS § 13 and the result
   tables in research/README.md.  Every round count r = 1…8 is bracketed at both ends, and
   at r = 1 the bound is *proven tight* (a real characteristic attains 6·A exactly).  The
   relaxation gap is therefore measured rather than closed.  Real trails sit 23 bits above
   the floor at r = 2 and 235 at r = 6, and no ceiling above r = 1 is a proven minimum.
   Those above r = 4 each rest on a single imported MILP pattern.  That is the residual
   caveat, disclosed in VERIFYING-CLAIMS § 16 and covered by the closure above.
3. **Differential clustering (new).**  Estimate the number of characteristics sharing an
   input/output difference over 2–4 rounds (the known weak spot of single-trail bounds,
   flagged in SPEC.md itself).

   **DONE at r = 1, and that is the only round count where it produced a number.**  The
   1-round optimum's full differential enumerates to 837 characteristics, raising its
   probability from 2^−54 to 2^−51.8, so first-order clustering costs about 2 bits, which is
   immaterial against the per-two-round floor.  Above r = 1, every shell enumeration ran out
   of clock `INCOMPLETE`, so the `DP(differential | pattern)` figures they print bound
   nothing and are recorded only as figures to discard (research/README.md).  A clustering
   *estimate* at 2–4 rounds therefore does not exist, and obtaining one is inside the closed
   line above.
4. **Structural distinguishers (new, overlapping ADVERSARIAL-REVIEW-PLAN.md §1a/2a, so
   execute once and report in both).**  Study invariant subspaces and symmetric-state
   propagation (test, rather than assert, whether the round constants break the
   transpose's block↔byte symmetry), slide/self-similarity given the `last(n)` constant
   selection, fixed points of reduced-round `P`, and rebound-style start-from-the-middle
   sketches.

   **DONE, and the "test, don't assert" instruction paid off exactly where it was aimed.**
   The round-constant addition is now *proven* to be the only layer that breaks the two
   block symmetry classes, and no constant lies in either.

   `permute-structural-probes.cpp` covers symmetry-class escape, the fixed-point screen,
   the round-constant properties, and the slide/affine-self-similarity
   screen.  `permute-invariant-subspaces.py` replaces its sampling with an *exhaustive*
   search over the byte-aligned subspaces that every layer maps onto a coset of
   themselves, at every coset (VERIFYING-CLAIMS § 10).  The rebound sketch became a
   written margin argument rather than a program (§ 14 there, research/README.md for the
   derivation).  It was withdrawn on 2026-11-11, because it priced a truncated outbound
   by its active S-boxes, and nothing has replaced it.
5. **Algebraic properties (new).**  Study degree growth of `P` over rounds (the AES S-box
   is degree 7, so estimate rounds until degree saturates 2048 bits) and zero-sum/cube
   distinguishers on reduced rounds, the standard Keccak-style distinguisher families.

   **DONE, and this is the item that ended up carrying the margin policy.**  The degree
   bound (`permute-degree-bound.py`) allows a *degree-based* zero-sum 4 rounds inside-out,
   at about 2^2044 data.  The cube work went further: random-cube probes
   (`permute-zero_sum-probes.cpp`), then a bit-based division-property model for *chosen*
   cubes (`permute-division-property.py`) giving a 1-round byte-aligned distinguisher and a
   2-round integral distinguisher at 2^128 data, and finally the even-multiplicity argument
   (`permute-multiplicity-verify.py`) giving an **inside-out zero-sum over 3 rounds**, which
   a 2026-10-28 review extended to 4 (row ∪ column, 2^248).  On 2026-10-29, a blind
   re-derivation from a standalone problem statement reached 6, with one byte fixed and the
   other 255 free (2^2040).  A second one cut that to 2^896 the next day.  It also argued
   that the technique stops at 6.  One step of that argument is unproved for AES, so 7 is
   open.  The 2-round distinguisher's cube fits in the rate, so it sets the sponge reach,
   which the forward half of the 2^896 zero-sum raises to 3 at `C` = 2, and that is the
   input this item gives `R*` (§4.3 step 3).  So this item is not merely evidence beside the
   claim but an input to the shipped parameters (VERIFYING-CLAIMS § 11 and § 15).  The
   inside-out zero-sums characterize `P` and move nothing.
6. **Duplex-PRNG mode note (new, cheap).**  The sponge-PRNG papers require *state
   forgetting* for backtracking resistance, and the duplex as implemented does not zero
   the outer state after squeezing.  Document that forward secrecy is **not** claimed for
   PRNG usage (or add a `forget()` operation).  This is a mode property, not cryptanalysis
   — but it must not be silently implied by "PRNG."

   **DONE, by the documentation route rather than the code route.**  SPEC.md's non-claims
   carry "No forward secrecy for PRNG usage", naming both facts that make it necessary
   (squeezing does not erase state, and `P` is invertible) and citing the sponge-PRNG
   paper.  No `forget()` was added, and the non-claim is the deliverable
   (VERIFYING-CLAIMS § 9).

   **The code route followed on 2026-11-11.**  `Duplex::forget()` zeroizes the outer
   state, and the PRNG service calls it after every squeeze.  The non-claim now reads "No
   forward secrecy for PRNG usage unless `forget()` is called", and VERIFYING-CLAIMS § 9
   gives the check.
7. **Reduced-round challenge instances (new).**  Publish KAT-style collision/preimage
   challenge parameters for r = 1, 2, 3, 4 (small C, small digest), Keccak-crunchy-style.
   It is cheap to produce and the single best way to invite third-party cryptanalysis
   because a claim nobody has tried to break is worth little (Schneier's law, already
   cited in the README).

   **DONE in [CHALLENGES.md](CHALLENGES.md), but at 3, 4, and 5 rounds, not the r = 1, 2,
   3, 4 specified here.**  The round counts were moved up deliberately because r = 1 and r = 2
   are trivial, and what a challenge is for is probing the rounds just below what was then
   `R*` = 6, which is where a result would move the margin.  Rounds 6 and 7 were added on
   2026-11-13, when `R*` became 8 and left them unclaimed.

   It also ships more than this item asked for: a 4-byte warm-up rung, truncated-collision
   and truncated-preimage ladders so a partial result has somewhere to land,
   nothing-up-my-sleeve preimage targets, per-family setup checks, and the grand
   (claim-falsifying) challenge.
8. **Statistical batteries (low weight).**  Run PractRand/Dieharder over duplex XOF output
   at full and reduced rounds.  Only a smoke test — passing means nothing
   cryptographically, failing means everything — so report it as such.

   **DONE.**  PractRand ran over 16 GiB of duplex PRNG stream at `C` = 4, at both 8 and 3
   rounds, with no anomalies (`research/duplex-prng-stream.cpp`, VERIFYING-CLAIMS § 12).
   Dieharder was not run, because PractRand is the stronger of the two at this sample
   size, and a second battery would carry the same (zero) cryptographic weight on passing.
   SPEC.md's Evidence section reports it as the smoke test it is, in those words.

---

## 6. Verification guide (user-facing deliverable)

**SHIPPED as [research/VERIFYING-CLAIMS.md](research/VERIFYING-CLAIMS.md)**, in 16
sections.  It opens with the claim → kind → where-to-verify summary this section sketched,
and states the rule below as its ground rule.  The sketch table is kept as written.

The shipped guide covers considerably more than these six rows (structural probes and the
exact invariant-subspace search, the division property and the multiplicity argument,
PractRand, the withdrawn rebound argument, the degree bound, and an explicit *evidence
pending* section), and it, not this file, is the one to update when a new result lands.

A new section (SPEC.md appendix or `research/VERIFYING-CLAIMS.md`) that lets a skeptical
user reproduce every piece of evidence behind the claim.  Much of it already exists in
research/README.md, so consolidate rather than duplicate.  The guide should be a table of
*claim → evidence → exact commands → how to read the output*:

| claim / evidence | tool | commands (prerequisites) |
|---|---|---|
| trail bounds (diff. + linear) | `permute-min-active-sboxes.py` | Python 3 + PuLP + highspy; the exact command set and the `optimal` vs. `NOT proven` interpretation rules already in research/README.md (including the AES 1/5/9/25 validation run) |
| full diffusion at r=3 | `permute-num_rounds`, `permute-num_rounds-avalanche_matrix` | `make` in `research/`, `sh run-research.sh` |
| spec ⇄ implementation agreement | `spec-conformance.py` + `tests/KAT.txt` | Python 3 |
| mode/implementation equivalence (x2, folded, inverse) | `*-verify.cpp`, `equivalence-tests` | `make test`, `make` in `research/` |
| generic-bound arithmetic (§3) | pencil and paper | derivations written out in SPEC.md |
| new §5 items | each new tool ships with its README entry | same pattern: dependencies, commands, interpretation, expected output |

Rule: **no claim may appear in the docs without a row in this table** (or an explicit
"conjecture — evidence pending" label).  That rule is what makes the claims "verifiable"
in the sense this plan promises.

---

## 7. Documentation updates

**All five are done.**  SPEC.md carries the four-layer restructure and every table listed
below.  README.md's status note and FAQ point at the claim and the challenges.  The SHA-3
capacity mapping is stated in SPEC.md where the strengths are derived, and README.md's
"Capacity and Rate" section carries it too, beside the digest sizes, as §4.2 asked.
research/README.md documents each new tool and links the verification guide.
ADVERSARIAL-REVIEW-PLAN.md and this file cross-reference each other in both directions.

`castella --help` names the claimed round count, with `Duplex::get_num_rounds_claimed`
in include/castella-duplex.hpp supplying the default so the out-of-box instances
are claimed at every capacity, while `cch --help` opens by calling itself a
non-cryptographic checksum.

* **SPEC.md.**  Restructure "Security claims and non-claims" into Claim / Proven
  reductions / Evidence (§2.2); add the strengths table (§3), the claimed-instances table
  (§4.3), the SHA-3 mapping (§4.2), the PRNG forward-secrecy non-claim (§5.6), and the
  verification-guide pointer.  Keep the "do not use where security matters" posture until
  external cryptanalysis exists.  A published claim does not change that.
* **README.md.**  Update the FAQ ("Could Castella be considered a cryptographic hash
  function?") to point at the claim and the challenge instances, so the honest answer
  becomes "here is the precise claim and how to attack it", which is stronger than "I
  don't know".  State the SHA-3 capacity mapping where digest sizes are discussed.
* **research/README.md.**  Add entries for each new §5 tool as it lands, and link the
  verification guide.
* **ADVERSARIAL-REVIEW-PLAN.md.**  Its §1a/2a structural probes are the same work as §5.4
  here, so add a cross-reference in both files so results are recorded once.  The claims
  ledger idea there (§8.8) should treat this plan's claim table as input rows.
* **`--help` texts.**  Once claimed instances exist, `castella --help` should say which
  parameter combinations the claim covers (and that `cch` is non-cryptographic, if it
  doesn't already).

---

## 8. What this plan deliberately does not promise

* **No security proof of the primitive**, which is impossible in principle.  The claim is a
  conjecture and is labeled as one everywhere.
* **No self-certification.**  Internal analysis (all of §5) makes the claim *well-posed*,
  not *trusted*.  Trust requires third-party cryptanalysis and time, and the challenge
  instances (§5.7) are the mechanism for inviting it.  Until then, every document keeps
  the research-design disclaimer.
* **No claims for `cch`**, the x2/folded execution paths (equivalence only), or remote
  properties of the PRNG service.
* **No side-channel or implementation-security claims**, which are the adversarial
  review's territory.

---

## 9. Execution order

**Steps 1–4 and 6 are complete, and step 5 ran to the end of what is planned.**  All five
analyses it lists were built (§5), each with its reproduction commands.  One of them, the
algebraic/integral family, did move the best-known-reach number and did update the margin
rationale, exactly as the step anticipated.  It supplies the sponge reach that enters
`R*`, 2 at `C` ≥ 4 and 3 at `C` = 2, and its 4-round inside-out zero-sum prompted the
2026-10-29 amendment (§4.3 step 3).

What is left is not a next step in this order but the standing maintenance in
[research/RE-DERIVATION-RUNBOOK.md](research/RE-DERIVATION-RUNBOOK.md), plus whatever
external cryptanalysis the challenges attract.

1. Write the claim + strengths + SHA-3 mapping + claimed-instances sections into SPEC.md
   (§2–4), which is pure writing and unblocks everything else.  *(smallest useful
   milestone)*
2. Write the three mode-reduction arguments (duplex, tree, MAC), which are short and
   mostly citations plus the decodability argument already sketched in SPEC.md.
3. Consolidate the verification guide (§6) from the existing research/README.md material.
4. Publish reduced-round challenge instances (§5.7) and the PRNG mode note (§5.6), both
   cheap.
5. New analyses in value order: trail tightness (§5.2), structural distinguishers (§5.4,
   jointly with the adversarial review), clustering (§5.3), algebraic (§5.5), statistical
   (§5.8).  Each lands with its reproduction commands and updates the claimed-instances
   margin rationale (§4.3) if it moves the best-attacked-rounds number.
6. README/FAQ/--help updates last, once the SPEC.md sections are stable.

---

## 10. Closed by decision and not to be re-proposed

Everything in §5 was built, and the questions §4 left open were settled.  What is *not*
recorded anywhere else is which lines of work were deliberately stopped, and why, so they
come back as fresh proposals every few sessions, each costing a round trip to decline.  This
section is that register.  Each entry is a decision, not a result.  The evidence behind it is
in SPEC.md or research/README.md, and none of it is reopened by wanting a better answer.

| closed | when | what was decided |
|---|---|---|
| `R*` = 8 at every capacity | 2026-11-13 | Set by decision, replacing the 6/6/6/8 that was closed here on 2026-08-08, after a 4-round attack at `C` = 2 obliged 7 there.  It is 8 and not 7 so that it does not move often, and `floor + 3` is now a lower bound on it (7/6/6/8).  Neither lowering nor raising it is to be re-proposed.  Only the published commitment reopens it — see below. |
| Raising `C_MIN` from 2 to 4 | 2026-11-14 | Declined.  The question came from the 4-round attack at `C` = 2, which `R*` = 8 already answers, leaving that row a margin of 4 rounds over its binding floor where `C` = 8 has 3.  The same differential reaches 3 rounds at every capacity, so `C` = 2 differs by one round of reach, and reach is answered in rounds.  Dropping `C` = 2 would remove the only 128-bit instance and invalidate every `C` = 2 digest. |
| The "margin in bits" metric | 2026-08-08 | Rejected on the merits, not on the answer it gave.  It is the metric that happens to flatter the row under question, and doubling a *differential* bound buys nothing against the rebound, integral and algebraic attacks the margin exists to cover.  The rounds metric stays. |
| Pushing the trail-search **ceilings** further | 2026-08-08, reopened 2026-12-26 | The whole line: more seeds, more patterns, deeper shells, enumerating alternate MILP optima above r = 4.  The 2026-08-08 batch re-ran all six ceilings, three at double the budget, and moved none.  Every round count through r = 8 is bracketed on a solved floor, so a tighter ceiling buys characterization, not margin, and that rationale still holds.  What reopened the line was a new external fact rather than a wish for a tighter number.  The z3 4.16 to 5.3.3 upgrade changed which trails the recorded chain reaches at all, so re-running it on 2026-12-26, and descending on 2026-12-27 the differentials that run left heavier, moved r = 6, 7, 4, and 8 to 1855, 2446, 1121, and 2690.  No floor, no claim, and no `R*` row moved with them, so the line stays closed to re-proposal on its merits. |
| `A(9)` and beyond | 2026-08-08 | Dropped on scope.  The shipped round count is 8, so r ≤ 8 covers it; above r = 8 superadditivity is the only source and that is enough for a number nothing depends on. |
| Differential clustering at r ≥ 2 | 2026-08-07 | The r = 2 cluster enumeration was judged not worth its cost, and the shell enumerations that would supply the figures elsewhere are inside the closed ceiling line.  So first-order clustering is measured at r = 1 only (≈ 2 bits), and the gap is disclosed rather than queued (§5.3). |
| Minimization as a ceiling lever | empirical, 2026-08-02 onward | Refuted rather than decided, and recorded here because it keeps looking attractive.  The 31 attempts at 600 s produced 0 improvements, and no minimization has ever completed at r ≥ 2. |
| A 7-round inside-out zero-sum | 2026-10-30 | Not pursued.  A second blind re-derivation found none, and it argued that the technique stops at 6 rounds.  Its one unproved step asks whether 3-round AES has a common coarsening, which is a question about AES itself, and a positive answer would be a weakness in AES.  Inside-out zero-sums do not count toward `R*`, so no answer moves a parameter.  SPEC.md keeps 7 rounds open. |

**What reopens the first entry, and only it, is SPEC.md's commitment.**  A sponge-interface
distinguisher reaching `k` rounds obliges `R*` ≥ `k` + 3 at every capacity where it works,
so with `R*` at 8, nothing reaching 5 rounds or fewer obliges a change, and 6 rounds
obliges 9 where it works.  Since 2026-11-11, an attack that beats the generic bound on a
`k`-round instance obliges the same at that instance's capacity, and since 2026-11-13 its
advantage must be demonstrated.  It is stated in SPEC.md and CHALLENGES.md, it asks about
*reach* rather than cost, and if it fires, `C` = 6 is the row to examine first (§4.3, and
now SPEC.md's margin rationale).  Under the 2026-10-29 amendment, an inside-out zero-sum on
`P` alone reopens nothing (§4.3 step 3).

**One gap is unmodeled rather than closed.**  Rebound attacks are covered by nothing.  A
margin argument stood here until 2026-11-11.  A design review had shown that it priced
the attack's truncated outbound by its active S-boxes, a bound that holds for a
characteristic only, and it was withdrawn.  No rebound *search* is queued, and SPEC.md
and VERIFYING-CLAIMS.md § 14 say that none exists.  It is the honest weak point of the
evidence base, and naming it here is not a proposal to fix it.  What a replacement would
compute is in research/README.md.
