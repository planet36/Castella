<!--
SPDX-FileCopyrightText: Steven Ward
SPDX-License-Identifier: MPL-2.0
-->

# Castella reduced-round cryptanalysis challenges

The [security claim in SPEC.md](SPEC.md#security-claims-and-non-claims) covers instances with `num_rounds ≥ R*` (8 at every capacity).  The instances below are **deliberately unclaimed** reduced-round targets, published to invite cryptanalysis in the style of the [Keccak crunchy crypto contest](https://keccak.team/crunchy_contest.html), because a claim nobody has tried to break is worth little.  Solving a challenge is a welcome research result, not a break of any claimed instance.  The [grand challenge](#the-grand-challenge) is the one whose solution falsifies the claim itself.

This is a personal research project, so there are no prizes, only acknowledgment here and the author's gratitude.  To submit a solution or an attack write-up, [open an issue](https://github.com/planet36/Castella/issues).  [Submitting a solution](#submitting-a-solution) says what one has to contain.  **Status: all challenges unsolved** (as of 2026-11-14, with solutions to be recorded in this file).

## Invitation to external cryptanalysts

Castella has had no cryptanalysis by anyone other than its author.  A claim's credibility comes only from the independent scrutiny it has survived, so **independent analysis is exactly what this project is soliciting**, not just solutions to the instances below.  Contributions of every size are welcome and will be acknowledged here: a full break, a reduced-round distinguisher, a tighter trail bound, a new structural observation, or a well-argued reason one of the existing arguments is too optimistic.

**Start here.**  The design is fully specified and reproducible without reading the AES-NI C++:

* [SPEC.md](SPEC.md) is the standalone specification (permutation, round-constant LFSR, duplex, tree, MAC) and states the [security claim](SPEC.md#security-claims-and-non-claims) being offered.
* [research/spec-conformance.py](research/spec-conformance.py) is an independent pure-Python implementation, to compute and check target digests against without trusting the optimized code.
* [research/VERIFYING-CLAIMS.md](research/VERIFYING-CLAIMS.md) gives every existing piece of evidence with commands that reproduce it, so analysis can build on the frontier instead of re-treading it.
* [research/](research/) holds the tooling behind that evidence (MILP trail bounds, a bit-level z3 trail search, zero-sum/cube probes, structural probes, the algebraic-degree bound, a bit-based division-property model, and a brute-force multiplicity verifier).

**Where the frontier is.**  These are the most useful places to push, cross-referenced to the evidence sections in [research/VERIFYING-CLAIMS.md](research/VERIFYING-CLAIMS.md):

* **Differential trails.**  The MILP side is closed for every shipped round count, since A(r) is a converged optimum from r = 1 to r = 8 at N = 16 (9, 45, 129, 165, 234, 270, 354, and 390), so superadditivity now supplies floors only above r = 8 (§4).  **The whole opening is on the trail-search side**, where every ceiling is a found characteristic rather than a proven minimum.
  * *Where the brackets stand.*  Real-trail tightness is settled only at r = 1 (weight 54, proven optimal for its pattern).  r = 2 is bracketed **[270, 293]**, r = 3 **[774, 823]**, r = 4 **[990, 1121]**, r = 5 **[1404, 1602]**, r = 6 **[1620, 1855]**, r = 7 **[2124, 2446]**, and r = 8 **[2340, 2690]** (§13, §16), so every shipped round count has both ends.

    **The widest opening is at r = 8**, spanning 350 bits, with r = 7's 322 and r = 6's 235 behind it.  Every one of these ceilings has been through a shell descent and then a shell enumeration, so the widths are comparable.  The width still grows smoothly with r.  The deepest round counts are the loosest simply because there is more trail to be wrong about.
  * *Published bounds here have been wrong before.*  Figures of A = 133 and 225 (brackets [798, 928] and [1350, 1573]) stood here until 2026-08-02 and were **wrong**.  They were timed-out incumbents recorded as optima, refuted by cheaper patterns carrying real characteristics of weight 903 and 1154, the latter below the old bracket's own lower endpoint.  Treat any published bound here as re-checkable, and check the `status` column.
  * *What blocks a lighter trail.*  At r = 5, the search stalls in *stage A*, unable to produce an activity pattern in 55 min, so bit-level instantiation is not the part that needs beating.  What needs beating is the pattern search, either with a better one or by obtaining a pattern some other way.

    **The second of those produced every bracket from r = 5 up.**  The MILP already solves A(5) = 234 through A(8) = 390, so its pattern is now exported and instantiated directly (`--dump-pattern` / `--pattern-file`).  The bit level realized each one in 7–14 s.  Stage A itself is no better than it was, which leaves the opening here open.  Beating 1602, 1855, 2446, or 2690 means a *lighter* trail, and each imported pattern is one of possibly many achieving the same S-box count.
  * **That is the concrete opening.**  The MILP cannot enumerate alternate optima today, so no one has ever looked at a second minimal pattern at these depths, and seed sweeps over the one pattern are close to exhausted (eleven or twelve seeds bought 0 bits at r = 6 and 2 at r = 7).
  * *Which levers are spent, and which are not.*  That exhaustion is a fact about *seeds*, not about the ceilings.  Descending the weight shell of a trail a sweep had already found took r = 5, 6, 7, and 8 down by 30, 30, 25, and 29 bits without a new pattern.  *Enumerating* the shell each descent stalled in, by re-asking its last satisfied cap for many trails rather than probing below it, then paid a further 1, 2, 2, and 8.  So the two levers are not substitutes, and seeds running out says nothing about how much slack is left under the trail they settled on.

    **Nor is the shell exhausted**, since all six enumerations ended `INCOMPLETE`, so nothing rules out lighter characteristics inside them.  Simply spending longer is not the way in, though, because all six were re-run on 2026-08-08, three of them at double the budget, and not one ceiling moved.  What did move two of them, on 2026-12-27, was more *memory* rather than more time.  At `-M` 2500 the r = 4 and r = 8 shells ended `unknown: max. memory exceeded` with hours of their time budget unspent, and the same two caps at `-M` 4000 came back `sat`.
  * *What has been tried against stage A.*  Five things have been tried against stage A and none moved it: more time, a different activity target, a narrower state (which works, but only bounds the narrow variants), a totalizer cardinality encoding (which made stage A measurably *slower* everywhere it could still be measured), and eight z3 random seeds.  All eight seeds gave up at exactly the same 900 s, so the failure is structural rather than search luck.
* **Algebraic / integral.**  The algebraic-degree *upper* bound allows a degree-based zero-sum 2 rounds each way from a middle subspace of dimension 2044 or more, so 4 rounds (§15), which caps a *degree-based* construction only and not the true reach.  A bit-based division-property model gives an explicit **2-round** one-directional integral distinguisher with 2^128 data.  From a middle state, the even-multiplicity counting behind it gives an **inside-out zero-sum over 4 rounds**, over a 2^248 cube of block 0 plus byte 0 of every other block, with `P` forward 2 and `P⁻¹` backward 2, both ends balanced on all 2048 bits (§11).  A second construction, every block's AES diagonal just after round 1's AES phase, also reaches 4, with 2^512 data.  A third, found on 2026-10-29 by a blind re-derivation from a standalone problem statement, reaches **6**, 3 rounds each way from every state with byte 0 of block 0 fixed, so 2^2040 data.  A second blind re-derivation cut that to 2^896, by freeing only four whole blocks on a diagonal and one AES column of every block.
  * **Among these properties, only one that works through the sponge interface moves the parameters.**  Since 2026-10-29, SPEC.md's round-count policy counts a property only when a caller of the duplex can run it, XORing its inputs into the rate and reading only the rate, with the capacity never chosen.  The inside-out zero-sums need a chosen middle state, so they characterize `P` without moving any round count.
  * **The sponge reach is 2, or 3 at `C` = 2, and 6 moves the parameters.**  The 2-round distinguisher's cube fits in the rate, so a caller can run it.  At `C` = 2, a caller can also run the forward half of the 2^896 zero-sum, a 2^512 cube over blocks 1, 6, 11, and 12, which reaches 3 rounds.  `R*` is 8, and it is bounded below by max(diffusion floor, trail floor, sponge reach, attack reach) + 3.  Beating the current analysis needs a sponge-interface integral or cube distinguisher reaching 3 rounds at `C` ≥ 4, or 4 rounds at `C` = 2.  One reaching 6 obliges `R*` = 9 at every capacity where it works, changing every default digest there.  A distinguisher that works at one capacity also works at every smaller one, since a smaller capacity has a larger rate.  The parameters are on the line, which is the point of publishing the bar.
  * **Data complexity is not a qualifier.**  A sponge-interface result needing 2^1776 queries, the largest cube a caller controls, counts in full.
  * *Why one block gives only 3.*  A single-block cube is a row of the byte matrix, which reaches 2 rounds forward but only 1 backward, where a column would reach 2.  The row ∪ column cube varies both at once, which is what reaches 4.  `research/permute-multiplicity-verify.py --rowcol` brute-forces it at reduced width and gets 2 each way.
  * *What the 4 and the 6 rest on.*  The row ∪ column construction rests on an *even multiplicity*, the same counting as the 3-round one, not bijectivity of `P` and not a Square-style property, so it is structurally simple.  The diagonal construction also uses the Square property inside the AES phase.  Neither extends to 5 rounds at reduced width.  The 6-round construction rests on a lemma that three AES rounds over a block with one byte fixed leave every byte uniform, and on the transpose assembling uniform bytes from independent blocks into uniform blocks.  An inside-out zero-sum reaching 7 would beat the analysis of `P` here, though it would move no parameter.  The second re-derivation argues that this technique cannot reach it, since the phase next to the middle set does no work in either direction.  One step of that argument is unproved for AES.
  * *The forward direction alone* reaches 3 rounds, by the forward half of the 2^896 construction, a 2^512 cube over four whole blocks on an AES diagonal.  The model has not been run on that cube.  Its checks at 3 rounds resolve to SAT for both the single-block and `two-blocks` cubes, which certifies no full 2048-bit zero-sum for either and proves nothing about `P` itself, since SAT bounds only the model.  The two-directional constructions above are what reach 4 and 6.  Partial balance on other output bits is untried in either direction.
* **Truncated differentials.**  A truncated differential distinguishes a 3-round instance through the sponge in 256 queries at every capacity, and a 4-round instance at `C` = 2 in about 2^106 queries, below the generic 2^128 (`research/permute-truncated-differential-verify.py`).  These set SPEC.md's attack reach at 3, and at 4 for `C` = 2.  The 4-round figures at `C` = 4, 6, and 8 rest on a model that nothing confirms, so confirming or refuting them is an opening.  Only one construction was tried, so whether any truncated differential reaches 5 rounds is open as well.
* **Rebound.**  Nothing models it.  The margin argument that §14 once held is withdrawn, because it priced a truncated outbound by its active S-boxes, so nothing here bounds how far a rebound (or other inbound/outbound) distinguisher on `P` reaches.  One that starts from a chosen middle state would characterize `P` without moving a parameter, as the inside-out zero-sums do.  A collision or a preimage built on one is what the targets below invite.
* **Invariant subspaces.**  §10's exact search rules out *exhaustively*, at every coset, every byte-aligned subspace that each layer maps onto a coset of itself, and decides seven symmetry classes without sampling.  It does not cover a subspace that is neither byte-aligned nor one of those classes, nor a byte-aligned one that passes through other subspaces between S-box layers.  The round-constant criterion of Beierle, Canteaut, Leander, and Rotella, which would exclude every invariant common to the layers, is not met at 6 or 8 rounds, and its second stage excludes them at 8 rounds only (§10).  A nontrivial invariant subspace of either shape, or any nontrivial fixed point, is still open.  Trivial 2-point invariant cosets exist for any permutation of this width and do not count.
* **Anything else unmodeled.**  Rotational and meet-in-the-middle angles have had only the light screening in §10 (structural probes), so they are wide open.  Higher-order differentials are covered only by the degree bound (§15) and the integral results above (§11).

The reduced-round instances to attack are in the sections below.

## Common parameters

Every instance is the `castella` tree hash ([hash-programs/](hash-programs/)) with `chunk-size=65536`, `custom=challenge`, `suffix=1`, and the round count and digest size given per instance.  The shipped CLI computes the digests, for example:

```bash
printf 'abc' | ./castella --untagged --rounds=3 --size=20 --custom=challenge -
```

Analysts should note the following:

* The digest size fixes the capacity via the program's rule (smallest even `C` with `16·C ≥ 2·size`), and each family below lists the resulting `C`.  Every size of 16 bytes or fewer gets `C` = 2.
* An unkeyed digest never absorbs its own length, so of two sizes that share a capacity, the shorter digest is exactly the truncation of the longer one.
* For messages no longer than one chunk (65536 bytes), the tree has no leaves, and the target is a **plain duplex**: `Duplex(C, rounds, suffix=1, N="Castella", S="challenge")` absorbing

  ```
  0x00 || left_encode(65536) || left_encode(16·C) || message || right_encode(0)
  ```

  and then squeezing the digest size.  The first three fields are the final node's role prefix, and the last is the number of leaf CVs, which the tree absorbs even when there are none.  Leaving it out is the easy way to fail to reproduce a target.  (`spec-conformance.py`'s `Duplex` and `tree_digest` implement exactly this.)  For longer messages, the tree-collision reduction in SPEC.md means any solution is a node (duplex) collision anyway.
* An independent implementation to check against is [research/spec-conformance.py](research/spec-conformance.py) (pure Python, written from the spec).
* Every digest and target in this file is pinned to the current digests, and the setup check in each section is what detects a change.  If one fails against a clean build of this repository, either the build is broken or the digests have moved, and in both cases nothing here is a valid target until it passes again.  A deliberate change that moves the digests voids every value below, and they are regenerated with it, in the same sweep that regenerates [tests/KAT.txt](tests/KAT.txt), which pins the same digests.

## Warm-up instances

These instances have a 4-byte digest (`C` = 2, capacity 256 bits), with a generic collision cost of 2^16 and a generic preimage cost of 2^32.  They are the entry rungs, small enough that a laptop finishes one.  They exist so that a setup can be exercised end to end (the recipe above, the CLI options, the verification steps, and the submission format) before effort goes into the 2^80 families below.

**Solving one is not cryptanalysis and will be recorded as what it is.**  The costs above come from the output length, not from the round reduction because SPEC.md's strengths table caps a 4-byte digest at min(4·n, 64·C) = 2^16 and min(8·n, 64·C) = 2^32 at *any* round count, claimed ones included.  A warm-up therefore falls to brute force alone and says nothing about the design.  Only 3 rounds is listed, because a generic search costs the same at every round count.

| challenge | command | target digest | status |
|-----------|---------|---------------|--------|
| warm-up collision, 3 rounds | `castella --rounds=3 --size=4 --custom=challenge` | — (any colliding pair) | unsolved |
| warm-up preimage, 3 rounds | `castella --rounds=3 --size=4 --custom=challenge` | `43e633d2` | unsolved |

The target follows the same nothing-up-my-sleeve rule as the preimage family, with the size in the string:

```bash
printf 'Castella preimage challenge (chunk-size=65536,custom=challenge,rounds=3,suffix=1,size=4)' \
| sha256sum | cut -c1-8
```

**Setup check.**  The input `abc` must hash to `e9b6d14b`.  Solutions are verified by the same procedure as the sections below, with this instance's options.

Two consequences of the size rule (see [Common parameters](#common-parameters)) are worth knowing before reading anything into these.  No small-digest instance exists at the collision family's `C` = 4, so the warm-up collision runs at the preimage family's `C` = 2 instead.  And a 4-byte digest is exactly the first 4 bytes of the 10-byte one from the same instance, so `abc` gives `e9b6d14b` here and `e9b6d14bd11d6f10f07a` in the preimage family.  A warm-up is therefore a truncated-digest result, not a partial solution to the family below it, and the two targets are unrelated values.

The [truncated-collision](#truncated-collision-ladder) and [truncated-preimage](#truncated-preimage-ladder) ladders are the next rungs up.  Unlike these, they lead to a published challenge rather than to a target of their own.

## Collision challenges

These instances have a 20-byte digest (`C` = 4, capacity 512 bits) and a generic collision cost of 2^80.  **Task.**  Exhibit two distinct byte strings with the same digest under the instance.

| challenge | command | status |
|-----------|---------|--------|
| collision, 3 rounds | `castella --rounds=3 --size=20 --custom=challenge` | unsolved |
| collision, 4 rounds | `castella --rounds=4 --size=20 --custom=challenge` | unsolved |
| collision, 5 rounds | `castella --rounds=5 --size=20 --custom=challenge` | unsolved |
| collision, 6 rounds | `castella --rounds=6 --size=20 --custom=challenge` | unsolved |
| collision, 7 rounds | `castella --rounds=7 --size=20 --custom=challenge` | unsolved |

**Setup check.**  The input `abc` (3 bytes, no newline) must hash to

```
rounds=3: da47210e7e8699e490a2e93020692400ae131967
rounds=4: c6128882f8a4fc5912bad7873df0ed59db4b435d
rounds=5: 31f358dfe112d42f77e7e3147c406e42d84ce1fd
rounds=6: 2515cadc726ddff3b1c225707e695ad97964e30b
rounds=7: 154765cec342589a1fa216ba2df6fff80909c5ff
```

To verify a claimed solution, hash both files with the instance's command and compare the digests (and the files).

```bash
./castella --untagged --rounds=3 --size=20 --custom=challenge M1 M2   # equal digests, different files
cmp M1 M2                                                             # must differ
```

### Truncated-collision ladder

2^80 is the only rung the family above has, so there is nothing to submit short of the whole result.  A **truncated collision** is the partial form, which is two distinct byte strings whose 20-byte digests agree in their first `k` bytes, at a generic cost of 2^(4·k).  Every rung is the same five instances above, with no new parameters and no new targets, and the ladder ends on the challenge itself.

| `k` | rung | generic cost |
|-----|------|--------------|
| 4 | first 4 digest bytes agree | 2^16 |
| 8 | first 8 agree | 2^32 |
| 12 | first 12 agree | 2^48 |
| 16 | first 16 agree | 2^64 |
| 20 | the whole digest — the challenge above | 2^80 |

Each rung stands at all five round counts, and none is solved at any of them.  A submission names the round count and `k`.  The `k` = 4 rung costs the same 2^16 as the warm-up collision but is not the same task, because this is the `C` = 4 instance with its digest truncated, where the warm-up is a whole digest of a `C` = 2 instance.

Verify a rung with the family's command above, comparing only the first `k` bytes.  **Do not hash at `--size=k`.**  A smaller size selects a smaller capacity (`C` = 2 for any size of 16 bytes or fewer), which is a different instance answering a different question.  For `abc` at 3 rounds, `--size=8` gives `e9b6d14bd11d6f10`, which is not the first 8 bytes of `da47210e7e8699e4…` and never will be.

What a rung is worth depends on how it was reached.  Brute force at its generic cost is compute rather than analysis, and it buys no head start on the next rung.  The candidates are independent draws, so `k` = 8 in hand does nothing for `k` = 12.  A rung reached **below** its generic cost is the opposite.  It is a genuine result on a reduced-round instance, worth publishing long before a full collision is in reach.  Say which of the two a submission is.

## Preimage challenges

These instances have a 10-byte digest (`C` = 2, capacity 256 bits) and a generic preimage cost of 2^80.  **Task.**  Exhibit any byte string whose digest equals the target.

| challenge | command | target digest | status |
|-----------|---------|---------------|--------|
| preimage, 3 rounds | `castella --rounds=3 --size=10 --custom=challenge` | `a92cb2ea973a312e2622` | unsolved |
| preimage, 4 rounds | `castella --rounds=4 --size=10 --custom=challenge` | `10f956b9b10797a122b9` | unsolved |
| preimage, 5 rounds | `castella --rounds=5 --size=10 --custom=challenge` | `5dcfa3154163a0e1aaad` | unsolved |
| preimage, 6 rounds | `castella --rounds=6 --size=10 --custom=challenge` | `251de15c13f05560e61a` | unsolved |
| preimage, 7 rounds | `castella --rounds=7 --size=10 --custom=challenge` | `b509481e0244774c958a` | unsolved |

The targets are nothing-up-my-sleeve values, the first 10 bytes of the SHA-256 of a self-describing ASCII string, so nobody, the author included, knows a preimage.  Re-derive them:

```bash
for r in 3 4 5 6 7; do
    printf 'Castella preimage challenge (chunk-size=65536,custom=challenge,rounds=%d,suffix=1,size=10)' "$r" \
    | sha256sum | cut -c1-20
done
```

**Setup check.**  The input `abc` must hash to `e9b6d14bd11d6f10f07a` (3 rounds), `908ca791534f60426a6f` (4 rounds), `cb22cd306810fdf91db0` (5 rounds), `3fb8367239611b0a411d` (6 rounds), and `edc84d346b95eaa19b23` (7 rounds).

### Truncated-preimage ladder

2^80 is the only rung this family has either.  A **truncated preimage** is the partial form, which is a byte string whose 10-byte digest agrees with the target in its first `k` bytes, at a generic cost of 2^(8·k).  Every rung is the same five instances and the same five targets, a rung's target being that target's first `k` bytes, and the ladder ends on the challenge itself.

| `k` | rung, against the 3-round target | generic cost |
|-----|------|--------------|
| 2 | `a92c` | 2^16 |
| 4 | `a92cb2ea` | 2^32 |
| 6 | `a92cb2ea973a` | 2^48 |
| 8 | `a92cb2ea973a312e` | 2^64 |
| 10 | `a92cb2ea973a312e2622` — the challenge above | 2^80 |

Each rung stands at all five round counts, against that round's own target prefix.  None is solved at any of them, and a submission names the round count and `k`.

Unlike the collision ladder, **hashing at `--size=k` is a valid way to check a rung here**, and gives the identical answer.  This family already sits at the smallest capacity, so every shorter size keeps it and gives exactly the truncation of the 10-byte digest (see [Common parameters](#common-parameters)).  For `abc` at 3 rounds, sizes 2, 4, 6, 8, and 10 give `e9b6`, `e9b6d14b`, `e9b6d14bd11d`, `e9b6d14bd11d6f10`, and `e9b6d14bd11d6f10f07a`.  The collision ladder's warning is about that family being `C` = 4, where truncating the size really does cross into another instance.  Rung `k` is therefore a whole preimage on the `--size=k` instance of this family.  The ladder names targets that existed already rather than creating any.

The `k` = 4 rung and the [warm-up preimage](#warm-up-instances) both cost 2^32 and run on the *same* instance, with the same round count and the same `C` = 2, and differ only in target.  The warm-up's `43e633d2` comes from a nothing-up-my-sleeve string naming size 4, where this rung's `a92cb2ea` is the first 4 bytes of the size-10 target.  Solving either says nothing about the other.

What a rung is worth is decided exactly as in the [collision ladder](#truncated-collision-ladder).  Brute force at the generic cost is compute and buys no head start on the next rung, while reaching one **below** its generic cost is a result on the instance.  Say which a submission is.

## The grand challenge

Any attack on a **claimed** instance (SPEC.md's claimed-instances table) costing less than its generic bound falsifies the flat sponge claim.  Every row of SPEC.md's strengths table is a target, for an `n`-byte digest at capacity `C` blocks with MAC key `K` and MAC output length `L` bytes:

* a collision below 2^(min(4n, 64·C)), or a preimage or **second preimage** below 2^(min(8n, 64·C))
* a **MAC forgery** below 2^(min(8·|K|, 8·L, 64·C)), or **MAC key recovery** below 2^(min(8·|K|, 64·C)), where the keyed mode is `castella --key-file`, so the same binary produces the targets
* any distinguisher of the duplex from a random sponge, or of its output from random, below 2^(64·C)

A convincing attack *sketch* with a verified reduced-round demonstration is as welcome as a full break, since that is how the round-count margin gets re-evaluated.

## Submitting a solution

Solutions and write-ups go to the repository's issue tracker: <https://github.com/planet36/Castella/issues>.  A solution needs four things, and is checked by re-hashing the messages with the instance's own command:

* **The instance**, as the exact command line from its table, with the round count, the digest size, and `custom=challenge`.  `chunk-size=65536` and `suffix=1` are what those commands already imply, so give them only if something differs.  For a rung of either ladder ([truncated-collision](#truncated-collision-ladder) or [truncated-preimage](#truncated-preimage-ladder)), give the `k` as well.
* **The messages**, as lowercase hex, one message per line, with no `0x` prefix and no whitespace or separators inside a line, with two lines for a collision and one for a preimage.  Hex rather than a file keeps a trailing newline or a text-mode conversion from silently changing the input, which is the likeliest way a real solution fails to reproduce.  Attach anything longer than a few kilobytes as a file instead, and give its `sha256sum` in the text.
* **The digest** the messages produce.  If it disagrees with what the command gives here, that says immediately whether the message or the setup is at fault, instead of leaving the two indistinguishable.
* **The cost, and how it was reached.**  State whether it was brute force at the generic cost or below it, and by what method.  The two are recorded differently.  Below the generic cost is a result about the instance, and at it is compute.  A result below the generic cost at `k` rounds also counts toward the attack reach in SPEC.md's margin rationale, which obliges `R*` ≥ `k` + 3 at the instance's capacity, and a rung of either ladder counts as a whole challenge does.  A partial or heuristic attack that exhibits no message belongs here too, so say what it would cost and what it assumes.

Every claim is checked against a clean build of this repository and independently against [research/spec-conformance.py](research/spec-conformance.py) before any status column changes.  Solutions are recorded here with attribution, or anonymously on request.

## Non-goals

Compress-Castella (`cch`) digests are out of scope.  No collision or preimage resistance is claimed for them (see SPEC.md's non-claims).  Their independent lanes cap collision resistance at roughly 2^68 whatever the digest length, so a `cch` collision would confirm that disclaimer rather than break anything.  Implementation attacks (memory safety, timing, and parsers) are also out of scope here, and [ADVERSARIAL-REVIEW-PLAN.md](ADVERSARIAL-REVIEW-PLAN.md) covers them.
