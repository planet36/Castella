<!--
SPDX-FileCopyrightText: Steven Ward
SPDX-License-Identifier: MPL-2.0
-->

# Castella Adversarial Code Review — Plan

An adversarial, expert review of Castella covering cryptographic design, high-performance
C++, security, testing, and documentation.  The reviewer plays attacker, so the goal is to
*break* claims, not to confirm them.

> **Scope note on portability.**  Per the maintainer, portability to platforms/architectures
> other than the current ones (x86-64 with AES-NI/VAES/AVX2, AArch64 with Crypto ext.) is
> **out of scope**.  Do not raise findings that only matter on unsupported targets.  There is
> one exception.  Where a portability assumption is baked into a *correctness* claim (e.g.,
> the little-endian `static_assert`s, or the "x86/ARM AESENC are bit-identical" spec claim),
> verifying that the assumption holds on the *supported* targets is in scope.

> **Scope note on cryptanalysis.**
> [CRYPTO-SECURITY-CLAIMS-PLAN.md](CRYPTO-SECURITY-CLAIMS-PLAN.md) owns cryptanalytic
> strength (collisions, preimages, distinguishers, and trail bounds) and names *this* file
> as the owner of everything else.  So **do not open a cryptanalysis front here**, because
> proposing new attacks or deeper searches belongs to that plan, not this one.
>
> What is in scope is the **integrity of what has already been published** about that work:
> whether a figure's provenance is what the surrounding text says it is, whether the
> recorded commands still reproduce it, and whether a figure repeated in several documents
> agrees in all of them.  That is the same remit as every other claim in Section 0, and it
> just happens to land on files whose subject is cryptanalysis.  Section 1e gives the
> surface.

---

## 0. Framing: what "adversarial" means here, and how to keep it focused

"How would an attacker attack this project?" is too broad as stated.  This one project spans
a keyless permutation, a keyed MAC, a network service, and command-line parsers, and each
faces a *different* adversary with different powers.  The review must therefore be **narrowed
into per-surface threat models** (Section 1) before any bug-hunting.  A finding is only
meaningful relative to a stated adversary and a stated claim.

Two properties of this project drive the whole plan:

1. **The design's own claims are the yardstick.**  `SPEC.md` is refreshingly candid.  No
   security proof is claimed, the S-box bounds are explicitly "necessary, not sufficient",
   and `cch` is declared non-cryptographic.  So "Castella is not IND-CCA / has no proof" is a
   *non-finding* because the docs already say it.  The valuable findings are:
   - places where the **implementation contradicts the spec** it claims to implement
   - places where a claim the docs **do** make is false, overstated, or unverifiable
   - **undocumented gotchas**, meaning behavior a careful user would be surprised by
2. **Independent oracles exist and must be exploited.**  `research/spec-conformance.py`
   (pure Python, written from the spec) and `tests/KAT.txt` are two independent
   reference points.  The plan's backbone is a **four-way cross-check**:
   `SPEC.md` (prose) ⇄ C++ implementation ⇄ Python conformance ⇄ `KAT.txt`.  Any daylight
   between these four is a defect in at least one of them.

### Severity taxonomy (use consistently in the final report)

| Severity | Meaning in this project's context |
|----------|-----------------------------------|
| **Critical** | Memory-unsafety/UB reachable from untrusted input, a security claim the docs *do* make being broken, or a digest that depends on something the spec says it must not (e.g., thread count). |
| **High** | Spec ⇄ implementation divergence that changes a digest or breaks domain separation, a defect in the keyed-MAC or PRNG-service security posture, or missing constant-time where secrets flow. |
| **Medium** | Correctness bug not reachable in default configs, performance defect leaving significant measured throughput on the table, or testable claim with no test. |
| **Low** | Clarity/simplicity, redundant code, minor doc gaps, style. |
| **Info / Non-finding** | Already disclosed in SPEC.md's non-claims, or out-of-scope portability. |

Each finding must carry the surface and adversary, the claim it violates (with file:line or
spec section), a **concrete reproduction or trail** (not "could be"), a severity, and a fix
sketch.

---

## 1. Per-surface threat models (do this first)

Define the adversary before hunting.  There are five surfaces with five adversaries, four of
them in the code (1a–1d) and the fifth in the published evidence (1e).

### 1a.  The keyless permutation `Castella::permute` and the unkeyed hash
- **Adversary.**  A cryptanalyst with full knowledge of `P` and chosen inputs seeks
  distinguishers, collisions, or preimages below the claimed `64·C`-bit generic bound.
- **In scope.**  The structural properties the MILP bound does *not* cover are in scope, and
  the spec itself flags them as uncovered.  Several of them already have a shipped screen,
  and where one exists the job is to **audit the screen rather than rebuild it**.  Does the
  program test what the prose says it tests, does its pass/fail actually gate, and does an
  independent re-derivation agree?
  - **Symmetry**, **fixed points**, **slide**, and the round-constant properties →
    `research/permute-structural-probes.cpp`.  Its probes 2 and 3 are pass/fail (nonzero
    exit on violation).  Probe 1's tables are informational, so read them against the
    random-model expectations the program prints.  The slide screen is exact over the whole
    16-round schedule, but rules out only the constant-schedule route to a slide.
  - **Invariant subspaces** → `research/permute-invariant-subspaces.py`, which decides seven
    symmetry classes without sampling and is exhaustive over every
    byte-aligned subspace that each layer maps onto a coset of itself, at every coset,
    superseding probe 1's sampling for that question.  What it cannot reach (a subspace
    neither byte-aligned nor in those classes, or a byte-aligned one invariant only across
    a whole round) stays open, and the script says so itself.
  - **Unscreened, and where a finding would be new.**  These are rank/linearity of the
    transpose layer, weak keys of the AES round when the "key" is a fixed public constant,
    and the rotational and meet-in-the-middle angles `CHALLENGES.md` lists as having had
    only light screening.
- **Known-open, and deliberately not pursued here.**  Differential **clustering** above
  `r` = 1 and **rebound** attacks are real gaps rather than oversights.  `SPEC.md` lists
  both among what the trail bounds do not cover, `research/README.md` calls clustering above
  `r` = 1 "the one adverse-direction gap in this evidence," and the rebound answer is that
  nothing models it, a margin argument having been withdrawn on 2026-11-11.  Because they
  are disclosed, *reporting* them is a non-finding under Section 0, and *pursuing* them
  belongs to [CRYPTO-SECURITY-CLAIMS-PLAN.md](CRYPTO-SECURITY-CLAIMS-PLAN.md).

  Per the maintainer, two expensive searches in this direction are closed on cost: the
  `r` ≥ 2 clustering enumerations (every non-empty shell has ended `INCOMPLETE`, the longest
  returning 133 trails in six hours) and the trail-ceiling descent and enumeration
  campaign.  Do not propose more of either.  What *is* in scope is any place where a claim
  about clustering or rebound is stated more strongly than that evidence supports.
- **Out of scope (non-findings).**  "No proof exists" and "the 3-round margin is thin" are
  both disclosed.

### 1b.  The keyed construction (`--key-file` MAC)
- **Adversary.**  The adversary can query the MAC on chosen messages and observe **timing**,
  and wants a forgery, key recovery, or a length-extension or related-key surprise.
- **In scope.**  This covers constant-time verification (`check_utils.hpp` compare), key
  material **zeroization**, secret-dependent branches/table lookups (AES-NI is
  data-oblivious, but is everything *around* it?), the KMAC framing correctness vs SP
  800-185 §4 (bytepad width = chunk size, `right_encode(L)` domain separation), and whether
  distinct-length MACs are truly unrelated.

### 1c.  The local PRNG service (`http-prng-service`)
- **Intended purpose (per maintainer).**  It is a **local random pool** only.  The maintainer
  makes **no guarantee that it is remotely reachable** and does not intend network exposure,
  so a remote unauthenticated adversary is **not** part of its threat model.  Do not rank
  internet-exposure findings (remote DoS, remote prediction) as if exposure were supported,
  because the relevant adversary is a *local* process.
- **In scope (local-relevant).**  This covers PRNG quality that matters even for a local
  pool, meaning **forward secrecy / backtracking resistance** of the duplex PRNG state,
  reseed logic (`getentropy` failure handling, reseed cadence, fork/thread state), output
  determinism across restarts, integer/length handling of the `n`-bytes path parameter
  (`/squeeze/N`), and memory-safety of request handling.  DoS, body caps, and timeouts are
  worth *noting* for local robustness but are low-priority given the local-only intent.
- **State exposure to a local reader.**  This means recovery of the live duplex state from a
  core dump, a `ptrace` attach, or a read of `/proc/PID/mem`.  A release build calls
  `disable_core_dumps()` ([include/disable_core_dumps.h](include/disable_core_dumps.h)) at
  the top of `main`, before any state exists, so the job is to audit that mitigation rather
  than rebuild it.

### 1d.  Untrusted-input parsers (CLI)
- **Adversary.**  The adversary supplies a malicious `--check` file, a crafted `--tag` line,
  filenames, or env vars, and wants an OOB read or write, a crash, or a false "OK"
  verification.
- **In scope.**  This covers `bytes_hex.hpp` (hex parse), `quote_shell_always.hpp` (shell
  unquote), `check_utils.hpp` (checkfile driver), `parse_int.hpp` / env parsing, mmap of
  attacker-controlled files (zero-length, huge, truncated during read), and the
  constant-time compare being used for the *verification* decision.

### 1e.  The published cryptanalytic evidence
(`SPEC.md`'s Evidence section, `research/README.md`, `research/VERIFYING-CLAIMS.md`,
`CHALLENGES.md`, `research/patterns/README.md`)
- **Adversary.**  The adversary is the skeptical reader `CHALLENGES.md` is soliciting,
  meaning an external cryptanalyst who reproduces the evidence before trusting the claim,
  and who reports a mismatch as a defect in the project's credibility rather than a
  typo.  The secondary adversary is the maintainer's future self, reading a figure whose
  provenance has been lost.
- **In scope.**  This covers the *provenance* of every published number, not its
  cryptanalytic merit.  `research/README.md` marks proven optima in **bold**, incumbents as
  `≤ n`, and bracketed cells as `m … ≤ n`, and says to read that marking before using any
  value, because only a proven optimum is a lower bound on the active S-box count, and only
  a lower bound yields a valid DP bound.

  Check three things:

  * Every figure quoted outside that table must carry the status its source gives it.
  * `VERIFYING-CLAIMS.md`'s ground rule must hold (no security-relevant claim anywhere in
    the repository's docs without a row there, or an explicit *conjecture* / *evidence
    pending* label).
  * The commands in its table must still run and still print what it says they print.
- **Why this surface earns its place.**  The failure mode is documented, not hypothetical.
  Three active-S-box figures (133, 225, and 243) were published as optima, were in fact
  timed-out incumbents, and were each later refuted by a cheaper solution, as was a fourth
  incumbent, 290.  `research/README.md` traces the cause to a solver wrapper that reported
  `optimal` for any run that ended holding an incumbent.  Note the direction of the error: a
  larger `A` means a smaller `2^−6·A`, so a mislabeled figure makes the bound look
  **stronger** than reality.  A reviewer who checks status labels is re-running the one audit
  this project is known to have failed.
- **Out of scope (non-findings).**  These are "the bounds cover single characteristics
  only," "no external cryptanalysis exists," and every other gap the docs already concede,
  plus any proposal to *extend* the analysis, which is the sibling plan's territory.

---

## 2. Cryptographic design & principles

Work top-down: permutation → duplex/sponge → tree → keyed → cch.  For each, list the claim,
then attack it.

### 2a.  The permutation `P` (`castella-permute.hpp`)
- [ ] **Round-constant selection.**  Confirm `permute`, `permute_x2`, and the folded VAES path
      all select the **same** `last(num_rounds)` constants (they must, or reduced-round
      digests diverge across paths).  `permute_x2` uses `round_constants` while `permute`
      uses `round_constants_folded<N>`, so verify that the folded table is a faithful
      reordering (it is *derived* consteval, but prove the derivation, e.g., a static test
      that unfolds it).
- [ ] **LFSR generator.**  Re-derive the 768 constants independently (Python), and check
      that all are distinct and nonzero, that none is a bitwise shift of its predecessor,
      and that the period argument (2^128−1 coprime to stride) actually holds for stride
      128.  Confirm `RC[0][0][0]` equals the seed string exactly.  Check `lfsr_from_bytes16`
      endianness matches the spec's "L0 = bytes 0–7."

  Probe 3 of `research/permute-structural-probes.cpp` already asserts first-constant-=-seed,
  distinctness, nonzeroness, and no-shift-of-predecessor, so those four are an audit of an
  existing assertion.  The independent re-derivation is still worth doing, since the point
  of a second implementation is not trusting the first.
- [ ] **Symmetry / invariant subspaces.**  Does an all-equal-blocks state, or a
      row/column-symmetric state, stay in a low-dimensional subspace under `P`?  The
      transpose maps block↔byte symmetries.  Verify that the round constants break them,
      since that is the spec's stated *reason* for the constants.  Both programs in
      Section 1a answer this already, at different strengths.  The probes sample the three
      classes, and `permute-invariant-subspaces.py` decides them exactly and states the
      condition the constants must satisfy.  Read the exact result first.  A sampled
      re-run that agrees with it adds nothing.
- [ ] **Slide / self-similarity.**  With distinct per-round constants, the rounds should
      differ.  Confirm that no two rounds share a constant set, and that `last(n)` selection
      can't create a slid pair for any supported `n`.  The probes' slide screen covers the
      first half exactly (no whole-round shift relates two rounds' constants by a fixed XOR
      difference, over the full 16-round schedule).  The `last(n)` question is the part it
      does not answer.
- [ ] **Transpose as a linear layer.**  It's a byte permutation (involution).  Confirm it is
      exactly its own inverse as the inverse permutation assumes, and that branch number /
      diffusion arguments in the spec aren't undercut by it being a *permutation* (no
      mixing) rather than an MDS layer, since the diffusion must come entirely from AES
      MixColumns across rounds.  Sanity-check the "3 rounds = full diffusion" claim with an
      avalanche run.
- [ ] **AES-round-count rationale.**  Reproduce the "4 AES rounds admits the hourglass trail"
      claim at least at the level of the MILP model in `research/`.  Confirm that the code's
      `AES_NUM_ROUNDS = 3` matches the spec and the constants table shape.
- [ ] **Inverse permutation.**  Round-trip `permute_inv ∘ permute == id` across all N and
      all `num_rounds`, and specifically that the folded forward path inverts under the
      *generic* inverse.  That round trip is the argument that the folded path
      computes the same function as the one it replaced.  Establish what it does and does not
      cover before judging where it belongs.

  `research/permute_inv-verify.cpp` runs it over zero, all-distinct-byte, and random states
  for every N and every round count, and also asserts `permute(state) != state`.
  `permute_inv` is defined in `castella-permute.hpp` but called by nothing outside
  `research/`.  The folded-vs-generic equality it argues indirectly is checked *directly* in
  `make test` by `tests/permute-equivalence.cpp`, which runs both paths in one build with no
  KAT as intermediary.  Section 6's question, whether the round trip should be a first-class
  test, is therefore about a property of a function no shipped digest path calls.

### 2b.  Duplex / sponge (`castella-duplex.hpp`)
- [ ] **Padding (pad10\*1).**  The one-byte-of-space edge case (`0x81`), padding applied before
      *every* squeeze including `squeeze(0)`, and that a full buffer never reaches
      `pad_and_permute` in a state the rule can't handle.  Fuzz absorb/squeeze interleavings
      against the Python model.
- [ ] **Rate/capacity split & domain separation.**  Check that the inner state is never
      written by input and never output, that the suffix byte is absorbed before squeeze,
      and that `left_encode(num_rounds)` and the cSHAKE-like init actually produce distinct
      states for distinct `(C, rounds, N, S, suffix)`.  Look for a parameter tuple that
      collides the initial state.
- [ ] **Encodings (`encode.hpp`, `byte_width.hpp`).**  In `left_encode`, `right_encode`,
      `encode_string`, and `bytepad`, check for an off-by-one in `byte_width` (esp.
      `byte_width(0)=1`), overflow at `2^64`-adjacent lengths, the
      `left_encode(256) = 02 00 01` worked example, and little-endian correctness.
      Little-endian is the deliberate SP 800-185 deviation, so verify that the
      `static_assert`s guard it and that no big-endian assumption leaked in.  This is prime
      off-by-one territory.

### 2c.  Tree mode (`castella-hash-tree.hpp`)
- [ ] **Unambiguous decodability (Sakura/K12 soundness).**  The core claim is that any tree
      collision implies a node collision.  Attack the final-node stream
      `chunk_0 || CV_1..CV_m || right_encode(m)`.  Can two different `(chunk_0, CVs, m)`
      decodings produce the same byte stream given **fixed** `CV_LEN`?  Check that the role
      byte truly separates the leaf and final domains and that the leaf index pins position.
- [ ] **The 255/256 leaf-index width fallback.**  `left_encode(i)` changes width at i=256,
      and the paired-leaf path falls back to two singles when widths differ.  Verify (a) the
      *digest* is identical regardless of pairing (execution-only), and (b) no index near
      the width boundary breaks decodability.  Adversarial input lengths straddling chunk
      255/256 are the test case.
- [ ] **Thread/split independence, the invariant every parallel path depends on.**
      SPEC.md and CLAUDE.md both insist the digest never depends on `num_threads`, leaf
      compute order, or `add()` granularity.  This is the highest-value property to *try
      to break*.  Race the persistent pool and the batch path, exercise the ring
      backpressure bound, split `add()` pathologically, and diff digests across 1..N
      threads and both IO modes. The existing `equivalence-tests.cpp` is the seed, so
      extend its adversarial length set and run it under TSan.
- [ ] **CV length vs security target.**  `CV_LEN = 16·C` is claimed to be twice the `8·C`
      target, so confirm that the tree's internal collision resistance can't undercut the
      node's.

### 2d.  Keyed MAC (cross-check against SP 800-185 §4, see 1b).

### 2e.  `cch` (non-cryptographic, so bound the review).
- [ ] Do **not** file "cch has no collision resistance," which is disclosed.  **Do** check the
      following:
      - the compression `AESENC(AESENC(AESENC(m,s),m),s)` matches the spec exactly
      - the initial state continues the LFSR stream at constant #769 (not overlapping `RC`)
      - the `mix_rate` binding, even for short inputs
      - the finalization padding `00 01 02 …` and the final permutation of
        `NUM_ROUNDS_MIN<N>() + 1` rounds, which is 4 at the default N=16 and 3 at every
        other N, so a review of a non-default instantiation is not reviewing `P(s,4)`
      - SPEC.md's statistical wording still matches what is measured.  It names the
        compression's per-input diffusion and the permutation's avalanche matrix, rather
        than claiming "good statistical behavior".
      - idempotent repeated extraction

---

## 3. Code security (memory safety, UB, concurrency)

- [ ] **UB / memory safety under sanitizers.**  Build the whole tree with
      `-fsanitize=address,undefined` and run tests, KAT, equivalence-tests, and the CLI over
      crafted inputs.  The suites drive the CLI only with well-formed ones, so the crafted
      inputs (Section 1d) are yours to add.  Separately build the tree pool paths with
      `-fsanitize=thread`.  Sanitizer-clean is a *prerequisite*, not a finding, and any hit
      is Critical/High.
- [ ] **`bit_cast` / type punning / aliasing.**  Heavy use of `std::bit_cast` between SIMD
      types, arrays, and LFSR words.  Verify sizes match exactly and no strict-aliasing or
      alignment assumption is violated on the supported targets (esp. `_mm256_set_m128i`
      folding, the 256-bit loads spanning 128-bit stores the docs mention).
- [ ] **Integer width / narrowing.**  `narrow_cast.hpp`, `to_unsigned.hpp`, `in_range.hpp`,
      `parse_int.hpp`, lengths in encodings, `CHUNK_SIZE` up to 2^30, `mix_rate` bounds.  Look
      for signed/unsigned mismatches feeding memory sizes.
- [ ] **`fixed_vector.hpp` (a large, custom container).**  Bounds, capacity math,
      move/copy, exception safety, and any `reserve`/index path reachable from input length.
- [ ] **`unique_fd.hpp` / mmap (`hash-programs`).** fd leaks, double-close, mmap of 0-length /
      truncated / concurrently-modified files, `MAP_FAILED` handling, `fd-utils.h`.
- [ ] **The streaming pool.**  Ring slot lifecycle (2×/4× NUM_POOL_THREADS), backpressure bound
      as a real limit not a hang, lazy start / shutdown, exceptions crossing thread boundaries,
      `add()`-after-finalize throwing, and no data race on the slot ring or CV buffers.
- [ ] **`http-prng-service` request handling (local pool).**  The `n` parameter parse, no
      unbounded allocation, no reflected input, error paths don't leak state, `getentropy`
      return checked, behavior if entropy source fails mid-run.  (Body/size caps and
      timeouts matter only for local robustness, because the service is not intended to be
      network-exposed.)
- [ ] **Constant-time.**  The MAC/`--check` compare in `check_utils.hpp` must be constant-time
      **and actually used for the decision**, with no `memcmp` shortcut on secret paths.
      Check for secret-dependent early-outs anywhere in the keyed flow, and for key buffer
      zeroization on scope exit.
- [ ] **Build/supply-chain hygiene.**  `httplib.h` is **committed to the repo** (tracked in
      git).  The Makefile's download rule is only a fallback to restore a missing file, and
      `git checkout` restores the pinned copy.  So this is *not* an unpinned-fetch risk,
      because the pinned artifact lives in-tree and is updated by the maintainer as upstream
      moves.  (Only worth a note if the fallback download could silently replace the
      committed copy with a newer, unreviewed upstream version.)

---

## 4. Performance & efficiency

The project is performance-obsessed (folded VAES path, x2 pairing, streaming pipeline), so
review perf against *measured* numbers, using the existing `research/` benchmarks.  Do not
assert perf claims from reading code (per the repo's own accuracy rule).

- [ ] **Validate the headline claims** with the repo's own benchmarks on the current
      machine, pinning with `taskset -c 0` and taking medians as `research/README.md` does,
      since the env is a VM.  The claims are the folded permute's speedup at N=16, `Duplex`
      absorb throughput per core, the x2 pairing's pinned gain, and `cch` against
      multithreaded and single-threaded `b3sum`.  Take each target figure from the document
      that owns it (`research/README.md` for the permute, absorb, and pairing figures, and
      `hash-programs/README.md` for the `b3sum` comparison) rather than from this file.
      This file maintains none of them, and quoting it would only make one more copy to
      sweep.  Report as reproduced / not-reproduced with numbers, not adjectives.
- [ ] **Store-forwarding / register residency.**  The folded path's raison d'être is avoiding
      256-bit-load-over-128-bit-store stalls, so spot-check the generated asm (or perf
      counters) to confirm that the ymm state actually stays register-resident across
      rounds.
- [ ] **Missed parallelism / false sharing.**  Check CV buffers and ring slots across threads
      for cache-line alignment and for false sharing in the pool.
- [ ] **`consteval` cost & duplication.**  `round_constants` (768 blocks) and per-N
      `round_constants_folded` are compile-time.  Confirm that there is no runtime init and
      no bloat from instantiating all N.  Look for `constexpr`-optimization opportunities
      too, per the repo's checklist.
- [ ] **Allocation in steady state.**  The streaming pool claims an allocation-free steady
      state, so verify it (e.g., with an allocation hook) rather than trusting it.

---

## 5. Clarity, simplicity, best practices

- [ ] **API consistency.**  `add`/`add_left_encoded`/`add_right_encoded`, span-vs-ptr/len
      overloads (memory notes say the raw forms are shims, so confirm there is no divergent
      behavior), method-chaining return types, `squeeze_bytes` default-size behavior and
      clamping.
- [ ] **CRTP tree machinery.**  `HashTree<NodePolicy, Derived>` is a large body of generic
      machinery with optional detected policies (`HAS_PAIRED_LEAF`, `USE_STREAMING_POOL`).
      Assess whether the compile-time policy detection is over-engineered for two
      instantiations, and whether the two code paths (batch vs streaming pool) could be
      unified or are justified by the measured wins.  Flag genuinely dead/unused branches,
      except those Section 10 records as deliberate.
- [ ] **Error handling.**  `std::expected` in parse paths, constructor constraint violations
      (do they throw or UB?), preconditions expressed as `assert` (only under `-DDEBUG`) vs
      enforced.  A precondition that's only an assert is an undocumented gotcha if it is
      reachable from user input.
- [ ] **Header hygiene / include audit** (repo checklist item).  Each header includes what
      it uses and nothing unused, with `#pragma once` present.
- [ ] **Naming / comment accuracy.**  Comments that drift from code, and any prose that
      violates `COMMENT-STYLE.md`.

---

## 6. Testing gaps

- [ ] **Coverage of the invariants above.**  Is thread-independence tested under TSan? Is the
      folded-path == generic-path equivalence in the *CI* test suite (`make test`) or only in
      `research/`? Is `permute_inv ∘ permute == id` a first-class test?
- [ ] **Fuzzing coverage.**  Which surfaces have a fuzz harness, and which rest on fixed
      tests alone? Candidates: encoding round-trips, the duplex absorb/squeeze state machine
      against the Python model, the `--check` file parser, and the PRNG-service request
      handler.
- [ ] **Sanitizer CI.**  Is there a make target that runs the suites under ASan/UBSan?  ASan
      and TSan cannot share a build, so TSan coverage of the tree pool needs its own build.
      Check whether that exists or is only ever done by hand.
- [ ] **Statistical testing for `cch`.**  No battery has ever been run against the composite,
      and SPEC.md now says so rather than claiming "good statistical behavior".  Both
      constituents are measured separately (the compression's per-input diffusion and the
      permutation's avalanche matrix), and the lanes are pairwise distinct at every legal
      `mix_rate`, so lane collapse cannot motivate one.  Is a SMHasher-style or avalanche
      smoke test still worth having?
- [ ] **Differential/structural smoke tests.**  The regression artifact largely exists.
      `research/permute-structural-probes.cpp` exits nonzero on any violation of its
      fixed-point, round-constant, and slide screens, so it can gate a change that silently
      weakens `P`.  It is not wired in, though, since `make test` runs neither it nor the
      exact subspace search (only the latter's `--self-test`).

  The probe does not wire in cheaply.  Research's Makefile puts google-benchmark in `LDLIBS`
  for every binary but the `*-verify` ones, so the probe binary drags that dependency into
  the root `make test` unless it gets its own rule.  The subspace search would wire in
  cheaply, since `permute-invariant-subspaces.py` needs only the standard library and runs
  in about 30 s.  Weigh wiring it in against writing a new avalanche test.
- [ ] **Boundary KATs.**  Confirm that KAT.txt exercises empty input, single-byte, exactly
      one chunk, chunk+1, the 255/256 leaf boundary, max `squeeze`, `CHUNK_SIZE` extremes,
      and `mix_rate` 0, 1, and 2048.  Add any missing.
- [ ] **Cross-oracle CI.**  Is `research/spec-conformance.py` run by `make test` or only
      manually (a few seconds)?  If manual, it can silently rot, so recommend wiring it in.
- [ ] **Negative tests.**  Are constraint violations (odd/oob `capacity_blocks`, oob
      `num_rounds`, `squeeze` past rate, oversized key) asserted to fail?

---

## 7. Documentation gaps & undocumented "gotchas"

- [ ] **Four-way consistency audit.**  Line by line, does every construction in `SPEC.md`
      match the code and the Python model?  Flag any prose that says X where code does Y.
- [ ] **Cross-document figure audit** (Section 1e).  Any measured or solved figure that
      appears in more than one document must agree in all of them, status label included.
      Fixing one copy is not fixing the figure.  Grep every document for the value before
      calling it corrected, and sweep the prose around it, which states the conclusion the
      figure was supporting.
      - For the **cryptanalytic** figures (trail bounds, ceilings and brackets, and the `R*`
        policy and its margin term), the target list is
        [research/RE-DERIVATION-RUNBOOK.md](research/RE-DERIVATION-RUNBOOK.md) § 8, which is
        maintained alongside the runs that produce them.  Audit against that list rather than
        against a copy here.
      - The **throughput** figures (in `hash-programs/README.md`, which owns them, and in
        `README.md`, `CLAUDE.md`, and `research/README.md`) are this bullet's own.  The
        runbook's § 0 puts performance findings out of its scope, so no list but this one
        covers them.
- [ ] **Gotchas to hunt for, and to demand documentation of.**
  - **Little-endian everywhere** (the deliberate SP 800-185 deviation) is documented in
    SPEC.md.  Confirm that the README and examples don't imply interop with big-endian
    SP 800-185 tools.
  - **Tree hash ≠ plain node hash** for the same input, which is documented.  Check that the
    examples don't accidentally imply otherwise.
  - **`cch` is non-cryptographic.**  Is this equally prominent in the `cch` `--help` output
    and README, or only in SPEC.md?  A user reading only the CLI help could misuse it.
  - **`num_threads` never affects the digest, but `--chunk-size` does.**  Is this clear in
    `--help` (one is safe to change, and one changes the output)?
  - **`-DDEBUG`-only assertions** leave preconditions silently unchecked in release builds.
  - **VAES/AVX2-gated fast paths** give an identical digest, but is the guard documented so
    that a non-VAES build isn't mistaken for a different algorithm?
  - **Published digests are frozen.**  They are `tests/KAT.txt` and, separately, the tree
    digest `1204a8d4385f3a3f5b7d079a1e6fb95df84bdc62dd3d6cbf862b28d6081729a4` pinned in
    `tests/tests.cpp` and quoted in `CLAUDE.md` as "must never change" (a digest, not a
    commit hash).  Is the contract that a digest change is a breaking change stated where a
    contributor will see it?
  - **`httplib.h`** is committed in-tree (an external dependency the maintainer updates
    manually from upstream), and the Makefile download is a fallback.  Confirm that the
    README states this so a reader doesn't assume the build always fetches from the network.
- [ ] **README accuracy** (repo checklist).  Check that performance numbers, default
      parameters, and command examples match current code, and that nothing refers to
      gitignored `results/*` files (per the maintainer's standing rule).
- [ ] **Security posture placement.**  "Do not use where security matters" is in SPEC.md, but
      is it also in the README and the tool `--help`?  A distributed binary should carry its
      own warning.

---

## 8. Things the maintainer didn't list but the review should include

1. **Define the threat model per surface first** (Section 1), because without it "how would
   an attacker attack this?" can't produce ranked findings.
2. **Weaponize the two existing oracles** (Python conformance and KAT) into an automated
   three-way differential rather than reviewing correctness by hand.  The three are the
   *executable* corners of Section 0's four-way check, `SPEC.md` being the one that can only
   be read.
3. **The local PRNG service deserves its own mini-review** of predictability, forward
   secrecy / backtracking resistance, and entropy-failure behavior, separate from the
   crypto.  Scope it to the service's **local-pool** intent (no remote-exposure threat
   model, see Section 1c).
4. **Side-channel / secret-handling review** for the keyed MAC (constant-time compare, key
   zeroization, secret-dependent branches).  AES-NI is oblivious, but the surrounding code
   may not be.
5. **Build integrity and reproducibility.**  `httplib.h` is committed (pinned in-tree, not
   an unpinned fetch), so the focus here is digest **reproducibility** across GCC versions
   and `-O`/LTO settings, since a hash whose output depends on the compiler is a defect.
   The other question is whether the Makefile fallback could silently pull a newer upstream
   `httplib.h` over the committed one.
6. **Sanitizer + fuzzing infrastructure** as concrete deliverables, not just "add tests."
7. **Determinism guarantees.**  Prove that the digest is a pure function of (input, geometry,
   params) by construction *and* by differential test across threads, IO modes, and split
   granularity.
8. **A "claims ledger," but audit the one that exists before building another.**
   `research/VERIFYING-CLAIMS.md` is already a ledger for the *security* claims, and it carries
   a ground rule that no security-relevant claim may appear in the repository's
   documentation without a row there, or an explicit *conjecture* / *evidence pending*
   label.  The adversarial job is to test that rule, not restate it.  Find a security claim in
   `SPEC.md`, `README.md`, or `CHALLENGES.md` with no row, or a row whose commands no longer
   reproduce what it promises.

   The ledger that does **not** exist covers everything else: the implementation,
   performance, API, and CLI claims in `README.md`, `CLAUDE.md`, the subdirectory READMEs,
   and the `--help` output.  Build that one, marking each claim verified / refuted /
   untestable.

---

## 9. Method & deliverables

**Execution order (roughly).**
1. Build clean, build an ASan/UBSan variant, and run `make test`, KAT, equivalence-tests,
   `test-correctness.bash`, and `spec-conformance.py` to establish a green baseline, noting
   what's *not* wired into CI.  **A TSan run is not part of this step.**  ASan and TSan
   cannot share a build, so TSan coverage of the tree pool needs its own, and writing it is
   a *deliverable* of this review (Section 6), not a prerequisite for starting it.
2. **Claims ledger** (Section 8.8).  Audit `research/VERIFYING-CLAIMS.md` against its own
   ground rule, then build the missing ledger for the non-security claims.
3. Consistency audits (Sections 7.1 and 1e), which give the cheapest high-signal findings.
4. Encoding/padding/tree-decodability attacks with the Python model as differential oracle.
5. A memory-safety and concurrency pass under sanitizers, and parser fuzzing.
6. Crypto structural probes (symmetry/slide/fixed-point/avalanche), kept bounded since the
   spec already concedes no proof.
7. PRNG-service mini-pentest.
8. Performance reproduction against `research/` benchmarks.

**Deliverables.**
- This plan (living document).
- **Findings report**, grouped by severity (Section 0 taxonomy), each with surface/adversary,
  violated claim (file:line or spec §), concrete reproduction, and fix sketch.
- **Claims ledger** table (verified / refuted / untestable) for the non-security claims,
  plus any gap found in `research/VERIFYING-CLAIMS.md`'s coverage of the security ones.
- Any new **fuzz harnesses, sanitizer build targets, and regression tests** produced along
  the way.
- A short **"undocumented gotchas"** list for the README/`--help`.

**Ground rules (from CLAUDE.md).**
- Verify every technical claim by compiling or running it, and never assert from memory.
- Re-read source before analyzing it.
- Make no branches, commits, or pushes without explicit approval.
- Keep any added comments concise and accurate.

## 10. Closed by decision and not to be re-proposed

These are review findings the maintainer considered and declined, recorded here so they
are not raised again.  Each entry is a decision about the current code, not a defect left
open.  Re-raise one only with new evidence, such as a measured failure or a change to the
code it names.  [CRYPTO-SECURITY-CLAIMS-PLAN.md](CRYPTO-SECURITY-CLAIMS-PLAN.md) § 10 is
the same kind of register for the cryptanalysis.

| closed | when | where | what was decided |
|---|---|---|---|
| `cert-dcl03-c` warnings | 2026-10-12 | `.clang-tidy` (`cert-*`) | They fire on runtime `assert`s and are false positives.  Neither suppress them nor "fix" the asserts. |
| Dropping `-Wno-unused-function` | 2026-10-17 | `config.mk` | It stays.  Free functions in `.cpp` files stay `static`, and C++ headers use `inline`. |
| The negated assert in `as_byte_span` | 2026-10-17 | `include/as_byte_span.hpp` | It keeps its form and its `NOLINTNEXTLINE`, rather than the De Morgan form. |
| Unused `using namespace std::literals;` | 2026-08-14 | every `main` | It is a default kept in every `main`, used or not. |
| `[[maybe_unused]]` on used `argc`/`argv` | 2026-08-01 | every `main` | Every `main` has the same signature, whether or not it reads its arguments. |
| Callerless `simd_load16` and signed `byte_width` | 2026-07-09, 2026-09-03 | `include/simd_load.hpp`, `include/byte_width.hpp` | Both are reserved for planned use, not dead code. |
| The saturating-add branches in `castella-svc` | 2026-08-16 | `http-prng-service/castella-svc.cpp` | They stay, though neither compiles at `-std=c++23`.  The fallback cannot overflow, because the entropy thread resets the counter at 65535. |
| `default: break;` in `NUM_ROUNDS_MIN` | 2026-08-15 | `include/castella-permute.hpp` | No `std::unreachable()`.  The function is `consteval`, so a `requires` clause and switch that drift apart already fail to compile, as was tested. |
| `zeroize_` wiping `capacity()` | 2026-08-15 | `include/castella-hash-tree.hpp` | Wiping `capacity()` rather than `size()` is the point.  Wiping only `size()` would leave a longer previous chunk's plaintext in a recycled slot. |
| A string literal absorbing its NUL | 2026-09-15 | `include/castella-duplex.hpp` | It is documented on the overloads.  A deleted char-array overload would also reject `char buf[16]`, so none is added. |
| Throwing on a negative argument to the encode family | 2026-09-03 | `include/encode.hpp` | A negative value is a caller bug.  `\pre x ≥ 0` is checked by a DEBUG assert only, with no throw and no second assert on the public `add_*_encoded`. |
| Narrowing `in_range` and `narrow_cast` | 2026-09-11 | `include/in_range.hpp`, `include/narrow_cast.hpp` | They keep `std::integral`.  Their `std::cmp_*` calls already reject `bool` and plain `char` with a libstdc++ `static_assert`. |
| `std::string_view` for message labels | 2026-09-15 | `include/parse_int.hpp`, `research/simd_compress-num_states-benchmark.cpp` | Message-label parameters such as `option_name` and `unit` stay `const char*`. |
| The author printed twice by `--version` | 2026-10-12 | `hash-programs/castella.cpp`, `hash-programs/cch.cpp` | Both lines (Copyright and Written by) feed help2man's AUTHOR section. |
| Escaping control characters in file names | 2026-12-06 | `hash-programs/castella.cpp`, `hash-programs/cch.cpp`, `hash-programs/check_utils.hpp` | A name holding a control character is refused, not escaped into its digest line.  Escaping would put a byte-synthesizing decoder in the `--check` parser, which reads attacker-controlled input.  The shell-quote decoder already there (`consume_shell_quoted`) only removes quoting, so every byte of a decoded field appears on the line, and the control-character filter on the raw line covers it.  An escape such as `\u{0}` would produce a byte that filter never saw.  The `$'...'` form appears only in diagnostics. |
| Raw C1 bytes reaching the terminal | 2026-12-06 | `hash-programs/check_utils.hpp` | The control-character rule covers bytes 0x00 to 0x1F and 0x7F only.  A raw byte from 0x80 to 0x9F can still reach the terminal, since UTF-8 continuation bytes use that range and a byte rule cannot ban it without refusing valid UTF-8.  C1 controls encoded as UTF-8 stay legal too. |
| A `--strict` option, or a lenient opt-out | 2026-12-06 | `hash-programs/check_utils.hpp` | `--check` fails on any improperly formatted line, as `cksum --strict` does, with no option either way.  A clearsigned checkfile goes through `gpg --decrypt` first, as `hash-programs/README.md` describes. |
| The DEBUG preamble in the benchmarks | 2026-08-14 | `research/*-benchmark.cpp` | A benchmark never defines `DEBUG` or undefines `NDEBUG`, since it must measure the release build. |
| A TSan build variant | 2026-08-15 | `make test-san` | `test-san` stays ASan+UBSan.  TSan is clean on the pool, so run it ad hoc unless a race is found or the pool is reworked. |
| `set -o pipefail` in `process-benchmark-result.sh` | 2026-08-15 | `research/process-benchmark-result.sh` | The script runs under `/usr/bin/sh`, and dash rejects the option. |
| Raising `BENCHMARK_REPS` | 2026-08-12 | `research/run-benchmarks.bash` | It stays at 5, one count for every benchmark, read as a median.  Report a noisy row as inside the noise. |
| A KAT vector for `permute_inv` | 2026-08-09 | `tests/KAT.txt` | P⁻¹ is determined by P and cannot change a digest. |
| Sharing code with, or speeding up, `spec-conformance.py` | 2026-07-31, 2026-08-02 | `research/spec-conformance.py` | No code shared with the C++, no vectorizing, and no pypy or python-cryptography.  Its independence from the C++ is the point. |
| A lower round count for tree leaves | 2026-10-12 | both tree hashes | Leaves run the final node's round count.  For castella a leaf collision is a tree collision, and for cch the gain is at most about 2.7%. |
