This file holds the program inventory, the models, and the full result tables.  [VERIFYING-CLAIMS.md](VERIFYING-CLAIMS.md) maps each security claim in [SPEC.md](../SPEC.md#security-claims-and-non-claims) to the evidence and commands that back it, and [RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) is the standing procedure for re-deriving every figure they quote, with budgets and expected output.

## Research programs

| name | purpose |
| ---- | ------- |
| castella-print-info.cpp | Print the Castella compile-time parameters and the object sizes of the duplex, cch, and tree-mode classes |
| simd\_transpose-verify.cpp | Verify that every 128-bit `simd_transpose` overload matches a naive transpose (nonzero exit on any failure) |
| aes\_enc\_0-aes\_num\_rounds.cpp | Find the minimum `aes_num_rounds` for `aes_enc_0` to achieve full bit diffusion |
| aes\_enc-aes\_num\_rounds.cpp | Find the minimum `aes_num_rounds` for `aes_enc` to achieve full bit diffusion |
| permute\_inv-verify.cpp | Verify that `Castella::permute_inv` is the inverse of `Castella::permute` |
| permute\_x2-verify.cpp | Verify that the lane-paired `Castella::permute_x2` matches two separate `Castella::permute` calls |
| duplex\_x2-verify.cpp | Verify that the lockstep `Castella::DuplexX2` squeezes the same bytes as two separate `Castella::Duplex` objects |
| cch\_x2-verify.cpp | Verify that the interleaved `compress_castella_hash_x2` produces the same digests as two separate `compress_castella_hash` objects |
| permute-num\_rounds.cpp | Find the minimum `num_rounds` for `Castella::permute` to achieve full bit diffusion |
| permute-num\_rounds-avalanche\_matrix.cpp | Print statistics of the avalanche matrix of `Castella::permute` |
| permute-structural-probes.cpp | Structural probes of `Castella::permute`: structured-subspace escape, fixed-point screen, round-constant properties, slide-resistance screen (nonzero exit on any violation) |
| permute-zero\_sum-probes.cpp | Zero-sum (cube) probes of `Castella::permute`, counting output bits whose cube sums vanish across many base states (nonzero exit on any surviving bit at 3+ rounds) |
| permute-zero\_sum-analog-verify.cpp | Exhaustively checks the inside-out zero-sum constructions (row, column, row ∪ column, and every block's AES diagonal) on a 4-bit-cell analog of `Castella::permute` that keeps ShiftRows, each against controls one round longer at either end, under two seeds.  It also counts the 6-round one-fixed-cell construction's 2^60 middle states exactly, against a control with a 4th AES round per phase.  It enumerates both halves of that construction's 2^896 form as well.  It also sums the cube of every rate block over the rate outputs only, by exact counting at 2 and 3 rounds, with one capacity block and with two.  Last, it computes the space of block functions a 7th round would need for every phase, with no AES rounds and a random permutation as controls (nonzero exit on any case that disagrees with its expectation) |
| permute-sponge\_reach-analog-verify.cpp | Sums the largest cube a sponge caller can run, which frees every rate block, over the rate outputs only, by enumeration on a 3-bit-cell and a 4-bit-cell analog of `Castella::permute`.  It draws 48 capacity values per case and seed, keeps the rate cells of each output sum, and reports the rank of those sums over GF(2).  Rank 0 is a zero-sum, and full rank means that no linear combination of rate output bits is balanced.  The 3-bit cells make the cube with one capacity block small enough to enumerate (2^36), which the 4-bit cells do not (2^48).  `-o` saves each cube's sum to a file as it finishes and resumes from that file (nonzero exit on any case that disagrees with its expectation) |
| aes\_enc-uniformity-verify.cpp | Verify on real AES rounds, by enumerating all 2^32 blocks of each set, that three forward rounds from a free AES diagonal and three inverse rounds from a free AES column leave every byte uniform, the two facts the 6-round zero-sum's 2^896 form rests on.  Each is checked against a round more and against the other pattern, under two seeds (nonzero exit on any case that disagrees with its expectation) |
| duplex-prng-stream.cpp | Emit an endless duplex PRNG byte stream to stdout, for piping into statistical batteries (e.g., PractRand's `RNG_test`) |
| simd\_compress\_aes\_enc-num\_rounds.cpp | Find the bit diffusion rate of `simd_compress_aes_enc_r{2,3,4}` when each param varies |
| permute\_model.py | The shared model of `P`'s layers (AES S-box, DDT, ShiftRows, MixColumns, one aesenc round, and the simd\_transpose map), imported by every program below that models the permutation except `permute-multiplicity-verify.py`, which builds its reduced-width permutation from `spec-conformance.py`'s layers.  Pure standard library, and it self-tests on import, so every importer gets validated layers.  `spec-conformance.py` does **not** import it, because it is the independent implementation that `trail-model-crossvalidate.py` checks this model against |
| permute-min-active-sboxes.py | MILP model (truncated differentials) counting the minimum differentially active AES S-boxes in `Castella::permute`, which gives the estimate 2^(-6·A) for the probability of a differential characteristic.  `--dump-pattern` writes the solved activity pattern out for the trail search |
| permute-trail-search.py | Bit-level SAT/SMT search (z3) for actual differential characteristics realizing the MILP-minimal activity patterns.  Reports the best-trail weight (an upper bound complementing the MILP lower bound) and, with `--cluster`, enumerates the characteristics sharing one differential.  `--pattern-file` takes the pattern from the MILP instead of searching for it, which is the only route at _N_ = 16 above _r_ = 4 |
| permute-trail-ceilings.bash | Re-runs the weight-shell probe behind each recorded trail ceiling at _r_ = 3 to 8, holding the per-round-count recipe (pattern source, z3 seed, shell offset _K_) that is not derivable from anything else here.  `-d` descends the shell of the best trail in hand, `-e` (the default) enumerates the cap the descent reached, and `-n` prints the commands instead of running them |
| trail-model-crossvalidate.py | Checks `permute\_model.py`'s model of `P` against `spec-conformance.py`'s KAT-verified implementation, by propagating the difference of random state pairs through both and comparing byte for byte at every round count |
| permute-invariant-subspaces.py | Exact invariant-subspace search over `Castella::permute`, exhaustive over every byte-aligned subspace that each layer maps onto a coset of itself, at every coset (via an exhaustive census of the affine subspaces the AES S-box preserves, MixColumns compatibility, and byte-support closure), plus a layer-by-layer decision and a forced-closure proof for the transpose's symmetry classes, and the round-constant criterion of Beierle, Canteaut, Leander, and Rotella at every round count, with its second stage at 8 and 9 rounds (nonzero exit on any violation) |
| permute-division-property.py | Bit-based division property of `Castella::permute`, which decides whether a *chosen* cube leaves each output bit balanced, so it reaches the structured (byte-aligned) cubes the random zero-sum probes cannot draw.  Runs `P` forward or `P⁻¹` backward.  Validated by reproducing AES's Square distinguisher in both directions, at each direction's own boundary (3 forward, 2 inverse).  `--inside-out` adds the two directions' round counts over one shared cube, and `--sponge C` limits the cube and the targets to what a duplex caller at capacity `C` controls and sees |
| permute-multiplicity-verify.py | Verifies the even-multiplicity argument behind the integral results, two ways that fail independently: decides each of its premises exactly on the real 16×16 state (against `spec-conformance.py`), and brute-forces the actual XOR-sums over a full-block cube at reduced width _N_ = 2 and _N_ = 3, where 2^(8N) states are enumerable.  Includes the controls that separate multiplicity from bijectivity and one that must break the zero-sum.  Standard library only, with a nonzero exit on any failure |
| permute-truncated-differential-verify.py | Measures a truncated differential that a sponge caller reaches at 4 rounds: two inputs chosen in one block agree at one byte position of all 16 blocks about 2^15.6 times as often as chance.  Samples the argument's two rates and the zero bytes they produce on the real 16×16 state (against `spec-conformance.py`), and counts the whole event at reduced width _N_ = 2 and _N_ = 3, with every block seen and with the rate blocks seen, beside controls one round later, with random inputs, and with random phases.  Requires numpy |
| permute-sponge-reach-geometry-verify.py | Sums the largest cube a sponge caller can run, which frees every rate block, over 3 rounds on an analog that keeps the real geometry of `Castella::permute` (16 blocks of 4×4 cells) and shrinks the cell to 4, 5, or 6 bits.  That gives it the shapes of `C` = 4, 6, and 8, which the 4-block analogs cannot tell apart.  The cube is far too large to enumerate, so the sum is computed exactly by counting parities with a Walsh-Hadamard transform, and each cell width first checks that counting against plain enumeration.  Each case is one capacity value per seed, which gives no rank.  A checkpoint file holds every sum and a rerun skips the cases already there.  Requires numpy, with a nonzero exit on any case that disagrees with its expectation |
| permute-degree-bound.py | Bounds the algebraic degree of `Castella::permute` round by round (Boura–Canteaut–De Cannière), from the AES S-box's measured coordinate-product degrees, and reports the reach of a degree-based zero-sum / integral distinguisher (validated against AES's 3-round Square distinguisher) |
| spec-conformance.py | Independent pure-Python implementation written from [SPEC.md](../SPEC.md) alone, which verifies every digest in `tests/KAT.txt` (demonstrating that the specification is complete and unambiguous) |

## Benchmark programs

The following programs use [Google benchmark](https://github.com/google/benchmark).

| name | purpose |
| ---- | ------- |
| aes\_enc\_0-aes\_num\_rounds-benchmark.cpp | Benchmark `aes_enc_0` across different AES round counts |
| aes\_enc\_arr-benchmark.cpp | Benchmark the `aes_enc_arr` functions of `aes_enc.hpp` in isolation (no transpose), with per-block round constants |
| aes\_enc\_arr\_cast-benchmark.cpp | Compare throughput of 128-bit vs. VAES 256-bit AES array encryption |
| copy\_bytes\_into-benchmark.cpp | Benchmark alternative implementations of the buffer copy of `Duplex::squeeze_into_` |
| duplex-throughput-benchmark.cpp | Measure the absorb and squeeze throughput (bytes/s) of `Castella::Duplex` through its public API, across capacity and round counts |
| left\_encode-right\_encode-benchmark.cpp | Benchmark alternative implementations of `left_encode` and `right_encode` |
| nested-for-loop-order-aes\_enc\_0-benchmark.cpp | Benchmark loop ordering for the AES array permutation (elements-first vs. rounds-first) |
| permute\_folded-benchmark.cpp | Benchmark the folded (register-resident) `Castella::permute` against the pre-folding generic path, at _N_ = 16 |
| permute-num\_rounds-benchmark.cpp | Benchmark `Castella::permute` across different round counts and state sizes |
| permute\_x2-benchmark.cpp | Benchmark the lane-paired `Castella::permute_x2` against two sequential `Castella::permute` calls |
| simd\_compress\_aes\_enc-num\_rounds-benchmark.cpp | Benchmark `simd_compress_aes_enc_r{2,3,4}` |
| simd\_compress-num\_states-benchmark.cpp | Probe whether advancing 2, 3, or 4 `compress_castella_hash` states interleaved on one thread beats hashing them sequentially (the "cch leaf pairing" design question, and whether a wider group would pay) |
| squeeze\_bytes-benchmark.cpp | Benchmark alternative implementations of `squeeze_bytes` |

## Shared headers

These headers serve only the programs above, which is why they live here rather than in `include/`.

| name | purpose |
| ---- | ------- |
| get\_num\_threads.hpp | Read each benchmark's thread count from the `NUM_THREADS` environment variable (default 1, and 0 means one per hardware thread) |
| pack\_states.hpp | Pack two states into a lane-paired state, the layout of `Castella::permute_x2` |
| unpack\_states.hpp | Unpack a lane-paired state into its two states (the inverse of `pack_states`) |
| running\_stats.hpp | Running mean and sample variance, for the diffusion and probe programs |
| simd\_bitmask.hpp | Convert between 128-bit SIMD values and `std::bitset<128>`, and the single-bit masks for every bit position |
| simd\_equal.hpp | Test whether two SIMD values are equal |
| simd\_popcount.hpp | Count the 1-bits of SIMD values |

## Usage

Run these commands:

* `make`
* `sh run-research.sh`
* `bash run-benchmarks.bash`

The MILP model requires Python 3 and the [PuLP](https://pypi.org/project/PuLP/) package, which bundles the CBC solver.  Install [highspy](https://pypi.org/project/highspy/) too, and the script uses HiGHS instead, which matters a great deal here (see [Dependencies](#dependencies)):

* `python3 permute-min-active-sboxes.py --help`

The trail search requires Python 3 and the [z3](https://github.com/Z3Prover/z3) SMT solver (Arch: `python-z3-solver`):

* `python3 permute-trail-search.py --help`
* `python3 permute-trail-search.py --self-test`

`run-research.sh` drives only the compiled binaries, so it runs neither of those two, which are slow and depend on a solver not installed by default.  The degree bound needs only the standard library and runs instantly:

* `python3 permute-degree-bound.py --help`
* `python3 permute-degree-bound.py --self-test`

Raw benchmark results are saved in a folder named `results`, and `run-benchmarks.bash` summarizes each one with `process-benchmark-result.sh`, which extracts the median rows and sorts them by time.

`run-benchmarks.bash` pins each benchmark to core 0 and defaults to 5 repetitions, which `BENCHMARK_REPS=…` overrides.  Each findings section below states the count its own run used, so read the ratios within a section, not across them.  The exception is the 2026-07-10 non-VAES section, which records no repetition count.

Every benchmark that reports a byte rate reports it **per thread**.  google-benchmark sums a counter across threads and divides by the wall time of the parallel region, so a plain `SetBytesProcessed` reports the aggregate rate, which scales with the thread count.  The throughput counters therefore carry the `kAvgThreads` flag, which divides by the thread count.  `run-benchmarks.bash` sets `NUM_THREADS=1`, so every table below is a single-thread figure either way.

## Benchmark coverage on ARM

Every performance claim in this repository was measured on x86-64 with VAES, and none has been validated on ARM.  The benchmarks divide as follows:

* **ARM-capable.**  These build on aarch64 with the Crypto extensions and measure real code paths there: `duplex-throughput-benchmark`, `permute-num_rounds-benchmark`, `aes_enc_0-aes_num_rounds-benchmark`, `copy_bytes_into-benchmark`, `left_encode-right_encode-benchmark`, `squeeze_bytes-benchmark`, and `simd_compress-num_states-benchmark` (its guard explicitly includes `__aarch64__ && __ARM_FEATURE_AES`).  `nested-for-loop-order-aes_enc_0-benchmark` and `simd_compress_aes_enc-num_rounds-benchmark` also build there, without their VAES rows.
* **x86-64-with-VAES only.**  These measure code paths that exist only there, and elsewhere compile to a stub that prints `skipped`: `permute_folded-benchmark`, `permute_x2-benchmark`, `aes_enc_arr-benchmark`, and `aes_enc_arr_cast-benchmark`.

The one open ARM question is the cch leaf pairing.  The tree's pairing opt-in is guarded by `__VAES__ && __AVX2__`, so ARM hashes leaves one at a time.  The untested expectation is that ARM matches the non-VAES x86 finding below.  128-bit AES codegen already runs 16 independent chains per state, so a second interleaved state should be a wash to a loss outside the DRAM regime.

To check on ARM hardware, run `simd_compress-num_states-benchmark` and compare the pair rows' interleaved and sequential per-byte throughput.  If interleaving convincingly wins in the cache-resident regimes there, the pairing guard should be widened.

## Findings: Duplex throughput through the public API

These findings are from 2026-09-15.

`duplex-throughput-benchmark.cpp` measures `Castella::Duplex` end to end.  Absorb is repeated `add` of a cache-resident 64 KiB buffer, and squeeze is repeated `squeeze_to` of a rate-size buffer (the PRNG usage).  The values are medians of 5 repetitions, pinned to core 0 (`bash run-benchmarks.bash`) and built with `-march=x86-64-v3 -maes -mvaes`, in GiB/s as **absorb / squeeze**:

| _C_ (rate bytes) | rounds=3 | rounds=6 | rounds=8 | rounds=16 |
|------------------|---------:|---------:|---------:|----------:|
| 2 (224) | 6.45 / 4.79 | 3.58 / 3.07 | 2.79 / 2.48 | 1.47 / 1.36 |
| 4 (192) | 5.69 / 4.19 | 3.20 / 2.69 | 2.47 / 2.15 | 1.25 / 1.17 |
| 8 (128) | 3.93 / 2.75 | 2.17 / 1.78 | 1.64 / 1.42 | 0.83 / 0.77 |

The results read as follows:

* The numbers cross-check against the permutation benchmarks from the same run, where the absorb ceiling is rate bytes ÷ permutation time.  At _C_ = 4, rounds = 6, the ceiling is 192 B ÷ 52.7 ns = 3.39 GiB/s and the measured absorb is 3.20 (94%), and at rounds = 3 the same comparison gives ~87%.  Earlier runs at different absolute speeds gave the same percentages.  The buffering overhead (copy + XOR into the outer state) is a fixed per-byte cost that matters more the faster the permutation.
* At fixed rounds, throughput tracks the rate, so the _C_ = 2 : _C_ = 8 absorb ratio grows from 1.64 (rounds = 3) to 1.77 (rounds = 16), arriving at the rate ratio 224:128 = 1.75 as the permutation dominates.
* The "~3.2 GiB/s per core" absorb figure quoted in the top-level README comes from this run's 3.20 GiB/s at _C_ = 4, rounds = 6 (the castella hash program's defaults).  Absolute figures wander between sessions on this machine (the three 2026 runs of this benchmark put it at 3.25, 3.18, and 3.20), so the figure is quoted rounded and the ratios are the stable part.
* Squeeze is 70–94% of absorb at the same parameters, converging as rounds grow.  Every `squeeze_to` pads and absorbs the near-empty input buffer, permutes, and copies the rate bytes out.

## Findings: full-suite rerun on the committed flags

These findings are from 2026-09-15.

A full `bash run-benchmarks.bash` (pinned, default 5 repetitions, on the committed config.mk flags `-march=x86-64-v3 -maes -mvaes`) reproduced every recorded ratio.  The Duplex-throughput, AES-stage, folded-permute, and cch-pair sections all record this run, so their numbers are one dated measurement rather than four:

* Folded permute, _N_ = 16: 1.64× (rounds = 3) to 1.71× (rounds = 8) over the generic path, the documented ~1.7×.
* `permute_x2`: 1.70–1.76× over two sequential register-resident permutes for rounds ≥ 6, bracketing the documented ~1.7×, and 1.41× at rounds = 3, where the pack/unpack boundary cost weighs most.  Both arms now step evenly with the round count, so the spread above rounds = 3 is narrower than the 1.54–1.75× of an earlier run, whose width came from its sequential arm alone.
* AES stage in isolation: vaes\_cast 89.4 GiB/s vs. generic 48.9 = 1.83×, the ratio the dedicated section records.
* The interleaved cch pair and the wider-group question: see the dedicated section below.

## Findings: the AES stage in isolation

These findings are from 2026-09-15.

`aes_enc_arr-benchmark.cpp` measures the `aes_enc_arr` functions of `aes_enc.hpp` by themselves.  The permute benchmarks only exercise them fused with the transpose, and `aes_enc_arr_cast-benchmark.cpp` measures older single-round, shared-key prototypes.  All variants run the real workload shape: `AES_NUM_ROUNDS` = 3, per-block round constants from `Castella::round_constants`, and each iteration transforming the previous result in place (latency-chained).  The values are medians of 5 repetitions with `-march=x86-64-v3 -maes -mvaes`, to be compared only within this table.  `x2_broadcast` processes two 256-byte states per call, hence the per-byte column:

| variant | header function | ns/call | per byte |
|---------|-----------------|--------:|---------:|
| generic\<16\> | `aes_enc_arr_generic`, the non-VAES fallback | 4.89 | 48.9 GiB/s |
| vaes\_cast\<16\> | `aes_enc_arr_paircast`, what `aes_enc_arr` selects in real use | 2.68 | 89.4 GiB/s |
| x2\_broadcast\<16\> | `aes_enc_arr_x2`, key broadcast to both lanes (`permute_x2`) | 6.95 (2 states) | 68.8 GiB/s |
| folded\<8x2\> | `aes_enc_arr_folded`, 256-bit keys, folded state (register-resident `permute`) | 2.73 | 87.6 GiB/s |

The results read as follows:

* The VAES pair-cast is **1.83×** the generic path on the AES stage alone, larger than the ~1.7× whole-permute gap, which the transpose dilutes.
* folded ≈ vaes\_cast confirms that both run the same eight 256-bit AES dependency chains.  The folded `permute`'s win over the generic path comes from keeping the state in registers *across the transpose*, not from the AES stage.
* x2\_broadcast is slower per byte than vaes\_cast (3.48 ns per state vs. 2.68) because each key needs a `vbroadcasti128` load-and-duplicate where the pair-cast and folded variants load their key tables directly.

The inverse overloads are not measured.  `permute_inv` is the only caller of `aes_enc_inv_arr`, nothing in the hash programs calls `permute_inv`, and `permute_inv-verify.cpp` (unguarded, so it runs on every target) already round-trips it for every state size and round count.  Its AES stage, `aes_enc_inv_arr`, takes the VAES pair-cast path, although `permute_inv` itself stays unfolded.

## Findings: the folded permute wins at _N_ = 16

These findings are from 2026-09-15.

`permute_folded-benchmark.cpp` compares the folded (register-resident) `Castella::permute` against the generic path it replaced (`Castella::permute_generic`).  The values are medians of 5 repetitions, pinned to core 0 (`bash run-benchmarks.bash`) and built with `-march=x86-64-v3 -maes -mvaes`.  Ratios are generic ÷ folded, to be compared only within this table.

| rounds | generic | folded | ratio |
|-------:|--------:|-------:|------:|
| 3 | 44.0 ns | 26.8 ns | 1.64× |
| 6 | 88.2 ns | 52.4 ns | 1.68× |
| 8 | 119 ns | 69.8 ns | 1.71× |
| 16 | 237 ns | 140 ns | 1.69× |

The speedup **rises from rounds = 3 and then levels off near 1.7×**, because the fold and unfold at the boundaries are a fixed cost amortized over more register-resident rounds.  That is why rounds = 3 gives 1.64× and everything above it 1.68–1.71×.  The win itself comes from the generic path round-tripping the state through memory every round and paying a store-to-load-forwarding stall, where a 256-bit AES load spans two 128-bit transpose stores.

Folding is a clear ~1.7× win at the 16-block state, the only size used outside `research/`.  `permute_folded` is instantiated for every supported _N_, and the smaller sizes gained even more when that generalization was measured, but _N_ < 16 is research-only and the benchmark no longer registers it.

## Findings: the cch pair pays ~1.1×, group width is free below L2, and footprint is what costs

These findings are from 2026-09-15.

`simd_compress-num_states-benchmark.cpp` hashes _N_ equal-size buffers with _N_ independent `compress_castella_hash` states, in two modes, either sequentially (buffer after buffer, as _N_ single-leaf hashes do) or interleaved chunk by chunk (as a grouped leaf node would).  The values are medians of 5 repetitions over a power-of-two size ladder, pinned to core 0 with random interleaving on (`bash run-benchmarks.bash`), built with `-march=x86-64-v3 -maes -mvaes`.  Speedup is interleaved ÷ sequential, and "vs. pair" compares per-byte interleaved throughput against the _N_ = 2 pair in the same row group.

**At 5 repetitions this benchmark's run-to-run scatter reaches a few percent, so read any "vs. pair" ratio within about 3% of 1.00× as no difference rather than as a result.**

This machine: L1d 32 KiB and L2 4 MiB per core, L3 36 MiB shared.  The size labels below are those levels and are specific to this hardware.

**Fixed per buffer.**  The working set is _N_ × the size, which is the shape the tree has.  A leaf hashes a fixed `CHUNK_SIZE` however many leaves run, so widening the group widens the footprint.  § At 8 MiB the _N_ = 4 working set is 32 MiB against a shared 36 MiB L3, and its sequential arm collapses to 32.9 GiB/s against the pair's 52.8, so read that group as the L3 cliff, not as a width result.

| per-buffer size | _N_ | sequential | interleaved | speedup | vs. pair |
|---|---:|---:|---:|---:|---:|
| 1 KiB (`CHUNK_SIZE_MIN`) | 2 | 69.4 GiB/s | 70.8 GiB/s | 1.02× | — |
|  | 3 | 68.8 GiB/s | 70.2 GiB/s | 1.02× | 0.99× |
|  | 4 | 69.7 GiB/s | 72.1 GiB/s | 1.04× | 1.02× |
| 2 KiB | 2 | 70.6 GiB/s | 72.2 GiB/s | 1.02× | — |
|  | 3 | 68.1 GiB/s | 72.1 GiB/s | 1.06× | 1.00× |
|  | 4 | 68.8 GiB/s | 72.0 GiB/s | 1.05× | 1.00× |
| 4 KiB | 2 | 67.3 GiB/s | 72.9 GiB/s | 1.08× | — |
|  | 3 | 67.2 GiB/s | 73.8 GiB/s | 1.10× | 1.01× |
|  | 4 | 67.9 GiB/s | 72.8 GiB/s | 1.07× | 1.00× |
| 8 KiB | 2 | 66.6 GiB/s | 72.9 GiB/s | 1.09× | — |
|  | 3 | 65.5 GiB/s | 73.1 GiB/s | 1.12× | 1.00× |
|  | 4 | 65.8 GiB/s | 73.5 GiB/s | 1.12× | 1.01× |
| 16 KiB (_N_ = 2 fills L1d) | 2 | 65.3 GiB/s | 73.1 GiB/s | 1.12× | — |
|  | 3 | 63.6 GiB/s | 70.3 GiB/s | 1.10× | 0.96× |
|  | 4 | 63.3 GiB/s | 68.1 GiB/s | 1.08× | 0.93× |
| 32 KiB | 2 | 60.8 GiB/s | 66.9 GiB/s | 1.10× | — |
|  | 3 | 62.2 GiB/s | 67.5 GiB/s | 1.09× | 1.01× |
|  | 4 | 62.0 GiB/s | 68.1 GiB/s | 1.10× | 1.02× |
| **64 KiB (`DEFAULT_CHUNK_SIZE`)** | 2 | 61.9 GiB/s | 67.4 GiB/s | 1.09× | — |
|  | 3 | 62.2 GiB/s | 67.6 GiB/s | 1.09× | 1.00× |
|  | 4 | 62.0 GiB/s | 68.8 GiB/s | 1.11× | 1.02× |
| 128 KiB | 2 | 62.2 GiB/s | 67.9 GiB/s | 1.09× | — |
|  | 3 | 62.0 GiB/s | 68.4 GiB/s | 1.10× | 1.01× |
|  | 4 | 61.5 GiB/s | 68.2 GiB/s | 1.11× | 1.00× |
| 256 KiB | 2 | 62.8 GiB/s | 67.9 GiB/s | 1.08× | — |
|  | 3 | 63.8 GiB/s | 67.9 GiB/s | 1.06× | 1.00× |
|  | 4 | 62.1 GiB/s | 68.5 GiB/s | 1.10× | 1.01× |
| 512 KiB | 2 | 61.9 GiB/s | 66.6 GiB/s | 1.08× | — |
|  | 3 | 61.6 GiB/s | 67.2 GiB/s | 1.09× | 1.01× |
|  | 4 | 62.1 GiB/s | 66.3 GiB/s | 1.07× | 1.00× |
| 1 MiB | 2 | 61.0 GiB/s | 66.1 GiB/s | 1.08× | — |
|  | 3 | 57.0 GiB/s | 63.3 GiB/s | 1.11× | 0.96× |
|  | 4 | 52.7 GiB/s | 62.7 GiB/s | 1.19× | 0.95× |
| 2 MiB | 2 | 51.9 GiB/s | 61.8 GiB/s | 1.19× | — |
|  | 3 | 55.1 GiB/s | 63.0 GiB/s | 1.14× | 1.02× |
|  | 4 | 54.8 GiB/s | 62.5 GiB/s | 1.14× | 1.01× |
| 4 MiB (= L2) | 2 | 52.7 GiB/s | 61.2 GiB/s | 1.16× | — |
|  | 3 | 56.4 GiB/s | 61.7 GiB/s | 1.09× | 1.01× |
|  | 4 | 49.2 GiB/s | 60.7 GiB/s | 1.23× | 0.99× |
| 8 MiB § | 2 | 52.8 GiB/s | 58.6 GiB/s | 1.11× | — |
|  | 3 | 44.2 GiB/s | 52.8 GiB/s | 1.20× | 0.90× |
|  | 4 | 32.9 GiB/s | 46.6 GiB/s | 1.42× | 0.80× |
| 128 MiB | 2 | 22.1 GiB/s | 29.0 GiB/s | 1.31× | — |
|  | 3 | 24.4 GiB/s | 29.4 GiB/s | 1.20× | 1.01× |
|  | 4 | 23.2 GiB/s | 31.4 GiB/s | 1.35× | 1.08× |

**Fixed total.**  The same working set is split _N_ ways, so a cross-_N_ comparison varies only the group width.  Each total is the 2-state working set of the size at the same index above, so the _N_ = 2 rows of the two modes are the same configuration measured twice, which is the control.  The _N_ = 3 groups fall short of an equal footprint, because a buffer is a whole number of 256-byte chunks.  They reach 75% of the target at 2 KiB, 94% at 4 and 8 KiB, and ≥98% from 16 KiB, and are indistinguishable from 1 MiB.  The ratios are per byte, so the shortfall does not inflate throughput, but at 2–8 KiB the _N_ = 3 footprint really is smaller than the pair's.

| total working set | _N_ | sequential | interleaved | speedup | vs. pair |
|---|---:|---:|---:|---:|---:|
| 2 KiB | 2 | 69.9 GiB/s | 71.3 GiB/s | 1.02× | — |
|  | 3 | 71.2 GiB/s | 70.1 GiB/s | 0.98× | 0.98× |
|  | 4 | 71.7 GiB/s | 71.4 GiB/s | 1.00× | 1.00× |
| 4 KiB | 2 | 69.3 GiB/s | 71.8 GiB/s | 1.04× | — |
|  | 3 | 70.7 GiB/s | 69.8 GiB/s | 0.99× | 0.97× |
|  | 4 | 69.7 GiB/s | 71.9 GiB/s | 1.03× | 1.00× |
| 8 KiB | 2 | 67.3 GiB/s | 72.4 GiB/s | 1.08× | — |
|  | 3 | 67.6 GiB/s | 73.2 GiB/s | 1.08× | 1.01× |
|  | 4 | 67.7 GiB/s | 73.6 GiB/s | 1.09× | 1.02× |
| 16 KiB | 2 | 65.3 GiB/s | 71.8 GiB/s | 1.10× | — |
|  | 3 | 66.9 GiB/s | 72.4 GiB/s | 1.08× | 1.01× |
|  | 4 | 69.3 GiB/s | 72.5 GiB/s | 1.05× | 1.01× |
| 32 KiB (= L1d) | 2 | 66.0 GiB/s | 73.0 GiB/s | 1.11× | — |
|  | 3 | 65.0 GiB/s | 73.0 GiB/s | 1.12× | 1.00× |
|  | 4 | 65.3 GiB/s | 72.9 GiB/s | 1.12× | 1.00× |
| 64 KiB | 2 | 62.4 GiB/s | 65.9 GiB/s | 1.06× | — |
|  | 3 | 60.5 GiB/s | 66.8 GiB/s | 1.10× | 1.01× |
|  | 4 | 61.7 GiB/s | 68.0 GiB/s | 1.10× | 1.03× |
| **128 KiB (2 chunks)** | 2 | 61.1 GiB/s | 67.3 GiB/s | 1.10× | — |
|  | 3 | 62.7 GiB/s | 68.4 GiB/s | 1.09× | 1.02× |
|  | 4 | 61.9 GiB/s | 67.1 GiB/s | 1.08× | 1.00× |
| 256 KiB | 2 | 63.8 GiB/s | 68.1 GiB/s | 1.07× | — |
|  | 3 | 60.4 GiB/s | 68.2 GiB/s | 1.13× | 1.00× |
|  | 4 | 62.7 GiB/s | 68.6 GiB/s | 1.09× | 1.01× |
| 512 KiB | 2 | 60.2 GiB/s | 66.9 GiB/s | 1.11× | — |
|  | 3 | 62.8 GiB/s | 68.4 GiB/s | 1.09× | 1.02× |
|  | 4 | 63.2 GiB/s | 67.9 GiB/s | 1.07× | 1.01× |
| 1 MiB | 2 | 62.1 GiB/s | 66.9 GiB/s | 1.08× | — |
|  | 3 | 61.8 GiB/s | 67.2 GiB/s | 1.09× | 1.00× |
|  | 4 | 62.3 GiB/s | 68.3 GiB/s | 1.10× | 1.02× |
| 2 MiB | 2 | 58.4 GiB/s | 66.2 GiB/s | 1.13× | — |
|  | 3 | 61.7 GiB/s | 67.1 GiB/s | 1.09× | 1.01× |
|  | 4 | 61.6 GiB/s | 67.0 GiB/s | 1.09× | 1.01× |
| 4 MiB (= L2) | 2 | 54.7 GiB/s | 61.4 GiB/s | 1.12× | — |
|  | 3 | 56.3 GiB/s | 63.2 GiB/s | 1.12× | 1.03× |
|  | 4 | 54.7 GiB/s | 64.8 GiB/s | 1.19× | 1.05× |
| 8 MiB | 2 | 52.9 GiB/s | 57.9 GiB/s | 1.10× | — |
|  | 3 | 57.7 GiB/s | 64.5 GiB/s | 1.12× | 1.11× |
|  | 4 | 53.7 GiB/s | 62.8 GiB/s | 1.17× | 1.08× |
| 16 MiB | 2 | 51.1 GiB/s | 61.6 GiB/s | 1.20× | — |
|  | 3 | 49.7 GiB/s | 62.6 GiB/s | 1.26× | 1.02× |
|  | 4 | 51.0 GiB/s | 58.8 GiB/s | 1.15× | 0.95× |
| 256 MiB | 2 | 25.3 GiB/s | 28.2 GiB/s | 1.11× | — |
|  | 3 | 24.7 GiB/s | 29.6 GiB/s | 1.20× | 1.05× |
|  | 4 | 24.7 GiB/s | 30.7 GiB/s | 1.24× | 1.09× |

The results read as follows:

* **The pair pays across the cache-resident range, weakest at the smallest buffers.**  One cch state runs 8 independent 3-deep VAES chains per 256-byte chunk, but each chain is serial *across* chunks.  So the per-chunk critical path exceeds the throughput cost, and the AES units sit idle part of the time, which a second interleaved state fills.  That is worth 1.02× at 1 KiB (`CHUNK_SIZE_MIN`) and 2 KiB, where a buffer is only four or eight chunks and loop entry eats much of the overlap.  It rises to 1.08–1.12× from 4 KiB through 1 MiB and 1.31× in DRAM.  (The 2 MiB and 4 MiB rows read 1.19× and 1.16× because the sequential arm degrades around L2, not because the pair improves.)
* **Group width is free below L2, with nothing in this run dissenting.**  The fixed-total control holds the footprint constant and varies only the number of states, which is where register pressure would show.  Across the twenty-two _N_ = 3 and _N_ = 4 rows from a 2 KiB total to 2 MiB, **none deviates from the pair by more than 3%**.  The run this one replaced had four rows as far out as 0.95× and 1.04×, and none of them reproduced, confirming them as 5-repetition scatter rather than boundaries.  The register-pressure account (two states fill the 16 ymm registers, and a third and fourth spill) predicts a loss across the whole range, which the control does not show.
* **What a wider group pays for is footprint, at a cache boundary.**  In the per-buffer mode, where widening the group widens the working set, the loss is at 16 KiB, 0.96× at _N_ = 3 and 0.93× at _N_ = 4, because the pair's 32 KiB working set is exactly L1d and three or four buffers spill.  It is the one loss that has reproduced in every run of this benchmark, on both size ladders, though it is shallower here than the 0.94× and 0.92× the previous run recorded.
* **The 512 KiB anomaly stays retracted.**  An earlier run recorded an unexplained 0.95× and 0.96× there, and this run reads 1.01× and 1.00×, as do its neighbors, so it was scatter.
* **Above L2 the control stops being flat and turns positive.**  Seven of the eight rows from a 4 MiB total up land between 1.02× and 1.11×, where every row below sat within 3% of the pair.  The result is the consistent sign rather than any one row, and the per-buffer DRAM rows agree at 1.01× and 1.08×.  The eighth, _N_ = 4 at a 16 MiB total, reads 0.95×, so the sign is a trend and not a rule.  More concurrent read streams is a memory-level-parallelism effect rather than an AES one, and the tree's prefetcher already collects it on contiguous leaf chunks.

**On the repetition count.**  This section uses the suite default of 5 so that every findings section rests on one dated run.  The cost shows between runs, since four fixed-total rows that sat as far out as 0.95× and 1.04× in the previous run at the same count are all within 3% of the pair here.  The two conclusions that decide anything, the 16 KiB L1d loss and the 512 KiB retraction, have reproduced across runs.  But a single anomalous row in this table is more likely scatter than structure, and the filled-in ladder is what settles which.

The conclusion is to keep the pair (`compress_castella_hash_x2` in `include/cch-x2.hpp`, verified by `cch_x2-verify.cpp`), and keep it at two.  At `DEFAULT_CHUNK_SIZE`, a 3- or 4-wide group is 1.00× and 1.02×, both inside the noise, so a second implementation would buy nothing.  Widening trends positive only for a working set already past L2, which for the tree means leaf chunks far larger than the default, and even there the win is 2–11% and mostly inside the noise of individual rows.  The L1d loss at 16 KiB is likewise nowhere near the default.  Absolute figures wander between sessions on this machine, so compare ratios rather than throughputs.

## Findings: the interleaved cch pair does not pay without VAES

These findings are from 2026-07-10.

`compress_castella_hash_x2` contains no VAES-specific code, so its VAES guard (the cch tree policy's pairing opt-in in `include/cch-tree.hpp`) looked like it might be an accident of what was measured.  It is not.  The benchmark builds for any AES-capable target, and its pinned pair rows compare across code generation, as interleaved ÷ sequential per byte:

| regime | `x86-64-v2 -maes` (SSE) | `x86-64-v3 -maes` (AVX2, no VAES) |
|--------|------------------------:|----------------------------------:|
| 16 KiB (L1)    | 1.15× | 0.98× |
| 512 KiB (L2)   | 0.99× | 0.86× |
| 8 MiB (L3)     | 0.94× | 0.89× |
| 128 MiB (DRAM) | 1.28× | 1.28× |

(The corresponding VAES ratios on the default flags are in the 2026-09-15 pair section above.)

The pairing win exists because **VAES halves the chain count**.  With 256-bit `vaesenc`, one cch state runs only 8 independent 3-deep chains per 256-byte chunk, leaving the AES units latency-starved, and the second state fills that gap.  With 128-bit `aesenc` codegen, one state already runs 16 independent chains, which saturates the AES units on its own.  The DRAM-regime ~1.28× appears in every column because it is memory-level parallelism (two concurrent read streams), not an AES effect.  In the tree, adjacent leaf chunks are contiguous memory, so the prefetcher already gets much of it.

**This table has outgrown its method, and only a re-run would fix that.**  It predates the fixed-total mode and the filled-in size ladder, so it is fixed-per-buffer only, at four sampled cache levels, with no repetition count recorded.  Its two interior losses sit at 512 KiB and 8 MiB, precisely the two sizes that turned out under VAES to be noise and an L3 cliff.

The register-spilling account of the AVX2-no-VAES column's losses (16 ymm registers holding two 8-register states with nothing to spare) was refuted for VAES codegen by the fixed-total control, and nothing here tests it for 128-bit codegen, which has a different register budget.  The conclusion rests on the *DRAM-vs-cache* contrast, which is large and appears in both columns, not on the individual interior rows.

The conclusion is that the VAES guard on the cch pairing opt-in is correct and stays, because no cache-resident regime in either non-VAES column shows the ~1.1× the VAES build gets.  Non-VAES x86 (and, untested, ARM) should hash leaves one at a time.  Anyone on such hardware can rerun this benchmark to check their machine, and a re-run on the current ladder in both modes would put the interior rows back on firm ground.

## Findings: structural probes of `Castella::permute`

These findings are from 2026-09-15.

`permute-structural-probes.cpp` (run at `-n 35000`, the `run-research.sh` setting) probes the _N_ = 16 permutation for the structural weaknesses the MILP trail bounds do not cover.  All pass/fail checks passed:

* **Structured-subspace escape.**  Random states from the transpose's three natural symmetry classes were permuted for every round count 1–16.  The classes are all blocks equal, constant-byte blocks (the transpose maps these two to each other), and symmetric byte matrices (which the transpose fixes).  In 1,680,000 outputs, **none re-entered any of the three classes**, and the residual-structure statistics (symmetric byte pairs, cross-block and within-block equal-byte counts) sat at their random-model expectations already at 1 round (for example, symmetric pairs 0.465–0.475 against an expected 0.469).  The round constants do the symmetry-breaking they were designed for.
* **In-subspace avalanche.**  Minimal in-subspace differences diffuse like random differences, flipping ~1024 bits (half the state) from round 3 at every class.  Below that, the partial values are the expected diffusion ramp, not residual structure.  At 1 round, a one-block difference has diffused only within its block (~64 bits), and at 2 rounds it reaches 1020.1, the same "almost-complete at 2, complete at 3" picture as `permute-num_rounds`.

  (An earlier draft of the probe showed the symmetric class ~25σ below expectation at all rounds, because the paired flip canceled itself when the random matrix indices landed on the diagonal.  The printed expectation exposed that bug immediately, which is why every measured statistic should print its null-model value beside it.)
* **Fixed-point screen.**  No all-same-byte state (all 256) is a fixed point of `P`, or maps to its own transpose, at any round count.  This only screens the candidates symmetry suggests.  A generic fixed-point search over a 2048-bit state is infeasible, and a random permutation would also pass.
* **Round-constant properties.**  The probe machine-verifies the SPEC.md assertions.  The first constant is the seed string `"expand 16-byte c"`, all 768 are distinct and nonzero, and no constant is a bitwise shift (by 1–127, either direction) of its predecessor in generation order.  Their Hamming weights have μ = 63.89, min 45, and max 79.
* **Slide-resistance screen.**  A slide attack needs the round function to repeat, because a slid pair `(x, R(x))` stays slid, `(Rᵏ(x), Rᵏ⁺¹(x))`, only if every round applies the same `R`.  The cited defense (Keccak's *Making of*, § 7.4, quoted in `castella-permute.hpp`) is a per-round asymmetry, which Castella gets from its constant schedule.

  The screen rules out the strongest form an attacker could still hope for, an **affine** self-similar schedule.  There some whole-round shift `s` relates two rounds by a fixed XOR difference `δ` (`rc[round r+s] = rc[round r] ⊕ δ` at every position, the "slide with a twist" precondition).  For all 15 whole-round shifts, no such `δ` exists.  This is strictly stronger than the distinctness check above, which only excludes `δ = 0`.  A full Castella round consumes 48 distinct LFSR constants placed at 48 different (block, AES-round) positions, so no round is an affine image of another.

These probes are necessary sanity checks, not distinguisher proofs.  They test the symmetry classes the transpose makes natural, and absence of evidence in 10^4–10^5 samples is not evidence of absence for subtler invariant subspaces.  **The invariant-subspace half of that caveat has since been discharged for a large, exactly characterized class.**  `permute-invariant-subspaces.py` decides the same three symmetry classes without sampling and rules out every byte-aligned invariant subspace outright (next section).  The fixed-point screen remains a screen.  The slide screen is exact, since it checks the whole 16-round schedule, but it rules out only the constant-schedule route to a slide, not a rebound/start-from-the-middle attack.  The pass/fail checks exit nonzero on violation, so the program can gate regressions.

## Findings: exact invariant-subspace search over `Castella::permute`

These findings are from 2026-08-03.

`permute-invariant-subspaces.py` (~1.5 min, with no solver and no z3) replaces the sampling above with exhaustive computation wherever the structure permits.  It imports `permute_model.py` for the cross-validated layer machinery and `spec-conformance.py` for the round function and constant schedule, so no layer is modeled a second time.  All decided checks passed.

* **The AES S-box decides the layer-wise byte-aligned case on its own.**  An affine subspace `A` maps to an affine subspace exactly when `A → S(A)` is affine, which holds iff every 2-dimensional affine subspace of `A` satisfies `S(a) ⊕ S(a⊕u) ⊕ S(a⊕v) ⊕ S(a⊕u⊕v) = 0`.  Dimension 2 therefore decides every dimension above it.  Of the **690,880** two-dimensional affine subspaces of F₂⁸, exactly **85** have an affine image, and **none** of them maps to a coset of its own direction space, as a layer-wise invariant subspace requires.  At dimension 3, the count is **0**, so no affine subspace of dimension 3–7 survives either.

  The 85 has a derivation.  The AES DDT has exactly one entry equal to 4 in each of its 255 nonzero rows, each such entry gives a 4-element affine subspace, and each subspace is produced by all three of its nonzero directions, so there are 255 / 3 = **85**, which the program prints as a cross-check.
* **Local dimension 1 dies at MixColumns.**  116 of the 255 directions `w` survive the S-box (those with `DDT[w][w] > 0`), but a column of 1-dimensional local spaces needs `MC[r][c] · w_c` to be independent of `c` for every `r`, and **0** of the 255 candidates satisfy it.  So, layer by layer, the only local dimensions available are 0 and 8.
* **Byte-support subspaces: none, over all 2^256 of them.**  With only dimensions 0 and 8 left, a byte-aligned subspace is a byte-support ("truncated") subspace, and invariance is closure of its support under the round's support digraph.  Every byte's forward closure is all **256** positions, so the digraph is strongly connected and the only closed supports are the empty one and the full one.  **Conclusion: `Castella::permute` has no direct sum of per-byte subspaces that every layer maps onto a coset of itself, at any coset, other than the whole space and a single point.**  The support result alone needs no layer-wise condition, since a support propagates through the whole round.  (A single point is a fixed point, which stays a screen because exhausting it is infeasible.)
* **The round constants are provably the only layer breaking the two block classes.**  Deciding the three symmetry classes layer by layer, rather than sampling them, sharpens the probe above.  All three are *partition* classes ("the bytes within each part are equal"), so the S-box layer preserves each exactly.  For **all blocks equal** and **constant-byte blocks**, ShiftRows and MixColumns preserve the class too, and the transpose maps each **onto the other**, so without the constants the pair is exactly invariant and *two* constant-free rounds fix each class pointwise.  The round-constant addition is the **only** layer that breaks it, and none of the 48 constant layers (one 16-block vector per round and AES round) lies in either class.  The symmetric-matrix class differs, since ShiftRows and MixColumns break it unaided (the transpose fixes it).
* **Forced closure confirms it, with a control.**  For each class, growing the smallest subspace that any invariant subspace containing the tested coset would have to contain reaches the full **2048** dimensions.  That is a proof of absence, since every vector added is forced.  Run with the constants zeroed, the same computation stalls at **248** and **233** for the two block classes after one round, and at exactly **128**, the class itself, after two.  That is the positive control.  The method does not simply always explode, and the 128 is the invariant subspace the constants remove.
* **Four column-rotation classes are decided the same way (added 2026-11-11).**  An AES round with a zero constant commutes with rotating a block's columns, and the transpose turns a column rotation in every block into a rotation of the blocks by 4.  That gives two more pairs of partition classes that the transpose maps onto each other, which are **four equal columns in every block** with **blocks `i` and `i + 4` equal** (512 bits each), and **columns `c` and `c + 2` equal in every block** with **blocks `i` and `i + 8` equal** (1024 bits each).  ShiftRows and MixColumns preserve all four, none of the 48 constant layers lies in any of them, and the forced closure of each reaches **2048**.  With the constants zeroed, the closure stalls at **884** and **896** for the first pair and at **1504** and **1536** for the second after one round, and returns to exactly **512** and **1024**, the classes themselves, after two.
* **The round-constant criterion decides 8 rounds through its second stage, and nothing at 6 (added 2026-11-11, second stage 2026-11-12).**  Beierle, Canteaut, Leander, and Rotella (CRYPTO 2017) consider a Boolean function that the S-box layer and every affine layer each preserve up to complement, of any shape.  The sum of two constants added after the same linear layer is a linear structure of such a function, and so is everything in `W`, the smallest subspace that contains those sums and that the linear layers map into itself.  If `W` has dimension 2047 or more, the function has degree at most 1, which the S-box layer rules out, since **0** of the 255 components `a·S(x) ⊕ a·x` of the AES S-box are constant.  `P` has two linear layers where the paper has one (MixColumns after ShiftRows, and the same followed by the transpose), so `W` is closed under both.

  `W` has dimension **1976** at 6 rounds and **2031** at 8, so the criterion is not met at either.  It is 896, 1264, and 1624 at 3, 4, and 5 rounds, 2008 at 7, 2045 at 9, and the full **2048** from 10 rounds on, where no such invariant exists.  The shortfall belongs to the linear layers and not to the constants.  The two layers need at least **23** sums to reach 2047 dimensions whatever the constants are, and 6 and 8 rounds supply 16 and 22.  A shortfall is not a weakness shown, since the criterion is sufficient and not necessary.

  The paper's second stage examines the S-box layer on the cosets of a subspace of `W` whose elements all leave the function unchanged.  Which elements those are depends on the function, so section 7 of the program keeps each sign as an unknown.  For `w` in `W`, `g(x ⊕ w) = g(x) ⊕ f(w)` with `f` linear on `W`, so `g` is fixed by one value for each coset of `W`, by `f`, and by the sign `e` of the S-box layer.  Each state `x` gives one linear equation in those unknowns, from `g(S(x)) = g(x) ⊕ e`.

  At 8 rounds, `W` has 2^17 cosets.  The equations of **262,144** sampled states join every coset into one component and reach rank **2032 of 2032** on `f` and `e`, which leaves only the constant functions.  So no nonconstant function of this class exists at 8 rounds.  9 rounds is decided the same way, from 2056 states over 8 cosets.  The samples are random, but the conclusion does not rest on them, since every equation holds for every function in the class.

  This form of the second stage is the program's adaptation and not the paper's algorithm.  Its self-test plants an invariant on a 10-bit toy, which must stay undecided, beside a random permutation, which must be decided.  At 6 rounds, `W` has 2^72 cosets, and at 7 rounds 2^40, so both are out of reach and the class stays open there, below the claimed 8 rounds.

The first three findings are exhaustive over the layer-wise invariant byte-aligned class and over every coset of one, since the S-box census quantifies over all 256 offsets per byte.  The symmetry-class results are exact per coset tested, but the offsets are sampled, so they screen over offsets rather than prove for all of them.  A subspace that is neither byte-aligned nor one of the named classes is not covered by these findings.  The round-constant criterion tests a different class, every invariant that each layer preserves, and it is decided at 8 rounds and open at 6.

Invariance under `P` needs less than layer-wise invariance, since between S-box layers a subspace may pass through others, as a subspace trail does, so a byte-aligned subspace invariant only across a whole round is not covered either.  Trivial ones certainly exist.  A 2-point coset `{x, x ⊕ d}` with `d` on one byte is invariant exactly when `P(x) ⊕ P(x ⊕ d) = d`, and a random permutation of this width has about 2^15 of them, none findable in practice.

Fault injection confirms the program has power, and both of these faults exit nonzero.  Zeroing the round constants makes it report 48 of 48 constant layers in every class and the closure stall at 248/233, and replacing the S-box with the identity makes all 690,880 two-dimensional subspaces survive.

**Do not analyze the S-box-deleted round.**  It is tempting to drop the S-boxes and study the resulting 256×256 matrix over GF(2⁸), which is what makes the linear layer exactly analyzable in the first place.  That map is strictly weaker than Castella.  Composed over one round, its rows have weight **12**, not 16, because `(MC·SR)³` cancels over GF(2⁸).  Real support propagation is full at **16** after two AES rounds, since an S-box on every byte keeps any cancellation from reaching it.  Conclusions drawn from the skeleton would understate diffusion.  Every section of the program keeps the S-box layers where they are, and `--self-test` checks that the two figures still disagree, so the warning cannot go stale.

## Findings: zero-sum (cube) probes of `Castella::permute`

These findings are from 2026-07-19.

`permute-zero_sum-probes.cpp` XOR-sums `P` over all 2^k assignments of k chosen input bits and counts the output bits whose sums vanish for every one of 32 random base states (a random bit survives all 32 with probability 2^−32, so surviving bits are structure, not chance).  It runs cube sizes k = 8, 12, and 16, in two placements, at every round count 1–16:

| Nr | single-block (all k) | spread (all k) |
|----|----------------------|-----------------|
| 1 | 1920 | 2048 |
| 2–16 | 0 | 0 |

The results read as follows:

* Both 1-round rows are **exact structural zero-sum distinguishers of the 1-round permutation**, and both have complete explanations.  In the single-block case, one round cannot spread a block beyond one byte per output block, so the 15 unvaried input blocks leave exactly 15 × 128 = 1920 output bits constant.  That is the predicted value, so this row doubles as the harness's positive control.  In the spread case, one round is nonlinear only block-locally and the transpose is linear.  So for any cube spanning 2+ blocks, each block sees its own sub-cube of values an even number of times, every block's XOR-sum cancels, and all 2048 bits vanish.
* From **2 rounds on, nothing survives**, meaning no zero-sum property distinguishable by random black-box cubes up to k = 16.  That is consistent with the diffusion measurements (49.8% avalanche at 2 rounds, full at 3).  Any surviving bit at 3+ rounds is a FAIL (a distinguisher of the reduced-round permutation) and exits nonzero.  **Read that row as "random cubes up to k = 16", which is what it measures, and not as "no 2-round zero-sum".**  Structured cubes do better on both rows.  The next section gives a **2-round** integral distinguisher over all 2048 bits, reachable only with a byte-aligned cube on a whole block, which no sampling at these dimensions could have found.
* The probe covers black-box **random** cubes only.  It does not cover structured cube choices (such as ones positioned to exploit AES's column structure), higher dimensions (the [degree bound](#findings-algebraic-degree-bound-and-zero-sum-reach) is 2043 at 2 rounds, so a degree-based cube needs dimension 2044 there), or inside-out zero-sums that run `P` and `P⁻¹` from a middle state.  **All three are now covered** by `permute-division-property.py` in the next section, which decides a chosen cube instead of sampling and also runs `P⁻¹` backward from a middle state.  The inside-out case reaches 3 rounds, further than anything these probes see.  Even the 1-round single-block row moves, because a *byte-aligned* cube of the same dimension 8 zeroes all 2048 bits, not 1920.

A run takes ~9 s at `-n 1`, dominated by the k = 16 column (2 placements × 16 round counts × 32 bases × 2^16 permutations).

## Findings: bit-based division property of `Castella::permute`

These findings are from 2026-08-03.

`permute-division-property.py` decides balancedness for a **chosen** cube rather than sampling random ones, which is what lets it reach the structured cubes the section above lists as outside its own scope.  A cube on eight *random* bits inside a block and a cube on one whole *byte* have the same dimension and behave completely differently, and that difference turns out to be the whole story.

**Read the direction carefully.**  An UNSAT is the strong answer.  No division trail reaches the output bit, so that bit is provably balanced and a distinguisher exists.  A SAT proves nothing.  The division property is a sound over-approximation, so SAT says only that this technique fails here, never that no distinguisher exists.  Every "not balanced" below means "not provable by this model".

**Validation.**  On AES itself (same S-box, same MixColumns), the model reproduces the Square distinguisher in both directions.  One active byte leaves all 128 output bits balanced after 3 rounds, and leaves a reachable bit after 4.  The negative half carries as much weight as the positive, since a model that proved everything balanced would also "reproduce" the first.

| cube | dimension | rounds | result |
| ---- | --------- | ------ | ------ |
| one whole byte | 8 | 1 | **all 2048 output bits balanced** |
| 7 bits of one byte | 7 | 1 | not balanced |
| 8 bits, one in each of 8 bytes | 8 | 1 | not balanced |
| one whole byte | 8 | 2 | not balanced |
| one column (4 bytes) | 32 | 2 | not balanced |
| 8 bytes | 64 | 2 | not balanced |
| 12 bytes | 96 | 2 | not balanced |
| one whole block | 128 | 2 | **all 2048 output bits balanced** |

* **The 1-round distinguisher needs exactly one whole byte, because byte alignment does the work.**  Seven bits of a byte fail, and so do eight bits placed one per byte, which has the byte cube's dimension and the opposite outcome.  This is precisely the gap the random probes leave.  Their single-block row reports 1920 surviving bits (the 15 untouched blocks), while a byte-aligned cube of the same dimension zeroes all 2048.  Direct computation over 2^8 states confirms it outside the model.  The whole 2048-bit output sums to exactly zero at four different (block, byte) positions with three base states each, while random 8-bit cubes in the same block leave ~61 bits standing.

* **There is a 2-round integral distinguisher, with 2^128 data.**  It has an exact structural proof, independent of the solver, and the proof is the more useful object:

  1. Over a full-block cube, round 1 acts on that block alone, and its three AES rounds are a **bijection** on 128 bits, so the block's round-1 output takes every value exactly once.
  2. The transpose sends block _i_'s byte _b_ to block _b_'s byte _i_.  So after it **every** block holds one *active* byte (each value 2^120 times) with its other 15 bytes constant.
  3. Each block's round 2 is therefore a function of **that one byte alone**, its other 15 inputs being constants.  Summing over the cube adds each of its 256 possible outputs 2^120 times, and 2^120 is **even**, so every block's XOR-sum vanishes.  The closing transpose only permutes bytes.

  **The AES Square distinguisher is not what makes the sum vanish in step 3.**  Square *is* true of this configuration, since one active byte through three AES rounds is exactly its setup.  But the even-multiplicity argument above is strictly stronger because it never uses the fact that round 2 is AES, only that each block's output depends on a single byte of the cube variable.  Substituting any other function of that byte leaves the zero-sum intact.  It is the same counting that makes the C++ probes' multi-block cubes vanish structurally, applied one level in.

  The mechanism is the transpose turning **one bijective block into sixteen active bytes**, the sharpest statement the transpose's block/byte exchange has yet produced.  Unlike the invariant-subspace case, the round constants are irrelevant to it, because constant addition does not affect an integral property.

  Those three steps are a complete proof on their own, all three exact, so the result does not rest on the solver.  They are also checked rather than argued.  `permute-multiplicity-verify.py` decides each premise on the real 16×16 state and then brute-forces the whole composition at a reduced width where a full-block cube is enumerable.  The premises are that the round is a transpose of a block-local AES phase, that a block-0 cube moves exactly 16 of the 256 output bytes (one per block), and that the block map is a bijection (the S-box is a permutation, and `aesenc`'s post-SubBytes tail is F2-affine of rank 128).

  The model agrees across the whole state, where a full `--count` scan returns **all 16 target blocks balanced, 2048 of 2048 bits**, with no timeouts and no unknowns.  Budget **~50 min**.  Before reading that as corroboration, note that what the *model* refutes is cruder.  The COPY/XOR encoding preserves division-property weight exactly across a linear layer (every input bit has fan-out and every output fan-in, so Σk = Σu).  `TABLE[0xff] = [0xff]` is the S-box's only option, so a full-block cube stays at weight 128 forever.  Requiring it to squeeze through the single byte the pruning leaves live is then a flat contradiction.  At _r_ = 3, the extra S-box layers let the weight fall, which is why that case is SAT.

  Per-block cost is wildly uneven, and the unevenness is **structural, not load**.  Blocks 3 and 10 cost about **6×** the rest on a busy machine and an idle one alike (6.08× against 6.05×), with a typical block at ~2.0 min idle and block 3 at ~11.6 min.  The target block selects which of round 1's output bytes feeds round 2, and so which ShiftRows/MixColumns interaction the refutation has to work through.  Nothing is shared between blocks, so the model is built once per target block and the 128 offsets ride on assumptions.  The 16-block scan above took 1.1 h with an unrelated process holding a core, and two blocks re-measured idle came in 1.25× faster, which the ~50 min budget reflects.

* **The threshold sits exactly at the full block, which is a prediction the explanation passed.**  2^8, 2^32, 2^64, and 2^96 all fail at 2 rounds, and 2^128 succeeds.  Step 1 above needs round 1 to be a bijection *on the cube*, which nothing short of a whole block provides, so the bracket "2^96 fails, 2^128 works" tests the mechanism rather than being a number the solver happened to emit.

* **No margin moves.**  The one-directional distinguishers sit at **2** rounds from one block and **3** from four blocks on an AES diagonal, and the inside-out one at **6** (below), against `R*` = 8.  SPEC.md's margin rule, as amended on 2026-10-29, counts only properties reachable through the sponge interface.  The 2-round distinguisher's cube fits in the rate, so it sets the sponge reach at 2, while the inside-out zero-sums need a chosen middle state and characterize `P` alone.  The 3-round one is the forward half of the 2^896 construction, and at `C` = 2 message bytes fill its four blocks (1, 6, 11, and 12), so the sponge reach is 3 there.  The binding floor at `C` = 2 was already 3, from the diffusion floor.

  **What changes is a claim rather than a margin.**  A revision of this section said the reach was "bracketed at [2, 2.67] rounds", pairing the 2-round construction with the degree bound as an upper end.  The inside-out results refute that pairing because 2.67 capped the *degree-based* construction, under a bound since tightened to 4, and was never an upper bound on the true reach.  The lower end is real and has moved to 6, and there is no upper end.

* **An inside-out zero-sum from one block reaches 3 rounds.**  From a 2^128 cube filling one block of a middle state, `P` forward covers 2 rounds and `P⁻¹` backward covers 1, so the zero-sum spans `r_fwd + r_bwd` = 3 rounds.  Both halves hold by the counting argument in step 3 above, which is indifferent to direction because it needs only that a round is a bijection on the cube block, so the transpose hands every block one active byte of even multiplicity.

  **An earlier revision of this section claimed 4 rounds for this cube, and that was wrong.**  It came from `--inside-out 2 2 -c block`, whose two halves both reported balance, but, as that flag then worked, not for the same cube.  `build_trail` drops the *trailing* transpose going forward, which is free because it only relabels output bits.  Going backward, it drops the *leading* one, which relabels the cube.  So the same bit-set named a **row** of the byte matrix to the forward half and a **column** to the backward half, and no middle state is both, since they share 1 byte of 16.  A zero-sum is a statement about one set of texts, so the two halves could not be added.

  `inside_out` now transposes the cube for the backward half, so the flag propagates one shared cube and its summed verdict means what it says.  The regression is `--self-test`, which fails if the backward half would read the cube untransposed.

  Brute force per cube (`permute-multiplicity-verify.py`) gives the same reaches at reduced widths _N_ = 2 and _N_ = 3.  A row reaches forward 2 / backward 1, a column forward 1 / backward 2, and a diagonal 1 / 1, so the best reach from a single cube is **3**, from a row or a column.

  **Each direction still reaches exactly 2 for its own cube**, the part of the old claim that survives.  A row cube is not balanced forward at 3, and a column cube is not balanced backward at 3.  Only the composition failed.

* **A row and a column at once reach 4 rounds (2026-10-28).**  No middle state is both a row and a column, but a *set* of states can vary both.  Block 0 plus byte 0 of every other block is 31 bytes, so 2^248 states.  With the 15 column bytes fixed, block 0's first round is a bijection in the row bytes, so forward 2 holds by the counting above.  Going backward, the transpose turns the column into block 0, so with the rest of the row fixed, `P⁻¹` covers 2 the same way.

  `permute-multiplicity-verify.py --rowcol` measures forward 2 and backward 2 at reduced width, failing at 3 both ways (6.5 min with `--skip-full-width`).  `permute-zero_sum-analog-verify.cpp` confirms it exhaustively on a 4-bit-cell analog that keeps ShiftRows, where every 5-round extension fails.  At full width, this model certifies one output bit of each half with the `rowcol` cube, forward in 20.0 min and backward in 10.0 min, and a column-only control is SAT (1.2 h).  Repeats on 2026-10-29 reproduced both (21.2 and 9.4 min, then 21.3 and 10.0 min) and certified backward bit 1 (11.0 min), and the control was SAT again (1.3 h).  `--max-bits 1` runs these checks ([RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 7).  The full `--inside-out 2 2 -c rowcol` scan has not been run, since the per-bit cost stayed flat and puts it past 1000 h ([RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 7).

  A second construction also reaches 4.  Its middle point sits just after round 1's AES phase, with the four AES-diagonal bytes {0, 5, 10, 15} of every block free, so 2^512 states.  The input side vanishes by the same counting, and the output side uses the Square property inside the AES phase.  The analog verifier confirms it as well, and neither construction extends to 5 rounds at reduced width.

* **Fixing one byte and freeing the other 255 reaches 6 rounds, the longest reach demonstrated here (2026-10-29).**  A blind re-derivation from a standalone problem statement, [zero-sum-problem.md](zero-sum-problem.md), found it.  That statement defines `P` from scratch and asks for the longest structural zero-sum, so it also poses the open question at 7 rounds.

  The middle set is every state whose byte 0 of block 0 equals a constant, so 2^2040 states, and it sits after the 3rd of 6 rounds.  It rests on a lemma, which says that over a block with one byte fixed and the other 15 free, three AES rounds, forward or inverse, leave every output byte uniform.  The lemma uses only two facts, that ShiftRows sends a column's four bytes to four different columns and that MixColumns has no zero entry.

  Forward, round 1's AES phase maps block 0 into a fixed set G, and the transpose turns G into column 0.  For each g in G, every block entering round 2 has byte 0 fixed, so the lemma makes each of its bytes uniform, and the blocks are independent.  The transpose then builds every block from 16 independent uniform bytes, which makes it uniform.  Round 3 permutes each block, so the output sums to zero.  The transpose leaves byte 0 of block 0 in place, so the backward half runs the same way through `P⁻¹`.  The mechanism is uniformity rather than the even multiplicity above, and nothing in it uses degree.

  `permute-zero_sum-analog-verify.cpp` checks it on its analog, whose 2^60-state middle set is too large to enumerate.  For each value of the absorbed block, the four blocks are independent, so the program counts each block's values exactly and derives both ends' XOR sums from those counts, which it cross-checks against enumeration on small random sets.  Both ends sum to zero and every cell is uniform under both seeds.  The control gives each AES phase a 4th AES round, past the 3 the lemma is proved for, and both of its sums are nonzero.  That 4th round exists only in the analog's control, and Castella's 3 AES rounds per round are unchanged.

  **The reduced-width search could not have found it.**  At N = 2, a block is 2 bytes, so fixing one leaves a single free byte, and after one sub-round both bytes are functions of it.  Later sub-rounds need not keep them uniform, so the lemma fails there, and the one-fixed-byte support reaches only 2 rounds each way.

  **The same 6 rounds need only 2^896 states (2026-10-30).**  A second blind re-derivation, given the construction above and asked for 7 rounds, found that each half uses less than one fixed byte provides.

  Forward needs only four whole blocks free whose indices form an AES diagonal, such as {3, 4, 9, 14}.  Round 1's AES phase acts on each block alone, so those blocks stay free.  The transpose then puts a free diagonal in every block.  Three forward AES rounds from a free diagonal leave every byte uniform, and the rest follows as above.  Backward needs one AES column free in every block, which three inverse AES rounds leave uniform the same way.  Freeing those 112 bytes gives 2^896 states.  The one-fixed-byte set is a disjoint union of such sets.

  The analog verifier enumerates both halves exhaustively, `diag-rows` (blocks 0 and 3 of its 4) forward and `column-cols` (cells 0 and 1 of every block) backward, at 2^32 states each.  Their union is 12 cells, too many to enumerate.  Each half sums to zero for every value of the cells it fixes, so checking the halves apart checks the union.  Each is a zero-sum over 3 rounds under both seeds and fails one round longer.

  `aes_enc-uniformity-verify.cpp` decides the two AES facts on real AES rounds instead.  It enumerates all 2^32 blocks of each set through the library's `aes_enc` and `aes_enc_inv`.  Under both seeds, each fact holds at 3 rounds, and each fails at 4 rounds and with the other pattern.

  **Why the technique stops at 6, and what 7 would need.**  The second re-derivation argues that in each direction the three phases play fixed parts:

  * a pass, which carries whole free blocks through
  * a work phase, which turns a free diagonal (forward) or AES column (backward) in every block into uniform bytes
  * a spread phase, which permutes blocks the transpose has already made uniform

  A row-wise phase neither creates nor destroys whole-block freedom.  So the phase next to the middle set can only be the pass, wherever the middle set sits, including inside an AES phase.

  A 7th round would need some 3-round AES phase to have a nonconstant function of its input, ignoring one AES column, that is also a function of its output, ignoring one diagonal.  In a 2×2-cell reduced model, that space is empty after 2 of 3 rounds.  The re-derivation measured this, and `permute-zero_sum-analog-verify.cpp` confirms it on its own analog for all 24 phases under two seeds, with dimensions of 60, 20, 0, 0, and 0 at 0 through 4 AES rounds.  It is not proved for AES, so 7 stays open.

  **The model certifies the surviving 3-round construction.**  Its backward half is `P⁻¹` for one round from a row cube, so each target block is reached by one byte of the cube and the other 120 cube bits cannot reach it.  Those bits make each value of the target's inputs repeat 2^120 times, and no division trail can carry them, so the model reports every target block balanced without solving.  `--inside-out 2 1 -c block` therefore certifies the 3-round zero-sum, at the cost of its forward half, the `-r 2 -c block` scan.

  Until 2026-10-28, that half reported *not provably balanced* in 47 s.  The pruning kept only the target's block live and silently dropped the cube bits elsewhere, leaving a sum over 2^8 where the sum over 2^128 was trivially zero.  That was an artifact of the pruning, not a limit of the technique, and it never made a reported balance wrong, since dropping bits only weakened the question.

  **The byte cube fails backward, which quantifies the alignment penalty.**  One Castella round is three AES rounds, and the forward AES boundary is 3 where the inverse boundary is 2 (see the note on `SQUARE_BOUNDARY`).  So a *byte* cube reaches forward _r_ = 1 but dies backward in 45 s.

  The full-block cube rescues the backward direction through the even multiplicity rather than through any Square-style property, which is why backward 1 returns in **1.4 min**.  The backward half reaches one S-box layer less than its round count suggests, and it costs ~2.5× the variables per round, since InvMixColumns has 472 nonzero bit-matrix entries against MixColumns's 184.  Do not budget the halves symmetrically.

  **This distinguisher is genuine but weak.**  A random permutation XORs to zero over a 2^128 set with probability 2^−2048, but this one is *structurally* simple, provable by hand from an even multiplicity, and needs 2^128 data against `R*` = 8.  It is the same counting that makes the C++ probes vanish at 1 round.  It reaches one round further than the forward-only construction because the middle-state split spends the cube in both directions.

  **The mechanism is the parity of the multiplicity, not bijectivity**, and the controls in `permute-multiplicity-verify.py` separate the two.  Replacing the S-box with a deliberately 2-to-1 map destroys bijectivity but doubles every preimage count, leaving it even, and the zero-sum survives.  Replacing it with a map having one collision and one unreachable value gives 254 values an *odd* count, and the zero-sum dies at a single round.  Bijectivity is one way to obtain even multiplicity but is not what the argument uses, so step 1 above is stronger than it needs to be.

**Scope, and where the model stops.**  The technique decides the cube it is given and says nothing about cubes it is not given, and a SAT is never evidence of absence.  Inside-out zero-sums, which run `P` and `P⁻¹` from a middle state, were uncovered until 2026-08-04 and are now the section's longest result, above.

At _r_ = 3 forward, the sparse construction still builds (18 live blocks, 864 S-boxes, 55,616 variables, ~2.2–2.8 min).  **Its first check resolves, given enough time, and the answer is SAT.**  With the single-block cube, output bit 0 of block 0 is *not* provably balanced, so **this model finds no full 2048-bit zero-sum at 3 rounds for that cube**.  The query needed **~1.8 h of solve**, against the 600 s an earlier run gave it.  This is the weak half of the dichotomy because a SAT bounds the *technique*, never the permutation.  So 3 rounds is **not refuted**, and only the full-state zero-sum for this cube under this model is excluded.

The larger `two-blocks` cube, an *easier* balancedness target, **also returns SAT** (2^256, 19 live blocks, 912 S-boxes, ~2.4 h).  So both forward cubes are answered at _r_ = 3 and the one-directional forward route looked exhausted there, which is what motivated the inside-out construction above.  It was not, since the forward half of the 2^896 construction is a 3-round forward zero-sum, over a 2^512 cube this model has not been given.  Partial balance on other output bits stays open at _r_ = 3 forward, because the scan stops at the first SAT unless `--count` is passed.

**Through the sponge interface** (`--sponge C`, 2026-10-29), the cube is every message bit of a final rate block, 2^1776 at `C` = 2, and the targets are only the rate output bits.  `C` = 2 decides every capacity when it finds nothing, since its cube and targets contain those of every larger `C`.  A balanced bit at `C` = 2 carries to a larger `C` only if its cube and its target lie in that smaller rate, so the reach is a figure per capacity.  At _r_ = 1, every target is decided without solving, and at _r_ = 2 block 0 bit 0 is balanced (15 live blocks, 720 S-boxes, 3.3 min, 2.3 GB peak), as the `block` cube already implies.  _r_ = 3 is out of reach as a scan, since one bit did not resolve within 8 h (94,304 variables, 1488 S-boxes, 7.6 GiB peak) and a verdict needs all 1792 rate bits.  At `C` = 2, it is settled without the scan.  The forward half of the 2^896 construction above balances every output bit after 3 rounds, over a 2^512 cube on blocks 1, 6, 11, and 12, which message bytes fill at that capacity.  A cube that sums to zero makes every cube containing it sum to zero, so the full `--sponge 2` cube is balanced at _r_ = 3 as well, and the sponge reach is 3 at `C` = 2.  Every AES diagonal has one block among 12 to 15, so at `C` ≥ 4 the reach stays 2 and _r_ = 3 is open.

**On the analogs** (2026-11-12), the same question is decided by summing, with the cube every rate block and the targets every linear combination of rate output bits.  The analog's AES diagonals are blocks {0, 3} and {1, 2}.  With one capacity block, {1, 2} lies in the rate, as {1, 6, 11, 12} does at `C` = 2.  With two capacity blocks, no diagonal does, as at `C` ≥ 4.  The rank is that of the rate output sums over the capacity values drawn, so rank 0 is a zero-sum and full rank means that no combination is balanced.

| cell bits | capacity blocks | cube | rounds | rank | verdict |
| --- | --- | --- | --- | --- | --- |
| 4 | 1 | 2^48 | 2 | 0 of 48 | zero-sum |
| 4 | 1 | 2^48 | 3 | 0 of 48 | zero-sum |
| 4 | 2 | 2^32 | 2 | 0 of 32 | zero-sum |
| 4 | 2 | 2^32 | 3 | 32 of 32 | not balanced |
| 3 | 1 | 2^36 | 2 | 0 of 36 | zero-sum |
| 3 | 1 | 2^36 | 3 | 0 of 36 | zero-sum |
| 3 | 1 | 2^36 | 4 | 36 of 36 | not balanced |
| 3 | 2 | 2^24 | 2 | 0 of 24 | zero-sum |
| 3 | 2 | 2^24 | 3 | 16 and 14 of 24 | partly balanced |
| 3 | 2 | 2^24 | 4 | 24 of 24 | not balanced |

The 4-bit rows with one capacity block come from `permute-zero_sum-analog-verify.cpp` by exact counting over 256 capacity values, and it gets the two rows with two capacity blocks the same way.  Every other row, and those two again, come from `permute-sponge_reach-analog-verify.cpp` by enumeration over 48 capacity values.  Each row holds under two seeds, and the one row with two ranks gives one per seed.

Both reaches match the real permutation's where it is settled, 3 with a diagonal in the rate and 2 without.  With two capacity blocks, the 4-bit analog has no balanced combination at 3 rounds, which is evidence for the open _r_ = 3 question at `C` ≥ 4 and not an answer to it.  With one capacity block, the 3-round zero-sum does not extend to a 4th round on the 3-bit analog, where no combination is balanced.  The 4-bit analog was not run at 4 rounds, since its cube is 2^48 and the counting cannot follow a 4th round.

The 3-bit analog is the weaker of the two.  Inversion in GF(8) has algebraic degree 2, against 3 in GF(16) and 7 for the AES S-box, and a low degree helps a cube.  Its partly balanced row shows that, with 8 and 10 balanced combinations at 3 rounds where the 4-bit analog has none.  Which combinations are balanced depends on the round constants, since over 16 seeds the rank runs from 11 to 20 and no combination is balanced under all of them.  So a round count that is not balanced there is the convincing direction.  All of it bounds this technique on an analog, never the permutation.

**On an analog with the real geometry** (2026-11-14), the cube is again every rate block, summed over 3 rounds.  `permute-sponge-reach-geometry-verify.py` keeps the 16 blocks of 4×4 cells and shrinks the cell to 4, 5, or 6 bits, so 14, 12, 10, and 8 rate blocks are the shapes of `C` = 2, 4, 6, and 8, which the 4-block analogs cannot tell apart.  The cube has up to 2^1344 states, so the sum is computed exactly by counting parities, and each width first checks that counting against enumeration.  Each entry is the number of nonzero rate cells in the sum under seed 1 and under seed 2, out of 16 per rate block.

| cell bits | S-box degree | 14 rate blocks | 12 | 10 | 8 | 1 |
| --- | --- | --- | --- | --- | --- | --- |
| 4 | 3 | 0 and 0 of 224 | 0 and 0 of 192 | 0 and 0 of 160 | 0 and 0 of 128 | 0 and 0 of 16 |
| 5 | 4 | 0 and 0 of 224 | 0 and 0 of 192 | 42 and 49 of 160 | 32 and 24 of 128 | 5 and 7 of 16 |
| 6 | 5 | 0 and 0 of 224 | 189 and 192 of 192 | 160 and 156 of 160 | 125 and 126 of 128 | 16 and 16 of 16 |

With 14 rate blocks, the sum is zero at every width.  The diagonal {1, 6, 11, 12} lies in the rate there, and the argument for the 3-round zero-sum at `C` = 2 does not use the cell width, so these rows check the program more than they test the analog.

The other columns follow the S-box degree.  At 4-bit cells, every shape sums to zero, even a single free block.  At 5-bit cells, only the shape of `C` = 4 still does.  At 6-bit cells, no shape below 14 does, and nearly every rate cell is nonzero.  The zeros go away as the degree rises toward the AES S-box's 7, so this analog shows no 3-round zero-sum at the shapes of `C` = 4, 6, or 8, which is evidence for the open _r_ = 3 question at `C` ≥ 4 and not an answer to it.

Two limits apply.  Each case is one capacity value per seed, which gives no rank, so a linear combination of rate output bits could still be balanced where the sum is nonzero.  And the 4-bit row disagrees with the 4-block analog above, which has no balanced combination at 3 rounds with two capacity blocks, so a zero at a low degree says little in either geometry.  All of it bounds this technique on an analog, never the permutation.

The trail search's asymmetry shows up throughout.  Finding a trail (SAT) is cheap and proving none exists (UNSAT) is what costs, and the UNSAT side carries every positive result above.  The 3-round SAT taking 1.8 h shows how little that asymmetry guarantees at this width.

## Findings: a truncated differential reaches 4 rounds through the sponge

These findings are from 2026-11-12.

`permute-truncated-differential-verify.py` measures a probabilistic property that needs no access to the capacity.  Two inputs that differ in one block agree, 3 rounds later, at byte `w` of all 16 blocks about 2^16 times as often as a random permutation's 2^−128 allows.  The same holds at 4 rounds for two inputs chosen in one block as preimages, under the first round's phase, of two values that differ in one byte.  The phase is public and one rate block is enough, so a sponge caller can choose them.

**The argument uses the round's shape and two rates.**  One round is a phase, which is a bijection on each block separately, then the transpose, which sends byte `j` of block `i` to byte `i` of block `j`.

1. A difference in one byte of one block becomes, after one phase, a difference `D` in that block.  The transpose hands byte `j` of `D` to block `j`, so block `j` is inactive when that byte is zero, with probability near 2^−8.
2. The next phase gives an active block `j` an output difference that is zero at byte `w` with probability near 2^−8.  So block `j` contributes a zero at byte `w` in two ways, and the transpose gathers those 16 bytes into block `w`.
3. Block `w` is therefore inactive with probability near (2 × 2^−8)^16.  The last phase keeps it inactive, and the last transpose makes it byte `w` of every block.

A column of `D` is never all zero, because four active bytes enter the last MixColumns, so the factor at 4 rounds is 15^4 where 16 free bytes would give 2^16.  With the exact rates, the factor is 2^15.58 at 4 rounds and 2^15.95 at 3.

**Choosing preimages moves every figure one round later.**  The table gives the probability that two inputs agree at byte `w` of all 16 blocks, where a random permutation gives 2^−128.  The inputs of its second column differ in one block, and those of its third are also chosen as preimages.

| rounds | differing in one block | chosen as preimages |
| --- | --- | --- |
| 1 | 1 | 1 |
| 2 | 2^−8 | 1 |
| 3 | 2^−112.05 | 2^−8 |
| 4 | 2^−128 × (1 + 2^−100) | 2^−112.42 |
| 5 | 2^−128 | 2^−128 × (1 + 2^−100) |

An entry of 1 holds at 15 of the 16 positions `w`, the exception being the block or the byte that differs.  The 2^−8 is step 1 alone.  The 1 + 2^−100 is the same argument after one more round has spread the difference over every block, and it is worked by hand, because the program's arithmetic cannot resolve an excess that small.  The last entry of the second column has a smaller excess still, which was not worked out.

**At reduced width, the whole event is counted and matches.**  The model is the reduced one of `permute-multiplicity-verify.py`, which has _N_ blocks of _N_ bytes where the real state has 16 of 16, with the same round shape and the real S-box.  Its rate is _N_ − 1 of the _N_ blocks.  Each entry is the count over a random permutation's, as a range over three seeds, beside what the argument predicts.

| _N_ | count | every block seen | predicted | rate blocks seen | predicted |
| --- | --- | --- | --- | --- | --- |
| 2 | one-block cube, 3 rounds | 2.93 to 3.11 | 2.969 | 1.0068 to 1.0075 | 1.0077 |
| 2 | structures of 256 chosen inputs, 3 rounds | 254.3 to 255.0 | 255.0 | 1.9823 to 1.9859 | 1.9883 |
| 2 | structures of 256 chosen inputs, 4 rounds | 2.958 to 2.975 | 2.969 | 1.0074 to 1.0080 | 1.0077 |
| 2 | the same with random phases | 2.966 to 2.985 | 2.969 | 1.0070 to 1.0077 | 1.0077 |
| 2 | control: cube, 4 rounds | 1.015 to 1.021 | 1.023 | 0.9999 to 1.0002 | 1.0001 |
| 2 | control: structures, 5 rounds | 1.010 to 1.025 | 1.023 | 1.0000 to 1.0001 | 1.0001 |
| 2 | control: 256 random inputs, 4 rounds | 1.010 to 1.025 | 1.023 | 1.0003 to 1.0004 | 1.0001 |
| 3 | one-block cube, 3 rounds | 6.75 to 7.45 | 6.953 | 1.0224 to 1.0253 | 1.0233 |
| 3 | structures of 256 chosen inputs, 3 rounds | 65,501 to 65,535 | 65,535 | 256.86 to 256.99 | 256.99 |
| 3 | structures of 256 chosen inputs, 4 rounds | 6.81 to 6.97 | 6.953 | 1.0230 to 1.0234 | 1.0233 |
| 3 | the same with random phases | 6.90 to 7.01 | 6.953 | 1.0217 to 1.0263 | 1.0233 |
| 3 | control: cube, 4 rounds | 1.0002 to 1.0009 | 1.0005 | 1.0000 | 1.0000 |
| 3 | control: structures, 5 rounds | 0.989 to 1.018 | 1.0005 | 0.9955 to 0.9984 | 1.0000 |
| 3 | control: 256 random inputs, 4 rounds | 0.974 to 1.001 | 1.0005 | 0.9988 to 1.0036 | 1.0000 |

Through the rate at _N_ = 3, the 4-round excess is 13.8 to 14.0 standard deviations at each seed, over 240,000 structures.  Replacing every phase with a random permutation of the block leaves the counts where they were, so the property belongs to the round's shape and not to the S-box.  One cube's count depends on its fixed blocks, which is why the cube rows spread wider than the structure rows, and with random phases the _N_ = 3 cubes read 6.20 to 6.65.  At _N_ = 3, the 5-round control through the rate is below 1 at all three seeds, the largest shortfall being 2.7 standard deviations, which is inside the program's tolerance.

**At full width, the two rates and the doubling are sampled on the real permutation.**  The event itself has probability near 2^−112 and cannot be sampled.  The figures are from 2^28 pairs through rounds 14 and 15, the two rounds a 2-round instance runs.

| what was counted | count | predicted | over a random permutation |
| --- | --- | --- | --- |
| step 1, zero bytes of `D` | 16,776,925 | 16,777,216.0 | |
| step 1, columns of `D` that are all zero | 0 | 0 | |
| step 2, zero bytes of an active block's output | 267,392,229 | 267,386,898.2 | |
| sets of 1 zero byte in one block, 2 rounds on | 535,823,029 | 535,822,336.0 | 2.00 |
| sets of 2 | 31,338,761 | 31,334,520.0 | 3.98 |
| sets of 3 | 1,137,938 | 1,140,173.1 | 7.94 |
| sets of 4 | 28,396 | 28,893.2 | 15.6 |
| sets of 5 | 569 | 540.7 | 33.4 |
| sets of 6 | 10 | 7.7 | 82 |

The sets overlap, so the program tests separate events instead.  Pairs whose `D` has 0 to 3 zero bytes match the MixColumns weight distribution to 0.2%, and pairs with 4 number 90 against 108.5.  For each such count `k`, the blocks with `m` further zero bytes match a binomial count wherever at least 25 are predicted.  An earlier draw of 2^26 pairs at seed 1 had 83 blocks with exactly 5 zero bytes against 124 predicted, with every tested count in tolerance.  The fresh draw above has 509 against 496.

**The full-width figure is the product formula, an extrapolation.**  With the sampled rates, it gives 2^−112.42 for all 16 bytes of one block.  The doubling per byte is seen through 6 bytes and assumed through 16.

**Through the rate, a caller sees `s` = 16 − `C` of the 16 bytes.**  An inactive block makes them zero, and an active one is taken to make them zero with a random permutation's probability 2^(−8`s`).  So the count is 1 + ε times a random permutation's, with ε the factor above times 2^(−8`C`).  Each pair gives 16 events, one for each `w`.  The pairs are those for an excess of 3 standard deviations.  At 3 rounds, 2^`n` inputs that differ in one block give 2^(2`n` − 1) pairs, and at 4 rounds, a structure of 256 inputs gives 127.5 pairs for each input.

| `C` | ε at 3 rounds | queries at 3 rounds | ε at 4 rounds | pairs at 4 rounds | queries at 4 rounds | generic bound |
| --- | --- | --- | --- | --- | --- | --- |
| 2 | 2^−0.05 | 2^56.6 | 2^−0.42 | 2^112.8 | 2^105.8 | 2^128 |
| 4 | 2^−16.05 | 2^64.1 | 2^−16.42 | 2^128.0 | 2^121.0 | 2^256 |
| 6 | 2^−32.05 | 2^72.1 | 2^−32.42 | 2^144.0 | 2^137.0 | 2^384 |
| 8 | 2^−48.05 | 2^80.1 | 2^−48.42 | 2^160.0 | 2^153.0 | 2^512 |

**At 3 rounds, one structure is enough at every capacity.**  The 3-round columns above are for inputs that only differ in one block.  Chosen as preimages, a structure of 256 inputs holds 32,640 pairs and 16 positions, so about 2040 agreeing pairs.  Each shows a caller 16 − `C` zero bytes, where chance expects less than 2^−44 of one such pair even at `C` = 8.  That is 256 queries, and the excess is large enough to be firm at every capacity.

**Only the `C` = 2 row is firm.**  There the excess is 75% at 4 rounds, which survives a small error in the probability taken for an active block.  At `C` = 4, 6, and 8, the excess is 2^−16 or less, so those rows hold only if the last phase matches a random permutation that closely on dense differences, and nothing measured can confirm that.  The reduced-width counts through the rate test the same step at an excess of 0.8% and 2.3%.

**What follows from it, and what does not.**  The property is a distinguisher on a 3-round instance at every capacity, and on a 4-round instance at `C` = 2, at a cost below the generic bound.  [SPEC.md](../SPEC.md) counts both toward its attack reach, which is 3 at `C` = 4, 6, and 8 and 4 at `C` = 2, and on 2026-11-13 it set `R*` at 8 for every capacity.  The rows for `C` = 4, 6, and 8 at 4 rounds do not count there, being unconfirmed.  No extension of this property to 5 rounds is known, and the controls one round later read as a random permutation does, but only this one construction was tried.  The exchange relation of the same family, and the divisibility properties, are not measured here.

The commands are in [RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 7.

## Findings: PractRand statistical smoke test of the duplex PRNG

These findings are from 2026-11-14.

`duplex-prng-stream.cpp` emits the duplex's PRNG usage (fixed seed, repeated full-rate squeeze) to stdout.  The results below piped it into PractRand's `RNG_test stdin64 -tf 2 -te 0 -tlmin 256MB -tlmax 16GB -multithreaded`.  PractRand is an external tool, and `run-research.sh` does not run it:

| configuration | result |
|---------------|--------|
| `-C 4 -r 8` (the `castella` defaults, a claimed instance) | no anomalies in 770 test results through 16 GiB |
| `-C 4 -r 3` (minimum constructible rounds, unclaimed) | no anomalies in 770 test results through 16 GiB |
| `-C 2 -r 3` (the largest rate at minimum rounds, unclaimed), with `-tlmax 256GB` | no anomalies in 915 test results at 256 GiB, after one "unusual" at 8 and 16 GiB |

The `-C 2 -r 3` stream is the weakest one the program can emit, since `C` = 2 squeezes 14 of the 16 blocks per permutation.  It flagged `[Low8/64]DC6-9x1Bytes-1` as "unusual", PractRand's lowest flag, at 8 GiB (p = 1 − 1.5e-3) and at 16 GiB (p = 1 − 1.1e-3), among 732 and 770 results.  The run was extended to 256 GiB to separate a bias from chance, since a bias grows with the data.  The flag was gone at 32 GiB and stayed gone at 64, 128, and 256 GiB, so it reads as chance.  The stream is deterministic, so a rerun shows the same two flags.

This is a **smoke test only**.  Passing means nothing cryptographically (any decent non-cryptographic PRNG also passes PractRand), but a failure at 3+ rounds would have meant everything.  It runs ~2.3 s/GiB on this machine and peaks at 0.6 GiB, and a larger `-tlmax` gives more coverage.

## Findings: minimum active S-boxes in `Castella::permute`

These findings are from 2026-07-02.

`permute-min-active-sboxes.py` computes the minimum number of differentially active AES S-boxes over _r_ rounds of `Castella::permute`, using PuLP 3.3.2 to drive HiGHS, falling back to the bundled CBC where highspy is not installed (`--solver` overrides both).  _N_ is the number of state blocks, _r_ the number of Castella rounds, and _a_ the number of AES rounds per Castella round (`Castella::AES_NUM_ROUNDS`).

### Model and assumptions

* The model is a byte-level truncated-differential MILP (in the style of Mouha, Wang, Gu, and Preneel, Inscrypt 2011).  Each state byte carries one binary activity variable per layer, and byte values are abstracted away.
* SubBytes preserves activity patterns, and every active byte entering an S-box layer counts as one active S-box.
* ShiftRows and `simd_transpose` are byte permutations, modeled by re-indexing.  The block byte layout is AES column-major (byte index = 4·col + row), matching `aesenc` semantics.
* MixColumns is modeled by its differential branch number 5 (MDS) plus invertibility, so an active column has a nonzero input, a nonzero output, and at least 5 active bytes in total.
* Round constants cancel in XOR differences, so the results are independent of the round constants.
* The model is a relaxation.  Every real differential characteristic maps to a feasible activity pattern, but not every feasible pattern is realizable.  The optimum _A_ is therefore a **lower bound** on the active S-boxes of any characteristic.  The step from that count to DP(characteristic) ≤ 2<sup>−6·A</sup> multiplies S-box probabilities (the AES S-box's maximum differential probability is 2<sup>−6</sup>), which is exact on average over independent round keys.  `Castella::permute` has fixed constants instead, so the count is proven and the probability is an estimate under that assumption.  The same counts give the linear-trail estimate, a correlation of at most 2<sup>−3·A</sup>.
* These bounds cover **single characteristics only**.  They say nothing about differential clustering, rebound/start-from-the-middle attacks, invariant subspaces, or other structural distinguishers, so they are a necessary but not sufficient condition for security.
* Validation: with one Castella round, the model reproduces the known AES bounds (1, 5, 9, 25 active S-boxes for 1–4 AES rounds).

### Results

**Read the status column before using any value.**  Only a _proven_ optimum is a lower bound on the active S-box count, and only a lower bound yields a valid DP bound.  A solver that stops on its time limit holding a feasible solution reports an **incumbent**, which is an _upper_ bound on the minimum, since it says a pattern that cheap exists, not that nothing cheaper does.  The tables mark them as follows:

* A **bold** value is proven optimal (the solver closed its duality gap), which yields a valid DP bound.
* A value marked ≤ _n_ is the best known incumbent, **not proven**, which on its own yields no DP bound (below says where a floor comes from instead).
* A value marked _m_ … ≤ _n_ is bracketed, where _m_ is the solver's dual bound (a **proven** lower bound, so it does yield a DP bound) and _n_ the incumbent.  A dual bound is valid whether or not the gap ever closes, so it is worth recording from a timed-out run.

Every value below was re-derived on 2026-08-01/02 with PuLP 3.3.2.  Where a re-run found a _cheaper_ feasible solution than the previously recorded figure, the old figure is struck through, since it was never attainable as a minimum.  The _N_ = 16 column is **solved outright through _r_ = 8** with HiGHS, which refuted two more incumbents (243 → 234, 290 → 270) on the way.  _r_ = 7 and _r_ = 8 closed on a second attempt with a 6 h limit after being cut off at 2 h, and _r_ = 7 needed **2.1 h**, missing the earlier limit by 57 seconds.

Minimum active S-boxes with _a_ = 3 (the current `AES_NUM_ROUNDS`):

| _r_ | _N_=2 | _N_=4 | _N_=8 | _N_=16 |
|-----|-------|-------|-------|--------|
| 1 | **9** | **9** | **9** | **9** |
| 2 | **40** | **45** | **45** | **45** |
| 3 | **59** | **66** | **91** | **129** (was ~~133~~) |
| 4 | **80** | **90** | ≤ 135 | **165** (was ~~225~~) |
| 5 | **101** | **114** | ≤ 182 | **234** (was ~~243~~) |
| 6 | — | — | — | **270** (was ~~290~~) |
| 7 | — | — | — | **354** |
| 8 | — | — | — | **390** |

Minimum active S-boxes for _N_ = 16, varying _a_:

| _r_ | _a_=2 | _a_=3 | _a_=4 |
|-----|-------|-------|-------|
| 1 | **5** | **9** | **25** |
| 2 | **25** | **45** | **50** |
| 3 | **105** | **129** (was ~~133~~) | ≤ 75 |
| 4 | ≤ 200 | **165** (was ~~225~~) | ≤ 100 |
| 5 | ≤ 450 | **234** | ≤ 125 |
| 6 | ≤ 340 | **270** | — |
| 7 | — | **354** | — |
| 8 | — | **390** | — |

Two cells were **refuted** rather than merely left unproven.  At _N_ = 16, _a_ = 3, CBC found feasible patterns with 129 active S-boxes at _r_ = 3 and 165 at _r_ = 4, below the 133 and 225 previously recorded as optima.  The SAT model in `permute-trail-search.py` confirmed both independently, reproducing the activity patterns and instantiating each at the bit level into a real characteristic (weight 903 and 1154, each re-verified against the AES DDT).  A characteristic that exists is not a modeling artifact, so the old figures cannot have been minima.

The likely cause is historical.  Before commit 415bea8 (<q>Report only a proven optimum as optimal</q>), the script printed `optimal` for any run that ended holding an incumbent, because PuLP rewrites `prob.status` to `Optimal` on a time-limit stop and records the distinction in `sol_status` alone.  So the values recorded then were incumbents mislabeled as optima.  That error runs in the unsafe direction because an inflated _A_ makes the bound 2<sup>−6·A</sup> look **stronger** than reality.

Re-verification is one-directional.  A re-run that returns a value _below_ the recorded one refutes it, while one that returns a value _above_ it (as at _N_ = 16, _a_ = 3, _r_ = 5, where this machine reached only 293 against the recorded 243) proves nothing either way, since both are upper bounds.  Cells marked ≤ that were not refuted are therefore <q>unconfirmed</q>, not <q>wrong</q>.

### Conclusions

* For _N_ = 16 with _a_ = 3, two rounds already bound every characteristic below 2<sup>−270</sup>, past the 2<sup>−256</sup> threshold.  The former <q>three rounds give 2<sup>−798</sup></q> is withdrawn with the refuted _A_ = 133.  **_r_ = 3 has since been solved outright** at _A_(3) = **129**, proven optimal in 1.2 h, so DP ≤ 2<sup>−774</sup>.  Closing it under CBC took the `gapAbs` trick below, while under HiGHS the same cell closes in 16 s with a 0% gap.  HiGHS closes _r_ = 4 through 8 too, at _A_ = **165**, **234**, **270**, **354**, and **390**, so DP ≤ 2<sup>−990</sup>, 2<sup>−1404</sup>, 2<sup>−1620</sup>, 2<sup>−2124</sup>, and 2<sup>−2340</sup>.
* Superadditivity, _A_(_a_+_b_) ≥ _A_(_a_) + _A_(_b_), is structural rather than empirical.  It holds because `P` is a bijection, so a longer trail restricts to two shorter ones with nonzero input differences over disjoint S-box layers.  **The solves have made it obsolete through _r_ = 8, which covers every shipped round count, and the record of how loose it was is worth keeping.**

  It gave _A_(4) ≥ 138, _A_(5) ≥ 174, _A_(6) ≥ 258, _A_(7) ≥ 294, and _A_(8) ≥ 363 against solved values of **165**, **234**, **270**, **354**, and **390**, which exceed them by 20%, 34%, 5%, 20%, and 7%.  It remains the only source above _r_ = 8, where it composes solved values with each other (for example _A_(9) ≥ _A_(4) + _A_(5) = 399 and _A_(16) ≥ 2·_A_(8) = 780), and the right fallback whenever a cell will not close.
* **The objective is integral, and exploiting that closed _r_ = 3 under CBC.**  It sums binary variables, so the optimum is a whole number, and the incumbent is provably optimal as soon as the dual bound exceeds incumbent − 1.  Passing `gapAbs = 0.99` lets CBC stop there, and the script always passes it.

  Without it, a 90-minute run reached a dual bound of only 127.554 against an incumbent of 129 and reported `NOT proven`, and with it the same instance closed in 72 minutes.  Run-to-run variance contributes too (the successful run reached 127.99 at 71 min), so treat this as a large improvement rather than a precise speedup.  HiGHS derives the same fact itself, printing <q>Objective function is integral</q>, and closes every cell with a 0% gap, so the trick is CBC-specific in practice.
* **A dual bound that will not move is evidence about the solver at least as much as about the problem.**  Under CBC, the dual bound decayed with depth, reaching 98% of the incumbent at _r_ = 3, 57% at _r_ = 4 (93.9 against 165, beaten by the superadditive 138), and under 5% at _r_ = 6 (**13** against 290, beaten by 258).  This section once read that decay as structural, each extra round adding layers to a relaxation already struggling, and concluded that above _r_ = 3 no time limit would let the solver contribute anything.

  **The conclusion was true and the explanation was false.**  No time limit would have changed it, but a different solver did, immediately.  HiGHS proves _r_ = 3 in 16 s against CBC's 1.2 h, single-threaded and with a 0% gap, and then closes _r_ = 4, _r_ = 5, and _r_ = 6, which CBC never reached at any limit.  The decay was CBC's branch-and-bound on this constraint structure, not a property of the model.

  The *procedural* half survives.  Where a solve is genuinely out of reach, the dual bound and superadditivity do not dominate each other, so record both and take the maximum, which at _r_ = 7 favors the solver (321 vs. 294) and at _r_ = 8 favors superadditivity (280 vs. 363).  `permute-min-active-sboxes.py` reports only what its own instance proves, so where superadditivity is the better floor the script's printed interval is the weaker one.
* **Under CBC neither the incumbent nor the dual bound's trend predicted the finish.**  At _r_ = 3, the incumbent sat at 129 from 15 min on, while the dual bound climbed 12.6 → 71.4 → 93.1 → 103.5 → 110.3 → 126.6, flat for thousands of nodes and then stepping when a cut round landed.

  Its rate fell from ~3.45 per 5 min through 55 min to 0.92 over the next 35, so a linear extrapolation through the end of a gap is optimistic.  The incumbent was also flat at _N_ = 16, _r_ = 4 from 30.0 to 55.0 min, and at _N_ = 8, _r_ = 4 from 10.0 to 55.0 min, which says nothing about whether more time would prove the cell.  Nor is incumbent quality monotone in difficulty, since the CBC _r_ = 5 run reached only 293 where the harder _r_ = 6 run reached 290.
* The transpose is a stronger mixing layer than its branch number (2) suggests.  At _N_ = 16, the count reaches a proven 45 after two rounds against 40 at _N_ = 2, and _r_ = 3 is a proven 129 against a proven 59 at _N_ = 2, better than a factor of two on the same round count.  The growth from 45 to 129 across one round, both ends solved optima, is steeper than the withdrawn <q>~90 active S-boxes per round</q>, which rested on the refuted 133 and 225.
* The small-_N_ columns are proven through _r_ = 5 and grow almost linearly, by increments of 19, 21, and 21 for _N_ = 2 (40 → 59 → 80 → 101) and 21, 24, and 24 for _N_ = 4 (45 → 66 → 90 → 114).
* _a_ = 4 looks **worse** than _a_ = 3 beyond _r_ = 2 despite 33% more AES work, since its incumbents follow exactly 25·_r_ (25, 50, ≤ 75, ≤ 100, ≤ 125).  The AES 4-round <q>hourglass</q> trail (1 → 4 → 16 → 4 → 1 active bytes) re-concentrates to a single byte before every transpose, so the transpose never engages.  The number of AES rounds between transposes must not allow cheap trails to exit narrow (in particular, not a multiple of 4).  The mechanism is structural and the closed form has held at every round count measured, but _r_ ≥ 3 here is unproven, so this is a strong regularity rather than a theorem.
* _a_ = 3 avoids this because its cheapest trail (4 → 1 → 4) exits with a full active block, which the byte transpose scatters into all 16 blocks.
* Since a transpose costs much more time than an AES round, configurations should be compared at equal _r_ (equal transposes).  **The equal-AES-budget comparison this section used to make is withdrawn.**  It set _a_ = 2 at _r_ = 6 (340) against _a_ = 3 at _r_ = 4 (225) as a wash per transpose (≈56.7 vs. ≈56.3), and both operands have since failed.  225 is refuted (≤ 165, ≈41.3 per transpose), and 340 is an unconfirmed incumbent this machine could not reach (it got 452), with no proven pair at a 12-AES-round budget to replace them.  `AES_NUM_ROUNDS` = 3 rests instead on the _a_ = 4 hourglass argument and the proven equal-transpose lead over _a_ = 2 through _r_ = 3 (9, 45, and 129 against 5, 25, and 105).
* The claim the round-count argument actually rests on is untouched.  At _N_ = 16, _a_ = 3, two rounds give a **proven** 45 active S-boxes, hence DP ≤ 2<sup>−270</sup>, past the 2<sup>−256</sup> threshold.  That cell was re-proven optimal three times over (at _N_ = 4, _N_ = 8, and _N_ = 16) during the 2026-08-01/02 re-derivation.
* Activity growth beyond _r_ = 2 at _N_ = 16 now rests on solved values through _r_ = 8, and the trail-search section traces the imported patterns behind them.  The earlier <q>growth flattens after _r_ = 4 (225 → 243)</q> reading is withdrawn with its inputs.
* These results do not change the round-count recommendations for adversarial settings, which are driven by structural attacks that active-S-box counts do not address.

### Reproducing

**The commands live in [RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 2**, with the `-t` budget, the measured solve time, and the expected status for every cell of both tables above, and its § 1 carries the `~/.venvs/pulp` recipe they all need.  This section keeps only what *reading* the results takes.

The validation must print 1, 5, 9, and 25 active S-boxes, the published AES bounds for 1–4 rounds.  Blocks are independent within one Castella round, so _r_ = 1 is pure AES:

```bash
for a in 1 2 3 4; do python3 permute-min-active-sboxes.py -N 16 -a "$a" -r 1; done
```

#### Dependencies

Python 3, [PuLP](https://pypi.org/project/PuLP/) (which bundles the CBC solver and needs no license), and [highspy](https://pypi.org/project/highspy/).

**Install highspy because it is not optional in practice.**  It is the default when importable, and on this model it is the difference between a solved column and an unsolved one.  _N_ = 16 at _r_ = 3 proves in **16 s** where CBC needs 1.2 h, and _r_ = 4 through _r_ = 8 close only under HiGHS.  `--solver cbc` forces the bundled solver.  PuLP, not the solver, is what forces a virtual environment, since it has no Arch package and pip will not install into the system Python, whereas HiGHS *is* packaged there (`highs` plus `python-highspy`).

#### Processing the results

None is needed.  The script prints the finished table directly, and unlike the benchmark programs it leaves no raw files in `results` to post-process.  Redirect stdout to a file to keep a record.

#### Interpreting the results

* `min active S-boxes` (_A_) is the model optimum **only when the status column says `optimal`**, and then it is a proven lower bound on the number of active AES S-boxes in every differential characteristic through _r_ rounds.  (The byte-level model is a relaxation of reality, as the assumptions above say, which only makes the bound conservative.)  On a `NOT proven` row the same column holds an incumbent, which bounds the minimum from the opposite side and yields no security statement, and the results tables above mark those with `≤`.
* `DP bound` = 2<sup>−6·A</sup> on an `optimal` row, and 2<sup>−6·lo</sup> from the dual bound `lo` on a bracketed one, meaning that no differential characteristic through _r_ rounds has probability greater than this.  The same _A_ bounds linear trails: correlation ≤ 2<sup>−3·A</sup>.
* The `status` column is what makes a row trustworthy:
    * `optimal`: the value is exact and proven.
    * `NOT proven; A in [lo, incumbent] -- DP bound is from the lower end`: the solver hit its time limit holding a trail with `incumbent` active S-boxes and a proven lower bound `lo`.  The incumbent is an upper bound on the minimum and **must not** be used as a security bound, but the row's DP bound comes from `lo` and is valid.  Re-run with a larger `-t` to close the gap.
    * `NOT proven; incumbent is an upper bound only`: the same without a usable lower bound, so the row has no DP bound (`n/a`).  Re-run with a larger `-t`.
    * `no integer solution found, but A >= lo is proven`: no trail was found, but the lower bound still gives a valid DP bound.
    * `<solver status>; no integer solution found`: nothing usable, so re-run with a larger `-t`.
* _A_ never decreases as _r_ grows (any longer trail contains a shorter one), so a slow row can be bracketed by its neighbors.
* For a _b_-bit claim against single-characteristic differential attacks, require 6·_A_ comfortably above _b_ (6·_A_ ≥ 256 is reached at _r_ = 2 for _N_ = 16, _a_ = 3).  These bounds do not cover differential clustering, rebound, or other structural attacks, so they are necessary but not sufficient for the round-count choice.

## Findings: bit-level trail search and clustering in `Castella::permute`

These findings are from 2026-07-19.

The MILP model above proves a **lower bound** on the number of active S-boxes, and hence an upper bound 2<sup>−6·A</sup> on any single characteristic's differential probability.  That bound is tight only if a real, byte-valued characteristic attains _A_ active boxes at the maximum S-box probability.  `permute-trail-search.py` closes that loop from the other side.  It searches for actual bit-level characteristics with z3, giving an **upper bound** on the best-trail weight, and with `--cluster` it enumerates the characteristics sharing one differential to measure clustering.

The notation is as above, plus _weight_, the −log<sub>2</sub>(DP) of a characteristic, which sums −log<sub>2</sub>(DDT-probability) over its active S-boxes.  Each AES S-box transition costs 6 bits (the one 2<sup>−6</sup> = 4/256 entry per DDT row) or 7 bits (a 2<sup>−7</sup> = 2/256 entry).  A weight-_w_ characteristic has DP = 2<sup>−w</sup>, and _w_ ≥ 6·_A_ always.

These runs are _N_ = 16, _a_ = 3.

### Model and validation

* **Two stages.**  Stage A rebuilds the MILP activity model as SAT and fixes the total active-S-box count to the proven MILP optimum _A_, yielding one minimal-weight activity pattern (blocking clauses enumerate further patterns).  Stage B instantiates one pattern at the bit level.  Each active byte is an 8-bit difference, an S-box transition is constrained to a nonzero DDT entry, MixColumns acts linearly over GF(2<sup>8</sup>), ShiftRows and the transpose re-index, and round constants cancel.
* **Two S-box encodings.**  `witness` (∃x: dout = S[x⊕din]⊕S[x]) is compact to build but nearly opaque to unit propagation.  `rows` (255 implications din = a ⇒ dout ∈ DDT-allowed(a)) is much larger but propagates well.  It is the only encoding that drives the _r_ = 1 minimization and cluster enumeration to completion.  It also reaches a first trail far faster than `witness` at every round count measured: 2.7 s of solver time against 3.9 min at _r_ = 2, 3.8 s against ~25 min at _r_ = 3, and ~5 s against a 30-minute timeout with no trail at _r_ = 4.

  **This reverses earlier advice.**  Under the earlier model, which pinned the free final-state activity in stage B, `rows` stalled at _r_ ≥ 2 and only `witness` found trails there, an artifact of the pin rather than a property of the encodings.  Solver-performance guidance is a measurement against a particular model, not a fact about the encodings, so re-measure it whenever the model changes.
* **Two cardinality encodings**, chosen per stage, with `--card-encoding` for stage A's active-S-box count and `--weight-encoding` for stage B's weight bound.  `pb` states each as one z3 pseudo-Boolean (`PbEq`, `PbGe`).  `totalizer` builds a truncated sorted-unary counter out of clauses and makes minimization incremental.  The counter is built once and each tighter bound is a single unit literal, so the solver keeps every clause it learned under the previous bound.

  Both default to `pb`, the better choice on stage A (see the results below), and the totalizer earns its place on `--cluster-shell` alone.  The flags are separate because the two stages stall for unrelated reasons.  Changing `--card-encoding` also changes *which* pattern stage A returns, and hence which trail stage B lands on, so a stage-B comparison has to hold it fixed.
* **Every reported trail is re-verified** in Python by propagating the model's input difference through the linear layers and checking each S-box transition against the DDT, and the recomputed weight must match z3's.
* **Self-tests** (`--self-test`, also run at startup) generate the S-box from the GF(2<sup>8</sup>) inverse plus the AES affine map, recompute the DDT (entries ∈ {0, 2, 4}, one 4 per row), and check that the value-level AES round reproduces hardware `aesenc(x, 0)` test vectors.

### Results

A bracket needs a **proven** _A_ for its floor, and every round count in the table below has one, since the _N_ = 16, _a_ = 3 column is solved outright from _r_ = 1 to _r_ = 8 (see the MILP section above).  **Superadditivity** (**_A_(_a_+_b_) ≥ _A_(_a_) + _A_(_b_)**, explained in the MILP conclusions) supplied these floors before the solves and is retained only above _r_ = 8.  It was loose everywhere it was checked, with the solved values 20%, 34%, 5%, 20%, and 7% above it at _r_ = 4 … 8.

| _r_ | AES rounds | _A_: proven floor … known ceiling | weight floor 6·_A_ | best trail found | bracket on best-trail weight |
|-----|-----------|-----------------------------------|--------------------|------------------|------------------------------|
| 1 | 3 | **9** (solved) | 2<sup>−54</sup> | **2<sup>−54</sup>** | closed — 54, proven optimal for its pattern |
| 2 | 6 | **45** (solved) | 2<sup>−270</sup> | **2<sup>−293</sup>** | [270, 293] |
| 3 | 9 | **129** (solved, was ~~133~~) | 2<sup>−774</sup> | 2<sup>−823</sup> | [774, 823] — ceiling from a shell enumeration at the descent's own cap |
| 4 | 12 | **165** (solved, was ~~225~~) | 2<sup>−990</sup> | 2<sup>−1121</sup> | [990, 1121] — ceiling from a shell enumeration at the descent's own cap |
| 5 | 15 | **234** (solved, was ~~243~~) | 2<sup>−1404</sup> | 2<sup>−1602</sup> | [1404, 1602] — from an imported MILP pattern, which stage A still cannot find, with the ceiling from a shell enumeration |
| 6 | 18 | **270** (solved, was ~~290~~) | 2<sup>−1620</sup> | 2<sup>−1855</sup> | [1620, 1855] — imported pattern, descent then enumeration, as at _r_ = 5 |
| 7 | 21 | **354** (solved) | 2<sup>−2124</sup> | 2<sup>−2446</sup> | [2124, 2446] — imported pattern, descent then enumeration, as at _r_ = 5 |
| 8 | 24 | **390** (solved) | 2<sup>−2340</sup> | 2<sup>−2690</sup> | [2340, 2690] — imported pattern, descent then enumeration, as at _r_ = 5 |

Every round count has both ends and every floor is **solved**, so the remaining width is entirely the trail search's: 350 bits at _r_ = 8, 322 at _r_ = 7, 235 at _r_ = 6, 198 at _r_ = 5, 131 at _r_ = 4, 49 at _r_ = 3, and 23 at _r_ = 2.  Every one of those ceilings has been through both a shell descent and a shell enumeration, so the widths are measured on the same footing.  The width grows smoothly with _r_ rather than jumping where the import takes over, which is mild evidence that the imported-pattern ceilings are no worse in kind than the searched ones.

Neither lever flattened that growth.  Between them, they took 18 to 37 bits off each round count fairly evenly, so the deepest round counts remain the loosest, with more trail there to be wrong about.  The _r_ = 4 width once read 325 against a superadditive floor of 828, and solving _A_(4) = 165 raised that floor to 990 and halved the apparent gap, which is what mistaking a loose floor for the trail's slack costs.  Every floor is far past 2<sup>−256</sup>.

The same search at narrower states reaches _r_ = 5 with its own pattern stage, where _N_ = 16 needs an imported one, and both narrow columns have **proven** floors:

| _N_ | _A_(5) | weight floor 6·_A_ | best trail found | bracket | gap per S-box |
|-----|--------|--------------------|------------------|---------|---------------|
| 2 | **101** (solved) | 606 | 705 | [606, 705] | 0.98 |
| 4 | **114** (solved) | 684 | 791 | [684, 791] | 0.94 |

These were the first bracketed _r_ = 5 results at any width.  They bound the narrow variants, not the shipped _N_ = 16 permutation.  The _r_ = 5 bullet below says what they establish about *why* _N_ = 16's own pattern stage fails there, and how an imported pattern has since bracketed _N_ = 16 too.

* **_r_ = 1: the byte-level bound is tight.**  A real characteristic attains weight exactly 54 = 6·9, with every one of the 9 active S-boxes taking its 2<sup>−6</sup> transition at once, and z3 proves no lighter trail exists in that pattern.  (This is the classic 3-round AES super-box.  Blocks do not interact until the first transpose, so _r_ = 1 is pure AES, and the search independently reconstructs the known result.)  The gap above the floor is **0**.
* **_r_ = 2: bracketed, not solved.**  The 45-box minimal activity pattern _is_ bit-level realizable, and so are the next seven stage A enumerates, since a `--patterns 8` sweep found a trail in every one.  The lightest characteristic found has weight **293**, an **upper bound** only, because proving it minimal is intractable.  So the best-trail weight lies in **[270, 293]**, with the found trail 23 bits above the floor across 45 boxes, 0.51 bits per S-box.

  **The ceiling came out of the cluster machinery, not the search proper.**  The single-pattern search reaches weight **302** (32 active boxes at 2<sup>−7</sup> and 13 at 2<sup>−6</sup>) in 2.7 s and stops.  Pinning that trail's input/output differential and asking for anything lighter that realizes it (`--cluster-shell K --weight-encoding totalizer`) returns a *different* characteristic in the same activity pattern, and keeps returning one as the cap is lowered.  Sweeping the cap is a weight bisection over the pinned differential:

  | weight cap | 270 | 275 | 280 | 285 | 290 | 292 | 293 | 294 | 296 | 297 | 302 |
  |---|---|---|---|---|---|---|---|---|---|---|---|
  | result | UNSAT | UNSAT | UNSAT | UNSAT | — | — | **293** | 294 | 296 | 297 | 298 |

  The four UNSAT ends are *completed* refutations, returning in 1.5–2.4 min, and the two dashes are 900 s timeouts.  So this differential's own lightest characteristic lies in **[286, 293]**, and 293 is the ceiling for the round count.  Like every reported trail it is re-propagated in Python and checked transition by transition against the DDT, so it is a genuine characteristic rather than a solver artifact, and the program's output says so.

  **The 293 arrived by a third route.**  The bisection above reaches 294 and stalls, because cap 292 times out.  The 293 came from an *enumeration* that asked the shell at cap 294 for 500 trails rather than one.  It never finished (133 trails in 6.1 h, `INCOMPLETE`, so no clustering figure), but it returned **five characteristics at weight 293** against 128 at the cap.  A one-shot probe at cap 293 confirms it directly in **3.8 min**, and that probe is the reproducible command.

  The lesson generalizes past this cell.  A probe that asks for one trail accepts the first assignment the solver offers, and z3 offers the heaviest the bound allows, so asking the *same* bound for many trails reaches lighter ones than tightening the bound does.  The 293 sat inside a shell the bisection had already satisfied.

  **Seed sweeping does not reach the ceiling.**  Sweeping `--random-seed` over 21 seeds at `--patterns 32` produced **672 realizable trails spanning 297–315**, and none fell below **297**, three bits above the bisection's 294 and four above the enumeration's 293.  So diversifying which pattern and which assignment the search reaches first cannot substitute for working a pinned differential, which at _r_ = 2 is strictly the stronger lever.  At _r_ = 3, by contrast, the same sweep shape did move the ceiling.

  **The cost asymmetry inverts here.**  Everywhere else in this section, finding a trail is cheap and refuting one is out of reach.  With the differential pinned, it is the other way round.  Every refutation above completed in about two minutes, while the satisfiable probes nearest the true minimum time out: 296 is satisfied in 5.5 s, 294 in 2.1 min, 293 in 3.8 min, and 292 and 290 not at all.  The hard band sits *at* the minimum, in both directions, the ordinary shape of a solver phase transition, which the unpinned instance never gets close enough to show.

  **The failed minimizations were failures to find, not only to refute.**  Every request for anything lighter than 302 through the *minimization loop* has returned `unknown`, under `witness` after up to 60 min, under `rows` after 30 min, and under a totalizer weight bound after 30 min (`unknown: canceled`, with weight 302 standing each time).

  This section used to explain that as refutation across 45 coupled S-boxes being out of reach, and **both halves of that are now contradicted**.  The lighter trails live in the same pattern the minimization was working on, so the step it failed on (is there anything of weight ≤ 301?) was *satisfiable*, and z3 still returned `unknown` after 1800 s.  And once the differential is pinned, refutation is in reach, as the four completed above show.

  What distinguishes the two is **how the bound is presented**.  The minimization loop tightens one persistent solver bound by bound, while each probe above builds a fresh instance with its bound in place from the start.  A controlled A/B in the clustering section below isolates that mechanism to a single variable.  The ceiling is a statement about that limit, not about the trail.

  The weight-302 trail itself comes from a single activity pattern under `--no-minimize` with the `rows` encoding.  Earlier runs reached weights 315, 314, and then 313, all under the model that pinned the free final-state activity in stage B.  Dropping that pin widened the search space rather than narrowing it, so those trails remain valid.

  **The encoding matters far more than the pattern.**  An 8-pattern `witness` sweep (`--no-minimize`, ~3.5 min per pattern) returned 315, 315, 315, 314, 314, 314, 314, and 312, a spread of 3 bits across ~28 min of solving whose best is still 10 bits heavier than what `rows` reached on the *first* pattern alone in 2.7 s.  Which trail a given run reaches is solver luck, and only the bracket is a result.

  **The same caution applies to _where_ a trail lives.**  Every minimal _r_ = 2 activity pattern stage A produced, in all 40 enumerated, enters through exactly one active block carrying exactly 4 active bytes, one column after ShiftRows.  That part is structural, forced by the branch-number constraint.  *Which* block is not, since fixing z3's `random_seed` to 0–7 moved it to blocks 11, 8, 10, 5, 14, 14, 7, and 9.  Successive `--patterns 1` runs land on block 11 only because the default variable ordering is deterministic, so the printed input difference says nothing about the permutation's structure beyond that single-column shape.
* **_r_ = 3: both ends moved, to [774, 823], and the floor is solved.**  This round count used to report [798, 928] on a 133-box pattern.  The MILP re-derivation refuted _A_ = 133 (a feasible 129-box pattern exists), so 6·_A_ = 798 was never a lower bound.  The floor is now the proven optimum _A_(3) = 129, giving a sound weight floor of 774, 24 bits below the withdrawn 798.

  The ceiling moved in the same direction.  Asking the trail search for the smaller pattern directly (`-A 129`) produced a realizable trail of weight **903** in 7.6 s of solver time, lighter than the 928 that stood before, so a cheaper activity pattern exists and carries a cheaper characteristic.  The historical trails on the 133-box pattern remain valid characteristics (`witness` reached 928 in ~25 min, `rows` 929 in 3.8 s), but through a non-minimal pattern.

  **Sweeps then took the ceiling to 891, 846, and 841.**  All eight minimal 129-box activity patterns stage A enumerates are bit-level realizable, with weights 903, 903, 901, 895, **891**, 902, 901, and 897 (19 min wall, 865 MB, ~10 s of solving each).  Raising the request to `--patterns 16` and sweeping `--random-seed` over 0–7 (eight processes in parallel, ~35 min wall) produced **128 trails, every one realizable**, the lightest weight **846** at seed 0, pattern 12, which a rerun reproduced exactly.

  A wider sweep, `--patterns 32` over fresh seeds 8–16 (nine processes, ~5.5 h wall), produced a further **288 realizable trails**, the lightest weight **841** at seed 11, pattern 13.  It used fresh seeds because stage A enumerates from the first pattern each time, so re-running a known seed spends 16 patterns of repeated work to reach 16 new ones.  Across both sweeps, **416 trails** stand at this round count, spanning 841–903.

  **A shell descent, not a sweep, then took the ceiling below 841.**  Pinning seed 11 pattern 13's own input/output differential and re-asking for a lighter characteristic (`--cluster 1 --cluster-shell K`, with `K` driven negative) walked it down through 840, 838, 834, 829, 827, and 825 to **824**, each DDT-verified.  Below that, the descent stops hard.  Caps 823, 821, 820, 819, 817, and 816 all returned `unknown`, 820 after the full 14,400 s, while cap 791 came back UNSAT with the shell **complete**, so this differential provably admits nothing lighter than 792.

  **A shell _enumeration_ at the descent's own cap then produced a weight-823 characteristic, the current ceiling.**  This is the cleanest demonstration in this document of what a timeout is worth.  The descent had asked cap 823 directly, twice, and got `unknown` both times, yet a trail of exactly that weight existed all along, and re-asking the *already satisfied* cap 824 for more answers found it as one of five.  The boundary is now (821, 823], and 822 has never been asked.

  Two things in the sweep distribution matter more than the 49 bits.

  **The weights are heavily bunched at the top.**  21 of the first 128 landed on exactly 903 and 41 at 900 or above, against 7 below 870, and the wider sweep reproduced the shape, with 16 of its 288 below 870.  Left alone, z3 keeps returning the same heavy assignment, as the cluster enumeration also shows, so every lever that has moved this ceiling worked by escaping that bunching rather than by searching harder.  That is also why minimization cannot get there, since from a 903 start, reaching 841 means 62 successive refutations, while a different seed lands near it in ~10 s of solving.

  **And the pattern count keeps paying.**  The first sweep's winner was pattern 12 and the second's pattern 13, three of the original eight per-seed bests came from patterns 9, 10, and 14, and **stage A never ran out of patterns here**, since all nine of the later seeds delivered the full 32 requested.  At _r_ = 4, stage A is the binding constraint, but here the request itself is, so raising it is the cheap lever and it has not saturated.
* **_r_ = 4: the old bracket never contained the answer.**  This round count used to report [1350, 1573] on the 225-box pattern.  The MILP re-derivation refuted _A_ = 225 (a feasible 165-box pattern exists), and running the trail search at `-A 165` produced a realizable characteristic of weight **1154** in 4.5 s of solver time, **below the old bracket's lower endpoint of 1350**.  So the old figure was not a conservative floor since improved upon but an interval the true value was never inside.

  The corrected bracket is **[990, 1121]**.  Its floor is from the solved _A_(4) = 165 (it read 828, from the superadditive _A_(1) + _A_(3) = 138, until that cell was closed).  Its ceiling is from a shell enumeration at the cap a descent had reached, over a trail the seed sweep found.  That sweep (`--patterns 16 --random-seed 0`–`7`, ~50 min wall, re-run 2026-10-19) produced 38 trails, five of them tied at **1151**.  Every pattern it found was bit-level realizable, so each yielded one trail.

  Pinning seed 2 pattern 11's differential then reached 1150 in 7.3 s, 1140 in 26 s of solving, and **1125** in 49.3 min, while caps 1115, 1100, 1070, and 1030 returned `unknown` and cap 990, the idealized floor itself, came back UNSAT with the shell **complete**.  The most informative failure is cap 1115, which timed out where 1125 succeeded.  **Enumerating the satisfied 1125 shell then returned seven trails at 1123, 1124, and 1125, so the ceiling was 1123** and the boundary (1115, 1123].  Both stood until the 2026-12-27 descent under z3 5.3.3 reached a satisfied cap of 1122, whose shell then gave up **1121**.

  A plain `--patterns 8` sweep had reached 1153 (1154, **1153**, 1153), and it reached only **3 of the 8 patterns requested**.  Stage A found the first three in 50 s, 45 s, and 16 s and then could not produce a *fourth* distinct 165-box pattern within 600 s.  Each enumerated pattern adds a blocking clause over all 3072 activity variables, and forbidding three assignments while still satisfying `PbEq(·, 165)` gets expensive fast at this width, so `--patterns N` is an upper request, not a promise.

  A bisection of the target between 129 and 165 at _r_ = 4 (`-A` 140, 150, 155, and 160) timed out in stage A at 900 s every time.  That narrows nothing, since a stage-A timeout is `unknown` rather than UNSAT, and only shows where the cliff sits, with 165 returning a pattern in 50 s.

  **The seed sweep shows that stage A, not the weight search, limits _r_ = 4.**  Seed 2 reached all 16 patterns requested, and the other seven hit a stage-A timeout after 3, 4, 0, 4, 2, 3, and 6, so one seed found sixteen and another none at all.  Yet all 38 trails landed in the 5-bit band 1151–1155, against a 63-bit spread at _r_ = 3, so *more seeds* would buy very little here.

  **That narrow band once led this paragraph to call the ceiling probably close, which was wrong.**  The shell descent later took 30 bits out of it without changing either the pattern or the seed.  A tight spread across seeds measures how little the *choice of pattern* moves the weight, and says nothing about the slack inside a single pattern's own differential, which is the axis that paid.

  The weight-**1573** trail on the 225-box pattern is still a genuine characteristic (three independent runs returned it, at 5.1 s, 5.9 s, and 5.9 s of solver time, 890 MB peak), but through a non-minimal pattern, so it bounds nothing that 1121 does not bound better.  It also records the widest encoding gap measured.  On that pattern, `witness` (`--patterns 1 --no-minimize -t 1800`) found **no trail at all**, giving up at the time limit while peaking at 6.38 GiB, whereas `rows` finished in under 3 min wall.

* **_r_ = 5: stage A finds nothing, and the wall is in a different place.**  No run of stage A has ever returned a pattern at _N_ = 16, _r_ = 5.  The round count is bracketed anyway, because the pattern no longer has to come *from* stage A (see the resolution at the end of this bullet).  At _r_ ≤ 4, stage A returns an activity pattern in under a second at _r_ = 3 and about half a minute at _r_ = 4.  At _A_ = 243, stage A itself gave up (`unknown: timeout`) after 30 min, and again on a rerun with `-t 3300`, so neither run reached the bit level.

  The 2<sup>−1458</sup> this paragraph used to quote as the surviving floor is not one, because 243 is an unconfirmed incumbent.  The floor that does survive is the solved _A_(5) = 234, i.e., 2<sup>−1404</sup> (it read 2<sup>−1044</sup>, from the superadditive _A_(2) + _A_(3) = 174, until HiGHS closed that cell).  So while the pattern had to be found here, this round count had a floor and no ceiling.

  This failure differs from the old _r_ = 4 `witness` failure, where the pattern existed and could not be realized in the time given.  Here the search never got a pattern to try.  A larger `-t` aimed at stage B cannot help.

  **A smaller `-A` does not help either.**  At _r_ = 3 and _r_ = 4, asking for the right smaller target (`-A 129`, `-A 165`) turned an intractable search into a few seconds of solving.  Here five targets spanning the whole plausible window (`-A` 180, 195, 210, 225, and 240, straddling the superadditive floor of 174 and the incumbent 243) ran in parallel at `-t 900`.  **All five gave up in stage A at exactly 900 s**, indistinguishably from 243.  So the wall does not move with the cardinality's *value*, and `--encoding` cannot be the variable, since it only affects stage B.  Peak memory was 323 MB, but only because the run never reached stage B.

  **Nor does the cardinality encoding.**  `PbEq` over 3840 activity variables was the obvious suspect, a pseudo-Boolean that barely propagates where a totalizer would, so the totalizer was built and tried.  Stage A at _A_ = 234 still gave up, `unknown: timeout` at 3000 s after a 2.1 min model build, peaking at 1.04 GiB.  The same swap makes stage A **slower** on the patterns it already solves:

  | _r_ | stage A, `pb` (build + solve) | stage A, `totalizer` (build + solve) |
  |-----|-------------------------------|--------------------------------------|
  | 3 | 0.2 s + **0.8 s** | 34.8 s + **11.4 s** |
  | 4 | 0.3 s + **33.7 s** | 1.1 min + **timeout at 600 s** |

  So z3's pseudo-Boolean solver is *better* on this constraint, and whatever stalls stage A at _r_ = 5 is not cardinality propagation.  Size was never the objection either.  The _r_ = 5 counter is 1.82 M assertions but only 558 MB to build.  z3 hash-conses the shared literals, so the reflexive <q>totalizers are quadratic</q> objection is wrong here.

  **Nor is it search luck, so the failure is structural.**  z3's `random_seed` changes which satisfying assignment the search reaches first (at _r_ = 2 seeds 0–7 enter through blocks 11, 8, 10, 5, 14, 14, 7, and 9), so eight seeds are eight genuinely different trajectories.  Run in parallel at `-t 900`, **all eight gave up in stage A at exactly 900 s**, as the five `-A` targets did.  That eliminates four hypotheses at this round count: a larger `-t`, a different `-A`, a propagating cardinality encoding, and the search order itself.  A stage-A timeout is `unknown`, not `unsat`, so none of this bounds _A_(5) or shows that no pattern exists.  It bounds only these routes to finding one.

  **What the wall _is_ sensitive to is width.**  The same _r_ = 5 search at _N_ = 2 and _N_ = 4, at *proven* targets (_A_ = 101 and 114), returns an activity pattern in **0.3 s and 0.6 s** and a verified characteristic within 11 s more, giving the brackets [606, 705] and [684, 791] above.  So five Castella rounds is not intrinsically beyond stage A, but 16 blocks is.  The `PbEq` constraint spans 3840 booleans at _N_ = 16 (15 S-box layers × 256 bytes) against 480 at _N_ = 2, and the transpose couples them all, leaving no local structure to exploit.  With _r_ = 4, where stage A clears the same constraint three times and stalls on the fourth, this looks like one continuous difficulty in width and depth, not a cliff at _r_ = 5.

  **Resolution: import the pattern instead of searching for it.**  The MILP was solving the *same* combinatorial question all along, and HiGHS closes _A_(5) = 234 in **10.7 min**.  `permute-min-active-sboxes.py --dump-pattern` writes that solved activity pattern out, and `permute-trail-search.py --pattern-file` instantiates it, skipping stage A entirely.  The result is the **first _r_ = 5 characteristic at _N_ = 16**, weight **1633**, for a bracket of **[1404, 1633]**, a proven optimum at the lower end and a DDT-verified characteristic at the upper.  A shell descent over that same trail and an enumeration of the shell that descent stopped in have since tightened it to **[1404, 1602]**.

  The two programs are independent models, so the imported pattern is pinned into stage A's own constraints and required to be `sat` before it is instantiated.  That check would catch a disagreement between them, and it passes at _r_ = 1, 2, 3, and 5 through 8.

  **It costs 0.5 s, the sharpest measurement in this section.**  Stage A spends 900 s failing to *find* a pattern it can *verify* in half a second, the search/verify asymmetry of every result here in its most extreme form.  Stage A is no better at _r_ = 5 than before, and all four refuted levers stay refuted.  Only the pattern's source changed.

  The 1633 is one pattern's realizable weight, the best of nine `--random-seed` values (1633–1638, the winner at seed 5).  So it is neither proven minimal for that pattern nor minimal over the other patterns achieving 234 boxes, and lighter _r_ = 5 trails exist inside that very pattern.  The shell descent reached **1603**, 30 bits lighter, without changing pattern or seed, and enumerating the shell it stopped in, rather than probing below it, turned up a characteristic at **1602**.  Stage B needed **7.2 s** at seed 5 (5.9 s for the 1636 at seed 0), less than _r_ = 3's 8.2 s, which is the clearest evidence that the bit level was never the obstacle.

  **The same import then bracketed _r_ = 6, 7, and 8** at [1620, 1887], [2124, 2473], and [2340, 2725].  A shell descent and then a shell enumeration have since tightened all three to **[1620, 1855]**, **[2124, 2446]**, and **[2340, 2690]**.  The caveats and the division of labor are the same.  Every MILP closed proven-optimal, every imported pattern was realizable at bit level, and stage B took 7.6 s, 11 s, and 14 s respectively, so nothing about the difficulty grew where it was expected to.

  **The imported patterns are one structural family.**  Written as active S-boxes per layer, _r_ = 6 is `[4,16,4,1,4,16,4,16,64,16,64,16,4,16,4,1,4,16]`, and _r_ = 7 and _r_ = 8 are that exact sequence **extended**, by `[4,16,64]` and then `[16,4,16]`, while _r_ = 5 shares only its first 13 layers before diverging.  All four carry exactly **two** single-active-S-box waists, where the whole differential funnels through one byte.  So the MILP is finding one attack shape at every depth and paying for the extra layers, which is why _A_ grows by an alternating +36, +84, +36 rather than smoothly.

  **Seed sweeps are close to exhausted as a lever.**  Eleven or twelve seeds per round count moved the ceiling by 0 bits at _r_ = 6 and 2 at _r_ = 7, and produced a three-way tie at _r_ = 8.  The shell descent then moved _r_ = 6 by 30 bits, _r_ = 7 by 25, and _r_ = 8 by 20, over the very trails those sweeps had settled on.  Enumerating the shells it stopped in paid a further 2, 2, and 6.  The two levers are not substitutes, since seeds were spent and the shell still paid.

  **Each descent stopped at a satisfied cap, and enumerating that cap then bought a little more.**  Each cap named here is the lightest that came back `sat`.  The caps just below it that returned `unknown` bound nothing mathematically but show where to spend the next hour.

  * At _r_ = 5, the descent went 1633 → **1603** at _K_ = −30 and then stalled, cap 1593 timing out (as did 1573 and 1513).
  * At _r_ = 6, it reached **1857** at _K_ = −30, with caps 1842, 1827, and 1797 timing out.
  * At _r_ = 7, it stepped 2473 → 2463 → 2453 → **2448** at _K_ = −25, with cap 2423 timing out.
  * At _r_ = 8, it stepped 2725 → 2715 → **2705** at _K_ = −20, with cap 2685 timing out in a separate probe on 2026-08-06.

  **Enumerating each of those satisfied caps, rather than probing below it, gave up something lighter every time**: 1602, 1855, 2446, and 2690.  So the boundaries are **(1593, 1602]**, **(1842, 1855]**, and **(2423, 2446]**, and the ceilings in the table above are the enumerations', not the descents'.  The _r_ = 8 boundary has no measured lower end, because the 2026-12-27 descent that produced its ceiling stopped on a *satisfied* cap of 2698 rather than on a failure, and enumerating that shell then reached **2690**.

  Read the timed-out ends as the _r_ = 3 bullet above does.  Cap 824 timed out at 3600 s and then solved in 23.2 min at 14,400 s, and cap 823 timed out twice, once with the full 14,400 s, before an enumeration of the shell above it realized it.  A timed-out cap at these depths is as likely to be a budget artifact as a wall.

  **Underneath each boundary is a proven-empty region.**  Asking these same differentials for the *idealized floor itself* returns UNSAT with the shell **complete**, at caps 1620, 2124, and 2340 for _r_ = 6, 7, and 8, joining 791, 990, and 1404 at _r_ = 3, 4, and 5.  So nothing lighter than 1621, 2125, and 2341 realizes them.  Those are the only **proven** statements the bit-level search produces at this width, every other result here being a found trail or a timeout.  They are also cheap, each of the three returning in well under an hour on an imported pattern with no stage A.

  They say little, though.  From _r_ = 4 up, the completed cap *is* 6·_A_, so they prove only that the differential cannot **attain** the idealized floor, and the whole band from 6·_A_ + 1 up to the boundary is untested, 344 bits at _r_ = 8 (2341 to 2685).  Only _r_ = 3's sits above its own floor, at 791 against 774, and so rules out a genuine 17-bit band.

  **The difficulty is not monotone in the cap**, which makes both ends cheap and the middle expensive.  Far below the ceiling the instance is over-constrained and refutes in minutes, while ten bits below it the instance is nearly satisfiable and exhausts an hour.

The contrast is itself informative.  At _r_ = 1, the small, decoupled super-box lets every S-box hit its maximum simultaneously, so the bound is exact.  At _r_ ≥ 2, the transpose couples the boxes and driving the weight down to the floor becomes intractable, which is direct evidence that simultaneously maximizing many coupled S-box transitions is hard, the property a good diffusion layer should have.  Where a proven _A_ exists, a real trail cannot fall below 6·_A_ and none does.  So the DP bound the round-count argument uses (2<sup>−270</sup> at _r_ = 2) is conservative, and tightening a found weight toward its floor could only _raise_ the demonstrated margin.

The _r_ = 3 and _r_ = 4 rows show how that reasoning can go wrong.  Their trails sat above floors that were never valid, and at _r_ = 4 the first trail found after the correction is 196 bits _below_ the number this section used to publish as a lower bound.  Only a proven _A_ can correct a floor, whether solved directly or derived by superadditivity, and a found trail cannot.  That is why the corrected brackets at those round counts stayed wide until the MILP closed their floors and the shell levers had been spent on their ceilings.  Their conservatism is intact, with real trails 49 and 133 bits above the proven floors, but the margin they demonstrate is much smaller than the one previously claimed.

### Differential clustering (`--cluster`)

A single characteristic is not a differential, because DP(Δ<sub>in</sub> → Δ<sub>out</sub>) sums 2<sup>−weight</sup> over _all_ characteristics connecting the two differences.  For the weight-optimal _r_ = 1 differential, z3 enumerated the complete set within its activity pattern (proven complete by UNSAT):

| trail weight | meaning | count | contribution to DP |
|--------------|---------|-------|--------------------|
| 54 | all 9 boxes at 2<sup>−6</sup> | 1 | 2<sup>−54.00</sup> |
| 59 | 4 boxes at 2<sup>−6</sup> | 72 | 2<sup>−52.83</sup> |
| 62 | 1 box at 2<sup>−6</sup> | 6 | 2<sup>−59.42</sup> |
| 63 | all boxes at 2<sup>−7</sup> | 758 | 2<sup>−53.43</sup> |

* **837 characteristics** share this differential, and summing gives **DP = 2<sup>−51.8</sup>** against 2<sup>−54</sup> for the single best trail, a clustering gain of about **2.2 bits**.
* **The best trail is not the dominant contributor.**  The 72 weight-59 characteristics together (2<sup>−52.8</sup>) outweigh the single weight-54 optimum, and the 758 weight-63 characteristics add another 2<sup>−53.4</sup>.  This is the concrete reason a single-characteristic bound is _necessary but not sufficient_, which is that a swarm of mediocre trails can dominate one excellent one.  Here the effect is directly measured rather than assumed.
* **The gain is small and bounded.**  The two MixColumns layers of the super-box quantize the achievable count of maximum-probability (2<sup>−6</sup>) boxes to {0, 1, 4, 9}, which is _why_ the clustering stays near 2 bits instead of exploding.  Two bits against the per-two-round idealized margin of 270 is immaterial.

The measurement covers one differential within one activity pattern.  So 2<sup>−51.8</sup> is a lower-bound estimate of that differential's total DP (other patterns could contribute), and it is not the maximum over all differentials.  Which weight-54 differential the search lands on is a solver choice, and different ones cluster differently.  Under z3 4.16, the same command landed on a differential with 1048 characteristics summing to 2<sup>−51.66</sup>, and an earlier run under a different model reached one with 847 summing to 2<sup>−51.8</sup>, all the same picture within a tenth of a bit.

The figures above are from z3 5.3.3 on 2026-12-25, which took 4.3 min wall and 131 MB.  They reproduce only as long as z3's default variable ordering stays the same.  The 1048 had reproduced exactly on a 2026-08-01 rerun, and the move from z3 4.16 to 5.3.3 is what changed it, so the durable result is the 2 bits of clustering gain.  Pinning 4.16 in a virtual environment should return the 1048, by RE-DERIVATION-RUNBOOK.md § 3's recipe, though only the trail search has been checked that way.

It is a data point, not a proof of the differential-hull bound.  The maximum expected differential probability over many rounds remains out of reach of exact enumeration and is left to the security claim's margin.

**Above _r_ = 1 the clustering is still unmeasured, and `--cluster-shell` is how far it got.**  An unrestricted `--cluster` at _r_ = 2 is worse than no measurement.  In 1.3 h, it returned 15 characteristics at weights 310–315 against a defining trail of 302.  z3 returns *arbitrary* satisfying assignments rather than the light ones, so a partial enumeration misses exactly the terms that dominate the sum.  The resulting 2<sup>−309.25</sup> was below what the single known trail already gives.

`--cluster-shell K` restricts the enumeration to weight ≤ best + _K_, asking only for the dominant terms, and turns an UNSAT into <q>this shell is complete</q> rather than a lower bound of unknown quality.  It is validated at _r_ = 1, where the answer is known.  _K_ = 9 reproduces the full enumeration exactly (837 trails, 2<sup>−51.75</sup>), and _K_ = 5 isolates the first two levels (73 trails, 2<sup>−52.30</sup>), so 1.70 of the 2.25 bits of clustering gain comes from 73 of the 837 characteristics.

At _r_ = 2, the totalizer rescued the shell, the one place it earned its keep.  Under the `pb` weight bound, _K_ = 0, 4, and 8 each returned **zero** trails in 900 s, missing even the weight-302 trail that provably satisfies the constraints, so the bound made the instance harder rather than easier.  With `--weight-encoding totalizer`, the shells return trails, and working the cap downward, first by bisection and then by enumerating one shell, took the ceiling to 293 (see the _r_ = 2 bullet).

**It still gives no clustering figure, but one of the two obstacles was only the solver's shape.**  Every _r_ = 2 shell that *contains* anything reports `INCOMPLETE`, finding its one trail and timing out on the next `check()`, at 900 s and again at 3600 s.  The shells that complete are exactly the **empty** ones, capped below the differential's minimum and refuted in about two minutes, four times over.  That looks like an intrinsic asymmetry, precisely backwards for a DP sum, where every term is needed.  **It is not intrinsic.**  A controlled A/B at cap 296 over the same pattern and the same pinned differential, differing only in whether the solver is reused between trails, separates the two:

| enumeration shape | trails | outcome |
|---|---|---|
| one persistent solver (the default) | **1** | `unknown: canceled` on the next `check()`, 15.1 min |
| `--fresh-instances` | **8**, the whole request | 8.2 min, about 1.1 min each |

The two solvers are identical until the first trail is excluded, so at trail 2 they face the same logical problem, one blocking clause with nothing else changed.  One cannot solve it inside its 900 s limit, while the other averages 1.1 min per trail end to end, model rebuild included.  The clauses and phase saving accumulated while finding trail _k_ point into the region that trail _k_'s own blocking clause then excludes, and z3 does not discard them, so rebuilding the model is the thing that works, not overhead.  This inverts the usual incremental-SMT assumption, which is why `--fresh-instances` is a flag rather than the default.

The flag is sound and complete, not merely faster, and _r_ = 1 is where that is checkable because the enumeration closes there and a complete enumeration is order-independent.  The two shapes agree exactly, with the same 837 characteristics, the same histogram, and the same 2<sup>−51.75</sup>, each ending in UNSAT.  That run also prices the flag at **23×** (1.3 h against 3.3 min of enumeration under z3 5.3.3, where 4.16 measured 530×, 2.2 h against 14.3 s), so it is strictly worse wherever the incremental solver copes and is the only thing that works where it does not.

**The _r_ = 2 minimization failure resolves the same way.**  That bullet concluded, from runs that differed in several ways at once, that how the bound was presented separated a stalling minimization from a completing shell probe.  The A/B here changes exactly one thing and reproduces the effect, so the mechanism is measured for both.  **Presenting a constraint to a fresh solver beats adding it to a solver that has already searched under its negation**, whether the constraint is a weight bound or a blocking clause.

**What remains unbounded is the count, not the rate.**  Enumeration costs about 60 s per trail at cap 296 and about 2.8 min at cap 294, but no run has indicated where a shell ends, and a shell has to be exhausted for its sum to mean anything.  The longest attempt, 500 trails requested at cap 294 with six hours given, returned **133** and stopped on the clock.  A partial enumeration is worth nothing rather than a fraction of something.

At cap 296, all eight trails came back at weight **296**, and at cap 294, 128 of the 133 came back at **294**, in both cases the cap, although lighter characteristics provably realize the same differential.  z3 returns the heaviest assignment the bound allows, so the light terms that dominate the sum come out last, and a run stopped at 90% under-weights the result by an unknown margin.

**Clustering above _r_ = 1 therefore remains the one adverse-direction gap in this evidence.**  The gain is about 2 bits at _r_ = 1, no non-empty shell above it has been closed, and nothing measures how the gain grows.

The cap-294 run is nonetheless where the round count's **293** ceiling came from, since the five weight-293 trails among its 133 were lighter than anything the bisection had reached (see the _r_ = 2 bullet).  That is a ceiling result, not a clustering one, and it does not narrow this gap.

**Run at every other round count, the same trade paid every time.**  Each shell descent above ends at some cap it could not get below, and re-asking that *already satisfied* cap for 500 trails, with `--fresh-instances` and a 4 h limit, moved all six ceilings:

| _r_ | cap enumerated | trails returned | weight histogram | ceiling |
|-----|----------------|-----------------|------------------|---------|
| 3 | 824 | 5 | 823:1, 824:4 | 824 → **823** |
| 4 | 1125 | 7 | 1123:1, 1124:3, 1125:3 | 1125 → **1123** |
| 5 | 1603 | 2 | 1602:1, 1603:1 | 1603 → **1602** |
| 6 | 1857 | 7 | 1856:3, 1857:4 | 1857 → 1856 → **1855** |
| 7 | 2448 | 9 | 2447:2, 2448:7 | 2448 → 2447 → **2446** |
| 8 | 2705 | 5 | 2699:1, 2702:1, 2704:1, 2705:2 | 2705 → **2699** |

Three things in that table are worth more than the 1–6 bits each.  **The yield beat what _r_ = 2 predicted.**  There, 128 of 133 trails sat on the cap and only 5 fell below, about 4%, while here 1 of 5, 4 of 7, 1 of 2, 3 of 7, 2 of 9, and 3 of 5 did.  **The best trail arrived _last_ at three of the six**, since _r_ = 3, _r_ = 5, and _r_ = 8 were each still improving when the clock stopped them, which looked budget-limited.

**A 2026-08-08 re-run showed they were not.**  All six were re-run, _r_ = 3, 5, and 8 at a doubled 8 h budget and _r_ = 4, 6, and 7 at the original 4 h, and **not one ceiling moved**.  The longer runs returned 8, 5, and 10 trails whose best weights were 823, 1602, and 2699, exactly the figures already held, and the best no longer arrives last at _r_ = 3 or _r_ = 8 (trail 5 of 8, and 5 of 10, where only _r_ = 5 still ends on its best).

The three 4 h re-runs reproduced this table's histograms trail for trail, so under z3 4.16 the recipe was deterministic at that budget.  None of that makes the lever exhausted, since every shell is still `INCOMPLETE` and an `unknown` never bounds anything, but a longer budget is no longer a reason to expect movement.

**Under z3 5.3.3 the recipes no longer land on these trails, and two of them land lighter.**  A 2026-12-26 re-run of all six at the default 4 h followed the Arch upgrade from 4.16.0, whose determinism fixes change which model z3 returns.  Every seeded sweep now finds a different trail (890 against 841 at _r_ = 3, 1152 against 1151, 1637 against 1633, 1886 against 1887, 2475 against 2473, and 2727 against 2725), so each shell sits at a different cap and the histograms above do not reproduce.  What the shells gave up was 869, 1125, 1607, **1855**, **2446**, and 2703, which beats the held ceiling at _r_ = 6 and _r_ = 7 and fell short at the other four.  That run went from each sweep straight to an enumeration, skipping the descent between them, so the four it missed were differentials nobody had descended rather than differentials a descent had failed on.  Both new trails were re-propagated against the DDT like every other, so the table's ceilings are now the best over both z3 versions.  A ceiling is a found trail and nothing about it depends on the solver that found it, but *regenerating* one does, so under a current z3 treat the recipes as a way to reach a ceiling of this quality rather than as a way to reproduce these trails.

**Pinning the solver version brings the recorded trails back.**  `z3-solver==4.16.0.0` is still on PyPI and still installs, and on 2026-12-28 the recorded _r_ = 3 sweep returned 841 at pattern 13 under it, in 22.1 min, against the 890 that 5.3.3 returns from the same arguments.  So these recipes do reproduce, given the version they were recorded with, and RE-DERIVATION-RUNBOOK.md § 3 opens with how to get it.  That run also pins the *cause*, because the two solvers produced different weights at 10 of the 13 patterns, agreeing only at patterns 3, 5, and 10, while sharing one Python 3.14.10 interpreter, which leaves the z3 version itself rather than the language runtime or a rebuilt native library.  What it does not yet cover is the rest of the chain, the descent to 824 and the enumeration to 823 being untested under 4.16.

**Supplying that missing descent on 2026-12-27 moved _r_ = 4 and _r_ = 8.**  Each of the four differentials was descended one rung at a time, 14,400 s a rung, at `-M` 2500 for _r_ = 3 and 4000 for the other three.  _r_ = 4 stepped 1152 → 1124 → 1123 → **1122**, and enumerating the 1122 shell returned **1121**.  _r_ = 8 stepped 2727 → 2701 → 2699 → **2698**, and enumerating the 2698 shell returned **2690**, 8 bits below the cap it was asked for.  _r_ = 3 reached 859 and _r_ = 5 reached 1603, whose shell gave up 1602, so those two tie or fall short of the held ceilings and moved nothing.  Each then stopped on a timeout rather than on the memory limit, _r_ = 3 at cap 849 after 4.3 h and _r_ = 5 at cap 1601 after 4.1 h, so these two want clock where the two that moved wanted memory.  Every trail was re-propagated against the DDT like the rest, and every shell again ended `INCOMPLETE`, so none of their DP sums may be quoted.

**At `-M` 2500 both of the ceilings that moved had been invisible.**  The _r_ = 4 and _r_ = 8 descents first ended `unknown: max. memory exceeded` after 2.8 h and 1.5 h, each with hours of its 14,400 s still unspent, and the identical caps at `-M` 4000 then came back `sat`.  So an `unknown` bounds nothing in a second way, beyond the budget artifacts recorded above.  It may report the memory limit rather than the problem, and the two are told apart only by `reason_unknown`, never by elapsed time.

These differentials sit far above their floors (235 bits at _r_ = 6 against 23 at _r_ = 2), so the shell at the cap is thick with distinct characteristics, and the cap-bunching that makes a stopped enumeration worthless for a DP sum is what leaves them unfound by a probe.

**Every one of the six hit the 4 h limit with the shell `INCOMPLETE`**, which costs a ceiling nothing, since a found trail stands however the run ends.  But it means the `DP(differential | pattern)` figure each run prints on its way out bounds nothing.  Those figures are 2<sup>−821.42</sup>, 2<sup>−1121.30</sup>, 2<sup>−1601.42</sup>, 2<sup>−1853.68</sup>, 2<sup>−2444.54</sup>, and 2<sup>−2698.75</sup>, listed only so they are recognizable as the figures to discard.

**And the cost per trail grows sharply with depth.**  _r_ = 5 returned its two at 41.2 min and 4.3 h (the budget is checked between trails, so a call already running can finish past it), against nine inside the same budget at _r_ = 7, so a 4 h budget buys single digits above _r_ = 5 rather than the ~44 that _r_ = 6's ~5.5 min/trail suggested.

### Scope

Like the MILP section, this covers differential (and, symmetrically, linear) characteristics and their first-order clustering only.  It says nothing about rebound / start-from-the-middle attacks, invariant subspaces, algebraic degree, or other structural distinguishers.  The reduced-round instances (_r_ = 1, 2, 3, 4, 5) are validation and calibration points, not security statements.  No security is claimed at any of them (`R*` is 8), and at _r_ = 1, 2 full bit diffusion is not even reached (`NUM_ROUNDS_MIN<16>()` = 3).

**Every round count from _r_ = 1 to _r_ = 8 is bracketed, and every floor is a solved optimum**, a range that covers every shipped round count.  The _r_ = 3 … _r_ = 8 brackets ([774, 823], [990, 1121], [1404, 1602], [1620, 1855], [2124, 2446], and [2340, 2690]) all rest on solved _A_.

Every ceiling is a found trail, the lightest characteristic a shell descent and then an enumeration of the shell it stopped in reached inside one pinned differential.  None is a proven minimum, since the minimization loop has never completed above _r_ = 1, so no upper end is tight.  (Refutations *have* completed above _r_ = 1 since 2026-08-03, but only with an input/output differential pinned, which bounds that differential rather than the pattern, so no ceiling rests on one.)

**From _r_ = 5 up, every ceiling exists only because the activity pattern is imported from the MILP** (`--dump-pattern` / `--pattern-file`).  At _r_ = 5, where the levers were measured, stage A never produces one itself at _N_ = 16, at any of the six targets tried, under either cardinality encoding, or at any of eight random seeds.  At _r_ = 6, 7, and 8 stage A was **skipped rather than retried**, so its failure there is inferred from the width diagnosis, not measured.  Each of the four ceilings above _r_ = 4 rests on a *single* imported pattern, improved by a shell descent and enumeration inside it, and the MILP has no way today to enumerate the other patterns achieving the same _A_.

The other _r_ = 5 ceilings, [606, 705] at _N_ = 2 and [684, 791] at _N_ = 4, bound **narrower permutations, not the shipped one**, and must not be read as bounds on _N_ = 16, where [1404, 1602] applies.  _r_ ≥ 9 is unsearched by either tool.  Read these as bounds, not as the permutation's actual trail weights.  See [VERIFYING-CLAIMS.md](VERIFYING-CLAIMS.md) for how these results feed the claim.

### Reproducing

The trail search needs Python 3 and the z3 solver (Arch `python-z3-solver`, elsewhere `pip install z3-solver`).  z3 solves single-threaded, so independent round counts can run in parallel, but memory, not cores, is the limit.  A single _r_ = 3 `witness` run reached 6.3 GiB resident and was still growing when the OOM killer took it, on the 7.7 GiB this machine had then (it has 15 GiB now, and no swap either way).  So budget several GiB per concurrent run, and more for larger _r_.

Memory scales with `-t` as well as with _r_.  The minimization loop re-checks a tighter weight bound against one persistent solver, so clauses and learned lemmas accumulate for the whole budget, and `--no-minimize` removes that loop.  **But the encoding costs more than the loop.**  A 30 min `rows` minimization at _r_ = 2 peaked at **276 MB**, against 270 MB for the 40 s `--no-minimize` run of the same instance, 45× the solving for 2% more memory.  **Nor does `--no-minimize` bound memory**, because a *single* `check()` also accumulates learned clauses for its whole `-t`, and an _r_ = 4 `witness` probe at `--no-minimize -t 1800` peaked at **6.38 GiB inside that one call**.  Only `-M` caps the figure, so pass it on anything long.

The short `rows` runs peaked at 276 MB (_r_ = 2), 583 MB (_r_ = 3, on the old 133-box pattern), and 892 MB (_r_ = 4, on the old 225-box pattern).  That last is the same instance that cost `witness` 6.38 GiB, so the encoding choice bounds memory as decisively as it bounds time.  The _r_ = 1 cluster enumeration is the cheapest of the set at 99 MB.  All four figures are peak resident set from `/usr/bin/time -v`, measured 2026-08-01.

The two _r_ = 2 figures above disagree.  The encoding comparison gives the 40 s `--no-minimize` run 270 MB, while the list of short `rows` runs gives it 276 MB, and no log survives to say which is right.  A re-measurement on 2026-10-18, with z3 4.16.0, peaked at 291 MiB (297,764 KiB) in 38 s, matching neither.

```bash
python3 permute-trail-search.py --self-test          # S-box/DDT/aesenc checks, <1 s
```

**Everything else lives in [RE-DERIVATION-RUNBOOK.md](RE-DERIVATION-RUNBOOK.md) § 3**: the per-round-count trail commands with their `-t`, `-M`, and measured timings, the `--random-seed` sweeps, and the shell descent and shell enumeration that every ceiling from _r_ = 3 to _r_ = 8 rests on.  [permute-trail-ceilings.bash](permute-trail-ceilings.bash) wraps both levers and carries the recipe table (pattern source, winning z3 seed, and shell offset _K_), without which only two of the six ceilings reproduce.  The notes below say what the results mean, not how to re-run them.

* `--encoding rows` is the default and the right choice for everything.  It is *required* for the _r_ = 1 minimization and the cluster enumeration, which are refutation-heavy and where `witness` returns `unknown`.  It is also the faster route to a first trail at _r_ ≥ 2, by roughly two orders of magnitude, and at _r_ = 4 it is the only encoding that has found a trail at all.  `witness` is still worth a run when a *different* trail through the same pattern is wanted, since which trail a run lands on is solver luck.  Neither encoding finishes the minimization at _r_ ≥ 2.
* `-t` is the per-solver-call time limit.  No minimization has ever finished at _r_ ≥ 2.  _r_ = 2 returns `unknown` under `witness` to 60 min, `rows` to 30 min, and a totalizer weight bound to 30 min, and _r_ = 3 and _r_ = 4 returned `unknown: canceled` after 1200 s, leaving 903 and 1154 standing.  Across the _r_ = 3 seed runs, **31 attempts at 600 s each produced 0 improvements**.  At _r_ = 2, that is a failure to *find*, not only to refute (see the _r_ = 2 bullet).  So 302, 841, and 1151 are the best trails *found*, not proven minima, and the shell levers have since gone below all three, to 293, 823, and 1121.  Which trail a run finds varies (302, 312, 313, 314, and 315 have all come back at _r_ = 2).
* **To tighten a ceiling, sweep for a good trail and then descend its shell, and never spend the budget on minimization.**  Given ~20 minutes each on the same instance, minimizing pattern 1 at _r_ = 3 moved the ceiling by **0 bits** while an 8-pattern sweep moved it by **12** (903 → 891).  Raising the request to 16 patterns and sweeping eight seeds in parallel moved it a further **45** (891 → 846), and 32 patterns over nine fresh seeds a further **5** (846 → 841).  The two sweep levers compose, since they diversify different things (which pattern is asked for, and which assignment within it is returned first).

  **The shell is the stronger lever at every round count measured.**  At _r_ = 2, bisecting the cap over the trail the search already found took the ceiling from 302 to **294**, and *enumerating* one already-satisfied shell took it to **293**.  At _r_ = 3 … _r_ = 8, the shell moved every ceiling: 841 → **823**, 1152 → **1121**, 1633 → **1602**, 1887 → **1855**, 2473 → **2446**, and 2727 → **2690**, 18 to 37 bits each, against the 5 bits _r_ = 3's 5.5-hour nine-seed `--patterns 32` sweep had bought.

  The two levers vary different axes.  A sweep changes *which pattern and which differential* is examined, while the shell asks for a lighter characteristic *inside the one already in hand*, so a narrow spread across seeds says nothing about the slack under a single trail.  Where seeds are exhausted (_r_ = 6, 7) the shell is the only lever left.

  Use `--cluster 1` for a descent probe, since without it a satisfied probe spends a whole `-t` on a second `check()` nobody asked for.  Once the descent stalls, re-ask its last satisfied cap for many trails with `--fresh-instances`.  **That last step is not optional polish.**  It paid at all six round counts, and at _r_ = 3 it produced a weight-823 characteristic in a shell whose cap 823 had been probed directly and timed out twice.
* `-M` caps memory per solver call, in MB.  Exceeding it ends that call with `unknown` and the reason `max. memory exceeded`, which the run reports and carries on from, instead of the process being OOM-killed, so set it for anything long enough to be worth losing.  The `unknown` reason distinguishes this from a time limit, which reports `timeout` (or `canceled` when it lands inside the minimization loop).
* `-A` overrides the target active-S-box count.  The default comes from two tables in the script: `PROVEN_MIN_ACTIVE` (converged MILP optima, where 6·_A_ really is a floor) and `UNPROVEN_MIN_ACTIVE` (best known incumbents, where it is not).  The startup line tells you which applies, and both must stay in sync with the MILP tables above, including if `AES_NUM_ROUNDS` ever changes.
* **The target matters more than the time limit.**  `-A` is not a tuning knob but the question being asked.  At _r_ = 3, the search finds a trail against `-A 129` in 0.7 s of stage A, yet asking for `-A 120` times out after 900 s, and at _r_ = 4 `-A 165` succeeds in 34 s while `-A 150` times out after 900 s.  Exact cardinality is easy with slack and intractable near the true minimum, so these probes are good at establishing <q>≤ _X_</q> and useless at establishing <q>> _X_</q>.
* **Use `--fresh-instances` for any `--cluster` above _r_ = 1 that asks for more than one trail, and never at _r_ = 1.**  The default accumulates blocking clauses in one solver, which is what stalls the enumeration at _r_ = 2 (1 trail against 8 over the same budget).  But the rebuild costs a full model build per trail, so at _r_ = 1, where the incremental solver is untroubled, the same enumeration goes from 14 s to 2.2 h for an identical answer.  It is inert on a single-trail descent probe (`--cluster 1`), which has no second trail for the rebuild to pay for.
* **Watch the weights the enumeration reports as it runs, not just the histogram at the end.**  Trails come back at the *cap* of the shell rather than at its minimum, so a progress line stuck at the cap means the dominant light terms have not arrived.  Since those come out last, a stopped enumeration is no answer at all, not a partial one.  Only `complete`/`shell COMPLETE` licenses a DP figure.
* Raw solver logs are not kept, so the tables above are the record, as in the other findings sections.

## Analysis: rebound-attack resistance (margin argument of 2026-07-20, withdrawn 2026-11-11)

This section recorded a margin argument that bounded how far a rebound attack reaches into `Castella::permute`.  **The argument is withdrawn, because it priced the attack's outbound phase with a bound that does not apply to it.**  No margin against rebound attacks is claimed in its place.

### The attack

A rebound attack (Mendel–Rechberger–Schläffer–Thomsen 2009, against Whirlpool and Grøstl) splits the permutation `P = P_out_bot ∘ P_in ∘ P_out_top` and works in two phases:

* **Inbound.**  Over the middle `P_in`, where the state is fully active and every byte is free, the attacker uses the AES differential distribution table to *match in the middle*, producing conforming pairs ("starting points") for a chosen inbound truncated differential at ≈ 1 unit of amortized work each.  Standard inbounds span **2 rounds** of the underlying AES structure, and the AES super-box / super-inbound techniques stretch this to **≈ 3** in favorable cases.
* **Outbound.**  Each starting point is propagated outward through `P_out_top` and `P_out_bot` as a truncated differential, which fixes only which bytes are active.  Its probability is set by the byte cancellations it requires in MixColumns.  The attack distinguishes `P` when its total cost is below the generic cost of the property it ends on (a limited-birthday or near-collision bound).

### What the argument said, and why it fails

The argument bounded the outbound probability by `2^(−6·A_out)`, where `A_out` is the number of active S-boxes on the outbound, and minimized `A_out` over the ways of splitting the outbound rounds around the inbound.  From `A(1)` = 9 and `A(2)` = 45, it put a 3-round outbound at 2^324 and a 4-round outbound at 2^540, and concluded that 6 rounds were safe against an inbound of up to 3 rounds.

That bound belongs to a characteristic, which fixes the difference of every byte.  A truncated differential sums over every characteristic with its activity, so its probability is not bounded by its S-box count.  One round of `Castella::permute` shows it.  A difference confined to one block leaves at most one active byte in every block with certainty (step 2 of the 2-round integral above, and Part A of `permute-multiplicity-verify.py`).  It crosses up to 48 active S-boxes, so the withdrawn bound prices it as low as 2^−288, and its probability is 1.

So the figures 2^108, 2^324, 2^540, and 2^1044 that this section and SPEC.md published were not lower bounds on an outbound, and the margins computed from them are withdrawn.  The argument also called its own model conservative, which it was not.

### What stands

* The active-S-box counts are proven, and they bound characteristics (the MILP section above).  They say nothing about a truncated outbound.
* Rebound resistance is not modeled.  No search has been run, and no margin is claimed.
* A rebound distinguisher starts from a chosen middle state, which a caller of the duplex does not have.  Under SPEC.md's margin rule, as amended on 2026-10-29, such a result characterizes `P` and moves no round count.

### What would replace the argument

The byte-activity model of `permute-min-active-sboxes.py` already describes the truncated patterns.  Re-solved with the bytes that must cancel in each MixColumns as the cost, in place of the active S-boxes, and split around an inbound, it would give the outbound's cost.  That cost then has to be compared with the limited-birthday cost of the end patterns, not with the flat claim level.  Neither has been done.

## Findings: algebraic-degree bound and zero-sum reach

These findings are from 2026-07-20.

`permute-degree-bound.py` bounds the algebraic degree of `Castella::permute` round by round and reports how far a degree-based higher-order / integral / zero-sum distinguisher can reach.  It needs only the Python standard library.

### Method

The bound is the one Boura, Canteaut, and De Cannière introduced for iterated permutations with a parallel-S-box layer (FSE 2011, the same tool that produced full-round zero-sums for Keccak-_f_).  One substitution layer of _b_-bit S-boxes raises the degree by at most

> deg(layer ∘ G) ≤ n − (n − deg G) / γ,  γ = max<sub>1 ≤ i ≤ b−1</sub> (b − i) / (b − δ<sub>i</sub>),

where δ<sub>i</sub> is the largest degree of a product of any _i_ output coordinates of one S-box.  The δ<sub>i</sub> are computed here directly from the AES S-box (and its inverse) by the Möbius transform, so γ is measured, not assumed, with δ<sub>1..7</sub> = 7 and δ<sub>8</sub> = 8 giving **γ = 7**.  A second bound, deg(S ∘ G) ≤ δ<sub>1</sub> · deg G = 7 · deg G, holds because every S-box output coordinate has degree 7 in its inputs, and it is the tighter of the two for the first few layers.  The recursion takes the smaller of the two at every layer.  Before 2026-10-28, it applied the first alone, which loosened the bound and put the reach at 2.67 rounds.

Castella's linear layers (MixColumns, ShiftRows, the transpose) and the affine round-constant additions preserve degree, so the bound is applied once per AES round, three times per Castella round.

### Validation

Run on AES-128 itself (same S-box, _n_ = 128), the bound is 7 → 49 → 116 → 126 → 127 over rounds 1–5, **< 127 through round 4 and full at round 5**, so its zero-sum reach is 4 rounds.  `--self-test` pins these values (and the δ<sub>i</sub>) and exits nonzero on any change.  They are the two bounds' own arithmetic and have not been checked against a published AES figure.  The 3-round Square distinguisher is a different object, with 2^8 data against 2^127 for a degree-based zero-sum, so the two need not agree, and the one-bound recursion's match with it at 3 was a coincidence.

### Result for `Castella::permute` (_n_ = 2048)

| Castella round | AES layers | degree ≤ | full (2047)? |
|---:|---:|---:|:--:|
| 1 | 3 | 343 | no |
| 2 | 6 | 2043 | no |
| ≥3 | ≥9 | 2047 | yes |

The degree upper bound stays below the maximum `n − 1` = 2047 through **2 rounds** and reaches it at the 7th AES layer.  A Boura–Canteaut zero-sum built from the middle covers `r_fwd + r_bwd` rounds only while the forward degree and the inverse degree both stay ≤ `n − 2`.  The inverse S-box has the same δ<sub>i</sub> and γ, so the construction reaches **6 + 6 = 12 AES rounds = 4 Castella rounds**, from a middle subspace of dimension 2044 or more.  The default permutation runs **6 rounds = 18 AES rounds** (8 for the high-capacity instances).  That ceiling binds the *degree-based* construction only, and the even-multiplicity constructions reach the same **4 rounds** at far lower data cost, while a uniformity construction reaches **6** (see Scope below).

The contrast with Keccak holds for degree only.  Keccak's χ has degree 2, so its degree grows slowly and degree-based zero-sums reach the full 24 rounds of Keccak-_f_.  The AES S-box has degree 7, so Castella's degree saturates within 3 rounds and a degree-based zero-sum stops at 4.  A construction that never uses degree reaches 6, which at `C` = 2, 4, and 6 is every claimed round, as Keccak-_f_'s zero-sums are.

### Scope

* This is an **upper** bound on the degree, so its direct use is the attacker's.  Where the bound is < `n − 1`, a distinguisher provably exists, and where it equals `n − 1`, the method is silent.  It bounds the reach of the degree-based construction and does **not** prove that no integral distinguisher exists beyond 4 rounds.

  **Inside-out zero-sums over 4 rounds do exist, and over 6.**  The even-multiplicity constructions reach 4, measured by brute force at reduced width in `permute-multiplicity-verify.py --rowcol` and on an analog in `permute-zero_sum-analog-verify.cpp`.  Their data, 2^248 and 2^512, is far below the degree-based construction's 2^2044.  The uniformity construction reaches 6 with 2^896, so the degree ceiling is not where structural zero-sums stop.

  Two figures in earlier revisions of this section were wrong.  One read <q>the reach is bracketed **[2, 2.67]** rounds</q>, which was wrong in the *unsafe* direction, because 2.67 was never an upper bound on the true reach.  The 2.67 itself came from the one-bound recursion.  The reach is **≥ 6 rounds and not upper-bounded by anything here**.
* Like Keccak, Castella makes a **flat** sponge claim and concedes that `P` is not a random permutation, so zero-sum distinguishers on `P` do not by themselves violate the claim (they are exactly the kind of structural property the flat claim declines to rule out).  This section is characterization, not a claim requirement, since SPEC.md's margin counts only properties reachable through the sponge interface.

### Reproducing

```bash
python3 permute-degree-bound.py --self-test   # δ_i, γ, and the pinned bounds
python3 permute-degree-bound.py               # the AES echo + the Castella table
```

No solver or package is required, the run is instant, and the printed tables are the record.
