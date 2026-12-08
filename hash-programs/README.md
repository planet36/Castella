## Hash programs

| name | purpose |
| ---- | ------- |
| castella.cpp | Compute the Castella hash of each FILE |
| cch.cpp | Compute the Compress-Castella hash (CCH) of each FILE |

Both programs read from standard input when FILE is absent or `-`.

Both programs hash each FILE as a chunked tree (`Castella::DuplexTree` and `compress_castella_tree`, two instantiations of the same `Castella::HashTree` layer), so the work can be spread across CPU cores with `--num-threads=NUM`, where 0, the default, means one thread per hardware thread.  The digest never depends on the thread count or the I/O mode.  It does depend on `--chunk-size`, which both programs default to 64 KiB.

Memory-mapped files parallelize best.  For `castella`, `--no-mmap` and piped input are also multithreaded, but the reading thread limits their throughput, so `--num-threads=0` stops at 3 threads for them, or 4 without VAES.  An explicit count is used as given.  For `cch`, `--no-mmap` and piped input are hashed on the calling thread, because a CCH node hashes a chunk faster than the chunk could be handed to another core.  The exception is a `--chunk-size` below 2 KiB, where each 32 KiB read holds enough chunks to reach the batch path's worker threads.

On x86-64 with VAES, both programs also hash leaf chunks two at a time per thread.  `castella` packs two duplex states into the two 128-bit lanes of ymm registers, and `cch` interleaves two nodes' compression chains in one loop, since a lone cch node is latency-bound.  Every single-state Castella permutation also runs register-resident in a folded ymm representation.  Like the thread count, none of this ever affects the digest.

The default output format (`--tag`) is a line for each FILE that embeds the digest-relevant options, in the BSD style of `cksum`.  The line carries no `--size`, which is inferred from the digest length.  The two programs' lines look like this:

    castella (chunk-size=65536,custom='hash',rounds=8,suffix=1) 'FILE' = digest
    cch (chunk-size=65536,mix-rate=256) 'FILE' = digest

With `--untagged`, each line is instead the reversed style, without the digest type:

    digest  'FILE'

Neither program writes a line containing a control character (a byte below 0x20, or 0x7F).  A FILE whose name contains one is refused, as is such a checkfile or `--key-file`, and `--check` treats a line containing one as improperly formatted.

Both programs also verify digests with `-c`/`--check`, where `--quiet` suppresses the per-file `OK` lines.  Each FILE argument is then a checkfile of previously produced lines, in either format.  A tag line carries its own parameters, while an untagged line takes them from the check command line, so non-default digest-relevant options must be repeated.  Digest comparison is constant time, and the accounting, warnings, and exit status follow the `cksum --check` conventions, with one exception.  An improperly formatted line fails the run, as it does under `cksum --strict`, since a line that cannot be parsed may name a file that then goes unverified.

A clearsigned checkfile (`gpg --clearsign`) therefore fails as it stands, because its PGP armor lines are improperly formatted.  Verify it through gpg instead, as in `gpg --decrypt SUMS.asc | castella --check -`, under `set -o pipefail` so that a bad signature fails the pipeline.  A detached signature (`gpg --detach-sign`) leaves the checkfile plain, so `gpg --verify SUMS.sig SUMS && castella --check SUMS` needs no such step.

`castella` also computes keyed hashes (MACs) with `--key-file=FILE`.  The key is the file's exact bytes, so it never appears on the command line or in `/proc`.  It must be at least 32 bytes long, and at most the smaller of 4096 bytes and the chunk size minus 10.

The KMAC structure (SP 800-185 Section 4) is followed at tree scale.  `bytepad(encode_string(K), CHUNK_SIZE)` is absorbed as chunk 0, so the key block goes straight into the final node, which it keys, and the input's chunk alignment is preserved.  The function name becomes `Castella-MAC`, and the right-encoded output size is absorbed last, so MACs of different sizes are unrelated rather than truncations.  `--check` verifies MACs when given the same `--key-file`, and digest lines never contain the key.

The key bytes are held in `mlock`ed memory that is wiped on deallocation ([locked_allocator.hpp](locked_allocator.hpp)), and a release build calls [`disable_core_dumps()`](../include/disable_core_dumps.h) at the top of `main`.  So the key is not swapped out, not written to a core file, and not readable through `ptrace` or `/proc/PID/mem` without root.  A `BUILD=debug` build skips the core-dump call, which keeps the program attachable under a debugger.

Run `--help` for full option descriptions.  `make man` generates `castella.1` and `cch.1` from that output with [help2man](https://www.gnu.org/software/help2man/).  The pages are build products, untracked like the binaries.

`make install` copies both programs to `BINDIR` and both pages to `MAN1DIR`, first building whichever is out of date, so it needs help2man too.  `make uninstall` removes those four files and leaves the directories in place.  The directories default to `/usr/local/bin` and `/usr/local/share/man/man1`.  `PREFIX`, `BINDIR`, `MANDIR`, and `MAN1DIR` override them from the command line or the environment, and `DESTDIR` prefixes every path for staging a package.

The top-level `Makefile` does not recurse into `man`, `install`, or `uninstall`, so run all three in this directory.  An install under your home directory needs no root:

    make install PREFIX="$HOME/.local"

A system-wide install into `/usr/local` does need root.  Build as yourself first in that case (`make all man`), so that sudo does not leave root-owned build products in the tree.  A `PREFIX` set in the environment does not survive sudo, so give a nondefault one on sudo's command line.

## Test script

`test-correctness.bash` checks `castella` and `cch` against hardcoded expected digests.  It also confirms that:

* `--no-mmap` produces output identical to the default mmap mode,
* `--num-threads` never changes a digest, in any I/O mode,
* the default `--rounds` is 8 at every `--size`,
* distinct `--custom`, `--rounds`, `--size`, `--suffix`, `--mix-rate`, and `--chunk-size` values produce distinct digests,
* several FILE arguments, `-` among them, are hashed independently in argument order, and an unreadable one does not stop the rest,
* the last of `--tag` and `--untagged` wins,
* `--check` verifies both output formats, with LF or CRLF line endings, and fails corrupted or malformed lines with a nonzero exit status,
* file names that need quoting, such as one holding a single quote or a byte that is not valid UTF-8, round-trip through `--check` in both formats,
* a file, checkfile, or key file whose name contains a control character is refused, and a checkfile line containing one is improperly formatted, so a crafted name cannot add a line to a checkfile,
* out-of-range option values, a `--custom` string holding a control character, `--quiet` without `--check`, a missing file, an unrecognized option, and a key file shorter than 32 bytes are all rejected, and
* the keyed mode works: a pinned MAC value, keyed ≠ unkeyed, per-key distinctness, thread and I/O invariance, a size-16 MAC that is not a prefix of the size-32 one, and verification failing with the wrong key or no key.

The input data files span several sizes (the size is in the file name) chosen to exercise boundary conditions: empty input, input smaller than one 256-byte compression block, input at the default first-mix boundary, input that is not a multiple of any internal block size, and input that is a multiple of all of them.

Reading from standard input, both piped and redirected, must produce the same output as reading from a file.

The script counts its assertions and fails unless the total matches `EXPECTED_ASSERTIONS`, so a deleted assertion cannot pass quietly.

## Benchmark scripts

| name | purpose |
| ---- | ------- |
| benchmark.hash-programs.bash | Benchmark `castella` and `cch` against many common hash programs |
| benchmark.castella.chunk-size.bash | Benchmark `castella` across different `--chunk-size` values |
| benchmark.castella.rounds.bash | Benchmark `castella` across different `--rounds` values |
| benchmark.castella.size.bash | Benchmark `castella` across different `--size` values |
| benchmark.cch.chunk-size.bash | Benchmark `cch` across different `--chunk-size` values |
| benchmark.cch.mix-rate.bash | Benchmark `cch` across different `--mix-rate` values |
| benchmark.threads.bash | Sweep `--num-threads` in each I/O mode (mmap, `--no-mmap`, piped stdin) for both programs |

Every benchmark script sources `benchmark-common.bash`, which holds the shared setup: test-file generation, the results directory, and the pinning variables.

The benchmark scripts require [hyperfine](https://github.com/sharkdp/hyperfine).  They time a generated test file (500 MiB by default, overridden by `FILE_SIZE=…` in `head --bytes` syntax) that hyperfine's warm-up runs make page-cache-hot, so they measure hashing, not disk I/O.  Results are machine-dependent, so run them on an otherwise idle machine.

For low-noise single-core runs, the parameter-sweep scripts other than `benchmark.threads.bash` accept `CPU_LIST` and `NUM_THREADS`, which should be set together.  `CPU_LIST` is a CPU list for `taskset` (for example `CPU_LIST=0`) that pins the run, and `NUM_THREADS` is passed as `--num-threads` (default 0, one thread per hardware thread).

`benchmark.threads.bash` honors neither, because pinning would defeat a thread-scaling sweep and the thread count is the swept parameter.  Its default sweep is derived from `nproc`, which respects CPU affinity, so running the whole script under an external `taskset` shrinks the sweep to the pinned set.

`benchmark.hash-programs.bash` pins its single-thread rows automatically when `taskset` exists, to `CPU_LIST` or to core 0 if that is unset.  There `CPU_LIST` must contain no whitespace (`4` and `4,5` work, `4, 5` does not).  The prefix is spliced into a command string that hyperfine splits itself, since as of 2.0.0 it runs no shell by default.

Core 0 is the default for continuity with the recorded figures below, not a recommendation.  It is the boot CPU, which carries the tick, RCU housekeeping, and a disproportionate share of interrupts that no affinity mask moves away.  On bare metal, prefer a non-zero core whose SMT sibling is idle or also yours, and keep it the same across every command being compared.

Hyperfine's statistical-outlier warnings on multithreaded rows are expected in a virtualized or busy environment.  With every core in use, any host or background work lands inside the measurement, and `--warmup` cannot prevent that, since it only fixes cache state.  Treat small differences between multithreaded rows with suspicion, and prefer the median over the mean for them.

Benchmark results are saved in CSV format in a folder named `results`.

`plot-results.py` plots any benchmark CSV file except the result of `benchmark.hash-programs.bash`.  It requires the `matplotlib` module.

## Usage

Run these commands:

* `make`
* `bash test-correctness.bash`
* `bash benchmark.hash-programs.bash`
* `bash benchmark.castella.chunk-size.bash`
* `bash benchmark.castella.rounds.bash`
* `bash benchmark.castella.size.bash`
* `bash benchmark.cch.chunk-size.bash`
* `bash benchmark.cch.mix-rate.bash`
* `bash benchmark.threads.bash`
* `python3 plot-results.py --xlog results/benchmark.castella.chunk-size.<TIMESTAMP>.csv`
* `python3 plot-results.py results/benchmark.castella.rounds.<TIMESTAMP>.csv`
* `python3 plot-results.py results/benchmark.castella.size.<TIMESTAMP>.csv`
* `python3 plot-results.py --xlog results/benchmark.cch.chunk-size.<TIMESTAMP>.csv`
* `python3 plot-results.py --xlog results/benchmark.cch.mix-rate.<TIMESTAMP>.csv`
* `python3 plot-results.py --xlog results/benchmark.threads.<PROGRAM>.<MODE>.<TIMESTAMP>.csv`

## Reproducing the documented performance claims

Every performance number in this repository's documentation is machine-dependent, and the commands below reproduce the *shape* of each claim on your own hardware.  Run them on an otherwise idle machine.

These claims were last verified on 2026-11-13, with `castella` at its default 8 rounds:

* On a 500 MiB input, `castella --no-mmap` and piped input were fastest at 3 threads, with 4 threads inside the noise for `--no-mmap`.  The default `--num-threads=0`, which stops at 3 threads for them, took ~21% and ~19% less time than 8 threads.

These claims were last verified against a full run of `benchmark.hash-programs.bash` on 2026-11-13, with `castella` at its default 8 rounds:

* `cch` beat multithreaded `b3sum` by about 2.0× (single-thread, pinned: 3.5×).
* `castella --rounds=3` beat multithreaded `b3sum` by about 1.4×, while the default 8 rounds ran at about 0.8× its speed.
* Single-threaded, `cch` beat XXH3 (`xxhsum -H3`) by about 1.2×, and `castella` beat `cksum --algorithm` with `sha1`, `blake2b`, and `md5`, the algorithms of `sha1sum`, `b2sum`, and `md5sum`.

These claims were last verified on 2026-11-14, with `castella` at its default 8 rounds:

* On a 512 MiB input, single-threaded and pinned, the 64 KiB `castella` chunk size was ~2% slower than the best value in one run and ~7% slower in another, with every size from 64 KiB to 16 MiB inside the noise.  It was ~5% faster than the former 16 KiB default.

These claims were last verified on 2026-11-01:

* On a 512 MiB input, the 64 KiB `cch` chunk size was ~1% slower than the best value on all cores, and ~5% slower single-threaded and pinned.

These claims were last verified against a full run on 2026-07-18, with the unified 64 KiB default chunk size:

* Streamed `cch` times were identical across thread counts (within 1%).
* The default `--mix-rate` (256) was within ~1.5% of the fastest value, and only very small mix rates cost measurably (`--mix-rate=1` was ~33% slower).

Create the test input the same way the benchmark scripts do.  The scripts themselves generate theirs in a private `mktemp` directory, which they remove on exit, so a script can neither collide with a concurrent run nor disturb a `/tmp/test.txt` of your own:

```bash
yes '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz' | head --bytes 500M > /tmp/test.txt
```

* **Comparisons against other hash programs.**  Run `bash benchmark.hash-programs.bash`.  It covers the claims in the top-level README's Performance section, which set `castella` against `b3sum` and, through `cksum --algorithm`, against the BLAKE2b, SHA-1, and MD5 algorithms of `b2sum`, `sha1sum`, and `md5sum`, and set `cch` against multithreaded `b3sum` and `xxhsum -H3`.  For a single-thread-vs.-single-thread comparison, time `./cch --num-threads=1` against `b3sum --num-threads=1` directly:

  ```bash
  taskset -c 0 hyperfine --metrics=time_wall_clock:ms --style=color --warmup=5 './cch --num-threads=1 /tmp/test.txt' 'b3sum --num-threads=1 /tmp/test.txt'
  ```

* **Per-core whole-program throughput**, the ~14 GiB/s per core `cch` figure, which this document is the home of (throughput = file size ÷ mean time, last measured 2026-10-08 with the command below):

  ```bash
  taskset -c 0 hyperfine --metrics=time_wall_clock:ms --style=color --warmup=5 './cch --num-threads=1 /tmp/test.txt'
  ```

  `taskset` pins the run to one core, matching the per-core claim.  `research/simd_compress-num_states-benchmark` measures node-level throughput instead, per hash state and with no tree (see [research/README.md](../research/README.md)).

* **"Memory-mapped files parallelize best" and "the reading thread limits throughput".**  `bash benchmark.threads.bash` sweeps `--num-threads` (overridden by `THREAD_COUNTS=…`) in each I/O mode for both programs, one CSV per program and mode.  The mmap mode keeps scaling with threads, while the streamed modes behave as the 2026-07-18 list above records.  The claim about 3 threads needs `THREAD_COUNTS=0,1,2,3,4,8`.

  Plot any of the CSVs with `python3 plot-results.py --xlog results/benchmark.threads.<PROGRAM>.<MODE>.<TIMESTAMP>.csv`, using `--xlog` because the default thread counts are powers of 2 up to `nproc`.

* **The 64 KiB default `--chunk-size` of both programs.**  Run `bash benchmark.castella.chunk-size.bash` and `bash benchmark.cch.chunk-size.bash`, then `python3 plot-results.py --xlog` on each resulting CSV.  The defaults were chosen from 512 MiB runs (`FILE_SIZE=512M`), in which throughput plateaus above roughly 64 KiB for both programs, and 64 KiB keeps small files parallelizable.

  The multithreaded-scaling figure for `cch`, ~63 GiB/s, comes from the same runs.  `castella-hash-tree.hpp`'s `DEFAULT_CHUNK_SIZE` comment cites these runs for the *shape* (throughput plateaus, and cch's best multithreaded scaling was also at 64 KiB) but quotes no throughput, so this figure and the ~14 GiB/s per-core one above live here and nowhere else.

* **Permutation- and node-level claims** (folded register-resident permute ~1.7×, `permute_x2` ~1.7×, cch pairing ~1.1×, VAES vs. generic AES stage).  Run `bash run-benchmarks.bash` in [research/](../research/), with findings and methodology recorded in [research/README.md](../research/README.md).
