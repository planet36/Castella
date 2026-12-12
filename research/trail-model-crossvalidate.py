# SPDX-FileCopyrightText: Steven Ward
# SPDX-License-Identifier: MPL-2.0

# pylint: disable=invalid-name

"""Check permute_model's model of `P` against the spec model.

Every active-S-box bound and every trail weight in research/README.md is a
statement about the *model* in permute_model.py, which the solver programs
share, not directly about Castella.  That model is a third implementation of
the permutation, separate from the C++ and from spec-conformance.py.  The
published AES bounds validate it only at r=1, where Castella is pure AES and
the transpose has not yet acted.

This drives random state PAIRS through spec-conformance.py's `permute`, the
from-the-spec implementation that reproduces all 91 KATs.  In lockstep, it
propagates their difference through the shared model's own layers, feeding
them the S-box output differences the concrete pair actually produces.  The
two must agree byte for byte at every round count.

It also checks that constant injection is difference-transparent, which the
trail model assumes by omitting constants entirely.  The spec model XORs a
round constant into both lanes.  If injection were not an XOR, say an addition
mod 256, the difference would depend on it and the two would part company
here.

This does NOT check *which* constant goes where.  Of four fault injections
tried, zeroing an entry of the spec model's schedule is the one this test
misses, because both lanes get the same constant and it cancels.  That is
correct rather than a gap, since a differential is constant-independent, so the
trail model has no schedule to be wrong about.  The KATs cover the schedule.

Exits nonzero on any disagreement, so it can gate regressions.

Usage: python3 trail-model-crossvalidate.py [SEED]
"""

import argparse
import importlib.util
import os
import random
import sys
import types
from collections.abc import Sequence
from itertools import batched

import permute_model as PM

N = 16
ROUND_COUNTS = (1, 2, 3, 4, 5, 6)
PAIRS_PER_ROUND_COUNT = 40
MAX_ACTIVE_INPUT_BYTES = 24


class CrossValidationError(Exception):
    """The two implementations disagreed on a difference propagation."""


def load(name: str, filename: str) -> types.ModuleType:
    """Import a sibling script by filename (they are not importable names)."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise CrossValidationError(f"cannot load {filename}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# pylint: disable=too-many-arguments
# pylint: disable=too-many-positional-arguments
# pylint: disable=too-many-locals
def propagate_with_trail_model(sc: types.ModuleType, diff: list[list[int]],
                               xs: Sequence[Sequence[int]],
                               xps: Sequence[Sequence[int]],
                               rounds: int) -> list[list[int]]:
    """Propagate diff through the TRAIL MODEL's layers for `rounds` rounds.

    xs/xps are the concrete pair, advanced with the SPEC model, so the S-box
    output differences handed to the trail model are the real ones.
    """
    tmap = PM.transpose_map(N)
    state = [list(block) for block in diff]
    for rnd in range(16 - rounds, 16):
        for aes_rnd in range(PM.AES_NUM_ROUNDS):
            nxt = []
            for i in range(N):
                douts = []
                for b in range(PM.BLOCK_BYTES):
                    src = PM.shift_rows_src(b)
                    if state[i][src] == 0:
                        douts.append(0)
                        continue
                    douts.append(PM.SBOX[xs[i][src]] ^ PM.SBOX[xps[i][src]])
                block_out = []
                for col in batched(douts, 4):
                    block_out += PM.mix_column(col)
                nxt.append(block_out)
            state = nxt
            xs = [sc.aesenc(bytes(xs[i]), sc.RC[rnd][aes_rnd][i])
                  for i in range(N)]
            xps = [sc.aesenc(bytes(xps[i]), sc.RC[rnd][aes_rnd][i])
                   for i in range(N)]
        nxt = [[0] * PM.BLOCK_BYTES for _ in range(N)]
        for (i, b), (j, b2) in tmap.items():
            nxt[j][b2] = state[i][b]
        state = nxt
        xs = [bytes(xs[j][i] for j in range(N)) for i in range(N)]
        xps = [bytes(xps[j][i] for j in range(N)) for i in range(N)]
    return state


def random_pair(rng: random.Random
                ) -> tuple[list[bytes], list[bytes], list[list[int]]]:
    """A random state and a sparsely-differing partner, plus the difference."""
    x = [bytes(rng.randrange(256) for _ in range(16)) for _ in range(N)]
    diff = [[0] * 16 for _ in range(N)]
    for _ in range(rng.randrange(1, MAX_ACTIVE_INPUT_BYTES + 1)):
        diff[rng.randrange(N)][rng.randrange(16)] = rng.randrange(1, 256)
    xp = [bytes(a ^ b for a, b in zip(x[i], diff[i])) for i in range(N)]
    return x, xp, diff


def main() -> None:
    """Cross-validate at every round count and report."""
    ap = argparse.ArgumentParser(
        description="Check permute_model's model of P against the spec model.")
    ap.add_argument("seed", nargs="?", type=lambda s: int(s, 0), default=0xC8,
                    help="RNG seed, decimal or 0x-prefixed (default: 0xc8)")
    args = ap.parse_args()

    sc = load("spec_model", "spec-conformance.py")

    # permute_model's own checks are structural (spot values, DDT shape, the
    # aesenc vectors).  This compares the whole table with the independent
    # from-the-spec one, so an S-box that is wrong but structurally plausible
    # cannot pass.
    if list(PM.SBOX) != list(sc.SBOX):
        raise CrossValidationError(
            "the shared model's S-box differs from spec-conformance.py's at "
            f"{sum(a != b for a, b in zip(PM.SBOX, sc.SBOX))} of 256 entries")

    rng = random.Random(args.seed)

    total = 0
    for rounds in ROUND_COUNTS:
        for _ in range(PAIRS_PER_ROUND_COUNT):
            x, xp, diff = random_pair(rng)
            truth = [bytes(a ^ b for a, b in zip(p, q))
                     for p, q in zip(sc.permute(list(x), rounds),
                                     sc.permute(list(xp), rounds))]
            got = propagate_with_trail_model(
                sc, diff, [list(b) for b in x], [list(b) for b in xp],
                rounds)
            if [list(b) for b in truth] != got:
                raise CrossValidationError(
                    f"{rounds} round(s): spec model gives "
                    f"{PM.hex_state([list(b) for b in truth])}, trail model "
                    f"gives {PM.hex_state(got)}")
            total += 1
        print(f"{rounds} round(s): {PAIRS_PER_ROUND_COUNT} pairs agree")
    print(f"{total} state pairs verified, 0 failed")


if __name__ == "__main__":
    try:
        main()
    except CrossValidationError as e:
        sys.exit(f"FAILED: {e}")
