# SPDX-FileCopyrightText: Steven Ward
# SPDX-License-Identifier: MPL-2.0

# pylint: disable=invalid-name
# pylint: disable=too-many-lines

"""Bit-based division property / integral distinguishers for Castella::permute.

permute-degree-bound.py bounds the algebraic degree from above, which says
where a degree-based zero-sum construction stops working, not how long an
integral distinguisher actually is.  permute-zero_sum-probes.cpp measures the
real thing, but only over *random* cubes of dimension <= 16.  This program
computes the bit-based division property (Todo, Xiang et al.), which decides
balancedness exactly for a chosen cube, including the structured,
byte-aligned cubes the random probes cannot express.

Direction, which is the thing to get right
------------------------------------------
Output bit j is *balanced* over a cube, meaning its XOR-sum is provably 0,
when **no division trail** runs from the input division property to the unit
vector e_j.  So an UNSAT here is the strong answer, and it proves a
distinguisher.  A SAT result proves nothing at all.  It says only that this
technique fails to establish balancedness, since the division property is a
sound over-approximation of the true monomial behavior.  Every "no
distinguisher" statement below is therefore "none provable by this model",
never "none exists".

Model
-----
A division trail is a sequence of division-property vectors, one per
layer, each a valid transition of that layer.

* **S-box.**  k -> u is valid iff some monomial x^v with v >= k bitwise
  appears in the ANF of the product y^u.  The table is computed here from the
  actual AES S-box by Mobius transform and reduced to the minimal u per k,
  which loses nothing.  A division property set is only meaningful up to its
  minimal elements, since u' >= u is already covered by u.
* **Linear layers** are MixColumns over GF(2^8), ShiftRows, and the
  transpose, and they use the standard COPY/XOR decomposition.  Each input
  bit's value is split among the outputs it feeds (COPY), and each output bit
  is the integer sum of what reaches it (XOR), which forbids the 1+1 case
  automatically because the output is a 0/1 variable.  ShiftRows and the
  transpose are byte permutations, so they are pure re-indexing and create no
  variables.

Why this is tractable on a 2048-bit state
-----------------------------------------
A monolithic model would need 768 S-box tables per round and is hopeless.
But **one Castella round is nonlinear only block-locally**, since the three
AES rounds act within each 128-bit block and the transpose is linear.  So the
permutation is a DAG of 128-bit block computations wired by a byte
permutation, and only the blocks that can carry a nonzero division property
need variables at all.

The pruning is sound because an S-box can never take a nonzero input
division property to a zero output one.  The ANF of y^0 is the constant 1, so
u = 0 requires v = 0 >= k, which means k = 0.  All-zero output therefore
forces all-zero input through a whole block.

Asking for the output to be exactly e_j thus forces every block other than
the target's to be entirely zero, and those blocks are omitted rather than
solved for.  For a cube inside one block, the live block count is 1 at r = 1,
**2** at r = 2, 18 at r = 3, and 34 at r = 4, which is linear growth rather
than exponential.

A cube bit in an omitted block is the one exception, since that block cannot
be zero.  No trail exists then, so the target is balanced with nothing to
solve.  In counting terms, the m cube bits that cannot reach the target make
each of its input values repeat 2^m times, which is even.
`trivially_balanced` reports this case, which arises only at r = 1, where the
target's block is the only live one.

Validation
----------
Run on AES itself, with the same S-box and MixColumns, the model must
reproduce the Square distinguisher.  With one active byte, all 128 output bits
are balanced after 3 rounds and not after 4.  --validate checks both
directions.  The negative one matters as much as the positive, since a model
that proved everything balanced would also "reproduce" the first.

--validate --inverse gates the P^-1 layers the same way, but **at 2 rounds,
not 3**, for the layer-alignment reason SQUARE_BOUNDARY gives.  That is not a
weaker cipher.  Measured, AES^-1 is 128/128 balanced at 1 and 2 rounds and
0/128 at 3.

There are two consequences for an inside-out zero-sum, both adverse to the
backward half.  It reaches one S-box layer less than its round count suggests,
so the halves must not be budgeted symmetrically.  It also costs about 2.5x
the variables per round, since InvMixColumns has 472 nonzero bit-matrix
entries against MixColumns's 184.

Inside-out, and the coordinate trap in it
-----------------------------------------
`--inside-out FWD BWD` propagates ONE middle-state cube in both
directions and adds the round counts.  The two directions read a bit-set
differently (forward it is the middle state, and backward it is one
transpose past it), so `inside_out` transposes the cube for the backward
half.  Without that, the same bit-set names a row of the byte matrix
forward and a column backward, two different sets of states whose round
counts cannot be added.  A revision before 2026-08-04 did exactly that and
reported a 4-round zero-sum for the `block` cube, which has none.

A 1-round half decides the `block` cube without solving.  Its backward half
puts one byte of the cube in every block, so 120 cube bits cannot reach any
one target block, and `trivially_balanced` reports all 16 balanced.
`--inside-out 2 1 -c block` therefore certifies the 3-round zero-sum at the
cost of its forward half, the `-r 2 -c block` scan.

The `rowcol` cube is block 0 plus byte 0 of every other block, the middle
state of a 4-round zero-sum.  Both of its halves are 2 rounds, which drop no
cube bit, so `--inside-out 2 2 -c rowcol` decides it by solving.  Budget many
hours, since round 1 has all 16 blocks live.  One output bit took 20.0 min
forward and 10.0 min backward.

Through the sponge interface
----------------------------
`--sponge C` asks what a caller of the duplex at capacity C can reach.  The
caller XORs a final block into the rate, and a squeeze reads the rate after
one call of P.  The cube is every message bit of that block, the first
16R - 2 bytes of the rate, since its last two bytes hold the suffix and the
pad.  The targets are the rate output bits, and one balanced bit is already
a distinguisher, so this scan stops at the first balanced bit rather than
the first unbalanced one.

The capacity is constant over the cube, and the division property holds for
every value of the non-cube bits.  So the answer is the same whether the
capacity is known, as in unkeyed hashing, or secret, as in the MAC.

C = 2 decides every capacity when no bit is balanced.  A cube that sums to
zero on a bit makes every cube containing it sum to zero there too, and
C = 2's cube and targets contain those of every larger C.  So if no rate bit
is balanced at C = 2, none is at any C, from any cube a caller can choose.

Two round counts need no solving.  At r = 1, the cube strands bits outside
every target block, so `trivially_balanced` decides it.  At r = 2, the `block`
cube is balanced on all 2048 bits and lies inside every sponge cube, so the
sponge cube is balanced too.

At r = 3, the scan has not resolved.  At C = 2, an argument settles it,
because message bytes fill four whole blocks on an AES diagonal and the cube
over them balances every output bit.  So the open question starts at r = 4
for C = 2, and at r = 3 for C >= 4.

Two attacks are outside the model.  A conditional cube fixes some non-cube
bits to slow the first round, but the division property quantifies over
every constant, so it cannot express that choice.  A cube whose sum depends
on the key without vanishing needs a flagged division property, which this
program does not implement.

Usage
-----
  python3 permute-division-property.py --self-test
  python3 permute-division-property.py --validate    # AES gates, ~17 min
  python3 permute-division-property.py --validate --inverse   # ~13 min
  python3 permute-division-property.py --rounds 2 --cube block
  python3 permute-division-property.py --rounds 1 --cube byte --count
  python3 permute-division-property.py --rounds 2 --cube block --inverse
  python3 permute-division-property.py --inside-out 2 1 --cube block
  python3 permute-division-property.py --inside-out 2 2 --cube rowcol
  python3 permute-division-property.py --sponge 2 --rounds 3

It needs z3 and otherwise only the standard library.
"""

import argparse
import importlib.util
import os
import sys
import time
import types

import z3

import permute_model as PM

BLOCK_BITS = 128
BLOCK_BYTES = 16
N_BLOCKS = 16
AES_ROUNDS_PER_ROUND = 3

MC4 = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))
INV_MC4 = ((14, 11, 13, 9), (9, 14, 11, 13),
           (13, 9, 14, 11), (11, 13, 9, 14))


class SelfTestError(Exception):
    """A model piece disagrees with a value it must reproduce."""


def load(name: str, filename: str) -> types.ModuleType:
    """Import a sibling script by filename (they are not importable names)."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise SelfTestError(f"cannot load {filename}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SBOX = PM.SBOX


def gf_mul(a: int, b: int) -> int:
    """Multiply in GF(2^8) mod the AES polynomial 0x11B."""
    p = 0
    while b:
        if b & 1:
            p ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return p


# ------------------------------------------- the S-box division trail table


def mobius(truth: list[int]) -> set[int]:
    """ANF monomial masks of a Boolean function of 8 variables."""
    f = list(truth)
    for i in range(8):
        step = 1 << i
        for base in range(0, 256, step << 1):
            for j in range(base, base + step):
                f[j + step] ^= f[j]
    return {m for m in range(256) if f[m]}


def make_division_table(sbox: list[int]) -> dict[int, list[int]]:
    """k -> the minimal output division properties reachable through `sbox`."""
    anf_of = {}
    for u in range(256):
        truth = [1 if all((sbox[x] >> b) & 1
                          for b in range(8) if (u >> b) & 1) else 0
                 for x in range(256)]
        anf_of[u] = mobius(truth)
    table = {}
    for k in range(256):
        reach = [u for u in range(256)
                 if any((v & k) == k for v in anf_of[u])]
        table[k] = [u for u in reach
                    if not any(w != u and (u & w) == w for w in reach)]
    return table


INV_SBOX = [0] * 256
for _x in range(256):
    INV_SBOX[SBOX[_x]] = _x

TABLE = make_division_table(SBOX)
INV_TABLE = make_division_table(INV_SBOX)


def mc_bit_matrix(mat: tuple[tuple[int, ...], ...]) -> list[list[int]]:
    """A 4x4 GF(2^8) column matrix as a 32x32 bit matrix over F_2."""
    bits = [[0] * 32 for _ in range(32)]
    for r in range(4):
        for c in range(4):
            for bit in range(8):
                img = gf_mul(mat[r][c], 1 << bit)
                for ob in range(8):
                    if (img >> ob) & 1:
                        bits[8 * r + ob][8 * c + bit] = 1
    return bits


MC_BITS = mc_bit_matrix(MC4)
INV_MC_BITS = mc_bit_matrix(INV_MC4)


def inv_shift_rows_src(byte_idx: int) -> int:
    """The input byte index that InvShiftRows moves to byte_idx.

    Inverse of PM.shift_rows_src as a permutation, so rows shift right where
    the forward map shifts left.
    """
    col, row = divmod(byte_idx, 4)
    return 4 * ((col - row) % 4) + row


# --------------------------------------------------------------- the model


class Model:
    """Division-trail constraints over a DAG of 128-bit AES blocks."""

    def __init__(self) -> None:
        # Use a private context, because bare z3 declarations land in the
        # global one and perturb unrelated searches (see
        # permute-trail-search.py's totalizer self-test).
        self.ctx = z3.Context()
        self.s = z3.Solver(ctx=self.ctx)
        self.n_vars = 0
        self.n_sboxes = 0

    def fresh(self, count: int) -> list[z3.BoolRef]:
        """`count` new Boolean variables."""
        out = [z3.Bool(f"v{self.n_vars + i}", self.ctx) for i in range(count)]
        self.n_vars += count
        return out

    def _i(self, b: z3.BoolRef) -> z3.ArithRef:
        return z3.If(b, 1, 0, ctx=self.ctx)

    def zero(self, bits: list[z3.BoolRef]) -> None:
        """Force a division-property vector to be all zero."""
        for b in bits:
            self.s.add(z3.Not(b))

    def sbox_layer(self, bits: list[z3.BoolRef],
                   table: dict[int, list[int]] | None = None
                   ) -> list[z3.BoolRef]:
        """One parallel-S-box layer over len(bits)/8 bytes.

        `table` selects the S-box: TABLE for S, INV_TABLE for S^-1.
        """
        table = TABLE if table is None else table
        out = self.fresh(len(bits))
        for byte in range(len(bits) // 8):
            kin = bits[8 * byte:8 * byte + 8]
            kout = out[8 * byte:8 * byte + 8]

            def eq(vs: list[z3.BoolRef], val: int) -> z3.BoolRef:
                return z3.And([v if (val >> i) & 1 else z3.Not(v)
                               for i, v in enumerate(vs)], self.ctx)

            # z3 hash-conses, so the 256 input and 256 output patterns are
            # built once each and the disjunction reuses them.
            ins = [eq(kin, a) for a in range(256)]
            outs = [eq(kout, u) for u in range(256)]
            self.s.add(z3.Or([z3.And(ins[a], outs[u], self.ctx)
                              for a in range(256) for u in table[a]],
                             self.ctx))
            self.n_sboxes += 1
        return out

    def linear(self, bits: list[z3.BoolRef],
               matrix: list[list[int]]) -> list[z3.BoolRef]:
        """COPY/XOR division-trail model of y = matrix * bits over F_2."""
        rows, cols = len(matrix), len(bits)
        out = self.fresh(rows)
        split: dict[tuple[int, int], z3.BoolRef] = {}
        for j in range(rows):
            for i in range(cols):
                if matrix[j][i]:
                    split[(j, i)] = self.fresh(1)[0]
        for i in range(cols):
            fan = [split[(j, i)] for j in range(rows) if (j, i) in split]
            self.s.add(z3.Sum([self._i(x) for x in fan]) == self._i(bits[i]))
        for j in range(rows):
            fan = [split[(j, i)] for i in range(cols) if (j, i) in split]
            self.s.add(z3.Sum([self._i(x) for x in fan]) == self._i(out[j]))
        return out

    def aes_round(self, bits: list[z3.BoolRef]) -> list[z3.BoolRef]:
        """SubBytes, ShiftRows, MixColumns on one 128-bit block.

        Castella's aesenc order is ShiftRows then SubBytes, but the
        two commute.  ShiftRows permutes bytes and SubBytes acts bytewise,
        so this is the same layer sequence.
        """
        b = self.sbox_layer(bits)
        shifted: list[z3.BoolRef] = [None] * BLOCK_BITS  # type: ignore[list-item]
        for i in range(BLOCK_BYTES):
            src = PM.shift_rows_src(i)
            for k in range(8):
                shifted[8 * i + k] = b[8 * src + k]
        out: list[z3.BoolRef] = [None] * BLOCK_BITS  # type: ignore[list-item]
        for col in range(4):
            out[32 * col:32 * col + 32] = self.linear(
                shifted[32 * col:32 * col + 32], MC_BITS)
        return out

    def inv_aes_round(self, bits: list[z3.BoolRef]) -> list[z3.BoolRef]:
        """InvMixColumns, InvShiftRows, InvSubBytes on one 128-bit block.

        aes_round's three layers in reverse, each inverted.  That is the
        layer order of `aes_enc_inv` in include/aes_enc.hpp, aesimc then
        aesdeclast.  Round constants are absent here exactly as they are in
        the forward direction, because XOR with a constant does not change a
        division property.
        """
        mixed: list[z3.BoolRef] = [None] * BLOCK_BITS  # type: ignore[list-item]
        for col in range(4):
            mixed[32 * col:32 * col + 32] = self.linear(
                bits[32 * col:32 * col + 32], INV_MC_BITS)
        shifted: list[z3.BoolRef] = [None] * BLOCK_BITS  # type: ignore[list-item]
        for i in range(BLOCK_BYTES):
            src = inv_shift_rows_src(i)
            for k in range(8):
                shifted[8 * i + k] = mixed[8 * src + k]
        return self.sbox_layer(shifted, INV_TABLE)

    def block(self, bits: list[z3.BoolRef], aes_rounds: int,
              inverse: bool = False) -> list[z3.BoolRef]:
        """`aes_rounds` AES rounds on one block, forward or inverse."""
        step = self.inv_aes_round if inverse else self.aes_round
        for _ in range(aes_rounds):
            bits = step(bits)
        return bits


# ------------------------------------------------- Castella round wiring


def live_blocks(cube_blocks: set[int], target_block: int,
                rounds: int) -> list[set[int]]:
    """Which blocks need variables at each round, 1-based index 0..rounds-1.

    Forward reachability comes from the transpose, which sends block i's 16
    bytes to 16 different blocks, so one active block at round t makes every
    block reachable at round t+1.  The backward need is that the final state
    must be e_j, and an all-zero block output forces an all-zero block input,
    so only the target's block is live in the last round.
    """
    reach = [set(cube_blocks)]
    for _ in range(1, rounds):
        reach.append(set(range(N_BLOCKS)) if reach[-1] else set())
    need = [set(range(N_BLOCKS)) for _ in range(rounds)]
    need[rounds - 1] = {target_block}
    return [r & n for r, n in zip(reach, need)]


def trivially_balanced(cube_bits: set[int], target_block: int,
                       rounds: int) -> str | None:
    """Why every output bit of `target_block` is balanced unsolved, or None.

    A block the cube cannot reach is constant over the cube.  A cube bit
    outside the live round-1 blocks cannot reach the target, so no division
    trail can carry it there, and the target's inputs repeat each value an
    even number of times.  The second case arises only at r = 1, since every
    block is live in round 1 otherwise.
    """
    cube_blocks = {b // BLOCK_BITS for b in cube_bits}
    live = live_blocks(cube_blocks, target_block, rounds)
    if not live[rounds - 1]:
        return "unreachable from the cube"
    stranded = sum(1 for b in cube_bits if b // BLOCK_BITS not in live[0])
    if stranded:
        return f"{stranded} cube bits cannot reach it"
    return None


def build_trail(m: Model, cube_bits: set[int], target_block: int,
                rounds: int, inverse: bool = False
                ) -> list[z3.BoolRef] | None:
    """Build a division trail from the cube into `target_block`.

    Returns that block's 128 output bits, so one build serves all 128 target
    offsets.  The model's shape depends on which block the target sits in,
    never on which bit within it.  Returns None when `trivially_balanced`
    finds every one of the block's output bits balanced with nothing to
    solve.

    With `inverse`, the same wiring models `P^-1` instead of `P`, for the
    backward half of an inside-out zero-sum.  Each round applies three
    *inverse* AES rounds, and the transposes sit between rounds exactly as
    they do forward.

    The dropped transpose differs between the two directions.  `P` is
    (T . A)^r, so the forward build drops the *trailing* T, which is a bit
    permutation of the output and only relabels which bit is asked about.
    `P^-1` is (A^-1 . T)^r, so the mirrored build drops the *leading* T
    instead, and that one is not free, since permuting the input relabels the
    cube.

    Dropping it means the cube is specified in the coordinates that feed the
    first inverse AES round, which is the backward analogue of "a whole block"
    and the convention these results are stated in.  A cube given in
    pre-transpose coordinates is a different cube, not the same one written
    differently.
    """
    if trivially_balanced(cube_bits, target_block, rounds) is not None:
        return None
    cube_blocks = {b // BLOCK_BITS for b in cube_bits}
    live = live_blocks(cube_blocks, target_block, rounds)

    # Round 1 input: the cube's indicator vector, on the live blocks only.
    state: dict[int, list[z3.BoolRef]] = {}
    for blk in live[0]:
        bits = m.fresh(BLOCK_BITS)
        for off in range(BLOCK_BITS):
            idx = blk * BLOCK_BITS + off
            m.s.add(bits[off] if idx in cube_bits else z3.Not(bits[off]))
        state[blk] = bits

    for rnd in range(rounds):
        outs = {blk: m.block(bits, AES_ROUNDS_PER_ROUND, inverse)
                for blk, bits in state.items()}
        if rnd == rounds - 1:
            return outs[target_block]
        state = transpose_state(m, outs, live[rnd + 1])
    raise SelfTestError("build_trail: unreachable")


def transpose_state(m: Model, outs: dict[int, list[z3.BoolRef]],
                    nxt_live: set[int]) -> dict[int, list[z3.BoolRef]]:
    """Wire one round's block outputs through the transpose.

    Block i byte b becomes block b byte i.  A destination block that is not
    live must be entirely zero, which zeroes the byte feeding it.
    """
    for bits in outs.values():
        for byte in range(BLOCK_BYTES):
            if byte not in nxt_live:
                m.zero(bits[8 * byte:8 * byte + 8])
    nxt: dict[int, list[z3.BoolRef]] = {}
    for dst in nxt_live:
        row: list[z3.BoolRef] = []
        for src in range(N_BLOCKS):
            if src in outs:
                row += outs[src][8 * dst:8 * dst + 8]
            else:
                zeros = m.fresh(8)
                m.zero(zeros)
                row += zeros
        nxt[dst] = row
    return nxt


# ------------------------------------------------------------- the queries


def check_bit(m: Model, out: list[z3.BoolRef], blk: int,
              off: int) -> z3.CheckSatResult:
    """Decide one output bit and print its verdict as soon as it lands.

    Printing each bit as it is decided keeps every verdict already paid for
    when a long scan is killed or crashes.
    """
    t0 = time.time()
    res = m.s.check(*[out[i] if i == off else z3.Not(out[i])
                      for i in range(BLOCK_BITS)])
    verdict = ("balanced" if res == z3.unsat
               else "not balanced" if res == z3.sat else "unknown (timeout)")
    print(f"  block {blk} bit {off}: {verdict} [{time.time() - t0:.0f} s]",
          flush=True)
    return res


def scan_block(m: Model, out: list[z3.BoolRef], blk: int,
               count: bool, limit: int = BLOCK_BITS) -> tuple[int, int, int]:
    """Check the first `limit` offsets of target block `blk` (all 128).

    Returns (balanced, unknown, stopped_at).  stopped_at is the offset that
    ended the scan early, or -1 if it ran to the end.  The caller says why it
    stopped, since only the caller knows the round count.
    """
    balanced = unknown = 0
    for off in range(limit):
        res = check_bit(m, out, blk, off)
        if res == z3.unsat:
            balanced += 1
        elif res == z3.unknown:
            unknown += 1
            if not count:
                return balanced, unknown, off
        elif not count:
            return balanced, unknown, off
    return balanced, unknown, -1


# pylint: disable-next=too-many-arguments,too-many-positional-arguments,too-many-locals
def scan(cube_bits: set[int], rounds: int, timeout_s: float,
         count: bool, inverse: bool = False,
         max_bits: int | None = None) -> bool:
    """Report balancedness over all 2048 output bits, or the first `max_bits`.

    One model per target block, reused across that block's 128 offsets via
    assumptions.  Building dominates solving here, and the model's shape does
    not depend on the offset.  Returns True when every bit decided is
    balanced.  With `inverse`, propagates through `P^-1`.

    `max_bits` takes the bits in order, block 0 bit 0 first, so a small value
    builds only block 0's model.  Its result covers only those bits and is
    reported as partial, since a distinguisher needs the whole state.
    """
    total = N_BLOCKS * BLOCK_BITS if max_bits is None else max_bits
    balanced = unknown = decided = 0
    reported = False
    for blk in range(N_BLOCKS):
        if decided >= total:
            break
        limit = min(BLOCK_BITS, total - decided)
        t0 = time.time()
        m = Model()
        out = build_trail(m, cube_bits, blk, rounds, inverse)
        if out is None:
            balanced += limit
            decided += limit
            print(f"  block {blk:>2}: "
                  f"{trivially_balanced(cube_bits, blk, rounds)}, all "
                  f"{limit} bits balanced [{time.time() - t0:.0f} s]",
                  flush=True)
            continue
        m.s.set("timeout", int(timeout_s * 1000))
        if not reported:
            print(f"  model per target block: {m.n_vars} vars, "
                  f"{m.n_sboxes} S-boxes, built in {time.time() - t0:.1f} s",
                  flush=True)
            reported = True
        n_bal, n_unk, stopped = scan_block(m, out, blk, count, limit)
        balanced += n_bal
        unknown += n_unk
        decided += limit
        if stopped >= 0:
            if n_unk:
                print(f"  INCONCLUSIVE at block {blk} bit {stopped}, which "
                      f"timed out at {timeout_s:.0f} s: neither a "
                      f"distinguisher nor a refutation (raise -t, or "
                      f"--count to keep going)")
            else:
                print(f"  no full zero-sum distinguisher over {rounds} "
                      f"round(s), since block {blk} bit {stopped} is not "
                      f"provably balanced (stopping; --count to continue)")
            return False
        print(f"  block {blk:>2}: {balanced} balanced so far "
              f"[{time.time() - t0:.0f} s]", flush=True)
    if max_bits is not None:
        return report_partial(balanced, unknown, decided)
    return report_scan(balanced, unknown, rounds)


def report_scan(balanced: int, unknown: int, rounds: int) -> bool:
    """Print a completed scan's verdict; True when every bit is balanced."""
    total = N_BLOCKS * BLOCK_BITS
    if unknown:
        print(f"  {balanced}/{total} balanced, {unknown} unknown (timeout) "
              f"-- INCONCLUSIVE")
    elif balanced == total:
        print(f"  ALL {total} output bits balanced -- integral "
              f"distinguisher over {rounds} round(s)")
    else:
        print(f"  {balanced}/{total} output bits balanced")
    return balanced == total


def report_partial(balanced: int, unknown: int, decided: int) -> bool:
    """Print a partial scan's result; True when every decided bit balances."""
    rest = decided - balanced - unknown
    print(f"  first {decided} of {N_BLOCKS * BLOCK_BITS} output bits: "
          f"{balanced} balanced, {unknown} unknown (timeout), {rest} not "
          f"provably balanced -- a partial check, which establishes no "
          f"distinguisher")
    return balanced == decided


# ----------------------------------------------------- inside-out zero-sums


# pylint: disable-next=too-many-arguments,too-many-positional-arguments
def half(cube_bits: set[int], rounds: int, timeout_s: float, count: bool,
         inverse: bool, max_bits: int | None = None) -> bool:
    """One direction of an inside-out zero-sum; True when it is balanced.

    `rounds` = 0 is balanced by definition and costs no solving.  Over an
    affine cube of dimension d >= 1, every coordinate sums to zero, since each
    free coordinate takes both values 2^(d-1) times and each fixed one is
    added 2^d times, so the identity map already zero-sums.  Allowing it is
    what makes `--inside-out 2 0` reproduce the one-directional result and act
    as a consistency check on the two-directional machinery.
    """
    which = "P^-1 backward" if inverse else "P forward"
    if rounds == 0:
        print(f"  {which} 0 round(s): balanced by definition (a cube sums "
              f"to zero under the identity)", flush=True)
        return True
    print(f"  {which} {rounds} round(s):", flush=True)
    return scan(cube_bits, rounds, timeout_s, count, inverse, max_bits)


def transpose_cube_bits(cube_bits: set[int]) -> set[int]:
    """Re-express a middle-state cube in the backward build's coordinates.

    The two directions do not read a bit-set the same way.  `build_trail`
    drops the *trailing* transpose going forward, which only relabels output
    bits, so a forward cube IS the middle state.  It drops the *leading* one
    going backward, so a backward cube is taken one transpose past the middle
    state.

    Handing both halves the same bit-set therefore names two different sets of
    states, for `block` a row of the byte matrix forward and a column
    backward, and their round counts cannot be added.  Applying the transpose
    here is what makes `inside_out`'s two halves share one cube.

    Bit index = 128*block + 8*byte + k, and the transpose exchanges block
    and byte, so the bit within the byte is carried across untouched.
    """
    out = set()
    for idx in cube_bits:
        blk, rem = divmod(idx, BLOCK_BITS)
        byte, k = divmod(rem, 8)
        out.add(byte * BLOCK_BITS + blk * 8 + k)
    return out


# pylint: disable-next=too-many-arguments,too-many-positional-arguments
def inside_out(cube_bits: set[int], r_fwd: int, r_bwd: int,
               timeout_s: float, count: bool,
               max_bits: int | None = None) -> bool:
    """Zero-sum running P forward r_fwd rounds and P^-1 backward r_bwd.

    The two halves are *independent* given the cube.  Both consume the same
    middle-state division property and propagate outward, so there is no joint
    constraint and no combined model.  What they do NOT share is a coordinate
    system, so the backward half is given `transpose_cube_bits(cube_bits)`
    rather than `cube_bits` (see there).  With that, both halves describe the
    same set of middle states, and the zero-sum over r_fwd + r_bwd rounds
    holds exactly when each is balanced.

    Balancedness is required on ALL 2048 bits of each end, not one bit.  A
    single balanced output bit is a distinguisher for one direction, but a
    zero-sum *partition* is a statement about the whole state at both
    ends, so a partial result on either half establishes nothing here.

    Read a negative here as weak because a SAT bounds the technique and never
    `P`.  A positive is a proof, given the model.
    """
    print(f"== inside-out zero-sum: {r_fwd} forward + {r_bwd} backward "
          f"= {r_fwd + r_bwd} round(s)", flush=True)
    print("  one shared middle-state cube; the backward half reads it "
          "through the transpose", flush=True)
    t0 = time.time()
    fwd = half(cube_bits, r_fwd, timeout_s, count, inverse=False,
               max_bits=max_bits)
    if not fwd and not count:
        print(f"  forward half is not balanced -- no zero-sum at "
              f"({r_fwd}, {r_bwd}); the backward half is not attempted "
              f"[{time.time() - t0:.0f} s]")
        return False
    bwd = half(transpose_cube_bits(cube_bits), r_bwd, timeout_s, count,
               inverse=True, max_bits=max_bits)
    ok = fwd and bwd
    if ok and max_bits is not None:
        print(f"  both halves balanced on their first {max_bits} bit(s) "
              f"[{time.time() - t0:.0f} s] -- a partial check, which "
              f"establishes no zero-sum")
    elif ok:
        print(f"  ZERO-SUM over {r_fwd + r_bwd} round(s): both halves "
              f"balanced on all {N_BLOCKS * BLOCK_BITS} bits "
              f"[{time.time() - t0:.0f} s]")
    else:
        beaten = "backward" if fwd else "forward"
        print(f"  no zero-sum at ({r_fwd}, {r_bwd}) -- the {beaten} half "
              f"is not provably balanced [{time.time() - t0:.0f} s]")
    return ok


# ------------------------------------------- through the sponge interface


def sponge_cube(capacity_blocks: int) -> set[int]:
    """The largest cube a duplex caller controls at capacity C.

    It is every message bit of a final absorbed block, the first 16R - 2
    bytes of the rate, since the suffix and the pad fill the last two.  A
    bit's index is 8 times its state byte index plus its bit, so the cube is
    a prefix of the state.
    """
    rate_bytes = BLOCK_BYTES * (N_BLOCKS - capacity_blocks)
    return set(range(8 * (rate_bytes - 2)))


def sponge_target_offsets(capacity_blocks: int) -> range:
    """The offsets within every target block that a squeeze reveals.

    A squeeze reveals output blocks 0..R-1.  The forward build drops P's
    trailing transpose, which sends block i byte b to block b byte i.  So in
    the build's coordinates, the rate is bytes 0..R-1 of every block, not
    blocks 0..R-1.
    """
    return range(8 * (N_BLOCKS - capacity_blocks))


# pylint: disable-next=too-many-locals
def sponge_scan(capacity_blocks: int, rounds: int, timeout_s: float,
                count: bool) -> bool:
    """Look for a balanced rate output bit over the sponge cube.

    Unlike `scan`, this stops at the first balanced bit unless `count`,
    since one output bit that sums to zero is a distinguisher.  Returns True
    when one is found.  A timeout neither stops the scan nor counts as
    unbalanced.
    """
    cube = sponge_cube(capacity_blocks)
    offsets = sponge_target_offsets(capacity_blocks)
    balanced = unbalanced = unknown = 0
    reported = False
    for blk in range(N_BLOCKS):
        t0 = time.time()
        m = Model()
        out = build_trail(m, cube, blk, rounds)
        if out is None:
            balanced += len(offsets)
            print(f"  block {blk:>2}: "
                  f"{trivially_balanced(cube, blk, rounds)}, all "
                  f"{len(offsets)} rate bits balanced", flush=True)
            if not count:
                return report_sponge_scan(balanced, unbalanced, unknown,
                                          rounds)
            continue
        m.s.set("timeout", int(timeout_s * 1000))
        if not reported:
            print(f"  model per target block: {m.n_vars} vars, "
                  f"{m.n_sboxes} S-boxes, built in {time.time() - t0:.1f} s",
                  flush=True)
            reported = True
        for off in offsets:
            res = check_bit(m, out, blk, off)
            if res == z3.unsat:
                balanced += 1
                if not count:
                    return report_sponge_scan(balanced, unbalanced, unknown,
                                              rounds)
            elif res == z3.unknown:
                unknown += 1
            else:
                unbalanced += 1
        print(f"  block {blk:>2}: {balanced} balanced, {unbalanced} not, "
              f"{unknown} unknown so far [{time.time() - t0:.0f} s]",
              flush=True)
    return report_sponge_scan(balanced, unbalanced, unknown, rounds)


def report_sponge_scan(balanced: int, unbalanced: int, unknown: int,
                       rounds: int) -> bool:
    """Print a sponge scan's verdict; True when a rate bit is balanced."""
    if balanced:
        print(f"  {balanced} rate output bit(s) balanced -- a zero-sum "
              f"through the sponge interface over {rounds} round(s)")
    elif unknown:
        print(f"  none balanced, {unbalanced} not, {unknown} unknown "
              f"(timeout) -- INCONCLUSIVE")
    else:
        print(f"  none of {unbalanced} rate output bits provably balanced "
              f"over {rounds} round(s), at this capacity or any larger one")
    return balanced > 0


# ------------------------------------------------------------ validation


def aes_scan(active_bytes: set[int], rounds: int, timeout_s: float,
             count: bool, inverse: bool = False) -> None:
    """The same machinery on plain AES, over one block and `rounds` AES rounds."""
    cube = {8 * b + k for b in active_bytes for k in range(8)}
    which = "AES^-1" if inverse else "AES"
    balanced = 0
    for target in range(BLOCK_BITS):
        m = Model()
        bits = m.fresh(BLOCK_BITS)
        for i in range(BLOCK_BITS):
            m.s.add(bits[i] if i in cube else z3.Not(bits[i]))
        out = m.block(bits, rounds, inverse)
        for i in range(BLOCK_BITS):
            m.s.add(out[i] if i == target else z3.Not(out[i]))
        m.s.set("timeout", int(timeout_s * 1000))
        res = m.s.check()
        if res == z3.unsat:
            balanced += 1
        elif res == z3.unknown:
            # A timeout is not a reachable bit, and reporting it as one would
            # pass the negative gate without deciding anything.
            print(f"  {which} {rounds} rounds, active bytes "
                  f"{sorted(active_bytes)}: bit {target} timed out "
                  f"-- INCONCLUSIVE")
            return
        elif not count:
            print(f"  {which} {rounds} rounds, active bytes "
                  f"{sorted(active_bytes)}: bit {target} reachable "
                  f"-- NOT all balanced")
            return
    print(f"  {which} {rounds} rounds, active bytes {sorted(active_bytes)}: "
          f"{balanced}/128 balanced")


# Rounds at which the Square distinguisher still holds, per direction.
# The inverse boundary is one LOWER because of layer alignment, not anything
# about the cipher.  aes_round is SB, SR, MC, so r forward rounds end on a
# *linear* layer, while inv_aes_round is MC^-1, SR^-1, SB^-1, so r inverse
# rounds end on an *S-box*.  A division property crosses a linear layer
# untouched and never survives an S-box, so the inverse direction spends one
# nonlinear layer past the point the forward direction is measured at.
# Measured, AES^-1 gives 128/128 at 1 and 2 rounds and 0/128 at 3, against
# 128/128 at 3 forward.
SQUARE_BOUNDARY = {False: 3, True: 2}


def validate(timeout_s: float, inverse: bool = False) -> None:
    """Reproduce AES's Square distinguisher, in both directions.

    "Both directions" here means the positive and negative gates, N rounds
    balanced and N+1 not, which is what stops a model that proves everything
    balanced from passing.  With `inverse`, the same pair runs against the
    inverse cipher at its own boundary, which is 2 rather than 3 (see
    SQUARE_BOUNDARY).

    If the inverse layers were mis-wired, by a transposed InvMixColumns, the
    wrong ShiftRows sign, or an INV_TABLE built from the forward S-box, the
    boundary moves off 2 and one of the two gates fails.  What this does NOT
    catch is a wrong round *boundary*, since both gates would shift together.
    `self_test_inverse` covers the pieces, and the concrete round-trip covers
    their composition.
    """
    which = "AES^-1" if inverse else "AES"
    good = SQUARE_BOUNDARY[inverse]
    print(f"== validation against {which} "
          f"(same S-box and MixColumns as the model's)", flush=True)
    t0 = time.time()
    print(f"  {good + 1} rounds, 1 active byte: expect NOT all balanced ...",
          flush=True)
    aes_scan({0}, good + 1, timeout_s, count=False, inverse=inverse)
    print(f"  {good} rounds, 1 active byte: expect 128/128 balanced "
          f"(the Square distinguisher) ...", flush=True)
    aes_scan({0}, good, timeout_s, count=True, inverse=inverse)
    print(f"  [{time.time() - t0:.0f} s]")


def self_test() -> None:
    """Check the table and the layer matrices against values they must meet."""
    if TABLE[0] != [0]:
        raise SelfTestError(f"TABLE[0] is {TABLE[0]}, expected [0]")
    for k in range(1, 256):
        if 0 in TABLE[k]:
            raise SelfTestError(
                f"TABLE[{k:#04x}] contains 0: a nonzero division property "
                f"would vanish, and the sparse block pruning relies on it "
                f"being impossible")
    if TABLE[0xFF] != [0xFF]:
        raise SelfTestError(
            f"TABLE[0xff] is {TABLE[0xff]}, expected [0xff] -- the top "
            f"monomial must survive for a bijective S-box")
    if sorted(TABLE[1]) != [1, 2, 4, 8, 16, 32, 64, 128]:
        raise SelfTestError(
            f"TABLE[1] is {sorted(TABLE[1])}, expected the eight weight-1 "
            f"masks")
    for col in ([1, 0, 0, 0], [0x53, 0xCA, 0x00, 0xFF]):
        ref = [gf_mul(MC4[r][0], col[0]) ^ gf_mul(MC4[r][1], col[1])
               ^ gf_mul(MC4[r][2], col[2]) ^ gf_mul(MC4[r][3], col[3])
               for r in range(4)]
        if PM.mix_column(col) != ref:
            raise SelfTestError(
                f"mix_column{tuple(col)} is {PM.mix_column(col)}, expected "
                f"the GF(2^8) MDS product {ref}")
    want = {1: 1, 2: 2, 3: 18, 4: 34}
    for rounds, blocks in want.items():
        live = live_blocks({0}, 0, rounds)
        got = sum(len(s) for s in live)
        if got != blocks:
            raise SelfTestError(
                f"{rounds} round(s): {got} live blocks, expected {blocks}")
    self_test_inverse()
    self_test_cube_transpose()
    self_test_trivially_balanced()
    self_test_sponge()
    print("self-test: OK")


def self_test_sponge() -> None:
    """Check the sponge cube and targets against the duplex's geometry.

    The targets are re-derived here from PM.transpose_map, so a target set
    read as blocks 0..R-1, the likely mistake, fails.  The nesting and the
    `block` containment are what let C = 2 decide every capacity and r = 2
    follow from the `block` scan.
    """
    block = CUBES["block"]()
    tmap = PM.transpose_map(N_BLOCKS)
    smaller: set[int] = set()
    for c in (8, 6, 4, 2):
        rate = N_BLOCKS - c
        cube = sponge_cube(c)
        if len(cube) != 8 * (BLOCK_BYTES * rate - 2):
            raise SelfTestError(
                f"C = {c}: the sponge cube has {len(cube)} bits, expected "
                f"the {8 * (BLOCK_BYTES * rate - 2)} of 16R - 2 bytes")
        if not smaller < cube:
            raise SelfTestError(
                f"C = {c}: the sponge cube must strictly contain every "
                f"larger capacity's")
        if not block <= cube:
            raise SelfTestError(
                f"C = {c}: the sponge cube must contain the block cube")
        for blk in range(N_BLOCKS):
            want = {8 * byte + k for byte in range(BLOCK_BYTES)
                    if tmap[(blk, byte)][0] < rate for k in range(8)}
            if set(sponge_target_offsets(c)) != want:
                raise SelfTestError(
                    f"C = {c}: block {blk}'s rate offsets disagree with "
                    f"the transpose")
            if trivially_balanced(cube, blk, 1) is None:
                raise SelfTestError(
                    f"C = {c}: block {blk} at 1 round must be decided "
                    f"without solving")
            if trivially_balanced(cube, blk, 2) is not None:
                raise SelfTestError(
                    f"C = {c}: block {blk} at 2 rounds must need solving")
        smaller = cube


def self_test_trivially_balanced() -> None:
    """Check each way a target block is decided without solving.

    The column cube at 1 round is the backward half of the 3-round inside-out
    zero-sum.  Each target block is reached by its own byte only, so the other
    120 cube bits are stranded.
    """
    block = CUBES["block"]()
    column = transpose_cube_bits(block)
    cases = (
        (block, 0, 1, None),
        (block, 5, 1, "unreachable from the cube"),
        (column, 0, 1, "120 cube bits cannot reach it"),
        (column, 7, 1, "120 cube bits cannot reach it"),
        (column, 0, 2, None),
        (CUBES["rowcol"](), 3, 2, None),
    )
    for cube, target, rounds, want in cases:
        got = trivially_balanced(cube, target, rounds)
        if got != want:
            raise SelfTestError(
                f"trivially_balanced({len(cube)}-bit cube, block {target}, "
                f"{rounds} round(s)) is {got!r}, expected {want!r}")
    rowcol = CUBES["rowcol"]()
    if len(rowcol) != 248 or transpose_cube_bits(rowcol) != rowcol:
        raise SelfTestError(
            "the rowcol cube must be the 248 bits of block 0 and byte 0 of "
            "every block, which the transpose fixes")


def self_test_cube_transpose() -> None:
    """Check the cube transpose against what the wiring must do.

    The identity would pass a size check and an involution check, and the
    identity is exactly the bug this function exists to fix, so the last
    two checks are the discriminating ones.
    """
    block = CUBES["block"]()
    got = transpose_cube_bits(block)
    if len(got) != len(block):
        raise SelfTestError(
            f"transpose_cube_bits changed the cube size, {len(block)} -> "
            f"{len(got)}")
    if transpose_cube_bits(got) != block:
        raise SelfTestError("transpose_cube_bits is not an involution")
    want = {blk * BLOCK_BITS + k for blk in range(N_BLOCKS) for k in range(8)}
    if got != want:
        raise SelfTestError(
            "transpose_cube_bits does not send block 0 (a row of the byte "
            "matrix) to byte 0 of every block (a column)")
    if got == block:
        raise SelfTestError(
            "transpose_cube_bits is the identity on the block cube: the "
            "backward half would read the same coordinates as the forward "
            "one, which is the defect it exists to remove")


def self_test_inverse() -> None:
    """Check the inverse layers actually invert the forward ones.

    Each check is an identity the forward piece and its inverse must
    satisfy together, so a sign error or a transposed matrix fails here
    rather than silently producing a wrong division property.
    """
    self_test_inverse_sbox()
    self_test_inverse_layers()


def self_test_inverse_layers() -> None:
    """InvShiftRows and InvMixColumns invert their forward counterparts."""
    for i in range(BLOCK_BYTES):
        if inv_shift_rows_src(PM.shift_rows_src(i)) != i:
            raise SelfTestError(
                f"InvShiftRows does not invert ShiftRows at byte {i}")
    for i in range(32):
        for j in range(32):
            dot = sum(MC_BITS[i][k] * INV_MC_BITS[k][j]
                      for k in range(32)) % 2
            if dot != (1 if i == j else 0):
                raise SelfTestError(
                    f"MC_BITS . INV_MC_BITS is not the identity at "
                    f"({i}, {j}) -- InvMixColumns does not invert "
                    f"MixColumns over F_2")


def self_test_inverse_sbox() -> None:
    """INV_SBOX inverts SBOX, and INV_TABLE is really the inverse's table."""
    for x in range(256):
        if INV_SBOX[SBOX[x]] != x:
            raise SelfTestError(
                f"INV_SBOX[SBOX[{x}]] is {INV_SBOX[SBOX[x]]}, expected {x}")
    if INV_TABLE[0] != [0]:
        raise SelfTestError(f"INV_TABLE[0] is {INV_TABLE[0]}, expected [0]")
    if INV_TABLE[0xFF] != [0xFF]:
        raise SelfTestError(
            f"INV_TABLE[0xff] is {INV_TABLE[0xFF]}, expected [0xff] -- the "
            f"top monomial must survive for a bijective S-box")
    for k in range(1, 256):
        if 0 in INV_TABLE[k]:
            raise SelfTestError(
                f"INV_TABLE[{k:#04x}] contains 0: the sparse block pruning "
                f"relies on a nonzero division property never vanishing, in "
                f"the inverse direction too")
    # Everything above holds of the FORWARD table too, so on its own it
    # would pass if INV_TABLE had been built from the wrong S-box, the
    # likeliest way to get this wrong.  These two checks discriminate.
    identity = make_division_table(list(range(256)))
    for k in range(256):
        if identity[k] != [k]:
            raise SelfTestError(
                f"make_division_table(identity)[{k}] is {identity[k]}, "
                f"expected [{k}] -- the table builder itself is wrong, so "
                f"neither direction's table can be trusted")
    differing = [k for k in range(256) if TABLE[k] != INV_TABLE[k]]
    if not differing:
        raise SelfTestError(
            "INV_TABLE equals TABLE at every k: it was built from the "
            "forward S-box, and the inverse direction is silently modeling "
            "the forward one")


CUBES = {
    # One whole byte, the byte-aligned cube the random probes never draw.
    "byte": lambda: set(range(8)),
    # Eight bits, one in each of eight different bytes, has the same
    # dimension as "byte", so it isolates alignment from cube size.
    "scattered": lambda: {8 * byte for byte in range(8)},
    "column": lambda: {8 * (4 * 0 + r) + k for r in range(4)
                       for k in range(8)},
    # Byte 0 of every block, a column of the byte matrix rather than an AES
    # column.  It is the control for "rowcol", whose row it lacks.
    "matrix-column": lambda: {blk * BLOCK_BITS + k for blk in range(N_BLOCKS)
                              for k in range(8)},
    "block": lambda: set(range(BLOCK_BITS)),
    "two-blocks": lambda: set(range(2 * BLOCK_BITS)),
    # Block 0 plus byte 0 of every block, a row and a column of the byte
    # matrix, so it serves both halves of an inside-out zero-sum.
    "rowcol": lambda: set(range(BLOCK_BITS)) | {
        blk * BLOCK_BITS + k for blk in range(N_BLOCKS) for k in range(8)},
}


# pylint: disable-next=too-many-branches,too-many-statements
def main() -> None:
    """Run the requested scan and report."""
    ap = argparse.ArgumentParser(
        description="Bit-based division property for Castella::permute.")
    ap.add_argument("-r", "--rounds", type=int, default=1,
                    help="Castella rounds to analyze (default: 1)")
    ap.add_argument("-c", "--cube", choices=sorted(CUBES), default="byte",
                    help="which structured cube to activate (default: byte)")
    ap.add_argument("-b", "--bits", type=int, default=None,
                    help="override --cube with this many active bits inside "
                         "one byte, for finding the smallest cube that still "
                         "distinguishes")
    ap.add_argument("-t", "--time-limit", type=float, default=300.0,
                    help="per-bit solver time limit in seconds "
                         "(default: 300)")
    ap.add_argument("--count", action="store_true",
                    help="count every balanced bit instead of stopping at "
                         "the first that is not")
    ap.add_argument("--max-bits", type=int, metavar="N", default=None,
                    help="decide only the first N output bits of each "
                         "scan, block 0 bit 0 first, and report the result "
                         "as partial.  An inside-out run applies it to each "
                         "half.  Not with --sponge")
    ap.add_argument("--inside-out", type=int, nargs=2,
                    metavar=("FWD", "BWD"), default=None,
                    help="zero-sum from a middle state.  Run P forward FWD "
                         "rounds and P^-1 backward BWD from ONE cube, "
                         "covering FWD+BWD.  --cube names the cube in "
                         "middle-state coordinates, and the backward half "
                         "reads it through the transpose.  Either may be 0.  "
                         "Overrides --rounds and --inverse")
    ap.add_argument("--inverse", action="store_true",
                    help="propagate through P^-1 instead of P, which is the "
                         "backward half of an inside-out zero-sum.  The cube "
                         "is taken in the coordinates that feed the first "
                         "inverse AES round (see build_trail on the dropped "
                         "transpose)")
    ap.add_argument("--sponge", type=int, metavar="C", default=None,
                    help="look for a balanced rate output bit over the "
                         "largest cube a duplex caller controls at capacity "
                         "C (2, 4, 6, or 8), with the capacity known or "
                         "secret.  C = 2 decides every capacity when no bit is "
                         "balanced.  Forward only, and it overrides --cube and "
                         "--bits")
    ap.add_argument("--validate", action="store_true",
                    help="reproduce AES's Square distinguisher and exit.  "
                         "It honors --inverse, which gates the inverse "
                         "layers")
    ap.add_argument("--self-test", action="store_true",
                    help="check this program's own pieces and exit")
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return
    if args.validate:
        validate(args.time_limit, args.inverse)
        return
    if args.inside_out is not None:
        r_fwd, r_bwd = args.inside_out
        if not 0 <= r_fwd <= 16 or not 0 <= r_bwd <= 16:
            print("--inside-out rounds must each be in 0..16",
                  file=sys.stderr)
            sys.exit(2)
        if r_fwd == 0 and r_bwd == 0:
            print("--inside-out 0 0 covers no rounds", file=sys.stderr)
            sys.exit(2)
    elif not 1 <= args.rounds <= 16:
        print("--rounds must be in 1..16", file=sys.stderr)
        sys.exit(2)

    n_bits = N_BLOCKS * BLOCK_BITS
    if args.max_bits is not None and not 1 <= args.max_bits <= n_bits:
        print(f"--max-bits must be in 1..{n_bits}", file=sys.stderr)
        sys.exit(2)

    if args.sponge is not None:
        if args.max_bits is not None:
            print("--max-bits does not apply to --sponge", file=sys.stderr)
            sys.exit(2)
        if args.sponge not in (2, 4, 6, 8):
            print("--sponge must be 2, 4, 6, or 8", file=sys.stderr)
            sys.exit(2)
        if args.inverse or args.inside_out is not None:
            print("--sponge is forward only", file=sys.stderr)
            sys.exit(2)
        cube = sponge_cube(args.sponge)
        print(f"== Castella P, {args.rounds} round(s), sponge cube at "
              f"C = {args.sponge} ({len(cube)} active bits), rate output "
              f"bits only", flush=True)
        live = live_blocks({b // BLOCK_BITS for b in cube}, 0, args.rounds)
        print(f"  live blocks per round: {[len(s) for s in live]} "
              f"(total {sum(len(s) for s in live)})", flush=True)
        sponge_scan(args.sponge, args.rounds, args.time_limit, args.count)
        return

    if args.bits is not None:
        if not 1 <= args.bits <= BLOCK_BITS:
            print(f"--bits must be in 1..{BLOCK_BITS}", file=sys.stderr)
            sys.exit(2)
        cube = set(range(args.bits))
        name = f"{args.bits} bit(s)"
    else:
        cube = CUBES[args.cube]()
        name = f"'{args.cube}'"
    if args.inside_out is not None:
        r_fwd, r_bwd = args.inside_out
        print(f"== Castella, cube {name} ({len(cube)} active bits) at the "
              f"middle state", flush=True)
        inside_out(cube, r_fwd, r_bwd, args.time_limit, args.count,
                   args.max_bits)
        return

    direction = "P^-1" if args.inverse else "P"
    print(f"== Castella {direction}, {args.rounds} round(s), cube {name} "
          f"({len(cube)} active bits)", flush=True)
    live = live_blocks({b // BLOCK_BITS for b in cube}, 0, args.rounds)
    print(f"  live blocks per round: {[len(s) for s in live]} "
          f"(total {sum(len(s) for s in live)})", flush=True)
    scan(cube, args.rounds, args.time_limit, args.count, args.inverse,
         args.max_bits)


if __name__ == "__main__":
    main()
