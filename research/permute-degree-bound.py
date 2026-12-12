# SPDX-FileCopyrightText: Steven Ward
# SPDX-License-Identifier: MPL-2.0

# pylint: disable=invalid-name

"""Bound the algebraic degree of Castella::permute, round by round.

This applies the Boura-Canteaut-De Canniere degree bound for iterated
permutations with a parallel-S-box layer (Boura, Canteaut, De Canniere,
"Higher-Order Differential Properties of Keccak and Luffa", FSE 2011) to
Castella's AES-based permutation, and reports how far a degree-based
higher-order / zero-sum distinguisher can reach.

The bound
---------
Two bounds on one S-box layer S are combined.  For S made of parallel b-bit
S-boxes over F_2^n and any function G applied after it, the
Boura-Canteaut-De Canniere (BCD) bound is

    deg(G o S) <= n - (n - deg(G)) / gamma,
    gamma = max_{1 <= i <= b-1} (b - i) / (b - delta_i),

where delta_i is the maximal algebraic degree of the product of any i output
coordinates of one S-box.  delta_i is computed here from the actual AES
S-box (and its inverse) by the Mobius transform, so gamma is not taken on
faith.  Peeling off the first of r S-box layers bounds them in terms of the
other r - 1.

The second bound is deg(S o G) <= delta_1 * deg(G), since every S-box output
coordinate is a polynomial of degree delta_1 in its inputs.  Peeling off the
last layer instead bounds r layers by delta_1 times the bound for r - 1.  It
is the tighter of the two for the first few layers, and the recursion takes
the smaller at every step.

The linear layers of Castella (MixColumns, ShiftRows, the transpose) and the
affine round-constant additions preserve degree, so the bound is applied once
per AES round.  One Castella round is AES_NUM_ROUNDS = 3 such layers.

Direction and interpretation
----------------------------
This is an UPPER bound on the degree.  Its cryptanalytic use is the
attacker's.  A permutation whose degree over r rounds is provably < n-1 has a
higher-order, integral, or zero-sum distinguisher over those r rounds, because
summing over a cube of dimension one above the degree yields zero.  A
Boura-Canteaut zero-sum built from the middle covers r_fwd + r_bwd rounds
whenever the forward degree over r_fwd rounds and the inverse degree over
r_bwd rounds are both <= n-2.

So the round at which this bound reaches n-1 is where it stops certifying the
construction.  That is how far this bound carries it, not a proof that no
distinguisher exists beyond it.  Proving that needs a degree lower bound or a
division property, which is out of scope here.

For the flat sponge claim, this is characterization rather than a claim
requirement.  Castella concedes that P is not a random permutation, as
Keccak-f does, whose full-round permutation has zero-sums precisely because
its chi layer has degree 2.  The point of interest is how SHORT the reach is.
The AES S-box degree of 7 is far higher than chi's 2, so the reach is a few
rounds rather than near-full.

Self-test
---------
--self-test checks the S-box delta_i values and pins the recursion's values
on AES-128 (n=128, one S-box layer per round) and on Castella.  On AES-128,
the bound stays below 127 through 4 rounds and is full at round 5.  The pinned
values are the two bounds' own arithmetic, so a change to either bound moves
them.  They are not checked against an external AES result.

Usage
-----
  python3 permute-degree-bound.py            # AES validation + Castella report
  python3 permute-degree-bound.py --self-test

It needs only the standard library, and no solver or package.
"""

import argparse
from itertools import combinations
from math import floor

B = 8  # AES S-box bit width


# ------------------------------------------------------------ AES S-box

def _make_sbox() -> list[int]:
    def gf_mul(a: int, b: int) -> int:
        p = 0
        while b:
            if b & 1:
                p ^= a
            a <<= 1
            if a & 0x100:
                a ^= 0x11B
            b >>= 1
        return p
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if gf_mul(x, y) == 1:
                inv[x] = y
                break

    def rol(v: int, n: int) -> int:
        return ((v << n) | (v >> (8 - n))) & 0xFF
    return [inv[x] ^ rol(inv[x], 1) ^ rol(inv[x], 2) ^ rol(inv[x], 3)
            ^ rol(inv[x], 4) ^ 0x63 for x in range(256)]


SBOX = _make_sbox()
INV_SBOX = [0] * 256
for _x in range(256):
    INV_SBOX[SBOX[_x]] = _x


def _anf_degree(truth: list[int]) -> int:
    """Algebraic degree of a Boolean function on B variables (Mobius)."""
    f = truth[:]
    for i in range(B):
        step = 1 << i
        for base in range(0, 1 << B, step << 1):
            for j in range(base, base + step):
                f[j + step] ^= f[j]
    return max((m.bit_count() for m in range(1 << B) if f[m]), default=0)


def sbox_deltas(table: list[int]) -> list[int]:
    """delta[i] = max degree of a product of any i output coordinates, i=1..B."""
    delta = [0] * (B + 1)
    for k in range(1, B + 1):
        best = 0
        for bits in combinations(range(B), k):
            truth = [int(all((table[x] >> b) & 1 for b in bits))
                     for x in range(1 << B)]
            best = max(best, _anf_degree(truth))
        delta[k] = best
    return delta


def gamma_of(delta: list[int]) -> float:
    """gamma = max_{1<=i<=B-1} (B - i) / (B - delta_i)."""
    return max((B - i) / (B - delta[i]) for i in range(1, B)
               if delta[i] < B)


# ------------------------------------------------------ the degree bound

def degree_after_layers(n: int, gamma: float, sbox_deg: int,
                        num_layers: int) -> list[int]:
    """Per-layer upper bound on deg, starting from a single S-box layer.

    Each step takes the smaller of the multiplicative bound and BCD's, as the
    module docstring derives.
    """
    bounds = []
    d = min(sbox_deg, n - 1)  # first S-box layer: degree = S-box degree
    bounds.append(d)
    for _ in range(1, num_layers):
        d = min(n - 1, sbox_deg * d, floor(n - (n - d) / gamma))
        bounds.append(d)
    return bounds


def zero_sum_reach_layers(bounds: list[int], n: int) -> int:
    """Count the leading layers whose degree bound is <= n-2.

    A nontrivial zero-sum needs a cube of dimension <= n-1, so degree <= n-2.
    """
    reach = 0
    for d in bounds:
        if d <= n - 2:
            reach += 1
        else:
            break
    return reach


# ----------------------------------------------------------- reporting

AES_NUM_ROUNDS = 3  # AES rounds per Castella round (Castella::AES_NUM_ROUNDS)
# The round count the security claim starts at, the same at every capacity
# (Castella::Duplex::get_num_rounds_claimed).
NUM_ROUNDS_CLAIMED = 8


class SelfTestError(Exception):
    """An S-box degree or a pinned bound disagrees with its expected value."""


def run_self_test() -> list[int]:
    """Check the S-box degrees, and pin the recursion on AES-128 and Castella.

    Returns the forward delta_i, so the caller need not recompute them.

    Raises SelfTestError on any mismatch rather than using `assert`, because
    this runs on every invocation, not only under --self-test, and an assert
    would pass vacuously under `python3 -O`.
    """
    d_fwd = sbox_deltas(SBOX)
    d_inv = sbox_deltas(INV_SBOX)

    def check(ok: bool, what: str) -> None:
        if not ok:
            raise SelfTestError(what)

    check(d_fwd[1] == 7 and d_inv[1] == 7,
          f"AES S-box degree must be 7, got {d_fwd[1]} forward, "
          f"{d_inv[1]} inverse")
    check(all(d_fwd[i] == 7 for i in range(1, 8)),
          f"AES delta_i must be 7 for i<8, got {d_fwd[1:8]}")
    check(all(d_inv[i] == 7 for i in range(1, 8)),
          f"inverse AES delta_i must be 7 for i<8, got {d_inv[1:8]}")
    check(d_fwd[8] == 8 and d_inv[8] == 8,
          f"product of all 8 coords is degree 8, got {d_fwd[8]} forward, "
          f"{d_inv[8]} inverse")
    check(gamma_of(d_fwd) == 7.0,
          f"AES S-box gamma must be 7, got {gamma_of(d_fwd)}")
    # The reported zero-sum reach doubles the forward reach on this basis.
    check(gamma_of(d_inv) == gamma_of(d_fwd),
          f"inverse S-box gamma must match the forward gamma, got "
          f"{gamma_of(d_inv)} against {gamma_of(d_fwd)}")

    # The recursion's own values.  A change to either bound, or to how the two
    # are combined, moves them.
    for n, layers, want in ((128, 6, [7, 49, 116, 126, 127, 127]),
                            (2048, 9, [7, 49, 343, 1804, 2013, 2043, 2047,
                                       2047, 2047])):
        got = degree_after_layers(n, 7.0, d_fwd[1], layers)
        check(got == want,
              f"degree bounds by layer at n={n} must be {want}, got {got}")
    return d_fwd


def main() -> None:
    """Parse arguments and report the algebraic-degree bounds."""
    parser = argparse.ArgumentParser(
        description="Algebraic-degree upper bound for Castella::permute "
                    "(Boura-Canteaut-De Canniere)")
    parser.add_argument("--self-test", action="store_true",
                        help="run the S-box checks and the pinned bounds, "
                             "and exit")
    args = parser.parse_args()

    delta = run_self_test()
    if args.self_test:
        print("self-test OK")
        return

    gamma = gamma_of(delta)
    print(f"AES S-box: delta_i = {delta[1:]}  (i = 1..{B})")
    print(f"gamma = max_i (B-i)/(B-delta_i) = {gamma:g}")
    print()

    # The same recursion on AES-128, with the same S-box.
    aes = degree_after_layers(128, gamma, delta[1], 6)
    print("AES-128 (n=128, one S-box layer per round):")
    print(f"  degree bound by round: {aes}")
    print(f"  degree-based zero-sum reach: {zero_sum_reach_layers(aes, 128)} "
          f"rounds")
    print()

    # Castella: n = 2048 bits, AES_NUM_ROUNDS S-box layers per Castella round.
    n = 2048
    max_rounds = 8
    layers = degree_after_layers(n, gamma, delta[1], AES_NUM_ROUNDS * max_rounds)
    print(f"Castella::permute (n={n} bits, {AES_NUM_ROUNDS} S-box layers per "
          f"round, max degree n-1={n - 1}):")
    print(f"  {'Castella round':>14}  {'AES layers':>10}  "
          f"{'degree <=':>10}  {'full?':>6}")
    for r in range(1, max_rounds + 1):
        d = layers[AES_NUM_ROUNDS * r - 1]
        print(f"  {r:>14}  {AES_NUM_ROUNDS * r:>10}  {d:>10}  "
              f"{'yes' if d >= n - 1 else 'no':>6}")

    reach_layers = zero_sum_reach_layers(layers, n)
    reach_rounds = reach_layers / AES_NUM_ROUNDS
    total_reach_layers = 2 * reach_layers   # forward + inverse (same delta_i)
    print()
    print(f"Forward degree < {n - 1} through {reach_layers} AES layers "
          f"(= {reach_rounds:.2f} Castella rounds).")
    print("The inverse S-box has the same delta_i, so the same bounds hold "
          "for P^-1, and a Boura-Canteaut zero-sum built from the middle "
          "reaches")
    print(f"  {reach_layers} + {reach_layers} = {total_reach_layers} AES rounds "
          f"= {total_reach_layers / AES_NUM_ROUNDS:.2f} Castella rounds, "
          f"past which this bound certifies nothing.")
    print(f"Claimed instances: {NUM_ROUNDS_CLAIMED} Castella rounds = "
          f"{AES_NUM_ROUNDS * NUM_ROUNDS_CLAIMED} AES rounds, at every "
          f"capacity.")
    print("This bounds the degree-based distinguisher construction only.  It "
          "is an upper bound on degree, not a proof of security beyond the "
          "reach.")


if __name__ == "__main__":
    main()
