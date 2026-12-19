# TzEL's statements over the Keccak hash layer (circuit/HASHES.md), one program per kind and input count, which
# the host fills: KIND 1 a Transfer (N inputs to four outputs: recipient, change, change, producer fee), 2 an
# Unshield (N inputs to a public withdrawal, two optional change notes and the producer's fee note), 3 a Shield (a
# deposit's note and the producer's fee note, N = 0).
#
# The public input is the statement's sighash, whose preimage is its public outputs, then the sighash trailer. The
# program hints that preimage, hashes it, publishes the digest, and checks every note against the fields it holds:
# a computed commitment or nullifier lands on its hinted field, a write-once assertion.
#
# Cells: a 32-byte value is two cells, each 16 bytes little-endian in the limbs c0, c1 (c2 zero); a u64 is one cell,
# its low limb; an LMS identifier is one cell. Every hinted value is pinned by a hash, a range check or an equality:
# a KECCAK reads each cell with c2 = 0, so a hinted cell a hash binds has no third limb.
#
# A Transfer's or an Unshield's primary non-tez asset is a witness, and must not be tez's (zero): a note's route, the
# balance it counts in, is then a function of its asset.
from snark_lib import *

KIND = KIND_PLACEHOLDER
N = N_INPUTS
TREE_DEPTH = 48
AUTH_DEPTH = 15
P = 133
MSG_DIGITS = 128
TARGET_SUM = 180
# Commitment path windows: W bits of the position a dispatch.
W = 4
NW = TREE_DEPTH // W
ARMS = 2 ** W
ARMS_END = ARMS + 1
# The tags (HASHES.md), each the trailer's high limb.
TAG_MRKL = 5497578262620371572
TAG_NULF = 5065517476199365236
TAG_CMMT = 6074596424369404532
TAG_OWNR = 5930773757926144628
TAG_NKTG = 5139815874934700660
TAG_RCM = 6867219028094843508
TAG_SIGH = 5208212116726970996
TAG_PKH = 6865820440714377844
TAG_LMOC = 4850180314332756596
TAG_LMOM = 5570756254712035956
TAG_LMOP = 5786929036825819764
TAG_LMSL = 5499824560580950644
TAG_LMSI = 5283651778467166836
SIGH_TRAILER = TAG_SIGH * 2 ** 64 + KIND + N * 2 ** 8
# The public fields' cells, per kind. Common: auth_domain, then root and the nullifiers (Transfer, Unshield).
AT_ROOT = 2
AT_NF = 4
# Transfer: the fee, the commitments, the memo hashes.
T_FEE = 4 + 2 * N
T_CM = 5 + 2 * N
T_MEMO = 13 + 2 * N
T_TRAILER = 21 + 2 * N
# Unshield: v_pub, asset_pub, the fee, recipient, then (commitment, memo hash) for each change slot and the fee note.
U_VPUB = 4 + 2 * N
U_ASSET = 5 + 2 * N
U_FEE = 7 + 2 * N
U_SLOTS = 10 + 2 * N
U_TRAILER = 22 + 2 * N
# Shield: pubkey_hash, v_note, the fee, producer_fee, the two commitments, the two memo hashes, asset_new.
S_PKH = 2
S_VNOTE = 4
S_FEE = 5
S_PFEE = 6
S_CM = 7
S_MEMO = 11
S_ASSET = 15
S_TRAILER = 17
# Values in the balance: the inputs', then the outputs' and the fee.
NV = N + 5
CARRY_BIAS = 16


def main():
    # tabs[g^e] = e: a byte's bits from its g-power.
    tabs = HeapBuf(256)
    for e in unroll(0, 256):
        tabs[GEN ** e] = const(e)
    if const(KIND == 1):
        transfer(tabs)
    elif const(KIND == 2):
        unshield(tabs)
    else:
        shield(tabs)
    return


@inline
def sighash(pub, at_trailer: Const):
    # Hints the public fields, hashes them with the trailer, and publishes the digest.
    hint_witness(pub[0:at_trailer], "public")
    pub[at_trailer] = const(SIGH_TRAILER)
    sh = StackBuf(2)
    keccak_cells(pub, sh)
    p = GEN ** 0
    p[1] = sh[0]
    p[GEN] = sh[1]
    return sh


@inline
def primary_asset():
    # The primary non-tez asset, a witness, and not tez's: its two halves are not both zero, so p0 + s (p0 + p1) != 0
    # for a hinted s. With it nonzero, a note's route is a function of its asset (note_asset), so no tez value is
    # counted as the primary asset's.
    primary = StackBuf(2)
    hint_witness(primary, "primary")
    s = hint_witness("primary_sel")
    assert primary[0] + s * (primary[0] + primary[1]) != 0
    return primary


@inline
def spend_inputs(pub, sh, primary, vals, routes, tabs):
    # Every input, its nullifier asserted against the public one; then the nullifiers' distinctness: for each pair,
    # d0 + s (d0 + d1) != 0 for a hinted s, which no s satisfies when both halves of the difference are zero.
    for i in unroll(0, N):
        nf0, nf1, v, b = verify_input(sh[0], sh[1], pub[AT_ROOT], pub[AT_ROOT + 1], primary[0], primary[1], tabs)
        pub[AT_NF + 2 * i] = nf0
        pub[AT_NF + 2 * i + 1] = nf1
        vals[i] = v
        routes[i] = b
    for i in unroll(0, N):
        for j in unroll(i + 1, N):
            d0 = pub[AT_NF + 2 * i] + pub[AT_NF + 2 * j]
            d1 = pub[AT_NF + 2 * i + 1] + pub[AT_NF + 2 * j + 1]
            s = hint_witness("nf_sel")
            assert d0 + s * (d0 + d1) != 0
    return


@inline
def transfer(tabs):
    pub = StackBuf(T_TRAILER + 1)
    sh = sighash(pub, T_TRAILER)
    primary = primary_asset()
    vals = StackBuf(NV)
    routes = StackBuf(NV)
    spend_inputs(pub, sh, primary, vals, routes, tabs)
    for o in unroll(0, 4):
        cm0, cm1, v, b = verify_output(primary[0], primary[1])
        pub[T_CM + 2 * o] = cm0
        pub[T_CM + 2 * o + 1] = cm1
        vals[N + o] = v
        routes[N + o] = b
    # The producer's note: tez, and a positive amount.
    assert routes[N + 3] == 1
    assert vals[N + 3] != 0
    vals[N + 4] = pub[T_FEE]
    routes[N + 4] = 1
    balance(vals, routes, tabs)
    return


@inline
def unshield(tabs):
    pub = StackBuf(U_TRAILER + 1)
    sh = sighash(pub, U_TRAILER)
    primary = primary_asset()
    vals = StackBuf(NV)
    routes = StackBuf(NV)
    # The withdrawal: a positive amount of tez (route 1) or of the primary asset (route 0).
    b = hint_witness("pub_route")
    assert b * b == b
    pub[U_ASSET] = (b + 1) * primary[0]
    pub[U_ASSET + 1] = (b + 1) * primary[1]
    assert pub[U_VPUB] != 0
    spend_inputs(pub, sh, primary, vals, routes, tabs)
    # The change slots: a disabled one has every field zero, its memo hash too, and commits to zero.
    for o in unroll(0, 2):
        cm0, cm1, v, r, h = verify_change(primary[0], primary[1])
        pub[U_SLOTS + 4 * o] = cm0
        pub[U_SLOTS + 4 * o + 1] = cm1
        assert (h + 1) * pub[U_SLOTS + 4 * o + 2] == 0
        assert (h + 1) * pub[U_SLOTS + 4 * o + 3] == 0
        vals[N + o] = v
        routes[N + o] = r
    # The producer's fee note: tez, and a positive amount.
    cm0, cm1, v, r = verify_output(primary[0], primary[1])
    pub[U_SLOTS + 8] = cm0
    pub[U_SLOTS + 9] = cm1
    assert r == 1
    assert v != 0
    vals[N + 2] = v
    routes[N + 2] = 1
    vals[N + 3] = pub[U_VPUB]
    routes[N + 3] = b
    vals[N + 4] = pub[U_FEE]
    routes[N + 4] = 1
    balance(vals, routes, tabs)
    return


@inline
def shield(tabs):
    # No balance in the guest: the deposit's amounts are public. The note's value and asset are its public fields,
    # the producer's note is tez and positive, and the depositor's key, which pubkey_hash names with the blind,
    # signs the sighash.
    #
    # The three amounts (v_note, fee, producer_fee) are hinted public cells with no range check here, unlike a
    # Transfer's or an Unshield's (balance). Each is a u64 only because the sighash binds it: the cell is hashed as its
    # 16 bytes (KECCAK reads c2 = 0), and a verifier rebuilds the sighash from u64 amounts (8 bytes, then 8 zero bytes),
    # so a proof whose amount cell has a nonzero c1 is a proof of a sighash no verifier computes. Any verifier of a
    # Shield must therefore rebuild its sighash from u64 amounts, never from cells it is given. An explicit range check
    # (as in balance) would change the Shield's program and so its pinned hash, the batch program table and every
    # fixture; it is left for the next program change.
    pub = StackBuf(S_TRAILER + 1)
    sh = sighash(pub, S_TRAILER)
    n = StackBuf(13)
    hint_witness(n, "out_note")
    n[2] = pub[S_VNOTE]
    n[10] = pub[S_ASSET]
    n[11] = pub[S_ASSET + 1]
    cm = StackBuf(2)
    output_cm(n, cm)
    pub[S_CM] = cm[0]
    pub[S_CM + 1] = cm[1]
    pcm0, pcm1, pv, pr = verify_output(0, 0)
    pub[S_CM + 2] = pcm0
    pub[S_CM + 3] = pcm1
    assert pv == pub[S_PFEE]
    assert pv != 0
    blind = StackBuf(2)
    hint_witness(blind, "blind")
    pkh = StackBuf(2)
    keccak(pub[0:2], n[5:7], pkh, tail=[n[7], blind[0], blind[1], const(TAG_PKH * 2 ** 64)])
    pub[S_PKH] = pkh[0]
    pub[S_PKH + 1] = pkh[1]
    lms_verify(sh, n, 5, n[7], tabs)
    return


# ===================================== notes =====================================


@inline
def note_asset(n, prim0, prim1):
    # A note's asset n[10..12] and route n[12]: 1 for tez (asset 0), 0 for the primary asset. asset = (1 + b) primary
    # pins the asset to one of the two, and b must be a bit; the primary asset being nonzero, the route is the asset's.
    b = n[12]
    assert b * b == b
    n[10] = (b + 1) * prim0
    n[11] = (b + 1) * prim1
    return


@inline
def rcm_of(n, at: Const, rcm):
    # rcm = H(rseed | trailer), rseed at n[at..at + 2].
    keccak(n[at:at + 2], [const(TAG_RCM * 2 ** 64), 0], rcm, len=48)
    return


@inline
def commitment(n, d: Const, v: Const, rcm, otag, cm):
    # cm = H(d_j | asset | rcm | otag | trailer(v)), d_j at n[d..d + 2], v at n[v], the asset at n[10..12]. Writes
    # cm[0..2].
    keccak_cells([n[d], n[d + 1], n[10], n[11], rcm[0], rcm[1], otag[0], otag[1], n[v] + const(TAG_CMMT * 2 ** 64)], cm[0:2])
    return


@inline
def output_cm(n, cm):
    # An output note's commitment, its cells d_j, v, rseed, auth_root, I, nk_tag, asset, route.
    rcm = StackBuf(2)
    rcm_of(n, 3, rcm)
    otag = StackBuf(2)
    keccak(n[5:7], n[8:10], otag, tail=[n[7], const(TAG_OWNR * 2 ** 64), 0, 0], len=96)
    commitment(n, 0, 2, rcm, otag, cm)
    return


def verify_output(prim0, prim1):
    # An output note of the asset its route names. Returns its commitment, value and route. The Shield passes a zero
    # primary asset, which pins the note to tez.
    n = StackBuf(13)
    hint_witness(n, "out_note")
    note_asset(n, prim0, prim1)
    cm = StackBuf(2)
    output_cm(n, cm)
    return cm[0], cm[1], n[2], n[12]


def verify_change(prim0, prim1):
    # An unshield's change slot: an output note and h, 1 if the slot holds one. A disabled slot (h = 0) has every
    # field zero. Returns h times its commitment, its value, its route and h.
    n = StackBuf(13)
    hint_witness(n, "out_note")
    h = hint_witness("has_change")
    assert h * h == h
    for k in unroll(0, 12):
        assert (h + 1) * n[k] == 0
    note_asset(n, prim0, prim1)
    cm = StackBuf(2)
    output_cm(n, cm)
    return h * cm[0], h * cm[1], n[2], n[12], h


def verify_input(sh0, sh1, root0, root1, prim0, prim1, tabs):
    # An input note: nk_spend, auth_root, I, d_j, v, rseed, asset, route. Rebuilds its commitment, walks it to the
    # root, signs the sighash with its LMS key, and returns its nullifier, value and route.
    n = StackBuf(13)
    hint_witness(n, "in_note")
    ident = n[4]
    note_asset(n, prim0, prim1)
    nkt = StackBuf(2)
    keccak(n[0:2], [const(TAG_NKTG * 2 ** 64), 0], nkt, len=48)
    otag = StackBuf(2)
    keccak(n[2:4], nkt, otag, tail=[ident, const(TAG_OWNR * 2 ** 64), 0, 0], len=96)
    rcm = StackBuf(2)
    rcm_of(n, 8, rcm)
    cur = StackBuf(2 * TREE_DEPTH + 2)
    commitment(n, 5, 7, rcm, otag, cur)

    # The commitment's path, W levels a dispatch on a hinted window of the position. The windows spell the position
    # through the table (the arms compute nothing but their hashes, so every arm of a dispatch costs the same).
    sib = StackBuf(2 * TREE_DEPTH)
    hint_witness(sib, "cm_sibs")
    wins = StackBuf(NW)
    hint_witness(wins, "cm_wins")
    pos = const(TAG_NULF * 2 ** 64)
    for w in unroll(0, NW):
        assert log(wins[w]) < ARMS
        done = match(log(wins[w]), range(0, ARMS), lambda b: merkle_window(cur, sib, w, b), range(ARMS, ARMS_END), lambda b: merkle_window(cur, sib, w, 0))
        pos = pos + tabs[wins[w]] * GEN ** (W * w)
    assert cur[2 * TREE_DEPTH] == root0
    assert cur[2 * TREE_DEPTH + 1] == root1

    nf = StackBuf(2)
    keccak(n[0:2], cur[0:2], nf, tail=[pos, 0, 0, 0], len=80)

    sh = StackBuf(2)
    sh[0] = sh0
    sh[1] = sh1
    lms_verify(sh, n, 2, ident, tabs)
    return nf[0], nf[1], n[7], n[12]


# The arms of a dispatch below cost the same, so that what the witness picks shows in no table's height: they hash
# and return a cell they all return. A dispatch's last arm is laid out before its join and needs no jump there, so
# each has one more arm than its range check lets through, a copy of arm 0.


@inline
def merkle_window(cur, sib, w: Const, b: Const):
    # Levels W w to W w + W - 1, each node's children ordered by its bit of b.
    for s in unroll(0, W):
        l = const(W * w + s)
        if const(b // 2 ** s % 2 == 0):
            keccak(cur[2 * l:2 * l + 2], sib[2 * l:2 * l + 2], cur[2 * l + 2:2 * l + 4], tail=[const(l + TAG_MRKL * 2 ** 64), 0, 0, 0], len=80)
        else:
            keccak(sib[2 * l:2 * l + 2], cur[2 * l:2 * l + 2], cur[2 * l + 2:2 * l + 4], tail=[const(l + TAG_MRKL * 2 ** 64), 0, 0, 0], len=80)
    return cur[0]


# ================================== LMS / LM-OTS =================================


@inline
def chain(steps, zs, ident, q, i: Const, d: Const):
    # Chain i from digit d to its end: step j hashes the value at position j, steps[6 i + 2 j..], into position
    # j + 1, the last into zs[2 i..]. Every position is hinted; a step's output asserts the next one, so the end is
    # the chain's from the signature's value at position d.
    for j in unroll(d, 3):
        h = q + const(TAG_LMOC * 2 ** 64 + i * 2 ** 32 + j * 2 ** 48)
        if const(j == 2):
            keccak(steps[6 * i + 2 * j:6 * i + 2 * j + 2], [ident, h], zs[2 * i:2 * i + 2])
        else:
            keccak(steps[6 * i + 2 * j:6 * i + 2 * j + 2], [ident, h], steps[6 * i + 2 * j + 2:6 * i + 2 * j + 4])
    return ident


@inline
def lms_level(cur, sib, ident, h, l: Const, b: Const):
    # Level l of the LMS path: the parent of node l and its sibling, ordered by b, under trailer h.
    if const(b == 0):
        keccak(cur[2 * l:2 * l + 2], sib[2 * l:2 * l + 2], cur[2 * l + 2:2 * l + 4], tail=[ident, h, 0, 0], len=96)
    else:
        keccak(sib[2 * l:2 * l + 2], cur[2 * l:2 * l + 2], cur[2 * l + 2:2 * l + 4], tail=[ident, h, 0, 0], len=96)
    return ident


@inline
def lms_verify(msg, n, ar: Const, ident, tabs):
    # RFC 8554's LMS verification over the hash layer, of a signature meeting the target sum, under the note's
    # auth_root n[ar..ar + 2]. The key index q is hinted with its bits, which make it below 2^15.
    q = hint_witness("lms_q")
    qb = StackBuf(AUTH_DEPTH)
    hint_decompose_bits(qb, q, AUTH_DEPTH)
    qw = 0
    for j in unroll(0, AUTH_DEPTH):
        bit = qb[j]
        qb[j] = bit * bit
        qw = qw + bit * GEN ** j
    assert qw == q

    # Q = H(C | msg | I | trailer(q)). Its digits are hinted in the exponent and dispatched on, each arm walking its
    # chain's remaining steps. Through the table the message digits must spell Q; in the exponent the checksum
    # digits must spell the message digits' steps, sum (3 - a_i) = 384 - sum a_i, and all the digits together must
    # take TARGET_SUM steps, sum a_i = 399 - TARGET_SUM. No exponent comes near the order 2^64 - 1.
    c = StackBuf(2)
    hint_witness(c, "lms_c")
    qd = StackBuf(2)
    keccak(c, msg, qd, tail=[ident, q + const(TAG_LMOM * 2 ** 64), 0, 0], len=96)
    steps = StackBuf(6 * P)
    hint_witness(steps, "lms_steps")
    zs = StackBuf(2 * P + 2)
    hint_witness(zs[0:2 * P], "lms_ends")
    digits = StackBuf(P)
    hint_witness(digits, "lms_digits")
    enc0 = 0
    enc1 = 0
    msg_sum = 1
    ck_sum = 1
    for i in unroll(0, P):
        a = digits[i]
        assert log(a) < 4
        done = match(log(a), range(0, 4), lambda d: chain(steps, zs, ident, q, i, d), range(4, 5), lambda d: chain(steps, zs, ident, q, i, 0))
        if const(i // (MSG_DIGITS // 2) == 0):
            enc0 = enc0 + tabs[a] * const(2 ** ((i // 4) % 16 * 8 + 6 - 2 * (i % 4)))
            msg_sum = msg_sum * a
        elif const(i // MSG_DIGITS == 0):
            enc1 = enc1 + tabs[a] * const(2 ** ((i // 4) % 16 * 8 + 6 - 2 * (i % 4)))
            msg_sum = msg_sum * a
        else:
            ck_sum = ck_sum * a ** (4 ** (P - 1 - i))
    qd[0] = enc0
    qd[1] = enc1
    assert ck_sum * msg_sum == GEN ** (3 * MSG_DIGITS)
    ck_steps = 1
    for k in unroll(MSG_DIGITS, P):
        ck_steps = ck_steps * digits[k]
    assert ck_steps * msg_sum == GEN ** (3 * P - TARGET_SUM)

    # K = H(z_0 | ... | z_132 | I | trailer(q)), the leaf H(K | I | trailer(2^15 + q)), then the path, its node
    # numbers from q's bits: the parent at level l is r_l = (2^15 + q) >> (l + 1), r_14 = 1.
    zs[2 * P] = ident
    zs[2 * P + 1] = q + const(TAG_LMOP * 2 ** 64)
    k = StackBuf(2)
    keccak_cells(zs, k)
    cur = StackBuf(2 * AUTH_DEPTH + 2)
    keccak(k, [ident, q + const(2 ** AUTH_DEPTH + TAG_LMSL * 2 ** 64)], cur[0:2])
    sib = StackBuf(2 * AUTH_DEPTH)
    hint_witness(sib, "lms_sibs")
    r = StackBuf(AUTH_DEPTH)
    r[AUTH_DEPTH - 1] = 1
    for t in unroll(1, AUTH_DEPTH):
        r[AUTH_DEPTH - 1 - t] = r[AUTH_DEPTH - t] * GEN + qb[AUTH_DEPTH - t]
    for l in unroll(0, AUTH_DEPTH):
        h = r[l] + const(TAG_LMSI * 2 ** 64)
        gb = qb[l] * (GEN + 1) + 1
        done = match(log(gb), range(0, 2), lambda b: lms_level(cur, sib, ident, h, l, b), range(2, 3), lambda b: lms_level(cur, sib, ident, h, l, 0))
    assert cur[2 * AUTH_DEPTH] == n[ar]
    assert cur[2 * AUTH_DEPTH + 1] == n[ar + 1]
    return


# ===================================== balance ===================================


@inline
def balance(vals, routes, tabs):
    # Each value's eight bytes, hinted in the exponent and range checked, must spell its cell through the table. Per byte column, the products of g^byte over the inputs and over the outputs and fee are
    # g^A and g^B; with carries c_k hinted in [-16, 16), g^(A_k + c_(k-1)) = g^(B_k + 256 c_k) and c_7 = 0 make the
    # integer sums equal: every exponent is far below the order 2^64 - 1. Twice: over every value (the fee on the
    # output side), and over the primary asset's alone, a tez value's bytes counting as zero (route 1).
    by = StackBuf(8 * NV)
    for n in unroll(0, NV):
        hint_windows_exponent(by, vals[n], 0, 8, 8, 8 * n)
        word = 0
        for k in unroll(0, 8):
            assert log(by[8 * n + k]) < 256
            word = word + tabs[by[8 * n + k]] * GEN ** (8 * k)
        assert word == vals[n]
    carries = StackBuf(14)
    hint_witness(carries, "carries")
    for t in unroll(0, 2):
        prev = 1
        for k in unroll(0, 8):
            lhs = 1
            rhs = 1
            for n in unroll(0, NV):
                e = by[8 * n + k]
                if const(t == 1):
                    e = e + routes[n] * (e + 1)
                if const(n // N == 0):
                    lhs = lhs * e
                else:
                    rhs = rhs * e
            if const(k == 7):
                assert lhs * prev == rhs
            else:
                assert log(carries[7 * t + k]) < 2 * CARRY_BIAS
                c = carries[7 * t + k] * GEN ** (2 ** 64 - 1 - CARRY_BIAS)
                assert lhs * prev == rhs * c ** 256
                prev = c
    return
