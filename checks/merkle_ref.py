#!/usr/bin/env python3
"""Independent reference for the RFC 9162 section 2.1 Merkle tree.

Written from the RFC with hashlib only. It is not a translation of
src/lib.rt. checks/rust_compat.sh compares the Rust output with --dump.

  python3 checks/merkle_ref.py              self-check sizes 1..64, every leaf
  python3 checks/merkle_ref.py --dump       print "size index root proof..." lines
  python3 checks/merkle_ref.py --tamper N M show one changed byte failing the proof
  python3 checks/merkle_ref.py --consistency M N   show one consistency proof
  python3 checks/merkle_ref.py --dump-consistency  "m n root_m root_n proof..." lines
  python3 checks/merkle_ref.py --dump-checkpoints  checkpoints for sizes 1..64
  python3 checks/merkle_ref.py --check-checkpoints FILE   parse those back
"""
import base64
import binascii
import hashlib
import sys

MAX_SIZE = 64
ORIGIN = "example.com/strongroom"


def leaf(i):
    """Leaf i of the fixed input list. The Rust dump uses the same leaves."""
    return ("event %d" % i).encode("utf-8")


def sha256(data):
    return hashlib.sha256(data).digest()


def leaf_hash(d):
    """2.1.1: MTH({d[0]}) = HASH(0x00 || d[0])."""
    return sha256(b"\x00" + d)


def node_hash(left, right):
    """2.1.1: MTH(D_n) = HASH(0x01 || MTH(D[0:k]) || MTH(D[k:n]))."""
    return sha256(b"\x01" + left + right)


def split(n):
    """k, the largest power of two smaller than n, for n > 1."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves):
    """2.1.1 by recursion. An empty list hashes the empty string."""
    if len(leaves) == 0:
        return sha256(b"")
    if len(leaves) == 1:
        return leaf_hash(leaves[0])
    k = split(len(leaves))
    return node_hash(mth(leaves[:k]), mth(leaves[k:]))


def mth_of_hashes(hashes):
    """2.1.1 for a list whose leaf hashes are already known."""
    if len(hashes) == 1:
        return hashes[0]
    k = split(len(hashes))
    return node_hash(mth_of_hashes(hashes[:k]), mth_of_hashes(hashes[k:]))


def root_by_stacking(leaves):
    """2.1.2, the stack algorithm, as a second route to the same root."""
    stack = []
    for i in range(len(leaves)):
        stack.append(leaf_hash(leaves[i]))
        merges = 0
        while (i >> merges) & 1:
            merges += 1
        for _ in range(merges):
            right = stack.pop()
            left = stack.pop()
            stack.append(node_hash(left, right))
    while len(stack) > 1:
        right = stack.pop()
        left = stack.pop()
        stack.append(node_hash(left, right))
    return stack[0]


def path(m, leaves):
    """2.1.3.1: PATH(m, D_n), siblings from the leaf up to the root."""
    if len(leaves) == 1:
        return []
    k = split(len(leaves))
    if m < k:
        return path(m, leaves[:k]) + [mth(leaves[k:])]
    return path(m - k, leaves[k:]) + [mth(leaves[:k])]


def verify(hash_, leaf_index, tree_size, proof, root):
    """2.1.3.2, step by step."""
    if leaf_index >= tree_size:
        return False
    fn, sn = leaf_index, tree_size - 1
    r = hash_
    for p in proof:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            r = node_hash(p, r)
            if fn % 2 != 1:
                while fn != 0 and fn % 2 != 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def subproof(m, leaves, complete):
    """2.1.4.1: SUBPROOF(m, D_n, b)."""
    n = len(leaves)
    if m == n:
        return [] if complete else [mth(leaves)]
    k = split(n)
    if m <= k:
        return subproof(m, leaves[:k], complete) + [mth(leaves[k:])]
    return subproof(m - k, leaves[k:], False) + [mth(leaves[:k])]


def consistency(m, leaves):
    """PROOF(m, D_n) = SUBPROOF(m, D_n, true), for 0 < m <= n."""
    assert 0 < m <= len(leaves)
    return subproof(m, leaves, True)


def verify_consistency(first, second, proof, first_hash, second_hash):
    """2.1.4.2, with first == second and first == 0 decided as in src/lib.rt."""
    if first <= 0 or first > second:
        return False
    if first == second:
        return not proof and first_hash == second_hash
    if not proof:
        return False
    values = list(proof)
    if first & (first - 1) == 0:
        values.insert(0, first_hash)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = values[0]
    for c in values[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            while not (fn & 1) and fn != 0:
                fn, sn = fn >> 1, sn >> 1
        else:
            sr = node_hash(sr, c)
        fn, sn = fn >> 1, sn >> 1
    return fr == first_hash and sr == second_hash and sn == 0


def format_checkpoint(origin, size, root):
    return "%s\n%d\n%s\n" % (origin, size, base64.b64encode(root).decode("ascii"))


def parse_checkpoint(text):
    """(origin, size, root), or None for anything but three well-formed lines."""
    parts = text.split("\n")
    if len(parts) != 4 or parts[3] != "":
        return None
    origin, size, encoded = parts[:3]
    if not origin or any(ord(c) < 0x20 for c in origin):
        return None
    if not size or any(c not in "0123456789" for c in size) or str(int(size)) != size:
        return None
    if int(size) >= 2 ** 64:
        return None
    try:
        root = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError):
        return None
    if len(root) != 32 or base64.b64encode(root).decode("ascii") != encoded:
        return None
    return origin, int(size), root


def consistency_check():
    pairs = 0
    for n in range(1, MAX_SIZE + 1):
        leaves = [leaf(i) for i in range(n)]
        new = mth(leaves)
        for m in range(1, n + 1):
            old = mth(leaves[:m])
            proof = consistency(m, leaves)
            assert verify_consistency(m, n, proof, old, new), "rejected: %d %d" % (m, n)
            forged = [b"forged"] + leaves[1:]
            assert not verify_consistency(m, n, consistency(m, forged), old, mth(forged)), \
                "rewritten history accepted: %d %d" % (m, n)
            if m < n:
                assert not verify_consistency(m, n, proof, new, old), "swapped roots accepted"
                assert not verify_consistency(m, n, proof[:-1], old, new), "short proof accepted"
                assert not verify_consistency(m, n, proof + [old], old, new), "long proof accepted"
            pairs += 1
    assert not verify_consistency(0, 1, [], mth([]), mth([leaf(0)]))
    assert not verify_consistency(2, 1, [], mth([]), mth([]))

    seven = [leaf(i) for i in range(7)]

    def h(a, b):
        return mth(seven[a:b])

    # 2.1.5: PROOF(3) = [c, d, g, l], PROOF(4) = [l], PROOF(6) = [i, j, k].
    assert consistency(3, seven) == [h(2, 3), h(3, 4), h(0, 2), h(4, 7)]
    assert consistency(4, seven) == [h(4, 7)]
    assert consistency(6, seven) == [h(4, 6), h(6, 7), h(0, 4)]

    thirteen = [leaf(i) for i in range(13)]
    old, new, proof = mth(thirteen[:5]), mth(thirteen), consistency(5, thirteen)
    flips = 0
    for j in range(len(proof)):
        for bit in range(256):
            changed = bytearray(proof[j])
            changed[bit // 8] ^= 1 << (bit % 8)
            bad = list(proof)
            bad[j] = bytes(changed)
            assert not verify_consistency(5, 13, bad, old, new), "consistency flip accepted"
            flips += 1
    return pairs, flips


def checkpoint_check():
    good = base64.b64encode(sha256(b"")).decode("ascii")
    for size in (0, 1, 64, 2 ** 64 - 1):
        text = format_checkpoint(ORIGIN, size, sha256(b""))
        assert parse_checkpoint(text) == (ORIGIN, size, sha256(b""))
    bad = [
        "", "o\n1\n", "o\n1\n" + good, "\n1\n%s\n" % good, "o\n01\n%s\n" % good,
        "o\n-1\n%s\n" % good, "o\n%d\n%s\n" % (2 ** 64, good), "o\n1\n%s\n" % good[4:],
        "o\n1\n%s\n" % good.replace("=", "A"), "o\n1\n%s\n" % good.replace("FU=", "FV="),
        "o\n1\n%s\n\n" % good, "o\n1\n%s\nextension\n" % good,
    ]
    for text in bad:
        assert parse_checkpoint(text) is None, "malformed checkpoint accepted: %r" % text
    return len(bad)


def check_rfc_example():
    """2.1.5: a 7-leaf tree and four of its proofs, by node letter."""
    seven = [leaf(i) for i in range(7)]
    a_to_l = {
        "b": mth(seven[1:2]), "c": mth(seven[2:3]), "f": mth(seven[5:6]),
        "g": mth(seven[0:2]), "h": mth(seven[2:4]), "i": mth(seven[4:6]),
        "j": mth(seven[6:7]), "k": mth(seven[0:4]), "l": mth(seven[4:7]),
    }
    expected = {0: ["b", "h", "l"], 3: ["c", "g", "l"], 4: ["f", "j", "k"], 6: ["i", "k"]}
    for m, letters in expected.items():
        want = [a_to_l[c] for c in letters]
        assert path(m, seven) == want, "RFC example for d%d" % m
    assert mth(seven) == node_hash(a_to_l["k"], a_to_l["l"])


def flip_check():
    """Every single-bit flip of one proof must be rejected."""
    n, m = 13, 5
    leaves = [leaf(i) for i in range(n)]
    root = mth(leaves)
    lh = leaf_hash(leaves[m])
    proof = path(m, leaves)
    flips = 0
    for j in range(len(proof)):
        for byte in range(32):
            for bit in range(8):
                bad = list(proof)
                changed = bytearray(bad[j])
                changed[byte] ^= 1 << bit
                bad[j] = bytes(changed)
                assert not verify(lh, m, n, bad, root), "flip accepted: step %d" % j
                flips += 1
    return flips


def self_check():
    checked = 0
    for n in range(1, MAX_SIZE + 1):
        leaves = [leaf(i) for i in range(n)]
        root = mth(leaves)
        assert root == root_by_stacking(leaves), "two roots differ for size %d" % n
        for m in range(n):
            proof = path(m, leaves)
            lh = leaf_hash(leaves[m])
            assert verify(lh, m, n, proof, root), "own proof rejected: %d %d" % (n, m)
            for other in range(n):
                if other != m:
                    assert not verify(lh, other, n, proof, root), "wrong index accepted: %d %d" % (n, m)
            changed_leaf = bytearray(leaves[m])
            changed_leaf[0] ^= 1
            assert not verify(leaf_hash(bytes(changed_leaf)), m, n, proof, root), "changed leaf accepted"
            if proof:
                changed_step = list(proof)
                changed_step[0] = bytes([changed_step[0][0] ^ 1]) + changed_step[0][1:]
                assert not verify(lh, m, n, changed_step, root), "changed step accepted"
                # A proof that is one step short or long must also fail.
                assert not verify(lh, m, n, proof[1:], root), "short proof accepted"
                assert not verify(lh, m, n, proof + [proof[0]], root), "long proof accepted"
            checked += 1
    check_rfc_example()
    flips = flip_check()
    pairs, consistency_flips = consistency_check()
    malformed = checkpoint_check()
    print("merkle_ref: ok, sizes 1..%d, %d proofs verify and every tamper is rejected, "
          "RFC 2.1.5 example holds, %d single-bit flips rejected" % (MAX_SIZE, checked, flips))
    print("merkle_ref: ok, %d consistency pairs verify and forged history is rejected, "
          "%d single-bit flips rejected, %d malformed checkpoints rejected"
          % (pairs, consistency_flips, malformed))


def dump():
    for n in range(1, MAX_SIZE + 1):
        leaves = [leaf(i) for i in range(n)]
        root = mth(leaves)
        for m in range(n):
            parts = [str(n), str(m), root.hex()]
            parts.extend(p.hex() for p in path(m, leaves))
            print(" ".join(parts))


def tamper(n, m):
    leaves = [leaf(i) for i in range(n)]
    root = mth(leaves)
    proof = path(m, leaves)
    lh = leaf_hash(leaves[m])
    print("tree of %d events, proof for event %d" % (n, m))
    print("  leaf hash h%d         %s" % (m, lh.hex()))
    for j, step in enumerate(proof):
        print("  proof step %d         %s" % (j, step.hex()))
    print("  root                  %s" % root.hex())
    print("  verify                %s" % verify(lh, m, n, proof, root))
    changed = bytearray(leaves[m])
    changed[0] ^= 1
    changed = bytes(changed)
    print('one byte of event %d changed: "%s" -> "%s"' % (m, leaves[m].decode(), changed.decode()))
    print("  leaf hash             %s" % leaf_hash(changed).hex())
    print("  verify, old proof, old root    %s" % verify(leaf_hash(changed), m, n, proof, root))
    rewritten = list(leaves)
    rewritten[m] = changed
    new_root = mth(rewritten)
    new_proof = path(m, rewritten)
    print("  root of the rewritten tree    %s" % new_root.hex())
    print("  verify, new proof, old root    %s" % verify(leaf_hash(changed), m, n, new_proof, root))


def dump_consistency():
    for n in range(1, MAX_SIZE + 1):
        leaves = [leaf(i) for i in range(n)]
        for m in range(1, n + 1):
            parts = [str(m), str(n), mth(leaves[:m]).hex(), mth(leaves).hex()]
            parts.extend(p.hex() for p in consistency(m, leaves))
            print(" ".join(parts))


def dump_checkpoints():
    for n in range(1, MAX_SIZE + 1):
        sys.stdout.write(format_checkpoint(ORIGIN, n, mth([leaf(i) for i in range(n)])))


def check_checkpoints(name):
    with open(name, "rb") as f:
        lines = f.read().decode("utf-8").split("\n")
    assert lines.pop() == "" and len(lines) == 3 * MAX_SIZE, "wrong number of lines"
    for n in range(1, MAX_SIZE + 1):
        text = "".join(line + "\n" for line in lines[3 * n - 3:3 * n])
        want = (ORIGIN, n, mth([leaf(i) for i in range(n)]))
        assert parse_checkpoint(text) == want, "checkpoint %d does not parse back" % n


def show_consistency(m, n):
    leaves = [leaf(i) for i in range(n)]
    old, new, proof = mth(leaves[:m]), mth(leaves), consistency(m, leaves)
    print("old log: %d events, new log: %d events" % (m, n))
    print("  old root              %s" % old.hex())
    print("  new root              %s" % new.hex())
    for j, step in enumerate(proof):
        print("  proof step %d          %s" % (j, step.hex()))
    print("  old is a prefix       %s" % verify_consistency(m, n, proof, old, new))
    forged = list(leaves)
    forged[0] = b"dvent 0"
    print('event 0 rewritten to "dvent 0", new proof built from the rewritten log')
    print("  rewritten root        %s" % mth(forged).hex())
    print("  old is a prefix       %s"
          % verify_consistency(m, n, consistency(m, forged), old, mth(forged)))
    print("checkpoint of the new log:")
    sys.stdout.write(format_checkpoint(ORIGIN, n, new))


def main(argv):
    if len(argv) == 1:
        self_check()
    elif len(argv) == 2 and argv[1] == "--dump":
        dump()
    elif len(argv) == 4 and argv[1] == "--tamper":
        tamper(int(argv[2]), int(argv[3]))
    elif len(argv) == 4 and argv[1] == "--consistency":
        show_consistency(int(argv[2]), int(argv[3]))
    elif len(argv) == 2 and argv[1] == "--dump-consistency":
        dump_consistency()
    elif len(argv) == 2 and argv[1] == "--dump-checkpoints":
        dump_checkpoints()
    elif len(argv) == 3 and argv[1] == "--check-checkpoints":
        check_checkpoints(argv[2])
    else:
        sys.stderr.write(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
