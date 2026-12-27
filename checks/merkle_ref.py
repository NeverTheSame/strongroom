#!/usr/bin/env python3
"""Independent reference for the RFC 9162 section 2.1 Merkle tree.

Written from the RFC with hashlib only. It is not a translation of
src/lib.rt. checks/rust_compat.sh compares the Rust output with --dump.

  python3 checks/merkle_ref.py              self-check sizes 1..64, every leaf
  python3 checks/merkle_ref.py --dump       print "size index root proof..." lines
  python3 checks/merkle_ref.py --tamper N M show one changed byte failing the proof
"""
import hashlib
import sys

MAX_SIZE = 64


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
    print("merkle_ref: ok, sizes 1..%d, %d proofs verify and every tamper is rejected, "
          "RFC 2.1.5 example holds, %d single-bit flips rejected" % (MAX_SIZE, checked, flips))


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


def main(argv):
    if len(argv) == 1:
        self_check()
    elif len(argv) == 2 and argv[1] == "--dump":
        dump()
    elif len(argv) == 4 and argv[1] == "--tamper":
        tamper(int(argv[2]), int(argv[3]))
    else:
        sys.stderr.write(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
