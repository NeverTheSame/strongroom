#!/usr/bin/env python3
"""Verify proofs from public logs with the Rust code, the Python reference and
tools/checkpoint.py. Reads checks/fixtures/ only and uses no network.

Every case, real or tampered, is given to both the Rust and the Python. Each
must accept the real ones and reject the tampered ones.
"""
import base64
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, "checks"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import checkpoint  # noqa: E402
import merkle_ref  # noqa: E402

# Appended to a temporary copy of src/lib.rt. One case per input line, one
# verdict per output line.
RUST_MAIN = r"""
fn unhex(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn main() {
    let mut input = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).unwrap();
    for line in input.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let a: usize = f[1].parse().unwrap();
        let b: usize = f[2].parse().unwrap();
        let x = unhex(f[3]);
        let y = unhex(f[4]);
        let proof: Vec<[u8; 32]> = f[5..].iter().map(|h| unhex(h)).collect();
        let ok = match f[0] {
            "I" => verify_inclusion(&x, a, b, &proof, &y),
            "C" => verify_consistency(a, b, &proof, &x, &y),
            "R" => proof.len() == a && root_of_hashes(&proof) == x,
            _ => panic!("unknown case"),
        };
        println!("{}", ok as u8);
    }
}
"""


def load(name):
    """A missing or unreadable fixture raises, so the check fails."""
    with open(os.path.join(ROOT, "checks", "fixtures", name), encoding="ascii") as f:
        return json.load(f)


def flip(data, position=0):
    out = bytearray(data)
    out[position % len(out)] ^= 1 << (position % 8)
    return bytes(out)


def inclusion_cases(p, n):
    leaf, root = bytes.fromhex(p["leaf_hash"]), bytes.fromhex(p["root"])
    proof = [bytes.fromhex(h) for h in p["proof"]]
    i, size = p["index"], p["tree_size"]
    where = "inclusion index %d size %d" % (i, size)
    yield ("I", i, size, leaf, root, proof), True, where
    yield ("I", i, size, flip(leaf, n), root, proof), False, where + ", leaf hash bit"
    yield ("I", i, size, leaf, flip(root, n), proof), False, where + ", root bit"
    for j in range(len(proof)):
        bad = proof[:j] + [flip(proof[j], n + j)] + proof[j + 1:]
        yield ("I", i, size, leaf, root, bad), False, where + ", proof hash %d bit" % j
    for other in (i - 1, i + 1):
        if other >= 0:
            yield ("I", other, size, leaf, root, proof), False, where + ", index %d" % other


def consistency_cases(p, n):
    first, second = bytes.fromhex(p["first_root"]), bytes.fromhex(p["second_root"])
    proof = [bytes.fromhex(h) for h in p["proof"]]
    a, b = p["first_size"], p["second_size"]
    where = "consistency %d to %d" % (a, b)
    yield ("C", a, b, first, second, proof), True, where
    yield ("C", a, b, flip(first, n), second, proof), False, where + ", first root bit"
    yield ("C", a, b, first, flip(second, n), proof), False, where + ", second root bit"
    for j in range(len(proof)):
        bad = proof[:j] + [flip(proof[j], n + j)] + proof[j + 1:]
        yield ("C", a, b, first, second, bad), False, where + ", proof hash %d bit" % j


def root_cases(rekor):
    """The old roots that we computed ourselves, from the first leaf hashes."""
    leaves = [bytes.fromhex(h) for h in rekor["first_leaf_hashes"]]
    for n, p in enumerate(rekor["consistency"]):
        if p["first_root_source"] != "computed from leaf hashes":
            continue
        size, root = p["first_size"], bytes.fromhex(p["first_root"])
        where = "root of the first %d leaves" % size
        yield ("R", size, 0, root, root, leaves[:size]), True, where
        bad = [flip(leaves[0], n)] + leaves[1:size]
        yield ("R", size, 0, root, root, bad), False, where + ", leaf hash bit"


def check_sources(rekor):
    """Each root marked "stated" must be in an inclusion proof for that size."""
    stated = {(p["tree_size"], p["root"]) for p in rekor["inclusion"]}
    computed = 0
    for p in rekor["consistency"]:
        assert p["second_root_source"] == "stated"
        assert (p["second_size"], p["second_root"]) in stated, "second root is not stated"
        if p["first_root_source"] == "stated":
            assert (p["first_size"], p["first_root"]) in stated, "first root is not stated"
        else:
            assert p["first_root_source"] == "computed from leaf hashes"
            computed += 1
    assert computed >= 5 and len(rekor["consistency"]) - computed >= 5, "need both kinds of case"
    return computed


def python_verdict(case):
    kind, a, b, x, y, proof = case
    if kind == "R":
        return len(proof) == a and merkle_ref.mth_of_hashes(proof) == x
    if kind == "I":
        return merkle_ref.verify(x, a, b, proof, y)
    return merkle_ref.verify_consistency(a, b, proof, x, y)


def rust_verdicts(cases):
    with open(os.path.join(ROOT, "src", "lib.rt"), encoding="utf-8") as f:
        source = f.read()
    assert "\n#![dialect(Rust)]\n" in source
    source = source.replace("\n#![dialect(Rust)]\n", "\n") + RUST_MAIN
    scratch = os.path.join(ROOT, ".scratch")
    os.makedirs(scratch, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as work:
        with open(os.path.join(work, "real.rs"), "w", encoding="utf-8") as f:
            f.write(source)
        subprocess.run(["rustc", "-A", "dead_code", "real.rs", "-o", "real"], cwd=work, check=True)
        lines = "".join(
            " ".join([k, str(a), str(b), x.hex(), y.hex()] + [h.hex() for h in proof]) + "\n"
            for k, a, b, x, y, proof in cases
        )
        out = subprocess.run(
            [os.path.join(work, "real")], input=lines, capture_output=True, text=True, check=True
        ).stdout.split()
    assert len(out) == len(cases), "Rust answered %d of %d cases" % (len(out), len(cases))
    return [v == "1" for v in out]


def signed_head(data):
    """The note's body if the tool accepts it, and tampered notes rejected."""
    note = data["signed_note"].encode("utf-8")
    key = data["verifier_key"]
    body = checkpoint.verify_checkpoint(note, key, origin=data["origin"])
    origin, size, root = body.decode("utf-8").split("\n")[:3]
    encoded = base64.b64encode(flip(base64.b64decode(root))).decode("ascii")
    tampered = {
        "size": note.replace(("\n%s\n" % size).encode(), ("\n%d\n" % (int(size) + 1)).encode(), 1),
        "root": note.replace(root.encode(), encoded.encode(), 1),
        "origin": note.replace(b"go.sum", b"go.mod", 1),
    }
    for what, bad in tampered.items():
        assert bad != note
        try:
            checkpoint.verify_checkpoint(bad, key)
        except checkpoint.Rejected:
            continue
        raise AssertionError("tampered %s was accepted" % what)
    try:
        checkpoint.verify_checkpoint(note, key, origin="another log")
    except checkpoint.Rejected:
        pass
    else:
        raise AssertionError("wrong origin was accepted")
    assert merkle_ref.parse_checkpoint(body.decode("utf-8")) == (origin, int(size), base64.b64decode(root))
    return int(size), len(tampered)


def main():
    rekor, sumdb = load("rekor.json"), load("sumdb.json")
    assert len(rekor["inclusion"]) >= 20, "fewer than 20 inclusion proofs"
    assert len(rekor["consistency"]) >= 10, "fewer than 10 consistency proofs"

    computed = check_sources(rekor)
    all_cases = []
    for n, p in enumerate(rekor["inclusion"]):
        all_cases.extend(inclusion_cases(p, n))
    for n, p in enumerate(rekor["consistency"]):
        all_cases.extend(consistency_cases(p, n))

    all_cases.extend(root_cases(rekor))

    # Every tampered case must have an untampered twin with the same name.
    accepted = {where for _, want, where in all_cases if want}
    assert all(where.split(",")[0] in accepted for _, _, where in all_cases)

    rust = rust_verdicts([case for case, _, _ in all_cases])
    failures = []
    for (case, want, where), got_rust in zip(all_cases, rust):
        got_python = python_verdict(case)
        if got_rust != want or got_python != want:
            failures.append("%s: expected %s, Rust %s, Python %s" % (where, want, got_rust, got_python))
    if failures:
        print("\n".join(failures))
        print("FAIL: %d of %d cases" % (len(failures), len(all_cases)))
        return 1

    size, tampered = signed_head(sumdb)
    real = sum(1 for case, want, _ in all_cases if want and case[0] != "R")
    tampered_cases = sum(1 for _, want, _ in all_cases if not want)
    print("real_logs: Rekor (fetched %s): %d inclusion and %d consistency proofs accepted by Rust and Python"
          % (rekor["fetched"], len(rekor["inclusion"]), len(rekor["consistency"])))
    print("real_logs: old roots: %d stated by Rekor, %d computed by Rust and Python from leaf hashes"
          % (len(rekor["consistency"]) - computed, computed))
    print("real_logs: Go checksum database (fetched %s): signed head of %d records accepted by "
          "tools/checkpoint.py, %d tampered notes and a wrong origin rejected" % (sumdb["fetched"], size, tampered))
    print("ok: %d real proofs accepted, %d tampered variants rejected, by both Rust and Python"
          % (real, tampered_cases))
    return 0


if __name__ == "__main__":
    sys.exit(main())
