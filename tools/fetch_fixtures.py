#!/usr/bin/env python3
"""Refresh checks/fixtures/*.json from public transparency logs.

The checks never run this. It is the only file here that uses the network.
It needs curl.

Privacy: a Rekor entry body can hold other people's certificates and email
addresses. It is hashed in memory and dropped. Only hashes, indexes and sizes
are written. Requests go through curl with a generic User-Agent and no local
curl configuration (-q).
"""
import base64
import datetime
import hashlib
import json
import os
import random
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "checks", "fixtures")
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, "checks"))
import merkle_ref  # noqa: E402

SMALL_SIZES = (1, 2, 3, 4, 8)
AGENT = "strongroom-fixture-fetch"
REKOR = "https://rekor.sigstore.dev"
SUMDB_URL = "https://sum.golang.org/latest"
SUMDB_VKEY = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"
SUMDB_VKEY_SOURCE = "https://github.com/golang/go/blob/master/src/cmd/go/internal/modfetch/key.go"


def get(url):
    time.sleep(0.5)
    return subprocess.run(
        ["curl", "-q", "-sS", "--fail", "--retry", "3", "--max-time", "60", "-A", AGENT, url],
        capture_output=True, check=True,
    ).stdout


def get_json(url):
    return json.loads(get(url))


def today():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def rekor():
    info = get_json(REKOR + "/api/v1/log")
    tree_id, head = info["treeID"], info["treeSize"]
    # logIndex in a query is global: inactive shards come first.
    offset = sum(shard["treeSize"] for shard in info["inactiveShards"])
    rng = random.SystemRandom()
    wanted = [0, 1, 2, 999, 1 << 20, (1 << 27) - 1, 1 << 27, head - 1000, head - 2, head - 1]
    wanted += sorted(rng.randrange(3, head - 1000) for _ in range(20))

    inclusion, urls = [], [REKOR + "/api/v1/log"]

    def entry_at(local):
        """(leaf hash, inclusion proof) of one entry of the active tree."""
        url = "%s/api/v1/log/entries?logIndex=%d" % (REKOR, offset + local)
        (entry,) = get_json(url).values()
        # The body is hashed here and never stored.
        leaf = hashlib.sha256(b"\x00" + base64.b64decode(entry["body"])).hexdigest()
        proof = entry["verification"]["inclusionProof"]
        assert proof["logIndex"] == local, "asked for %d, proof is for %d" % (local, proof["logIndex"])
        urls.append(url)
        return leaf, proof

    for local in wanted:
        leaf, proof = entry_at(local)
        inclusion.append({
            "global_index": offset + local,
            "index": proof["logIndex"],
            "tree_size": proof["treeSize"],
            "leaf_hash": leaf,
            "proof": proof["hashes"],
            "root": proof["rootHash"],
        })

    first_leaves = [entry_at(local)[0] for local in range(max(SMALL_SIZES))]

    # A root is used only if Rekor states it for that exact size, in an
    # inclusion proof. The rootHash of /api/v1/log/proof is not used: it is the
    # root of the current tree, not of lastSize.
    stated = sorted({p["tree_size"]: p["root"] for p in inclusion}.items())
    assert len(stated) >= 8, "only %d distinct stated sizes, run again later" % len(stated)

    def consistency_case(first, first_root, source, second, second_root):
        url = "%s/api/v1/log/proof?firstSize=%d&lastSize=%d&treeID=%s" % (REKOR, first, second, tree_id)
        urls.append(url)
        return {
            "first_size": first,
            "second_size": second,
            "proof": get_json(url)["hashes"],
            "first_root": first_root,
            "first_root_source": source,
            "second_root": second_root,
            "second_root_source": "stated",
        }

    consistency = []
    top, mid = len(stated) - 1, len(stated) // 2
    for i, j in ((0, top), (0, 1), (1, mid), (mid, top), (top - 1, top), (mid // 2, mid + mid // 2), (2, top - 2)):
        (first, first_root), (second, second_root) = stated[i], stated[j]
        consistency.append(consistency_case(first, first_root, "stated", second, second_root))
    for size, (second, second_root) in zip(SMALL_SIZES, (stated[top], stated[0], stated[mid], stated[1], stated[top - 1])):
        root = merkle_ref.mth_of_hashes([bytes.fromhex(h) for h in first_leaves[:size]]).hex()
        consistency.append(consistency_case(size, root, "computed from leaf hashes", second, second_root))

    return {
        "log": REKOR,
        "tree_id": tree_id,
        "fetched": today(),
        "urls": urls,
        "inclusion": inclusion,
        "first_leaf_hashes": first_leaves,
        "consistency": consistency,
    }


def sumdb():
    return {
        "log": "https://sum.golang.org",
        "fetched": today(),
        "urls": [SUMDB_URL],
        "verifier_key": SUMDB_VKEY,
        "verifier_key_source": SUMDB_VKEY_SOURCE,
        "origin": "go.sum database tree",
        "signed_note": get(SUMDB_URL).decode("utf-8"),
    }


def main():
    os.makedirs(FIXTURES, exist_ok=True)
    for name, fetch in (("rekor.json", rekor), ("sumdb.json", sumdb)):
        text = json.dumps(fetch(), indent=1, sort_keys=True) + "\n"
        if "@" in text or "BEGIN" in text:
            sys.exit("refusing to write %s: it contains @ or BEGIN" % name)
        with open(os.path.join(FIXTURES, name), "w", encoding="ascii") as f:
            f.write(text)
        print("wrote checks/fixtures/%s" % name)


if __name__ == "__main__":
    main()
