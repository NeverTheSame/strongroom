# Strongroom

Can you prove that a log entry is still exactly what was written, without reading the whole log?

## What it does today

Strongroom is meant to become a tamper-evident archive for log events. Today it is only the small core of that idea.

- It turns a list of events into one 32-byte fingerprint, called the root.
- It builds and checks a short proof that one event is in that list.
- It builds and checks a short proof that a newer log still starts with the older log, unchanged.
- It writes a log's size and root as three lines of text, called a checkpoint. The core does not sign it.
- A separate Python tool signs a checkpoint and verifies the signature. The Rattle core has no signature code.
- It does not store anything yet. There is no server and no log file.

## How it works

Each event is hashed. Pairs of hashes are hashed again, until one root is left. This is the Merkle tree of [RFC 9162, section 2.1](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1).

To prove that event 5 is in a tree of 8 events, you need only the three yellow hashes. The checker combines them with event 5 and compares the result with the root.

```mermaid
graph TD
    R["root b85fa09c"] --> L["h0123 7f4975ae<br/>events 0 to 3"]
    R --> N["h4567 a366b496"]
    N --> A["h45 9fc4d238"]
    N --> B["h67 71a8f9cf<br/>events 6 and 7"]
    A --> C["h4 a529d383<br/>event 4"]
    A --> D["h5 d062de78"]
    D --> E["event 5"]
    classDef proof fill:#ffd54f,stroke:#8d6e00,color:#000
    classDef mine fill:#90caf9,stroke:#0d47a1,color:#000
    class C,B,L proof
    class D,E mine
```

## See tampering fail

Change one byte of event 5, from `event 5` to `dvent 5`. These are the first 8 hex digits of the real hashes.

```
                 before                      after one byte changes
event 5          "event 5"                   "dvent 5"
leaf hash h5     d062de78                    e853781f
root             b85fa09c                    e2212937
proof against
root b85fa09c    accepted                    rejected
```

The root `b85fa09c` is the one you kept. A rewritten archive has a different root, so it cannot match.

This only helps if you keep the old root somewhere the writer cannot change. A signed checkpoint shows who wrote a root, but you still have to keep your own copy. See [Signing a checkpoint](#signing-a-checkpoint).

## The old log is a prefix of the new one

You saved the root when the log had 3 events. Now it has 7. A consistency proof shows that the first 3 events are still the same, in the same order.

```
old log   [0 1 2]            root 72e0d175   (you kept this)
new log   [0 1 2 3 4 5 6]    root b41d61b2
           ^^^^^
           same events: the proof is accepted

rewritten [X 1 2 3 4 5 6]    root 9080e0f8
           ^
           event 0 changed: no proof leads from 72e0d175 to 9080e0f8
```

The proof is four hashes, not the whole log ([RFC 9162, section 2.1.4](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.4)). Take each size together with its root from a checkpoint you trust. The check alone does not prove the new size: some proofs also pass with a different one.

A checkpoint looks like this. It follows the body of the [C2SP tlog-checkpoint](https://c2sp.org/tlog-checkpoint) format. The core writes no signature lines, and its parser accepts exactly these three lines.

```
example.com/strongroom
7
tB1hsuDNzm6A+zectuO70A/7f7O6qCUZXvH4oOkWvX8=
```

Anyone can write an unsigned checkpoint. Sign it, or trust it only as much as the place you got it from.

## Signing a checkpoint

`tools/checkpoint.py` signs the three lines with an Ed25519 key, in the [C2SP signed note](https://c2sp.org/signed-note) format. The signature covers size and root together. `verify --origin TEXT` also requires that first line, which matters if one key signs more than one log.

It needs the Python `cryptography` package (tested with 49.0.0). It is the only dependency outside the standard library.

Make a key. The private key goes into a file. The printed line is the public verifier key. The key below was made only for this page.

```
$ python3 tools/checkpoint.py keygen --name example.com/strongroom --out .scratch/demo
private key written to .scratch/demo/example.com_strongroom-4fbc0cc7.key
example.com/strongroom+4fbc0cc7+AX4SfbQXlOBs3HNZw7xnMICQH+shWul9WvgV3U4wMMLi
```

Sign the checkpoint of the 7-event log.

```
$ python3 checks/merkle_ref.py --consistency 3 7 | tail -n 3 > .scratch/demo/checkpoint.txt
$ python3 tools/checkpoint.py sign --key .scratch/demo/example.com_strongroom-4fbc0cc7.key < .scratch/demo/checkpoint.txt > .scratch/demo/note.txt
$ cat .scratch/demo/note.txt
example.com/strongroom
7
tB1hsuDNzm6A+zectuO70A/7f7O6qCUZXvH4oOkWvX8=

— example.com/strongroom T7wMx2MQnH22qtNbqBNz3SGC5+7r0N/JBCxGasx6+T0or4tHsmKapg7VTUi+yyDMT7QHCd3hBVdJEn5zcbT0FABC2Q4=
```

Verify it. The body comes back and the exit code is 0.

```
$ python3 tools/checkpoint.py verify --pubkey 'example.com/strongroom+4fbc0cc7+AX4SfbQXlOBs3HNZw7xnMICQH+shWul9WvgV3U4wMMLi' < .scratch/demo/note.txt
example.com/strongroom
7
tB1hsuDNzm6A+zectuO70A/7f7O6qCUZXvH4oOkWvX8=
```

Change the size from 7 to 8. The exit code is 1.

```
$ sed 's/^7$/8/' .scratch/demo/note.txt | python3 tools/checkpoint.py verify --pubkey 'example.com/strongroom+4fbc0cc7+AX4SfbQXlOBs3HNZw7xnMICQH+shWul9WvgV3U4wMMLi'
rejected: signature does not verify
```

Limits:

- The Rattle core has no signature code.
- The private key sits unencrypted in a file. Only its file permissions (0600) protect it.
- There is no key rotation and no revocation.
- There is no witness or cosigning. A key holder can sign two different histories, and one checkpoint will not show it.

## Checked against real logs

The verifiers are also run on proofs made by other people's software. The proofs are saved in `checks/fixtures/`, so the check needs no network.

| Log | What was checked | Fetched |
|---|---|---|
| [Rekor](https://rekor.sigstore.dev), the Sigstore log | 30 inclusion proofs (leaf 0 to 248411438, tree of about 248 million) and 12 consistency proofs | 2026-12-27 |
| [Go checksum database](https://sum.golang.org) | 1 signed tree head of 74993342 records | 2026-12-27 |

```
$ python3 -B checks/real_logs.py
real_logs: Rekor (fetched 2026-12-27): 30 inclusion and 12 consistency proofs accepted by Rust and Python
real_logs: old roots: 7 stated by Rekor, 5 computed by Rust and Python from leaf hashes
real_logs: Go checksum database (fetched 2026-12-27): signed head of 74993342 records accepted by tools/checkpoint.py, 3 tampered notes and a wrong origin rejected
ok: 42 real proofs accepted, 1253 tampered variants rejected, by both Rust and Python
```

Every tampered case is a changed copy of a case that is accepted. If a real proof is rejected, the check fails.

Where the consistency roots come from:

- 7 old roots are stated by Rekor, in an inclusion proof for that exact size.
- 5 old roots (sizes 1, 2, 3, 4, 8) are computed by our code from the first leaf hashes. These also test our root calculation against Rekor's proof.
- Every new root is stated by Rekor. The `rootHash` of Rekor's proof endpoint is not used, because it is the root of the current tree, not of the size asked for.

What this shows: our verifiers agree with independent implementations on these proofs.

What it does not show:

- Nothing about our proof generation at these sizes.
- Nothing about Rattle.
- The stated sizes are all from the few minutes of the fetch. Old-to-new pairs exist only for the 5 small old sizes.
- Rekor's own signatures on its tree heads are not checked.
- The Go head has two signatures. Only the Ed25519 one is checked, not the ML-DSA-44 one.

To refresh the saved proofs, run `python3 tools/fetch_fixtures.py`. It needs `curl` and the network. It stores hashes, indexes and sizes, never Rekor entry bodies.

## Try it

You need `rustc`, `python3` with `cryptography`, `curl` and `sh`. The OpenSSL test looks for `/opt/homebrew/bin/openssl` and reports a skip without it. Run these from the repository folder. The output below is from macOS with rustc 1.96.0 and Python 3.9.6. Test order and timing vary between runs.

One test reads the RFC 8032 secret test keys from a local copy, so that no key is stored in this repository. Without the copy it reports a skip.

```
$ curl -sS --create-dirs -o .scratch/rfc8032.txt https://www.rfc-editor.org/rfc/rfc8032.txt
```

```
$ sh checks/all.sh
merkle_ref: ok, sizes 1..64, 2080 proofs verify and every tamper is rejected, RFC 2.1.5 example holds, 1024 single-bit flips rejected
merkle_ref: ok, 2080 consistency pairs verify and forged history is rejected, 1280 single-bit flips rejected, 12 malformed checkpoints rejected

running 16 tests
test tests::checkpoint_round_trip ... ok
test tests::one_leaf_tree_is_its_own_root ... ok
test tests::consistency_edge_cases ... ok
test tests::malformed_checkpoints_are_rejected ... ok
test tests::sha256_nist_56_bytes ... ok
test tests::sha256_nist_empty ... ok
test tests::sha256_nist_abc ... ok
test tests::rfc_consistency_examples ... ok
test tests::tampered_leaf_is_rejected ... ok
test tests::wrong_index_is_rejected ... ok
test tests::tampered_proof_step_is_rejected ... ok
test tests::swapped_roots_are_rejected ... ok
test tests::seven_leaf_tree_verifies_every_leaf ... ok
test tests::rewritten_history_is_rejected ... ok
test compat::every_single_bit_flip_of_one_proof_is_rejected ... ok
test tests::every_bit_flip_of_one_consistency_proof_is_rejected ... ok

test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s

ok: 16 rustc tests passed, 1024 single-bit flips of one proof rejected, 2080 roots and proofs identical to checks/merkle_ref.py
ok: 2080 consistency proofs and 64 checkpoints identical to checks/merkle_ref.py
merkle_ref: ok, sizes 1..64, 2080 proofs verify and every tamper is rejected, RFC 2.1.5 example holds, 1024 single-bit flips rejected
merkle_ref: ok, 2080 consistency pairs verify and forged history is rejected, 1280 single-bit flips rejected, 12 malformed checkpoints rejected
real_logs: Rekor (fetched 2026-12-27): 30 inclusion and 12 consistency proofs accepted by Rust and Python
real_logs: old roots: 7 stated by Rekor, 5 computed by Rust and Python from leaf hashes
real_logs: Go checksum database (fetched 2026-12-27): signed head of 74993342 records accepted by tools/checkpoint.py, 3 tampered notes and a wrong origin rejected
ok: 42 real proofs accepted, 1253 tampered variants rejected, by both Rust and Python
test_checkpoint_from_the_rust_code (__main__.EndToEnd) ... ok
test_c2sp_signed_note_example_verifies (__main__.Library) ... ok
test_rfc8032_vectors_sign (__main__.Library) ... ok
test_rfc8032_vectors_verify (__main__.Library) ... ok
test_openssl_verifies_the_raw_signature (__main__.OpenSSL) ... ok
test_bad_signature_from_the_key_beside_a_good_one (__main__.Rejections) ... ok
test_changed_body (__main__.Rejections) ... ok
test_every_single_bit_flip (__main__.Rejections) ... ok
test_expected_origin (__main__.Rejections) ... ok
test_missing_blank_line (__main__.Rejections) ... ok
test_no_signature_from_the_key (__main__.Rejections) ... ok
test_signed_but_malformed_checkpoint (__main__.Rejections) ... ok
test_truncated_signature (__main__.Rejections) ... ok
test_wrong_key (__main__.Rejections) ... ok
test_wrong_key_id (__main__.Rejections) ... ok
test_wrong_key_name (__main__.Rejections) ... ok
test_cli_round_trip (__main__.RoundTrip) ... ok
test_other_signers_are_ignored (__main__.RoundTrip) ... ok
test_sign_refuses_a_malformed_checkpoint (__main__.RoundTrip) ... ok

----------------------------------------------------------------------
Ran 19 tests in 2.070s

OK
ok: all checks passed, 0 tests skipped
```

```
$ python3 checks/merkle_ref.py --tamper 8 5
tree of 8 events, proof for event 5
  leaf hash h5         d062de7806769f57518dc06e4afccaca2c8f9039bf3c415ebc17872502a9204c
  proof step 0         a529d3830d9c26c457c2ede6826c2b7f4cb8b047fc4a09376020eff77b17c12f
  proof step 1         71a8f9cfe50b00514e4da131be1218a67c57bcf4299b7268ed886f02836ee622
  proof step 2         7f4975ae5b9ea05a1ad4eb463d5f20924087048e978cf6b342036eec5c9057e6
  root                  b85fa09c40ad92872ba33e56c146e2920d23e82a8b75544cf60ed65a1bf8628d
  verify                True
one byte of event 5 changed: "event 5" -> "dvent 5"
  leaf hash             e853781fc1efbbd459772f3c3d7e98dc7b16454c8de72c6fdc6bf591eb16169f
  verify, old proof, old root    False
  root of the rewritten tree    e22129370e44db3b8c31df9beb742460ba3594a840089979bec462980d40bb36
  verify, new proof, old root    False
```

```
$ python3 checks/merkle_ref.py --consistency 3 7
old log: 3 events, new log: 7 events
  old root              72e0d17598d40c143f14ebfb05e2c5c4ddd6bebf165f3569443ac4695887d302
  new root              b41d61b2e0cdce6e80fb379cb6e3bbd00ffb7fb3baa825195ef1f8a0e916bd7f
  proof step 0          9b0b2f1d58bf086890b4146f09efa42ca13e525aa03393921560c5814ff53088
  proof step 1          80b29edd0e34b87ae52eb22cc1b7c798088abbd8017f7646d15f9a571d2bf0e7
  proof step 2          9597a008c399108ddc67f881629dfbda16be63fcb74b42892f749dde08d3364a
  proof step 3          031520cca752afa6745ca8e067ab355250da4388bd5a17a84f7658b6de20de19
  old is a prefix       True
event 0 rewritten to "dvent 0", new proof built from the rewritten log
  rewritten root        9080e0f8f7075b2756aebed81af4e406c2d5e38b64d7c643a771d369a9d59fe3
  old is a prefix       False
checkpoint of the new log:
example.com/strongroom
7
tB1hsuDNzm6A+zectuO70A/7f7O6qCUZXvH4oOkWvX8=
```

## What checks what

These are tests. They try many inputs, not all inputs. The Rust and the Python were written by the same author from the same RFC, so a shared misreading would pass.

| Check | What it shows | Where |
|---|---|---|
| Inline tests | NIST SHA-256 vectors, inclusion and consistency cases, the RFC's 7-leaf consistency examples, edge cases, rewritten history, swapped roots, malformed checkpoints | `src/lib.rt` |
| Python reference | Written separately from the RFC. Identical roots and inclusion proofs for sizes 1 to 64 | `checks/merkle_ref.py` |
| Consistency comparison | Identical and accepted proofs for all 2080 pairs of sizes 1 <= m <= n <= 64 | `checks/rust_compat.sh` |
| Checkpoint comparison | Byte-identical checkpoints for sizes 1 to 64, and each parses back | `checks/rust_compat.sh` |
| Bit-flip sweeps | Every single-bit change to one inclusion proof (13 events, event 5) and one consistency proof (5 to 13 events) is rejected | `src/lib.rt`, `checks/rust_compat.sh` |
| Signing tool tests | RFC 8032 tests 1 to 3, the C2SP example note, round trip, each kind of bad note, every single-bit flip of one signed note | `checks/test_checkpoint.py` |
| OpenSSL | A second program verifies the raw signature over the body | `checks/test_checkpoint.py` |
| Rust to signed note | A checkpoint from the Rust code is signed and verified, and comes back byte for byte | `checks/test_checkpoint.py` |
| Real log proofs | 30 inclusion and 12 consistency proofs from Rekor accepted by Rust and Python, tampered copies rejected | `checks/real_logs.py` |
| Real signed head | The Go checksum database head verifies, changed size, root and origin are rejected | `checks/real_logs.py` |
| Rattle | Not run | none |

## Roadmap

```mermaid
graph LR
    subgraph Built
        A["SHA-256"] --> B["Merkle tree root"]
        B --> C["Inclusion proofs"]
        B --> I["Consistency proofs"]
        I --> J["Unsigned checkpoint text"]
        J --> K["Signed checkpoints<br/>separate tool and library,<br/>not the Rattle core"]
    end
    subgraph Planned
        E["Write-ahead storage"]
        F["Per-tenant encryption,<br/>tree commits to ciphertext"]
        G["Delete one tenant by<br/>destroying its key"]
        H["Search"]
        E --> F --> G
        E --> H
    end
    K --> E
```

Everything in the "Planned" box does not exist yet.

## Status

- The code is written in [Rattle](https://github.com/anthropics/rattle)'s Rust dialect (`src/lib.rt`).
- It is checked with `rustc` on macOS, after removing the dialect line.
- It has **not** been compiled or proved by Rattle. The toolchain runs on x86-64 Linux only.
- Upstream calls Rattle an unaudited, unmaintained research preview.
- SHA-256 is hand-written and unaudited.
- Ed25519 comes from the `cryptography` package. The signing tool is unaudited and Rattle never checks it.
- Do not use this for real data.

Where this could fit and what to do next: [docs/market.md](docs/market.md).

MIT licence. See [LICENSE](LICENSE).
