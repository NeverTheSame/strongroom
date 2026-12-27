# Strongroom

Can you prove that a log entry is still exactly what was written, without reading the whole log?

## What it does today

Strongroom is meant to become a tamper-evident archive for log events. Today it is only the small core of that idea.

- It turns a list of events into one 32-byte fingerprint, called the root.
- It builds a short proof that one event is in that list.
- It checks such a proof against a root, and rejects a changed event, a changed proof or a wrong position.
- It does not store anything yet. There is no server, no file format and no command-line tool.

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

This only helps if you keep the old root somewhere the writer cannot change. Signed checkpoints, which do that properly, are not built yet.

## Try it

You need `rustc`, `python3` and `sh`. Run these from the repository folder. The output below is from macOS with rustc 1.96.0 and Python 3.9.6. Test order and timing vary between runs.

```
$ sh checks/rust_compat.sh
merkle_ref: ok, sizes 1..64, 2080 proofs verify and every tamper is rejected, RFC 2.1.5 example holds, 1024 single-bit flips rejected

running 9 tests
test tests::one_leaf_tree_is_its_own_root ... ok
test tests::sha256_nist_56_bytes ... ok
test tests::sha256_nist_empty ... ok
test tests::sha256_nist_abc ... ok
test tests::tampered_leaf_is_rejected ... ok
test tests::tampered_proof_step_is_rejected ... ok
test tests::wrong_index_is_rejected ... ok
test tests::seven_leaf_tree_verifies_every_leaf ... ok
test compat::every_single_bit_flip_of_one_proof_is_rejected ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s

ok: 9 rustc tests passed, 1024 single-bit flips of one proof rejected, 2080 roots and proofs identical to checks/merkle_ref.py
```

```
$ python3 checks/merkle_ref.py
merkle_ref: ok, sizes 1..64, 2080 proofs verify and every tamper is rejected, RFC 2.1.5 example holds, 1024 single-bit flips rejected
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

## What checks what

These are tests. They try many inputs, not all inputs. The Rust and the Python were written by the same author from the same RFC, so a shared misreading would pass.

| Check | What it shows | Where |
|---|---|---|
| Inline tests | Three NIST SHA-256 vectors, one-leaf and 7-leaf trees, tampered leaf, tampered proof, wrong index | `src/lib.rt` |
| Python reference | Written separately from the RFC with `hashlib`. Rust and Python give identical roots and proofs for sizes 1 to 64, every leaf | `checks/merkle_ref.py` |
| Bit-flip sweep | All 1024 single-bit changes to one proof (13 events, event 5) are rejected | `checks/rust_compat.sh` |
| Rattle | Not run | none |

## Roadmap

```mermaid
graph LR
    subgraph Built
        A["SHA-256"] --> B["Merkle tree root"]
        B --> C["Inclusion proofs"]
    end
    subgraph Planned
        D["Signed checkpoints and<br/>consistency proofs"]
        E["Write-ahead storage"]
        F["Per-tenant encryption,<br/>tree commits to ciphertext"]
        G["Delete one tenant by<br/>destroying its key"]
        H["Search"]
        D --> E --> F --> G
        E --> H
    end
    C --> D
```

Everything in the "Planned" box does not exist yet.

## Status

- The code is written in [Rattle](https://github.com/anthropics/rattle)'s Rust dialect (`src/lib.rt`).
- It is checked with `rustc` on macOS, after removing the dialect line.
- It has **not** been compiled or proved by Rattle. The toolchain runs on x86-64 Linux only.
- Upstream calls Rattle an unaudited, unmaintained research preview.
- SHA-256 is hand-written and unaudited.
- Do not use this for real data.

Where this could fit and what to do next: [docs/market.md](docs/market.md).

MIT licence. See [LICENSE](LICENSE).
