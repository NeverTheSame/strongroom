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

Key generation, signing, verification, a tampered note being rejected, and the limits (unencrypted key file, no rotation, no revocation, no witness or cosigning): [docs/signing.md](docs/signing.md).

## Try it

You need `rustc`, `python3` with `cryptography`, `curl` and `sh`. Run from the repository folder:

```
$ curl -sS --create-dirs -o .scratch/rfc8032.txt https://www.rfc-editor.org/rfc/rfc8032.txt
$ sh checks/all.sh
...
ok: 42 real proofs accepted, 1253 tampered variants rejected, by both Rust and Python
ok: all checks passed, 0 tests skipped
```

The verifiers also accept proofs from real public logs: 42 proofs from [Rekor](https://rekor.sigstore.dev) and the [Go checksum database](https://sum.golang.org), with 1253 tampered variants rejected. Details and limits: [docs/real-logs.md](docs/real-logs.md).

The full test output, plus demos of the tamper and consistency checks end to end: [docs/checks.md](docs/checks.md).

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

MIT licence. See [LICENSE](LICENSE).
