# Checked against real logs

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
