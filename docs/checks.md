# Checks: full output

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

A demo of the tamper check: one byte of event 5 changes, and the old proof and old root stop verifying.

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

A demo of the consistency check: a log of 3 events grows to 7, and a rewritten first event breaks the proof.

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
