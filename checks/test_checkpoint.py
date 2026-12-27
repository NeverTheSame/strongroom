#!/usr/bin/env python3
"""Tests for tools/checkpoint.py. Scratch files stay in .scratch/."""
import base64
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRATCH = os.path.join(ROOT, ".scratch")
TOOL = os.path.join(ROOT, "tools", "checkpoint.py")
OPENSSL = "/opt/homebrew/bin/openssl"
RFC8032 = os.path.join(SCRATCH, "rfc8032.txt")

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, "tools"))
import checkpoint as cp  # noqa: E402

# RFC 8032 section 7.1, tests 1 to 3: public key, message, signature.
# The secret keys are not stored in this repository.
PUBLIC_VECTORS = [
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]

# The example at the end of the C2SP signed-note specification.
C2SP_VKEY = "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k"
C2SP_NOTE = (
    "This is an example message.\n\n"
    "\u2014 example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFXmRKuwHjG1Yu72IneyaQM=\n"
).encode("utf-8")

NAME = "example.com/strongroom"
BODY = b"example.com/strongroom\n7\ntB1hsuDNzm6A+zectuO70A/7f7O6qCUZXvH4oOkWvX8=\n"


def run(args, data=b""):
    return subprocess.run(
        [sys.executable, "-B", TOOL] + args, input=data, capture_output=True
    )


def secret_vectors():
    """Secret keys of tests 1 to 3, read from a local copy of the RFC."""
    with open(RFC8032, encoding="ascii") as f:
        text = f.read()
    found = []
    for number in (1, 2, 3):
        start = text.index("-----TEST %d\n" % number)
        part = text[text.index("SECRET KEY:", start) + 11 : text.index("PUBLIC KEY:", start)]
        found.append(bytes.fromhex("".join(re.findall(r"^\s*([0-9a-f]+)\s*$", part, re.M))))
    return found


class Base(unittest.TestCase):
    def setUp(self):
        os.makedirs(SCRATCH, exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=SCRATCH)
        self.addCleanup(temp.cleanup)
        self.dir = temp.name
        self.path, self.vkey = cp.keygen(NAME, self.dir)
        self.name, self.seed = cp.read_key(self.path)
        self.note = cp.sign_note(BODY, self.name, self.seed)

    def rejected(self, note, vkey=None):
        with self.assertRaises(cp.Rejected):
            cp.verify_checkpoint(note, vkey or self.vkey)
        self.assertEqual(run(["verify", "--pubkey", vkey or self.vkey], note).returncode, 1)

    def signature(self):
        return base64.b64decode(self.note.split(b" ")[-1])

    def with_signature(self, blob):
        head = self.note[: self.note.rindex(b" ") + 1]
        return head + base64.b64encode(blob) + b"\n"


class Library(unittest.TestCase):
    def test_rfc8032_vectors_verify(self):
        for public, message, signature in PUBLIC_VECTORS:
            public, message, signature = map(bytes.fromhex, (public, message, signature))
            self.assertTrue(cp.ed25519_verify(public, signature, message))
            self.assertFalse(cp.ed25519_verify(public, signature, message + b"x"))

    @unittest.skipUnless(
        os.path.exists(RFC8032),
        "SKIPPED RFC 8032 signing: save https://www.rfc-editor.org/rfc/rfc8032.txt to .scratch/",
    )
    def test_rfc8032_vectors_sign(self):
        for seed, (public, message, signature) in zip(secret_vectors(), PUBLIC_VECTORS):
            self.assertEqual(cp.public_of_seed(seed).hex(), public)
            self.assertEqual(cp.ed25519_sign(seed, bytes.fromhex(message)).hex(), signature)

    def test_c2sp_signed_note_example_verifies(self):
        self.assertEqual(cp.open_note(C2SP_NOTE, C2SP_VKEY), b"This is an example message.\n")


class RoundTrip(Base):
    def test_cli_round_trip(self):
        made = run(["keygen", "--name", NAME, "--out", self.dir])
        self.assertEqual(made.returncode, 0, made.stderr)
        vkey = made.stdout.decode().strip()
        path = made.stderr.decode().strip().split("written to ")[1]
        self.assertTrue(path.endswith(".key"))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        signed = run(["sign", "--key", path], BODY)
        self.assertEqual(signed.returncode, 0, signed.stderr)
        checked = run(["verify", "--pubkey", vkey], signed.stdout)
        self.assertEqual((checked.returncode, checked.stdout), (0, BODY), checked.stderr)

    def test_other_signers_are_ignored(self):
        other, _ = cp.keygen("witness.example", self.dir)
        line = cp.sign_note(BODY, *cp.read_key(other))[len(BODY) + 1 :]
        self.assertEqual(cp.verify_checkpoint(self.note + line, self.vkey), BODY)

    def test_sign_refuses_a_malformed_checkpoint(self):
        self.assertEqual(run(["sign", "--key", self.path], BODY + b"extra\n").returncode, 1)


class Rejections(Base):
    def test_changed_body(self):
        self.rejected(self.note.replace(b"\n7\n", b"\n8\n"))
        self.rejected(self.note.replace(b"tB1h", b"uB1h"))
        self.rejected(self.note.replace(b"example.com/strongroom\n7", b"example.org/strongroom\n7"))

    def test_expected_origin(self):
        ok = run(["verify", "--pubkey", self.vkey, "--origin", NAME], self.note)
        self.assertEqual((ok.returncode, ok.stdout), (0, BODY), ok.stderr)
        bad = run(["verify", "--pubkey", self.vkey, "--origin", "other.example"], self.note)
        self.assertEqual((bad.returncode, bad.stdout), (1, b""))

    def test_wrong_key(self):
        _, other = cp.keygen(NAME, self.dir)
        self.rejected(self.note, other)

    def test_wrong_key_id(self):
        blob = self.signature()
        self.rejected(self.with_signature(bytes([blob[0] ^ 1]) + blob[1:]))
        name, hex_id, encoded = self.vkey.split("+", 2)
        wrong = "%08x" % (int(hex_id, 16) ^ 1)
        self.rejected(self.note, "+".join((name, wrong, encoded)))

    def test_wrong_key_name(self):
        old = ("\u2014 %s " % NAME).encode("utf-8")
        self.rejected(self.note.replace(old, "\u2014 other.example ".encode("utf-8")))

    def test_missing_blank_line(self):
        self.rejected(self.note.replace(b"\n\n", b"\n"))

    def test_truncated_signature(self):
        blob = self.signature()
        self.rejected(self.with_signature(blob[:-1]))
        self.rejected(self.with_signature(blob[:4]))
        self.rejected(self.note[:-10])

    def test_no_signature_from_the_key(self):
        other, _ = cp.keygen("witness.example", self.dir)
        self.rejected(cp.sign_note(BODY, *cp.read_key(other)))
        self.rejected(BODY + b"\n")
        self.rejected(BODY)

    def test_bad_signature_from_the_key_beside_a_good_one(self):
        blob = self.signature()
        bad = self.with_signature(blob[:-1] + bytes([blob[-1] ^ 1]))[len(BODY) + 1 :]
        self.rejected(self.note + bad)

    def test_signed_but_malformed_checkpoint(self):
        root = BODY.split(b"\n")[2]
        for body in (
            b"o\n01\n" + root + b"\n",
            b"o\n18446744073709551616\n" + root + b"\n",
            b"o\n1\n" + root[4:] + b"\n",
            b"o\n1\n" + root + b"\nextension\n",
            b"o\n1\n",
        ):
            blob = cp.key_id(self.name, cp.public_of_seed(self.seed)) + cp.ed25519_sign(self.seed, body)
            note = body + ("\n\u2014 %s %s\n" % (self.name, cp.b64(blob))).encode("utf-8")
            self.assertEqual(cp.open_note(note, self.vkey), body)
            self.rejected(note)

    def test_every_single_bit_flip(self):
        self.assertEqual(cp.verify_checkpoint(self.note, self.vkey), BODY)
        flips = 0
        for i in range(len(self.note)):
            for bit in range(8):
                bad = bytearray(self.note)
                bad[i] ^= 1 << bit
                with self.assertRaises(cp.Rejected, msg="byte %d bit %d" % (i, bit)):
                    cp.verify_checkpoint(bytes(bad), self.vkey)
                flips += 1
        self.assertEqual(flips, 8 * len(self.note))


class OpenSSL(Base):
    @unittest.skipUnless(os.path.exists(OPENSSL), "SKIPPED openssl check: %s is missing" % OPENSSL)
    def test_openssl_verifies_the_raw_signature(self):
        public = cp.parse_vkey(self.vkey)[2]
        files = {
            "pub.der": bytes.fromhex("302a300506032b6570032100") + public,
            "body": BODY,
            "changed": BODY.replace(b"\n7\n", b"\n8\n"),
            "sig": self.signature()[4:],
        }
        for name, data in files.items():
            with open(os.path.join(self.dir, name), "wb") as f:
                f.write(data)

        def openssl(body):
            return subprocess.run(
                [OPENSSL, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                 "-inkey", "pub.der", "-in", body, "-sigfile", "sig"],
                cwd=self.dir, capture_output=True,
            )

        good = openssl("body")
        self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
        self.assertNotEqual(openssl("changed").returncode, 0)


class EndToEnd(Base):
    def test_checkpoint_from_the_rust_code(self):
        with open(os.path.join(ROOT, "src", "lib.rt"), encoding="utf-8") as f:
            source = f.read().replace("\n#![dialect(Rust)]\n", "\n")
        source += """
fn main() {
    let leaves: Vec<Vec<u8>> = (0..13).map(|i| format!("event {}", i).into_bytes()).collect();
    print!("{}", format_checkpoint("example.com/strongroom", 13, &merkle_root(&leaves)).unwrap());
}
"""
        with open(os.path.join(self.dir, "dump.rs"), "w", encoding="utf-8") as f:
            f.write(source)
        subprocess.run(["rustc", "-A", "dead_code", "dump.rs", "-o", "dump"], cwd=self.dir, check=True)
        body = subprocess.run([os.path.join(self.dir, "dump")], capture_output=True, check=True).stdout
        self.assertTrue(body.startswith(b"example.com/strongroom\n13\n"))
        signed = run(["sign", "--key", self.path], body)
        self.assertEqual(signed.returncode, 0, signed.stderr)
        checked = run(["verify", "--pubkey", self.vkey], signed.stdout)
        self.assertEqual((checked.returncode, checked.stdout), (0, body), checked.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
