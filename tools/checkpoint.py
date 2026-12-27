#!/usr/bin/env python3
"""Sign and verify Strongroom checkpoints.

Formats: C2SP signed-note (https://c2sp.org/signed-note) with an Ed25519 key,
around a C2SP tlog-checkpoint body (https://c2sp.org/tlog-checkpoint) of
exactly three lines. Ed25519 comes from the "cryptography" package.

  checkpoint.py keygen --name NAME --out DIR
  checkpoint.py sign --key FILE            < checkpoint > note
  checkpoint.py verify --pubkey VKEY [--origin TEXT]  < note

The private key file holds the key unencrypted.
"""
import argparse
import base64
import binascii
import hashlib
import os
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ED25519 = b"\x01"
DASH = "\u2014 "
MAX_SIGNATURES = 100
MAX_NOTE_BYTES = 1 << 20


class Rejected(Exception):
    pass


def public_of_seed(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def ed25519_sign(seed, message):
    return Ed25519PrivateKey.from_private_bytes(seed).sign(message)


def ed25519_verify(public, signature, message):
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
    except (InvalidSignature, ValueError):
        return False
    return True


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(text):
    """Canonical standard base64 with padding, or Rejected."""
    try:
        data = base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError):
        raise Rejected("bad base64")
    if b64(data) != text:
        raise Rejected("base64 is not canonical")
    return data


def check_name(name):
    if not name or "+" in name or any(c.isspace() or ord(c) < 0x20 for c in name):
        raise Rejected("key name is empty or has a space, plus or control character")


def key_id(name, public):
    return hashlib.sha256(name.encode("utf-8") + b"\n" + ED25519 + public).digest()[:4]


def format_vkey(name, public):
    return "%s+%s+%s" % (name, key_id(name, public).hex(), b64(ED25519 + public))


def parse_vkey(text):
    """(name, key id, public key). The base64 part may itself hold plus signs."""
    parts = text.split("+", 2)
    if len(parts) != 3:
        raise Rejected("verifier key needs name+id+base64")
    name, hex_id, encoded = parts
    check_name(name)
    data = unb64(encoded)
    if len(data) != 33 or data[:1] != ED25519:
        raise Rejected("verifier key is not an Ed25519 key")
    if hex_id != key_id(name, data[1:]).hex():
        raise Rejected("verifier key ID does not match its name and key")
    return name, key_id(name, data[1:]), data[1:]


def check_checkpoint(text):
    """The rules of parse_checkpoint in src/lib.rt."""
    parts = text.split("\n")
    if len(parts) != 4 or parts[3] != "":
        raise Rejected("checkpoint is not exactly three lines")
    origin, size, root = parts[:3]
    if not origin or any(ord(c) < 0x20 for c in origin):
        raise Rejected("bad origin")
    if not re.fullmatch(r"0|[1-9][0-9]{0,19}", size) or int(size) >= 2 ** 64:
        raise Rejected("bad tree size")
    if len(unb64(root)) != 32:
        raise Rejected("root hash is not 32 bytes")


def decode_text(data):
    if len(data) > MAX_NOTE_BYTES:
        raise Rejected("input too large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Rejected("not UTF-8")
    if any(ord(c) < 0x20 and c != "\n" for c in text):
        raise Rejected("control character")
    return text


def sign_note(body, name, seed):
    """body is the checkpoint as bytes. Returns the signed note as bytes."""
    check_name(name)
    check_checkpoint(decode_text(body))
    blob = key_id(name, public_of_seed(seed)) + ed25519_sign(seed, body)
    return body + ("\n%s%s %s\n" % (DASH, name, b64(blob))).encode("utf-8")


def open_note(note, vkey):
    """The note text as bytes, if the key in vkey signed it. Else Rejected.

    Signatures of unknown keys are ignored. A bad signature from the known key
    rejects the whole note.
    """
    name, wanted_id, public = parse_vkey(vkey)
    text = decode_text(note)
    split = text.rfind("\n\n")
    if split < 0:
        raise Rejected("no blank line before the signatures")
    body = text[: split + 1].encode("utf-8")
    block = text[split + 2 :]
    if not block.endswith("\n"):
        raise Rejected("no signature line ending in a newline")
    lines = block[:-1].split("\n")
    if len(lines) > MAX_SIGNATURES:
        raise Rejected("too many signatures")
    verified = False
    for line in lines:
        if not line.startswith(DASH):
            raise Rejected("malformed signature line")
        parts = line[len(DASH) :].split(" ")
        if len(parts) != 2:
            raise Rejected("malformed signature line")
        check_name(parts[0])
        blob = unb64(parts[1])
        if len(blob) < 5:
            raise Rejected("signature too short")
        if parts[0] == name and blob[:4] == wanted_id:
            if not ed25519_verify(public, blob[4:], body):
                raise Rejected("signature does not verify")
            verified = True
    if not verified:
        raise Rejected("no signature from the given key")
    return body


def verify_checkpoint(note, vkey, origin=None):
    """The body, if signed by vkey and well formed.

    The key name need not equal the body's first line. Give origin to require
    that line, which matters when one key signs more than one log.
    """
    body = open_note(note, vkey)
    check_checkpoint(body.decode("utf-8"))
    if origin is not None and body.decode("utf-8").split("\n")[0] != origin:
        raise Rejected("origin is not the expected one")
    return body


def keygen(name, out_dir):
    """Writes a new private key with mode 0600. Returns (path, vkey)."""
    check_name(name)
    seed = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    public = public_of_seed(seed)
    hex_id = key_id(name, public).hex()
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "%s-%s.key" % (re.sub(r"[^A-Za-z0-9._-]", "_", name), hex_id))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write("PRIVATE+KEY+%s+%s+%s\n" % (name, hex_id, b64(ED25519 + seed)))
    return path, format_vkey(name, public)


def read_key(path):
    """(name, seed) from a file that keygen wrote."""
    with open(path, "rb") as f:
        text = decode_text(f.read())
    parts = text.rstrip("\n").split("+", 4)
    if len(parts) != 5 or parts[:2] != ["PRIVATE", "KEY"]:
        raise Rejected("not a private key file")
    name, hex_id, encoded = parts[2:]
    check_name(name)
    data = unb64(encoded)
    if len(data) != 33 or data[:1] != ED25519:
        raise Rejected("not an Ed25519 private key")
    if hex_id != key_id(name, public_of_seed(data[1:])).hex():
        raise Rejected("key ID in the file does not match the key")
    return name, data[1:]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Sign and verify Strongroom checkpoints.")
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("keygen", help="make an Ed25519 key pair")
    make.add_argument("--name", required=True)
    make.add_argument("--out", required=True)
    sign = commands.add_parser("sign", help="sign the checkpoint on stdin")
    sign.add_argument("--key", required=True)
    verify = commands.add_parser("verify", help="verify the signed note on stdin")
    verify.add_argument("--pubkey", required=True)
    verify.add_argument("--origin", help="require this first line in the checkpoint")
    args = parser.parse_args(argv)

    try:
        if args.command == "keygen":
            path, vkey = keygen(args.name, args.out)
            print("private key written to %s" % path, file=sys.stderr)
            print(vkey)
            return 0
        data = sys.stdin.buffer.read(MAX_NOTE_BYTES + 1)
        if args.command == "sign":
            name, seed = read_key(args.key)
            sys.stdout.buffer.write(sign_note(data, name, seed))
        else:
            sys.stdout.buffer.write(verify_checkpoint(data, args.pubkey, args.origin))
    except (Rejected, OSError, UnicodeError) as error:
        print("rejected: %s" % error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
