# Signing a checkpoint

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
