# File formats

Numbers are big-endian. `u16` and `u32` are unsigned. A reader refuses anything that doesn't fit exactly.

## Kinds of signature

| Kind | Name | Public part | Signature |
|---|---|---|---|
| 1 | | | was P-256, up to 0.2.0: given up, and never used again |
| 2 | | | was ML-DSA-65, up to 0.2.0: likewise |
| 3 | | | P-384, in no release: likewise |
| 4 | `ml-dsa-87` | 2592 bytes | ML-DSA-87 over the content itself, "pure", empty context, 4627 bytes |
| 5 | `slh-dsa-sha2-128s` | 32 bytes: PK.seed, PK.root | SLH-DSA-SHA2-128s over the content itself, "pure", empty context, 7856 bytes |
| 0x7fff | | | reserved for tests, never in a release |

A **part id** is the first 8 bytes of SHA-256 over the kind (`u16`) and the public part. It only says where
to look; two parts with the same id gain nobody anything, since the signature is checked with the
trusted key's own bytes.

## Signature

| Bytes | |
|---|---|
| 4 | `QUS1` |
| `u32` | length of all of it, these 8 bytes included; at most 65,536 |
| | 1 to 16 records |

Each record:

| Bytes | |
|---|---|
| `u16` | kind |
| 8 | part id |
| `u32` | length of the signature, not 0 |
| | the signature |

No two records have the same kind and part id. After the stated length only zero bytes may follow. A file with a
signature or a release is at most 66,560 bytes long, these zeros included; in memory there may be any number.
Records of an unknown kind or key are passed over: this is how a release carries signatures by an old and a
new key, or of an old and a new kind.

## Trusted keys

| Bytes | |
|---|---|
| 4 | `QUK1` |
| `u32` | length of all of it, at most 16,384 |
| | 1 or 2 keys: first the one in use, then the next one |

After the stated length only zero bytes may follow, here too.
Each key is a `u32` length and a body of 1 to 16 records, `u16` kind, `u32` length, public part, with the kinds
going up. A **key id** is SHA-256 over the body.

The `qupdate` program refuses to sign a file that itself begins with `signed-release `, so that nobody
can be brought to sign a release by handing them a file. A program that signs or checks content of its own
should give it a first line that says what it is.

## Answers

In this order:

1. The trusted keys are malformed: *cannot check*. (In a release file that lacks its six lines: *bad*, before
   anything else.)
2. The content is over 65,536 bytes, or the signature is malformed: *bad*.
3. No trusted key has every required kind: *cannot check*.
4. For each trusted key with every required kind: if the signature has a record for none of its required
   parts, it is *unknown* to that key; for some but not all, *cannot check*; if one doesn't fit, *bad*;
   otherwise *good*.
5. *Good* by either key is good; by both, it counts as signed by the next one. Otherwise *bad* counts before *cannot check*, and that before *unknown key*.
6. *Unknown key* becomes *cannot check* if a required kind is in no record at all.

Running out of memory is *cannot check*, never *good*. With OpenSSL it can be *bad*: OpenSSL doesn't report every
allocation of its own that fails, and then it looks like a signature that doesn't fit.

## Release file

`FILE.sig` as made with `--release`: six lines, each ending in one line feed, and right after them a signature
over exactly these lines.

```
signed-release 1
product teapot
version 1.4
platform linux-x64
size 6291555
sha256 <64 lowercase hex digits>
```

Product, version and platform are 1 to 128 bytes without control characters. The size is decimal, not 0,
without leading zeros. The signature is checked first. Then the lines must be, byte for byte, the ones the
reader would write for the product, version and platform it asked for; if not, it is *signed for another
release*.

Without `--release`, `FILE.sig` is the signature alone, over the content of the file.

## Key files

Text between `-----BEGIN QUPDATE SECRET KEY-----` or `PUBLIC KEY` and the matching `END` line, in base64.
A public key file holds trusted keys with one key in them. A secret key file:

| Bytes | |
|---|---|
| 4 | `QUP1` |
| `u32` | length of all of it |
| `u32` | rounds of PBKDF2: 600,000 in new files, at most 10,000,000 |
| 16 | salt |
| 12 | nonce |
| `u32` | length of the public part |
| | the public part, as in the public key file |
| 32, 48 | encrypted, for each kind in the key: the ML-DSA seed; SK.seed, SK.prf and PK.seed of SLH-DSA (a later kind may have another length, always the same for that kind) |
| 16 | tag |

The encryption is AES-256-GCM. Its key is PBKDF2-HMAC-SHA256 of the pass phrase. Everything before the
encrypted bytes is authenticated.
