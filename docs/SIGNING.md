# Keys and signing

## Keys

`qupdate newkey NAME` makes `NAME.key`, encrypted with a pass phrase of at least 20 bytes, 6 of them
different, and `NAME.pub`. (A letter of plain English is one byte; others are two or more.) If somebody copies the file, that phrase is all that stands between them and your releases: let a
program make it up (`openssl rand -base64 24`).
On Windows the file is open to whoever may read the folder; keep it in one of your own. A key has one part for each kind of signature; you handle it as one thing.

Make two before your first release: the key in use and the next one. Keep both key files and their pass
phrases apart from each other, more than one copy of each, and the next key somewhere you don't work with
every day. `qupdate checkkey NAME.key NAME.pub` tells whether a copy is whole.

When `newkey` says it is done, both files are on the disk, as far as the system can tell. A power cut before that may
leave a part of them: `checkkey` before you use a key, and before you delete another copy.

If you lose both keys, programs in the field can't be updated any more. If somebody else has one, they can
sign anything until your programs stop trusting it.

One key is enough to begin with (`qupdate keys OUT ONE.pub`); you can add the next one later, in
a release signed by the first. Until then there is no second way in if the first is lost.

## Signing

By hand:

```sh
qupdate sign --key teapot-1.key --release teapot 1.4 linux-x64 teapot-1.4-linux-x64.tar.gz
qupdate verify --pub teapot-1.pub --release teapot 1.4 linux-x64 teapot-1.4-linux-x64.tar.gz
```

Without a terminal, the pass phrase comes from a file (`--pass-file`), a variable (`--pass-env NAME`) or the
variable `QU_PASSPHRASE`; never from the command line, which other users of the machine can see. Give
`--pass-file` or `--pass-env` right after the `--key` it is for. A line end after it doesn't count. (A program that calls
`qu_key_new` itself gets no such help: there every byte counts, and a key made with a line end in its pass
phrase opens only that way.)

One case to know: development versions of `qupdate` up to 28 December 2026 took a line end in a variable as part
of the pass phrase. A key made that way now says "wrong pass phrase". Make a new key, or open the old one with
`qu_key_open`, which takes the pass phrase as it is.

The file's name isn't part of what is signed. So `--release` takes one file, and you should never sign two
different files as the same product, version and platform: whoever serves them could swap them.

`verify` wants every kind of signature the key has. A program wants the kinds it was built to require, both unless
you chose otherwise: a key with one kind only is good for `verify` and refused by such a program. `verify` prints a note
then. The exit code is 0 only if all files are good.

## In a release job

Three ways, from the safest on:

1. **The key stays at home.** The job builds a draft release; you download it, sign it and upload the
   `.sig` files. Nobody who breaks into the job can sign.
2. **The key is in a key service**, which signs for the job but never gives the key away. See below.
3. **The key file and its pass phrase are secrets of the job.** Whoever controls the job can take them.
   Use the key in use only; the next one never goes there.

For 3, build and sign in separate jobs, so that nothing the build runs can see the key. On GitHub, put the
two secrets in an environment, `release`, that needs somebody's approval and allows release tags only:

```yaml
name: release
on:
  push:
    tags: ["v*"]
permissions:
  contents: read

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - run: make dist # writes dist/teapot-linux-x64.tar.gz
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: unsigned
          path: dist/

  sign:
    needs: build
    if: startsWith(github.ref, 'refs/tags/v')
    runs-on: ubuntu-latest
    environment: release
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      # Pinned by hash, as everything that runs beside the key
      - name: Build qupdate
        run: |
          curl -fsSL -o qu.tar.gz "$QU_URL"
          echo "$QU_SHA256  qu.tar.gz" | sha256sum -c
          mkdir qu && tar -xzf qu.tar.gz -C qu --strip-components=1
          cmake -S qu -B qu/build -DQU_BUILD_TESTS=OFF && cmake --build qu/build -j4
        env:
          QU_URL: https://github.com/SkillDoAI/qupdate/releases/download/v.../qupdate-....tar.gz
          QU_SHA256: "..." # both are on https://github.com/SkillDoAI/qupdate/releases/latest
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: unsigned
          path: dist
      - name: Sign
        env:
          KEY_FILE: ${{ secrets.SIGNING_KEY }}
          QU_PASSPHRASE: ${{ secrets.SIGNING_PASSPHRASE }}
        run: |
          umask 077
          key="$RUNNER_TEMP/signing.key"
          trap 'rm -f "$key"' EXIT
          printf '%s\n' "$KEY_FILE" > "$key"
          qu/build/qupdate sign --key "$key" \
            --release teapot "${GITHUB_REF_NAME#v}" linux-x64 dist/teapot-linux-x64.tar.gz
      # With the public key from the repository: a wrong key or a wrong version stops here
      - name: Verify
        run: |
          qu/build/qupdate verify --pub keys/teapot-1.pub \
            --release teapot "${GITHUB_REF_NAME#v}" linux-x64 dist/teapot-linux-x64.tar.gz
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: signed
          path: | # these two only, whatever else the build left there
            dist/teapot-linux-x64.tar.gz
            dist/teapot-linux-x64.tar.gz.sig

  # A third job, the only one with "contents: write", takes "signed" and publishes it.
```

This is an example to start from. It has not been run.

## With a key service

The secret parts are made in the service and stay there. This is Google Cloud KMS, with a key of the algorithm
`pq-sign-ml-dsa-87` and one of `pq-sign-slh-dsa-sha2-128s`. Take each public key out once. `makepub` wants them as PEM or
DER (SubjectPublicKeyInfo); the service gives the bare key, and the lines with `printf` put the fixed start before it:

```sh
kms() { gcloud kms "$@" --location global --keyring teapot; }
kms keys versions get-public-key 1 --key mldsa  --public-key-format nist-pqc --output-file mldsa.raw
kms keys versions get-public-key 1 --key slhdsa --public-key-format nist-pqc --output-file slhdsa.raw
{ printf '\060\202\012\062\060\013\006\011\140\206\110\001\145\003\004\003\023\003\202\012\041\000'; cat mldsa.raw; } > mldsa.der
{ printf '\060\060\060\013\006\011\140\206\110\001\145\003\004\003\024\003\041\000'; cat slhdsa.raw; } > slhdsa.der
qupdate makepub teapot-1.pub ml-dsa-87=mldsa.der slh-dsa-sha2-128s=slhdsa.der
```

`teapot-1.pub` is then a public key file like any other. For each release, write out what has to be signed,
let the service sign it, and put the signatures into the `.sig`:

```sh
f=teapot-1.4-linux-x64.tar.gz
qupdate tosign --pub teapot-1.pub --release teapot 1.4 linux-x64 $f
kms asymmetric-sign --key mldsa  --version 1 --input-file $f.ml-dsa-87.message         --signature-file mldsa.sig
kms asymmetric-sign --key slhdsa --version 1 --input-file $f.slh-dsa-sha2-128s.message --signature-file slhdsa.sig
qupdate attach --pub teapot-1.pub --release teapot 1.4 linux-x64 $f ml-dsa-87=mldsa.sig slh-dsa-sha2-128s=slhdsa.sig
```

`attach` checks each signature first and writes nothing if one doesn't fit.

`attach` wants a signature's raw bytes, and `gcloud` writes those, though its manual says base64. If a service gives you
base64 text, decode it first: `openssl base64 -d -A -in mldsa.b64 -out mldsa.sig`.

`tosign` locks FILE, so that two runs on it wait for each other, and does nothing where that can't be had (some network
disks). If it fails or is stopped, some of its files may be missing, but those of this key's kinds that are there are of one
run. Go on only if its exit code is 0.

`tosign` writes the content as `.message` for each kind, and for ML-DSA a `.digest` too; sign one or the other:

| | `.digest` | `.message` |
|---|---|---|
| `ml-dsa-87` | the "external mu" of FIPS 204, 64 bytes | the content |
| `slh-dsa-sha2-128s` | none: the standard has no such form | the content |

Both give a signature that is checked the same way. AWS KMS has `ML_DSA_87` keys (signing algorithm `ML_DSA_SHAKE_256`,
with the digest as `EXTERNAL_MU`) but no SLH-DSA: there the other part has to come from somewhere else, or your
programs require `ml-dsa-87` alone. The example is written from Google's documentation and has not been run against
the service; the same steps are tested with OpenSSL in its place.

## Replacing a key

Say A is in use and B is next.

1. Make C. The new release trusts B (now in use) and C (next).
2. Sign that release with B. Programs that trust A and B take it, and from then on trust B and C.
3. Sign everything after it with B. Don't replace a key again until your programs have that release:
   those still on A and B know nothing of C.

If some programs may skip releases for years, sign with both keys for as long as you still have A:
`sign --key B.key --key A.key`. Programs that trust A take it, and so do those that trust B. After more
replacements, a program that has only ever trusted B and C needs a signature by one of these two: a release
signed by D and A alone is unknown to it. Keep signing with every key that some program still depends on.

If a key leaks, act at once. Whoever has it can sign a release for every program that trusts it, with
trusted keys of their own in it, until that program has taken a release that no longer trusts it:

- **A leaks:** replace it as above, today.
- **B leaks:** make another key, B2. The new release trusts A and B2, and is signed with A. (Not if your program reads
  its trusted keys from a signed file: see the end of the next section.)

### Trusted keys from a signed file

Your program can also read its trusted keys from a file instead of having them built in. Then whoever gets such a
list signed owns your program, so `sign` takes one only with `--trusted-keys`, and shows who is in it. Never
sign one that somebody hands you under another name. In the program, in this order:

```c
/* now, now_n: the list in force. list, list_n: the new one, and its signature sig, sig_n */
unsigned char have[2][QU_KEY_ID_BYTES], want[2][QU_KEY_ID_BYTES];
int which;
if (qu_check(list, list_n, sig, sig_n, now, now_n, &which) != QU_GOOD
    || qu_keys_ids(now, now_n, have) < 0 || qu_keys_ids(list, list_n, want) < 0
    || !qu_rotation_ok(have, which, want))
    return refuse();
if (!memcmp(have, want, sizeof have))
    return keep_what_you_have();
/* write the new list to a new file, then rename it over the old one */
```

Only the next key may bring in a new one, so a thief with A alone can't change the list. The price is that A can't
replace B either. If B leaks, move past it at once: sign a list of B and C with B, then a list of C and D
with C. Whoever has B can do the same, so it is a race; keep B where it can't leak.

## Moving to a new kind of signature

Some day a new version of this library will know and require a kind that today's doesn't. Programs with
today's library must still be able to take the release that brings it:

Say programs trust A and B, both of the old kinds.

1. Make C with the new version of `qupdate`, with parts of the old and the new kinds
   (`newkey C --only ml-dsa-87+slh-dsa-sha2-128s+...`).
2. The release that brings the new library trusts B and C, and is signed with B: the old programs take it.
3. **Sign every release after it with both B and C**, not with B alone as in "Replacing a key": the new library wants
   the new kind, which only C has, and answers *cannot check* to B alone. The old one takes B and passes over the rest.
4. Leave B out when no program with the old library is left.

The new library never takes the old kind alone, so an attacker who can break the old kind gains nothing there.

**From 0.1 or 0.2 to 0.3**, where ML-DSA-87 and SLH-DSA took the place of P-256 and ML-DSA-65, no key can have both. Make new keys with 0.3,
and let the first release with the new library trust only those. Sign it, and every one after it, twice: with the
old key and the old `qupdate`, then with the new ones and `sign --add`. This works with `--release` only: otherwise
`qupdate` checks the signature that is there before it adds one, and it doesn't know the old kinds. For such a file give
each version a `.sig` of its own, or add the new signatures with a program of yours: `qu_key_sign` leaves what is in the
`.sig` as it is, without checking it. Make sure yourself that both are for the same content.
A program that reads its trusted keys from a signed file can't take the new list that way: no list is good for both
libraries. The new list has to come with the new program, and take the old one's place.

To add a signature to a release that has one, use `sign --add`. The first one isn't touched. The program
of either version can do it. Without `--release` it also needs `--pub` with the first signer's public key, to
see that the file hasn't changed in between, and that signature must be of a kind it knows.

If a program meets a release without a kind it requires, the answer is *cannot check*, not *bad*: it is
too old or too new for that release, and nobody need have tampered with anything. It must not install it.
