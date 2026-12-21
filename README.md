# Omada Backup Decryptor

Decrypt TP-Link Omada Controller `.cfg` backup files into readable JSON — and
re-encrypt them back into a valid `.cfg` — no controller required.

## Why this exists

I needed to look up a few settings from an old Omada backup, but the `.cfg`
file is encrypted, and the only official way to read it is to restore it.
Restoring would have rolled my live controller back to that older state, which
I didn't want. I just wanted to read the configuration out of the file.

So I reverse-engineered the backup format from the controller's own Java
classes and built this decryptor. It turns a `.cfg` backup into the plain JSON
the controller stores internally, so you can inspect any backup — current or
years old — without touching your running controller.

## Features

- Decrypts Omada `.cfg` backups to formatted JSON.
- Also decrypts the individual `v2#`-encrypted fields inside the JSON.
- **Re-encrypts** edited JSON back into a valid `.cfg` (`omada_encrypt.py`).
- **Lossless round-trip** — decrypt records which fields it decrypted, so
  encrypt restores them automatically with no flags or guesswork.
- **No dependencies** — pure Python 3 standard library (RC4, TEA, AES-128-CBC
  and PBKDF2 are all included or come from the stdlib).
- Works offline; the keys are embedded in the file format itself, not tied to
  your controller.

## Usage

### Getting the backup file

Download a backup from the controller's web page under Backup & Restore. To do
it from a script instead, see
[issue #5](https://github.com/jgrimard/Omada_Backup_Decryptor/issues/5): a
standalone downloader (Python 3.8+, standard library only, MIT licensed by its
author) that uses the controller's private web API. It needs an administrator
account, is not part of this project, and may stop working after any
controller update.

### Decrypt

```sh
python omada_decrypt.py backup.cfg
# -> writes backup.json (pretty-printed, with inner "v2#" fields decrypted)

python omada_decrypt.py backup.cfg out.json          # explicit output path
python omada_decrypt.py backup.cfg --keep-encrypted  # leave "v2#" fields as-is (-> backup.json)
python omada_decrypt.py backup.cfg out.json --keep-encrypted  # same, explicit output path
python omada_decrypt.py backup.cfg --raw stream.gz   # stop after RC4 (raw gzip)
python omada_decrypt.py backup.cfg --summary         # short report, no file
python omada_decrypt.py --help                       # usage (also -h)
```

`--summary` decrypts in memory and prints four `mainInfo` fields (`softVer`,
`controllerType`, `backupLevel`, `backupItem`). It counts top-level keys and
string values beginning with `v2#`. If `sites` is a list, it also reports its
length. It writes no file, so it is a quick way to check that a backup you just
took decrypts and reports the version you expect. Give it as the only argument
after the file.

### Encrypt (edit and rebuild a `.cfg`)

```sh
python omada_encrypt.py backup.json
# -> writes backup.cfg (re-encrypts "v2#" fields, then GZIP + RC4)

python omada_encrypt.py backup.json out.cfg          # explicit output path
python omada_encrypt.py --selftest backup.cfg        # round-trip validation
```

The default decrypt appends a small `__omada_encrypted_fields__` marker to the
JSON listing the paths of every field it decrypted (an empty list if there were
none). `omada_encrypt.py` reads that marker, re-encrypts exactly those fields,
strips the marker again and writes compact JSON as the controller does — so
the normal workflow needs no flags:

```sh
python omada_decrypt.py backup.cfg backup.json   # decrypt
#   ...edit backup.json...
python omada_encrypt.py backup.json new.cfg      # re-encrypt, fields restored
```

If you decrypted with `--keep-encrypted`, there's no marker and the `v2#` values
are already present, so encrypt simply passes them through.

`omada_encrypt.py` refuses input that is not valid JSON or not a JSON object,
and writes no file. A backup is always a JSON object, and a controller given a
file it cannot parse may clear its settings first: see
[Restoring a rebuilt backup](#restoring-a-rebuilt-backup).

**Byte-identical round-trip.** Re-encrypting an *unmodified* decrypt reproduces
the original `.cfg` exactly — same length, same SHA-256 (verified on multiple
v6.2.10.17 backups). See [Byte-identical output](#byte-identical-output) for why
this works. Before restoring a rebuilt `.cfg`, read
[Restoring a rebuilt backup](#restoring-a-rebuilt-backup), and use at your own
risk.

Requires Python 3.6+.

## Restoring a rebuilt backup

Restoring has been tested on one controller only: Omada Network Application
6.3.0.112 (the software controller), offline, with a made-up site and no
adopted devices, using the controller's own Restore. It restored an unchanged
backup rebuilt as pretty-printed JSON, and edited backups written as compact
JSON (the form the controller writes) in which one DHCP reservation was
changed, one was added and one was removed. Each edit showed up on the
controller as written, and the other settings that were read back had not
changed. Other versions, hardware controllers and Migration Import were not
tested.

What else that controller did, going by its replies and its log:

- It stopped a restore when the backup carried a different controller ID,
  before clearing its settings.
- A file with a damaged length field in the gzip trailer restored normally.
- It accepted a second reservation for a MAC address that already had one, at
  an address in no network. The reservation showed up as written and was
  marked abnormal.

**Keep the original backup.** In the test, a damaged file whose JSON did not
parse (one byte flipped, tried once) was refused only after the controller had
cleared its settings, and its rollback did not bring back the site's networks
and DHCP reservations. Restoring the original backup did. So start from a
fresh backup, keep the original apart, and give the rebuilt `.cfg` a different
name (`python omada_encrypt.py backup.json` writes `backup.cfg`). A spare
controller is a safer place to try an edited file, but on 6.3.0.112 its
Restore refused a backup made on another controller and pointed to Migration
Import, which was not tested with an edited file.

## What you get

The output JSON mirrors the controller's internal "SDN backup" structure, e.g.:

```
mainInfo, systemSetting, sites, deviceBriefInfo, role, tenant,
radiusServerSetting, firmwareUpgradeConfig, globalNotification, ...
```

— site settings, WLAN/SSID config, wired networks, device lists, profiles,
schedules, and so on.

## Verified versions

The key is unchanged across every controller checked so far — including a full
major version below the one this was reverse-engineered from, and on hardware
controllers as well as software ones.

| Controller | Type | Verified by |
|---|---|---|
| 5.15.24.21 | OC200 v1 (hardware) | independent, 2026-08-07 |
| 6.1.0.19 | OC200 v1 (hardware) | independent, 2026-08-07 |
| 6.3.0.112 | OC200 v1 (hardware) | independent, 2026-12-10 |
| 6.2.10.17 | software | this repo |

The 5.15.24.21 and 6.1.0.19 hardware checks decrypted to gzip with a valid
CRC32/ISIZE trailer and parsed as JSON (242,357 bytes of `.cfg` to 1,329,200
bytes of JSON, and 496,475 bytes of `.cfg` to 2,657,176 bytes of JSON).
The 6.3.0.112 check used `omada_decrypt.py` from this repo unmodified: 364,441
bytes of `.cfg` to 1,947,486 bytes of JSON, with all 12 inner `v2#` values
decrypted.

### Checking a candidate key without a controller

Every backup begins with the same ten ciphertext bytes, `a5 5e 94 e7 5e e5 c8
e7 b5 36`, because Java's gzip header is constant and the keystream is static.
XOR-ing the two yields keystream `ba d5 9c e7 5e e5 c8 e7 b5 c9`, so any
candidate key can be checked in microseconds without decrypting anything.

That last byte also confirms this README's note about gzip framing: Java really
does write the OS byte as `0xFF`. Measured directly on OpenJDK 21, which emits
`1f 8b 08 00 00 00 00 00 00 ff`.

## How it works

Reverse-engineered from Omada Controller **v6.2.10.17** (classes
`com.tplink.smb.omada.common.util.b.{j,m,a,i}`, decompiled from
`backup-core-*.jar` / `omada-common-*.jar`). Tested against a v6.2.10.17
controller backup, and independently against 5.15.24.21, 6.1.0.19 and
6.3.0.112 — see
[Verified versions](#verified-versions).

### Outer layer — the whole file

```
.cfg file  =  RC4( GZIP( JSON ) )
```

1. **RC4** (BouncyCastle `RC4Engine`) over the entire file.
2. **GZIP** decompression.
3. UTF-8 **JSON**.

The RC4 key is **not** a user password — it is hard-coded in the controller. It
is a 256-byte array (`c` in `j.class`) whose **first 8-byte block is
TEA-decrypted** (Tiny Encryption Algorithm, 64 rounds, key `a` from `m.class`);
the remaining 248 bytes are used unchanged. The script reproduces this exactly,
so it works without the controller. Because the key is static and embedded in
the software, every controller using it shares the same key — see
[Verified versions](#verified-versions).

Encryption (`omada_encrypt.py`) is the exact inverse: GZIP the JSON, then RC4
with the same key (RC4 is symmetric). The inner `v2#` fields are re-encrypted
with the forward AES-128/CBC path; because the IV is *derived* (not random),
re-encrypting a value reproduces its original ciphertext byte-for-byte.

### Byte-identical output

Re-encrypting an unmodified decrypt reproduces the original `.cfg` **exactly**.
Three details make this work:

1. **JSON serialization.** The controller emits compact JSON (no spaces after
   `:` or `,`), raw UTF-8 (non-ASCII *not* `\u`-escaped), and preserves object
   key order. Python's
   `json.dumps(doc, ensure_ascii=False, separators=(",", ":"))` matches it
   byte-for-byte.
2. **DEFLATE.** Java's `Deflater` is a JNI wrapper around the same zlib that
   Python's `zlib` uses, so at the default level **6** the compressed stream is
   identical bit-for-bit.
3. **GZIP framing.** Java's `GZIPOutputStream` writes `MTIME = 0` and the OS
   byte as `0xFF` ("unknown"). Python's `gzip` module writes a different OS
   byte, so `omada_encrypt.py` frames the gzip header/trailer by hand to match.

The inner `v2#` fields reproduce exactly because their AES IV is derived, not
random (see above). Net result: `encrypt(decrypt(x)) == x` at the byte level.

> The only assumption is that the controller compressed at zlib's default
> level 6 — which is what `GZIPOutputStream` uses unless told otherwise, and
> what every tested backup matches.

### Inner layer — individual `v2#` fields

A handful of values inside the JSON (hardware/OEM identifiers and similar) are
*additionally* encrypted and carry a `v2#` prefix. These are decrypted in a
second pass (skippable with `--keep-encrypted`):

```
plaintext = AES-128/CBC/PKCS5( base64decode( value[3:] ) )
```

The key and IV come from `systemSetting.pbkdf2KeySaltIv` — a 96-hex-char string
**stored inside the same backup** (the controller's `AES_KEY_IN_FILE`), split
into three 32-char parts:

| chars   | meaning                                          |
|---------|--------------------------------------------------|
| `0:32`  | key seed (used as a string, **not** hex-decoded) |
| `32:64` | salt (hex → 16 bytes)                            |
| `64:96` | IV  (hex → 16 bytes)                             |

```
key = PBKDF2-HMAC-SHA256("v0hGiXNmbzJdhMvx8BRMrg==" + seed, salt,
                         iterations = 1000, keyLen = 128 bits)
```

`"v0hGiXNmbzJdhMvx8BRMrg=="` is a hard-coded prefix in class `i`.

> These `v2#` fields are really *database* at-rest encryption that happens to
> ride along into the export — not a backup-specific protection. Since the key
> lives in the same file, decrypting them adds no real secrecy; it's mainly
> tamper/obfuscation hardening of internal identifiers.

> Legacy backups (pre-`v2#`) encrypted fields with a static, TEA-derived key in
> `AES/ECB` mode, but those values carry **no prefix**, so they can't be
> distinguished from ordinary strings and aren't auto-decrypted.

## A note on secrets

The decrypted JSON can contain **plaintext** secrets — Wi-Fi PSKs, device admin
passwords, RADIUS secrets — because the controller needs them in clear to push
to devices. Treat the output as sensitive and don't commit real backups or
their decrypted JSON to a repository. `omada_encrypt.py --selftest` also
writes the decrypted JSON to a temporary directory while it runs.

The controller *login* password is **not** recoverable: it's stored as a
one-way Apache Shiro salted hash (`$shiro1$SHA-256$...`), not encrypted, so no
tool can turn it back into the original password.

## Disclaimer

This is an independent, unofficial project, not affiliated with or endorsed by
TP-Link. "Omada" and "TP-Link" are trademarks of their respective owners.
Provided for interoperability and personal data-recovery purposes — use it only
on backups you own or are authorized to access. No warranty of any kind.

## License

MIT
