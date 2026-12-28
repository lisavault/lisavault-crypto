# LisaVault encryption specification

This describes exactly how LisaVault protects a vault. Every value here is implemented in
[`src/`](src) and pinned by the known-answer tests in [`test/vectors.test.ts`](test/vectors.test.ts),
which LisaVault's Android and iPhone apps are also tested against.

All primitives come from the browser's WebCrypto API, except Argon2id
([hash-wasm](https://github.com/Daninet/hash-wasm), WebAssembly).

## 1. From master password to keys

```
masterPassword ──Argon2id──► masterKey (32 bytes)
                                │
                                ├──HKDF "bitsaver-wrap-v1"──► stretchedMasterKey (32 bytes)
                                │
                                └──PBKDF2-SHA256, 1 iteration──► authHash ──► server
```

| Step | Exact definition |
|---|---|
| Salt | UTF-8 of `"bitsaver:" + email.trim().toLowerCase()` |
| `masterKey` | Argon2id, **3 passes, 64 MiB (65,536 KiB), 4 lanes**, 32-byte output |
| `stretchedMasterKey` | HKDF-SHA256(ikm = masterKey, salt = empty, info = `"bitsaver-wrap-v1"`), 32 bytes |
| `authHash` | PBKDF2-SHA256(password = masterKey, salt = UTF-8 of the master password, 1 iteration), 256 bits, base64 |

**The key-derivation settings are a constant**, the same for every account and built into
every LisaVault app (`ACCOUNT_KDF`). The server's sign-in answer states them too, but only as
a cross-check: if it states anything else, the app stops before using the password
(`accountKdf`, `KdfAssertionError`). A dishonest server therefore cannot make the app derive
under weaker settings. As a second line, `deriveMasterKey` refuses settings outside these
bounds: Argon2id 2–10 passes, 16 MiB–1 GiB, 1–16 lanes; PBKDF2 300,000–5,000,000 iterations.

**What the server receives:** `authHash` only. It stores it after hashing it again with
bcrypt. `authHash` is one cheap step from `masterKey`, which costs a full Argon2id run per
guess, so the server holds nothing that is cheaper to attack than the Argon2id step itself.
It never receives the master password, `masterKey` or `stretchedMasterKey`. Removing
`authHash` entirely would need an augmented PAKE (such as OPAQUE); that is not implemented.

## 2. The vault key, wrapped twice

```
vaultKey = 32 random bytes   ← encrypts every item
  protectedSymmetricKey         = EncString(vaultKey, key = stretchedMasterKey)
  protectedSymmetricKeyRecovery = EncString(vaultKey, key = recoveryKey)
```

Items are never encrypted under a password-derived key directly. Changing the master
password, or using the Recovery Kit, re-wraps these 32 bytes; no item is re-encrypted.
The in-memory vault key is a non-extractable WebCrypto key.

## 3. Encrypted values: `EncString`

```
v1.<base64 IV>.<base64 ciphertext‖tag>
```

AES-256-GCM, a fresh random **96-bit IV for every encryption**, 128-bit tag. GCM is
authenticated: a changed byte fails to decrypt rather than producing altered data.
`v1` versions the format; a future scheme would use a new prefix while `v1` stays readable.

## 4. Vault items

Each item (login, card, identity, note) is serialised as JSON and encrypted **as one
EncString**, including its name, username, website addresses, notes and custom fields.
The server therefore cannot see which websites a vault holds. It can see the item's type
(login / card / identity / note), its folder id, the id of a shared collection it belongs to
(if any), a favourite flag, and timestamps.

Folder names are encrypted the same way.

### 4.1 Item format v2 — items bound to where they belong

```
v2.<item id>.<revision>.<base64 IV>.<base64 ciphertext‖tag>
```

Same AES-256-GCM, plus **associated data** that binds the ciphertext to:

| | |
|---|---|
| item id | 128 random bits made by the client when the item is created, base64url (22 characters), kept for the item's life |
| revision | a counter raised by one on every change |
| type | the item type |
| place | `personal`, or the id of the shared folder the item lives in |

The associated data is the UTF-8 encoding of these five lines joined by `\n`:

```
lisavault-item-v2
<item id>
<revision>
<type>
<place>
```

Type and place are taken from the item's row, never from the blob. So a v2 item shown with
a different type, moved between a personal vault and a shared folder, or with its id or
revision edited, **fails to decrypt** — the server can no longer rearrange items it cannot
read. Because the id and revision are authenticated, a client also detects two rows claiming
the same item (a copy) and a revision lower than one it has already accepted (a rollback),
and shows a warning on that item rather than hiding it. Not covered: an item removed or
withheld entirely.

v1 items remain readable. **Status:** reading v2 is built into every client and ships with
their next releases; items are still written as v1 until every app version in use can read
v2, and only then does writing switch over. Implementation:
[`src/item-seal.ts`](src/item-seal.ts).

## 5. Recovery Kit

```
code   = "BS1-" + 4 groups of 8 Crockford base32 characters   (160 random bits)
secret = base32-decode(code body)                             (20 bytes)
recoveryKey      = HKDF-SHA256(secret, info "bitsaver-recovery-key-v1")   stays on the device
recoveryVerifier = HKDF-SHA256(secret, info "bitsaver-recovery-auth-v1")  sent to the server, bcrypt-ed
```

The two outputs are independent, so the verifier the server holds reveals nothing about the
recovery key. Crockford base32 has no I, L, O or U; when reading a code back, `O` is read
as `0` and `I`/`L` as `1`, so a code copied from paper still works.

## 6. Sharing keys

Every account has an **RSA-OAEP-2048 / SHA-256** key pair, created at sign-up. The public
key (SPKI, base64) is stored as-is; the private key (PKCS#8) is stored as an EncString under
the vault key. Family sharing and emergency access wrap a 32-byte key to a recipient's public
key (`rsa-wrap.ts`). Items in a shared collection are encrypted under that collection's own
random 32-byte key, not anyone's vault key.

### 6.1 Post-quantum wrapping (`pq-wrap.ts`, added 2026-12-29)

RSA falls to a large quantum computer, and a wrapped key copied today could be opened then
("harvest now, decrypt later"). So accounts also get a **post-quantum key pair**:
**X-Wing** (draft-connolly-cfrg-xwing-kem: ML-KEM-768 from FIPS 203 combined with X25519),
implemented by `@noble/post-quantum` (`ml_kem768_x25519`). An attacker must break both
halves, so it is never weaker than X25519 alone.

- Private key: a 32-byte X-Wing seed, stored as an EncString under the vault key.
  Public key: 1216 bytes, base64.
- Wrapping a 32-byte key to a recipient:

  ```
  (ct, ss) = X-Wing.Encapsulate(recipient public key)            ct = 1120 bytes
  kek      = HKDF-SHA256(ikm = ss, salt = empty, info = "lisavault-pq-wrap-v1\n" + purpose)
  wrapped  = "pq1." + base64(ct) + "." + base64(iv) + "." + base64(AES-256-GCM(kek, key))
  ```

  `purpose` is `collection` (a shared-folder key) or `emergency` (a vault key for emergency
  access), so a wrap made for one cannot be presented as the other. Every wrap uses a fresh
  encapsulation.
- Unwrapping tells the two schemes apart by the `pq1.` prefix and accepts both.
- Wrapping uses `pq1` only when the recipient has a post-quantum key **and** the client's
  `WRITE_PQ_WRAP` switch is on; otherwise RSA. The switch stays off until every client that
  opens shared items can read `pq1`.
- Test vector: `vectors/crypto-vectors.json` → `pqWrap` (seed, public key, key, one wrap per
  purpose).

**What this does not change:** the vault itself. Items, the vault key's own wraps and the
Recovery Kit are AES-256-GCM under keys from Argon2id and HKDF; no public-key step is involved
there, and a quantum computer does not break them. ⚠️ `@noble/post-quantum` is self-audited by
its author, not independently audited.

## 7. Send (encrypted text by link)

```
link       = https://lisavault.com/send/<id>#<linkSecret, 32 random bytes, base64url>
pw         = PBKDF2-SHA256(password, salt = linkSecret, 200,000 iterations)   (only if a password is set)
key        = HKDF-SHA256(linkSecret ‖ pw, info "lisavault-send-key-v1")
passwordHash = HKDF-SHA256(pw, info "lisavault-send-auth-v1")                 sent; server bcrypts it
data       = EncString(text, key)
```

The link secret is in the URL fragment, which browsers do not send to servers. The password,
when set, is part of the key, so a copy of the server's data plus the link still needs it.

## 8. Encrypted export file

```json
{ "source": "LisaVault", "encrypted": true, "format": "v1",
  "kdf": { "type": "argon2id", "iterations": …, "memory": …, "parallelism": …, "salt": "<16 random bytes, base64>" },
  "data": "<EncString of { folders, items }>" }
```

`key = HKDF-SHA256(KDF(exportPassword, email = "export:" + salt), info "bitsaver-export-v1")`.
The KDF salt is therefore UTF-8 of `"bitsaver:export:" + salt` lower-cased, because the
email rule in §1 is reused. The file's own `kdf` settings are used to open it (never the
account constant), so a file stays readable whatever the account settings become.

## 9. Authenticator codes (TOTP)

RFC 6238, decoded from RFC 4648 base32 secrets or `otpauth://` links. Defaults: SHA-1,
6 digits, 30 seconds; SHA-256 / SHA-512 and other lengths are honoured when the link names
them. Authenticator secrets are stored inside the encrypted item.

## Why some names say "bitsaver"

`bitsaver:` (the salt prefix) and the `bitsaver-*-v1` HKDF labels are **protocol constants**
from before the product was named LisaVault. They are part of every key ever derived;
changing them would make every existing vault, Recovery Kit and export file unreadable, so
they stay.
