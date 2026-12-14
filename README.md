# LisaVault crypto

**The code that encrypts every LisaVault vault, published so anyone can check it.**

[LisaVault](https://lisavault.com) is a zero-knowledge password manager: your vault is
encrypted on your device under a key derived from your master password, and LisaVault's
servers store data they cannot read. This repository is the part of the web vault and
browser extension that makes that true: key derivation, item encryption, key wrapping, the
Recovery Kit, Send, and authenticator codes.

- **How it works, exactly:** [SPEC.md](SPEC.md)
- **The code:** [`src/`](src) (TypeScript, WebCrypto, Argon2id via `hash-wasm`)
- **Known-answer tests:** [`vectors/crypto-vectors.json`](vectors/crypto-vectors.json), checked by
  [`test/vectors.test.ts`](test/vectors.test.ts) here and by LisaVault's Android and iPhone apps

## This is the code the site runs

Everything in [`src/`](src) is copied from the LisaVault web app's source, file for file, and
LisaVault's own test suite fails if the two ever differ. What you read here is the encryption
code that runs on lisavault.com and in the browser extension.

Behaviour is checked from the outside too: [LisaVault Proof](https://github.com/lisavault/lisavault-proof)
signs in to the live site every day in a real browser and records every request it sends,
confirming that nothing readable leaves the device.

## Run the tests

```bash
npm install
npm test          # 83 tests, including every known-answer vector
npm run typecheck
```

The tests run in plain Node (20 or later); nothing needs a browser.

## What is not here

- **The rest of the web app** (screens, sync, settings). It only ever handles values this
  code has already encrypted or decrypted. Publishing it is planned.
- **The server.** In a zero-knowledge design it holds only ciphertext and an `authHash`
  (see [SPEC.md](SPEC.md) §1), so its code does not decide whether your vault is readable.
- **The Android and iPhone apps' own implementations** (Kotlin, Swift). They are tested
  against the same vectors, which is what guarantees all three agree.

## Status

LisaVault **has not yet had an independent security audit**. The building blocks are
standard (Argon2id, AES-256-GCM, HKDF-SHA256, RSA-OAEP, WebCrypto), but how they are put
together has not been reviewed by anyone outside the team. Publishing this code is the first
step towards that review. Reports and questions are welcome; see [SECURITY.md](SECURITY.md).

## Licence

MIT. See [LICENSE](LICENSE).
