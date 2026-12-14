/**
 * Known-answer tests against vectors/crypto-vectors.json.
 *
 * The same file is checked by LisaVault's Android (Kotlin) and iPhone (Swift) apps, so it
 * is the contract between three independent implementations: a vault, Recovery Kit, Send
 * link or export file made on one must open on the others. If you write your own client,
 * reproducing every value here is how you know it is compatible.
 *
 * Encryption uses a fresh random IV every time, so ciphertext cannot be a fixed expected
 * output. Instead the file carries real ciphertexts that must DECRYPT to the stated
 * plaintext — which pins the format, cipher, IV handling and tag placement just as tightly.
 */
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

import {
  base32ToBytes,
  bytesToBase32,
  bytesToBase64,
  bytesToHex,
  decryptJson,
  decryptText,
  deriveAuthHash,
  deriveMasterKey,
  deriveRecoveryMaterial,
  deriveSendKeys,
  deriveStretchedMasterKey,
  fromBase64Url,
  hkdf,
  importAesKey,
  openSend,
  saltForEmail,
  type KdfParams,
} from '../src/index'

const v = JSON.parse(readFileSync(new URL('../vectors/crypto-vectors.json', import.meta.url), 'utf8'))
const hex = (h: string) => Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16)))

/** Every string value anywhere in a decrypted structure. */
const strings = (x: unknown): string[] =>
  typeof x === 'string' ? [x] : x && typeof x === 'object' ? Object.values(x).flatMap(strings) : []

describe('salt', () => {
  it('is "bitsaver:" + the email, trimmed and lower-cased', () => {
    expect(new TextDecoder().decode(saltForEmail(v.input.email))).toBe(v.saltUtf8)
    expect(bytesToHex(saltForEmail(v.input.email))).toBe(v.saltHex)
  })
})

describe('key derivation', () => {
  for (const name of ['argon2idFast', 'argon2idReal', 'pbkdf2'] as const) {
    it(`${name}: master key, authHash and stretched key`, async () => {
      const c = v.kdf[name]
      const masterKey = await deriveMasterKey(v.input.masterPassword, v.input.email, c.kdf as KdfParams)
      expect(bytesToHex(masterKey)).toBe(c.masterKeyHex)
      expect(await deriveAuthHash(masterKey, v.input.masterPassword)).toBe(c.authHashBase64)
      expect(bytesToHex(await deriveStretchedMasterKey(masterKey))).toBe(c.stretchedMasterKeyHex)
    })
  }

  it('HKDF-SHA256 for each protocol label', async () => {
    for (const c of v.hkdf.cases) {
      expect(bytesToHex(await hkdf(hex(v.hkdf.ikmHex), c.info, 32)), c.info).toBe(c.outputHex)
    }
  })
})

describe('item encryption (AES-256-GCM)', () => {
  it('decrypts every vector to its stated plaintext', async () => {
    const key = await importAesKey(hex(v.aesGcm.keyHex))
    expect(bytesToBase64(hex(v.aesGcm.keyHex))).toBe(v.aesGcm.keyBase64)
    for (const c of v.aesGcm.decryptCases) {
      if ('plaintext' in c) expect(await decryptText(c.encString, key)).toBe(c.plaintext)
      else expect(await decryptJson(c.encString, key)).toEqual(c.plaintextJson)
    }
  })

  it('rejects a ciphertext with one bit changed', async () => {
    const key = await importAesKey(hex(v.aesGcm.keyHex))
    const [prefix, iv, ct] = v.aesGcm.decryptCases[0].encString.split('.')
    const bytes = Uint8Array.from(atob(ct), (ch) => ch.charCodeAt(0))
    bytes[0] ^= 1
    const tampered = [prefix, iv, btoa(String.fromCharCode(...bytes))].join('.')
    await expect(decryptText(tampered, key)).rejects.toThrow()
  })
})

describe('Recovery Kit', () => {
  it('derives the verifier, and a key that opens the vector', async () => {
    const m = await deriveRecoveryMaterial(v.recoveryKit.code)
    expect(m.recoveryVerifier).toBe(v.recoveryKit.verifierBase64)
    expect(await decryptText(v.recoveryKit.encStringUnderRecoveryKey, m.recoveryKey)).toBe(v.recoveryKit.plaintext)
  })
})

describe('Crockford base32 (the Recovery Kit alphabet)', () => {
  it('round-trips and maps look-alike characters', () => {
    const [plain, ...lookalikes] = v.crockfordBase32.cases
    expect(bytesToBase32(hex(plain.bytesHex))).toBe(plain.encoded)
    for (const c of lookalikes) expect(bytesToHex(base32ToBytes(c.input))).toBe(bytesToHex(base32ToBytes(c.equivalentTo)))
  })
})

describe('Send (encrypted text by link)', () => {
  it('opens with the link secret alone, and with the link secret plus password', async () => {
    const secret = fromBase64Url(v.send.secretB64u)
    expect(await openSend(v.send.dataNoPassword, secret)).toBe(v.send.text)
    expect(await openSend(v.send.dataWithPassword, secret, v.send.password)).toBe(v.send.text)
    expect((await deriveSendKeys(secret, v.send.password)).passwordHash).toBe(v.send.passwordHash)
  })

  it('a password Send does not open without the password', async () => {
    await expect(openSend(v.send.dataWithPassword, fromBase64Url(v.send.secretB64u))).rejects.toThrow()
  })
})

describe('encrypted export file', () => {
  /**
   * An export is written once and opened years later, so its format is a promise to every
   * file already saved. key = HKDF(KDF(archivePassword, salt "bitsaver:export:<salt>"),
   * "bitsaver-export-v1"), and the payload is one AES-GCM value of { folders, items }.
   * Built from the primitives here, to show nothing else is needed to open one.
   */
  it('opens the archive and finds the expected item and folder', async () => {
    const archive = JSON.parse(v.encryptedExport.archive)
    const { salt, ...kdf } = archive.kdf
    const derived = await deriveMasterKey(v.encryptedExport.archivePassword, `export:${salt}`, kdf as KdfParams)
    const key = await importAesKey(await hkdf(derived, 'bitsaver-export-v1', 32))
    const contents = strings(await decryptJson(archive.data, key))
    for (const value of Object.values(v.encryptedExport.expected)) expect(contents).toContain(value)
  })
})
