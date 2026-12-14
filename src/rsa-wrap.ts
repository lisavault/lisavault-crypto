import { base64ToBytes, bytesToBase64, wipe } from './encoding'
import { importAesKey, type EncString } from './encstring'
import { importPublicKey, unwrapPrivateKey } from './keys'

/**
 * Wrapping a symmetric key to somebody else's RSA public key.
 *
 * Used by BOTH features that hand a key to another person — emergency access (the vault
 * key) and shared collections (a collection key). It is the same operation, so it lives
 * here once: two copies of a key-wrapping routine is two places to get padding, key
 * import, or error handling subtly different.
 *
 * RSA-OAEP-2048 with SHA-256 carries up to 190 bytes, and every key here is 32 — so
 * there is no hybrid scheme and no chunking. If something larger ever needs wrapping,
 * that is a new function, not a change to this one.
 */

/** The 256-bit keys this module wraps. Anything else is a bug in the caller. */
const KEY_BYTES = 32

export async function wrapKeyTo(rawKey: Uint8Array, recipientPublicKey: string): Promise<string> {
  if (rawKey.length !== KEY_BYTES) throw new Error(`Key must be ${KEY_BYTES} bytes`)

  const publicKey = await importPublicKey(recipientPublicKey)
  const wrapped = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, rawKey as BufferSource),
  )
  return bytesToBase64(wrapped)
}

/**
 * Unwrap with my own private key, which is itself wrapped under my vault key.
 *
 * That double wrapping is what makes the stored blob useless to the server: opening it
 * needs a master password we have never received.
 *
 * `label` only shapes the error message — a failure here means the blob was wrapped to
 * a different key (the sender re-keyed, or the record is stale), and saying which kind
 * of thing failed saves a support round trip.
 */
export async function unwrapKeyWith(
  wrappedKey: string,
  myProtectedPrivateKey: EncString,
  myVaultKey: CryptoKey,
  label = 'key',
): Promise<CryptoKey> {
  const raw = await unwrapKeyBytesWith(wrappedKey, myProtectedPrivateKey, myVaultKey, label)
  const key = await importAesKey(raw)
  wipe(raw)
  return key
}

/**
 * The same unwrap, but handing back the RAW bytes.
 *
 * Needed because keys imported by `unwrapKeyWith` are **non-extractable** — deliberately,
 * so a stray bug cannot serialise one out — and re-wrapping a collection key to a new
 * member requires the bytes. Rather than weakening that, the two flows that genuinely
 * need bytes (confirming a member, rotating a key) re-unwrap from their own stored blob.
 *
 * ⚠️ The caller owns the returned bytes and MUST `wipe()` them, in a `finally`.
 */
export async function unwrapKeyBytesWith(
  wrappedKey: string,
  myProtectedPrivateKey: EncString,
  myVaultKey: CryptoKey,
  label = 'key',
): Promise<Uint8Array> {
  const privateKey = await unwrapPrivateKey(myProtectedPrivateKey, myVaultKey)
  try {
    return new Uint8Array(
      await crypto.subtle.decrypt(
        { name: 'RSA-OAEP' },
        privateKey,
        base64ToBytes(wrappedKey) as BufferSource,
      ),
    )
  } catch {
    throw new Error(`This ${label} could not be unwrapped. It may have been replaced.`)
  }
}
