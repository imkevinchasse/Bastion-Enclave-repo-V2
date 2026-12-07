/**
 * BASTION ENCLAVE V6 :: AUTHENTICATED ENCRYPTION (AEAD)
 *
 * Enforces AES-256-GCM with 96-bit random nonces, 128-bit authentication tags,
 * and mandatory Additional Authenticated Data (AAD).
 */

import { CipherAlgId } from "../protocol/constants";
import { toArrayBuffer } from "./bytes";

export function assertSupportedCipher(alg: CipherAlgId): void {
  if (alg !== CipherAlgId.AES_256_GCM) {
    throw new Error(`Unsupported or unimplemented cipher algorithm: 0x${alg.toString(16)}`);
  }
}

export async function aesGcmEncrypt(
  keyBytes: Uint8Array,
  plaintext: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  cipherAlg: CipherAlgId = CipherAlgId.AES_256_GCM
): Promise<Uint8Array> {
  assertSupportedCipher(cipherAlg);
  if (keyBytes.length !== 32) {
    throw new Error("AES-256-GCM requires a 32-byte key");
  }
  if (nonce.length !== 12) {
    throw new Error("AES-256-GCM requires a 12-byte nonce");
  }

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(keyBytes),
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );

  const encrypted = await globalThis.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(nonce),
      additionalData: toArrayBuffer(aad),
      tagLength: 128,
    },
    cryptoKey,
    toArrayBuffer(plaintext)
  );

  return new Uint8Array(encrypted);
}

export async function aesGcmDecrypt(
  keyBytes: Uint8Array,
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  cipherAlg: CipherAlgId = CipherAlgId.AES_256_GCM
): Promise<Uint8Array> {
  assertSupportedCipher(cipherAlg);
  if (keyBytes.length !== 32) {
    throw new Error("AES-256-GCM requires a 32-byte key");
  }
  if (nonce.length !== 12) {
    throw new Error("AES-256-GCM requires a 12-byte nonce");
  }
  if (ciphertext.length < 16) {
    throw new Error("AES-256-GCM ciphertext too short to contain authentication tag");
  }

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(keyBytes),
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );

  const decrypted = await globalThis.crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(nonce),
      additionalData: toArrayBuffer(aad),
      tagLength: 128,
    },
    cryptoKey,
    toArrayBuffer(ciphertext)
  );

  return new Uint8Array(decrypted);
}
