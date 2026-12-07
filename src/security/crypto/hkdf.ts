/**
 * BASTION ENCLAVE V6 :: HKDF-SHA-256 & HASHING PRIMITIVES
 *
 * Uses native WebCrypto HKDF-SHA-256 and SHA-256 exclusively.
 */

import { toArrayBuffer, utf8Encode, buf2hex } from "./bytes";

/**
 * Derives `lengthBytes` of domain-separated key material using HKDF-SHA-256 (RFC 5869).
 */
export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string | Uint8Array,
  lengthBytes = 32
): Promise<Uint8Array> {
  if (!ikm || ikm.length === 0) {
    throw new Error("HKDF input key material (IKM) cannot be empty");
  }
  if (lengthBytes <= 0 || lengthBytes > 255 * 32) {
    throw new Error(`Invalid HKDF output length: ${lengthBytes}`);
  }

  const infoBytes = typeof info === "string" ? utf8Encode(info) : info;
  const baseKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(ikm),
    { name: "HKDF" },
    false,
    ["deriveBits"]
  );

  const bits = await globalThis.crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(infoBytes),
    },
    baseKey,
    lengthBytes * 8
  );

  return new Uint8Array(bits);
}

/**
 * Computes SHA-256 digest of input bytes.
 */
export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", toArrayBuffer(data));
  return new Uint8Array(digest);
}

/**
 * Computes lowercase hex SHA-256 digest.
 */
export async function sha256Hex(data: ArrayBuffer | ArrayBufferView): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", toArrayBuffer(data));
  return buf2hex(digest);
}

/**
 * Computes HMAC-SHA-256 over arbitrary payload bytes.
 */
export async function hmacSha256(keyBytes: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(keyBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", key, toArrayBuffer(data));
  return new Uint8Array(sig);
}
