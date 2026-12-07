/**
 * BASTION ENCLAVE V6 :: CRYPTO SERVICE FACADE
 *
 * Delegates all V6 operations to the modular `src/security/` architecture:
 * - Argon2id KDF (no PBKDF2 fallback)
 * - 256-bit VMK + HKDF-SHA-256 key hierarchy
 * - BSTN\x06 AAD-authenticated envelopes
 * - Versioned HKDF-SHA-256 deterministic credential derivation
 * - Strict GF(p) Shamir secret sharing
 * - Isolated read-only V5 migration support
 */

import { VaultState, Resonance, VaultConfig } from "../types";
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  base642buf,
  buf2base64,
  buf2hex,
  deriveCredentialV6,
  FILE_MAGIC_BYTES,
  getUUID,
  hex2buf,
  LEGACY_FILE_MAGIC_BYTES,
  randomBytes,
  sha256Hex,
  toArrayBuffer,
  utf8Decode,
  utf8Encode,
  VaultStorageV6,
  wipeBytes,
} from "../src/security";

export { SecretSharer } from "../src/security/recovery/shamir";

export class ChaosLock {
  static getUUID(): string {
    return getUUID();
  }

  static enc(str: string): Uint8Array {
    return utf8Encode(str);
  }

  static dec(view: Uint8Array): string {
    return utf8Decode(view);
  }

  static concat(...arrays: Uint8Array[]): Uint8Array {
    const total = arrays.reduce((s, a) => s + a.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const a of arrays) {
      out.set(a, offset);
      offset += a.length;
    }
    return out;
  }

  static buf2hex(buf: ArrayBuffer | ArrayBufferView): string {
    return buf2hex(buf);
  }

  static hex2buf(hex: string): Uint8Array {
    return hex2buf(hex);
  }

  static async computeHash(data: ArrayBuffer | ArrayBufferView): Promise<string> {
    return sha256Hex(data);
  }

  static async generateKey(): Promise<string> {
    return buf2hex(randomBytes(32));
  }

  static getFileIdFromBlob(blob: Uint8Array): string {
    if (blob.length < 56) {
      throw new Error("Malformed Resonance file blob: header too short");
    }
    const idBytes = blob.slice(8, 44);
    return utf8Decode(idBytes).trim();
  }

  /**
   * @deprecated V6 uses non-extractable IndexedDB keys via DeviceTrustService and
   * device-independent portable backups instead of raw localStorage device secrets.
   */
  static initDeviceSecret(): void {
    // Intentionally a no-op in V6 to avoid storing raw secrets in localStorage.
  }

  static generateNonce(): Uint8Array {
    return randomBytes(12);
  }

  static async encryptBinary(data: Uint8Array, password: Uint8Array): Promise<Uint8Array> {
    return VaultStorageV6.encryptBinaryWithPassword(data, password);
  }

  static async decryptBinary(
    blob: Uint8Array,
    password: Uint8Array
  ): Promise<{ data: Uint8Array; version: number }> {
    const data = await VaultStorageV6.decryptBinaryWithPassword(blob, password);
    return { data, version: 6 };
  }

  static async pack(state: VaultState, password: Uint8Array): Promise<string> {
    const created = await VaultStorageV6.createNewVault(state, password);
    created.hierarchy.wipe();
    return created.blob;
  }

  static async unpack(blob: string, password: Uint8Array): Promise<{ state: VaultState; version: number }> {
    const unpacked = await VaultStorageV6.unpackWithPassword(blob, password);
    unpacked.hierarchy.wipe();
    return { state: unpacked.state, version: 6 };
  }
}

export class ResonanceEngine {
  static async bind(
    data: Uint8Array,
    label: string,
    mime: string
  ): Promise<{ artifact: Uint8Array; resonance: Resonance }> {
    const id = getUUID();
    const keyBytes = randomBytes(32);
    const keyHex = buf2hex(keyBytes);
    const iv = randomBytes(12);
    const hash = await sha256Hex(data);

    const header = ChaosLock.concat(
      FILE_MAGIC_BYTES,
      utf8Encode(id.padEnd(36, " ")).slice(0, 36),
      iv
    );

    // Authenticate BASTION2 header (magic + fileId + nonce) as AES-GCM AAD
    const encrypted = await aesGcmEncrypt(keyBytes, data, iv, header);
    wipeBytes(keyBytes);

    return {
      artifact: ChaosLock.concat(header, encrypted),
      resonance: {
        id,
        label,
        size: data.byteLength,
        mime,
        key: keyHex,
        hash,
        timestamp: Date.now(),
      },
    };
  }

  static async resolve(artifact: Uint8Array, res: Resonance): Promise<Uint8Array> {
    if (artifact.length < 56 + 16) {
      throw new Error("Malformed Resonance artifact");
    }
    const magic = artifact.slice(0, 8);
    const isV2 = magic.every((b, idx) => b === FILE_MAGIC_BYTES[idx]);
    const isLegacyV1 = magic.every((b, idx) => b === LEGACY_FILE_MAGIC_BYTES[idx]);
    if (!isV2 && !isLegacyV1) {
      throw new Error("Invalid Resonance artifact magic header");
    }

    const header = artifact.slice(0, 56);
    const iv = artifact.slice(44, 56);
    const cipher = artifact.slice(56);
    const keyBytes = hex2buf(res.key);

    try {
      if (isV2) {
        return await aesGcmDecrypt(keyBytes, cipher, iv, header);
      }
      // Legacy BASTION1 files did not bind header AAD
      const cryptoKey = await globalThis.crypto.subtle.importKey(
        "raw",
        toArrayBuffer(keyBytes),
        { name: "AES-GCM" },
        false,
        ["decrypt"]
      );
      const plain = await globalThis.crypto.subtle.decrypt(
        { name: "AES-GCM", iv: toArrayBuffer(iv) },
        cryptoKey,
        toArrayBuffer(cipher)
      );
      return new Uint8Array(plain);
    } finally {
      wipeBytes(keyBytes);
    }
  }
}

export class ChaosEngine {
  static generateEntropy(): string {
    return buf2hex(randomBytes(32));
  }

  /**
   * V6 deterministic derivation: includes `ctx.version` cleanly in HKDF context
   * and allows retrieving any historical version without mutating state.
   */
  static async transmute(
    master: string | Uint8Array,
    ctx: VaultConfig,
    overrideVersion?: number
  ): Promise<string> {
    return deriveCredentialV6(master, ctx, overrideVersion);
  }
}

export { base642buf, buf2base64 };
