/**
 * BASTION ENCLAVE V6 :: DEVICE TRUST & NON-EXTRACTABLE KEY STORAGE
 *
 * Strictly separates genuine hardware-assisted WebAuthn PRF protection from
 * software-bound IndexedDB CryptoKeys.
 *
 * Security Disclosure:
 * IndexedDB non-extractable CryptoKeys prevent trivial JS export via `exportKey`,
 * but remain bound to the browser profile (software isolation, NOT hardware TEE/TPM).
 * An attacker with full browser-profile or same-origin XSS access can still invoke
 * operations inside that profile.
 */

import { buf2hex, hex2buf, randomBytes, toArrayBuffer, utf8Decode, utf8Encode } from "../crypto/bytes";

const DEVICE_DB_NAME = "BastionDeviceDB";
const DEVICE_STORE_NAME = "keys";
const DEVICE_AES_KEY_ID = "device_key";
const DEVICE_HMAC_KEY_ID = "device_anchor_hmac";

export type DeviceTrustTier =
  | "HARDWARE_ASSISTED_WEBAUTHN_PRF"
  | "DEVICE_BOUND_SOFTWARE_KEY"
  | "EPHEMERAL_PASSWORD_ONLY";

export interface DeviceTrustReport {
  tier: DeviceTrustTier;
  tierLabel: string;
  indexedDbAvailable: boolean;
  hasDeviceSoftwareKey: boolean;
  webauthnAvailable: boolean;
  platformAuthenticatorAvailable: boolean;
  registeredPrfCount: number;
  honestSummary: string;
}

export class DeviceTrustService {
  private static async openDB(): Promise<IDBDatabase> {
    if (typeof indexedDB === "undefined") {
      throw new Error("IndexedDB is unavailable in this environment");
    }
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DEVICE_DB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(DEVICE_STORE_NAME)) {
          db.createObjectStore(DEVICE_STORE_NAME);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  static async getOrCreateDeviceAesKey(): Promise<CryptoKey> {
    const db = await this.openDB();
    try {
      const existing = await new Promise<CryptoKey | undefined>((resolve, reject) => {
        const tx = db.transaction(DEVICE_STORE_NAME, "readonly");
        const req = tx.objectStore(DEVICE_STORE_NAME).get(DEVICE_AES_KEY_ID);
        req.onsuccess = () => resolve(req.result as CryptoKey | undefined);
        req.onerror = () => reject(req.error);
      });
      if (existing) return existing;

      const generated = await globalThis.crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );

      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(DEVICE_STORE_NAME, "readwrite");
        const req = tx.objectStore(DEVICE_STORE_NAME).put(generated, DEVICE_AES_KEY_ID);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error);
      });

      return generated;
    } finally {
      db.close();
    }
  }

  static async getOrCreateAnchorHmacKey(): Promise<CryptoKey> {
    const db = await this.openDB();
    try {
      const existing = await new Promise<CryptoKey | undefined>((resolve, reject) => {
        const tx = db.transaction(DEVICE_STORE_NAME, "readonly");
        const req = tx.objectStore(DEVICE_STORE_NAME).get(DEVICE_HMAC_KEY_ID);
        req.onsuccess = () => resolve(req.result as CryptoKey | undefined);
        req.onerror = () => reject(req.error);
      });
      if (existing) return existing;

      const generated = await globalThis.crypto.subtle.generateKey(
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign", "verify"]
      );

      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(DEVICE_STORE_NAME, "readwrite");
        const req = tx.objectStore(DEVICE_STORE_NAME).put(generated, DEVICE_HMAC_KEY_ID);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error);
      });

      return generated;
    } finally {
      db.close();
    }
  }

  static async hasDeviceSoftwareKey(): Promise<boolean> {
    if (typeof indexedDB === "undefined") return false;
    try {
      const db = await this.openDB();
      try {
        return await new Promise<boolean>((resolve) => {
          const tx = db.transaction(DEVICE_STORE_NAME, "readonly");
          const req = tx.objectStore(DEVICE_STORE_NAME).get(DEVICE_AES_KEY_ID);
          req.onsuccess = () => resolve(Boolean(req.result));
          req.onerror = () => resolve(false);
        });
      } finally {
        db.close();
      }
    } catch {
      return false;
    }
  }

  static async hasAnchorHmacKey(): Promise<boolean> {
    if (typeof indexedDB === "undefined") return false;
    try {
      const db = await this.openDB();
      try {
        return await new Promise<boolean>((resolve) => {
          const tx = db.transaction(DEVICE_STORE_NAME, "readonly");
          const req = tx.objectStore(DEVICE_STORE_NAME).get(DEVICE_HMAC_KEY_ID);
          req.onsuccess = () => resolve(Boolean(req.result));
          req.onerror = () => resolve(false);
        });
      } finally {
        db.close();
      }
    } catch {
      return false;
    }
  }

  static async revokeDeviceSoftwareKeys(): Promise<void> {
    if (typeof indexedDB === "undefined") return;
    const db = await this.openDB();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(DEVICE_STORE_NAME, "readwrite");
        const store = tx.objectStore(DEVICE_STORE_NAME);
        store.delete(DEVICE_AES_KEY_ID);
        store.delete(DEVICE_HMAC_KEY_ID);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }

  static async encryptWithDeviceSoftwareKey(plaintext: string, aadLabel = "BASTION_DEVICE_BIND_V6"): Promise<string> {
    const key = await this.getOrCreateDeviceAesKey();
    const iv = randomBytes(12);
    const cipher = await globalThis.crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(utf8Encode(aadLabel)),
        tagLength: 128,
      },
      key,
      toArrayBuffer(utf8Encode(plaintext))
    );
    const out = new Uint8Array(12 + cipher.byteLength);
    out.set(iv, 0);
    out.set(new Uint8Array(cipher), 12);
    return buf2hex(out);
  }

  static async decryptWithDeviceSoftwareKey(cipherHex: string, aadLabel = "BASTION_DEVICE_BIND_V6"): Promise<string> {
    const key = await this.getOrCreateDeviceAesKey();
    const payload = hex2buf(cipherHex);
    if (payload.length < 28) {
      throw new Error("Device-bound ciphertext is truncated");
    }
    const iv = payload.slice(0, 12);
    const cipher = payload.slice(12);
    const plain = await globalThis.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(utf8Encode(aadLabel)),
        tagLength: 128,
      },
      key,
      toArrayBuffer(cipher)
    );
    return utf8Decode(new Uint8Array(plain));
  }

  static async assessTrust(registeredPrfCount = 0): Promise<DeviceTrustReport> {
    const indexedDbAvailable = typeof indexedDB !== "undefined";
    const hasDeviceSoftwareKey = await this.hasDeviceSoftwareKey();
    const webauthnAvailable =
      typeof globalThis.PublicKeyCredential !== "undefined" &&
      typeof navigator !== "undefined" &&
      Boolean(navigator.credentials);

    let platformAuthenticatorAvailable = false;
    if (
      webauthnAvailable &&
      typeof globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === "function"
    ) {
      try {
        platformAuthenticatorAvailable =
          await globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
      } catch {
        platformAuthenticatorAvailable = false;
      }
    }

    let tier: DeviceTrustTier = "EPHEMERAL_PASSWORD_ONLY";
    let tierLabel = "Password-Only (Software KDF)";
    let honestSummary =
      "Protected strictly by Argon2id password derivation in memory. No hardware authenticator enrolled.";

    if (registeredPrfCount > 0) {
      tier = "HARDWARE_ASSISTED_WEBAUTHN_PRF";
      tierLabel = "Hardware-Assisted (WebAuthn PRF)";
      honestSummary =
        "VMK can be unwrapped via an enrolled WebAuthn PRF authenticator in addition to your password recovery route.";
    } else if (hasDeviceSoftwareKey) {
      tier = "DEVICE_BOUND_SOFTWARE_KEY";
      tierLabel = "Browser-Bound Software Key (Best-Effort)";
      honestSummary =
        "Uses a non-extractable IndexedDB CryptoKey. This is software browser-profile isolation, NOT hardware TPM/enclave protection.";
    }

    return {
      tier,
      tierLabel,
      indexedDbAvailable,
      hasDeviceSoftwareKey,
      webauthnAvailable,
      platformAuthenticatorAvailable,
      registeredPrfCount,
      honestSummary,
    };
  }
}
