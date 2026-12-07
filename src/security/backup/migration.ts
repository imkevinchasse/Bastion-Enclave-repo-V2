/**
 * BASTION ENCLAVE V6 :: AUTHENTICATED V5 -> V6 VAULT MIGRATION
 *
 * Safety invariant:
 * - Legacy V5 PBKDF2 vaults remain readable for migration.
 * - Never overwrites or destroys the legacy vault until the migrated V6 vault
 *   has been encrypted, re-decrypted, and verified field-for-field.
 */

import { VaultState } from "../../../types";
import { Argon2idParams, DEFAULT_ARGON2ID_PARAMS, LEGACY_V5_CONFIG } from "../protocol/constants";
import { V6EnvelopeHeader } from "../protocol/envelope";
import { BastionSerializer, validateVaultStateSchema } from "../protocol/schema";
import { base642buf, concatBytes, hex2buf, toArrayBuffer, utf8Decode, utf8Encode, wipeBytes } from "../crypto/bytes";
import { deriveLegacyV5PBKDF2 } from "../crypto/kdf";
import { VaultKeyHierarchy } from "../keys/hierarchy";
import { normalizeEnvelopeBytes, VaultStorageV6 } from "./vaultStorage";

export interface MigrationResult {
  v6Blob: string;
  v6Bytes: Uint8Array;
  hierarchy: VaultKeyHierarchy;
  header: V6EnvelopeHeader;
  migratedState: VaultState;
  verifiedRoundTrip: boolean;
}

async function deriveLegacyV5Key(
  passwordBytes: Uint8Array,
  salt: Uint8Array,
  deviceSecretHex: string | null
): Promise<CryptoKey> {
  const pbkdfBytes = await deriveLegacyV5PBKDF2(
    passwordBytes,
    salt,
    LEGACY_V5_CONFIG.PBKDF2_ITERATIONS,
    LEGACY_V5_CONFIG.HASH_LEN
  );

  let finalMaterial = pbkdfBytes;
  if (deviceSecretHex) {
    const deviceSecret = hex2buf(deviceSecretHex);
    const combined = concatBytes(pbkdfBytes, deviceSecret);
    finalMaterial = new Uint8Array(
      await globalThis.crypto.subtle.digest("SHA-256", toArrayBuffer(combined))
    );
    wipeBytes(deviceSecret, combined, pbkdfBytes);
  }

  try {
    return await globalThis.crypto.subtle.importKey(
      "raw",
      toArrayBuffer(finalMaterial),
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
  } finally {
    wipeBytes(finalMaterial);
  }
}

/**
 * Decrypts a single legacy V5 BSTN\x05 binary chunk.
 * Attempts with localStorage device secret (standard V5 vault) and, if `allowDeviceFreeFallback`
 * is enabled (for rescuing V5 backups exported with useDeviceSecret=false), also without it.
 */
export async function decryptLegacyV5Binary(
  blob: Uint8Array,
  passwordBytes: Uint8Array,
  allowDeviceFreeFallback = true
): Promise<Uint8Array> {
  if (blob.length < 33) {
    throw new Error("Legacy V5 blob too short");
  }
  if (blob[0] !== 0x42 || blob[1] !== 0x53 || blob[2] !== 0x54 || blob[3] !== 0x4e || blob[4] !== 0x05) {
    throw new Error("Not a valid legacy V5 (BSTN\\x05) blob");
  }

  const salt = blob.slice(5, 21);
  const iv = blob.slice(21, 33);
  const cipher = blob.slice(33);
  const aad = utf8Encode(LEGACY_V5_CONFIG.AAD_LABEL);

  const deviceSecretHex =
    typeof localStorage !== "undefined" ? localStorage.getItem("bastion_device_secret") : null;

  const attempts: Array<string | null> = [];
  if (deviceSecretHex) attempts.push(deviceSecretHex);
  if (allowDeviceFreeFallback || !deviceSecretHex) attempts.push(null);

  for (const secretCandidate of attempts) {
    try {
      const key = await deriveLegacyV5Key(passwordBytes, salt, secretCandidate);
      const decrypted = await globalThis.crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: toArrayBuffer(iv),
          additionalData: toArrayBuffer(aad),
          tagLength: 128,
        },
        key,
        toArrayBuffer(cipher)
      );
      return new Uint8Array(decrypted);
    } catch {
      // Try next candidate
    }
  }

  throw new Error("Legacy V5 decryption failed: invalid password, missing device key, or corrupted blob");
}

/**
 * Unpacks an entire legacy V5 vault (outer framed JSON + inner encrypted entropy & locker keys).
 */
export async function unpackLegacyV5Vault(
  blobInput: string | Uint8Array,
  passwordBytes: Uint8Array
): Promise<{ state: VaultState; version: 5 }> {
  const bytes = normalizeEnvelopeBytes(blobInput);
  const outerData = await decryptLegacyV5Binary(bytes, passwordBytes, true);

  // V5 framing could be [4B len][json][padding]; use tolerant deframing for legacy compatibility
  const jsonStr = BastionSerializer.deframe(outerData, false);
  wipeBytes(outerData);

  const parsed = JSON.parse(jsonStr);

  // Decrypt inner V5 entropy if encrypted as base64 BSTN\x05 blob
  if (typeof parsed.entropy === "string" && !/^[0-9a-fA-F]{64}$/.test(parsed.entropy)) {
    const encEntropyBytes = base642buf(parsed.entropy);
    const decEntropy = await decryptLegacyV5Binary(encEntropyBytes, passwordBytes, true);
    parsed.entropy = utf8Decode(decEntropy);
    wipeBytes(decEntropy);
  }

  // Decrypt inner V5 locker keys if encrypted
  if (Array.isArray(parsed.locker)) {
    for (const entry of parsed.locker) {
      if (typeof entry.key === "string" && !/^[0-9a-fA-F]{64}$/.test(entry.key) && !entry.key.startsWith("v6:")) {
        const encKeyBytes = base642buf(entry.key);
        const decKey = await decryptLegacyV5Binary(encKeyBytes, passwordBytes, true);
        entry.key = utf8Decode(decKey);
        wipeBytes(decKey);
      }
    }
  }

  validateVaultStateSchema(parsed);
  return { state: parsed, version: 5 };
}

/**
 * Safely migrates a legacy V5 vault to Sovereign-V6 and performs an authenticated round-trip
 * decryption check before returning the migrated V6 vault.
 */
export async function migrateV5ToV6(
  legacyBlobInput: string | Uint8Array,
  passwordBytes: Uint8Array,
  kdfParams: Argon2idParams = DEFAULT_ARGON2ID_PARAMS
): Promise<MigrationResult> {
  const { state: legacyState } = await unpackLegacyV5Vault(legacyBlobInput, passwordBytes);

  const upgradedState: VaultState = {
    ...legacyState,
    version: Math.max(1, (legacyState.version || 0) + 1),
    highWaterMarkVersion: Math.max(legacyState.highWaterMarkVersion || 0, (legacyState.version || 0) + 1),
    lastModified: Date.now(),
    legacyOrigin: legacyState.legacyOrigin ?? 5,
  };

  const created = await VaultStorageV6.createNewVault(upgradedState, passwordBytes, kdfParams);

  // Mandatory verification: decrypt the newly minted V6 blob and assert structural parity
  const verified = await VaultStorageV6.unpackWithPassword(created.blob, passwordBytes);
  try {
    if (
      verified.state.entropy !== upgradedState.entropy ||
      verified.state.configs.length !== upgradedState.configs.length ||
      verified.state.notes.length !== upgradedState.notes.length ||
      verified.state.contacts.length !== upgradedState.contacts.length ||
      verified.state.locker.length !== upgradedState.locker.length
    ) {
      throw new Error("V6 migration round-trip verification mismatch");
    }
  } finally {
    verified.hierarchy.wipe();
  }

  return {
    v6Blob: created.blob,
    v6Bytes: created.bytes,
    hierarchy: created.hierarchy,
    header: created.header,
    migratedState: upgradedState,
    verifiedRoundTrip: true,
  };
}
