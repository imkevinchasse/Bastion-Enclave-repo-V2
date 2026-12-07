import { describe, it, expect, beforeEach } from "vitest";
import {
  ARGON2ID_BOUNDS,
  Argon2idParams,
  BastionSerializer,
  LEGACY_V5_CONFIG,
  VaultStorageV6,
  buf2base64,
  concatBytes,
  deriveLegacyV5PBKDF2,
  hex2buf,
  inspectEnvelope,
  migrateV5ToV6,
  randomBytes,
  toArrayBuffer,
  unpackLegacyV5Vault,
  utf8Encode,
} from "../src/security";
import { VaultState } from "../types";

const FAST_KDF: Argon2idParams = {
  memorySizeKiB: ARGON2ID_BOUNDS.MIN_MEMORY_KIB,
  iterations: 1,
  parallelism: 1,
  hashLength: 32,
};

async function encryptLegacyV5Binary(
  plainBytes: Uint8Array,
  passwordBytes: Uint8Array,
  deviceSecretHex: string | null
): Promise<Uint8Array> {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const aad = utf8Encode(LEGACY_V5_CONFIG.AAD_LABEL);

  let rawKey = await deriveLegacyV5PBKDF2(
    passwordBytes,
    salt,
    LEGACY_V5_CONFIG.PBKDF2_ITERATIONS,
    LEGACY_V5_CONFIG.HASH_LEN
  );

  if (deviceSecretHex) {
    const combined = concatBytes(rawKey, hex2buf(deviceSecretHex));
    rawKey = new Uint8Array(
      await globalThis.crypto.subtle.digest("SHA-256", toArrayBuffer(combined))
    );
  }

  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(rawKey),
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );

  const cipher = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad), tagLength: 128 },
      key,
      toArrayBuffer(plainBytes)
    )
  );

  const header = new Uint8Array([0x42, 0x53, 0x54, 0x4e, 0x05]);
  return concatBytes(header, salt, iv, cipher);
}

async function createLegacyV5VaultBlob(
  state: VaultState,
  passwordBytes: Uint8Array,
  deviceSecretHex: string | null
): Promise<string> {
  const cloned: VaultState = JSON.parse(JSON.stringify(state));
  cloned.entropy = buf2base64(
    await encryptLegacyV5Binary(utf8Encode(state.entropy), passwordBytes, deviceSecretHex)
  );
  for (const item of cloned.locker) {
    item.key = buf2base64(
      await encryptLegacyV5Binary(utf8Encode(item.key), passwordBytes, deviceSecretHex)
    );
  }
  const framed = BastionSerializer.frame(BastionSerializer.serialize(cloned));
  const outer = await encryptLegacyV5Binary(framed, passwordBytes, deviceSecretHex);
  return buf2base64(outer);
}

describe("10. Legacy V5 (BSTN\\x05) Reading & Verified Migration to V6", () => {
  beforeEach(() => {
    localStorage.clear();
  });

  const sampleLegacyState: VaultState = {
    entropy: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    configs: [
      {
        id: "legacy-1",
        name: "github.com",
        username: "legacy@bastion.os",
        version: 2,
        length: 18,
        useSymbols: true,
        category: "login",
        updatedAt: 1690000000,
      },
    ],
    notes: [{ id: "n-old", title: "Old Note", content: "Still safe", updatedAt: 1690000000 }],
    contacts: [{ id: "c-old", name: "Eve", email: "eve@example.com", updatedAt: 1690000000 }],
    locker: [
      {
        id: "legacy-file-id",
        label: "archive.zip",
        size: 512,
        mime: "application/zip",
        key: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        hash: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        timestamp: 1690000000,
      },
    ],
    version: 3,
    lastModified: 1690000000,
  };

  it("unpacks and verifies migration of legacy V5 vaults with device secret into BSTN\\x06", async () => {
    const pw = utf8Encode("LegacyVaultPassword!");
    const deviceSecretHex = "deadbeef".repeat(8);
    localStorage.setItem("bastion_device_secret", deviceSecretHex);

    const v5Blob = await createLegacyV5VaultBlob(sampleLegacyState, pw, deviceSecretHex);
    expect(inspectEnvelope(v5Blob).format).toBe("V5_LEGACY");
    expect(inspectEnvelope(v5Blob).requiresMigration).toBe(true);

    // Direct V6 unpack rejects silent fallback and flags MIGRATION_REQUIRED
    await expect(VaultStorageV6.unpackWithPassword(v5Blob, pw)).rejects.toThrow(/Migration/i);

    const unpackedLegacy = await unpackLegacyV5Vault(v5Blob, pw);
    expect(unpackedLegacy.version).toBe(5);
    expect(unpackedLegacy.state.entropy).toBe(sampleLegacyState.entropy);
    expect(unpackedLegacy.state.locker[0].key).toBe(sampleLegacyState.locker[0].key);

    // Migrate and verify full V6 round-trip
    const migrated = await migrateV5ToV6(v5Blob, pw, FAST_KDF);
    expect(migrated.verifiedRoundTrip).toBe(true);
    expect(migrated.migratedState.legacyOrigin).toBe(5);
    expect(inspectEnvelope(migrated.v6Blob).format).toBe("V6_VAULT");

    const unlockedV6 = await VaultStorageV6.unpackWithPassword(migrated.v6Blob, pw);
    expect(unlockedV6.state.entropy).toBe(sampleLegacyState.entropy);
    expect(unlockedV6.state.configs).toEqual(sampleLegacyState.configs);
    expect(unlockedV6.state.locker[0].key).toBe(sampleLegacyState.locker[0].key);

    unlockedV6.hierarchy.wipe();
    migrated.hierarchy.wipe();
  });

  it("migrates device-free legacy V5 backup blobs and fails safely on wrong password", async () => {
    const pw = utf8Encode("DeviceFreeLegacyV5!");
    const v5BackupBlob = await createLegacyV5VaultBlob(sampleLegacyState, pw, null);

    await expect(migrateV5ToV6(v5BackupBlob, utf8Encode("WrongPw"), FAST_KDF)).rejects.toThrow();

    const migrated = await migrateV5ToV6(v5BackupBlob, pw, FAST_KDF);
    expect(migrated.verifiedRoundTrip).toBe(true);
    expect(migrated.migratedState.entropy).toBe(sampleLegacyState.entropy);
    migrated.hierarchy.wipe();
  });
});
