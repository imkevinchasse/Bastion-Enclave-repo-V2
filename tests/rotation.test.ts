import { describe, it, expect } from "vitest";
import {
  ARGON2ID_BOUNDS,
  Argon2idParams,
  VaultStorageV6,
  buf2hex,
  deriveCredentialV6,
  utf8Encode,
} from "../src/security";
import { VaultConfig, VaultState } from "../types";

const FAST_KDF: Argon2idParams = {
  memorySizeKiB: ARGON2ID_BOUNDS.MIN_MEMORY_KIB,
  iterations: 1,
  parallelism: 1,
  hashLength: 32,
};

const SEED = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

describe("4. Credential Rotation & Key Hierarchy Rotation", () => {
  it("produces distinct deterministic outputs for different credential versions and preserves historical lookup", async () => {
    const base: VaultConfig = {
      id: "rot-1",
      name: "cloudflare.com",
      username: "ops@bastion.os",
      version: 1,
      length: 20,
      useSymbols: true,
      category: "login",
      updatedAt: 1700000000,
    };

    const v1 = await deriveCredentialV6(SEED, base);
    const v1Repeat = await deriveCredentialV6(SEED, base);
    const v2 = await deriveCredentialV6(SEED, { ...base, version: 2 });
    const v3 = await deriveCredentialV6(SEED, { ...base, version: 3 });

    expect(v1).toBe(v1Repeat);
    expect(v1).not.toBe(v2);
    expect(v2).not.toBe(v3);
    expect(v1).not.toBe(v3);

    // While config is on v3, historical v1 remains retrievable via overrideVersion
    const historicalV1 = await deriveCredentialV6(SEED, { ...base, version: 3 }, 1);
    expect(historicalV1).toBe(v1);
  });

  it("rotates master password by re-wrapping VMK without changing VMK, vaultId, keyId, or locker keys", async () => {
    const state: VaultState = {
      entropy: SEED,
      configs: [],
      notes: [],
      contacts: [],
      locker: [
        {
          id: "file-uuid-1",
          label: "key.bin",
          size: 32,
          mime: "application/octet-stream",
          key: "99".repeat(32),
          hash: "aa".repeat(32),
          timestamp: 1700000000,
        },
      ],
      version: 2,
      lastModified: 1700000000,
    };

    const oldPw = utf8Encode("OldMasterPass!");
    const newPw = utf8Encode("NewMasterPass!");

    const created = await VaultStorageV6.createNewVault(state, oldPw, FAST_KDF);
    const initialVmkHex = buf2hex(created.hierarchy.exportVmkCopy());
    const initialVaultId = created.hierarchy.vaultId;
    const initialKeyIdHex = created.hierarchy.keyIdHex;
    created.hierarchy.wipe();

    const rotated = await VaultStorageV6.rotatePassword(created.blob, oldPw, newPw, FAST_KDF);

    // Old password must no longer unlock rotated vault
    await expect(VaultStorageV6.unpackWithPassword(rotated.blob, oldPw)).rejects.toThrow();

    // New password unlocks identical VMK, vaultId, keyId, and locker key
    const unlocked = await VaultStorageV6.unpackWithPassword(rotated.blob, newPw);
    expect(buf2hex(unlocked.hierarchy.exportVmkCopy())).toBe(initialVmkHex);
    expect(unlocked.hierarchy.vaultId).toBe(initialVaultId);
    expect(unlocked.hierarchy.keyIdHex).toBe(initialKeyIdHex);
    expect(unlocked.state.locker[0].key).toBe(state.locker[0].key);
    unlocked.hierarchy.wipe();
  });

  it("rotates Vault Master Key explicitly with a brand-new 256-bit VMK and keyId", async () => {
    const oldPw = utf8Encode("VaultMasterKeyRotate!");
    const state: VaultState = {
      entropy: SEED,
      configs: [],
      notes: [],
      contacts: [],
      locker: [],
      version: 1,
      lastModified: 1700000000,
    };

    const created = await VaultStorageV6.createNewVault(state, oldPw, FAST_KDF);
    const oldVmkHex = buf2hex(created.hierarchy.exportVmkCopy());
    const oldKeyIdHex = created.hierarchy.keyIdHex;

    const nextHierarchy = await created.hierarchy.rotateVaultMasterKey();
    expect(buf2hex(nextHierarchy.exportVmkCopy())).not.toBe(oldVmkHex);
    expect(nextHierarchy.keyIdHex).not.toBe(oldKeyIdHex);
    expect(nextHierarchy.vaultId).toBe(created.hierarchy.vaultId);

    created.hierarchy.wipe();
    nextHierarchy.wipe();
  });
});
