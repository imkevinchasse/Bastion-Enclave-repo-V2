import { describe, it, expect } from "vitest";
import {
  ARGON2ID_BOUNDS,
  Argon2idParams,
  EnvelopeMode,
  VaultStorageV6,
  buf2hex,
  deriveCredentialV6,
  randomBytes,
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

function makeRotationState(): VaultState {
  return {
    entropy: SEED,
    configs: [
      {
        id: "cfg-1",
        name: "github.com",
        username: "alice",
        version: 2,
        length: 20,
        useSymbols: true,
        category: "login",
        updatedAt: 1700000000,
      },
    ],
    notes: [{ id: "n-1", title: "Recovery", content: "Keep safe", updatedAt: 1700000000 }],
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
    highWaterMarkVersion: 2,
    lastModified: 1700000000,
  };
}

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

  it("rotates master password only after verifying current password, preserving VMK, PRF slots, and locker keys", async () => {
    const state = makeRotationState();
    const oldPw = utf8Encode("OldMasterPass!");
    const newPw = utf8Encode("NewMasterPass!");
    const wrongPw = utf8Encode("WrongCurrentPass!");
    const prfSecret = randomBytes(32);
    const credIdB64 = "cHJmLXJvdGF0aW9uLXRlc3Q=";

    const created = await VaultStorageV6.createNewVault(state, oldPw, FAST_KDF);
    const pwdSlot = created.header.metadata.keySlots[0];
    const prfSlot = await created.hierarchy.wrapVmkWithPrf(prfSecret, credIdB64, "YubiKey 5");
    const packedWithPrf = await VaultStorageV6.packWithHierarchy(state, created.hierarchy, [pwdSlot, prfSlot], {
      mode: EnvelopeMode.VAULT,
      kdfParams: FAST_KDF,
    });

    const initialVmkHex = buf2hex(created.hierarchy.exportVmkCopy());
    const initialVaultId = created.hierarchy.vaultId;
    const initialKeyIdHex = created.hierarchy.keyIdHex;
    created.hierarchy.wipe();

    // Unauthorized wrong current password must fail cleanly
    await expect(
      VaultStorageV6.rotatePassword(packedWithPrf.blob, wrongPw, newPw, FAST_KDF)
    ).rejects.toThrow(/Incorrect password/i);

    // Authorized password rotation succeeds
    const rotated = await VaultStorageV6.rotatePassword(packedWithPrf.blob, oldPw, newPw, FAST_KDF);
    expect(rotated.header.vaultGeneration).toBe(3);
    expect(rotated.header.metadata.keySlots.some((s) => s.type === "webauthn-prf")).toBe(true);

    // Old password must no longer unlock rotated vault
    await expect(VaultStorageV6.unpackWithPassword(rotated.blob, oldPw)).rejects.toThrow();

    // New password unlocks identical VMK, vaultId, keyId, and locker key
    const unlockedByPwd = await VaultStorageV6.unpackWithPassword(rotated.blob, newPw);
    expect(buf2hex(unlockedByPwd.hierarchy.exportVmkCopy())).toBe(initialVmkHex);
    expect(unlockedByPwd.hierarchy.vaultId).toBe(initialVaultId);
    expect(unlockedByPwd.hierarchy.keyIdHex).toBe(initialKeyIdHex);
    expect(unlockedByPwd.state.locker[0].key).toBe(state.locker[0].key);
    unlockedByPwd.hierarchy.wipe();

    // Existing WebAuthn PRF KeySlot still unlocks the same VMK after password rotation
    const unlockedByPrf = await VaultStorageV6.unpackWithPrf(rotated.blob, credIdB64, prfSecret);
    expect(buf2hex(unlockedByPrf.hierarchy.exportVmkCopy())).toBe(initialVmkHex);
    unlockedByPrf.hierarchy.wipe();
  });

  it("rotates Vault Master Key explicitly after authorization, re-sealing records & dropping old PRF slots", async () => {
    const oldPw = utf8Encode("VaultMasterKeyRotate!");
    const newPw = utf8Encode("FreshVmkWrapPass!");
    const wrongPw = utf8Encode("UnauthorizedAttempt!");
    const state = makeRotationState();

    const created = await VaultStorageV6.createNewVault(state, oldPw, FAST_KDF);
    const oldVmkHex = buf2hex(created.hierarchy.exportVmkCopy());
    const oldKeyIdHex = created.hierarchy.keyIdHex;
    const oldVaultId = created.hierarchy.vaultId;
    const prfSlot = await created.hierarchy.wrapVmkWithPrf(randomBytes(32), "oldPrfCred", "Old Key");
    const packedWithPrf = await VaultStorageV6.packWithHierarchy(
      state,
      created.hierarchy,
      [created.header.metadata.keySlots[0], prfSlot],
      { mode: EnvelopeMode.VAULT, kdfParams: FAST_KDF }
    );
    created.hierarchy.wipe();

    // Reject unauthorized VMK rotation
    await expect(
      VaultStorageV6.rotateVaultMasterKey(packedWithPrf.blob, wrongPw, newPw, FAST_KDF)
    ).rejects.toThrow(/Incorrect password/i);

    const rotated = await VaultStorageV6.rotateVaultMasterKey(packedWithPrf.blob, oldPw, newPw, FAST_KDF);
    const newVmkHex = buf2hex(rotated.hierarchy.exportVmkCopy());
    expect(newVmkHex).not.toBe(oldVmkHex);
    expect(rotated.hierarchy.keyIdHex).not.toBe(oldKeyIdHex);
    expect(rotated.hierarchy.vaultId).toBe(oldVaultId);
    expect(rotated.header.metadata.keySlots.every((s) => s.type === "password-argon2id")).toBe(true);
    rotated.hierarchy.wipe();

    // Old password cannot decrypt newly re-keyed vault
    await expect(VaultStorageV6.unpackWithPassword(rotated.blob, oldPw)).rejects.toThrow();

    // New password unlocks re-sealed records and locker keys cleanly
    const unlocked = await VaultStorageV6.unpackWithPassword(rotated.blob, newPw);
    expect(unlocked.state.configs).toEqual(state.configs);
    expect(unlocked.state.notes).toEqual(state.notes);
    expect(unlocked.state.locker[0].key).toBe(state.locker[0].key);
    expect(unlocked.state.version).toBe(3);
    unlocked.hierarchy.wipe();
  });
});
