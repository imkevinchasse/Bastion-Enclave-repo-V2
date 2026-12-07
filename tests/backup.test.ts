import { describe, it, expect } from "vitest";
import {
  ARGON2ID_BOUNDS,
  Argon2idParams,
  VaultStorageV6,
  exportBackupV6,
  importBackupV6,
  inspectEnvelope,
  utf8Encode,
} from "../src/security";
import { VaultState } from "../types";

const FAST_KDF: Argon2idParams = {
  memorySizeKiB: ARGON2ID_BOUNDS.MIN_MEMORY_KIB,
  iterations: 1,
  parallelism: 1,
  hashLength: 32,
};

function makeState(): VaultState {
  return {
    entropy: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    configs: [
      {
        id: "cfg-a",
        name: "proton.me",
        username: "sovereign",
        version: 3,
        length: 24,
        useSymbols: true,
        category: "login",
        updatedAt: 1700001000,
      },
    ],
    notes: [{ id: "n-1", title: "Key Backup", content: "Offline note data", updatedAt: 1700001000 }],
    contacts: [{ id: "c-1", name: "Alice", email: "alice@bastion.local", updatedAt: 1700001000 }],
    locker: [
      {
        id: "22222222-2222-4222-8222-222222222222",
        label: "passport.pdf",
        size: 1024,
        mime: "application/pdf",
        key: "1111111111111111111111111111111111111111111111111111111111111111",
        hash: "2222222222222222222222222222222222222222222222222222222222222222",
        timestamp: 1700001000,
      },
    ],
    version: 4,
    lastModified: 1700001000,
  };
}

describe("3. Portable Backup & Cross-Device Restore", () => {
  it("exports on Device A, wipes all browser storage, and restores identically on Device B", async () => {
    const pw = utf8Encode("CrossDevice-Portable-Pass!");
    const stateA = makeState();

    // Device A: simulate pre-existing browser storage secrets that backup MUST NOT depend on
    localStorage.setItem("bastion_device_secret", "deadbeef".repeat(8));
    const createdA = await VaultStorageV6.createNewVault(stateA, pw, FAST_KDF);
    const exported = await exportBackupV6(stateA, createdA.hierarchy, pw, FAST_KDF);
    createdA.hierarchy.wipe();

    expect(inspectEnvelope(exported.backupKitText).format).toBe("V6_BACKUP");

    // Erase all application storage cleanly (Device B blank browser profile)
    localStorage.clear();

    const restoredB = await importBackupV6(exported.backupKitText, pw);
    expect(restoredB.state.entropy).toBe(stateA.entropy);
    expect(restoredB.state.configs).toEqual(stateA.configs);
    expect(restoredB.state.notes).toEqual(stateA.notes);
    expect(restoredB.state.contacts).toEqual(stateA.contacts);
    expect(restoredB.state.locker[0].key).toBe(stateA.locker[0].key);
    restoredB.hierarchy.wipe();
  });

  it("rejects incorrect password, corrupted backup tokens, modified headers, and VAULT-mode blobs", async () => {
    const pw = utf8Encode("BackupSecurityPass!");
    const created = await VaultStorageV6.createNewVault(makeState(), pw, FAST_KDF);
    const exported = await exportBackupV6(makeState(), created.hierarchy, pw, FAST_KDF);
    created.hierarchy.wipe();

    // Incorrect password
    await expect(importBackupV6(exported.backupKitText, utf8Encode("WrongBackupPass!"))).rejects.toThrow();

    // Truncated bytes
    await expect(importBackupV6(exported.bytes.slice(0, 70), pw)).rejects.toThrow();

    // Modified header
    const tamperedHeader = new Uint8Array(exported.bytes);
    tamperedHeader[20] ^= 0x44;
    await expect(importBackupV6(tamperedHeader, pw)).rejects.toThrow();

    // Passing a VAULT mode blob directly to importBackupV6 must fail mode check
    await expect(importBackupV6(created.blob, pw)).rejects.toThrow(/Envelope mode mismatch/i);
  });
});
