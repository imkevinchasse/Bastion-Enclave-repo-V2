import { describe, it, expect } from "vitest";
import {
  ARGON2ID_BOUNDS,
  Argon2idParams,
  EnvelopeMode,
  RollbackProtectionService,
  VaultStorageV6,
  encodeV6Header,
  exportBackupV6,
  importBackupV6,
  inspectEnvelope,
  randomBytes,
  utf8Encode,
} from "../src/security";
import { ResonanceEngine } from "../services/cryptoService";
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
    locker: [],
    version: 4,
    highWaterMarkVersion: 4,
    lastModified: 1700001000,
  };
}

describe("3. Portable Backup & Cross-Device Restore Lifecycle", () => {
  it("completes the full 10-step create -> populate -> export -> wipe -> restore -> update -> re-export lifecycle", async () => {
    const pw = utf8Encode("CrossDevice-Portable-Pass!");
    const stateA = makeState();
    const rawDocument = utf8Encode("TOP SECRET RECOVERY MANIFEST :: SOVEREIGN V6");
    const bound = await ResonanceEngine.bind(rawDocument, "manifest.txt", "text/plain");
    stateA.locker.push(bound.resonance);

    // Step 1-2: Create V6 vault with populated records & locker entry
    localStorage.setItem("bastion_device_secret", "deadbeef".repeat(8));
    const createdA = await VaultStorageV6.createNewVault(stateA, pw, FAST_KDF);
    localStorage.setItem("BASTION_VAULT", createdA.blob);

    // Step 3: Export portable encrypted backup
    const exported1 = await exportBackupV6(stateA, createdA.hierarchy, pw, FAST_KDF);
    expect(inspectEnvelope(exported1.backupKitText).format).toBe("V6_BACKUP");

    // Step 4-5: Close session, wipe hierarchy, clear browser storage & rollback anchors
    const vaultId = createdA.hierarchy.vaultId;
    createdA.hierarchy.wipe();
    localStorage.clear();
    await RollbackProtectionService.clearAnchor(vaultId);

    // Step 6: Restore backup on Device A (now blank)
    const restoredA = await importBackupV6(exported1.backupKitText, pw);
    expect(restoredA.state.entropy).toBe(stateA.entropy);
    expect(restoredA.state.configs).toEqual(stateA.configs);
    expect(restoredA.state.notes).toEqual(stateA.notes);
    expect(restoredA.state.contacts).toEqual(stateA.contacts);
    expect(restoredA.state.locker[0].key).toBe(bound.resonance.key);
    expect(restoredA.state.locker[0].hash).toBe(bound.resonance.hash);
    restoredA.hierarchy.wipe();

    // Step 7-8: Simulate Device B (fresh profile) restoring the exact same backup & resolving Locker file
    localStorage.clear();
    const restoredB = await importBackupV6(exported1.backupKitText, pw);
    const resolvedBytes = await ResonanceEngine.resolve(bound.artifact, restoredB.state.locker[0]);
    expect(Array.from(resolvedBytes)).toEqual(Array.from(rawDocument));

    // Step 9: Update restored vault on Device B, increment generation, and re-pack
    const updatedStateB: VaultState = {
      ...restoredB.state,
      notes: [
        ...restoredB.state.notes,
        { id: "n-2", title: "Device B Addition", content: "Updated after restore", updatedAt: 1700002000 },
      ],
      version: restoredB.state.version + 1,
      highWaterMarkVersion: restoredB.state.version + 1,
      lastModified: 1700002000,
    };
    const slotB = await restoredB.hierarchy.wrapVmkWithPassword(pw, FAST_KDF, "password-argon2id", "Primary Password");
    const packedB = await VaultStorageV6.packWithHierarchy(updatedStateB, restoredB.hierarchy, [slotB], {
      mode: EnvelopeMode.VAULT,
      kdfParams: FAST_KDF,
    });
    expect(inspectEnvelope(packedB.blob).vaultGeneration).toBe(5);

    // Step 10: Re-export updated vault and restore cleanly a third time
    const exported2 = await exportBackupV6(updatedStateB, restoredB.hierarchy, pw, FAST_KDF);
    restoredB.hierarchy.wipe();
    localStorage.clear();

    const restoredC = await importBackupV6(exported2.backupKitText, pw);
    expect(restoredC.state.version).toBe(5);
    expect(restoredC.state.notes).toHaveLength(2);
    expect(restoredC.state.notes[1].title).toBe("Device B Addition");
    expect(restoredC.state.locker[0].key).toBe(bound.resonance.key);
    restoredC.hierarchy.wipe();
  });

  it("supports exporting a portable backup from a WebAuthn PRF-unlocked session", async () => {
    const pw = utf8Encode("PrimaryVaultPass!");
    const backupPw = utf8Encode("PortableExportPass!");
    const prfSecret = randomBytes(32);
    const credIdB64 = "Y3JlZC1pZC1wcmYtdGVzdA==";
    const state = makeState();

    const created = await VaultStorageV6.createNewVault(state, pw, FAST_KDF);
    const pwdSlot = created.header.metadata.keySlots[0];
    const prfSlot = await created.hierarchy.wrapVmkWithPrf(prfSecret, credIdB64, "YubiKey 5");
    const packed = await VaultStorageV6.packWithHierarchy(state, created.hierarchy, [pwdSlot, prfSlot], {
      mode: EnvelopeMode.VAULT,
      kdfParams: FAST_KDF,
    });
    created.hierarchy.wipe();

    // Unlock using WebAuthn PRF (without password) and export portable V6 backup
    const prfUnlocked = await VaultStorageV6.unpackWithPrf(packed.blob, credIdB64, prfSecret);
    const exported = await exportBackupV6(prfUnlocked.state, prfUnlocked.hierarchy, backupPw, FAST_KDF);
    prfUnlocked.hierarchy.wipe();

    // Restore on a fresh device using the portable backup password
    localStorage.clear();
    const restored = await importBackupV6(exported.backupKitText, backupPw);
    expect(restored.state.entropy).toBe(state.entropy);
    expect(restored.state.configs).toEqual(state.configs);
    restored.hierarchy.wipe();
  });

  it("never overwrites an existing local vault on failed restore and throws explicit diagnostics", async () => {
    const pw = utf8Encode("BackupSecurityPass!");
    const state = makeState();
    const created = await VaultStorageV6.createNewVault(state, pw, FAST_KDF);
    const exported = await exportBackupV6(state, created.hierarchy, pw, FAST_KDF);
    created.hierarchy.wipe();

    // Existing valid local vault must stay untouched if restore attempts fail
    localStorage.setItem("BASTION_VAULT", created.blob);

    // 1. Incorrect password
    await expect(
      importBackupV6(exported.backupKitText, utf8Encode("WrongBackupPass!"))
    ).rejects.toThrow(/Incorrect password/i);

    // 2. Empty backup & empty password
    await expect(importBackupV6("", pw)).rejects.toThrow(/Invalid backup/i);
    await expect(importBackupV6(exported.backupKitText, new Uint8Array(0))).rejects.toThrow(/password/i);

    // 3. Truncated / corrupted bytes
    await expect(importBackupV6(exported.bytes.slice(0, 70), pw)).rejects.toThrow();

    // 4. Unsupported future version (V7)
    const futureBytes = new Uint8Array(exported.bytes);
    futureBytes[4] = 7;
    await expect(importBackupV6(futureBytes, pw)).rejects.toThrow(/Unsupported future protocol version V7/i);

    // 5. Unsupported legacy version (V4)
    const legacyV4 = new Uint8Array(exported.bytes);
    legacyV4[4] = 4;
    await expect(importBackupV6(legacyV4, pw)).rejects.toThrow(/Unsupported legacy protocol version V4/i);

    // 6. Malformed metadata (corrupt JSON length / contents)
    const badHeaderBytes = encodeV6Header({
      ...exported.header,
      metadata: { ...exported.header.metadata },
    });
    const corruptMetaPayload = new Uint8Array(badHeaderBytes.length + 32);
    corruptMetaPayload.set(badHeaderBytes, 0);
    corruptMetaPayload[64] = 0x7b; // '{'
    corruptMetaPayload[65] = 0xff; // invalid UTF-8 in metadata JSON
    await expect(importBackupV6(corruptMetaPayload, pw)).rejects.toThrow(/Invalid metadata/i);

    // 7. Modified header / AAD authentication failure
    const tamperedHeader = new Uint8Array(exported.bytes);
    tamperedHeader[20] ^= 0x44;
    await expect(importBackupV6(tamperedHeader, pw)).rejects.toThrow(/Authentication failed/i);

    // 8. Mode mismatch (VAULT blob passed to backup restore)
    await expect(importBackupV6(created.blob, pw)).rejects.toThrow(/Envelope mode mismatch/i);

    // Verify existing localStorage vault was never modified
    expect(localStorage.getItem("BASTION_VAULT")).toBe(created.blob);
  });
});
