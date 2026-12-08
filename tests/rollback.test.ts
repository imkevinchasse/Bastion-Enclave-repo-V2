import { describe, it, expect, beforeEach } from "vitest";
import {
  ARGON2ID_BOUNDS,
  Argon2idParams,
  exportBackupV6,
  RollbackProtectionService,
  SecurityEnforcementError,
  SecurityEnforcementService,
  utf8Encode,
  VaultStorageV6,
} from "../src/security";
import { VaultState } from "../types";

const FAST_KDF: Argon2idParams = {
  memorySizeKiB: ARGON2ID_BOUNDS.MIN_MEMORY_KIB,
  iterations: 1,
  parallelism: 1,
  hashLength: 32,
};

function makeState(version = 1): VaultState {
  return {
    entropy: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    configs: [],
    notes: [],
    contacts: [],
    locker: [],
    version,
    highWaterMarkVersion: version,
    lastModified: 1700000000,
  };
}

describe("6. External Monotonic Rollback Protection & State Enforcement", () => {
  const vaultId = "vault-rollback-test-001";

  beforeEach(async () => {
    localStorage.clear();
    SecurityEnforcementService.resetAll();
    await RollbackProtectionService.clearAnchor(vaultId);
  });

  it("records accepted generations externally, detects downgrades (confirmed), and blocks lower writes", async () => {
    await RollbackProtectionService.recordAcceptedVersion(vaultId, 1, "0011223344556677");
    await RollbackProtectionService.recordAcceptedVersion(vaultId, 5, "0011223344556677");

    const okReport = await RollbackProtectionService.checkVersion(vaultId, 5);
    expect(okReport.rollbackState).toBe("verified");
    expect(okReport.rollbackDetected).toBe(false);
    expect(okReport.anchorTampered).toBe(false);
    expect(okReport.knownMaxGeneration).toBe(5);
    expect(okReport.honestDisclosure.toLowerCase()).toContain("best-effort");

    // Restoring an older generation triggers confirmed rollback detection
    const downgradeReport = await RollbackProtectionService.checkVersion(vaultId, 3);
    expect(downgradeReport.rollbackState).toBe("confirmed");
    expect(downgradeReport.rollbackDetected).toBe(true);
    expect(downgradeReport.knownMaxGeneration).toBe(5);
    expect(downgradeReport.presentedGeneration).toBe(3);

    // Overwriting external anchor with lower generation must be blocked
    await expect(
      RollbackProtectionService.recordAcceptedVersion(vaultId, 3, "0011223344556677")
    ).rejects.toThrow(/Rollback blocked/i);
  });

  it("detects HMAC tampering and HMAC-stripping attacks -> recovery_required", async () => {
    await RollbackProtectionService.recordAcceptedVersion(vaultId, 4, "aabbccddeeff0011");

    const key = `bastion_v6_anchor_${vaultId}`;
    const raw = localStorage.getItem(key);
    expect(raw).toBeTruthy();

    // 1. Modify generation without updating HMAC
    const tampered = JSON.parse(raw!);
    tampered.maxGeneration = 1;
    localStorage.setItem(key, JSON.stringify(tampered));

    const report = await RollbackProtectionService.checkVersion(vaultId, 4);
    expect(report.anchorTampered).toBe(true);
    expect(report.rollbackState).toBe("recovery_required");

    // 2. Strip hmacHex field entirely -> must STILL detect tampering!
    const stripped = JSON.parse(raw!);
    delete stripped.hmacHex;
    localStorage.setItem(key, JSON.stringify(stripped));

    const strippedReport = await RollbackProtectionService.checkVersion(vaultId, 4);
    expect(strippedReport.anchorTampered).toBe(true);
    expect(strippedReport.rollbackState).toBe("recovery_required");
  });

  it("marks split IndexedDB vs localStorage anchor deletion as suspected and blocks writes until recovery resolution", async () => {
    await RollbackProtectionService.recordAcceptedVersion(vaultId, 3, "0011223344556677");

    // Simulate partial deletion of localStorage mirror while IndexedDB anchor persists
    localStorage.removeItem(`bastion_v6_anchor_${vaultId}`);

    const suspected = await RollbackProtectionService.checkVersion(vaultId, 3);
    expect(suspected.rollbackState).toBe("suspected");

    // Normal writes and anchor overwrites are blocked in restricted state
    await expect(
      RollbackProtectionService.recordAcceptedVersion(vaultId, 4, "0011223344556677")
    ).rejects.toThrow(SecurityEnforcementError);

    // Explicit user-authorized recovery re-anchoring restores `verified`
    await RollbackProtectionService.resolveRollbackWithRecovery(
      vaultId,
      3,
      "0011223344556677",
      { recoveryAuthorized: true, method: "explicit_user_reanchor" }
    );
    const resolved = await RollbackProtectionService.checkVersion(vaultId, 3);
    expect(resolved.rollbackState).toBe("verified");
  });

  it("blocks direct VaultStorageV6 writes, key rotations, and backup exports while rollback is unresolved", async () => {
    const pw = utf8Encode("RollbackGatePass!");
    const created = await VaultStorageV6.createNewVault(makeState(5), pw, FAST_KDF);
    const vId = created.hierarchy.vaultId;

    await RollbackProtectionService.recordAcceptedVersion(vId, 5, created.hierarchy.keyIdHex);

    // Trigger confirmed rollback on vId (presenting older generation v2)
    const check = await RollbackProtectionService.checkVersion(vId, 2);
    expect(check.rollbackState).toBe("confirmed");

    // Direct write / pack must throw SecurityEnforcementError
    await expect(
      VaultStorageV6.packWithHierarchy(makeState(2), created.hierarchy, created.header.metadata.keySlots, {
        kdfParams: FAST_KDF,
      })
    ).rejects.toThrow(SecurityEnforcementError);

    // Direct password rotation & VMK rotation must throw
    await expect(
      VaultStorageV6.rotatePassword(created.blob, pw, utf8Encode("NewPass!"), FAST_KDF)
    ).rejects.toThrow(SecurityEnforcementError);
    await expect(
      VaultStorageV6.rotateVaultMasterKey(created.blob, pw, utf8Encode("NewPass!"), FAST_KDF)
    ).rejects.toThrow(SecurityEnforcementError);

    // Direct backup export must throw
    await expect(
      exportBackupV6(makeState(2), created.hierarchy, pw, FAST_KDF)
    ).rejects.toThrow(SecurityEnforcementError);

    // Explicitly resolve via recovery workflow -> operations resume cleanly
    await RollbackProtectionService.resolveRollbackWithRecovery(vId, 5, created.hierarchy.keyIdHex, {
      recoveryAuthorized: true,
      method: "backup_restore",
    });
    const packed = await VaultStorageV6.packWithHierarchy(
      makeState(5),
      created.hierarchy,
      created.header.metadata.keySlots,
      { kdfParams: FAST_KDF }
    );
    expect(packed.header.vaultGeneration).toBe(5);
    created.hierarchy.wipe();
    await RollbackProtectionService.clearAnchor(vId);
  });
});
