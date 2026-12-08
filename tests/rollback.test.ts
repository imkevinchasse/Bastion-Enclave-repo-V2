import { describe, it, expect, beforeEach } from "vitest";
import {
  ARGON2ID_BOUNDS,
  Argon2idParams,
  DeviceTrustService,
  EnvelopeMode,
  exportBackupV6,
  RecoveryService,
  RollbackAuthorizationToken,
  RollbackProtectionService,
  SecurityEnforcementError,
  SecurityEnforcementService,
  TOTP,
  utf8Encode,
  VaultStorageV6,
} from "../src/security";
import { claimRollbackAuthorizationIssuer } from "../src/security/integrity/rollbackAuth";
import { VaultState } from "../types";

const FAST_KDF: Argon2idParams = {
  memorySizeKiB: ARGON2ID_BOUNDS.MIN_MEMORY_KIB,
  iterations: 1,
  parallelism: 1,
  hashLength: 32,
};

function makeState(
  version = 1,
  entropy = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
): VaultState {
  return {
    entropy,
    configs: [],
    notes: [],
    contacts: [],
    locker: [],
    version,
    highWaterMarkVersion: version,
    lastModified: 1700000000,
  };
}

async function setupVerifiedRecoveryForSeed(seed: string, tsSetup = 1700000000000) {
  const setup = await RecoveryService.setupRecovery(seed);
  const setupCode = await TOTP.getCode(setup.totpSecret, 30, tsSetup);
  await RecoveryService.verifyRecoverySetup(
    setup.shareBackup,
    setup.recoveryCapsule,
    setupCode,
    tsSetup
  );
  return { setup, tsSetup };
}

describe("6. External Monotonic Rollback Protection, Recovery Authorization & Adversarial Resistance", () => {
  const vaultId = "vault-rollback-test-001";
  const defaultSeed = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

  beforeEach(async () => {
    localStorage.clear();
    SecurityEnforcementService.resetAll();
    await RecoveryService.clearAllRecoveryState();
    await DeviceTrustService.revokeDeviceSoftwareKeys();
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

  it("detects HMAC tampering, HMAC-stripping, and IndexedDB anchor corruption -> recovery_required", async () => {
    await RollbackProtectionService.recordAcceptedVersion(vaultId, 4, "aabbccddeeff0011");

    const key = `bastion_v6_anchor_${vaultId}`;
    const raw = localStorage.getItem(key);
    expect(raw).toBeTruthy();

    // 1. Modify generation in localStorage mirror without updating HMAC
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

    // 3. Restore valid localStorage mirror, then corrupt IndexedDB anchor record with mismatched vaultId
    localStorage.setItem(key, raw!);
    await new Promise<void>((resolve, reject) => {
      const req = indexedDB.open("BastionSecurityAnchors", 1);
      req.onsuccess = () => {
        const db = req.result;
        const tx = db.transaction("anchors", "readwrite");
        tx.objectStore("anchors").put({ vaultId: "wrong-vault", maxGeneration: 1 }, vaultId);
        tx.oncomplete = () => {
          db.close();
          resolve();
        };
        tx.onerror = () => {
          db.close();
          reject(tx.error);
        };
      };
      req.onerror = () => reject(req.error);
    });

    const idbCorruptReport = await RollbackProtectionService.checkVersion(vaultId, 4);
    expect(idbCorruptReport.anchorTampered).toBe(true);
    expect(idbCorruptReport.rollbackState).toBe("recovery_required");
  });

  it("marks split IndexedDB vs localStorage anchor deletion as suspected and resolves only with RecoveryService proof", async () => {
    const { setup, tsSetup } = await setupVerifiedRecoveryForSeed(defaultSeed);
    await RollbackProtectionService.recordAcceptedVersion(vaultId, 3, "0011223344556677");

    // Simulate deletion of localStorage mirror while IndexedDB anchor persists
    localStorage.removeItem(`bastion_v6_anchor_${vaultId}`);

    const suspected = await RollbackProtectionService.checkVersion(vaultId, 3);
    expect(suspected.rollbackState).toBe("suspected");

    // Normal writes and anchor overwrites are blocked in restricted state
    await expect(
      RollbackProtectionService.recordAcceptedVersion(vaultId, 4, "0011223344556677")
    ).rejects.toThrow(SecurityEnforcementError);

    // Mint genuine RecoveryService token via Device Factor 1 + Share B + TOTP
    const nextStepMs = tsSetup + 60_000;
    const authToken = await RecoveryService.authorizeRollbackRecoveryWithDeviceAndExternalShare({
      vaultId,
      expectedMasterSeed: defaultSeed,
      trustedGeneration: 3,
      externalShare: setup.shareBackup,
      recoveryCapsule: setup.recoveryCapsule,
      totpCode: await TOTP.getCode(setup.totpSecret, 30, nextStepMs),
      timestampMs: nextStepMs,
    });

    await RollbackProtectionService.resolveRollbackWithRecovery(
      vaultId,
      3,
      "0011223344556677",
      authToken
    );
    const resolved = await RollbackProtectionService.checkVersion(vaultId, 3);
    expect(resolved.rollbackState).toBe("verified");
  });

  it("blocks direct VaultStorageV6 writes, key rotations, and backup exports while rollback is unresolved, resuming only after genuine recovery", async () => {
    const pw = utf8Encode("RollbackGatePass!");
    const created = await VaultStorageV6.createNewVault(makeState(5), pw, FAST_KDF);
    const vId = created.hierarchy.vaultId;

    const { setup, tsSetup } = await setupVerifiedRecoveryForSeed(defaultSeed);
    await RollbackProtectionService.recordAcceptedVersion(vId, 5, created.hierarchy.keyIdHex);

    // Trigger confirmed rollback on vId (simulating older backup/snapshot v2)
    const olderBackup = await VaultStorageV6.packWithHierarchy(
      makeState(2),
      created.hierarchy,
      created.header.metadata.keySlots,
      { mode: EnvelopeMode.BACKUP, kdfParams: FAST_KDF }
    );
    const check = await RollbackProtectionService.checkVersion(vId, olderBackup.header.vaultGeneration);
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

    // Resolve using genuine offline Factor 2 + Factor 3 recovery proof for generation 5
    const token = await RecoveryService.authorizeRollbackRecoveryWithExternalShares({
      vaultId: vId,
      expectedMasterSeed: defaultSeed,
      trustedGeneration: 5,
      shareB: setup.shareBackup,
      shareC: setup.shareCustodian,
      recoveryCapsule: setup.recoveryCapsule,
    });

    await RollbackProtectionService.resolveRollbackWithRecovery(
      vId,
      5,
      created.hierarchy.keyIdHex,
      token
    );
    const packed = await VaultStorageV6.packWithHierarchy(
      makeState(5),
      created.hierarchy,
      created.header.metadata.keySlots,
      { kdfParams: FAST_KDF }
    );
    expect(packed.header.vaultGeneration).toBe(5);

    // Ensure tsSetup unused lint stays satisfied
    expect(tsSetup).toBeGreaterThan(0);
    created.hierarchy.wipe();
    await RollbackProtectionService.clearAnchor(vId);
  });

  it("REGRESSION: rejects caller-invented booleans, clones, replays, wrong vault/generation, expired tokens, and second issuer claims", async () => {
    const pw = utf8Encode("BypassAttemptPass!");
    const v5Vault = await VaultStorageV6.createNewVault(makeState(5), pw, FAST_KDF);
    const vId = v5Vault.hierarchy.vaultId;
    await RollbackProtectionService.recordAcceptedVersion(vId, 5, v5Vault.hierarchy.keyIdHex);

    const { setup, tsSetup } = await setupVerifiedRecoveryForSeed(defaultSeed);

    // Attacker replays/presents an older snapshot (generation v2)
    const report = await RollbackProtectionService.checkVersion(vId, 2);
    expect(report.rollbackState).toBe("confirmed");

    // 1. Unlocked session caller attempts to invent `{ recoveryAuthorized: true }` or primitives
    await expect(
      RollbackProtectionService.resolveRollbackWithRecovery(
        vId,
        2,
        v5Vault.hierarchy.keyIdHex,
        { recoveryAuthorized: true, method: "explicit_user_reanchor" } as any
      )
    ).rejects.toThrow(/recovery authorization token|caller-invented/i);

    await expect(
      RollbackProtectionService.resolveRollbackWithRecovery(vId, 2, v5Vault.hierarchy.keyIdHex, null as any)
    ).rejects.toThrow(/recovery authorization token/i);

    // 2. Direct claim of issuer channel a second time must throw
    expect(() => claimRollbackAuthorizationIssuer()).toThrow(/already been claimed/i);

    // 3. Recovery for a DIFFERENT seed trying to authorize target vault must fail inside RecoveryService
    const otherSeed = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    await expect(
      RecoveryService.authorizeRollbackRecoveryWithExternalShares({
        vaultId: vId,
        expectedMasterSeed: otherSeed,
        trustedGeneration: 2,
        shareB: setup.shareBackup,
        shareC: setup.shareCustodian,
        recoveryCapsule: setup.recoveryCapsule,
      })
    ).rejects.toThrow(/does not match target vault identity/i);

    // Mint genuine token bound to (vId, v2)
    const validToken = await RecoveryService.authorizeRollbackRecoveryWithExternalShares({
      vaultId: vId,
      expectedMasterSeed: defaultSeed,
      trustedGeneration: 2,
      shareB: setup.shareBackup,
      shareC: setup.shareCustodian,
      recoveryCapsule: setup.recoveryCapsule,
    });

    // 4. Cloned/serialized copy of genuine token must fail object-identity WeakMap check
    const clonedToken: RollbackAuthorizationToken = { ...validToken };
    await expect(
      RollbackProtectionService.resolveRollbackWithRecovery(vId, 2, v5Vault.hierarchy.keyIdHex, clonedToken)
    ).rejects.toThrow(/forged|Unrecognized/i);

    // 5. Cross-vault misuse of valid token must fail without consuming for valid vault (or reject cleanly)
    await expect(
      RollbackProtectionService.resolveRollbackWithRecovery(
        "different-vault-id",
        2,
        v5Vault.hierarchy.keyIdHex,
        validToken
      )
    ).rejects.toThrow(/vault mismatch/i);

    // 6. Generation mismatch misuse of valid token must fail
    await expect(
      RollbackProtectionService.resolveRollbackWithRecovery(vId, 4, v5Vault.hierarchy.keyIdHex, validToken)
    ).rejects.toThrow(/generation mismatch/i);

    // 7. Expired valid token must fail
    const expiredToken = await RecoveryService.authorizeRollbackRecoveryWithExternalShares({
      vaultId: vId,
      expectedMasterSeed: defaultSeed,
      trustedGeneration: 2,
      shareB: setup.shareBackup,
      shareC: setup.shareCustodian,
      recoveryCapsule: setup.recoveryCapsule,
    });
    await expect(
      RollbackProtectionService.resolveRollbackWithRecovery(
        vId,
        2,
        v5Vault.hierarchy.keyIdHex,
        expiredToken,
        expiredToken.expiresAt + 1000
      )
    ).rejects.toThrow(/expired/i);

    // 8. Genuine token succeeds once, and immediate replay MUST fail
    await expect(
      RollbackProtectionService.resolveRollbackWithRecovery(vId, 2, v5Vault.hierarchy.keyIdHex, validToken)
    ).resolves.toMatchObject({ vaultId: vId, maxGeneration: 2 });

    await expect(
      RollbackProtectionService.resolveRollbackWithRecovery(vId, 2, v5Vault.hierarchy.keyIdHex, validToken)
    ).rejects.toThrow(/already been used|replay/i);

    expect(tsSetup).toBeGreaterThan(0);
    v5Vault.hierarchy.wipe();
    await RollbackProtectionService.clearAnchor(vId);
  });

  it("blocks rollback authorization when RecoveryMeta in BastionRecoveryDB is tampered", async () => {
    const pw = utf8Encode("TamperedMetaPass!");
    const v5Vault = await VaultStorageV6.createNewVault(makeState(5), pw, FAST_KDF);
    const vId = v5Vault.hierarchy.vaultId;
    await RollbackProtectionService.recordAcceptedVersion(vId, 5, v5Vault.hierarchy.keyIdHex);
    const { setup, tsSetup } = await setupVerifiedRecoveryForSeed(defaultSeed);

    await RollbackProtectionService.checkVersion(vId, 2);

    // Tamper RecoveryMeta hmacHex inside BastionRecoveryDB
    await new Promise<void>((resolve, reject) => {
      const req = indexedDB.open("BastionRecoveryDB", 1);
      req.onsuccess = () => {
        const db = req.result;
        const tx = db.transaction("factors", "readwrite");
        const store = tx.objectStore("factors");
        const getReq = store.get("recovery_meta");
        getReq.onsuccess = () => {
          const rec = getReq.result;
          store.put({ ...rec, hmacHex: "00".repeat(32) }, "recovery_meta");
        };
        tx.oncomplete = () => { db.close(); resolve(); };
        tx.onerror = () => { db.close(); reject(tx.error); };
      };
      req.onerror = () => reject(req.error);
    });

    await expect(
      RecoveryService.authorizeRollbackRecoveryWithDeviceAndExternalShare({
        vaultId: vId,
        expectedMasterSeed: defaultSeed,
        trustedGeneration: 2,
        externalShare: setup.shareBackup,
        recoveryCapsule: setup.recoveryCapsule,
        totpCode: await TOTP.getCode(setup.totpSecret, 30, tsSetup + 60_000),
        timestampMs: tsSetup + 60_000,
      })
    ).rejects.toThrow(/HMAC verification/i);

    await expect(
      RecoveryService.authorizeRollbackRecoveryWithExternalShares({
        vaultId: vId,
        expectedMasterSeed: defaultSeed,
        trustedGeneration: 2,
        shareB: setup.shareBackup,
        shareC: setup.shareCustodian,
        recoveryCapsule: setup.recoveryCapsule,
      })
    ).rejects.toThrow(/HMAC verification/i);

    v5Vault.hierarchy.wipe();
    await RollbackProtectionService.clearAnchor(vId);
  });
});

