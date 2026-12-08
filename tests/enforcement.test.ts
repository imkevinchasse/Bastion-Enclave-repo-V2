import { describe, it, expect, beforeEach, afterEach } from "vitest";
import {
  ARGON2ID_BOUNDS,
  Argon2idParams,
  DEFAULT_ARGON2ID_PARAMS,
  DeviceTrustService,
  EnvelopeMode,
  exportBackupV6,
  migrateV5ToV6,
  RecoveryService,
  SecurityEnforcementError,
  SecurityEnforcementService,
  utf8Encode,
  validateArgon2idParams,
  VaultStorageV6,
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
    entropy: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    configs: [
      {
        id: "cfg-enf-1",
        name: "vault.test",
        username: "alice",
        version: 1,
        length: 20,
        useSymbols: true,
        category: "login",
        updatedAt: 1700000000,
      },
    ],
    notes: [],
    contacts: [],
    locker: [],
    version: 1,
    highWaterMarkVersion: 1,
    lastModified: 1700000000,
  };
}

describe("11. Adversarial Runtime Integrity Enforcement, KDF Bounds & Interrupted Operation Recovery", () => {
  const originalGetRandomValues = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
  const originalEncrypt = globalThis.crypto.subtle.encrypt.bind(globalThis.crypto.subtle);

  beforeEach(async () => {
    localStorage.clear();
    SecurityEnforcementService.resetAll();
    await RecoveryService.clearAllRecoveryState();
    await DeviceTrustService.revokeDeviceSoftwareKeys();
  });

  afterEach(() => {
    Object.defineProperty(globalThis.crypto, "getRandomValues", {
      value: originalGetRandomValues,
      configurable: true,
    });
    Object.defineProperty(globalThis.crypto.subtle, "encrypt", {
      value: originalEncrypt,
      configurable: true,
    });
    SecurityEnforcementService.resetAll();
  });

  it("blocks direct service operations when runtime integrity fails (watchdog injection or monkey-patched WebCrypto) and recovers after reevaluation", async () => {
    const pw = utf8Encode("EnforcementTestPass!");
    const created = await VaultStorageV6.createNewVault(makeState(), pw, FAST_KDF);

    // 1. Simulate runtime watchdog critical third-party script injection
    SecurityEnforcementService.reportWatchdogAlert(
      "Unauthorized runtime script injection detected: https://evil.example/inject.js",
      "critical"
    );

    const decision = SecurityEnforcementService.authorizeSensitiveOperation("vault_write", created.hierarchy.vaultId);
    expect(decision.allowed).toBe(false);
    expect(decision.state).toBe("blocked");

    await expect(VaultStorageV6.createNewVault(makeState(), pw, FAST_KDF)).rejects.toThrow(SecurityEnforcementError);
    await expect(VaultStorageV6.unpackWithPassword(created.blob, pw)).rejects.toThrow(SecurityEnforcementError);
    await expect(
      VaultStorageV6.packWithHierarchy(makeState(), created.hierarchy, created.header.metadata.keySlots, {
        kdfParams: FAST_KDF,
      })
    ).rejects.toThrow(SecurityEnforcementError);
    await expect(
      VaultStorageV6.rotatePassword(created.blob, pw, utf8Encode("NewPass!"), FAST_KDF)
    ).rejects.toThrow(SecurityEnforcementError);
    await expect(
      VaultStorageV6.rotateVaultMasterKey(created.blob, pw, utf8Encode("NewPass!"), FAST_KDF)
    ).rejects.toThrow(SecurityEnforcementError);
    await expect(exportBackupV6(makeState(), created.hierarchy, pw, FAST_KDF)).rejects.toThrow(SecurityEnforcementError);
    await expect(RecoveryService.setupRecovery(makeState().entropy)).rejects.toThrow(SecurityEnforcementError);

    // Re-evaluating when environment is clean restores operation access
    SecurityEnforcementService.reevaluate();
    expect(SecurityEnforcementService.authorizeSensitiveOperation("vault_unlock").allowed).toBe(true);

    // 2. Simulate monkey-patched crypto.subtle.encrypt
    Object.defineProperty(globalThis.crypto.subtle, "encrypt", {
      value: async () => new ArrayBuffer(0),
      configurable: true,
    });

    await expect(VaultStorageV6.unpackWithPassword(created.blob, pw)).rejects.toThrow(SecurityEnforcementError);
    await expect(exportBackupV6(makeState(), created.hierarchy, pw, FAST_KDF)).rejects.toThrow(SecurityEnforcementError);

    // Re-evaluating BEFORE restoring native encrypt must stay blocked
    SecurityEnforcementService.reevaluate();
    expect(SecurityEnforcementService.getState().state).toBe("blocked");

    // Restore WebCrypto -> reevaluate passes
    Object.defineProperty(globalThis.crypto.subtle, "encrypt", {
      value: originalEncrypt,
      configurable: true,
    });
    SecurityEnforcementService.reevaluate();
    const unlocked = await VaultStorageV6.unpackWithPassword(created.blob, pw);
    expect(unlocked.state.configs).toHaveLength(1);
    unlocked.hierarchy.wipe();
    created.hierarchy.wipe();
  });

  it("enforces strict Argon2id parameter bounds against NaN, negative, oversized, zero, and malformed objects", () => {
    expect(() => validateArgon2idParams(DEFAULT_ARGON2ID_PARAMS)).not.toThrow();

    const invalidCases: Array<Partial<Argon2idParams>> = [
      { memorySizeKiB: NaN, iterations: 1, parallelism: 1, hashLength: 32 },
      { memorySizeKiB: -1, iterations: 1, parallelism: 1, hashLength: 32 },
      { memorySizeKiB: 0, iterations: 1, parallelism: 1, hashLength: 32 },
      { memorySizeKiB: ARGON2ID_BOUNDS.MAX_MEMORY_KIB + 1024, iterations: 1, parallelism: 1, hashLength: 32 },
      { memorySizeKiB: ARGON2ID_BOUNDS.MIN_MEMORY_KIB, iterations: 0, parallelism: 1, hashLength: 32 },
      { memorySizeKiB: ARGON2ID_BOUNDS.MIN_MEMORY_KIB, iterations: ARGON2ID_BOUNDS.MAX_ITERATIONS + 1, parallelism: 1, hashLength: 32 },
      { memorySizeKiB: ARGON2ID_BOUNDS.MIN_MEMORY_KIB, iterations: 1, parallelism: 0, hashLength: 32 },
      { memorySizeKiB: ARGON2ID_BOUNDS.MIN_MEMORY_KIB, iterations: 1, parallelism: ARGON2ID_BOUNDS.MAX_PARALLELISM + 1, hashLength: 32 },
      { memorySizeKiB: ARGON2ID_BOUNDS.MIN_MEMORY_KIB, iterations: 1, parallelism: 1, hashLength: 16 },
    ];

    for (const c of invalidCases) {
      expect(() => validateArgon2idParams(c as Argon2idParams)).toThrow();
    }
    expect(() => validateArgon2idParams(null as unknown as Argon2idParams)).toThrow();
  });

  it("leaves prior vault state untouched if V5 migration or key rotation is interrupted or rejected", async () => {
    const pw = utf8Encode("InterruptedOpPass!");
    const created = await VaultStorageV6.createNewVault(makeState(), pw, FAST_KDF);
    created.hierarchy.wipe();

    // Failed rotation (short/wrong auth or wrong password) leaves original V6 blob valid and unchanged
    await expect(
      VaultStorageV6.rotateVaultMasterKey(created.blob, utf8Encode("WrongPass!"), utf8Encode("NewPass!"), FAST_KDF)
    ).rejects.toThrow();

    const verified = await VaultStorageV6.unpackWithPassword(created.blob, pw, EnvelopeMode.VAULT);
    expect(verified.state.version).toBe(1);
    verified.hierarchy.wipe();

    // Corrupted legacy V5 migration fails without corrupting caller storage
    await expect(migrateV5ToV6("not-a-valid-v5-blob", pw, FAST_KDF)).rejects.toThrow();
  });

  it("enforces fail-closed posture across direct service calls on suspected/tampered rollback and interrupted authorization", async () => {
    const pw = utf8Encode("DirectBypassCheck!");
    const created = await VaultStorageV6.createNewVault(makeState(), pw, FAST_KDF);
    const vId = created.hierarchy.vaultId;

    // Simulate unresolved recovery_required rollback state directly on enforcement service
    SecurityEnforcementService.setRollbackStatus(vId, {
      rollbackState: "recovery_required",
      rollbackDetected: false,
      anchorTampered: true,
      reason: "Simulated anchor tampering",
    });

    await expect(
      VaultStorageV6.rotatePassword(created.blob, pw, utf8Encode("ChangedPass!"), FAST_KDF)
    ).rejects.toThrow(SecurityEnforcementError);

    await expect(
      VaultStorageV6.rotateVaultMasterKey(created.blob, pw, utf8Encode("ChangedPass!"), FAST_KDF)
    ).rejects.toThrow(SecurityEnforcementError);

    await expect(exportBackupV6(makeState(), created.hierarchy, pw, FAST_KDF)).rejects.toThrow(
      SecurityEnforcementError
    );

    // Unlocking still succeeds for read-only inspection without changing blocked mutation posture
    const inspect = await VaultStorageV6.unpackWithPassword(created.blob, pw, EnvelopeMode.VAULT);
    expect(inspect.state.version).toBe(1);
    expect(SecurityEnforcementService.getRollbackState(vId)).toBe("recovery_required");
    inspect.hierarchy.wipe();
    created.hierarchy.wipe();
  });
});

