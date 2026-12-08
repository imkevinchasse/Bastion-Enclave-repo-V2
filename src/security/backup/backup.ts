/**
 * BASTION ENCLAVE V6 :: DEVICE-INDEPENDENT BACKUP & RESTORE
 *
 * Fixes V5 backup/restore device-secret mismatch:
 * - Explicit `EnvelopeMode.BACKUP` format.
 * - Zero dependency on originating device storage (`localStorage` or `IndexedDB`).
 * - Full header AAD authentication + strict KDF parameter bounds before running Argon2id.
 */

import { VaultState } from "../../../types";
import { Argon2idParams, DEFAULT_ARGON2ID_PARAMS, EnvelopeMode } from "../protocol/constants";
import { V6EnvelopeHeader } from "../protocol/envelope";
import { VaultKeyHierarchy } from "../keys/hierarchy";
import { SecurityEnforcementService } from "../integrity/enforcement";
import {
  normalizeEnvelopeBytes,
  UnpackedVaultV6,
  VaultStorageV6,
} from "./vaultStorage";

export interface BackupExportResult {
  blob: string;
  bytes: Uint8Array;
  header: V6EnvelopeHeader;
  backupKitText: string;
}

/**
 * Exports a portable, device-independent authenticated V6 backup.
 * Encrypted under `BackupWrapKey` (HKDF-derived from VMK) with a fresh `backup-argon2id` KeySlot.
 */
export async function exportBackupV6(
  state: VaultState,
  hierarchy: VaultKeyHierarchy,
  passwordBytes: Uint8Array,
  kdfParams: Argon2idParams = DEFAULT_ARGON2ID_PARAMS
): Promise<BackupExportResult> {
  SecurityEnforcementService.assertSensitiveOperationAuthorized("backup_export", hierarchy.vaultId);
  const backupSlot = await hierarchy.wrapVmkWithPassword(
    passwordBytes,
    kdfParams,
    "backup-argon2id",
    "Portable Backup Key"
  );

  const packed = await VaultStorageV6.packWithHierarchy(state, hierarchy, [backupSlot], {
    mode: EnvelopeMode.BACKUP,
    kdfParams,
  });

  const exportedAt = new Date().toISOString();
  const backupKitText = [
    "============================================================",
    "BASTION SECURE VAULT :: SOVEREIGN-V6 PORTABLE BACKUP KIT",
    "============================================================",
    `Exported: ${exportedAt}`,
    `Vault ID: ${hierarchy.vaultId}`,
    `Generation: v${state.version}`,
    `KDF: Argon2id (${kdfParams.memorySizeKiB} KiB, t=${kdfParams.iterations}, p=${kdfParams.parallelism})`,
    "Cipher: AES-256-GCM (AAD Authenticated Header)",
    "",
    "[2] VAULT TOKEN (ENCRYPTED)",
    "------------------------------------------------------------",
    packed.blob,
    "------------------------------------------------------------",
    "This backup is 100% device-independent. Restore on any Bastion",
    "V6 client using this file and your Master Password.",
    "============================================================",
  ].join("\n");

  return {
    blob: packed.blob,
    bytes: packed.bytes,
    header: packed.header,
    backupKitText,
  };
}

/**
 * Imports and verifies a portable V6 backup on any device.
 * Validates envelope magic, version, mode=BACKUP, cipher/KDF IDs, KDF DoS bounds,
 * KeySlot unwrap, AAD tag, frame bounds, and VaultState schema.
 */
export async function importBackupV6(
  backupInput: string | Uint8Array,
  passwordBytes: Uint8Array
): Promise<UnpackedVaultV6> {
  if (typeof backupInput === "string" && backupInput.trim().length === 0) {
    throw new Error("Invalid backup: backup content is empty.");
  }
  if (backupInput instanceof Uint8Array && backupInput.length === 0) {
    throw new Error("Invalid backup: backup file is empty.");
  }
  if (!passwordBytes || passwordBytes.length === 0) {
    throw new Error("Incorrect password: password cannot be empty.");
  }
  const rawBytes = normalizeEnvelopeBytes(backupInput);
  return VaultStorageV6.unpackWithPassword(rawBytes, passwordBytes, EnvelopeMode.BACKUP);
}
