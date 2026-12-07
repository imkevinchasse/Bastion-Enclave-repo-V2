/**
 * BASTION ENCLAVE V6 :: INDEPENDENT MULTI-FACTOR RECOVERY ARCHITECTURE
 *
 * Fixes V5 co-location defect:
 * - Previously, Share A, TOTP Secret, Share C, and Recovery Capsule were all saved in
 *   the same `localStorage`, giving a browser-storage attacker immediate access.
 *
 * V6 Factor Separation (2-of-3 Threshold over F_p):
 * - Factor 1 (Device-Bound Share A): Encrypted under non-extractable IndexedDB key
 *   (best-effort browser-profile binding). Never stored in plaintext.
 * - Factor 2 (Offline Backup Share B): Given ONLY to the user for paper/hardware storage.
 *   Never persisted in browser storage.
 * - Factor 3 (Custodian / External Share C): Given ONLY as an exportable custodian shard
 *   (or protected separately offline). NEVER stored in localStorage alongside Share A.
 *
 * Lifecycle & Integrity:
 * - Epoch-versioned capsules + revocation registry (`revokedEpochs`).
 * - Mandatory verification step before marking recovery setup active.
 */

import { CipherAlgId } from "../protocol/constants";
import { aesGcmDecrypt, aesGcmEncrypt } from "../crypto/aead";
import {
  buf2hex,
  hex2buf,
  randomBytes,
  utf8Decode,
  utf8Encode,
  wipeBytes,
} from "../crypto/bytes";
import { DeviceTrustService } from "../keys/deviceTrust";
import { SecretSharer } from "./shamir";
import { TOTP } from "./totp";

const STORAGE_KEYS = {
  DEVICE_SHARE_A: "bastion_v6_device_share_a",
  RECOVERY_META: "bastion_v6_recovery_meta",
  LEGACY_KEYS: ["bastion_share_a", "bastion_totp_secret", "bastion_share_c", "bastion_recovery_capsule"],
} as const;

export interface RecoveryMeta {
  epoch: number;
  verified: boolean;
  createdAt: number;
  revokedEpochs: number[];
  capsuleDigestHex?: string;
}

export interface RecoverySetupOutput {
  epoch: number;
  shareBackup: string; // Factor 2: offline paper/USB backup (not stored in browser)
  shareCustodian: string; // Factor 3: separate custodian / second device (not stored in browser)
  recoveryCapsule: string; // Encrypted seed capsule (user keeps alongside external shares or on disk)
  totpUri: string; // Optional authenticator setup URI for step-up checks
  qrDataUrl: string; // Locally generated QR data URL (zero external requests)
  verified: boolean;
}

interface CapsulePayload {
  v: 6;
  epoch: number;
  seed: string;
}

function readRecoveryMeta(): RecoveryMeta {
  if (typeof localStorage === "undefined") {
    return { epoch: 0, verified: false, createdAt: 0, revokedEpochs: [] };
  }
  const raw = localStorage.getItem(STORAGE_KEYS.RECOVERY_META);
  if (!raw) return { epoch: 0, verified: false, createdAt: 0, revokedEpochs: [] };
  try {
    return JSON.parse(raw) as RecoveryMeta;
  } catch {
    return { epoch: 0, verified: false, createdAt: 0, revokedEpochs: [] };
  }
}

function writeRecoveryMeta(meta: RecoveryMeta): void {
  if (typeof localStorage === "undefined") return;
  localStorage.setItem(STORAGE_KEYS.RECOVERY_META, JSON.stringify(meta));
}

function purgeCoLocatedLegacyRecovery(): void {
  if (typeof localStorage === "undefined") return;
  for (const key of STORAGE_KEYS.LEGACY_KEYS) {
    localStorage.removeItem(key);
  }
}

export class RecoveryService {
  static getMeta(): RecoveryMeta {
    return readRecoveryMeta();
  }

  /**
   * Initializes a fresh 2-of-3 recovery epoch.
   * Factor 1 (Device Share A) is encrypted under the non-extractable IndexedDB device key.
   * Factors 2 & 3 are returned to the caller and NEVER stored in localStorage.
   */
  static async setupRecovery(masterSeed: string): Promise<RecoverySetupOutput> {
    if (!/^[0-9a-fA-F]{64}$/.test(masterSeed.trim())) {
      throw new Error("Master seed must be a valid 64-character hex string");
    }

    // Remove legacy insecure co-located secrets if present
    purgeCoLocatedLegacyRecovery();

    const prevMeta = readRecoveryMeta();
    const nextEpoch = (prevMeta.epoch || 0) + 1;
    const revokedEpochs =
      prevMeta.epoch > 0 && !prevMeta.revokedEpochs.includes(prevMeta.epoch)
        ? [...prevMeta.revokedEpochs, prevMeta.epoch]
        : [...prevMeta.revokedEpochs];

    const rkBytes = randomBytes(32);
    const rkHex = buf2hex(rkBytes);
    const iv = randomBytes(12);
    const aad = utf8Encode(`BASTION_RECOVERY_CAPSULE_V6::epoch:${nextEpoch}`);

    const capsuleJson = JSON.stringify({
      v: 6,
      epoch: nextEpoch,
      seed: masterSeed.trim().toLowerCase(),
    } satisfies CapsulePayload);

    const encryptedCapsule = await aesGcmEncrypt(
      rkBytes,
      utf8Encode(capsuleJson),
      iv,
      aad,
      CipherAlgId.AES_256_GCM
    );
    wipeBytes(rkBytes);

    const capsuleBytes = new Uint8Array(4 + 12 + encryptedCapsule.length);
    new DataView(capsuleBytes.buffer).setUint32(0, nextEpoch, true);
    capsuleBytes.set(iv, 4);
    capsuleBytes.set(encryptedCapsule, 16);
    const recoveryCapsule = buf2hex(capsuleBytes);

    // Split recovery key into 2-of-3 independent shares
    const [shareDeviceA, shareBackupB, shareCustodianC] = await SecretSharer.split(rkHex, 3, 2);

    // Store ONLY Share A (device-bound encrypted) locally
    if (typeof indexedDB !== "undefined") {
      const encryptedShareA = await DeviceTrustService.encryptWithDeviceSoftwareKey(
        shareDeviceA,
        `BASTION_DEVICE_SHARE_V6::epoch:${nextEpoch}`
      );
      if (typeof localStorage !== "undefined") {
        localStorage.setItem(STORAGE_KEYS.DEVICE_SHARE_A, encryptedShareA);
      }
    }

    writeRecoveryMeta({
      epoch: nextEpoch,
      verified: false,
      createdAt: Date.now(),
      revokedEpochs,
    });

    // Optional local authenticator QR for human backup verification (secret is NOT stored alongside Share C)
    const ephemTotp = TOTP.generateSecret();
    const totpUri = TOTP.buildOtpAuthUri(ephemTotp, `Bastion:Epoch-${nextEpoch}`);
    const qrDataUrl = await TOTP.generateLocalQrDataUrl(totpUri);

    return {
      epoch: nextEpoch,
      shareBackup: shareBackupB,
      shareCustodian: shareCustodianC,
      recoveryCapsule,
      totpUri,
      qrDataUrl,
      verified: false,
    };
  }

  /**
   * Verifies that the user holds a valid external share (Factor 2 or 3) that combines
   * with Device Share A to decrypt the recovery capsule before marking recovery active.
   */
  static async verifyRecoverySetup(externalShare: string, recoveryCapsule: string): Promise<boolean> {
    const recoveredSeed = await this.recoverWithDeviceAndExternalShare(externalShare, recoveryCapsule);
    if (!/^[0-9a-fA-F]{64}$/.test(recoveredSeed)) {
      throw new Error("Recovery verification yielded malformed seed");
    }
    const meta = readRecoveryMeta();
    meta.verified = true;
    writeRecoveryMeta(meta);
    return true;
  }

  /**
   * Revokes the current recovery epoch and wipes the local device share.
   */
  static revokeRecovery(): RecoveryMeta {
    const meta = readRecoveryMeta();
    const revokedEpochs =
      meta.epoch > 0 && !meta.revokedEpochs.includes(meta.epoch)
        ? [...meta.revokedEpochs, meta.epoch]
        : [...meta.revokedEpochs];

    const updated: RecoveryMeta = {
      epoch: meta.epoch,
      verified: false,
      createdAt: meta.createdAt,
      revokedEpochs,
    };
    writeRecoveryMeta(updated);

    if (typeof localStorage !== "undefined") {
      localStorage.removeItem(STORAGE_KEYS.DEVICE_SHARE_A);
    }
    purgeCoLocatedLegacyRecovery();
    return updated;
  }

  /**
   * Recovers the master seed using Device Share A (Factor 1) + 1 External Share (Factor 2 or 3).
   */
  static async recoverWithDeviceAndExternalShare(
    externalShare: string,
    recoveryCapsule: string
  ): Promise<string> {
    if (typeof localStorage === "undefined") {
      throw new Error("Local browser storage unavailable for device share");
    }
    const encryptedShareA = localStorage.getItem(STORAGE_KEYS.DEVICE_SHARE_A);
    if (!encryptedShareA) {
      throw new Error("Device share not found or has been revoked on this browser");
    }
    const meta = readRecoveryMeta();
    const capsuleEpoch = this.peekCapsuleEpoch(recoveryCapsule);
    if (meta.revokedEpochs.includes(capsuleEpoch)) {
      throw new Error(`Recovery capsule epoch ${capsuleEpoch} has been revoked`);
    }

    const shareA = await DeviceTrustService.decryptWithDeviceSoftwareKey(
      encryptedShareA,
      `BASTION_DEVICE_SHARE_V6::epoch:${capsuleEpoch}`
    );
    const rkHex = await SecretSharer.combine([shareA, externalShare]);
    return this.decryptCapsule(rkHex, recoveryCapsule);
  }

  /**
   * Recovers the master seed completely offline on any new device using
   * Factor 2 (Backup Share B) + Factor 3 (Custodian Share C).
   */
  static async recoverWithExternalShares(
    shareB: string,
    shareC: string,
    recoveryCapsule: string
  ): Promise<string> {
    const meta = readRecoveryMeta();
    const capsuleEpoch = this.peekCapsuleEpoch(recoveryCapsule);
    if (meta.revokedEpochs.includes(capsuleEpoch)) {
      throw new Error(`Recovery capsule epoch ${capsuleEpoch} has been revoked`);
    }

    const rkHex = await SecretSharer.combine([shareB, shareC]);
    return this.decryptCapsule(rkHex, recoveryCapsule);
  }

  private static peekCapsuleEpoch(recoveryCapsule: string): number {
    const bytes = hex2buf(recoveryCapsule);
    if (bytes.length < 32) {
      throw new Error("Malformed recovery capsule: payload too short");
    }
    return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, true);
  }

  private static async decryptCapsule(rkHex: string, recoveryCapsule: string): Promise<string> {
    const rkBytes = hex2buf(rkHex);
    const bytes = hex2buf(recoveryCapsule);
    if (bytes.length < 32) {
      throw new Error("Malformed recovery capsule");
    }
    const epoch = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, true);
    const iv = bytes.slice(4, 16);
    const ciphertext = bytes.slice(16);
    const aad = utf8Encode(`BASTION_RECOVERY_CAPSULE_V6::epoch:${epoch}`);

    try {
      const decrypted = await aesGcmDecrypt(rkBytes, ciphertext, iv, aad, CipherAlgId.AES_256_GCM);
      const parsed = JSON.parse(utf8Decode(decrypted)) as CapsulePayload;
      if (parsed.v !== 6 || parsed.epoch !== epoch || !/^[0-9a-fA-F]{64}$/.test(parsed.seed)) {
        throw new Error("Recovery capsule integrity check failed");
      }
      return parsed.seed;
    } finally {
      wipeBytes(rkBytes);
    }
  }
}
