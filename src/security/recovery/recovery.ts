/**
 * BASTION ENCLAVE V6 :: INDEPENDENT MULTI-FACTOR RECOVERY ARCHITECTURE
 *
 * Factor Separation (2-of-3 Threshold over F_p) + Local TOTP Enrollment:
 * - Factor 1 (Device-Bound Share A): Encrypted under non-extractable IndexedDB key
 *   (`BastionDeviceDB`) and stored strictly inside IndexedDB (`BastionRecoveryDB`),
 *   NEVER in `localStorage`.
 * - Factor 2 (Offline Backup Share B): Returned once to user for paper/hardware storage.
 * - Factor 3 (Custodian / External Share C): Returned once for separate custody.
 * - Local TOTP Factor (when enrolled, default enabled): Encrypted under the device
 *   AES-GCM key in IndexedDB with replay-protected monotonic time-step tracking;
 *   enforced on setup verification and device-assisted recovery.
 *
 * Honest Revocation Semantics (Zero-Egress / Offline-Only Architecture):
 * Because Bastion executes 100% locally with zero network egress or central server,
 * epoch revocation is **LOCAL_DEVICE_ONLY**: it wipes Factor 1 and the encrypted TOTP
 * enrollment on this browser profile and rejects revoked epochs locally. Offline
 * Factor 2 + Factor 3 recovery on a fresh separate device without this revocation record
 * can only be globally invalidated by rotating the Vault Master Key (VMK) / seed and
 * destroying prior physical shares.
 */

import { CipherAlgId } from "../protocol/constants";
import { aesGcmDecrypt, aesGcmEncrypt } from "../crypto/aead";
import {
  buf2hex,
  hex2buf,
  randomBytes,
  toArrayBuffer,
  utf8Decode,
  utf8Encode,
  wipeBytes,
} from "../crypto/bytes";
import { DeviceTrustService } from "../keys/deviceTrust";
import { SecurityEnforcementService } from "../integrity/enforcement";
import {
  claimRollbackAuthorizationIssuer,
  RollbackAuthorizationToken,
} from "../integrity/rollbackAuth";
import { constantTimeEqual } from "../crypto/bytes";
import { SecretSharer } from "./shamir";
import { TOTP } from "./totp";

const rollbackGrantIssuer = claimRollbackAuthorizationIssuer();

const RECOVERY_DB_NAME = "BastionRecoveryDB";
const RECOVERY_STORE_NAME = "factors";

const IDB_KEYS = {
  DEVICE_FACTOR_A: "device_factor_a",
  TOTP_VERIFIER: "totp_verifier",
  RECOVERY_META: "recovery_meta",
} as const;

const LEGACY_LOCALSTORAGE_KEYS = [
  "bastion_v6_device_share_a",
  "bastion_v6_recovery_meta",
  "bastion_share_a",
  "bastion_totp_secret",
  "bastion_share_c",
  "bastion_recovery_capsule",
] as const;

export type RevocationScope = "LOCAL_DEVICE_ONLY";

export interface RecoveryMeta {
  epoch: number;
  verified: boolean;
  totpEnabled: boolean;
  createdAt: number;
  revokedEpochs: number[];
  revocationScope: RevocationScope;
  revocationDisclosure: string;
  tampered?: boolean;
}

export interface RecoverySetupOutput {
  epoch: number;
  shareBackup: string;
  shareCustodian: string;
  recoveryCapsule: string;
  totpUri: string;
  totpSecret: string;
  totpEnabled: boolean;
  qrDataUrl: string;
  verified: boolean;
  revocationScope: RevocationScope;
  revocationDisclosure: string;
}

interface StoredFactorARecord {
  v: 6;
  epoch: number;
  cipherHex: string;
  updatedAt: number;
}

interface StoredTotpBlob {
  v: 6;
  epoch: number;
  cipherHex: string;
}

interface DecryptedTotpEnrollment {
  epoch: number;
  secretBase32: string;
  enrolledAt: number;
  lastAcceptedCounter: number;
}

interface SignedMetaRecord {
  epoch: number;
  verified: boolean;
  totpEnabled: boolean;
  createdAt: number;
  revokedEpochs: number[];
  hmacHex: string;
}

interface CapsulePayload {
  v: 6;
  epoch: number;
  seed: string;
}

const REVOCATION_DISCLOSURE =
  "Local-device revocation only: wipes Factor 1 and rejects revoked epochs in this browser profile. Because Bastion is zero-egress/offline, rotate the VMK/seed and destroy physical shares for global invalidation across separate offline devices.";

function defaultMeta(): RecoveryMeta {
  return {
    epoch: 0,
    verified: false,
    totpEnabled: false,
    createdAt: 0,
    revokedEpochs: [],
    revocationScope: "LOCAL_DEVICE_ONLY",
    revocationDisclosure: REVOCATION_DISCLOSURE,
  };
}

function canonicalMetaPayload(rec: Omit<SignedMetaRecord, "hmacHex">): Uint8Array {
  return utf8Encode(
    `BASTION_RECOVERY_META_V6::${rec.epoch}::${rec.verified}::${rec.totpEnabled}::${rec.createdAt}::${rec.revokedEpochs.join(",")}`
  );
}

function purgeLegacyLocalStorage(): void {
  if (typeof localStorage === "undefined") return;
  for (const key of LEGACY_LOCALSTORAGE_KEYS) {
    localStorage.removeItem(key);
  }
}

export class RecoveryService {
  private static cachedMeta: RecoveryMeta = defaultMeta();

  private static async openDB(): Promise<IDBDatabase> {
    if (typeof indexedDB === "undefined") {
      throw new Error("IndexedDB unavailable: cannot store or read device-bound recovery factors.");
    }
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(RECOVERY_DB_NAME, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(RECOVERY_STORE_NAME)) {
          req.result.createObjectStore(RECOVERY_STORE_NAME);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  private static async idbGet<T>(key: string): Promise<T | null> {
    const db = await this.openDB();
    try {
      return await new Promise<T | null>((resolve, reject) => {
        const tx = db.transaction(RECOVERY_STORE_NAME, "readonly");
        const req = tx.objectStore(RECOVERY_STORE_NAME).get(key);
        req.onsuccess = () => resolve((req.result as T | undefined) ?? null);
        req.onerror = () => reject(req.error);
      });
    } finally {
      db.close();
    }
  }

  private static async idbPut<T>(key: string, value: T): Promise<void> {
    const db = await this.openDB();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(RECOVERY_STORE_NAME, "readwrite");
        const req = tx.objectStore(RECOVERY_STORE_NAME).put(value, key);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error);
      });
    } finally {
      db.close();
    }
  }

  private static async idbDelete(key: string): Promise<void> {
    if (typeof indexedDB === "undefined") return;
    const db = await this.openDB();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(RECOVERY_STORE_NAME, "readwrite");
        const req = tx.objectStore(RECOVERY_STORE_NAME).delete(key);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error);
      });
    } finally {
      db.close();
    }
  }

  private static async signAndSaveMeta(meta: Omit<SignedMetaRecord, "hmacHex">): Promise<RecoveryMeta> {
    const hmacKey = await DeviceTrustService.getOrCreateAnchorHmacKey();
    const sig = await globalThis.crypto.subtle.sign(
      "HMAC",
      hmacKey,
      toArrayBuffer(canonicalMetaPayload(meta))
    );
    const signed: SignedMetaRecord = { ...meta, hmacHex: buf2hex(sig) };
    await this.idbPut(IDB_KEYS.RECOVERY_META, signed);
    const publicMeta: RecoveryMeta = {
      ...meta,
      revocationScope: "LOCAL_DEVICE_ONLY",
      revocationDisclosure: REVOCATION_DISCLOSURE,
    };
    this.cachedMeta = publicMeta;
    return publicMeta;
  }

  private static async readMetaFromIdb(): Promise<RecoveryMeta> {
    if (typeof indexedDB === "undefined") {
      return defaultMeta();
    }
    const raw = await this.idbGet<unknown>(IDB_KEYS.RECOVERY_META);
    if (raw === null) {
      return defaultMeta();
    }
    if (
      !raw ||
      typeof raw !== "object" ||
      typeof (raw as SignedMetaRecord).epoch !== "number" ||
      typeof (raw as SignedMetaRecord).verified !== "boolean" ||
      typeof (raw as SignedMetaRecord).totpEnabled !== "boolean" ||
      typeof (raw as SignedMetaRecord).createdAt !== "number" ||
      !Array.isArray((raw as SignedMetaRecord).revokedEpochs) ||
      typeof (raw as SignedMetaRecord).hmacHex !== "string"
    ) {
      return { ...defaultMeta(), tampered: true };
    }

    const rec = raw as SignedMetaRecord;
    const hasHmac = await DeviceTrustService.hasAnchorHmacKey();
    if (!hasHmac) {
      return { ...defaultMeta(), tampered: true };
    }
    try {
      const hmacKey = await DeviceTrustService.getOrCreateAnchorHmacKey();
      const { hmacHex, ...rest } = rec;
      const valid = await globalThis.crypto.subtle.verify(
        "HMAC",
        hmacKey,
        toArrayBuffer(hex2buf(hmacHex)),
        toArrayBuffer(canonicalMetaPayload(rest))
      );
      if (!valid) {
        return { ...defaultMeta(), tampered: true };
      }
      const meta: RecoveryMeta = {
        ...rest,
        revocationScope: "LOCAL_DEVICE_ONLY",
        revocationDisclosure: REVOCATION_DISCLOSURE,
      };
      this.cachedMeta = meta;
      return meta;
    } catch {
      return { ...defaultMeta(), tampered: true };
    }
  }

  private static async saveEncryptedTotpEnrollment(
    enrollment: DecryptedTotpEnrollment
  ): Promise<void> {
    const cipherHex = await DeviceTrustService.encryptWithDeviceSoftwareKey(
      JSON.stringify(enrollment),
      `BASTION_RECOVERY_TOTP_V6::epoch:${enrollment.epoch}`
    );
    const stored: StoredTotpBlob = {
      v: 6,
      epoch: enrollment.epoch,
      cipherHex,
    };
    await this.idbPut(IDB_KEYS.TOTP_VERIFIER, stored);
  }

  private static async readEncryptedTotpEnrollment(
    expectedEpoch: number
  ): Promise<DecryptedTotpEnrollment> {
    const stored = await this.idbGet<StoredTotpBlob>(IDB_KEYS.TOTP_VERIFIER);
    if (!stored || stored.v !== 6 || stored.epoch !== expectedEpoch || !stored.cipherHex) {
      throw new Error(
        `Enrolled TOTP verifier for epoch ${expectedEpoch} is missing or mismatched in IndexedDB.`
      );
    }
    const hasKey = await DeviceTrustService.hasDeviceSoftwareKey();
    if (!hasKey) {
      throw new Error(
        "Device-bound IndexedDB key missing; cannot verify local TOTP enrollment."
      );
    }
    let plain: string;
    try {
      plain = await DeviceTrustService.decryptWithDeviceSoftwareKey(
        stored.cipherHex,
        `BASTION_RECOVERY_TOTP_V6::epoch:${expectedEpoch}`
      );
    } catch {
      throw new Error("Local TOTP verifier failed authentication or was corrupted in IndexedDB.");
    }
    const parsed = JSON.parse(plain) as DecryptedTotpEnrollment;
    if (
      parsed.epoch !== expectedEpoch ||
      typeof parsed.secretBase32 !== "string" ||
      typeof parsed.lastAcceptedCounter !== "number"
    ) {
      throw new Error("Decrypted TOTP verifier payload is malformed.");
    }
    return parsed;
  }

  static getMeta(): RecoveryMeta {
    return this.cachedMeta;
  }

  static async getMetaAsync(): Promise<RecoveryMeta> {
    return this.readMetaFromIdb();
  }

  /**
   * Initializes a fresh 2-of-3 recovery epoch.
   * Factor 1 (Device Share A) and local TOTP secret (when `requireTotp` is true, default)
   * are encrypted under the non-extractable IndexedDB key and stored inside IndexedDB.
   * Factors 2 & 3 are returned to the caller and NEVER stored in browser storage.
   */
  static async setupRecovery(
    masterSeed: string,
    options: { requireTotp?: boolean } = {}
  ): Promise<RecoverySetupOutput> {
    SecurityEnforcementService.assertSensitiveOperationAuthorized("recovery_setup");

    if (!/^[0-9a-fA-F]{64}$/.test(masterSeed.trim())) {
      throw new Error("Master seed must be a valid 64-character hex string");
    }
    if (typeof indexedDB === "undefined") {
      throw new Error("IndexedDB is unavailable; cannot initialize device-bound Factor 1 recovery.");
    }

    purgeLegacyLocalStorage();

    const prevMeta = await this.readMetaFromIdb();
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

    const [shareDeviceA, shareBackupB, shareCustodianC] = await SecretSharer.split(rkHex, 3, 2);

    const encryptedShareA = await DeviceTrustService.encryptWithDeviceSoftwareKey(
      shareDeviceA,
      `BASTION_DEVICE_SHARE_V6::epoch:${nextEpoch}`
    );
    const factorARecord: StoredFactorARecord = {
      v: 6,
      epoch: nextEpoch,
      cipherHex: encryptedShareA,
      updatedAt: Date.now(),
    };
    await this.idbPut(IDB_KEYS.DEVICE_FACTOR_A, factorARecord);

    const totpEnabled = options.requireTotp ?? true;
    const totpSecret = TOTP.generateSecret();
    const totpUri = TOTP.buildOtpAuthUri(totpSecret, `Bastion:Epoch-${nextEpoch}`);
    const qrDataUrl = await TOTP.generateLocalQrDataUrl(totpUri);

    if (totpEnabled) {
      await this.saveEncryptedTotpEnrollment({
        epoch: nextEpoch,
        secretBase32: totpSecret,
        enrolledAt: Date.now(),
        lastAcceptedCounter: -1,
      });
    } else {
      await this.idbDelete(IDB_KEYS.TOTP_VERIFIER);
    }

    await this.signAndSaveMeta({
      epoch: nextEpoch,
      verified: false,
      totpEnabled,
      createdAt: Date.now(),
      revokedEpochs,
    });

    return {
      epoch: nextEpoch,
      shareBackup: shareBackupB,
      shareCustodian: shareCustodianC,
      recoveryCapsule,
      totpUri,
      totpSecret,
      totpEnabled,
      qrDataUrl,
      verified: false,
      revocationScope: "LOCAL_DEVICE_ONLY",
      revocationDisclosure: REVOCATION_DISCLOSURE,
    };
  }

  /**
   * Verifies BOTH Factor 1 + external share reconstruction AND (when TOTP is enrolled)
   * a live 6-digit TOTP authenticator code before activating the recovery epoch.
   */
  static async verifyRecoverySetup(
    externalShare: string,
    recoveryCapsule: string,
    totpCode?: string,
    timestampMs?: number
  ): Promise<boolean> {
    SecurityEnforcementService.assertSensitiveOperationAuthorized("recovery_setup");

    const meta = await this.readMetaFromIdb();
    if (meta.tampered) {
      throw new Error("Recovery metadata integrity check failed; re-initialize recovery setup.");
    }

    const capsuleEpoch = this.peekCapsuleEpoch(recoveryCapsule);
    if (meta.revokedEpochs.includes(capsuleEpoch)) {
      throw new Error(`Recovery capsule epoch ${capsuleEpoch} has been revoked on this device.`);
    }
    if (meta.epoch === 0 || capsuleEpoch !== meta.epoch) {
      throw new Error(
        `Recovery capsule epoch v${capsuleEpoch} does not match active local epoch v${meta.epoch}.`
      );
    }

    // 1. Validate TOTP (when enrolled) without advancing counter yet if share fails
    let totpEnrollment: DecryptedTotpEnrollment | null = null;
    let nextTotpCounter: number | undefined;
    if (meta.totpEnabled) {
      if (!totpCode || !totpCode.trim()) {
        throw new Error("6-digit TOTP authenticator code is required to activate recovery.");
      }
      totpEnrollment = await this.readEncryptedTotpEnrollment(capsuleEpoch);
      const totpRes = await TOTP.verifyWithReplayProtection(totpEnrollment.secretBase32, totpCode, {
        lastAcceptedCounter: totpEnrollment.lastAcceptedCounter,
        timestampMs,
      });
      if (!totpRes.valid || totpRes.matchedCounter === undefined) {
        throw new Error(totpRes.reason || "Invalid or expired TOTP code.");
      }
      nextTotpCounter = totpRes.matchedCounter;
    }

    // 2. Decrypt Factor 1 from IndexedDB and verify reconstruction
    const recoveredSeed = await this.combineStoredDeviceFactorWithExternalShare(
      externalShare,
      recoveryCapsule,
      capsuleEpoch
    );
    if (!/^[0-9a-fA-F]{64}$/.test(recoveredSeed)) {
      throw new Error("Recovery verification yielded malformed seed");
    }

    // 3. Persist consumed TOTP counter + verified flag
    if (totpEnrollment && nextTotpCounter !== undefined) {
      await this.saveEncryptedTotpEnrollment({
        ...totpEnrollment,
        lastAcceptedCounter: nextTotpCounter,
      });
    }

    await this.signAndSaveMeta({
      epoch: meta.epoch,
      verified: true,
      totpEnabled: meta.totpEnabled,
      createdAt: meta.createdAt,
      revokedEpochs: meta.revokedEpochs,
    });

    return true;
  }

  /**
   * Local-device revocation: wipes encrypted Factor 1 & TOTP enrollment from IndexedDB
   * and records the epoch as revoked in this browser profile.
   */
  static async revokeRecovery(): Promise<RecoveryMeta> {
    let meta = defaultMeta();
    try {
      const read = await this.readMetaFromIdb();
      if (!read.tampered) {
        meta = read;
      }
    } catch {
      meta = this.cachedMeta;
    }

    const revokedEpochs =
      meta.epoch > 0 && !meta.revokedEpochs.includes(meta.epoch)
        ? [...meta.revokedEpochs, meta.epoch]
        : [...meta.revokedEpochs];

    await this.idbDelete(IDB_KEYS.DEVICE_FACTOR_A);
    await this.idbDelete(IDB_KEYS.TOTP_VERIFIER);
    purgeLegacyLocalStorage();

    if (typeof indexedDB !== "undefined") {
      return await this.signAndSaveMeta({
        epoch: meta.epoch,
        verified: false,
        totpEnabled: false,
        createdAt: meta.createdAt,
        revokedEpochs,
      });
    }

    const fallback: RecoveryMeta = {
      epoch: meta.epoch,
      verified: false,
      totpEnabled: false,
      createdAt: meta.createdAt,
      revokedEpochs,
      revocationScope: "LOCAL_DEVICE_ONLY",
      revocationDisclosure: REVOCATION_DISCLOSURE,
    };
    this.cachedMeta = fallback;
    return fallback;
  }

  /**
   * Clears all recovery state from IndexedDB and memory (e.g., full browser reset).
   */
  static async clearAllRecoveryState(): Promise<void> {
    await this.idbDelete(IDB_KEYS.DEVICE_FACTOR_A);
    await this.idbDelete(IDB_KEYS.TOTP_VERIFIER);
    await this.idbDelete(IDB_KEYS.RECOVERY_META);
    purgeLegacyLocalStorage();
    this.cachedMeta = defaultMeta();
  }

  /**
   * Recovers the master seed using Device Share A (Factor 1 from IndexedDB) +
   * 1 External Share (Factor 2 or 3), enforcing setup verification, local revocation,
   * and replay-protected TOTP verification when TOTP is enrolled.
   */
  static async recoverWithDeviceAndExternalShare(
    externalShare: string,
    recoveryCapsule: string,
    totpCode?: string,
    timestampMs?: number
  ): Promise<string> {
    SecurityEnforcementService.assertSensitiveOperationAuthorized("recovery_execute");

    const meta = await this.readMetaFromIdb();
    if (meta.tampered) {
      throw new Error(
        "Local recovery metadata failed HMAC verification; use offline Factor 2 + Factor 3 shares on a clean profile."
      );
    }

    const capsuleEpoch = this.peekCapsuleEpoch(recoveryCapsule);
    if (meta.revokedEpochs.includes(capsuleEpoch)) {
      throw new Error(`Recovery capsule epoch ${capsuleEpoch} has been revoked on this device.`);
    }
    if (meta.epoch === 0 || capsuleEpoch !== meta.epoch) {
      throw new Error(
        `No active Factor 1 enrollment matches capsule epoch v${capsuleEpoch}.`
      );
    }
    if (!meta.verified) {
      throw new Error(
        "Recovery epoch is unverified; complete setup verification before using device-assisted recovery."
      );
    }

    let totpEnrollment: DecryptedTotpEnrollment | null = null;
    let nextTotpCounter: number | undefined;
    if (meta.totpEnabled) {
      if (!totpCode || !totpCode.trim()) {
        throw new Error(
          "6-digit TOTP authenticator code is required for device-assisted recovery."
        );
      }
      totpEnrollment = await this.readEncryptedTotpEnrollment(capsuleEpoch);
      const totpRes = await TOTP.verifyWithReplayProtection(totpEnrollment.secretBase32, totpCode, {
        lastAcceptedCounter: totpEnrollment.lastAcceptedCounter,
        timestampMs,
      });
      if (!totpRes.valid || totpRes.matchedCounter === undefined) {
        throw new Error(totpRes.reason || "Invalid, expired, or replayed TOTP code.");
      }
      nextTotpCounter = totpRes.matchedCounter;
    }

    const seed = await this.combineStoredDeviceFactorWithExternalShare(
      externalShare,
      recoveryCapsule,
      capsuleEpoch
    );

    if (totpEnrollment && nextTotpCounter !== undefined) {
      await this.saveEncryptedTotpEnrollment({
        ...totpEnrollment,
        lastAcceptedCounter: nextTotpCounter,
      });
    }

    return seed;
  }

  /**
   * Recovers the master seed offline using Factor 2 (Backup Share B) + Factor 3 (Custodian Share C).
   * Works on any fresh device without device-local IndexedDB state; on the originating device,
   * still refuses epochs explicitly revoked in local `revokedEpochs`.
   */
  static async recoverWithExternalShares(
    shareB: string,
    shareC: string,
    recoveryCapsule: string
  ): Promise<string> {
    SecurityEnforcementService.assertSensitiveOperationAuthorized("recovery_execute");

    const meta = await this.readMetaFromIdb();
    if (meta.tampered) {
      throw new Error(
        "Local recovery metadata failed HMAC verification; reset local browser storage or recover on a fresh profile."
      );
    }
    const capsuleEpoch = this.peekCapsuleEpoch(recoveryCapsule);
    if (meta.revokedEpochs.includes(capsuleEpoch)) {
      throw new Error(`Recovery capsule epoch ${capsuleEpoch} has been revoked on this device.`);
    }

    const rkHex = await SecretSharer.combine([shareB, shareC]);
    return this.decryptCapsule(rkHex, recoveryCapsule);
  }

  /**
   * Verifies Factor 1 (IndexedDB) + External Share + TOTP (when enrolled) and verifies
   * the recovered master seed matches `expectedMasterSeed` before issuing a single-use
   * `RollbackAuthorizationToken` bound to `(vaultId, trustedGeneration)`.
   */
  static async authorizeRollbackRecoveryWithDeviceAndExternalShare(params: {
    vaultId: string;
    expectedMasterSeed: string;
    trustedGeneration: number;
    externalShare: string;
    recoveryCapsule: string;
    totpCode?: string;
    timestampMs?: number;
  }): Promise<RollbackAuthorizationToken> {
    SecurityEnforcementService.assertSensitiveOperationAuthorized("recovery_execute", params.vaultId);

    const recoveredSeed = await this.recoverWithDeviceAndExternalShare(
      params.externalShare,
      params.recoveryCapsule,
      params.totpCode,
      params.timestampMs
    );

    const normExpected = params.expectedMasterSeed.trim().toLowerCase();
    const normRecovered = recoveredSeed.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(normExpected) || !constantTimeEqual(utf8Encode(normRecovered), utf8Encode(normExpected))) {
      throw new Error("Recovered master seed does not match target vault identity; rollback authorization denied.");
    }

    const recoveryEpoch = this.peekCapsuleEpoch(params.recoveryCapsule);
    return rollbackGrantIssuer.issue({
      vaultId: params.vaultId,
      trustedGeneration: params.trustedGeneration,
      method: "device_plus_external_recovery",
      recoveryEpoch,
    });
  }

  /**
   * Verifies Factor 2 + Factor 3 external Shamir shares against `recoveryCapsule` and verifies
   * the recovered master seed matches `expectedMasterSeed` before issuing a single-use
   * `RollbackAuthorizationToken` bound to `(vaultId, trustedGeneration)`.
   */
  static async authorizeRollbackRecoveryWithExternalShares(params: {
    vaultId: string;
    expectedMasterSeed: string;
    trustedGeneration: number;
    shareB: string;
    shareC: string;
    recoveryCapsule: string;
  }): Promise<RollbackAuthorizationToken> {
    SecurityEnforcementService.assertSensitiveOperationAuthorized("recovery_execute", params.vaultId);

    const recoveredSeed = await this.recoverWithExternalShares(
      params.shareB,
      params.shareC,
      params.recoveryCapsule
    );

    const normExpected = params.expectedMasterSeed.trim().toLowerCase();
    const normRecovered = recoveredSeed.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(normExpected) || !constantTimeEqual(utf8Encode(normRecovered), utf8Encode(normExpected))) {
      throw new Error("Recovered master seed does not match target vault identity; rollback authorization denied.");
    }

    const recoveryEpoch = this.peekCapsuleEpoch(params.recoveryCapsule);
    return rollbackGrantIssuer.issue({
      vaultId: params.vaultId,
      trustedGeneration: params.trustedGeneration,
      method: "external_shares_recovery",
      recoveryEpoch,
    });
  }

  private static async combineStoredDeviceFactorWithExternalShare(
    externalShare: string,
    recoveryCapsule: string,
    capsuleEpoch: number
  ): Promise<string> {
    const factorRec = await this.idbGet<StoredFactorARecord>(IDB_KEYS.DEVICE_FACTOR_A);
    if (!factorRec || factorRec.v !== 6 || typeof factorRec.cipherHex !== "string") {
      throw new Error("Factor 1 device share not found in IndexedDB or has been revoked on this browser.");
    }
    if (factorRec.epoch !== capsuleEpoch) {
      throw new Error(
        `Stored Factor 1 epoch v${factorRec.epoch} does not match capsule epoch v${capsuleEpoch}.`
      );
    }

    const hasDeviceKey = await DeviceTrustService.hasDeviceSoftwareKey();
    if (!hasDeviceKey) {
      throw new Error(
        "Device-bound IndexedDB key is missing; cannot decrypt Factor 1. Use Factor 2 + Factor 3 offline recovery."
      );
    }

    let shareA: string;
    try {
      shareA = await DeviceTrustService.decryptWithDeviceSoftwareKey(
        factorRec.cipherHex,
        `BASTION_DEVICE_SHARE_V6::epoch:${capsuleEpoch}`
      );
    } catch {
      throw new Error(
        "Factor 1 device share failed authentication tag verification or was corrupted in IndexedDB."
      );
    }

    const rkHex = await SecretSharer.combine([shareA, externalShare]);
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
