/**
 * BASTION ENCLAVE V6 :: EXTERNAL ROLLBACK PROTECTION ANCHOR
 *
 * Moves the monotonic trusted version anchor OUTSIDE the encrypted vault payload
 * into dedicated browser storage (`BastionSecurityAnchors` IndexedDB + `localStorage` mirror),
 * authenticated with a non-extractable IndexedDB HMAC-SHA-256 key.
 *
 * Enforces explicit rollback states (`verified`, `suspected`, `confirmed`, `recovery_required`)
 * integrated with `SecurityEnforcementService` so unresolved rollback or anchor tampering
 * blocks normal vault writes, key rotations, exports, and silent anchor overwrites.
 *
 * Honest Threat-Model Disclosure:
 * IndexedDB and localStorage are not independent hardware security boundaries. An attacker
 * who can snapshot and restore the entire browser profile directory can replace both the
 * encrypted vault and its local browser anchor. In browser-only deployments without external
 * hardware/remote attestation, rollback protection is best-effort.
 */

import { buf2hex, hex2buf, toArrayBuffer, utf8Encode } from "../crypto/bytes";
import { DeviceTrustService } from "../keys/deviceTrust";
import { RollbackState, SecurityEnforcementService } from "./enforcement";
import {
  RollbackAuthorizationToken,
  verifyAndConsumeRollbackAuthorization,
} from "./rollbackAuth";

const ANCHOR_DB_NAME = "BastionSecurityAnchors";
const ANCHOR_STORE = "anchors";
const MIRROR_PREFIX = "bastion_v6_anchor_";

export type RollbackAssuranceLevel =
  | "BEST_EFFORT_BROWSER_STORAGE_HMAC"
  | "BEST_EFFORT_BROWSER_STORAGE";

export interface ExternalAnchorRecord {
  vaultId: string;
  maxGeneration: number;
  lastKeyIdHex: string;
  updatedAt: number;
  hmacHex?: string;
}

export interface RollbackCheckReport {
  rollbackState: RollbackState;
  rollbackDetected: boolean;
  anchorTampered: boolean;
  presentedGeneration: number;
  knownMaxGeneration: number;
  assuranceLevel: RollbackAssuranceLevel;
  honestDisclosure: string;
  reason?: string;
}

function canonicalAnchorPayload(rec: Omit<ExternalAnchorRecord, "hmacHex">): Uint8Array {
  return utf8Encode(
    `BASTION_ANCHOR_V6::${rec.vaultId}::${rec.maxGeneration}::${rec.lastKeyIdHex}::${rec.updatedAt}`
  );
}

function isValidAnchorRecordShape(rec: unknown, expectedVaultId: string): rec is ExternalAnchorRecord {
  if (!rec || typeof rec !== "object") return false;
  const r = rec as Partial<ExternalAnchorRecord>;
  return (
    r.vaultId === expectedVaultId &&
    typeof r.maxGeneration === "number" &&
    Number.isInteger(r.maxGeneration) &&
    r.maxGeneration >= 0 &&
    typeof r.lastKeyIdHex === "string" &&
    typeof r.updatedAt === "number" &&
    Number.isFinite(r.updatedAt)
  );
}

export class RollbackProtectionService {
  private static readonly HONEST_DISCLOSURE =
    "Best-effort browser-profile anchor (IndexedDB HMAC + localStorage mirror). Cannot prevent full browser-profile snapshot replacement.";

  private static async openDB(): Promise<IDBDatabase> {
    if (typeof indexedDB === "undefined") {
      throw new Error("IndexedDB unavailable");
    }
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(ANCHOR_DB_NAME, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(ANCHOR_STORE)) {
          req.result.createObjectStore(ANCHOR_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  private static async signRecord(
    rec: Omit<ExternalAnchorRecord, "hmacHex">
  ): Promise<{ signed: ExternalAnchorRecord; hmacBacked: boolean }> {
    if (typeof indexedDB === "undefined") {
      return { signed: rec, hmacBacked: false };
    }
    const key = await DeviceTrustService.getOrCreateAnchorHmacKey();
    const sig = await globalThis.crypto.subtle.sign(
      "HMAC",
      key,
      toArrayBuffer(canonicalAnchorPayload(rec))
    );
    return {
      signed: { ...rec, hmacHex: buf2hex(sig) },
      hmacBacked: true,
    };
  }

  private static async verifyRecord(rec: ExternalAnchorRecord): Promise<boolean> {
    if (typeof indexedDB === "undefined") {
      return !rec.hmacHex;
    }
    if (!rec.hmacHex || typeof rec.hmacHex !== "string") {
      // Stripping hmacHex when IndexedDB HMAC keys are supported is treated as tampering.
      return false;
    }
    try {
      const hasHmacKey = await DeviceTrustService.hasAnchorHmacKey();
      if (!hasHmacKey) {
        return false;
      }
      const key = await DeviceTrustService.getOrCreateAnchorHmacKey();
      const { hmacHex, ...rest } = rec;
      return await globalThis.crypto.subtle.verify(
        "HMAC",
        key,
        toArrayBuffer(hex2buf(hmacHex)),
        toArrayBuffer(canonicalAnchorPayload(rest))
      );
    } catch {
      return false;
    }
  }

  private static readMirror(vaultId: string): { record: ExternalAnchorRecord | null; corrupted: boolean } {
    if (typeof localStorage === "undefined") return { record: null, corrupted: false };
    const raw = localStorage.getItem(`${MIRROR_PREFIX}${vaultId}`);
    if (raw === null) return { record: null, corrupted: false };
    try {
      const parsed = JSON.parse(raw);
      if (!isValidAnchorRecordShape(parsed, vaultId)) {
        return { record: null, corrupted: true };
      }
      return { record: parsed, corrupted: false };
    } catch {
      return { record: null, corrupted: true };
    }
  }

  private static writeMirror(rec: ExternalAnchorRecord): void {
    if (typeof localStorage === "undefined") return;
    localStorage.setItem(`${MIRROR_PREFIX}${rec.vaultId}`, JSON.stringify(rec));
  }

  private static async readIdbAnchor(
    vaultId: string
  ): Promise<{ record: ExternalAnchorRecord | null; corrupted: boolean }> {
    if (typeof indexedDB === "undefined") return { record: null, corrupted: false };
    try {
      const db = await this.openDB();
      try {
        return await new Promise<{ record: ExternalAnchorRecord | null; corrupted: boolean }>((resolve) => {
          const tx = db.transaction(ANCHOR_STORE, "readonly");
          const req = tx.objectStore(ANCHOR_STORE).get(vaultId);
          req.onsuccess = () => {
            const val = req.result;
            if (val === undefined || val === null) {
              resolve({ record: null, corrupted: false });
              return;
            }
            if (!isValidAnchorRecordShape(val, vaultId)) {
              resolve({ record: null, corrupted: true });
              return;
            }
            resolve({ record: val, corrupted: false });
          };
          req.onerror = () => resolve({ record: null, corrupted: true });
        });
      } finally {
        db.close();
      }
    } catch {
      return { record: null, corrupted: true };
    }
  }

  private static async writeIdbAnchor(rec: ExternalAnchorRecord): Promise<void> {
    if (typeof indexedDB === "undefined") return;
    const db = await this.openDB();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(ANCHOR_STORE, "readwrite");
        const req = tx.objectStore(ANCHOR_STORE).put(rec, rec.vaultId);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error);
      });
    } finally {
      db.close();
    }
  }

  /**
   * Checks a vault generation number against the external monotonic anchor and updates
   * `SecurityEnforcementService` so unresolved rollback or anchor tampering restricts writes.
   */
  static async checkVersion(
    vaultId: string,
    presentedGeneration: number
  ): Promise<RollbackCheckReport> {
    const [idbRes, mirrorRes] = await Promise.all([
      this.readIdbAnchor(vaultId),
      Promise.resolve(this.readMirror(vaultId)),
    ]);

    const idbRec = idbRes.record;
    const mirrorRec = mirrorRes.record;

    let anchorTampered = idbRes.corrupted || mirrorRes.corrupted;
    if (idbRec && !(await this.verifyRecord(idbRec))) {
      anchorTampered = true;
    }
    if (mirrorRec && !(await this.verifyRecord(mirrorRec))) {
      anchorTampered = true;
    }

    const bothStoresExist = typeof indexedDB !== "undefined" && typeof localStorage !== "undefined";
    const splitMissingHalf =
      bothStoresExist && Boolean(idbRec) !== Boolean(mirrorRec);
    const splitDivergent =
      Boolean(idbRec && mirrorRec) &&
      (idbRec!.maxGeneration !== mirrorRec!.maxGeneration ||
        idbRec!.hmacHex !== mirrorRec!.hmacHex);

    const knownMaxGeneration = Math.max(
      idbRec?.maxGeneration ?? 0,
      mirrorRec?.maxGeneration ?? 0
    );

    const hmacBacked = Boolean(idbRec?.hmacHex || mirrorRec?.hmacHex);
    const assuranceLevel: RollbackAssuranceLevel = hmacBacked
      ? "BEST_EFFORT_BROWSER_STORAGE_HMAC"
      : "BEST_EFFORT_BROWSER_STORAGE";

    const rollbackDetected = knownMaxGeneration > 0 && presentedGeneration < knownMaxGeneration;

    let rollbackState: RollbackState = "verified";
    let reason: string | undefined;

    if (anchorTampered) {
      rollbackState = "recovery_required";
      reason =
        "External rollback anchor verification failed or anchor data is corrupted; verified recovery authorization is required before modifying the vault.";
    } else if (rollbackDetected) {
      rollbackState = "confirmed";
      reason = `Presented vault generation v${presentedGeneration} is older than trusted external anchor v${knownMaxGeneration}.`;
    } else if (splitMissingHalf || splitDivergent) {
      rollbackState = "suspected";
      reason =
        "External anchor mirrors (IndexedDB vs localStorage) are inconsistent; normal writes are restricted until verified recovery re-anchoring.";
    }

    const report: RollbackCheckReport = {
      rollbackState,
      rollbackDetected,
      anchorTampered,
      presentedGeneration,
      knownMaxGeneration,
      assuranceLevel,
      honestDisclosure: this.HONEST_DISCLOSURE,
      reason,
    };

    SecurityEnforcementService.setRollbackStatus(vaultId, {
      rollbackState,
      rollbackDetected,
      anchorTampered,
      reason,
    });

    return report;
  }

  /**
   * Advances the external monotonic anchor after an authenticated vault write or verified unlock.
   * Refuses any regression or tampered/unresolved rollback state.
   */
  static async recordAcceptedVersion(
    vaultId: string,
    generation: number,
    keyIdHex: string
  ): Promise<ExternalAnchorRecord> {
    SecurityEnforcementService.assertSensitiveOperationAuthorized("vault_write", vaultId);

    const current = await this.checkVersion(vaultId, generation);
    if (current.rollbackDetected || current.anchorTampered || current.rollbackState !== "verified") {
      throw new Error(
        `Rollback blocked (${current.rollbackState}): ${
          current.reason ||
          `cannot overwrite external anchor v${current.knownMaxGeneration} with v${generation}`
        }`
      );
    }

    const base: Omit<ExternalAnchorRecord, "hmacHex"> = {
      vaultId,
      maxGeneration: Math.max(current.knownMaxGeneration, generation),
      lastKeyIdHex: keyIdHex,
      updatedAt: Date.now(),
    };

    const { signed } = await this.signRecord(base);
    await this.writeIdbAnchor(signed);
    this.writeMirror(signed);

    SecurityEnforcementService.setRollbackStatus(vaultId, {
      rollbackState: "verified",
      rollbackDetected: false,
      anchorTampered: false,
    });

    return signed;
  }

  /**
   * Resolves a `suspected`, `confirmed`, or `recovery_required` rollback state using a
   * single-use cryptographic `RollbackAuthorizationToken` issued exclusively by
   * `RecoveryService` after verifying 2-of-3 recovery shares (+ TOTP when enabled)
   * and matching the vault master seed. Rejects caller-invented booleans or forged objects.
   */
  static async resolveRollbackWithRecovery(
    vaultId: string,
    verifiedGeneration: number,
    keyIdHex: string,
    authorizationToken: RollbackAuthorizationToken,
    nowMs?: number
  ): Promise<ExternalAnchorRecord> {
    if (!Number.isInteger(verifiedGeneration) || verifiedGeneration < 1) {
      throw new Error("Verified generation must be a positive integer.");
    }

    SecurityEnforcementService.assertSensitiveOperationAuthorized("recovery_execute", vaultId);

    const grant = await verifyAndConsumeRollbackAuthorization(
      vaultId,
      verifiedGeneration,
      authorizationToken,
      nowMs
    );

    const base: Omit<ExternalAnchorRecord, "hmacHex"> = {
      vaultId,
      maxGeneration: grant.trustedGeneration,
      lastKeyIdHex: keyIdHex,
      updatedAt: Date.now(),
    };

    const { signed } = await this.signRecord(base);
    await this.writeIdbAnchor(signed);
    this.writeMirror(signed);

    SecurityEnforcementService.setRollbackStatus(vaultId, {
      rollbackState: "verified",
      rollbackDetected: false,
      anchorTampered: false,
    });

    return signed;
  }

  /**
   * Explicitly clears local anchor state when a user intentionally wipes their browser vault.
   */
  static async clearAnchor(vaultId: string): Promise<void> {
    if (typeof localStorage !== "undefined") {
      localStorage.removeItem(`${MIRROR_PREFIX}${vaultId}`);
    }
    if (typeof indexedDB !== "undefined") {
      try {
        const db = await this.openDB();
        try {
          await new Promise<void>((resolve) => {
            const tx = db.transaction(ANCHOR_STORE, "readwrite");
            tx.objectStore(ANCHOR_STORE).delete(vaultId);
            tx.oncomplete = () => resolve();
            tx.onerror = () => resolve();
          });
        } finally {
          db.close();
        }
      } catch {
        // Ignore cleanup errors
      }
    }
    SecurityEnforcementService.clearRollbackStatus(vaultId);
  }
}
