/**
 * BASTION ENCLAVE V6 :: EXTERNAL ROLLBACK PROTECTION ANCHOR
 *
 * Moves the monotonic trusted version anchor OUTSIDE the encrypted vault payload
 * into dedicated browser storage (`BastionSecurityAnchors` IndexedDB + `localStorage` mirror),
 * optionally authenticated with a non-extractable IndexedDB HMAC-SHA-256 key.
 *
 * Honest Threat-Model Disclosure:
 * IndexedDB and localStorage are not independent hardware security boundaries. An attacker
 * who can snapshot and restore the entire browser profile directory can replace both the
 * encrypted vault and its local browser anchor. In browser-only deployments without external
 * hardware/remote attestation, rollback protection is best-effort.
 */

import { buf2hex, hex2buf, toArrayBuffer, utf8Encode } from "../crypto/bytes";
import { DeviceTrustService } from "../keys/deviceTrust";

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
    try {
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
    } catch {
      return { signed: rec, hmacBacked: false };
    }
  }

  private static async verifyRecord(rec: ExternalAnchorRecord): Promise<boolean> {
    if (!rec.hmacHex) return true;
    if (typeof indexedDB === "undefined") return false;
    try {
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

  private static readMirror(vaultId: string): ExternalAnchorRecord | null {
    if (typeof localStorage === "undefined") return null;
    const raw = localStorage.getItem(`${MIRROR_PREFIX}${vaultId}`);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as ExternalAnchorRecord;
    } catch {
      return null;
    }
  }

  private static writeMirror(rec: ExternalAnchorRecord): void {
    if (typeof localStorage === "undefined") return;
    localStorage.setItem(`${MIRROR_PREFIX}${rec.vaultId}`, JSON.stringify(rec));
  }

  private static async readIdbAnchor(vaultId: string): Promise<ExternalAnchorRecord | null> {
    if (typeof indexedDB === "undefined") return null;
    try {
      const db = await this.openDB();
      try {
        return await new Promise<ExternalAnchorRecord | null>((resolve) => {
          const tx = db.transaction(ANCHOR_STORE, "readonly");
          const req = tx.objectStore(ANCHOR_STORE).get(vaultId);
          req.onsuccess = () => resolve((req.result as ExternalAnchorRecord | undefined) ?? null);
          req.onerror = () => resolve(null);
        });
      } finally {
        db.close();
      }
    } catch {
      return null;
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
   * Checks a vault generation number against the external monotonic anchor.
   */
  static async checkVersion(
    vaultId: string,
    presentedGeneration: number
  ): Promise<RollbackCheckReport> {
    const [idbRec, mirrorRec] = await Promise.all([
      this.readIdbAnchor(vaultId),
      Promise.resolve(this.readMirror(vaultId)),
    ]);

    let anchorTampered = false;
    if (idbRec && !(await this.verifyRecord(idbRec))) {
      anchorTampered = true;
    }
    if (mirrorRec && !(await this.verifyRecord(mirrorRec))) {
      anchorTampered = true;
    }

    const knownMaxGeneration = Math.max(
      idbRec?.maxGeneration ?? 0,
      mirrorRec?.maxGeneration ?? 0
    );

    const hmacBacked = Boolean(idbRec?.hmacHex || mirrorRec?.hmacHex);
    const assuranceLevel: RollbackAssuranceLevel = hmacBacked
      ? "BEST_EFFORT_BROWSER_STORAGE_HMAC"
      : "BEST_EFFORT_BROWSER_STORAGE";

    const rollbackDetected = knownMaxGeneration > 0 && presentedGeneration < knownMaxGeneration;

    let reason: string | undefined;
    if (anchorTampered) {
      reason = "External rollback anchor HMAC verification failed; local browser storage may have been tampered with.";
    } else if (rollbackDetected) {
      reason = `Presented vault generation v${presentedGeneration} is older than trusted external anchor v${knownMaxGeneration}.`;
    }

    return {
      rollbackDetected,
      anchorTampered,
      presentedGeneration,
      knownMaxGeneration,
      assuranceLevel,
      honestDisclosure: this.HONEST_DISCLOSURE,
      reason,
    };
  }

  /**
   * Advances the external monotonic anchor after an authenticated vault write or verified unlock.
   * Refuses silent regression unless `allowLower` is explicitly false -> throws on regression.
   */
  static async recordAcceptedVersion(
    vaultId: string,
    generation: number,
    keyIdHex: string
  ): Promise<ExternalAnchorRecord> {
    const current = await this.checkVersion(vaultId, generation);
    if (current.rollbackDetected) {
      throw new Error(
        `Rollback blocked: cannot overwrite external anchor v${current.knownMaxGeneration} with older v${generation}`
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
  }
}
