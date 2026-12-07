/**
 * BASTION ENCLAVE V6 :: CANONICAL SERIALIZATION & SCHEMA VALIDATION
 */

import { VaultState } from "../../../types";
import { randomBytes, utf8Decode, utf8Encode } from "../crypto/bytes";

export class BastionSerializer {
  private static ORDER_ROOT = [
    "version",
    "entropy",
    "flags",
    "lastModified",
    "locker",
    "contacts",
    "notes",
    "configs",
  ];

  private static ORDER_CONFIG = [
    "id",
    "name",
    "username",
    "category",
    "version",
    "length",
    "useSymbols",
    "customPassword",
    "createdAt",
    "updatedAt",
    "usageCount",
    "sortOrder",
  ];

  private static ORDER_NOTE = ["id", "updatedAt", "title", "content"];
  private static ORDER_CONTACT = ["id", "updatedAt", "name", "email", "phone", "address", "notes"];
  private static ORDER_RESONANCE = ["id", "timestamp", "label", "size", "mime", "key", "hash", "embedded"];

  static serialize(state: VaultState): string {
    const ordered: Record<string, any> = this.reorder(state, this.ORDER_ROOT);

    if (state.configs) ordered.configs = state.configs.map((c) => this.reorder(c, this.ORDER_CONFIG));
    if (state.notes) ordered.notes = state.notes.map((n) => this.reorder(n, this.ORDER_NOTE));
    if (state.contacts) ordered.contacts = state.contacts.map((c) => this.reorder(c, this.ORDER_CONTACT));
    if (state.locker) ordered.locker = state.locker.map((l) => this.reorder(l, this.ORDER_RESONANCE));

    return JSON.stringify(ordered);
  }

  private static reorder(obj: any, order: string[]): any {
    if (!obj || typeof obj !== "object") return obj;
    const out: Record<string, any> = {};

    for (const key of order) {
      if (Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== undefined) {
        out[key] = obj[key];
      }
    }

    const remaining = Object.keys(obj)
      .filter((k) => !order.includes(k))
      .sort();
    for (const key of remaining) {
      if (obj[key] !== undefined) {
        out[key] = obj[key];
      }
    }
    return out;
  }

  /**
   * Wraps the JSON string in a length-prefixed binary frame with CSPRNG padding.
   * Format: [LENGTH (4B LE)] + [JSON] + [RANDOM PADDING (128..1024 bytes)]
   */
  static frame(json: string): Uint8Array {
    const jsonBytes = utf8Encode(json);
    const len = jsonBytes.length;

    const randWord = randomBytes(2);
    const randVal = randWord[0] | (randWord[1] << 8);
    const minPadding = 128;
    const maxPadding = 1024;
    const paddingNeeded = minPadding + (randVal % (maxPadding - minPadding + 1));

    const totalRaw = 4 + len;
    const buffer = new Uint8Array(totalRaw + paddingNeeded);
    const view = new DataView(buffer.buffer);

    view.setUint32(0, len, true);
    buffer.set(jsonBytes, 4);
    buffer.set(randomBytes(paddingNeeded), totalRaw);

    return buffer;
  }

  /**
   * Strictly unwraps a binary frame. Rejects malformed or truncated frames.
   */
  static deframe(data: Uint8Array, strict = true): string {
    if (data.length < 4) {
      if (strict) throw new Error("Malformed frame: buffer shorter than 4-byte length header");
      return utf8Decode(data);
    }

    const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const claimedLen = view.getUint32(0, true);

    if (claimedLen === 0 || claimedLen > data.length - 4) {
      if (strict) {
        throw new Error(`Malformed frame: claimed length ${claimedLen} exceeds payload bounds ${data.length - 4}`);
      }
      return utf8Decode(data);
    }

    return utf8Decode(data.slice(4, 4 + claimedLen));
  }
}

export function validateVaultStateSchema(state: any): asserts state is VaultState {
  if (!state || typeof state !== "object") {
    throw new Error("Schema Error: Vault state must be an object");
  }
  if (!state.entropy || typeof state.entropy !== "string" || !/^[0-9a-fA-F]{64}$/.test(state.entropy)) {
    throw new Error("Schema Error: Missing or malformed 32-byte hex entropy");
  }
  if (!Array.isArray(state.configs)) throw new Error("Schema Error: configs must be an array");
  if (!Array.isArray(state.notes)) throw new Error("Schema Error: notes must be an array");
  if (!Array.isArray(state.contacts)) throw new Error("Schema Error: contacts must be an array");
  if (!Array.isArray(state.locker)) throw new Error("Schema Error: locker must be an array");
  if (typeof state.version !== "number" || !Number.isInteger(state.version) || state.version < 0) {
    throw new Error("Schema Error: Invalid vault version counter");
  }
}
