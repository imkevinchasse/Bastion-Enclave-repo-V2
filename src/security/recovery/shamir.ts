/**
 * BASTION ENCLAVE V6 :: THRESHOLD CRYPTOGRAPHY (SHAMIR SECRET SHARING OVER F_p)
 *
 * Improvements over V5:
 * - Strict share validation: rejects duplicate x-coordinates, mismatched setId,
 *   mismatched threshold k, mismatched ciphertext payload, out-of-range field elements,
 *   and malformed share strings.
 * - Unbiased random polynomial coefficients in [0, PRIME) via rejection sampling.
 * - Authenticated inner payload with AAD binding setId, threshold, and share count.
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

export const SHAMIR_PRIME = 2n ** 256n - 2n ** 32n - 977n;

export interface ParsedShare {
  format: "bst_v6" | "bst_p256";
  setId: string;
  k: number;
  n?: number;
  x: bigint;
  y: bigint;
  payloadHex: string;
}

function modAdd(a: bigint, b: bigint): bigint {
  return (a + b) % SHAMIR_PRIME;
}

function modSub(a: bigint, b: bigint): bigint {
  return ((a - b) % SHAMIR_PRIME + SHAMIR_PRIME) % SHAMIR_PRIME;
}

function modMul(a: bigint, b: bigint): bigint {
  return (a * b) % SHAMIR_PRIME;
}

function modPow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = base % SHAMIR_PRIME;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % SHAMIR_PRIME;
    b = (b * b) % SHAMIR_PRIME;
    e >>= 1n;
  }
  return result;
}

function modInv(n: bigint): bigint {
  if (n === 0n) throw new Error("Modular inverse of zero is undefined (duplicate or zero x)");
  return modPow(n, SHAMIR_PRIME - 2n);
}

function randomFieldElement(): bigint {
  while (true) {
    const buf = randomBytes(32);
    let val = 0n;
    for (const b of buf) {
      val = (val << 8n) + BigInt(b);
    }
    buf.fill(0);
    if (val < SHAMIR_PRIME) return val;
  }
}

export function parseShare(raw: string): ParsedShare {
  const clean = raw.trim();
  const parts = clean.split("_");

  if (parts.length === 8 && parts[0] === "bst" && parts[1] === "v6") {
    const [, , setId, kStr, nStr, xStr, yHex, payloadHex] = parts;
    if (!/^[0-9a-fA-F]{8,32}$/.test(setId)) throw new Error("Malformed share setId");
    const k = Number(kStr);
    const n = Number(nStr);
    const xNum = Number(xStr);
    if (!Number.isInteger(k) || k < 2 || k > 255) throw new Error("Invalid share threshold k");
    if (!Number.isInteger(n) || n < k || n > 255) throw new Error("Invalid share total n");
    if (!Number.isInteger(xNum) || xNum < 1 || xNum > n) throw new Error(`Share x=${xNum} out of range 1..${n}`);
    if (!/^[0-9a-fA-F]{1,64}$/.test(yHex)) throw new Error("Malformed share y-coordinate");
    const y = BigInt("0x" + yHex);
    if (y < 0n || y >= SHAMIR_PRIME) throw new Error("Share y-coordinate out of field bounds");
    if (!/^[0-9a-fA-F]+$/.test(payloadHex) || payloadHex.length < 56 || payloadHex.length % 2 !== 0) {
      throw new Error("Malformed share encrypted payload");
    }
    return { format: "bst_v6", setId, k, n, x: BigInt(xNum), y, payloadHex };
  }

  // Legacy V5 share format support (with strict validation)
  if (parts.length === 7 && parts[0] === "bst" && parts[1] === "p256") {
    const [, , setId, kStr, xStr, yHex, payloadHex] = parts;
    if (!/^[0-9a-fA-F]{8,32}$/.test(setId)) throw new Error("Malformed legacy share setId");
    const k = Number(kStr);
    const xNum = Number(xStr);
    if (!Number.isInteger(k) || k < 2 || k > 255) throw new Error("Invalid legacy share threshold");
    if (!Number.isInteger(xNum) || xNum < 1 || xNum > 255) throw new Error("Invalid legacy share index");
    if (!/^[0-9a-fA-F]{1,64}$/.test(yHex)) throw new Error("Malformed legacy share y-coordinate");
    const y = BigInt("0x" + yHex);
    if (y < 0n || y >= SHAMIR_PRIME) throw new Error("Legacy share y-coordinate out of bounds");
    if (!/^[0-9a-fA-F]+$/.test(payloadHex) || payloadHex.length < 56 || payloadHex.length % 2 !== 0) {
      throw new Error("Malformed legacy share payload");
    }
    return { format: "bst_p256", setId, k, x: BigInt(xNum), y, payloadHex };
  }

  throw new Error("Unrecognized or malformed Bastion Shamir share format");
}

export class SecretSharer {
  static async split(secretStr: string, shares: number, threshold: number): Promise<string[]> {
    if (!Number.isInteger(shares) || shares < 2 || shares > 255) {
      throw new Error("Total shares must be an integer between 2 and 255");
    }
    if (!Number.isInteger(threshold) || threshold < 2 || threshold > shares) {
      throw new Error("Threshold must be at least 2 and at most total shares");
    }
    if (!secretStr) {
      throw new Error("Secret to share cannot be empty");
    }

    const setId = buf2hex(randomBytes(8));
    // Pick sessionKeyBytes < SHAMIR_PRIME so secretInt fits canonically in F_p
    let secretInt = 0n;
    const sessionKeyBytes = new Uint8Array(32);
    while (true) {
      const candidate = randomBytes(32);
      let candidateInt = 0n;
      for (const b of candidate) candidateInt = (candidateInt << 8n) + BigInt(b);
      if (candidateInt > 0n && candidateInt < SHAMIR_PRIME) {
        sessionKeyBytes.set(candidate);
        secretInt = candidateInt;
        candidate.fill(0);
        break;
      }
      candidate.fill(0);
    }

    const iv = randomBytes(12);
    const aad = utf8Encode(`BASTION_SHAMIR_V6::${setId}::${threshold}::${shares}`);
    const encryptedSecret = await aesGcmEncrypt(
      sessionKeyBytes,
      utf8Encode(secretStr),
      iv,
      aad,
      CipherAlgId.AES_256_GCM
    );
    wipeBytes(sessionKeyBytes);

    const payload = new Uint8Array(12 + encryptedSecret.length);
    payload.set(iv, 0);
    payload.set(encryptedSecret, 12);
    const payloadHex = buf2hex(payload);

    const coeffs: bigint[] = [secretInt];
    for (let i = 1; i < threshold; i++) {
      coeffs.push(randomFieldElement());
    }

    const out: string[] = [];
    for (let x = 1; x <= shares; x++) {
      let y = 0n;
      const xBig = BigInt(x);
      for (let i = coeffs.length - 1; i >= 0; i--) {
        y = modAdd(modMul(y, xBig), coeffs[i]);
      }
      out.push(`bst_v6_${setId}_${threshold}_${shares}_${x}_${y.toString(16)}_${payloadHex}`);
    }

    return out;
  }

  static async combine(shards: string[]): Promise<string> {
    if (!Array.isArray(shards) || shards.length === 0) {
      throw new Error("No shares provided");
    }

    const parsed = shards.map(parseShare);
    const first = parsed[0];

    // Strict consistency checks across all supplied shares
    const seenX = new Set<string>();
    for (const share of parsed) {
      if (share.format !== first.format) {
        throw new Error("Cannot mix V6 and legacy share formats");
      }
      if (share.setId !== first.setId) {
        throw new Error("Share mismatch: shares belong to different recovery sets");
      }
      if (share.k !== first.k || share.n !== first.n) {
        throw new Error("Share mismatch: threshold parameters do not match");
      }
      if (share.payloadHex !== first.payloadHex) {
        throw new Error("Share mismatch: encrypted payload differs across shares");
      }
      const xKey = share.x.toString();
      if (seenX.has(xKey)) {
        throw new Error(`Duplicate share index detected (x=${xKey}). Distinct shares are required.`);
      }
      seenX.add(xKey);
    }

    if (parsed.length < first.k) {
      throw new Error(`Insufficient shares: provided ${parsed.length}, threshold requires ${first.k}`);
    }

    const kShares = parsed.slice(0, first.k);
    let secretInt = 0n;

    for (let j = 0; j < kShares.length; j++) {
      const xj = kShares[j].x;
      const yj = kShares[j].y;
      let num = 1n;
      let den = 1n;
      for (let m = 0; m < kShares.length; m++) {
        if (m === j) continue;
        const xm = kShares[m].x;
        num = modMul(num, modSub(0n, xm));
        den = modMul(den, modSub(xj, xm));
      }
      secretInt = modAdd(secretInt, modMul(yj, modMul(num, modInv(den))));
    }

    const hexKey = secretInt.toString(16).padStart(64, "0");
    if (hexKey.length !== 64) {
      throw new Error("Reconstructed key exceeded 256-bit bounds (corrupt or substituted share)");
    }
    const sessionKeyBytes = hex2buf(hexKey);
    const payloadBytes = hex2buf(first.payloadHex);
    const iv = payloadBytes.slice(0, 12);
    const cipher = payloadBytes.slice(12);

    try {
      const aad =
        first.format === "bst_v6"
          ? utf8Encode(`BASTION_SHAMIR_V6::${first.setId}::${first.k}::${first.n}`)
          : new Uint8Array(0);

      if (first.format === "bst_v6") {
        const plain = await aesGcmDecrypt(sessionKeyBytes, cipher, iv, aad, CipherAlgId.AES_256_GCM);
        return utf8Decode(plain);
      } else {
        const key = await globalThis.crypto.subtle.importKey(
          "raw",
          sessionKeyBytes.buffer as ArrayBuffer,
          { name: "AES-GCM" },
          false,
          ["decrypt"]
        );
        const decrypted = await globalThis.crypto.subtle.decrypt(
          { name: "AES-GCM", iv },
          key,
          cipher
        );
        return utf8Decode(new Uint8Array(decrypted));
      }
    } finally {
      wipeBytes(sessionKeyBytes);
    }
  }
}
