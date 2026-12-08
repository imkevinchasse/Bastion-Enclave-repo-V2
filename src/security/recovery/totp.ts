/**
 * BASTION ENCLAVE V6 :: LOCAL TOTP & OFFLINE QR CODE GENERATION
 *
 * Eliminates external `api.qrserver.com` requests by rendering QR codes
 * 100% locally via the `qrcode` library, and enforces replay protection
 * against reused 30-second time-step counters.
 */

import QRCode from "qrcode";
import { constantTimeEqual, randomBytes, toArrayBuffer, utf8Encode } from "../crypto/bytes";

export interface TotpVerifyResult {
  valid: boolean;
  matchedCounter?: number;
  reason?: string;
}

export class TOTP {
  static generateSecret(): string {
    const buffer = randomBytes(20);
    return this.base32Encode(buffer);
  }

  static async getCode(secretBase32: string, timeStep = 30, timestampMs = Date.now()): Promise<string> {
    const secret = this.base32Decode(secretBase32);
    const counter = Math.floor(timestampMs / 1000 / timeStep);
    return this.getCodeForCounter(secret, counter);
  }

  static async verify(
    secretBase32: string,
    code: string,
    window = 1,
    timestampMs = Date.now()
  ): Promise<boolean> {
    const res = await this.verifyWithReplayProtection(secretBase32, code, {
      window,
      timestampMs,
    });
    return res.valid;
  }

  /**
   * Verifies a 6-digit RFC 6238 TOTP code with constant-time comparison and
   * monotonic counter replay protection (`counter > lastAcceptedCounter`).
   */
  static async verifyWithReplayProtection(
    secretBase32: string,
    code: string,
    options: {
      window?: number;
      timestampMs?: number;
      lastAcceptedCounter?: number;
    } = {}
  ): Promise<TotpVerifyResult> {
    const cleanCode = (code || "").trim();
    if (!/^\d{6}$/.test(cleanCode)) {
      return { valid: false, reason: "TOTP code must be a 6-digit numeric string." };
    }
    if (!secretBase32 || secretBase32.trim().length < 16) {
      return { valid: false, reason: "TOTP enrollment secret is missing or invalid." };
    }

    const window = options.window ?? 1;
    const timestampMs = options.timestampMs ?? Date.now();
    const secret = this.base32Decode(secretBase32);
    const currentCounter = Math.floor(timestampMs / 1000 / 30);
    const cleanBytes = utf8Encode(cleanCode);

    for (let i = -window; i <= window; i++) {
      const counter = currentCounter + i;
      if (counter < 0) continue;
      const generated = await this.getCodeForCounter(secret, counter);
      if (constantTimeEqual(utf8Encode(generated), cleanBytes)) {
        if (
          options.lastAcceptedCounter !== undefined &&
          options.lastAcceptedCounter >= 0 &&
          counter <= options.lastAcceptedCounter
        ) {
          return {
            valid: false,
            reason: "TOTP code has already been used or belongs to an expired time window (replay rejected).",
          };
        }
        return { valid: true, matchedCounter: counter };
      }
    }

    return { valid: false, reason: "Invalid or expired 6-digit TOTP code." };
  }

  static buildOtpAuthUri(secretBase32: string, accountLabel = "Bastion:Recovery", issuer = "BastionEnclave"): string {
    const cleanSecret = secretBase32.replace(/\s+/g, "").toUpperCase();
    return `otpauth://totp/${encodeURIComponent(accountLabel)}?secret=${cleanSecret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
  }

  /**
   * Generates a local PNG data URL QR code completely offline (zero third-party network calls).
   */
  static async generateLocalQrDataUrl(totpUri: string): Promise<string> {
    return QRCode.toDataURL(totpUri, {
      errorCorrectionLevel: "M",
      margin: 2,
      width: 180,
      color: {
        dark: "#0f172a",
        light: "#ffffff",
      },
    });
  }

  /**
   * Generates a local SVG QR code completely offline.
   */
  static async generateLocalQrSvg(totpUri: string): Promise<string> {
    return QRCode.toString(totpUri, {
      type: "svg",
      errorCorrectionLevel: "M",
      margin: 2,
      width: 180,
    });
  }

  private static async getCodeForCounter(secret: Uint8Array, counter: number): Promise<string> {
    const counterBuffer = new ArrayBuffer(8);
    const view = new DataView(counterBuffer);
    const high = Math.floor(counter / 0x100000000);
    const low = counter >>> 0;
    view.setUint32(0, high, false);
    view.setUint32(4, low, false);

    const key = await globalThis.crypto.subtle.importKey(
      "raw",
      toArrayBuffer(secret),
      { name: "HMAC", hash: "SHA-1" },
      false,
      ["sign"]
    );

    const signature = await globalThis.crypto.subtle.sign("HMAC", key, counterBuffer);
    const hmac = new Uint8Array(signature);
    const offset = hmac[hmac.length - 1] & 0xf;
    const code =
      (((hmac[offset] & 0x7f) << 24) |
        ((hmac[offset + 1] & 0xff) << 16) |
        ((hmac[offset + 2] & 0xff) << 8) |
        (hmac[offset + 3] & 0xff)) %
      1_000_000;

    return code.toString().padStart(6, "0");
  }

  private static base32Encode(buffer: Uint8Array): string {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits = 0;
    let value = 0;
    let output = "";
    for (let i = 0; i < buffer.length; i++) {
      value = (value << 8) | buffer[i];
      bits += 8;
      while (bits >= 5) {
        output += alphabet[(value >>> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) {
      output += alphabet[(value << (5 - bits)) & 31];
    }
    return output;
  }

  private static base32Decode(input: string): Uint8Array {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bits = 0;
    let value = 0;
    let index = 0;
    const output = new Uint8Array(Math.ceil((input.length * 5) / 8));
    for (let i = 0; i < input.length; i++) {
      const val = alphabet.indexOf(input[i].toUpperCase());
      if (val === -1) continue;
      value = (value << 5) | val;
      bits += 5;
      if (bits >= 8) {
        output[index++] = (value >>> (bits - 8)) & 255;
        bits -= 8;
      }
    }
    return output.slice(0, index);
  }
}
