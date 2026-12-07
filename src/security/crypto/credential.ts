/**
 * BASTION ENCLAVE V6 :: DETERMINISTIC CREDENTIAL DERIVATION & UNBIASED CSPRNG
 *
 * Fixes V5 credential rotation defect:
 * - Incorporates `ctx.version` cleanly into the HKDF-SHA-256 context string.
 * - Uses length-prefixed fields to prevent delimiter-collision ambiguity.
 * - Uses explicit domain separation (`BASTION_CREDENTIAL_V6::`).
 * - Supports retrieving historical versions (v1..vN) without altering state.
 * - Enforces unbiased rejection sampling (zero modulo bias).
 */

import { VaultConfig } from "../../../types";
import { CREDENTIAL_DOMAIN_PREFIX } from "../protocol/constants";
import { hex2buf, utf8Encode, wipeBytes } from "./bytes";
import { hkdfSha256 } from "./hkdf";

export const CREDENTIAL_GLYPHS = {
  ALPHA: "abcdefghijklmnopqrstuvwxyz",
  CAPS: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  NUM: "0123456789",
  SYM: "!@#$%^&*()_+-=[]{}|;:,.<>?",
} as const;

export interface CredentialDerivationInput {
  service: string;
  username: string;
  version: number;
  length: number;
  useSymbols: boolean;
}

/**
 * Generates an unbiased random string from `charset` using CSPRNG + rejection sampling.
 * Replaces biased `x % charset.length` patterns across auth and password generators.
 */
export function generateUnbiasedRandomString(length: number, charset: string): string {
  if (!Number.isInteger(length) || length <= 0 || length > 4096) {
    throw new Error(`Invalid random string length: ${length}`);
  }
  if (!charset || charset.length === 0 || charset.length > 256) {
    throw new Error("Charset must contain between 1 and 256 characters");
  }

  const poolLen = charset.length;
  const limit = Math.floor(256 / poolLen) * poolLen;
  let result = "";

  while (result.length < length) {
    const needed = Math.max(32, (length - result.length) * 2);
    const buf = new Uint8Array(needed);
    globalThis.crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && result.length < length; i++) {
      if (buf[i] < limit) {
        result += charset[buf[i] % poolLen];
      }
    }
    buf.fill(0);
  }

  return result;
}

/**
 * Builds canonical, collision-free HKDF info context with explicit domain separation
 * and length-prefixed service/username fields plus credential version.
 */
export function buildCredentialContextInfo(
  input: CredentialDerivationInput,
  counter: number
): Uint8Array {
  if (!Number.isInteger(input.version) || input.version < 1) {
    throw new Error(`Credential version must be an integer >= 1 (got ${input.version})`);
  }
  if (!Number.isInteger(input.length) || input.length < 4 || input.length > 256) {
    throw new Error(`Credential length must be between 4 and 256 (got ${input.length})`);
  }
  if (!Number.isInteger(counter) || counter < 0) {
    throw new Error(`Derivation counter must be >= 0`);
  }

  const serviceNorm = input.service.trim().toLowerCase();
  const userNorm = input.username.trim().toLowerCase();
  const serviceBytes = utf8Encode(serviceNorm);
  const userBytes = utf8Encode(userNorm);

  const infoStr =
    `${CREDENTIAL_DOMAIN_PREFIX}` +
    `s(${serviceBytes.length}):${serviceNorm}|` +
    `u(${userBytes.length}):${userNorm}|` +
    `v:${input.version}|` +
    `len:${input.length}|` +
    `sym:${input.useSymbols ? 1 : 0}|` +
    `ctr:${counter}`;

  return utf8Encode(infoStr);
}

/**
 * Normalizes seed input (64-char hex string or raw Uint8Array) to IKM bytes.
 */
function normalizeSeedMaterial(masterSeedOrKey: string | Uint8Array): { bytes: Uint8Array; owned: boolean } {
  if (masterSeedOrKey instanceof Uint8Array) {
    if (masterSeedOrKey.length < 16) {
      throw new Error("Master seed bytes must be at least 16 bytes");
    }
    return { bytes: masterSeedOrKey, owned: false };
  }
  const clean = masterSeedOrKey.trim();
  if (/^[0-9a-fA-F]{64}$/.test(clean)) {
    return { bytes: hex2buf(clean), owned: true };
  }
  if (clean.length === 0) {
    throw new Error("Master seed cannot be empty");
  }
  return { bytes: utf8Encode(clean), owned: true };
}

/**
 * Deterministic V6 credential derivation using HKDF-SHA-256 + rejection sampling.
 * Different `version` values ALWAYS produce independent credentials; identical inputs
 * produce identical credentials across runs and implementations (JS/Rust parity).
 */
export async function deriveCredentialV6(
  masterSeedOrKey: string | Uint8Array,
  ctx: Pick<VaultConfig, "name" | "username" | "version" | "length" | "useSymbols" | "customPassword">,
  overrideVersion?: number
): Promise<string> {
  if (overrideVersion === undefined && ctx.customPassword?.length) {
    return ctx.customPassword;
  }

  const effectiveVersion = overrideVersion ?? ctx.version;
  const pool =
    CREDENTIAL_GLYPHS.ALPHA +
    CREDENTIAL_GLYPHS.CAPS +
    CREDENTIAL_GLYPHS.NUM +
    (ctx.useSymbols ? CREDENTIAL_GLYPHS.SYM : "");

  const limit = Math.floor(256 / pool.length) * pool.length;
  const { bytes: ikm, owned } = normalizeSeedMaterial(masterSeedOrKey);
  const salt = utf8Encode("BASTION_CREDENTIAL_SALT_V6");

  try {
    let out = "";
    let counter = 0;

    while (out.length < ctx.length) {
      const info = buildCredentialContextInfo(
        {
          service: ctx.name,
          username: ctx.username,
          version: effectiveVersion,
          length: ctx.length,
          useSymbols: ctx.useSymbols,
        },
        counter
      );

      const streamLen = Math.min(256, Math.max(64, (ctx.length - out.length) * 4));
      const stream = await hkdfSha256(ikm, salt, info, streamLen);

      for (let i = 0; i < stream.length && out.length < ctx.length; i++) {
        if (stream[i] < limit) {
          out += pool[stream[i] % pool.length];
        }
      }

      wipeBytes(stream);
      counter++;
    }

    return out;
  } finally {
    if (owned) wipeBytes(ikm);
  }
}
