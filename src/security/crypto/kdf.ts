/**
 * BASTION ENCLAVE V6 :: MEMORY-HARD KEY DERIVATION (ARGON2ID)
 *
 * Uses hash-wasm's audited Argon2id WebAssembly implementation.
 * Never silently falls back to PBKDF2 for V6 operations.
 * Legacy PBKDF2 is strictly isolated in deriveLegacyV5PBKDF2() for
 * authenticated read-only migration of V5 vaults.
 */

import { argon2id } from "hash-wasm";
import {
  Argon2idParams,
  DEFAULT_ARGON2ID_PARAMS,
  LEGACY_V5_CONFIG,
} from "../protocol/constants";
import { validateArgon2idParams } from "../protocol/envelope";
import { toArrayBuffer } from "./bytes";

export interface Argon2BenchmarkResult {
  params: Argon2idParams;
  durationMs: number;
  recommended: boolean;
}

/**
 * Derives a 32-byte key from a password and 16-byte random salt using Argon2id.
 * Enforces strict parameter bounds before execution to prevent resource DoS.
 */
export async function deriveArgon2id(
  password: Uint8Array,
  salt: Uint8Array,
  params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS,
  strictMin = true
): Promise<Uint8Array> {
  if (!password || password.length === 0) {
    throw new Error("Password cannot be empty for Argon2id derivation");
  }
  if (!salt || salt.length < 16) {
    throw new Error("Argon2id salt must be at least 16 bytes");
  }
  validateArgon2idParams(params, strictMin);

  const derived = await argon2id({
    password,
    salt,
    iterations: params.iterations,
    parallelism: params.parallelism,
    memorySize: params.memorySizeKiB,
    hashLength: params.hashLength,
    outputType: "binary",
  });

  if (!(derived instanceof Uint8Array) || derived.length !== params.hashLength) {
    throw new Error("Argon2id returned unexpected output length");
  }

  return derived;
}

/**
 * Benchmarks Argon2id latency on the current device for parameter tuning.
 */
export async function benchmarkArgon2id(
  params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS
): Promise<Argon2BenchmarkResult> {
  validateArgon2idParams(params, false);
  const testPassword = new Uint8Array([0x62, 0x61, 0x73, 0x74, 0x69, 0x6f, 0x6e]);
  const testSalt = new Uint8Array(16).fill(0x5a);

  const start = performance.now();
  const out = await argon2id({
    password: testPassword,
    salt: testSalt,
    iterations: params.iterations,
    parallelism: params.parallelism,
    memorySize: params.memorySizeKiB,
    hashLength: params.hashLength,
    outputType: "binary",
  });
  out.fill(0);
  const durationMs = Math.round((performance.now() - start) * 100) / 100;

  return {
    params,
    durationMs,
    recommended: durationMs >= 150 && durationMs <= 2500,
  };
}

/**
 * ISOLATED LEGACY V5 SUPPORT ONLY.
 * Do not use for any V6 encryption, backup, or credential generation.
 */
export async function deriveLegacyV5PBKDF2(
  password: Uint8Array,
  salt: Uint8Array,
  iterations: number = LEGACY_V5_CONFIG.PBKDF2_ITERATIONS,
  length: number = LEGACY_V5_CONFIG.HASH_LEN
): Promise<Uint8Array> {
  const baseKey = await globalThis.crypto.subtle.importKey(
    "raw",
    toArrayBuffer(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const bits = await globalThis.crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: toArrayBuffer(salt),
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    length * 8
  );
  return new Uint8Array(bits);
}
