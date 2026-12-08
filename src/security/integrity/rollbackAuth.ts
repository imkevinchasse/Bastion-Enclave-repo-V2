/**
 * BASTION ENCLAVE V6.1 :: SEALED ROLLBACK RECOVERY AUTHORIZATION AUTHORITY
 *
 * Ensures that resetting or re-anchoring `RollbackProtectionService` cannot be triggered
 * by an unlocked vault session or a caller-invented boolean (`{ recoveryAuthorized: true }`).
 *
 * Security Properties:
 * - Single-claim issuer channel: only `RecoveryService` claims the issuer at module init.
 * - Non-forgeable grant verification: combines an unexported `WeakMap` object-identity
 *   table, an ephemeral non-extractable runtime HMAC-SHA-256 key, strict binding to
 *   `(vaultId, trustedGeneration, recoveryEpoch)`, short TTL, and single-use consumption.
 */

import { buf2hex, hex2buf, randomBytes, toArrayBuffer, utf8Encode } from "../crypto/bytes";

export type RollbackRecoveryMethod =
  | "device_plus_external_recovery"
  | "external_shares_recovery";

export interface RollbackAuthorizationToken {
  readonly tokenId: string;
  readonly vaultId: string;
  readonly trustedGeneration: number;
  readonly method: RollbackRecoveryMethod;
  readonly recoveryEpoch: number;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly macHex: string;
}

interface InternalRollbackGrant {
  tokenId: string;
  vaultId: string;
  trustedGeneration: number;
  method: RollbackRecoveryMethod;
  recoveryEpoch: number;
  issuedAt: number;
  expiresAt: number;
  macHex: string;
  consumed: boolean;
}

export interface IssueRollbackGrantParams {
  vaultId: string;
  trustedGeneration: number;
  method: RollbackRecoveryMethod;
  recoveryEpoch: number;
  ttlMs?: number;
}

const TOKEN_TTL_MS = 5 * 60 * 1000;
const activeGrants = new WeakMap<object, InternalRollbackGrant>();
let issuerClaimed = false;
let runtimeMacKeyPromise: Promise<CryptoKey> | null = null;

async function getRuntimeMacKey(): Promise<CryptoKey> {
  if (!runtimeMacKeyPromise) {
    runtimeMacKeyPromise = globalThis.crypto.subtle.generateKey(
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign", "verify"]
    );
  }
  return runtimeMacKeyPromise;
}

function canonicalTokenPayload(
  tokenId: string,
  vaultId: string,
  trustedGeneration: number,
  method: RollbackRecoveryMethod,
  recoveryEpoch: number,
  issuedAt: number,
  expiresAt: number
): Uint8Array {
  return utf8Encode(
    `BASTION_ROLLBACK_AUTH_V6_1::${tokenId}::${vaultId}::${trustedGeneration}::${method}::${recoveryEpoch}::${issuedAt}::${expiresAt}`
  );
}

export interface RollbackAuthorizationIssuer {
  issue(params: IssueRollbackGrantParams): Promise<RollbackAuthorizationToken>;
}

/**
 * Single-use module bootstrap called exclusively by `RecoveryService`.
 * Rejects any second caller attempting to acquire a token issuer.
 */
export function claimRollbackAuthorizationIssuer(): RollbackAuthorizationIssuer {
  if (issuerClaimed) {
    throw new Error("Rollback authorization issuer channel has already been claimed.");
  }
  issuerClaimed = true;

  return {
    async issue(params: IssueRollbackGrantParams): Promise<RollbackAuthorizationToken> {
      if (!params.vaultId || typeof params.vaultId !== "string") {
        throw new Error("Invalid vaultId for rollback authorization grant.");
      }
      if (!Number.isInteger(params.trustedGeneration) || params.trustedGeneration < 1) {
        throw new Error("Invalid trustedGeneration for rollback authorization grant.");
      }
      if (!Number.isInteger(params.recoveryEpoch) || params.recoveryEpoch < 1) {
        throw new Error("Invalid recoveryEpoch for rollback authorization grant.");
      }

      const tokenId = buf2hex(randomBytes(16));
      const issuedAt = Date.now();
      const ttl = params.ttlMs ?? TOKEN_TTL_MS;
      const expiresAt = issuedAt + ttl;

      const key = await getRuntimeMacKey();
      const macBuf = await globalThis.crypto.subtle.sign(
        "HMAC",
        key,
        toArrayBuffer(
          canonicalTokenPayload(
            tokenId,
            params.vaultId,
            params.trustedGeneration,
            params.method,
            params.recoveryEpoch,
            issuedAt,
            expiresAt
          )
        )
      );
      const macHex = buf2hex(macBuf);

      const token: RollbackAuthorizationToken = Object.freeze({
        tokenId,
        vaultId: params.vaultId,
        trustedGeneration: params.trustedGeneration,
        method: params.method,
        recoveryEpoch: params.recoveryEpoch,
        issuedAt,
        expiresAt,
        macHex,
      });

      activeGrants.set(token, {
        tokenId,
        vaultId: params.vaultId,
        trustedGeneration: params.trustedGeneration,
        method: params.method,
        recoveryEpoch: params.recoveryEpoch,
        issuedAt,
        expiresAt,
        macHex,
        consumed: false,
      });

      return token;
    },
  };
}

/**
 * Validates and atomically consumes a `RollbackAuthorizationToken`.
 * Rejects caller-invented objects, cloned/mutated tokens, wrong vaultId, wrong generation,
 * expired tokens, HMAC mismatches, and replayed tokens.
 */
export async function verifyAndConsumeRollbackAuthorization(
  expectedVaultId: string,
  expectedGeneration: number,
  token: unknown,
  nowMs = Date.now()
): Promise<InternalRollbackGrant> {
  if (!token || typeof token !== "object") {
    throw new Error(
      "Invalid or missing recovery authorization token; caller-invented authorization rejected."
    );
  }

  const grant = activeGrants.get(token);
  if (!grant) {
    throw new Error(
      "Unrecognized or forged recovery authorization token; caller-invented authorization rejected."
    );
  }

  if (grant.consumed) {
    throw new Error("Recovery authorization token has already been used (replay rejected).");
  }

  if (nowMs > grant.expiresAt) {
    grant.consumed = true;
    throw new Error("Recovery authorization token has expired; re-verify recovery material.");
  }

  if (grant.vaultId !== expectedVaultId) {
    throw new Error(
      `Recovery authorization token vault mismatch (expected ${expectedVaultId}, got ${grant.vaultId}).`
    );
  }

  if (grant.trustedGeneration !== expectedGeneration) {
    throw new Error(
      `Recovery authorization token generation mismatch (authorized v${grant.trustedGeneration}, requested v${expectedGeneration}).`
    );
  }

  let validMac = false;
  try {
    const key = await getRuntimeMacKey();
    validMac = await globalThis.crypto.subtle.verify(
      "HMAC",
      key,
      toArrayBuffer(hex2buf(grant.macHex)),
      toArrayBuffer(
        canonicalTokenPayload(
          grant.tokenId,
          grant.vaultId,
          grant.trustedGeneration,
          grant.method,
          grant.recoveryEpoch,
          grant.issuedAt,
          grant.expiresAt
        )
      )
    );
  } catch {
    validMac = false;
  }

  if (!validMac) {
    throw new Error("Recovery authorization token signature verification failed.");
  }

  // Single-use consumption
  grant.consumed = true;
  return grant;
}
