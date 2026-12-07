/**
 * BASTION ENCLAVE V6 :: CANONICAL PROTOCOL CONSTANTS
 *
 * Single source of truth for protocol versions, algorithm identifiers,
 * KDF bounds, and HKDF domain-separation context labels.
 */

export const PROTOCOL_VERSION = 6;
export const PROTOCOL_NAME = "Sovereign-V6";
export const APP_VERSION = "6.0.0";

export const ENVELOPE_MAGIC = new Uint8Array([0x42, 0x53, 0x54, 0x4e]); // "BSTN"
export const ENVELOPE_MAGIC_STR = "BSTN";

export const LEGACY_V5_MAGIC_BYTE = 0x05;
export const V6_VERSION_BYTE = 0x06;
export const FILE_MAGIC_BYTES = new Uint8Array([0x42, 0x41, 0x53, 0x54, 0x49, 0x4f, 0x4e, 0x32]); // "BASTION2"
export const LEGACY_FILE_MAGIC_BYTES = new Uint8Array([0x42, 0x41, 0x53, 0x54, 0x49, 0x4f, 0x4e, 0x31]); // "BASTION1"

export enum EnvelopeMode {
  VAULT = 0x01,
  BACKUP = 0x02,
  BINARY = 0x03,
  FIELD = 0x04,
}

export enum CipherAlgId {
  AES_256_GCM = 0x01,
  // Reserved for future vetted implementations
  AES_256_GCM_SIV = 0x02,
}

export enum KdfAlgId {
  ARGON2ID = 0x01,
  WEBAUTHN_PRF = 0x02,
  LEGACY_PBKDF2 = 0xff, // Read-only V5 migration path
}

export enum PqAlgId {
  NONE = 0x00,
  ML_KEM_768 = 0x01, // FIPS 203 (forward compatibility)
  ML_DSA_65 = 0x02,  // FIPS 204 (forward compatibility)
  SLH_DSA_SHA2_128F = 0x03, // FIPS 205 (forward compatibility)
}

export interface Argon2idParams {
  memorySizeKiB: number;
  iterations: number;
  parallelism: number;
  hashLength: number;
}

/**
 * RFC 9106 memory-constrained profile (64 MiB, 3 passes) as responsive browser default,
 * configurable by the user up to strict safety bounds.
 */
export const DEFAULT_ARGON2ID_PARAMS: Argon2idParams = {
  memorySizeKiB: 65536, // 64 MiB
  iterations: 3,
  parallelism: 1,
  hashLength: 32,
};

/**
 * Strict bounds enforced on imported backups/vaults to prevent CPU/memory DoS
 * or dangerously weak parameters.
 */
export const ARGON2ID_BOUNDS = {
  MIN_MEMORY_KIB: 16384,   // 16 MiB minimum
  MAX_MEMORY_KIB: 262144,  // 256 MiB maximum on import
  MIN_ITERATIONS: 1,
  MAX_ITERATIONS: 20,
  MIN_PARALLELISM: 1,
  MAX_PARALLELISM: 16,
  REQUIRED_HASH_LENGTH: 32,
} as const;

/**
 * HKDF-SHA-256 Context Labels (Strict Key Separation)
 */
export const HKDF_LABELS = {
  KEK_FROM_ARGON2: "BASTION_V6_ARGON2_KEK",
  KEK_FROM_WEBAUTHN_PRF: "BASTION_V6_WEBAUTHN_PRF_KEK",
  VAULT_DATA_KEY: "BASTION_V6_VAULT_DATA_KEY",
  BACKUP_WRAP_KEY: "BASTION_V6_BACKUP_WRAP_KEY",
  RECOVERY_KEY_MATERIAL: "BASTION_V6_RECOVERY_KEY_MAT",
  DEVICE_KEY_MATERIAL: "BASTION_V6_DEVICE_KEY_MAT",
  CREDENTIAL_PRF: "BASTION_V6_CREDENTIAL_PRF",
  LOCKER_KEY_MATERIAL: "BASTION_V6_LOCKER_KEY_MAT",
  ANCHOR_MAC_KEY: "BASTION_V6_ANCHOR_MAC_KEY",
} as const;

export const CREDENTIAL_DOMAIN_PREFIX = "BASTION_CREDENTIAL_V6::";

export const LEGACY_V5_CONFIG = {
  PBKDF2_ITERATIONS: 100_000,
  HASH_LEN: 32,
  AAD_LABEL: "BASTION_V4",
} as const;
