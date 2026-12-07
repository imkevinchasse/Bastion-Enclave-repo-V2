/**
 * BASTION ENCLAVE :: IMMUTABLE SYSTEM INVARIANTS (SOVEREIGN-V6)
 *
 * Single canonical source of truth for protocol axioms and safety invariants.
 */

// --- 1. SOVEREIGNTY AXIOMS ---

/**
 * INVARIANT: Full functionality without network access. Zero third-party requests.
 */
export const IS_OFFLINE_ONLY = true;

/**
 * INVARIANT: No user data transmitted to a central server for storage or sync.
 */
export const CLOUD_SYNC_ALLOWED = false;

/**
 * INVARIANT: Zero silent telemetry or analytics.
 */
export const SILENT_TELEMETRY_ALLOWED = false;

// --- 2. CRYPTOGRAPHIC AXIOMS ---

/**
 * INVARIANT: Security relies solely on standard cryptography, never obscurity.
 */
export const RELIES_ON_OBFUSCATION = false;

/**
 * INVARIANT: Canonical authenticated encryption envelope with AAD-protected header.
 */
export const PROTOCOL_VERSION_ENFORCED = true;

/**
 * Current canonical protocol version (Sovereign-V6):
 * - Argon2id (64 MiB default, RFC 9106 memory-constrained profile, bounded)
 * - Random 256-bit Vault Master Key (VMK) + HKDF-SHA-256 domain separation
 * - AES-256-GCM authenticated BSTN\x06 envelope with full header AAD
 * - HKDF-SHA-256 versioned deterministic credential derivation
 * - Optional WebAuthn PRF hardware-assisted second unlock factor
 */
export const CURRENT_PROTOCOL_VERSION = 6;
export const PROTOCOL_LABEL = "Sovereign-V6";

/**
 * INVARIANT: Never silently downgrade KDF to PBKDF2 or weak parameters.
 */
export const ALLOW_SILENT_KDF_FALLBACK = false;

// --- 3. UX & MEMORY ENFORCEMENT ---

export const REQUIRE_MUTATION_FOR_NEW_SEED = true;
export const EPHEMERAL_MEMORY_ONLY = true;

// --- 4. IDENTITY ---

export const PROJECT_CODENAME = "THE_ONE";
export const SECURITY_MODE = "PARANOID";
