# Security Analysis: Bastion Enclave (Sovereign-V6)

**Target:** Bastion Enclave `6.0.0` (`Sovereign-V6`)
**Scope:** Remediation of V5 & V6 security/enforcement defects, dependency hygiene, IndexedDB recovery separation, TOTP enforcement, and residual trust boundaries.

---

## 1. Security Remediation Summary

| Component | Remediation & Classification |
| :--- | :--- |
| **Runtime Integrity Enforcement** (`Implemented with limitations`) | Centralized `SecurityEnforcementService` (`src/security/integrity/enforcement.ts`) blocks `VaultStorageV6`, `exportBackupV6`, `RollbackProtectionService`, and `RecoveryService` on WebCrypto tampering or unauthorized DOM script injection, reflected cleanly across `AuthScreen`, `SecurityMonitor`, `SecurityPanel`, and `App.tsx`. |
| **External Rollback Protection** (`Implemented with limitations`) | `RollbackProtectionService` tracks explicit states (`verified`, `suspected`, `confirmed`, `recovery_required`), detects HMAC tampering/stripping and IndexedDB/`localStorage` split divergence, blocks vault writes/rotations/exports while unresolved, and requires a single-use cryptographic `RollbackAuthorizationToken` issued exclusively by `RecoveryService` after verifying 2-of-3 recovery material (+ TOTP when enabled) and matching the master seed (`src/security/integrity/rollbackAuth.ts`). Unlocked sessions alone cannot reset rollback posture. |
| **IndexedDB Factor 1 & TOTP Storage** (`Implemented with limitations`) | Factor 1 (`Share A`), HMAC-signed `RecoveryMeta`, and encrypted TOTP enrollment (`secretBase32` + monotonic `lastAcceptedCounter`) live solely in IndexedDB (`BastionRecoveryDB`), encrypted/signed by non-extractable keys in `BastionDeviceDB`. Zero recovery factors remain in `localStorage`. |
| **Local TOTP Factor Verification** (`Implemented`) | `RecoveryService.setupRecovery`, `verifyRecoverySetup`, and `recoverWithDeviceAndExternalShare` enforce TOTP enrollment and monotonic counter replay protection (`TOTP.verifyWithReplayProtection`). |
| **Recovery Revocation Semantics** (`Implemented with limitations`) | Explicitly scoped and disclosed as `LOCAL_DEVICE_ONLY`: wipes Factor 1 and TOTP enrollment and blocks revoked epochs on this browser profile, while documenting honestly that separate offline devices require VMK/seed rotation and share destruction. |
| **Dependency & CI Integrity** (`Implemented`) | Upgraded Vite (`6.4.6`) and Vitest (`5.1.2`), separated runtime vs devDependencies in `package.json`/`package-lock.json`, pinned `.github/workflows/verify.yml` actions to 40-char commit SHAs, added CI `npm audit`, and verified `0` `npm audit` advisories. |
| **Portable Backups & KDF Hierarchy** (`Implemented`) | `EnvelopeMode.BACKUP`, Argon2id (64 MiB default with strict import bounds), 256-bit VMK with `HKDF-SHA-256` domain separation, and full binary AAD remain enforced. |
| **Zero-Egress Browser Hardening** (`Implemented`) | Zero external scripts/fonts/QR APIs/JSONP/permissive Trusted Types default policies. |

## 2. Cryptographic & Protocol Architecture (V6)

- **Key Hierarchy (`VaultKeyHierarchy`)**: Random 256-bit VMK wrapped by independent `KeySlot`s (Argon2id password KEK and optional WebAuthn PRF KEK) and expanded via HKDF-SHA-256 into domain-separated subkeys (`vaultDataKey`, `backupWrapKey`, `recoveryKeyMaterial`, `deviceKeyMaterial`, `credentialPrfKey`, `lockerKeyMaterial`, `anchorMacKey`).
- **Envelope (`BSTN\x06`)**: Full binary header (`version`, `mode`, `cipherAlg`, `kdfAlg`, `kdfParams`, `vaultGeneration`, `salt`, `nonce`, `keyId`, `metadata`) authenticated as AES-256-GCM AAD.
- **Post-Quantum Agility (`Planned`)**: Header metadata and `src/security/crypto/pq.ts` reserve NIST FIPS 203/204/205 identifiers (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-SHA2-128f`).

## 3. Residual Limitations & Honest Threat Model

1. **Same-Origin Browser Boundary**: WebCrypto/IndexedDB protections cannot neutralize an attacker who achieves pre-initialization XSS or privileged malicious extension injection with full host access.
2. **Best-Effort Rollback Anchor**: Because `localStorage` and IndexedDB share the browser profile directory, an attacker able to snapshot and restore the entire browser profile can replace both storage backends together.
3. **Local-Only Epoch Revocation**: Without a central server (`IS_OFFLINE_ONLY = true`), revoking a recovery epoch invalidates Factor 1 and rejects the epoch on the originating browser profile only; rotating the VMK/seed and destroying offline paper shares is required for cross-device invalidation.
4. **Unsigned Source Builds**: Source/development builds accurately report `UNVERIFIED` provenance until signed with a valid ECDSA P-256 release signature.
5. **CSP WASM Allowance**: `vercel.json` permits `'wasm-unsafe-eval'` strictly so `hash-wasm` Argon2id WebAssembly modules compile; JS `eval()` remains blocked by CSP.
