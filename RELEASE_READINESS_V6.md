# Bastion Enclave Sovereign-V6 — Security Audit & Release Readiness Report

## 1. Environment & Baseline Inventory

- **Protocol Target**: Canonical `PROTOCOL_VERSION = 6` (`Sovereign-V6` / `BSTN\x06`)
- **Build & Lockfile Integrity**:
  - `package.json` and `package-lock.json` reconciled at root version `6.0.0`, separating runtime browser dependencies from dev/build/test tooling (`vite@6.4.6`, `vitest@5.1.2`, `typescript@^5.5.3`, `fake-indexeddb@^6.2.9`, `@types/*`).
  - `npm audit` reports `0 vulnerabilities` across both production (`--omit=dev`) and full dependency graphs.
  - Automated CI verification pipeline configured at `.github/workflows/verify.yml` (`actions/checkout` & `actions/setup-node` pinned to 40-char commit SHAs; runs `npm ci`, `npm run lint`, `npm run typecheck`, `npm test`, `npm audit --audit-level=moderate`, `npm run build`).
- **Workspace Note**: In the AI Studio sandbox runtime, `git` CLI operations are blocked by environment policy; all source audits, type checking, linting, production builds, and Vitest runs were executed directly against the workspace.

### Core Security Modules
- **Application & Enforcement**: `/App.tsx`, `/components/AuthScreen.tsx`, `/components/SecurityPanel.tsx`, `/components/SecurityMonitor.tsx`, `/components/RecoverySetup.tsx`, `/components/MigrationModal.tsx`
- **Protocol & Schema**: `/src/security/protocol/constants.ts`, `/src/security/protocol/envelope.ts`, `/src/security/protocol/schema.ts`, `/parity.spec.json`
- **Cryptography & Key Hierarchy**: `/src/security/crypto/kdf.ts` (Argon2id via `hash-wasm`), `/src/security/crypto/hkdf.ts`, `/src/security/crypto/aead.ts`, `/src/security/crypto/credential.ts`, `/src/security/crypto/bytes.ts`, `/src/security/keys/hierarchy.ts`
- **Backup, Recovery & Storage**: `/src/security/backup/vaultStorage.ts`, `/src/security/backup/backup.ts`, `/src/security/backup/migration.ts`, `/src/security/recovery/shamir.ts`, `/src/security/recovery/totp.ts`, `/src/security/recovery/recovery.ts`
- **Hardware Unlock, Integrity & Rollback**: `/src/security/auth/webauthn.ts`, `/src/security/keys/deviceTrust.ts`, `/src/security/integrity/enforcement.ts`, `/src/security/integrity/rollback.ts`, `/src/security/integrity/rollbackAuth.ts`, `/src/security/integrity/provenance.ts`, `/src/security/integrity/monitor.ts`

---

## 2. Claim Classification Matrix

| Capability | Status | Scope & Honest Boundary |
| :--- | :--- | :--- |
| **Argon2id + 256-bit VMK Hierarchy (`BSTN\x06`)** | `Implemented` | Default 64 MiB RFC 9106 Argon2id unwrapping 256-bit VMK wrapped by independent `KeySlot`s; AES-256-GCM AAD authenticates full binary header. |
| **Portable Cross-Device Backup & Restore** | `Implemented` | `EnvelopeMode.BACKUP` encrypts strictly under password + Argon2id with zero dependency on browser secrets. |
| **Versioned Deterministic Credential Rotation** | `Implemented` | `deriveCredentialV6` binds domain, length-prefixed service/username, and credential version into HKDF-SHA-256; historical version lookup preserved. |
| **Runtime Integrity Enforcement (`SecurityEnforcementService`)** | `Implemented with limitations` | Enforces fail-closed blocking inside `VaultStorageV6`, `exportBackupV6`, `RollbackProtectionService`, and `RecoveryService` when WebCrypto tampering or DOM script injection is detected. Cannot defend against a malicious privileged attacker who executes before Bastion initializes. |
| **External Rollback Anchor & Recovery Authorization** | `Implemented with limitations` | `RollbackProtectionService` tracks `verified`, `suspected`, `confirmed`, and `recovery_required` states in HMAC-authenticated IndexedDB + `localStorage` mirror and blocks writes/rotations/exports while unresolved. Resolving rollback requires a single-use `RollbackAuthorizationToken` issued exclusively by `RecoveryService` after 2-of-3 recovery proof (+ TOTP when enrolled) and master-seed match; unlocked sessions alone cannot authorize a reset. Browser-profile-bound (best-effort against full profile snapshot replacement). |
| **IndexedDB Factor 1 + 2-of-3 Shamir Recovery** | `Implemented with limitations` | Factor 1 ciphertext, HMAC-signed `RecoveryMeta`, and encrypted TOTP enrollment live strictly in IndexedDB (`BastionRecoveryDB`); `localStorage` stores zero recovery factors. Non-extractable IndexedDB keys provide browser-profile isolation, not hardware TEE guarantees. |
| **Local TOTP Recovery Factor Enforcement** | `Implemented` | Local TOTP enrollment is encrypted in IndexedDB and enforced with monotonic 30-second counter replay protection inside `verifyRecoverySetup` and `recoverWithDeviceAndExternalShare`. |
| **Recovery Epoch Revocation** | `Implemented with limitations` | **Local-device revocation only**: wipes Factor 1 / TOTP enrollment and rejects revoked epochs on the originating browser profile. Offline Factor 2 + Factor 3 recovery on an unrelated blank device cannot be remotely blocked without VMK/seed rotation. |
| **WebAuthn PRF Hardware Unlock** | `Implemented with limitations` | Hardware-assisted unwrapping when browser and FIDO2/WebAuthn authenticator support the PRF extension. |
| **V5 (`BSTN\x05`) Verified Migration** | `Implemented` | Read-only decryption and mandatory V6 round-trip parity verification before updating state. |
| **Signed Official Build Provenance** | `Implemented with limitations` | Code verification is implemented (ECDSA P-256 SHA-256); unsigned source/dev builds report `UNVERIFIED` until a valid release signature is embedded. |
| **Post-Quantum Key Encapsulation / Signatures** | `Planned` | Algorithm identifiers reserved (`src/security/crypto/pq.ts`); classical AES-256-GCM + HKDF-SHA-256 + ECDSA P-256 are active today. |
| **V3 / V4 Runtime Protocols & Remote KMS / Sync** | `Unsupported` | Eliminated at runtime; Bastion operates strictly offline (`IS_OFFLINE_ONLY = true`). |

---

## 3. Automated Test Matrix (`/tests/*.test.ts`)

| Test File | Verified Scope |
| :--- | :--- |
| `tests/crypto.test.ts` | RFC 9106 Argon2id KAT vectors (`hash-wasm`), HKDF domain separation, CSPRNG, and zeroing helpers |
| `tests/encryption.test.ts` | `BSTN\x06` header encoding, full-header AES-GCM AAD authentication, cipher/KDF rejection, KDF DoS limits, and `BASTION2` locker AAD |
| `tests/serialization.test.ts` | Canonical JSON key sorting, strict framing length checks, and schema validation |
| `tests/backup.test.ts` | Full 10-step create -> populate -> export -> wipe -> restore -> update -> re-export lifecycle and WebAuthn PRF backup flow |
| `tests/rotation.test.ts` | Versioned credential derivation, historical lookup, password slot re-wrap (preserving PRF), and full VMK rotation |
| `tests/recovery.test.ts` | Shamir $\mathbb{F}_p$ thresholds, all three 2-of-3 factor pairs independently, single/corrupted factor rejection, IndexedDB-only Factor 1 & TOTP storage, TOTP replay/expiry/bypass enforcement, interrupted recovery without burning TOTP counters, clean Device B migration, and local revocation scope |
| `tests/rollback.test.ts` | Rollback states (`verified`, `suspected`, `confirmed`, `recovery_required`), HMAC-stripping & IDB corruption detection, split-storage divergence, blocked mutations/rotations/exports, and V6.1 `RollbackAuthorizationToken` enforcement (rejecting caller booleans, clones, replays, cross-vault, generation mismatch, expiry, seed mismatch, tampered `RecoveryMeta`, and duplicate issuer claims) |
| `tests/enforcement.test.ts` | Runtime integrity watchdog/monkey-patch fail-closed enforcement on direct service calls, unresolved rollback mutation gating, KDF bounds (`NaN`, negative, oversized, malformed), and interrupted operation non-destructiveness |
| `tests/provenance.test.ts` | Honest `UNVERIFIED` reporting vs signed ECDSA P-256 verification |
| `tests/migration.test.ts` | V5-to-V6 authenticated migration and failure safety |
| `tests/browser-security.test.ts` | Zero third-party font/CDN/AI egress, Trusted Types policy checks, and CSP directives |

Verification commands:
- `npm audit` — `0 vulnerabilities`
- `npm test` — `11 passed` suites, `46 passed` tests
- `npm run typecheck` — clean (`tsc --noEmit`)
- `npm run lint` — `0 errors` (`eslint .`)
- `npm run build` — clean Vite `6.4.6` production build
