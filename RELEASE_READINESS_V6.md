# Bastion Enclave Sovereign-V6 — Baseline & Release Readiness Report

## 1. Environment & Baseline Inventory

- **Repository Target**: `imkevinchasse/Bastion-Enclave-repo-V2`
- **Protocol Target**: Canonical `PROTOCOL_VERSION = 6` (`Sovereign-V6` / `BSTN\x06`)
- **Workspace Note**: In the AI Studio sandbox runtime, `git` CLI operations (commit SHA lookup / branch creation) are blocked by environment policy; all source audits, automated unit tests, ESLint/TypeScript validation, and Vite production builds were executed directly against the live workspace.

### Core Modules & Entry Points Inventory
- **Application Shell & Auth**: `/App.tsx`, `/components/AuthScreen.tsx`, `/components/SecurityPanel.tsx`, `/components/MigrationModal.tsx`
- **Protocol & Schema**: `/src/security/protocol/constants.ts`, `/src/security/protocol/envelope.ts`, `/src/security/protocol/schema.ts`, `/parity.spec.json`
- **Cryptography & Key Hierarchy**: `/src/security/crypto/kdf.ts` (Argon2id via `hash-wasm`), `/src/security/crypto/hkdf.ts`, `/src/security/crypto/aead.ts`, `/src/security/crypto/credential.ts`, `/src/security/crypto/bytes.ts`, `/src/security/keys/hierarchy.ts`
- **Backup, Recovery & Storage**: `/src/security/backup/vaultStorage.ts`, `/src/security/backup/backup.ts`, `/src/security/backup/migration.ts`, `/src/security/recovery/shamir.ts`, `/src/security/recovery/totp.ts`, `/src/security/recovery/recovery.ts`
- **Hardware Unlock, Rollback & Provenance**: `/src/security/auth/webauthn.ts`, `/src/security/keys/deviceTrust.ts`, `/src/security/integrity/rollback.ts`, `/src/security/integrity/provenance.ts`, `/src/security/integrity/monitor.ts`
- **Service Facades**: `/services/cryptoService.ts`, `/services/recoveryService.ts`, `/services/guardrail.ts`, `/services/securityService.ts`, `/services/serializer.ts`

### Legacy Compatibility & Migration Paths
- **V5 (`BSTN\x05`) Read-Only Migration**: Isolated in `/src/security/backup/migration.ts` (`migrateV5ToV6`). Unlocks legacy V5 vaults, verifies round-trip V6 serialization and decryption, and commits the V6 envelope without overwriting prior state on failure.
- **V3 / V4 / Unknown Future Versions (`> 6`)**: Explicitly rejected with clear version diagnostics (`Unsupported legacy protocol version` / `Unsupported future protocol version`). All conflicting runtime V3/V4/V5 constants and duplicate legacy files were eliminated.

---

## 2. Threat Model & Honest Disclosures

1. **Browser Profile Boundary**: IndexedDB and `localStorage` occupy the same browser profile. External rollback anchors signed with non-extractable HMAC keys resist naive tampering, but are **best-effort** against an adversary with full filesystem control over the browser profile.
2. **Unlocked Session Memory & JS Wiping Limits**: `wipeBytes()` zeroes `Uint8Array` buffers in memory, while immutable JavaScript strings and GC copies cannot be deterministically locked (`mlock`) or purged from the JS heap. Same-origin XSS or privileged browser extensions can inspect DOM/heap state while unlocked.
3. **Provenance Status**: Source and unsigned builds report `UNVERIFIED` until a valid ECDSA P-256 signature is embedded in release metadata.
4. **CSP WebAssembly & Offline Posture**: `vercel.json` specifies `script-src 'self' 'wasm-unsafe-eval'` strictly for `hash-wasm` Argon2id WebAssembly execution while blocking inline scripts, `eval()`, external fonts (`font-src 'self'`), and third-party network egress.

---

## 3. Verification Matrix

- **`npx vitest run`**: Automated suite across `/tests/*.test.ts`:
  - `kat.vitest.test.ts` — RFC 9106 Argon2id KAT vectors (`hash-wasm`), HKDF domain separation, and canonical framing parity against `parity.spec.json`.
  - `envelope.test.ts` — `BSTN\x06` binary header encoding, full-header AAD authentication, and KDF DoS bounds.
  - `backup.test.ts` — Full 10-step cross-device lifecycle (including `ResonanceEngine` Locker artifacts), WebAuthn PRF-unlocked portable export, non-destructive failure handling, and explicit version/metadata error checks.
  - `rotation.test.ts` — Versioned credential derivation + historical lookup, authorization-gated password rotation (preserving PRF slots), and authorization-gated 256-bit VMK rotation.
  - `recovery.test.ts` — Separated 2-of-3 Shamir recovery shares over $\mathbb{F}_p$, TOTP verification, and revocation epochs.
  - `rollback.test.ts` — External IndexedDB rollback anchor tamper and stale-version detection.
  - `provenance.test.ts` — Honest `UNVERIFIED` reporting vs signed ECDSA P-256 verification.
  - `framing.test.ts` — Canonical JSON ordering and framing guards.
  - `migration.test.ts` — V5-to-V6 verified round-trip upgrade without silent downgrade.
  - `browser-security.test.ts` — Zero third-party font/CDN egress, Trusted Types policy checks, and `@google/genai` absence.
- **`npm run lint`**: TypeScript (`tsc --noEmit`) + ESLint validation.
- **`npm run build`**: Production Vite bundle verification.
