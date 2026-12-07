# Security Analysis: Bastion Enclave (Sovereign-V6)

**Target:** Bastion Enclave `6.0.0` (`Sovereign-V6`)
**Scope:** Remediation of V5 cryptographic/storage defects, V6 key hierarchy, browser hardening, and residual trust boundaries.

---

## 1. Remediated Defects (Phase 1–3)

| Defect | Remediation in V6 |
| :--- | :--- |
| **Backup/Restore Device-Secret Mismatch** | Explicit `EnvelopeMode.BACKUP` encrypts portable `.bastion` backups solely under password + Argon2id without device-bound secrets (`src/security/backup/backup.ts`). |
| **Credential Rotation Context Defect** | `deriveCredentialV6` binds length-prefixed `(service, username)`, `BASTION_CREDENTIAL_V6::`, and `version` into HKDF-SHA-256 with historical version lookup (`src/security/crypto/credential.ts`). |
| **In-Vault Rollback Protection** | Generation high-water mark moved out of the encrypted vault into an external IndexedDB store (`BastionSecurityAnchors`) authenticated with a non-extractable HMAC key (`src/security/integrity/rollback.ts`). |
| **PBKDF2 Key Derivation** | Replaced with RFC 9106 Argon2id (`hash-wasm`, 64 MiB default, strict bounds `[16..256 MiB]`, `t=[1..20]`, `p=[1..16]`). Legacy V5 PBKDF2 is isolated solely for opt-in verified migration (`src/security/crypto/kdf.ts`). |
| **Recovery Factor Co-location** | Separated custody: Factor 1 encrypted locally in IndexedDB; Factors 2 & 3 exported offline (including local QR codes) and never persisted in `localStorage` (`src/security/recovery/recovery.ts`). |
| **False Official Provenance** | Removed `Source Distribution -> OFFICIAL` bypass; unsigned builds report `UNVERIFIED`, and real ECDSA P-256 verification governs `OFFICIAL` vs `INVALID` (`src/security/integrity/provenance.ts`). |
| **Executable JSONP & Pass-Through Trusted Types** | Removed remote JSONP `<script>` injection in `NewsFeed.tsx` and the permissive `'default'` Trusted Types policy in `index.tsx`. |
| **External Third-Party Requests** | Removed `api.qrserver.com`, `picsum.photos`, `cdn.jsdelivr.net`, `esm.sh`, and remote font assumptions; replaced QR rendering with local `qrcode` package. |

## 2. Cryptographic Architecture (V6)

- **Key Hierarchy (`VaultKeyHierarchy`)**: Random 256-bit VMK wrapped by independent `KeySlot`s (Argon2id password KEK and optional WebAuthn PRF KEK) and expanded via HKDF-SHA-256 into purpose-isolated keys (`vaultDataKey`, `backupWrapKey`, `recoveryKeyMaterial`, `deviceKeyMaterial`, `credentialPrfKey`, `lockerKeyMaterial`, `anchorMacKey`).
- **Envelope (`BSTN\x06`)**: Full binary header (`version`, `mode`, `cipherAlg`, `kdfAlg`, `kdfParams`, `vaultGeneration`, `salt`, `nonce`, `keyId`, `metadata`) authenticated as AES-256-GCM AAD.
- **Post-Quantum Agility**: Header metadata and `src/security/crypto/pq.ts` reserve NIST FIPS 203/204/205 identifiers (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-SHA2-128f`).

## 3. Residual Limitations & Honest Threat Model

1. **Same-Origin Browser Boundary**: WebCrypto/IndexedDB protections cannot stop an active XSS payload or privileged malicious browser extension executing inside an unlocked session.
2. **Best-Effort Rollback Anchor**: Because `localStorage` and IndexedDB reside in the same browser profile, an attacker controlling the full host profile can reset both simultaneously.
3. **Unsigned Source Builds**: Without a signed release manifest (`BUILD_METADATA.signatureHex`), `ProvenanceService.verify()` accurately returns `UNVERIFIED`.
4. **CSP WASM Allowance**: `vercel.json` permits `'wasm-unsafe-eval'` strictly so `hash-wasm` Argon2id WebAssembly modules compile; JS `eval()` remains blocked by CSP.
