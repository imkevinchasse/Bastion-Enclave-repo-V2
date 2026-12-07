# Changelog

All notable changes to this project will be documented in this file.

## [6.0.0] - Sovereign-V6

### Security & Cryptography
- **Argon2id Key Derivation**: Replaced PBKDF2 in active vaults with bounded `hash-wasm` Argon2id (`64 MiB`, `t=3`, `p=1` default; enforced import bounds `16–256 MiB`, `t=1..20`, `p=1..16`). Isolated legacy V5 PBKDF2 strictly to opt-in migration with zero silent fallback.
- **256-Bit VMK & HKDF Hierarchy**: Introduced `VaultKeyHierarchy` with random 256-bit VMK and `HKDF-SHA-256` domain keys (`vaultDataKey`, `backupWrapKey`, `recoveryKeyMaterial`, `deviceKeyMaterial`, `credentialPrfKey`, `lockerKeyMaterial`, `anchorMacKey`), decoupling password rotation from VMK rotation.
- **Authenticated Binary Envelopes (`BSTN\x06`)**: Standardized vault, backup, binary, and field envelopes with AES-256-GCM and full header AAD verification.
- **Portable Backup & Restore**: Added `EnvelopeMode.BACKUP` backups encrypted independently of originating device storage.
- **Credential Rotation Fix**: Updated deterministic credential derivation (`deriveCredentialV6`) to include version and length-prefixed service/username fields in HKDF context with historical version retrieval.
- **WebAuthn PRF Support**: Added PRF capability detection, multi-authenticator registration, and hardware-assisted VMK unwrapping without storing PRF secrets in `localStorage`.
- **Separated Recovery & Offline QR**: Redesigned 2-of-3 Shamir recovery over $\mathbb{F}_p$ so only encrypted Factor 1 stays in IndexedDB; replaced remote QR requests with local `qrcode` rendering; added mandatory setup verification and epoch revocation.
- **External Rollback Protection**: Moved monotonic version anchors outside the encrypted vault into HMAC-signed IndexedDB storage with honest best-effort disclosure.
- **Post-Quantum Agility**: Added NIST FIPS 203/204/205 algorithm identifiers and metadata structures in `src/security/crypto/pq.ts`.

### Hardening & Fixes
- **Provenance**: Removed false `OFFICIAL` fallback for unsigned source distributions; enforced ECDSA P-256 signature verification.
- **XSS & Egress Elimination**: Removed JSONP `<script src=...>` execution and `innerHTML` in `NewsFeed.tsx`, removed permissive `'default'` Trusted Types policy in `index.tsx`, removed remote CDN imports and external images (`picsum.photos`, `api.qrserver.com`), and tightened CSP headers in `vercel.json`.
- **CSPRNG Padding & Framing**: Replaced `Math.random()` padding in `BastionSerializer` with `crypto.getRandomValues` and enforced strict header bounds.
- **Automated Test Suite**: Added comprehensive Vitest suite across `/tests/` covering KAT vectors, envelope/AAD tampering, cross-device backups, credential/VMK rotation, recovery, rollback, provenance, serialization, browser hardening, and V5-to-V6 migration.
