# Bastion Enclave (Sovereign-V6)

Offline-first, zero-egress client-side cryptographic credential vault and deterministic generator.

## Security Architecture

- **Argon2id Key Derivation (`Implemented`)**: RFC 9106 memory-hard derivation (`64 MiB`, `t=3`, `p=1` default) with strict import parameter bounds (`16–256 MiB`). Zero silent fallback to PBKDF2.
- **256-Bit Vault Master Key Hierarchy (`Implemented`)**: Random 256-bit VMK wrapped by independent `KeySlot`s (Password Argon2id and optional WebAuthn PRF) and expanded via `HKDF-SHA-256` into domain-separated subkeys (`vaultDataKey`, `backupWrapKey`, `recoveryKeyMaterial`, `deviceKeyMaterial`, `credentialPrfKey`, `lockerKeyMaterial`, `anchorMacKey`).
- **Authenticated Binary Envelopes (`BSTN\x06`) (`Implemented`)**: AES-256-GCM encryption with full binary header (`mode`, `cipherAlg`, `kdfAlg`, KDF parameters, `vaultGeneration`, `salt`, `nonce`, `keyId`, metadata) bound as Additional Authenticated Data (AAD).
- **Portable Backups (`Implemented`)**: Explicit `EnvelopeMode.BACKUP` format encrypted directly under password + Argon2id with zero dependency on device storage.
- **Runtime Integrity & Rollback Enforcement (`Implemented with limitations`)**: Centralized `SecurityEnforcementService` gates vault writes, key rotations, exports, and recovery directly in service layers, enforcing external rollback states (`verified`, `suspected`, `confirmed`, `recovery_required`) whose resolution requires verified 2-of-3 recovery proof (`RollbackAuthorizationToken`), never an unlocked session alone.
- **Separated Recovery & TOTP Factor (`Implemented with limitations`)**: 2-of-3 Shamir Secret Sharing over $\mathbb{F}_p$ ($p = 2^{256} - 2^{32} - 977$) storing Factor 1 and replay-protected TOTP enrollment strictly in IndexedDB (never `localStorage`), with offline QR rendering (`qrcode`) and honest local-device epoch revocation.
- **Versioned Deterministic Credentials (`Implemented`)**: `deriveCredentialV6` uses `BASTION_CREDENTIAL_V6::` domain separation, length-prefixed service/username fields, explicit credential version context, historical version lookup, and unbiased rejection sampling.
- **V5 Migration (`Implemented`)**: Legacy `BSTN\x05` vaults remain readable for opt-in migration with full V6 round-trip verification before replacing legacy data.

## Threat Model & Honest Limitations

- **Browser Environment**: Same-origin XSS or malicious browser extensions can access in-memory session state while unlocked; JS integrity enforcement is defense-in-depth rather than a kernel boundary.
- **Best-Effort Rollback Protection**: External version anchors in IndexedDB + `localStorage` detect vault downgrades and anchor tampering within the browser profile, but cannot stop full browser-profile snapshot replacement.
- **Local-Device Revocation Scope**: Recovery revocation wipes local Factor 1/TOTP and rejects revoked epochs on the current browser profile only; rotate your VMK/seed and destroy physical shares for cross-device invalidation.
- **Hardware vs Software Trust**: WebAuthn PRF offers hardware-assisted key unwrapping when supported by the authenticator; IndexedDB non-extractable keys offer browser-profile software isolation only.
- **Provenance**: Unsigned/source builds report `UNVERIFIED` provenance unless signed with a valid ECDSA P-256 manifest signature.

## Development & Verification

```bash
npm ci               # Clean deterministic install from package-lock.json
npm run lint         # ESLint validation
npm run typecheck    # TypeScript compiler verification (tsc --noEmit)
npm test             # Runs Vitest cryptographic & adversarial test suite
npm run build        # Builds zero-egress production bundle
```
