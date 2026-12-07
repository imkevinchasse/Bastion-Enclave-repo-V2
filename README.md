# Bastion Enclave (Sovereign-V6)

Offline-first, zero-egress client-side cryptographic credential vault and deterministic generator.

## Security Architecture

- **Argon2id Key Derivation**: RFC 9106 memory-hard derivation (`64 MiB`, `t=3`, `p=1` default) with strict import parameter bounds (`16–256 MiB`). Zero silent fallback to PBKDF2.
- **256-Bit Vault Master Key Hierarchy**: Random 256-bit VMK wrapped by independent `KeySlot`s (Password Argon2id and optional WebAuthn PRF) and expanded via `HKDF-SHA-256` into domain-separated subkeys (`vaultDataKey`, `backupWrapKey`, `recoveryKeyMaterial`, `deviceKeyMaterial`, `credentialPrfKey`, `lockerKeyMaterial`, `anchorMacKey`).
- **Authenticated Binary Envelopes (`BSTN\x06`)**: AES-256-GCM encryption with full binary header (`mode`, `cipherAlg`, `kdfAlg`, KDF parameters, `vaultGeneration`, `salt`, `nonce`, `keyId`, metadata) bound as Additional Authenticated Data (AAD).
- **Portable Backups**: Explicit `EnvelopeMode.BACKUP` format encrypted directly under password + Argon2id with zero dependency on device storage.
- **Versioned Deterministic Credentials**: `deriveCredentialV6` uses `BASTION_CREDENTIAL_V6::` domain separation, length-prefixed service/username fields, explicit credential version context, historical version lookup, and unbiased rejection sampling.
- **Separated Recovery**: 2-of-3 Shamir Secret Sharing over $\mathbb{F}_p$ ($p = 2^{256} - 2^{32} - 977$) with Factor 1 encrypted in IndexedDB, offline QR generation (`qrcode`), mandatory setup verification, and epoch revocation.
- **V5 Migration**: Legacy `BSTN\x05` vaults remain readable for opt-in migration with full V6 round-trip verification before replacing legacy data.

## Threat Model & Honest Limitations

- **Browser Environment**: Same-origin XSS or malicious browser extensions can access in-memory session state while the vault is unlocked.
- **Best-Effort Rollback Protection**: External version anchors in IndexedDB detect vault downgrades within the browser profile, but are best-effort against an attacker who can snapshot/replace the entire browser profile.
- **Hardware vs Software Trust**: WebAuthn PRF offers hardware-assisted key unwrapping when supported by the authenticator; IndexedDB non-extractable keys offer browser-profile software isolation only.
- **Provenance**: Unsigned/source builds report `UNVERIFIED` provenance unless signed with a valid ECDSA P-256 manifest signature.

## Development & Verification

```bash
npm install
npm test        # Runs Vitest security test suite
npm run lint    # Runs TypeScript & ESLint checks
npm run build   # Builds production bundle
```
