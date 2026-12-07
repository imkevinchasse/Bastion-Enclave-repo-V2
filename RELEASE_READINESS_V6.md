# Bastion Enclave Sovereign-V6 — Release Readiness Report

## 1. Architecture Summary

Bastion Enclave `6.0.0` (`Sovereign-V6`) implements an offline-first browser cryptographic vault with:
- RFC 9106 **Argon2id** (`64 MiB`, `t=3`, `p=1` default) with strict import DoS bounds.
- Random **256-bit Vault Master Key (VMK)** wrapped by independent `KeySlot`s (Argon2id password KEK & optional WebAuthn PRF KEK) and expanded via **HKDF-SHA-256**.
- Standardized **`BSTN\x06`** authenticated binary envelopes binding full header metadata as AES-256-GCM AAD.
- **Portable `EnvelopeMode.BACKUP`** snapshots independent of origin device secrets.
- **Versioned HKDF credential derivation** (`BASTION_CREDENTIAL_V6::`) with historical lookup and unbiased rejection sampling.
- **Separated 2-of-3 Shamir recovery** over $\mathbb{F}_p$ with offline QR generation, verification gate, and revocation epochs.
- **External IndexedDB rollback anchors** signed with non-extractable HMAC keys.
- **Opt-in verified V5-to-V6 migration** without destroying legacy blobs prior to verified round-trip decryption.

## 2. Threat Model & Honest Disclosures

1. **Browser Profile Boundary**: IndexedDB and `localStorage` occupy the same browser profile. Rollback anchors and non-extractable software keys resist naive tampering, but are **best-effort** against an adversary with full filesystem control over the browser profile.
2. **Unlocked Session Memory**: Same-origin XSS or privileged browser extensions can inspect JavaScript memory and DOM state while unlocked.
3. **Provenance Status**: Source and unsigned builds report `UNVERIFIED` until a valid ECDSA P-256 signature is embedded in release metadata.
4. **CSP WebAssembly**: `vercel.json` specifies `script-src 'self' 'wasm-unsafe-eval'` strictly for `hash-wasm` Argon2id compilation while keeping inline scripts, `eval()`, and third-party network origins blocked.

## 3. Verification Matrix

- `npx vitest run` — Automated suite across `/tests/*.test.ts` (KAT vectors, envelope AAD tampering, cross-device backup portability, credential & VMK rotation, recovery factor separation & Shamir validation, external rollback detection, ECDSA provenance, framing/serialization, static browser egress/XSS assertions, and V5 migration).
- `npm run lint` — TypeScript + ESLint validation.
- `npm run build` — Production Vite bundle verification.
