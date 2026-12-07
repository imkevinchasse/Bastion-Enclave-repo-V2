# Security Manifesto & Threat Model (Sovereign-V6)

## 1. Threat Model & Browser Reality Disclaimer
Bastion Enclave is a zero-egress, client-side cryptographic vault running in a web browser. It enforces strict local cryptography, zero third-party network requests, and complete separation of authentication from vault encryption.

**CRITICAL TRUST BOUNDARY DISCLOSURE**:
- **Browser Runtime**: Because Bastion runs as a browser web application, same-origin XSS or malicious browser extensions with host permissions can inspect DOM state or memory during an unlocked session.
- **Browser-Profile Storage & Rollback**: `localStorage` and IndexedDB share the same browser profile boundary. Non-extractable WebCrypto keys and signed IndexedDB generation anchors harden against casual tampering, **but rollback protection in a browser profile is explicitly best-effort**—an attacker who replaces the entire browser profile directory can replace both the vault blob and the external anchor.
- **Hardware-Assisted vs Software Trust**: Only WebAuthn PRF authenticators provide hardware-assisted key wrapping. Non-extractable IndexedDB keys provide software isolation within the browser profile, not TPM/Secure Enclave hardware guarantees.
- **Build Provenance**: Source builds and unsigned deployments report `UNVERIFIED` provenance. `OFFICIAL` provenance requires valid ECDSA P-256 SHA-256 verification over canonical build metadata.

## 2. Immutable Security Invariants
- **Zero Third-Party Egress**: `IS_OFFLINE_ONLY = true`, `SILENT_TELEMETRY_ALLOWED = false`, `CLOUD_SYNC_ALLOWED = false`. No external fonts, external QR APIs, remote JSONP scripts, external images, or telemetry SDKs.
- **No Plaintext Secrets at Rest**: Master passwords, raw VMKs, and unprotected recovery bundles are never stored in `localStorage`.
- **Authenticated Metadata**: Every `BSTN\x06` vault, backup, and `BASTION2` locker file authenticates its header as AES-GCM AAD.
- **No Silent KDF Downgrade**: Argon2id parameters are bounded on import and never silently fall back to PBKDF2.
- **Separation of Recovery Factors**: Factor 1 (Device Share A) is encrypted locally in IndexedDB; Factor 2 (Backup Share B) and Factor 3 (Custodian Share C) are never stored together in `localStorage`.
- **Verified Automated Suite**: All security primitives, failure modes, and invariants are covered by Vitest tests under `/tests/`.
