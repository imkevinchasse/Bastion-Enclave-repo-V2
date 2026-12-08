# Security Manifesto & Threat Model (Sovereign-V6)

## 1. Threat Model & Browser Reality Disclaimer
Bastion Enclave is a zero-egress, client-side cryptographic vault running in a web browser. It enforces strict local cryptography, zero third-party network requests, and explicit runtime enforcement gates around sensitive vault, backup, key-rotation, and recovery operations.

**CRITICAL TRUST BOUNDARY DISCLOSURE**:
- **Browser Runtime**: Same-origin XSS or malicious browser extensions with host permissions can inspect DOM state or memory during an unlocked session. `SecurityEnforcementService` blocks sensitive service operations whenever WebCrypto tampering or unauthorized DOM script injection is detected at runtime, but JS-layer checks cannot defend against malicious code running prior to Bastion initialization.
- **Browser-Profile Storage & Rollback**: `localStorage` and IndexedDB share the same browser profile boundary. Non-extractable WebCrypto HMAC keys and external rollback states (`verified`, `suspected`, `confirmed`, `recovery_required`) detect tampering and restrict writes until recovery is confirmed, **but browser rollback protection remains best-effort** against an adversary with full filesystem control over the browser profile directory.
- **Local-Device Revocation Scope**: Because Bastion has zero backend/network telemetry (`IS_OFFLINE_ONLY = true`), recovery epoch revocation (`revokedEpochs`) wipes IndexedDB Factor 1 and rejects revoked epochs on **this browser profile only**. Rotate your VMK/seed and destroy physical shares to invalidate compromised Factor 2 + Factor 3 shares globally.
- **Hardware-Assisted vs Software Trust**: Only WebAuthn PRF authenticators provide hardware-assisted key wrapping. Non-extractable IndexedDB keys provide browser-profile software isolation only.
- **Build Provenance**: Source builds and unsigned deployments report `UNVERIFIED` provenance. `OFFICIAL` provenance requires valid ECDSA P-256 SHA-256 verification over canonical build metadata.

## 2. Immutable Security Invariants
- **Zero Third-Party Egress**: `IS_OFFLINE_ONLY = true`, `SILENT_TELEMETRY_ALLOWED = false`, `CLOUD_SYNC_ALLOWED = false`. Zero external fonts, QR APIs, remote JSONP scripts, CDNs, or telemetry SDKs.
- **Fail-Closed Service Enforcement**: `VaultStorageV6`, `exportBackupV6`, `RollbackProtectionService`, and `RecoveryService` enforce runtime integrity and rollback state checks directly at the service layer. Resetting an unresolved rollback anchor requires a single-use cryptographic `RollbackAuthorizationToken` issued by `RecoveryService`, never an unlocked session boolean.
- **No Recovery Factors in `localStorage`**: Factor 1 (`Share A`), HMAC-signed `RecoveryMeta`, and encrypted TOTP enrollment are stored strictly in IndexedDB; Factors 2 & 3 are never persisted in browser storage.
- **Authenticated Metadata**: Every `BSTN\x06` vault, backup, and `BASTION2` locker file authenticates its header as AES-GCM AAD.
- **No Silent KDF Downgrade**: Argon2id parameters are bounded on import (`16–256 MiB`) and never silently fall back to PBKDF2.
- **Verified Automated Suite**: Security primitives, enforcement gates, rollback authorization & state transitions, TOTP replay checks, and adversarial failure modes are verified under `/tests/`.
