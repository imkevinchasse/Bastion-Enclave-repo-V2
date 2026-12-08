# Security Summary

**Reviewed Files**: 14
**Issues Resolved**: 1

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Rollback Reset Authorization | `src/security/integrity/rollback.ts` | 333 | `RollbackProtectionService.resolveRollbackWithRecovery` accepted a caller-supplied `{ recoveryAuthorized: true }` object, allowing an unlocked session or direct service caller to re-anchor an older vault without proving possession of recovery material. | High | Fixed | Removed caller-supplied boolean acceptance and replaced it with a single-use cryptographic `RollbackAuthorizationToken` issued exclusively through `RecoveryService` via `claimRollbackAuthorizationIssuer()` (`src/security/integrity/rollbackAuth.ts`), verified in an unexported `WeakMap` + non-extractable WebCrypto HMAC-SHA-256 key and bound to `(vaultId, trustedGeneration, recoveryEpoch, expectedMasterSeed)`. Wired `App.tsx` to verify Factor 1 + External Share + TOTP or Factor 2 + Factor 3 before re-anchoring. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Rollback Authorization Authority | `src/security/integrity/rollbackAuth.ts` | Single-claim issuer channel rejects second claim attempts; grants are frozen objects tracked by identity in an unexported `WeakMap`, HMAC-signed, time-limited (5 min), single-use, and strictly bound to vault ID and generation. |
| Recovery Authorization Binding | `src/security/recovery/recovery.ts` | `authorizeRollbackRecoveryWithDeviceAndExternalShare` and `authorizeRollbackRecoveryWithExternalShares` verify 2-of-3 Shamir shares (+ replay-protected TOTP when enrolled), enforce non-tampered/non-revoked metadata, and compare the recovered master seed in constant time against `expectedMasterSeed`. |
| Rollback UI Enforcement | `App.tsx` | Replaces one-click confirmation with a recovery verification modal (`showRollbackModal`) requiring genuine offline recovery shares (+ TOTP in device mode) and wiping form inputs on completion or logout. |
| External Anchors & Service Gates | `src/security/integrity/rollback.ts`, `src/security/integrity/enforcement.ts` | Detects HMAC tampering/stripping, IndexedDB record corruption, and split storage mismatches (`confirmed`, `suspected`, `recovery_required`), blocking writes, rotations, and backup exports directly inside service calls. |
| Multi-Factor Recovery & Migration | `src/security/recovery/recovery.ts`, `src/security/recovery/totp.ts` | All three 2-of-3 factor combinations (`1+2`, `1+3`, `2+3`) are verified independently; interrupted verification preserves TOTP replay resistance; clean blank-profile Device B migration works offline; `LOCAL_DEVICE_ONLY` revocation limits are disclosed honestly. |
| Supply Chain & CI Hardening | `.github/workflows/verify.yml`, `package-lock.json` | GitHub Actions (`actions/checkout` v4.2.2 and `actions/setup-node` v4.4.0) are pinned to verified 40-character commit SHAs, CI executes `npm audit --audit-level=moderate`, and `npm audit` reports 0 vulnerabilities. |

## Residual Risk Disclosure
Because Bastion executes strictly client-side with zero network egress (`IS_OFFLINE_ONLY = true`), browser storage anchors (`localStorage` + IndexedDB) and epoch revocation registries remain scoped to the local browser profile. A privileged attacker with filesystem access to restore an entire browser profile snapshot, or malicious code executing before Bastion initializes, falls outside browser-sandbox boundaries.

---

## PoC Verification

### Bypassing Rollback Reset via Caller-Invented Authorization

#### Summary
| Field | Value |
|---|---|
| Issue Type | Missing Cryptographic Authorization on Rollback Re-Anchor |
| Impact | High |
| Affected File | `src/security/integrity/rollback.ts:333`, `App.tsx:297` |
| Test Scenario | Trigger `confirmed` rollback (`v2` snapshot against `v5` anchor), then pass `{ recoveryAuthorized: true, method: "explicit_user_reanchor" }` directly to `RollbackProtectionService.resolveRollbackWithRecovery(...)` bypassing recovery verification. |

#### How It Was Fixed
Created `src/security/integrity/rollbackAuth.ts` with a single-claim issuer (`claimRollbackAuthorizationIssuer()`) claimed once at module load by `RecoveryService`. `RollbackProtectionService.resolveRollbackWithRecovery` now rejects any input that is not an unconsumed, non-expired, object-identity-registered, HMAC-verified `RollbackAuthorizationToken` issued for the exact `(vaultId, verifiedGeneration)` pair.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Caller invokes `RollbackProtectionService.resolveRollbackWithRecovery(vId, 2, keyIdHex, { recoveryAuthorized: true, method: "explicit_user_reanchor" })` | Enters handler in `src/security/integrity/rollback.ts:333` |
| 2 | `verifyAndConsumeRollbackAuthorization` (`src/security/integrity/rollbackAuth.ts:163`) checks `activeGrants.get(token)` at line 175 | Object is not in the unexported `WeakMap`; throws `"Unrecognized or forged recovery authorization token; caller-invented authorization rejected."` |
| 3 | Cloned (`{ ...validToken }`), cross-vault, generation-mismatched, expired, replayed, tampered-meta, seed-mismatched, and duplicate-issuer attempts hit explicit guards in `rollbackAuth.ts` and `recovery.ts` | **Handled Safely** — rejected across all vectors in `tests/rollback.test.ts` |

#### Conclusion
**Fix Verified** — Reproduced pre-fix failure in `tests/rollback.test.ts` (before patching, `{ recoveryAuthorized: true }` resolved with `{ maxGeneration: 2 }`); post-fix execution rejects forged/caller-invented inputs and permits re-anchoring solely via verified `RecoveryService` recovery proofs.

### Additional Automated Verification (`46` Tests across `11` Suites)
- `tests/rollback.test.ts` (6 tests): External anchor downgrade confirmation, HMAC tampering/stripping, IndexedDB record corruption, split storage divergence, blocked service mutations/rotations/exports, tampered `RecoveryMeta`, and full token adversarial matrix.
- `tests/recovery.test.ts` (8 tests): Shamir $\mathbb{F}_p$ thresholds, all three factor pairs (`1+2`, `1+3`, `2+3`), single & corrupted share/capsule rejection, interrupted setup preserving TOTP state, blank-profile Device B migration, and `LOCAL_DEVICE_ONLY` revocation scope.
- `tests/enforcement.test.ts` (4 tests): Runtime integrity blocking, unresolved rollback mutation gating across direct service calls, KDF bounds, and interrupted rotation/migration non-destructiveness.
- `npm audit`: `0 vulnerabilities`; `npm run typecheck`: clean; `npm run lint`: clean; `npm run build`: clean Vite `6.4.6` bundle.
