/**
 * BASTION ENCLAVE V6 :: RUNTIME INTEGRITY & ROLLBACK ENFORCEMENT ENGINE
 *
 * Converts detection signals (runtime DOM/crypto integrity + external rollback anchor state)
 * into centralized, fail-closed security decisions enforced inside core vault, backup,
 * key-rotation, and recovery service operations.
 */

import { SecurityService, IntegrityReport } from "./monitor";

export type SecurityState = "normal" | "warning" | "restricted" | "blocked";

export type RollbackState = "verified" | "suspected" | "confirmed" | "recovery_required";

export type SensitiveOperation =
  | "vault_unlock"
  | "vault_write"
  | "key_rotation"
  | "backup_export"
  | "recovery_setup"
  | "recovery_execute"
  | "security_config";

export interface RollbackStatusInput {
  rollbackState: RollbackState;
  rollbackDetected: boolean;
  anchorTampered: boolean;
  reason?: string;
}

export interface SecurityDecision {
  allowed: boolean;
  state: SecurityState;
  rollbackState: RollbackState;
  reason?: string;
  issues: string[];
}

export class SecurityEnforcementError extends Error {
  readonly state: SecurityState;
  readonly rollbackState: RollbackState;
  readonly operation: SensitiveOperation;

  constructor(
    message: string,
    state: SecurityState,
    rollbackState: RollbackState,
    operation: SensitiveOperation
  ) {
    super(message);
    this.name = "SecurityEnforcementError";
    this.state = state;
    this.rollbackState = rollbackState;
    this.operation = operation;
  }
}

export class SecurityEnforcementService {
  private static watchdogIssues: string[] = [];
  private static watchdogWarnings: string[] = [];
  private static rollbackByVault = new Map<string, RollbackStatusInput>();
  private static listeners = new Set<() => void>();

  private static notify(): void {
    for (const listener of this.listeners) {
      try {
        listener();
      } catch {
        // Ignore subscriber UI errors
      }
    }
  }

  static subscribe(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /**
   * Records a runtime watchdog alert. Unauthorized third-party scripts transition runtime
   * state to `blocked`; extension scripts raise `warning` (or `blocked` if strict).
   */
  static reportWatchdogAlert(issue: string, severity: "critical" | "warning" = "critical"): void {
    if (severity === "critical") {
      if (!this.watchdogIssues.includes(issue)) {
        this.watchdogIssues.push(issue);
      }
    } else if (!this.watchdogWarnings.includes(issue)) {
      this.watchdogWarnings.push(issue);
    }
    this.notify();
  }

  /**
   * Records or clears rollback posture for a specific vaultId.
   */
  static setRollbackStatus(vaultId: string, status: RollbackStatusInput): void {
    this.rollbackByVault.set(vaultId, status);
    this.notify();
  }

  static clearRollbackStatus(vaultId: string): void {
    this.rollbackByVault.delete(vaultId);
    this.notify();
  }

  static getRollbackState(vaultId?: string): RollbackState {
    if (vaultId && this.rollbackByVault.has(vaultId)) {
      return this.rollbackByVault.get(vaultId)!.rollbackState;
    }
    for (const status of this.rollbackByVault.values()) {
      if (status.rollbackState !== "verified") {
        return status.rollbackState;
      }
    }
    return "verified";
  }

  /**
   * Re-evaluates runtime DOM/crypto integrity and clears stale watchdog alerts only
   * if a fresh integrity check passes with zero critical issues.
   */
  static reevaluate(): IntegrityReport {
    const report = SecurityService.checkIntegrity();
    if (!report.shouldBlockSensitiveOps) {
      this.watchdogIssues = [];
    }
    if (!report.compromised) {
      this.watchdogWarnings = [];
    }
    this.notify();
    return report;
  }

  /**
   * Resets all in-memory enforcement flags (for explicit recovery or isolated test setup).
   */
  static resetAll(): void {
    this.watchdogIssues = [];
    this.watchdogWarnings = [];
    this.rollbackByVault.clear();
    this.notify();
  }

  /**
   * Computes current enforcement state combining runtime integrity + rollback state.
   */
  static getState(vaultId?: string): {
    state: SecurityState;
    rollbackState: RollbackState;
    issues: string[];
    reason?: string;
  } {
    const report = SecurityService.checkIntegrity();
    const criticalIssues = [
      ...(report.shouldBlockSensitiveOps
        ? report.issues.filter((msg) => !report.warnings.includes(msg))
        : []),
      ...this.watchdogIssues,
    ];
    const warnings = [...report.warnings, ...this.watchdogWarnings];
    const rollbackEntry = vaultId
      ? this.rollbackByVault.get(vaultId)
      : Array.from(this.rollbackByVault.values()).find((s) => s.rollbackState !== "verified");

    const rollbackState: RollbackState = rollbackEntry?.rollbackState ?? "verified";

    if (criticalIssues.length > 0) {
      return {
        state: "blocked",
        rollbackState,
        issues: [...criticalIssues, ...warnings],
        reason: criticalIssues[0],
      };
    }

    if (
      rollbackState === "suspected" ||
      rollbackState === "confirmed" ||
      rollbackState === "recovery_required"
    ) {
      return {
        state: "restricted",
        rollbackState,
        issues: [
          ...(rollbackEntry?.reason ? [rollbackEntry.reason] : []),
          ...warnings,
        ],
        reason:
          rollbackEntry?.reason ||
          `Vault rollback posture is ${rollbackState}; sensitive mutations are restricted until recovery is completed.`,
      };
    }

    if (warnings.length > 0) {
      return {
        state: "warning",
        rollbackState,
        issues: warnings,
        reason: warnings[0],
      };
    }

    return {
      state: "normal",
      rollbackState: "verified",
      issues: [],
    };
  }

  /**
   * Centralized authorization check for sensitive vault, cryptographic, and recovery operations.
   */
  static authorizeSensitiveOperation(
    operation: SensitiveOperation,
    vaultId?: string
  ): SecurityDecision {
    const current = this.getState(vaultId);

    if (current.state === "blocked") {
      return {
        allowed: false,
        state: "blocked",
        rollbackState: current.rollbackState,
        issues: current.issues,
        reason: `Operation "${operation}" blocked due to runtime integrity failure: ${
          current.reason || "Untrusted execution environment."
        }`,
      };
    }

    if (current.state === "restricted") {
      // During unresolved rollback/tampering, allow unlock (read-only inspection) and explicit recovery_execute only.
      if (operation === "vault_unlock" || operation === "recovery_execute") {
        return {
          allowed: true,
          state: "restricted",
          rollbackState: current.rollbackState,
          issues: current.issues,
          reason: current.reason,
        };
      }
      return {
        allowed: false,
        state: "restricted",
        rollbackState: current.rollbackState,
        issues: current.issues,
        reason: `Rollback blocked: operation "${operation}" restricted (${current.rollbackState}) — ${
          current.reason || "Resolve rollback/anchor verification before modifying or exporting vault state."
        }`,
      };
    }

    return {
      allowed: true,
      state: current.state,
      rollbackState: current.rollbackState,
      issues: current.issues,
      reason: current.reason,
    };
  }

  static assertSensitiveOperationAuthorized(
    operation: SensitiveOperation,
    vaultId?: string
  ): SecurityDecision {
    const decision = this.authorizeSensitiveOperation(operation, vaultId);
    if (!decision.allowed) {
      throw new SecurityEnforcementError(
        decision.reason || `Operation "${operation}" denied (${decision.state})`,
        decision.state,
        decision.rollbackState,
        operation
      );
    }
    return decision;
  }
}
