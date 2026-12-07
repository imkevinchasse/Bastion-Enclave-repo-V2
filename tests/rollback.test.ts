import { describe, it, expect, beforeEach } from "vitest";
import { RollbackProtectionService } from "../src/security";

describe("6. External Monotonic Rollback Protection", () => {
  const vaultId = "vault-rollback-test-001";

  beforeEach(async () => {
    localStorage.clear();
    await RollbackProtectionService.clearAnchor(vaultId);
  });

  it("records accepted generations externally, detects downgrades, and blocks lower writes", async () => {
    await RollbackProtectionService.recordAcceptedVersion(vaultId, 1, "0011223344556677");
    await RollbackProtectionService.recordAcceptedVersion(vaultId, 5, "0011223344556677");

    const okReport = await RollbackProtectionService.checkVersion(vaultId, 5);
    expect(okReport.rollbackDetected).toBe(false);
    expect(okReport.anchorTampered).toBe(false);
    expect(okReport.knownMaxGeneration).toBe(5);
    expect(okReport.honestDisclosure.toLowerCase()).toContain("best-effort");

    // Restoring an older generation triggers rollback detection
    const downgradeReport = await RollbackProtectionService.checkVersion(vaultId, 3);
    expect(downgradeReport.rollbackDetected).toBe(true);
    expect(downgradeReport.knownMaxGeneration).toBe(5);
    expect(downgradeReport.presentedGeneration).toBe(3);

    // Overwriting external anchor with lower generation must be blocked
    await expect(
      RollbackProtectionService.recordAcceptedVersion(vaultId, 3, "0011223344556677")
    ).rejects.toThrow(/Rollback blocked/i);
  });

  it("detects HMAC tampering of the localStorage anchor mirror", async () => {
    await RollbackProtectionService.recordAcceptedVersion(vaultId, 4, "aabbccddeeff0011");

    const key = `bastion_v6_anchor_${vaultId}`;
    const raw = localStorage.getItem(key);
    expect(raw).toBeTruthy();

    const tampered = JSON.parse(raw!);
    tampered.maxGeneration = 1; // Attacker tries to downgrade maxGeneration in localStorage
    localStorage.setItem(key, JSON.stringify(tampered));

    const report = await RollbackProtectionService.checkVersion(vaultId, 2);
    expect(report.anchorTampered).toBe(true);
  });
});
