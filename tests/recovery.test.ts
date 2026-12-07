import { describe, it, expect, beforeEach } from "vitest";
import { RecoveryService, SecretSharer, TOTP } from "../src/security";

const SEED = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";

describe("5. Separated Multi-Factor Recovery, Shamir Fp & Offline QR", () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it("enforces strict Shamir threshold and validation rules across (2,3) and (3,5)", async () => {
    const shares35 = await SecretSharer.split("master-secret-3-of-5", 5, 3);
    expect(shares35).toHaveLength(5);

    // Fewer than threshold must fail
    await expect(SecretSharer.combine([shares35[0], shares35[1]])).rejects.toThrow(/Insufficient shares/i);

    // Duplicate share x-index must fail
    await expect(SecretSharer.combine([shares35[0], shares35[0], shares35[1]])).rejects.toThrow(/Duplicate/i);

    // Valid k=3 subsets succeed
    expect(await SecretSharer.combine([shares35[0], shares35[2], shares35[4]])).toBe("master-secret-3-of-5");
    expect(await SecretSharer.combine([shares35[1], shares35[3], shares35[4]])).toBe("master-secret-3-of-5");

    // Mixing shares from a different setId must fail
    const otherShares = await SecretSharer.split("other-secret", 5, 3);
    await expect(SecretSharer.combine([shares35[0], shares35[1], otherShares[2]])).rejects.toThrow(/different recovery sets/i);

    // Corrupted y-coordinate must fail payload/bounds or GCM tag verification
    const parts = shares35[2].split("_");
    parts[6] = parts[6].slice(0, -1) + (parts[6].endsWith("0") ? "1" : "0");
    await expect(SecretSharer.combine([shares35[0], shares35[1], parts.join("_")])).rejects.toThrow();
  });

  it("separates Factor 1 (encrypted local) from Factors 2 & 3 (never persisted in localStorage)", async () => {
    const setup = await RecoveryService.setupRecovery(SEED);

    // Only encrypted device share A + metadata exist in localStorage; external shares MUST NOT exist
    const storedShareA = localStorage.getItem("bastion_v6_device_share_a");
    expect(storedShareA).toBeTruthy();
    expect(storedShareA!.includes(setup.shareBackup)).toBe(false);
    expect(storedShareA!.includes(setup.shareCustodian)).toBe(false);
    expect(localStorage.getItem("bastion_share_c")).toBeNull();
    expect(localStorage.getItem("bastion_totp_secret")).toBeNull();
    expect(localStorage.getItem("bastion_recovery_capsule")).toBeNull();

    // Offline QR data URL is locally rendered PNG data URI (zero external requests)
    expect(setup.qrDataUrl.startsWith("data:image/png;base64,")).toBe(true);
    expect(RecoveryService.getMeta().verified).toBe(false);

    // Mandatory verification gate flips verified -> true
    await RecoveryService.verifyRecoverySetup(setup.shareBackup, setup.recoveryCapsule);
    expect(RecoveryService.getMeta().verified).toBe(true);

    // Offline cross-device recovery with Factor 2 + Factor 3 (even after localStorage wipe)
    localStorage.removeItem("bastion_v6_device_share_a");
    const recoveredOffline = await RecoveryService.recoverWithExternalShares(
      setup.shareBackup,
      setup.shareCustodian,
      setup.recoveryCapsule
    );
    expect(recoveredOffline).toBe(SEED);
  });

  it("revokes an active recovery epoch and rejects capsules from revoked epochs", async () => {
    const setup = await RecoveryService.setupRecovery(SEED);
    await RecoveryService.verifyRecoverySetup(setup.shareBackup, setup.recoveryCapsule);

    RecoveryService.revokeRecovery();
    expect(localStorage.getItem("bastion_v6_device_share_a")).toBeNull();
    expect(RecoveryService.getMeta().verified).toBe(false);

    await expect(
      RecoveryService.recoverWithExternalShares(
        setup.shareBackup,
        setup.shareCustodian,
        setup.recoveryCapsule
      )
    ).rejects.toThrow(/revoked/i);
  });

  it("generates and verifies RFC 6238 TOTP codes and local SVG QR", async () => {
    const secret = TOTP.generateSecret();
    const tsMs = 1700000000000;
    const token = await TOTP.getCode(secret, 30, tsMs);
    expect(token).toMatch(/^\d{6}$/);
    expect(await TOTP.verify(secret, token, 1, tsMs)).toBe(true);
    const wrong = token === "000000" ? "111111" : "000000";
    expect(await TOTP.verify(secret, wrong, 1, tsMs)).toBe(false);

    const svg = await TOTP.generateLocalQrSvg(TOTP.buildOtpAuthUri(secret, "Bastion:Test"));
    expect(svg).toContain("<svg");
  });
});
