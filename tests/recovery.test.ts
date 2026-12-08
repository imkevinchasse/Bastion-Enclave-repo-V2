import { describe, it, expect, beforeEach } from "vitest";
import {
  DeviceTrustService,
  RecoveryService,
  SecretSharer,
  SecurityEnforcementService,
  TOTP,
} from "../src/security";

const SEED = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";

async function tamperFactor1Ciphertext(mutate: (rec: any) => any): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const req = indexedDB.open("BastionRecoveryDB", 1);
    req.onsuccess = () => {
      const db = req.result;
      const tx = db.transaction("factors", "readwrite");
      const store = tx.objectStore("factors");
      const getReq = store.get("device_factor_a");
      getReq.onsuccess = () => {
        const updated = mutate(getReq.result);
        store.put(updated, "device_factor_a");
      };
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error);
      };
    };
    req.onerror = () => reject(req.error);
  });
}

describe("5. Separated Multi-Factor Recovery, IndexedDB Factor 1, Local Revocation & TOTP", () => {
  beforeEach(async () => {
    localStorage.clear();
    SecurityEnforcementService.resetAll();
    await RecoveryService.clearAllRecoveryState();
    await DeviceTrustService.revokeDeviceSoftwareKeys();
  });

  it("enforces strict Shamir threshold and validation rules across (2,3) and (3,5)", async () => {
    const shares35 = await SecretSharer.split("master-secret-3-of-5", 5, 3);
    expect(shares35).toHaveLength(5);

    await expect(SecretSharer.combine([shares35[0], shares35[1]])).rejects.toThrow(/Insufficient shares/i);
    await expect(SecretSharer.combine([shares35[0], shares35[0], shares35[1]])).rejects.toThrow(/Duplicate/i);

    expect(await SecretSharer.combine([shares35[0], shares35[2], shares35[4]])).toBe("master-secret-3-of-5");
    expect(await SecretSharer.combine([shares35[1], shares35[3], shares35[4]])).toBe("master-secret-3-of-5");

    const otherShares = await SecretSharer.split("other-secret", 5, 3);
    await expect(SecretSharer.combine([shares35[0], shares35[1], otherShares[2]])).rejects.toThrow(/different recovery sets/i);

    const parts = shares35[2].split("_");
    parts[6] = parts[6].slice(0, -1) + (parts[6].endsWith("0") ? "1" : "0");
    await expect(SecretSharer.combine([shares35[0], shares35[1], parts.join("_")])).rejects.toThrow();
  });

  it("stores Factor 1 & TOTP enrollment strictly in IndexedDB (never localStorage) and enforces TOTP verification", async () => {
    const setup = await RecoveryService.setupRecovery(SEED);

    // Zero recovery secrets or Factor 1 ciphertexts may exist in localStorage
    expect(localStorage.getItem("bastion_v6_device_share_a")).toBeNull();
    expect(localStorage.getItem("bastion_v6_recovery_meta")).toBeNull();
    expect(localStorage.getItem("bastion_share_a")).toBeNull();
    expect(localStorage.getItem("bastion_share_c")).toBeNull();
    expect(localStorage.getItem("bastion_totp_secret")).toBeNull();
    expect(localStorage.getItem("bastion_recovery_capsule")).toBeNull();

    // Offline QR is local PNG data URI
    expect(setup.qrDataUrl.startsWith("data:image/png;base64,")).toBe(true);
    expect(setup.totpEnabled).toBe(true);
    expect(setup.revocationScope).toBe("LOCAL_DEVICE_ONLY");

    const metaBefore = await RecoveryService.getMetaAsync();
    expect(metaBefore.verified).toBe(false);

    // Unverified setup MUST block device-assisted recovery even if caller skips UI
    const tsSetup = 1700000000000;
    const validSetupCode = await TOTP.getCode(setup.totpSecret, 30, tsSetup);
    await expect(
      RecoveryService.recoverWithDeviceAndExternalShare(
        setup.shareBackup,
        setup.recoveryCapsule,
        validSetupCode,
        tsSetup
      )
    ).rejects.toThrow(/unverified/i);

    // Verification without TOTP code MUST fail
    await expect(
      RecoveryService.verifyRecoverySetup(setup.shareBackup, setup.recoveryCapsule)
    ).rejects.toThrow(/TOTP/i);

    // Verification with invalid TOTP code MUST fail
    const wrongCode = validSetupCode === "000000" ? "111111" : "000000";
    await expect(
      RecoveryService.verifyRecoverySetup(setup.shareBackup, setup.recoveryCapsule, wrongCode, tsSetup)
    ).rejects.toThrow(/Invalid or expired.*TOTP/i);

    // Valid TOTP + Share B verifies and activates epoch
    await expect(
      RecoveryService.verifyRecoverySetup(setup.shareBackup, setup.recoveryCapsule, validSetupCode, tsSetup)
    ).resolves.toBe(true);

    const metaAfter = await RecoveryService.getMetaAsync();
    expect(metaAfter.verified).toBe(true);

    // Immediate replay of the EXACT same TOTP code in the same 30s step MUST fail!
    await expect(
      RecoveryService.recoverWithDeviceAndExternalShare(
        setup.shareBackup,
        setup.recoveryCapsule,
        validSetupCode,
        tsSetup
      )
    ).rejects.toThrow(/already been used|replay/i);

    // Expired TOTP code from 5 minutes earlier MUST fail
    const staleCode = await TOTP.getCode(setup.totpSecret, 30, tsSetup - 300_000);
    await expect(
      RecoveryService.recoverWithDeviceAndExternalShare(
        setup.shareBackup,
        setup.recoveryCapsule,
        staleCode,
        tsSetup + 60_000
      )
    ).rejects.toThrow(/Invalid or expired|already been used/i);

    // Next 30s time step with valid code succeeds!
    const nextStepMs = tsSetup + 60_000;
    const nextCode = await TOTP.getCode(setup.totpSecret, 30, nextStepMs);
    const recoveredWithDevice = await RecoveryService.recoverWithDeviceAndExternalShare(
      setup.shareCustodian,
      setup.recoveryCapsule,
      nextCode,
      nextStepMs
    );
    expect(recoveredWithDevice).toBe(SEED);

    // Missing TOTP code during direct service recovery call MUST fail
    await expect(
      RecoveryService.recoverWithDeviceAndExternalShare(
        setup.shareCustodian,
        setup.recoveryCapsule
      )
    ).rejects.toThrow(/TOTP/i);
  });

  it("handles missing device AES key, corrupted ciphertext, invalid auth tags, storage resets, and repeated setup/teardown", async () => {
    // Cycle 1 -> Cycle 2 automatic epoch revocation
    const ep1 = await RecoveryService.setupRecovery(SEED);
    const ts1 = 1700000100000;
    await RecoveryService.verifyRecoverySetup(
      ep1.shareBackup,
      ep1.recoveryCapsule,
      await TOTP.getCode(ep1.totpSecret, 30, ts1),
      ts1
    );

    const ep2 = await RecoveryService.setupRecovery(SEED);
    expect(ep2.epoch).toBe(2);
    const meta2 = await RecoveryService.getMetaAsync();
    expect(meta2.revokedEpochs).toContain(1);
    expect(meta2.verified).toBe(false);

    const ts2 = 1700000200000;
    await RecoveryService.verifyRecoverySetup(
      ep2.shareBackup,
      ep2.recoveryCapsule,
      await TOTP.getCode(ep2.totpSecret, 30, ts2),
      ts2
    );

    // Mixing Epoch 1 capsule with Epoch 2 state must fail
    await expect(
      RecoveryService.recoverWithDeviceAndExternalShare(
        ep1.shareBackup,
        ep1.recoveryCapsule,
        await TOTP.getCode(ep2.totpSecret, 30, ts2 + 30_000),
        ts2 + 30_000
      )
    ).rejects.toThrow(/revoked/i);

    // Corrupted Factor 1 GCM tag in IndexedDB fails safely
    await tamperFactor1Ciphertext((rec) => ({
      ...rec,
      cipherHex: rec.cipherHex.slice(0, -2) + (rec.cipherHex.endsWith("00") ? "ff" : "00"),
    }));
    await expect(
      RecoveryService.recoverWithDeviceAndExternalShare(
        ep2.shareBackup,
        ep2.recoveryCapsule,
        await TOTP.getCode(ep2.totpSecret, 30, ts2 + 60_000),
        ts2 + 60_000
      )
    ).rejects.toThrow(/authentication tag|corrupted/i);

    // Delete ONLY the device AES key from BastionDeviceDB -> missing key fails explicitly
    await new Promise<void>((resolve, reject) => {
      const req = indexedDB.open("BastionDeviceDB", 1);
      req.onsuccess = () => {
        const db = req.result;
        const tx = db.transaction("keys", "readwrite");
        tx.objectStore("keys").delete("device_key");
        tx.oncomplete = () => { db.close(); resolve(); };
        tx.onerror = () => { db.close(); reject(tx.error); };
      };
      req.onerror = () => reject(req.error);
    });
    await expect(
      RecoveryService.recoverWithDeviceAndExternalShare(
        ep2.shareBackup,
        ep2.recoveryCapsule,
        await TOTP.getCode(ep2.totpSecret, 30, ts2 + 90_000),
        ts2 + 90_000
      )
    ).rejects.toThrow(/key.*missing/i);

    // Revoking all device keys (including anchor HMAC key) also fails closed on metadata HMAC
    await DeviceTrustService.revokeDeviceSoftwareKeys();
    await expect(
      RecoveryService.recoverWithDeviceAndExternalShare(
        ep2.shareBackup,
        ep2.recoveryCapsule,
        await TOTP.getCode(ep2.totpSecret, 30, ts2 + 120_000),
        ts2 + 120_000
      )
    ).rejects.toThrow(/HMAC verification/i);

    // Full browser storage reset allows offline Factor 2 + Factor 3 recovery on fresh state
    await RecoveryService.clearAllRecoveryState();
    const freshOffline = await RecoveryService.recoverWithExternalShares(
      ep2.shareBackup,
      ep2.shareCustodian,
      ep2.recoveryCapsule
    );
    expect(freshOffline).toBe(SEED);
  });

  it("enforces local revocation on originating browser while disclosing fresh-profile offline recovery", async () => {
    const setup = await RecoveryService.setupRecovery(SEED);
    const ts = 1700000300000;
    await RecoveryService.verifyRecoverySetup(
      setup.shareBackup,
      setup.recoveryCapsule,
      await TOTP.getCode(setup.totpSecret, 30, ts),
      ts
    );

    const revoked = await RecoveryService.revokeRecovery();
    expect(revoked.verified).toBe(false);
    expect(revoked.revocationScope).toBe("LOCAL_DEVICE_ONLY");
    expect(revoked.revokedEpochs).toContain(setup.epoch);

    // Originating device rejects both device-assisted AND external-share recovery for locally revoked epoch
    await expect(
      RecoveryService.recoverWithDeviceAndExternalShare(
        setup.shareBackup,
        setup.recoveryCapsule,
        await TOTP.getCode(setup.totpSecret, 30, ts + 30_000),
        ts + 30_000
      )
    ).rejects.toThrow(/revoked/i);

    await expect(
      RecoveryService.recoverWithExternalShares(
        setup.shareBackup,
        setup.shareCustodian,
        setup.recoveryCapsule
      )
    ).rejects.toThrow(/revoked/i);
  });

  it("generates and verifies RFC 6238 TOTP codes, replay protection, and local SVG QR", async () => {
    const secret = TOTP.generateSecret();
    const tsMs = 1700000000000;
    const token = await TOTP.getCode(secret, 30, tsMs);
    expect(token).toMatch(/^\d{6}$/);
    expect(await TOTP.verify(secret, token, 1, tsMs)).toBe(true);

    const counter = Math.floor(tsMs / 1000 / 30);
    const replayAttempt = await TOTP.verifyWithReplayProtection(secret, token, {
      window: 1,
      timestampMs: tsMs,
      lastAcceptedCounter: counter,
    });
    expect(replayAttempt.valid).toBe(false);
    expect(replayAttempt.reason).toMatch(/already been used|replay/i);

    const wrong = token === "000000" ? "111111" : "000000";
    expect(await TOTP.verify(secret, wrong, 1, tsMs)).toBe(false);

    const svg = await TOTP.generateLocalQrSvg(TOTP.buildOtpAuthUri(secret, "Bastion:Test"));
    expect(svg).toContain("<svg");
  });

  it("verifies all three 2-of-3 recovery factor pairs independently and rejects single or corrupted factors", async () => {
    const setup = await RecoveryService.setupRecovery(SEED);
    const ts0 = 1700000500000;
    await RecoveryService.verifyRecoverySetup(
      setup.shareBackup,
      setup.recoveryCapsule,
      await TOTP.getCode(setup.totpSecret, 30, ts0),
      ts0
    );

    // Pair 1+2: Device Factor 1 + Factor 2 (Backup Share B)
    const ts1 = ts0 + 30_000;
    expect(
      await RecoveryService.recoverWithDeviceAndExternalShare(
        setup.shareBackup,
        setup.recoveryCapsule,
        await TOTP.getCode(setup.totpSecret, 30, ts1),
        ts1
      )
    ).toBe(SEED);

    // Pair 1+3: Device Factor 1 + Factor 3 (Custodian Share C)
    const ts2 = ts1 + 30_000;
    expect(
      await RecoveryService.recoverWithDeviceAndExternalShare(
        setup.shareCustodian,
        setup.recoveryCapsule,
        await TOTP.getCode(setup.totpSecret, 30, ts2),
        ts2
      )
    ).toBe(SEED);

    // Pair 2+3: Factor 2 + Factor 3 offline
    expect(
      await RecoveryService.recoverWithExternalShares(
        setup.shareBackup,
        setup.shareCustodian,
        setup.recoveryCapsule
      )
    ).toBe(SEED);

    // Single factor alone MUST fail (duplicate share or missing share)
    await expect(
      RecoveryService.recoverWithExternalShares(
        setup.shareBackup,
        setup.shareBackup,
        setup.recoveryCapsule
      )
    ).rejects.toThrow(/Duplicate/i);
    await expect(
      RecoveryService.recoverWithExternalShares(
        setup.shareCustodian,
        "",
        setup.recoveryCapsule
      )
    ).rejects.toThrow();

    // Corrupted Share B / Share C / corrupted Recovery Capsule MUST fail cleanly
    const corruptB =
      setup.shareBackup.slice(0, -2) + (setup.shareBackup.endsWith("aa") ? "bb" : "aa");
    await expect(
      RecoveryService.recoverWithExternalShares(
        corruptB,
        setup.shareCustodian,
        setup.recoveryCapsule
      )
    ).rejects.toThrow();

    const corruptCapsule =
      setup.recoveryCapsule.slice(0, -4) + (setup.recoveryCapsule.endsWith("0000") ? "ffff" : "0000");
    await expect(
      RecoveryService.recoverWithExternalShares(
        setup.shareBackup,
        setup.shareCustodian,
        corruptCapsule
      )
    ).rejects.toThrow();

    await expect(
      RecoveryService.recoverWithExternalShares(setup.shareBackup, setup.shareCustodian, "abcd")
    ).rejects.toThrow(/short|Malformed/i);
  });

  it("handles interrupted recovery mid-way without burning TOTP counters or downgrading trust", async () => {
    const setup = await RecoveryService.setupRecovery(SEED);
    const ts0 = 1700000600000;
    const goodCode = await TOTP.getCode(setup.totpSecret, 30, ts0);

    // Interrupt setup verification mid-way: valid TOTP code + BAD share
    await expect(
      RecoveryService.verifyRecoverySetup(
        "invalid_share_payload",
        setup.recoveryCapsule,
        goodCode,
        ts0
      )
    ).rejects.toThrow();

    // Meta MUST remain unverified, and the TOTP step must NOT be permanently burned on failure
    expect((await RecoveryService.getMetaAsync()).verified).toBe(false);
    await expect(
      RecoveryService.verifyRecoverySetup(
        setup.shareBackup,
        setup.recoveryCapsule,
        goodCode,
        ts0
      )
    ).resolves.toBe(true);
    expect((await RecoveryService.getMetaAsync()).verified).toBe(true);
  });

  it("supports clean Device B migration after complete browser storage loss and discloses revocation limits", async () => {
    const setup = await RecoveryService.setupRecovery(SEED);
    const ts0 = 1700000700000;
    await RecoveryService.verifyRecoverySetup(
      setup.shareBackup,
      setup.recoveryCapsule,
      await TOTP.getCode(setup.totpSecret, 30, ts0),
      ts0
    );
    expect(setup.revocationScope).toBe("LOCAL_DEVICE_ONLY");
    expect(setup.revocationDisclosure.toLowerCase()).toContain("zero-egress");
    expect(setup.revocationDisclosure.toLowerCase()).toContain("rotate the vmk");

    // Simulate total Device A browser storage wipe (Device B clean profile)
    localStorage.clear();
    await RecoveryService.clearAllRecoveryState();
    await DeviceTrustService.revokeDeviceSoftwareKeys();

    // Device Factor 1 recovery must fail explicitly on blank Device B
    await expect(
      RecoveryService.recoverWithDeviceAndExternalShare(
        setup.shareBackup,
        setup.recoveryCapsule,
        await TOTP.getCode(setup.totpSecret, 30, ts0 + 30_000),
        ts0 + 30_000
      )
    ).rejects.toThrow(/No active Factor 1/i);

    // Offline Factor 2 + Factor 3 recovers exact seed on clean Device B without prior storage
    const migratedSeed = await RecoveryService.recoverWithExternalShares(
      setup.shareBackup,
      setup.shareCustodian,
      setup.recoveryCapsule
    );
    expect(migratedSeed).toBe(SEED);
  });
});

