import { describe, it, expect } from "vitest";
import {
  BUILD_METADATA,
  ProvenanceService,
  buf2hex,
  canonicalizeBuildMetadata,
  toArrayBuffer,
} from "../src/security";

describe("7. Cryptographic Build Provenance Verification", () => {
  it("reports UNVERIFIED (never false OFFICIAL) for unsigned source distributions", async () => {
    const report = await ProvenanceService.verify();
    expect(report.status).toBe("UNVERIFIED");
    expect(report.verified).toBe(false);
  });

  it("verifies valid ECDSA P-256 signatures and rejects tampered manifests or forged signatures", async () => {
    const keyPair = await globalThis.crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
    const pubJwk = await globalThis.crypto.subtle.exportKey("jwk", keyPair.publicKey);
    const payload = canonicalizeBuildMetadata(BUILD_METADATA);

    const sigBuf = await globalThis.crypto.subtle.sign(
      { name: "ECDSA", hash: { name: "SHA-256" } },
      keyPair.privateKey,
      toArrayBuffer(payload)
    );
    const sigHex = buf2hex(sigBuf);

    // Valid signature -> OFFICIAL
    const validReport = await ProvenanceService.verifyManifest(BUILD_METADATA, sigHex, pubJwk);
    expect(validReport.status).toBe("OFFICIAL");
    expect(validReport.verified).toBe(true);

    // Tampered metadata -> INVALID
    const tamperedMeta = { ...BUILD_METADATA, version: "9.9.9-evil" };
    const tamperedReport = await ProvenanceService.verifyManifest(tamperedMeta, sigHex, pubJwk);
    expect(tamperedReport.status).toBe("INVALID");
    expect(tamperedReport.verified).toBe(false);

    // Forged signature (flipped byte) -> INVALID
    const forgedSigHex =
      sigHex.slice(0, -2) + (sigHex.slice(-2) === "00" ? "ff" : "00");
    const forgedReport = await ProvenanceService.verifyManifest(BUILD_METADATA, forgedSigHex, pubJwk);
    expect(forgedReport.status).toBe("INVALID");
    expect(forgedReport.verified).toBe(false);

    // Zero signature -> UNVERIFIED
    const zeroReport = await ProvenanceService.verifyManifest(BUILD_METADATA, "0".repeat(128), pubJwk);
    expect(zeroReport.status).toBe("UNVERIFIED");
    expect(zeroReport.verified).toBe(false);
  });
});
