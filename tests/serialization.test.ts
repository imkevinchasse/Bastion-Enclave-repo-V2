import { describe, it, expect } from "vitest";
import { BastionSerializer, utf8Encode, validateVaultStateSchema } from "../src/security";
import { VaultState } from "../types";

describe("8. Canonical Serialization, CSPRNG Framing & Schema Validation", () => {
  it("serializes VaultState canonically regardless of property insertion order", () => {
    const s1: VaultState = {
      entropy: "aa".repeat(32),
      configs: [
        {
          id: "1",
          name: "example.com",
          username: "user",
          version: 1,
          length: 16,
          useSymbols: true,
          category: "login",
          updatedAt: 100,
        },
      ],
      notes: [],
      contacts: [],
      locker: [],
      version: 1,
      lastModified: 100,
    };

    const s2: VaultState = {
      version: 1,
      lastModified: 100,
      locker: [],
      contacts: [],
      notes: [],
      configs: [
        {
          updatedAt: 100,
          category: "login",
          useSymbols: true,
          length: 16,
          version: 1,
          username: "user",
          name: "example.com",
          id: "1",
        },
      ],
      entropy: "aa".repeat(32),
    };

    expect(BastionSerializer.serialize(s1)).toBe(BastionSerializer.serialize(s2));
  });

  it("frames and deframes with CSPRNG padding and rejects malformed or oversized frames strictly", () => {
    const json = '{"hello":"bastion-v6"}';
    const frame1 = BastionSerializer.frame(json);
    const frame2 = BastionSerializer.frame(json);

    expect(frame1.length).toBeGreaterThanOrEqual(4 + json.length + 128);
    expect(frame1.length).toBeLessThanOrEqual(4 + json.length + 1024);
    expect(frame1).not.toEqual(frame2); // Random CSPRNG padding differs
    expect(BastionSerializer.deframe(frame1, true)).toBe(json);

    // Oversized claimed length header rejected strictly
    const badHeader = new Uint8Array(frame1);
    new DataView(badHeader.buffer).setUint32(0, 0x01000000, true);
    expect(() => BastionSerializer.deframe(badHeader, true)).toThrow(/exceeds payload bounds/i);

    // Zero claimed length rejected strictly
    const zeroHeader = new Uint8Array(frame1);
    new DataView(zeroHeader.buffer).setUint32(0, 0, true);
    expect(() => BastionSerializer.deframe(zeroHeader, true)).toThrow();

    // Truncated buffer rejected strictly
    expect(() => BastionSerializer.deframe(utf8Encode("abc"), true)).toThrow(/shorter than 4-byte/i);
  });

  it("validates VaultState schema strictly and rejects invalid structures", () => {
    expect(() => validateVaultStateSchema(null)).toThrow();
    expect(() =>
      validateVaultStateSchema({ entropy: "short", configs: [], notes: [], contacts: [], locker: [], version: 1 })
    ).toThrow();
    expect(() =>
      validateVaultStateSchema({ entropy: "aa".repeat(32), configs: "bad", notes: [], contacts: [], locker: [], version: 1 })
    ).toThrow();
    expect(() =>
      validateVaultStateSchema({ entropy: "aa".repeat(32), configs: [], notes: [], contacts: [], locker: [], version: -1 })
    ).toThrow();
  });
});
