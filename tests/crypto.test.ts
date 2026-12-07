import { describe, it, expect } from "vitest";
import {
  BASTION_V6_TEST_VECTORS,
  DEFAULT_ARGON2ID_PARAMS,
  buildCredentialContextInfo,
  buf2hex,
  deriveArgon2id,
  deriveCredentialV6,
  generateUnbiasedRandomString,
  hex2buf,
  hkdfSha256,
  sha256Hex,
  utf8Decode,
  utf8Encode,
} from "../src/security";

describe("1. Cryptographic Primitives & Known-Answer Tests (KAT)", () => {
  it("matches RFC 5869 HKDF-SHA-256 Test Case 1", async () => {
    const vec = BASTION_V6_TEST_VECTORS.hkdfSha256;
    const out = await hkdfSha256(
      hex2buf(vec.ikmHex),
      hex2buf(vec.saltHex),
      hex2buf(vec.infoHex),
      vec.lengthBytes
    );
    expect(buf2hex(out)).toBe(vec.expectedHex);
  });

  it("produces deterministic Argon2id output matching KAT vector", async () => {
    const vec = BASTION_V6_TEST_VECTORS.argon2id;
    const out1 = await deriveArgon2id(
      utf8Encode(vec.passwordUtf8),
      hex2buf(vec.saltHex),
      {
        memorySizeKiB: vec.memorySizeKiB,
        iterations: vec.iterations,
        parallelism: vec.parallelism,
        hashLength: vec.hashLength,
      }
    );
    const out2 = await deriveArgon2id(
      utf8Encode(vec.passwordUtf8),
      hex2buf(vec.saltHex),
      {
        memorySizeKiB: vec.memorySizeKiB,
        iterations: vec.iterations,
        parallelism: vec.parallelism,
        hashLength: vec.hashLength,
      }
    );
    expect(buf2hex(out1)).toBe(vec.expectedHex);
    expect(buf2hex(out2)).toBe(vec.expectedHex);
  });

  it("derives 32-byte key under default 64 MiB RFC 9106 Argon2id profile", async () => {
    const salt = hex2buf("00112233445566778899aabbccddeeff");
    const derived = await deriveArgon2id(
      utf8Encode("rfc9106-profile-check"),
      salt,
      DEFAULT_ARGON2ID_PARAMS
    );
    expect(derived).toBeInstanceOf(Uint8Array);
    expect(derived.length).toBe(32);
  });

  it("rejects out-of-bounds Argon2id parameters (DoS and weak params)", async () => {
    const pw = utf8Encode("test");
    const salt = new Uint8Array(16).fill(1);

    await expect(
      deriveArgon2id(pw, salt, { memorySizeKiB: 1024, iterations: 1, parallelism: 1, hashLength: 32 })
    ).rejects.toThrow();

    await expect(
      deriveArgon2id(pw, salt, { memorySizeKiB: 1048576, iterations: 1, parallelism: 1, hashLength: 32 })
    ).rejects.toThrow();

    await expect(
      deriveArgon2id(pw, salt, { memorySizeKiB: 16384, iterations: 99, parallelism: 1, hashLength: 32 })
    ).rejects.toThrow();
  });

  it("computes SHA-256 baseline KAT cleanly", async () => {
    expect(await sha256Hex(utf8Encode("hello world"))).toBe(
      "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );
  });

  it("builds collision-free length-prefixed V6 credential contexts and deterministic outputs", async () => {
    const v = BASTION_V6_TEST_VECTORS.credentialV6;
    const info1 = utf8Decode(
      buildCredentialContextInfo(
        { service: v.service, username: v.username, version: 1, length: v.length, useSymbols: v.useSymbols },
        0
      )
    );
    const info2 = utf8Decode(
      buildCredentialContextInfo(
        { service: v.service, username: v.username, version: 2, length: v.length, useSymbols: v.useSymbols },
        0
      )
    );
    expect(info1).toBe(v.v1ContextInfo);
    expect(info2).toBe(v.v2ContextInfo);

    const a = await deriveCredentialV6(v.masterSeedHex, {
      name: v.service,
      username: v.username,
      version: 1,
      length: v.length,
      useSymbols: v.useSymbols,
    });
    const b = await deriveCredentialV6(v.masterSeedHex, {
      name: v.service,
      username: v.username,
      version: 1,
      length: v.length,
      useSymbols: v.useSymbols,
    });
    expect(a).toBe(b);
    expect(a.length).toBe(v.length);
  });

  it("uses unbiased rejection sampling for generated strings", () => {
    const charset = "abcdefghij"; // 10 chars (256 % 10 != 0)
    const sample = generateUnbiasedRandomString(1000, charset);
    expect(sample.length).toBe(1000);
    for (const ch of sample) {
      expect(charset.includes(ch)).toBe(true);
    }
  });
});
