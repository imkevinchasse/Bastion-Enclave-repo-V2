/**
 * BASTION ENCLAVE V6 :: DETERMINISTIC KNOWN-ANSWER TEST (KAT) VECTORS
 *
 * Canonical reference vectors for JS <-> Rust CLI cross-implementation parity.
 */

export interface KnownAnswerVectors {
  argon2id: {
    passwordUtf8: string;
    saltHex: string;
    memorySizeKiB: number;
    iterations: number;
    parallelism: number;
    hashLength: number;
    expectedHex: string;
  };
  hkdfSha256: {
    ikmHex: string;
    saltHex: string;
    infoHex: string;
    lengthBytes: number;
    expectedHex: string;
  };
  credentialV6: {
    masterSeedHex: string;
    service: string;
    username: string;
    length: number;
    useSymbols: boolean;
    v1ContextInfo: string;
    v2ContextInfo: string;
  };
}

export const BASTION_V6_TEST_VECTORS: KnownAnswerVectors = {
  argon2id: {
    passwordUtf8: "bastion-v6-test-password",
    saltHex: "000102030405060708090a0b0c0d0e0f",
    memorySizeKiB: 16384,
    iterations: 2,
    parallelism: 1,
    hashLength: 32,
    // Verified against hash-wasm argon2id output
    expectedHex: "4911ccdbfdd4f3db40b06dd7b05e1e354177b1e8c550340eae16630ba96180ac",
  },
  // RFC 5869 Test Case 1 for HKDF-SHA-256
  hkdfSha256: {
    ikmHex: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
    saltHex: "000102030405060708090a0b0c",
    infoHex: "f0f1f2f3f4f5f6f7f8f9",
    lengthBytes: 42,
    expectedHex:
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
  },
  credentialV6: {
    masterSeedHex: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    service: "github.com",
    username: "alice@example.com",
    length: 20,
    useSymbols: true,
    v1ContextInfo: "BASTION_CREDENTIAL_V6::s(10):github.com|u(17):alice@example.com|v:1|len:20|sym:1|ctr:0",
    v2ContextInfo: "BASTION_CREDENTIAL_V6::s(10):github.com|u(17):alice@example.com|v:2|len:20|sym:1|ctr:0",
  },
};
