import { describe, it, expect } from "vitest";
import {
  ARGON2ID_BOUNDS,
  Argon2idParams,
  EnvelopeMode,
  VaultStorageV6,
  decodeV6Envelope,
  utf8Encode,
} from "../src/security";
import { ResonanceEngine } from "../services/cryptoService";
import { VaultState } from "../types";

const FAST_KDF: Argon2idParams = {
  memorySizeKiB: ARGON2ID_BOUNDS.MIN_MEMORY_KIB,
  iterations: 1,
  parallelism: 1,
  hashLength: 32,
};

function makeSampleState(): VaultState {
  return {
    entropy: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    configs: [
      {
        id: "cfg-1",
        name: "github.com",
        username: "alice@example.com",
        version: 1,
        length: 20,
        useSymbols: true,
        category: "login",
        updatedAt: 1700000000,
      },
    ],
    notes: [{ id: "note-1", title: "Seed Note", content: "offline secret", updatedAt: 1700000000 }],
    contacts: [{ id: "c-1", name: "Bob", email: "bob@example.com", updatedAt: 1700000000 }],
    locker: [
      {
        id: "11111111-1111-4111-8111-111111111111",
        label: "secret.txt",
        size: 12,
        mime: "text/plain",
        key: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        hash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        timestamp: 1700000000,
      },
    ],
    version: 1,
    lastModified: 1700000000,
  };
}

describe("2. Authenticated BSTN\\x06 Envelope & AAD Tamper Resistance", () => {
  it("encrypts and decrypts vault with full header AAD verification", async () => {
    const state = makeSampleState();
    const pw = utf8Encode("Correct-Horse-Battery-Staple-V6!");
    const created = await VaultStorageV6.createNewVault(state, pw, FAST_KDF);

    const parsed = decodeV6Envelope(created.bytes);
    expect(parsed.header.version).toBe(6);
    expect(parsed.header.mode).toBe(EnvelopeMode.VAULT);

    const unlocked = await VaultStorageV6.unpackWithPassword(created.blob, pw);
    expect(unlocked.state.entropy).toBe(state.entropy);
    expect(unlocked.state.locker[0].key).toBe(state.locker[0].key);
    unlocked.hierarchy.wipe();
    created.hierarchy.wipe();
  });

  it("rejects wrong password", async () => {
    const created = await VaultStorageV6.createNewVault(makeSampleState(), utf8Encode("RightPass!"), FAST_KDF);
    created.hierarchy.wipe();

    await expect(
      VaultStorageV6.unpackWithPassword(created.blob, utf8Encode("WrongPass!"))
    ).rejects.toThrow();
  });

  it("rejects tampering in any envelope header field (AAD protection)", async () => {
    const pw = utf8Encode("TamperTestPass!");
    const created = await VaultStorageV6.createNewVault(makeSampleState(), pw, FAST_KDF);
    created.hierarchy.wipe();

    // Tamper vaultGeneration byte [20] (included in AAD)
    const tamperedGen = new Uint8Array(created.bytes);
    tamperedGen[20] ^= 0xff;
    await expect(VaultStorageV6.unpackWithPassword(tamperedGen, pw)).rejects.toThrow();

    // Tamper salt byte [25]
    const tamperedSalt = new Uint8Array(created.bytes);
    tamperedSalt[25] ^= 0x01;
    await expect(VaultStorageV6.unpackWithPassword(tamperedSalt, pw)).rejects.toThrow();

    // Tamper nonce byte [42]
    const tamperedNonce = new Uint8Array(created.bytes);
    tamperedNonce[42] ^= 0x01;
    await expect(VaultStorageV6.unpackWithPassword(tamperedNonce, pw)).rejects.toThrow();

    // Tamper keyId byte [53]
    const tamperedKeyId = new Uint8Array(created.bytes);
    tamperedKeyId[53] ^= 0x01;
    await expect(VaultStorageV6.unpackWithPassword(tamperedKeyId, pw)).rejects.toThrow();

    // Tamper ciphertext / GCM tag at tail
    const tamperedTag = new Uint8Array(created.bytes);
    tamperedTag[tamperedTag.length - 1] ^= 0x01;
    await expect(VaultStorageV6.unpackWithPassword(tamperedTag, pw)).rejects.toThrow();
  });

  it("rejects unsupported cipher IDs, unsupported KDF IDs, and oversized Argon2id DoS params before execution", async () => {
    const pw = utf8Encode("HeaderBoundsTest!");
    const created = await VaultStorageV6.createNewVault(makeSampleState(), pw, FAST_KDF);
    created.hierarchy.wipe();

    const badCipher = new Uint8Array(created.bytes);
    badCipher[6] = 0x7f;
    await expect(VaultStorageV6.unpackWithPassword(badCipher, pw)).rejects.toThrow(/Unsupported cipher/i);

    const badKdf = new Uint8Array(created.bytes);
    badKdf[7] = 0x7f;
    await expect(VaultStorageV6.unpackWithPassword(badKdf, pw)).rejects.toThrow(/Unsupported KDF/i);

    const dosMem = new Uint8Array(created.bytes);
    new DataView(dosMem.buffer).setUint32(8, 2_000_000, true); // ~2 GiB DoS memory request
    await expect(VaultStorageV6.unpackWithPassword(dosMem, pw)).rejects.toThrow(/memory parameter/i);
  });

  it("authenticates BASTION2 locker file headers as AES-GCM AAD", async () => {
    const payload = utf8Encode("top secret locker document payload");
    const { artifact, resonance } = await ResonanceEngine.bind(payload, "doc.txt", "text/plain");
    const resolved = await ResonanceEngine.resolve(artifact, resonance);
    expect(resolved).toEqual(payload);

    // Tamper file UUID byte in header [8..44] -> must fail GCM AAD tag verification
    const tamperedHeader = new Uint8Array(artifact);
    tamperedHeader[12] ^= 0x01;
    await expect(ResonanceEngine.resolve(tamperedHeader, resonance)).rejects.toThrow();
  });
});
