/**
 * BASTION ENCLAVE V6 :: AUTHENTICATED VAULT STORAGE
 */

import { VaultState } from "../../../types";
import {
  Argon2idParams,
  CipherAlgId,
  DEFAULT_ARGON2ID_PARAMS,
  ENVELOPE_MAGIC,
  EnvelopeMode,
  KdfAlgId,
  LEGACY_V5_MAGIC_BYTE,
  PqAlgId,
  V6_VERSION_BYTE,
} from "../protocol/constants";
import {
  decodeV6Envelope,
  encodeV6Header,
  KeySlot,
  ParsedV6Envelope,
  V6EnvelopeHeader,
} from "../protocol/envelope";
import { BastionSerializer, validateVaultStateSchema } from "../protocol/schema";
import { aesGcmDecrypt, aesGcmEncrypt } from "../crypto/aead";
import {
  base642buf,
  buf2base64,
  randomBytes,
  utf8Decode,
  utf8Encode,
  wipeBytes,
} from "../crypto/bytes";
import { VaultKeyHierarchy } from "../keys/hierarchy";
import { SecurityEnforcementService } from "../integrity/enforcement";

export interface EnvelopeInspection {
  format: "V6_VAULT" | "V6_BACKUP" | "V6_BINARY" | "V5_LEGACY" | "UNKNOWN";
  version?: number;
  mode?: EnvelopeMode;
  vaultId?: string;
  vaultGeneration?: number;
  keySlots?: KeySlot[];
  requiresMigration: boolean;
}

export interface UnpackedVaultV6 {
  state: VaultState;
  hierarchy: VaultKeyHierarchy;
  header: V6EnvelopeHeader;
  rawBytes: Uint8Array;
}

export function normalizeEnvelopeBytes(input: string | Uint8Array): Uint8Array {
  if (input instanceof Uint8Array) return input;
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error("Malformed envelope: input is empty.");
  }
  const tokenMatch = trimmed.match(/\[2\] VAULT TOKEN[^\n]*\n-+\n([A-Za-z0-9+/=]+)/m);
  const b64 = tokenMatch?.[1] ? tokenMatch[1].trim() : trimmed;
  try {
    return base642buf(b64);
  } catch {
    throw new Error("Malformed envelope or backup token: invalid Base64 encoding.");
  }
}

export function inspectEnvelope(input: string | Uint8Array): EnvelopeInspection {
  try {
    const bytes = normalizeEnvelopeBytes(input);
    if (bytes.length < 5) {
      return { format: "UNKNOWN", requiresMigration: false };
    }
    for (let i = 0; i < 4; i++) {
      if (bytes[i] !== ENVELOPE_MAGIC[i]) {
        return { format: "UNKNOWN", requiresMigration: false };
      }
    }
    if (bytes[4] === LEGACY_V5_MAGIC_BYTE) {
      return { format: "V5_LEGACY", version: 5, requiresMigration: true };
    }
    if (bytes[4] !== V6_VERSION_BYTE) {
      return {
        format: "UNKNOWN",
        version: bytes[4],
        requiresMigration: bytes[4] === 5,
      };
    }

    const parsed = decodeV6Envelope(bytes);
    const format =
      parsed.header.mode === EnvelopeMode.BACKUP
        ? "V6_BACKUP"
        : parsed.header.mode === EnvelopeMode.BINARY
        ? "V6_BINARY"
        : "V6_VAULT";

    return {
      format,
      version: 6,
      mode: parsed.header.mode,
      vaultId: parsed.header.metadata.vaultId,
      vaultGeneration: parsed.header.vaultGeneration,
      keySlots: parsed.header.metadata.keySlots,
      requiresMigration: false,
    };
  } catch {
    return { format: "UNKNOWN", requiresMigration: false };
  }
}

export class VaultStorageV6 {
  static async protectStateForSerialization(
    state: VaultState,
    hierarchy: VaultKeyHierarchy
  ): Promise<VaultState> {
    validateVaultStateSchema(state);
    const clone: VaultState = JSON.parse(JSON.stringify(state));
    clone.locker = await Promise.all(
      clone.locker.map(async (entry) => ({
        ...entry,
        key: await hierarchy.protectLockerKey(entry.id, entry.key),
      }))
    );
    return clone;
  }

  static async unprotectStateAfterDeserialization(
    state: VaultState,
    hierarchy: VaultKeyHierarchy
  ): Promise<VaultState> {
    validateVaultStateSchema(state);
    const clone: VaultState = JSON.parse(JSON.stringify(state));
    clone.locker = await Promise.all(
      clone.locker.map(async (entry) => ({
        ...entry,
        key: await hierarchy.unprotectLockerKey(entry.id, entry.key),
      }))
    );
    return clone;
  }

  static async packWithHierarchy(
    state: VaultState,
    hierarchy: VaultKeyHierarchy,
    keySlots: KeySlot[],
    options: {
      mode?: EnvelopeMode;
      kdfParams?: Argon2idParams;
      createdAt?: number;
    } = {}
  ): Promise<{ blob: string; bytes: Uint8Array; header: V6EnvelopeHeader }> {
    const mode = options.mode ?? EnvelopeMode.VAULT;
    SecurityEnforcementService.assertSensitiveOperationAuthorized(
      mode === EnvelopeMode.BACKUP ? "backup_export" : "vault_write",
      hierarchy.vaultId
    );
    const kdfParams = options.kdfParams ?? DEFAULT_ARGON2ID_PARAMS;

    const protectedState = await this.protectStateForSerialization(state, hierarchy);
    const canonicalJson = BastionSerializer.serialize(protectedState);
    const framed = BastionSerializer.frame(canonicalJson);

    const header: V6EnvelopeHeader = {
      version: V6_VERSION_BYTE,
      mode,
      cipherAlg: CipherAlgId.AES_256_GCM,
      kdfAlg: KdfAlgId.ARGON2ID,
      kdfParams: { ...kdfParams },
      vaultGeneration: state.version,
      salt: randomBytes(16),
      nonce: randomBytes(12),
      keyId: new Uint8Array(hierarchy.keyId),
      metadata: {
        vaultId: hierarchy.vaultId,
        keyId: hierarchy.keyIdHex,
        createdAt: options.createdAt ?? Date.now(),
        pqReady: {
          kemAlg: PqAlgId.NONE,
          sigAlg: PqAlgId.NONE,
        },
        keySlots,
      },
    };

    const headerBytes = encodeV6Header(header);
    const encKey =
      mode === EnvelopeMode.BACKUP ? hierarchy.keys.backupWrapKey : hierarchy.keys.vaultDataKey;

    const ciphertext = await aesGcmEncrypt(
      encKey,
      framed,
      header.nonce,
      headerBytes,
      CipherAlgId.AES_256_GCM
    );

    wipeBytes(framed);

    const bytes = new Uint8Array(headerBytes.length + ciphertext.length);
    bytes.set(headerBytes, 0);
    bytes.set(ciphertext, headerBytes.length);

    return {
      blob: buf2base64(bytes),
      bytes,
      header,
    };
  }

  static async createNewVault(
    state: VaultState,
    passwordBytes: Uint8Array,
    kdfParams: Argon2idParams = DEFAULT_ARGON2ID_PARAMS
  ): Promise<{ blob: string; bytes: Uint8Array; hierarchy: VaultKeyHierarchy; header: V6EnvelopeHeader }> {
    SecurityEnforcementService.assertSensitiveOperationAuthorized("vault_write");
    const hierarchy = await VaultKeyHierarchy.createNew();
    const passwordSlot = await hierarchy.wrapVmkWithPassword(
      passwordBytes,
      kdfParams,
      "password-argon2id",
      "Primary Password"
    );
    const packed = await this.packWithHierarchy(state, hierarchy, [passwordSlot], {
      mode: EnvelopeMode.VAULT,
      kdfParams,
    });
    return { ...packed, hierarchy };
  }

  private static async decryptParsedEnvelopeWithHierarchy(
    parsed: ParsedV6Envelope,
    hierarchy: VaultKeyHierarchy
  ): Promise<VaultState> {
    const encKey =
      parsed.header.mode === EnvelopeMode.BACKUP
        ? hierarchy.keys.backupWrapKey
        : hierarchy.keys.vaultDataKey;

    let plaintext: Uint8Array;
    try {
      plaintext = await aesGcmDecrypt(
        encKey,
        parsed.ciphertext,
        parsed.header.nonce,
        parsed.headerBytes,
        parsed.header.cipherAlg
      );
    } catch {
      throw new Error("Authentication failed: vault header or encrypted payload was modified or corrupted.");
    }

    try {
      const jsonStr = BastionSerializer.deframe(plaintext, true);
      const rawState = JSON.parse(jsonStr);
      return await this.unprotectStateAfterDeserialization(rawState, hierarchy);
    } finally {
      wipeBytes(plaintext);
    }
  }

  static async unpackWithPassword(
    blobInput: string | Uint8Array,
    passwordBytes: Uint8Array,
    expectedMode: EnvelopeMode = EnvelopeMode.VAULT
  ): Promise<UnpackedVaultV6> {
    SecurityEnforcementService.assertSensitiveOperationAuthorized("vault_unlock");
    const rawBytes = normalizeEnvelopeBytes(blobInput);
    if (rawBytes.length >= 5 && rawBytes[4] === LEGACY_V5_MAGIC_BYTE) {
      const err = new Error("Legacy V5 vault detected. Migration to Sovereign-V6 required.");
      (err as any).code = "MIGRATION_REQUIRED";
      (err as any).version = 5;
      throw err;
    }

    const parsed = decodeV6Envelope(rawBytes);
    if (parsed.header.mode !== expectedMode) {
      throw new Error(
        `Envelope mode mismatch: expected 0x${expectedMode.toString(16)}, received 0x${parsed.header.mode.toString(16)}`
      );
    }

    const targetSlotType = expectedMode === EnvelopeMode.BACKUP ? "backup-argon2id" : "password-argon2id";
    const slot =
      parsed.header.metadata.keySlots.find((s) => s.type === targetSlotType) ??
      parsed.header.metadata.keySlots.find((s) => s.type === "password-argon2id");

    if (!slot) {
      throw new Error("No compatible password KeySlot present in envelope");
    }

    const hierarchy = await VaultKeyHierarchy.unwrapVmkFromPasswordSlot(
      slot,
      passwordBytes,
      parsed.header.metadata.vaultId,
      parsed.header.keyId
    );

    try {
      const state = await this.decryptParsedEnvelopeWithHierarchy(parsed, hierarchy);
      return { state, hierarchy, header: parsed.header, rawBytes };
    } catch (e) {
      hierarchy.wipe();
      throw e;
    }
  }

  static async unpackWithPrf(
    blobInput: string | Uint8Array,
    credentialIdB64: string,
    prfSecret: Uint8Array
  ): Promise<UnpackedVaultV6> {
    SecurityEnforcementService.assertSensitiveOperationAuthorized("vault_unlock");
    const rawBytes = normalizeEnvelopeBytes(blobInput);
    const parsed = decodeV6Envelope(rawBytes);
    if (parsed.header.mode !== EnvelopeMode.VAULT) {
      throw new Error("WebAuthn PRF unlock is only valid for VAULT envelopes");
    }

    const slot = parsed.header.metadata.keySlots.find(
      (s) => s.type === "webauthn-prf" && s.credentialIdB64 === credentialIdB64
    );
    if (!slot) {
      throw new Error("No matching WebAuthn PRF KeySlot found for this authenticator");
    }

    const hierarchy = await VaultKeyHierarchy.unwrapVmkFromPrfSlot(
      slot,
      prfSecret,
      parsed.header.metadata.vaultId,
      parsed.header.keyId
    );

    try {
      const state = await this.decryptParsedEnvelopeWithHierarchy(parsed, hierarchy);
      return { state, hierarchy, header: parsed.header, rawBytes };
    } catch (e) {
      hierarchy.wipe();
      throw e;
    }
  }

  /**
   * Password rotation: verifies current password, replaces the password KeySlot while
   * preserving the existing VMK, VaultId, KeyId, WebAuthn PRF KeySlots, and all Locker keys.
   */
  static async rotatePassword(
    blobInput: string | Uint8Array,
    currentPasswordBytes: Uint8Array,
    newPasswordBytes: Uint8Array,
    kdfParams: Argon2idParams = DEFAULT_ARGON2ID_PARAMS
  ): Promise<{ blob: string; bytes: Uint8Array; header: V6EnvelopeHeader }> {
    const unlocked = await this.unpackWithPassword(blobInput, currentPasswordBytes, EnvelopeMode.VAULT);
    try {
      SecurityEnforcementService.assertSensitiveOperationAuthorized(
        "key_rotation",
        unlocked.header.metadata.vaultId
      );
      const newPasswordSlot = await unlocked.hierarchy.wrapVmkWithPassword(
        newPasswordBytes,
        kdfParams,
        "password-argon2id",
        "Primary Password"
      );
      const preservedSlots = unlocked.header.metadata.keySlots.filter(
        (s) => s.type !== "password-argon2id"
      );
      const updatedSlots = [newPasswordSlot, ...preservedSlots];
      const nextState: VaultState = {
        ...unlocked.state,
        version: unlocked.state.version + 1,
        highWaterMarkVersion: Math.max(unlocked.state.highWaterMarkVersion || 0, unlocked.state.version + 1),
        lastModified: Date.now(),
      };

      return await this.packWithHierarchy(nextState, unlocked.hierarchy, updatedSlots, {
        mode: EnvelopeMode.VAULT,
        kdfParams,
        createdAt: unlocked.header.metadata.createdAt,
      });
    } finally {
      unlocked.hierarchy.wipe();
    }
  }

  /**
   * Explicit Vault Master Key (VMK) rotation: verifies current password authorization,
   * mints a brand-new 256-bit VMK & keyId, re-derives all HKDF domain keys, and re-seals
   * the vault and all Locker entry keys. Invalidates prior password & PRF KeySlots.
   */
  static async rotateVaultMasterKey(
    blobInput: string | Uint8Array,
    currentPasswordBytes: Uint8Array,
    newPasswordBytes?: Uint8Array,
    kdfParams: Argon2idParams = DEFAULT_ARGON2ID_PARAMS
  ): Promise<{ blob: string; bytes: Uint8Array; header: V6EnvelopeHeader; hierarchy: VaultKeyHierarchy }> {
    const unlocked = await this.unpackWithPassword(blobInput, currentPasswordBytes, EnvelopeMode.VAULT);
    try {
      SecurityEnforcementService.assertSensitiveOperationAuthorized(
        "key_rotation",
        unlocked.header.metadata.vaultId
      );
    } catch (e) {
      unlocked.hierarchy.wipe();
      throw e;
    }
    const wrapPwd = newPasswordBytes && newPasswordBytes.length > 0 ? newPasswordBytes : currentPasswordBytes;
    const nextHierarchy = await unlocked.hierarchy.rotateVaultMasterKey();
    try {
      const primarySlot = await nextHierarchy.wrapVmkWithPassword(
        wrapPwd,
        kdfParams,
        "password-argon2id",
        "Primary Password"
      );
      const nextState: VaultState = {
        ...unlocked.state,
        version: unlocked.state.version + 1,
        highWaterMarkVersion: Math.max(unlocked.state.highWaterMarkVersion || 0, unlocked.state.version + 1),
        lastModified: Date.now(),
      };
      const packed = await this.packWithHierarchy(nextState, nextHierarchy, [primarySlot], {
        mode: EnvelopeMode.VAULT,
        kdfParams,
        createdAt: unlocked.header.metadata.createdAt,
      });
      return { ...packed, hierarchy: nextHierarchy };
    } catch (e) {
      nextHierarchy.wipe();
      throw e;
    } finally {
      unlocked.hierarchy.wipe();
    }
  }

  /**
   * Binary artifact encryption using V6 envelope format (mode=BINARY).
   */
  static async encryptBinaryWithPassword(
    data: Uint8Array,
    passwordBytes: Uint8Array,
    kdfParams: Argon2idParams = DEFAULT_ARGON2ID_PARAMS
  ): Promise<Uint8Array> {
    const hierarchy = await VaultKeyHierarchy.createNew();
    try {
      const slot = await hierarchy.wrapVmkWithPassword(
        passwordBytes,
        kdfParams,
        "password-argon2id",
        "Binary Envelope Key"
      );
      const header: V6EnvelopeHeader = {
        version: V6_VERSION_BYTE,
        mode: EnvelopeMode.BINARY,
        cipherAlg: CipherAlgId.AES_256_GCM,
        kdfAlg: KdfAlgId.ARGON2ID,
        kdfParams: { ...kdfParams },
        vaultGeneration: 1,
        salt: randomBytes(16),
        nonce: randomBytes(12),
        keyId: new Uint8Array(hierarchy.keyId),
        metadata: {
          vaultId: hierarchy.vaultId,
          keyId: hierarchy.keyIdHex,
          createdAt: Date.now(),
          keySlots: [slot],
        },
      };
      const headerBytes = encodeV6Header(header);
      const cipher = await aesGcmEncrypt(
        hierarchy.keys.vaultDataKey,
        data,
        header.nonce,
        headerBytes
      );
      const out = new Uint8Array(headerBytes.length + cipher.length);
      out.set(headerBytes, 0);
      out.set(cipher, headerBytes.length);
      return out;
    } finally {
      hierarchy.wipe();
    }
  }

  static async decryptBinaryWithPassword(
    blob: Uint8Array,
    passwordBytes: Uint8Array
  ): Promise<Uint8Array> {
    const parsed = decodeV6Envelope(blob);
    if (parsed.header.mode !== EnvelopeMode.BINARY) {
      throw new Error(`Expected BINARY envelope mode, got 0x${parsed.header.mode.toString(16)}`);
    }
    const slot = parsed.header.metadata.keySlots.find((s) => s.type === "password-argon2id");
    if (!slot) throw new Error("Binary envelope missing password KeySlot");
    const hierarchy = await VaultKeyHierarchy.unwrapVmkFromPasswordSlot(
      slot,
      passwordBytes,
      parsed.header.metadata.vaultId,
      parsed.header.keyId
    );
    try {
      return await aesGcmDecrypt(
        hierarchy.keys.vaultDataKey,
        parsed.ciphertext,
        parsed.header.nonce,
        parsed.headerBytes,
        parsed.header.cipherAlg
      );
    } finally {
      hierarchy.wipe();
    }
  }
}

export function utf8Password(password: string): Uint8Array {
  return utf8Encode(password);
}

export function decodeUtf8Text(bytes: Uint8Array): string {
  return utf8Decode(bytes);
}
