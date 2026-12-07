/**
 * BASTION ENCLAVE V6 :: KEY HIERARCHY & VAULT MASTER KEY (VMK)
 *
 * Hierarchy:
 *   User Password -> Argon2id -> PDK -> HKDF -> KEK --(AES-GCM)--> Unwraps 256-bit VMK
 *   WebAuthn PRF  -> HKDF     -> KEK --(AES-GCM)--> Unwraps 256-bit VMK (optional 2nd slot)
 *
 *   Random 256-bit VMK -> HKDF-SHA-256:
 *     - VaultDataKey        (BASTION_V6_VAULT_DATA_KEY)
 *     - BackupWrapKey       (BASTION_V6_BACKUP_WRAP_KEY)
 *     - RecoveryKeyMaterial (BASTION_V6_RECOVERY_KEY_MAT)
 *     - DeviceKeyMaterial   (BASTION_V6_DEVICE_KEY_MAT)
 *     - CredentialPrfKey    (BASTION_V6_CREDENTIAL_PRF)
 *     - LockerKeyMaterial   (BASTION_V6_LOCKER_KEY_MAT)
 *     - AnchorMacKey        (BASTION_V6_ANCHOR_MAC_KEY)
 */

import {
  Argon2idParams,
  CipherAlgId,
  DEFAULT_ARGON2ID_PARAMS,
  HKDF_LABELS,
} from "../protocol/constants";
import { KeySlot } from "../protocol/envelope";
import { aesGcmDecrypt, aesGcmEncrypt } from "../crypto/aead";
import {
  base642buf,
  buf2base64,
  buf2hex,
  getUUID,
  hex2buf,
  randomBytes,
  utf8Decode,
  utf8Encode,
  wipeBytes,
} from "../crypto/bytes";
import { hkdfSha256 } from "../crypto/hkdf";
import { deriveArgon2id } from "../crypto/kdf";

export interface DerivedDomainKeys {
  vaultDataKey: Uint8Array;
  backupWrapKey: Uint8Array;
  recoveryKeyMaterial: Uint8Array;
  deviceKeyMaterial: Uint8Array;
  credentialPrfKey: Uint8Array;
  lockerKeyMaterial: Uint8Array;
  anchorMacKey: Uint8Array;
}

function buildKeySlotAad(
  slotId: string,
  slotType: KeySlot["type"],
  vaultId: string,
  saltHex: string,
  kdfParams?: Argon2idParams
): Uint8Array {
  const kdfDesc = kdfParams
    ? `${kdfParams.memorySizeKiB}:${kdfParams.iterations}:${kdfParams.parallelism}:${kdfParams.hashLength}`
    : "prf";
  return utf8Encode(`BASTION_KEYSLOT_V6::${slotId}::${slotType}::${vaultId}::${saltHex}::${kdfDesc}`);
}

export class VaultKeyHierarchy {
  readonly vaultId: string;
  readonly keyId: Uint8Array;
  readonly keyIdHex: string;
  private vmk: Uint8Array;
  readonly keys: DerivedDomainKeys;
  private wiped = false;

  private constructor(vaultId: string, vmk: Uint8Array, keyId: Uint8Array, keys: DerivedDomainKeys) {
    this.vaultId = vaultId;
    this.vmk = vmk;
    this.keyId = keyId;
    this.keyIdHex = buf2hex(keyId);
    this.keys = keys;
  }

  static async createNew(vaultId: string = getUUID()): Promise<VaultKeyHierarchy> {
    const vmk = randomBytes(32);
    const keyId = randomBytes(8);
    const keys = await this.deriveDomainKeys(vmk, vaultId);
    return new VaultKeyHierarchy(vaultId, vmk, keyId, keys);
  }

  static async fromVmk(
    vmk: Uint8Array,
    vaultId: string,
    keyId: Uint8Array = randomBytes(8)
  ): Promise<VaultKeyHierarchy> {
    if (vmk.length !== 32) {
      throw new Error("Vault Master Key (VMK) must be 32 bytes");
    }
    if (keyId.length !== 8) {
      throw new Error("Key identifier must be 8 bytes");
    }
    const vmkCopy = new Uint8Array(vmk);
    const keyIdCopy = new Uint8Array(keyId);
    const keys = await this.deriveDomainKeys(vmkCopy, vaultId);
    return new VaultKeyHierarchy(vaultId, vmkCopy, keyIdCopy, keys);
  }

  private static async deriveDomainKeys(vmk: Uint8Array, vaultId: string): Promise<DerivedDomainKeys> {
    const salt = utf8Encode(`BASTION_VMK_DOMAIN_V6::${vaultId}`);
    const [
      vaultDataKey,
      backupWrapKey,
      recoveryKeyMaterial,
      deviceKeyMaterial,
      credentialPrfKey,
      lockerKeyMaterial,
      anchorMacKey,
    ] = await Promise.all([
      hkdfSha256(vmk, salt, HKDF_LABELS.VAULT_DATA_KEY, 32),
      hkdfSha256(vmk, salt, HKDF_LABELS.BACKUP_WRAP_KEY, 32),
      hkdfSha256(vmk, salt, HKDF_LABELS.RECOVERY_KEY_MATERIAL, 32),
      hkdfSha256(vmk, salt, HKDF_LABELS.DEVICE_KEY_MATERIAL, 32),
      hkdfSha256(vmk, salt, HKDF_LABELS.CREDENTIAL_PRF, 32),
      hkdfSha256(vmk, salt, HKDF_LABELS.LOCKER_KEY_MATERIAL, 32),
      hkdfSha256(vmk, salt, HKDF_LABELS.ANCHOR_MAC_KEY, 32),
    ]);

    return {
      vaultDataKey,
      backupWrapKey,
      recoveryKeyMaterial,
      deviceKeyMaterial,
      credentialPrfKey,
      lockerKeyMaterial,
      anchorMacKey,
    };
  }

  private assertActive(): void {
    if (this.wiped) {
      throw new Error("VaultKeyHierarchy has been wiped from memory");
    }
  }

  /**
   * Returns a defensive copy of the VMK (caller must wipe after use).
   */
  exportVmkCopy(): Uint8Array {
    this.assertActive();
    return new Uint8Array(this.vmk);
  }

  /**
   * Explicitly rotates the 256-bit VMK (distinct from password-only rotation).
   */
  async rotateVaultMasterKey(): Promise<VaultKeyHierarchy> {
    this.assertActive();
    return VaultKeyHierarchy.createNew(this.vaultId);
  }

  /**
   * Wraps the VMK under a password-derived KEK (Argon2id -> HKDF -> AES-256-GCM).
   */
  async wrapVmkWithPassword(
    password: Uint8Array,
    params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS,
    slotType: "password-argon2id" | "backup-argon2id" = "password-argon2id",
    label = "Master Password"
  ): Promise<KeySlot> {
    this.assertActive();
    const salt = randomBytes(16);
    const saltHex = buf2hex(salt);
    const nonce = randomBytes(12);
    const slotId = getUUID();

    const pdk = await deriveArgon2id(password, salt, params);
    const kek = await hkdfSha256(pdk, salt, HKDF_LABELS.KEK_FROM_ARGON2, 32);

    try {
      const aad = buildKeySlotAad(slotId, slotType, this.vaultId, saltHex, params);
      const wrapped = await aesGcmEncrypt(kek, this.vmk, nonce, aad, CipherAlgId.AES_256_GCM);
      return {
        slotId,
        type: slotType,
        kdfParams: { ...params },
        saltHex,
        nonceHex: buf2hex(nonce),
        wrappedVmkB64: buf2base64(wrapped),
        label,
        createdAt: Date.now(),
      };
    } finally {
      wipeBytes(pdk, kek, salt, nonce);
    }
  }

  /**
   * Unwraps a password-protected KeySlot and initializes a live VaultKeyHierarchy.
   */
  static async unwrapVmkFromPasswordSlot(
    slot: KeySlot,
    password: Uint8Array,
    vaultId: string,
    keyId: Uint8Array
  ): Promise<VaultKeyHierarchy> {
    if (slot.type !== "password-argon2id" && slot.type !== "backup-argon2id") {
      throw new Error(`Invalid slot type for password unlock: ${slot.type}`);
    }
    if (!slot.kdfParams) {
      throw new Error("Password KeySlot missing Argon2id parameters");
    }

    const salt = hex2buf(slot.saltHex);
    const nonce = hex2buf(slot.nonceHex);
    const wrapped = base642buf(slot.wrappedVmkB64);

    const pdk = await deriveArgon2id(password, salt, slot.kdfParams);
    const kek = await hkdfSha256(pdk, salt, HKDF_LABELS.KEK_FROM_ARGON2, 32);

    let vmk: Uint8Array | null = null;
    try {
      const aad = buildKeySlotAad(slot.slotId, slot.type, vaultId, slot.saltHex, slot.kdfParams);
      try {
        vmk = await aesGcmDecrypt(kek, wrapped, nonce, aad, CipherAlgId.AES_256_GCM);
      } catch {
        throw new Error("Incorrect password or KeySlot authentication failed.");
      }
      return await VaultKeyHierarchy.fromVmk(vmk, vaultId, keyId);
    } finally {
      wipeBytes(pdk, kek, vmk);
    }
  }

  /**
   * Wraps the VMK under a hardware-assisted WebAuthn PRF secret.
   */
  async wrapVmkWithPrf(
    prfSecret: Uint8Array,
    credentialIdB64: string,
    label = "Hardware Security Key"
  ): Promise<KeySlot> {
    this.assertActive();
    if (prfSecret.length < 32) {
      throw new Error("WebAuthn PRF output must be at least 32 bytes");
    }

    const salt = randomBytes(16);
    const saltHex = buf2hex(salt);
    const nonce = randomBytes(12);
    const slotId = getUUID();
    const kek = await hkdfSha256(prfSecret, salt, HKDF_LABELS.KEK_FROM_WEBAUTHN_PRF, 32);

    try {
      const aad = buildKeySlotAad(slotId, "webauthn-prf", this.vaultId, saltHex);
      const wrapped = await aesGcmEncrypt(kek, this.vmk, nonce, aad, CipherAlgId.AES_256_GCM);
      return {
        slotId,
        type: "webauthn-prf",
        saltHex,
        nonceHex: buf2hex(nonce),
        wrappedVmkB64: buf2base64(wrapped),
        credentialIdB64,
        label,
        createdAt: Date.now(),
      };
    } finally {
      wipeBytes(kek, salt, nonce);
    }
  }

  /**
   * Unwraps a WebAuthn PRF KeySlot into a live VaultKeyHierarchy.
   */
  static async unwrapVmkFromPrfSlot(
    slot: KeySlot,
    prfSecret: Uint8Array,
    vaultId: string,
    keyId: Uint8Array
  ): Promise<VaultKeyHierarchy> {
    if (slot.type !== "webauthn-prf") {
      throw new Error(`Invalid slot type for WebAuthn PRF unlock: ${slot.type}`);
    }
    const salt = hex2buf(slot.saltHex);
    const nonce = hex2buf(slot.nonceHex);
    const wrapped = base642buf(slot.wrappedVmkB64);
    const kek = await hkdfSha256(prfSecret, salt, HKDF_LABELS.KEK_FROM_WEBAUTHN_PRF, 32);

    let vmk: Uint8Array | null = null;
    try {
      const aad = buildKeySlotAad(slot.slotId, "webauthn-prf", vaultId, slot.saltHex);
      try {
        vmk = await aesGcmDecrypt(kek, wrapped, nonce, aad, CipherAlgId.AES_256_GCM);
      } catch {
        throw new Error("Hardware key (WebAuthn PRF) authentication failed or KeySlot tampered.");
      }
      return await VaultKeyHierarchy.fromVmk(vmk, vaultId, keyId);
    } finally {
      wipeBytes(kek, vmk);
    }
  }

  /**
   * Encrypts a Locker Resonance file key under LockerKeyMaterial with per-entry AAD
   * so raw Resonance keys are never exposed in plaintext JSON inside the vault payload.
   */
  async protectLockerKey(resonanceId: string, rawKeyHex: string): Promise<string> {
    this.assertActive();
    if (rawKeyHex.startsWith("v6:")) return rawKeyHex;
    const nonce = randomBytes(12);
    const aad = utf8Encode(`BASTION_LOCKER_KEY_V6::${resonanceId}`);
    const ciphertext = await aesGcmEncrypt(
      this.keys.lockerKeyMaterial,
      utf8Encode(rawKeyHex),
      nonce,
      aad
    );
    return `v6:${buf2hex(nonce)}:${buf2base64(ciphertext)}`;
  }

  /**
   * Decrypts a protected Locker Resonance file key (supports legacy plaintext hex during migration).
   */
  async unprotectLockerKey(resonanceId: string, storedKey: string): Promise<string> {
    this.assertActive();
    if (!storedKey.startsWith("v6:")) {
      return storedKey;
    }
    const parts = storedKey.split(":");
    if (parts.length !== 3) {
      throw new Error(`Malformed protected locker key for ${resonanceId}`);
    }
    const nonce = hex2buf(parts[1]);
    const ciphertext = base642buf(parts[2]);
    const aad = utf8Encode(`BASTION_LOCKER_KEY_V6::${resonanceId}`);
    const plain = await aesGcmDecrypt(this.keys.lockerKeyMaterial, ciphertext, nonce, aad);
    try {
      return utf8Decode(plain);
    } finally {
      wipeBytes(plain);
    }
  }

  /**
   * Zeroizes the VMK and all derived Uint8Array key buffers in memory.
   * Note on JS runtime limits: JavaScript does not expose deterministic OS-level memory
   * locking (`mlock`) and immutable JS strings/GC copies may persist briefly until collected.
   */
  wipe(): void {
    wipeBytes(
      this.vmk,
      this.keyId,
      this.keys.vaultDataKey,
      this.keys.backupWrapKey,
      this.keys.recoveryKeyMaterial,
      this.keys.deviceKeyMaterial,
      this.keys.credentialPrfKey,
      this.keys.lockerKeyMaterial,
      this.keys.anchorMacKey
    );
    this.wiped = true;
  }
}
