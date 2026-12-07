/**
 * BASTION ENCLAVE V6 :: AUTHENTICATED ENCRYPTION ENVELOPE
 *
 * Binary Envelope Format (BSTN\x06):
 *   [0..4]   Magic ("BSTN")
 *   [4]      Protocol Version (0x06)
 *   [5]      EnvelopeMode (0x01=VAULT, 0x02=BACKUP, 0x03=BINARY, 0x04=FIELD)
 *   [6]      CipherAlgId (0x01=AES-256-GCM)
 *   [7]      KdfAlgId (0x01=ARGON2ID, 0x02=WEBAUTHN_PRF)
 *   [8..12]  memorySizeKiB (uint32 LE)
 *   [12..16] iterations (uint32 LE)
 *   [16..20] parallelism (uint32 LE)
 *   [20..24] vaultGeneration (uint32 LE)
 *   [24..40] salt (16 bytes)
 *   [40..52] nonce (12 bytes)
 *   [52..60] keyId (8 bytes)
 *   [60..64] metaLen (uint32 LE)
 *   [64..64+metaLen] metaBytes (UTF-8 JSON EnvelopeMetadata)
 *   [64+metaLen..end] AES-256-GCM Ciphertext + 16-byte Authentication Tag
 *
 * Security invariant: The entire header [0 .. 64 + metaLen] is passed as
 * Additional Authenticated Data (AAD) to AES-256-GCM so any tampering with
 * version, mode, algorithm IDs, KDF parameters, salt, nonce, keyId, or
 * metadata immediately fails authentication.
 */

import {
  ARGON2ID_BOUNDS,
  Argon2idParams,
  CipherAlgId,
  ENVELOPE_MAGIC,
  EnvelopeMode,
  KdfAlgId,
  PqAlgId,
  V6_VERSION_BYTE,
} from "./constants";
import { concatBytes, utf8Decode, utf8Encode } from "../crypto/bytes";

export const V6_FIXED_HEADER_LEN = 64;
export const MAX_ENVELOPE_META_LEN = 65536; // 64 KiB cap on metadata header

export interface KeySlot {
  slotId: string;
  type: "password-argon2id" | "webauthn-prf" | "backup-argon2id";
  kdfParams?: Argon2idParams;
  saltHex: string;
  nonceHex: string;
  wrappedVmkB64: string;
  credentialIdB64?: string; // For WebAuthn PRF slots
  label?: string;
  createdAt: number;
}

export interface EnvelopeMetadata {
  vaultId: string;
  keyId: string;
  createdAt: number;
  pqReady?: {
    kemAlg?: PqAlgId;
    sigAlg?: PqAlgId;
  };
  keySlots: KeySlot[];
}

export interface V6EnvelopeHeader {
  version: number;
  mode: EnvelopeMode;
  cipherAlg: CipherAlgId;
  kdfAlg: KdfAlgId;
  kdfParams: Argon2idParams;
  vaultGeneration: number;
  salt: Uint8Array;
  nonce: Uint8Array;
  keyId: Uint8Array;
  metadata: EnvelopeMetadata;
}

export interface ParsedV6Envelope {
  header: V6EnvelopeHeader;
  headerBytes: Uint8Array; // Passed directly as AES-GCM AAD
  ciphertext: Uint8Array;
}

export function validateArgon2idParams(params: Argon2idParams, strictMin = true): void {
  if (
    !Number.isInteger(params.memorySizeKiB) ||
    params.memorySizeKiB > ARGON2ID_BOUNDS.MAX_MEMORY_KIB ||
    (strictMin && params.memorySizeKiB < ARGON2ID_BOUNDS.MIN_MEMORY_KIB)
  ) {
    throw new Error(
      `Invalid Argon2id memory parameter: ${params.memorySizeKiB} KiB (allowed: ${ARGON2ID_BOUNDS.MIN_MEMORY_KIB}-${ARGON2ID_BOUNDS.MAX_MEMORY_KIB} KiB)`
    );
  }
  if (
    !Number.isInteger(params.iterations) ||
    params.iterations < ARGON2ID_BOUNDS.MIN_ITERATIONS ||
    params.iterations > ARGON2ID_BOUNDS.MAX_ITERATIONS
  ) {
    throw new Error(
      `Invalid Argon2id iterations parameter: ${params.iterations} (allowed: ${ARGON2ID_BOUNDS.MIN_ITERATIONS}-${ARGON2ID_BOUNDS.MAX_ITERATIONS})`
    );
  }
  if (
    !Number.isInteger(params.parallelism) ||
    params.parallelism < ARGON2ID_BOUNDS.MIN_PARALLELISM ||
    params.parallelism > ARGON2ID_BOUNDS.MAX_PARALLELISM
  ) {
    throw new Error(
      `Invalid Argon2id parallelism parameter: ${params.parallelism} (allowed: ${ARGON2ID_BOUNDS.MIN_PARALLELISM}-${ARGON2ID_BOUNDS.MAX_PARALLELISM})`
    );
  }
  if (params.hashLength !== ARGON2ID_BOUNDS.REQUIRED_HASH_LENGTH) {
    throw new Error(`Invalid Argon2id hashLength: ${params.hashLength} (expected 32)`);
  }
}

export function encodeV6Header(header: V6EnvelopeHeader): Uint8Array {
  if (header.salt.length !== 16) throw new Error("Envelope salt must be 16 bytes");
  if (header.nonce.length !== 12) throw new Error("Envelope nonce must be 12 bytes");
  if (header.keyId.length !== 8) throw new Error("Envelope keyId must be 8 bytes");
  validateArgon2idParams(header.kdfParams);

  const metaJson = JSON.stringify(header.metadata);
  const metaBytes = utf8Encode(metaJson);
  if (metaBytes.length > MAX_ENVELOPE_META_LEN) {
    throw new Error("Envelope metadata exceeds maximum allowed size");
  }

  const fixed = new Uint8Array(V6_FIXED_HEADER_LEN);
  const view = new DataView(fixed.buffer);

  fixed.set(ENVELOPE_MAGIC, 0);
  fixed[4] = V6_VERSION_BYTE;
  fixed[5] = header.mode;
  fixed[6] = header.cipherAlg;
  fixed[7] = header.kdfAlg;

  view.setUint32(8, header.kdfParams.memorySizeKiB, true);
  view.setUint32(12, header.kdfParams.iterations, true);
  view.setUint32(16, header.kdfParams.parallelism, true);
  view.setUint32(20, header.vaultGeneration >>> 0, true);

  fixed.set(header.salt, 24);
  fixed.set(header.nonce, 40);
  fixed.set(header.keyId, 52);
  view.setUint32(60, metaBytes.length, true);

  return concatBytes(fixed, metaBytes);
}

export function decodeV6Envelope(blob: Uint8Array): ParsedV6Envelope {
  if (blob.length < V6_FIXED_HEADER_LEN + 16) {
    throw new Error("Malformed V6 envelope: payload too short");
  }

  for (let i = 0; i < 4; i++) {
    if (blob[i] !== ENVELOPE_MAGIC[i]) {
      throw new Error("Malformed envelope: invalid magic bytes");
    }
  }

  const version = blob[4];
  if (version !== V6_VERSION_BYTE) {
    const msg =
      version > V6_VERSION_BYTE
        ? `Unsupported future protocol version V${version}: this client supports Sovereign-V6 (and read-only V5 migration).`
        : version === 5
        ? "Legacy V5 vault detected. Explicit migration to Sovereign-V6 is required."
        : `Unsupported legacy protocol version V${version}.`;
    const err = new Error(msg);
    (err as any).code = version === 5 ? "MIGRATION_REQUIRED" : "UNSUPPORTED_VERSION";
    (err as any).version = version;
    throw err;
  }

  const mode = blob[5] as EnvelopeMode;
  if (![EnvelopeMode.VAULT, EnvelopeMode.BACKUP, EnvelopeMode.BINARY, EnvelopeMode.FIELD].includes(mode)) {
    throw new Error(`Unsupported envelope mode: 0x${mode.toString(16)}`);
  }

  const cipherAlg = blob[6] as CipherAlgId;
  if (cipherAlg !== CipherAlgId.AES_256_GCM) {
    throw new Error(`Unsupported cipher algorithm ID: 0x${cipherAlg.toString(16)}`);
  }

  const kdfAlg = blob[7] as KdfAlgId;
  if (kdfAlg !== KdfAlgId.ARGON2ID && kdfAlg !== KdfAlgId.WEBAUTHN_PRF) {
    throw new Error(`Unsupported KDF algorithm ID: 0x${kdfAlg.toString(16)}`);
  }

  const view = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  const kdfParams: Argon2idParams = {
    memorySizeKiB: view.getUint32(8, true),
    iterations: view.getUint32(12, true),
    parallelism: view.getUint32(16, true),
    hashLength: 32,
  };
  validateArgon2idParams(kdfParams);

  const vaultGeneration = view.getUint32(20, true);
  const salt = blob.slice(24, 40);
  const nonce = blob.slice(40, 52);
  const keyId = blob.slice(52, 60);
  const metaLen = view.getUint32(60, true);

  if (metaLen === 0 || metaLen > MAX_ENVELOPE_META_LEN || V6_FIXED_HEADER_LEN + metaLen + 16 > blob.length) {
    throw new Error("Invalid metadata: header metadata length is out of bounds");
  }

  const metaBytes = blob.slice(V6_FIXED_HEADER_LEN, V6_FIXED_HEADER_LEN + metaLen);
  let metadata: EnvelopeMetadata;
  try {
    metadata = JSON.parse(utf8Decode(metaBytes));
  } catch {
    throw new Error("Invalid metadata: corrupt JSON in envelope header");
  }

  if (
    !metadata ||
    typeof metadata.vaultId !== "string" ||
    metadata.vaultId.trim().length === 0 ||
    typeof metadata.keyId !== "string" ||
    !Array.isArray(metadata.keySlots) ||
    metadata.keySlots.length === 0
  ) {
    throw new Error("Invalid metadata: required envelope identity or keySlots fields are missing");
  }

  for (const slot of metadata.keySlots) {
    if (
      !slot ||
      typeof slot.slotId !== "string" ||
      typeof slot.type !== "string" ||
      typeof slot.saltHex !== "string" ||
      typeof slot.nonceHex !== "string" ||
      typeof slot.wrappedVmkB64 !== "string"
    ) {
      throw new Error("Invalid metadata: malformed KeySlot entry in envelope header");
    }
    if (slot.kdfParams) {
      validateArgon2idParams(slot.kdfParams);
    }
  }

  const totalHeaderLen = V6_FIXED_HEADER_LEN + metaLen;
  const headerBytes = blob.slice(0, totalHeaderLen);
  const ciphertext = blob.slice(totalHeaderLen);

  return {
    header: {
      version,
      mode,
      cipherAlg,
      kdfAlg,
      kdfParams,
      vaultGeneration,
      salt,
      nonce,
      keyId,
      metadata,
    },
    headerBytes,
    ciphertext,
  };
}
