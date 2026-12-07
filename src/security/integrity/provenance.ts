/**
 * BASTION ENCLAVE V6 :: CRYPTOGRAPHIC BUILD PROVENANCE
 *
 * Security Fix (P1):
 * - Removes the insecure `Source Distribution -> OFFICIAL` bypass from V5.
 * - Unsigned or placeholder builds MUST return `UNVERIFIED` (`verified: false`).
 * - Verifies ECDSA P-256 (SHA-256) signatures over canonical build metadata
 *   against a pinned release public key JWK.
 * - Includes forward-compatibility fields for NIST FIPS 204 ML-DSA release signatures.
 */

import { APP_VERSION, PqAlgId, PROTOCOL_NAME } from "../protocol/constants";
import { hex2buf, toArrayBuffer, utf8Encode } from "../crypto/bytes";

export interface BuildMetadata {
  product: string;
  version: string;
  protocol: string;
  epoch: number;
  channel: string;
  pqSignatureAlg: PqAlgId;
}

export type ProvenanceStatus = "OFFICIAL" | "UNVERIFIED" | "INVALID";

export interface ProvenanceReport {
  status: ProvenanceStatus;
  verified: boolean;
  issuer: string;
  timestamp: number;
  pqAlgorithm: PqAlgId;
  details: string;
}

/**
 * Pinned release public key (ECDSA P-256). Unset/placeholder in unsigned source trees;
 * signed release pipelines inject a valid P-256 JWK and signature over BUILD_METADATA.
 */
export const RELEASE_PUBLIC_KEY_JWK: JsonWebKey | null = null;

export const BUILD_METADATA: BuildMetadata = {
  product: "Bastion Enclave",
  version: APP_VERSION,
  protocol: PROTOCOL_NAME,
  epoch: 1780000000,
  channel: "Source Distribution",
  pqSignatureAlg: PqAlgId.NONE,
};

export const BUILD_SIGNATURE_HEX = "";

export function canonicalizeBuildMetadata(meta: BuildMetadata): Uint8Array {
  const ordered = {
    product: meta.product,
    version: meta.version,
    protocol: meta.protocol,
    epoch: meta.epoch,
    channel: meta.channel,
    pqSignatureAlg: meta.pqSignatureAlg,
  };
  return utf8Encode(JSON.stringify(ordered));
}

export class ProvenanceService {
  /**
   * Verifies any BuildMetadata manifest against a pinned ECDSA P-256 public key and hex signature.
   * Never trusts unverified channel labels.
   */
  static async verifyManifest(
    metadata: BuildMetadata,
    signatureHex: string,
    publicKeyJwk: JsonWebKey | null
  ): Promise<ProvenanceReport> {
    if (!publicKeyJwk || !signatureHex || /^0+$/.test(signatureHex.trim())) {
      return {
        status: "UNVERIFIED",
        verified: false,
        issuer: "Unsigned Source / Local Build",
        timestamp: metadata.epoch,
        pqAlgorithm: metadata.pqSignatureAlg,
        details:
          "No cryptographic release signature is present. Build integrity cannot be attributed to an official release key.",
      };
    }

    let signatureBytes: Uint8Array;
    try {
      signatureBytes = hex2buf(signatureHex);
      if (signatureBytes.length === 0) {
        throw new Error("Empty signature");
      }
    } catch {
      return {
        status: "INVALID",
        verified: false,
        issuer: "Malformed Signature",
        timestamp: metadata.epoch,
        pqAlgorithm: metadata.pqSignatureAlg,
        details: "Release signature bytes are malformed.",
      };
    }

    let cryptoKey: CryptoKey;
    try {
      cryptoKey = await globalThis.crypto.subtle.importKey(
        "jwk",
        publicKeyJwk,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"]
      );
    } catch {
      return {
        status: "INVALID",
        verified: false,
        issuer: "Invalid Release Public Key",
        timestamp: metadata.epoch,
        pqAlgorithm: metadata.pqSignatureAlg,
        details: "Pinned public key JWK is invalid or unsupported.",
      };
    }

    try {
      const payload = canonicalizeBuildMetadata(metadata);
      const isValid = await globalThis.crypto.subtle.verify(
        { name: "ECDSA", hash: { name: "SHA-256" } },
        cryptoKey,
        toArrayBuffer(signatureBytes),
        toArrayBuffer(payload)
      );

      if (isValid) {
        return {
          status: "OFFICIAL",
          verified: true,
          issuer: "Bastion Enclave Release Authority",
          timestamp: metadata.epoch,
          pqAlgorithm: metadata.pqSignatureAlg,
          details: "ECDSA P-256 signature verified against canonical release manifest.",
        };
      }

      return {
        status: "INVALID",
        verified: false,
        issuer: "Unverified / Tampered Build",
        timestamp: metadata.epoch,
        pqAlgorithm: metadata.pqSignatureAlg,
        details: "Cryptographic signature does not match the build metadata manifest.",
      };
    } catch {
      return {
        status: "INVALID",
        verified: false,
        issuer: "Verification Error",
        timestamp: metadata.epoch,
        pqAlgorithm: metadata.pqSignatureAlg,
        details: "Cryptographic verification failed.",
      };
    }
  }

  static async verify(): Promise<ProvenanceReport> {
    return this.verifyManifest(BUILD_METADATA, BUILD_SIGNATURE_HEX, RELEASE_PUBLIC_KEY_JWK);
  }
}
