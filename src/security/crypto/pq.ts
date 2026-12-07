/**
 * BASTION ENCLAVE V6 :: POST-QUANTUM ALGORITHM AGILITY REGISTRY
 *
 * Forward-compatibility registry for NIST post-quantum standards:
 * - FIPS 203: ML-KEM (Key Encapsulation Mechanism, e.g. ML-KEM-768)
 * - FIPS 204: ML-DSA (Digital Signature Algorithm, e.g. ML-DSA-65)
 * - FIPS 205: SLH-DSA (Stateless Hash-Based Digital Signatures)
 *
 * IMPORTANT: Bastion intentionally does NOT ship homemade post-quantum math.
 * Offline local symmetric encryption (AES-256-GCM + 256-bit Argon2id/HKDF keys)
 * already provides ~128-bit post-quantum security margin under Grover's algorithm.
 * These interfaces prepare envelope headers and release provenance manifests for
 * vetted PQ libraries once standardized in WebCrypto / audited WASM crates.
 */

import { PqAlgId } from "../protocol/constants";

export interface PqAlgorithmDescriptor {
  id: PqAlgId;
  standard: string;
  name: string;
  purpose: "KEM" | "SIGNATURE" | "NONE";
  securityCategory: number;
  runtimeAvailable: boolean;
  notes: string;
}

export const PQ_ALGORITHM_REGISTRY: Record<PqAlgId, PqAlgorithmDescriptor> = {
  [PqAlgId.NONE]: {
    id: PqAlgId.NONE,
    standard: "N/A",
    name: "Classical Only (ECDSA P-256 / AES-256-GCM)",
    purpose: "NONE",
    securityCategory: 0,
    runtimeAvailable: true,
    notes: "256-bit symmetric keys retain ~128-bit security against Grover quantum search.",
  },
  [PqAlgId.ML_KEM_768]: {
    id: PqAlgId.ML_KEM_768,
    standard: "NIST FIPS 203",
    name: "ML-KEM-768",
    purpose: "KEM",
    securityCategory: 3,
    runtimeAvailable: false,
    notes: "Reserved for future device-to-device hybrid key establishment (X25519 + ML-KEM-768).",
  },
  [PqAlgId.ML_DSA_65]: {
    id: PqAlgId.ML_DSA_65,
    standard: "NIST FIPS 204",
    name: "ML-DSA-65",
    purpose: "SIGNATURE",
    securityCategory: 3,
    runtimeAvailable: false,
    notes: "Reserved for hybrid release provenance verification alongside ECDSA P-256.",
  },
  [PqAlgId.SLH_DSA_SHA2_128F]: {
    id: PqAlgId.SLH_DSA_SHA2_128F,
    standard: "NIST FIPS 205",
    name: "SLH-DSA-SHA2-128f",
    purpose: "SIGNATURE",
    securityCategory: 1,
    runtimeAvailable: false,
    notes: "Stateless hash-based signature fallback for long-lived release signing.",
  },
};

export interface HybridEnvelopePqHeader {
  kemAlg: PqAlgId;
  sigAlg: PqAlgId;
  kemCiphertextB64?: string;
}

export function getPqDescriptor(id: PqAlgId): PqAlgorithmDescriptor {
  return PQ_ALGORITHM_REGISTRY[id] ?? PQ_ALGORITHM_REGISTRY[PqAlgId.NONE];
}
