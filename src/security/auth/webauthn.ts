/**
 * BASTION ENCLAVE V6 :: WEBAUTHN PRF HARDWARE-ASSISTED UNLOCKING
 *
 * Requirements implemented:
 * 1. Explicitly detect WebAuthn and PRF extension support before registration.
 * 2. Support multiple registered authenticators (each stored as a KeySlot in the vault envelope).
 * 3. Always retain a password-based KeySlot / recovery route (PRF unwraps VMK, never sole route).
 * 4. Never assume any passkey supports PRF — verify PRF evaluation returns 32+ bytes.
 * 5. Never store the PRF secret in localStorage or anywhere persistent; wipe after unwrapping VMK.
 */

import { base642buf, buf2base64, randomBytes, toArrayBuffer, utf8Encode, wipeBytes } from "../crypto/bytes";
import { sha256Bytes } from "../crypto/hkdf";

export interface PrfCapabilityReport {
  webauthnAvailable: boolean;
  prfSupported: boolean;
  reason: string;
}

export interface PrfEnrollmentResult {
  credentialIdB64: string;
  prfSecret: Uint8Array; // Ephemeral! Wipe immediately after wrapping VMK.
  label: string;
}

export interface PrfAssertionResult {
  credentialIdB64: string;
  prfSecret: Uint8Array; // Ephemeral! Wipe immediately after unwrapping VMK.
}

async function derivePrfEvalSalt(vaultId: string): Promise<Uint8Array> {
  return sha256Bytes(utf8Encode(`BASTION_WEBAUTHN_PRF_V6::${vaultId}`));
}

export async function detectWebAuthnPrfSupport(): Promise<PrfCapabilityReport> {
  if (
    typeof window === "undefined" ||
    typeof globalThis.PublicKeyCredential === "undefined" ||
    !navigator.credentials?.create ||
    !navigator.credentials?.get
  ) {
    return {
      webauthnAvailable: false,
      prfSupported: false,
      reason: "WebAuthn API is unavailable in this browser context.",
    };
  }

  if (!window.isSecureContext) {
    return {
      webauthnAvailable: true,
      prfSupported: false,
      reason: "WebAuthn requires a secure HTTPS or localhost origin.",
    };
  }

  const pkc = globalThis.PublicKeyCredential as any;
  if (typeof pkc.getClientCapabilities === "function") {
    try {
      const caps = await pkc.getClientCapabilities();
      if (caps && typeof caps["extension:prf"] === "boolean") {
        return {
          webauthnAvailable: true,
          prfSupported: caps["extension:prf"],
          reason: caps["extension:prf"]
            ? "WebAuthn PRF extension reported as supported by browser."
            : "Browser reports WebAuthn PRF extension is unsupported.",
        };
      }
    } catch {
      // Continue to authenticator availability check
    }
  }

  return {
    webauthnAvailable: true,
    prfSupported: true,
    reason:
      "WebAuthn available; authenticator PRF capability will be verified cryptographically during enrollment.",
  };
}

/**
 * Registers a WebAuthn authenticator and verifies it produces a real 32-byte PRF output.
 * Throws cleanly if the authenticator/browser does not support PRF.
 */
export async function registerPrfAuthenticator(
  vaultId: string,
  label = "Hardware Authenticator",
  existingCredentialIdsB64: string[] = []
): Promise<PrfEnrollmentResult> {
  const cap = await detectWebAuthnPrfSupport();
  if (!cap.webauthnAvailable || !cap.prfSupported) {
    throw new Error(cap.reason);
  }

  const challenge = randomBytes(32);
  const userHandle = randomBytes(16);
  const prfSalt = await derivePrfEvalSalt(vaultId);

  const createOptions: any = {
    publicKey: {
      challenge: toArrayBuffer(challenge),
      rp: {
        name: "Bastion Enclave",
        id: window.location.hostname,
      },
      user: {
        id: toArrayBuffer(userHandle),
        name: `vault-${vaultId.slice(0, 8)}`,
        displayName: `Bastion Vault (${vaultId.slice(0, 8)})`,
      },
      pubKeyCredParams: [
        { type: "public-key", alg: -7 }, // ES256
        { type: "public-key", alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        userVerification: "required",
        residentKey: "preferred",
      },
      excludeCredentials: existingCredentialIdsB64.map((idB64) => ({
        type: "public-key",
        id: toArrayBuffer(base642buf(idB64)),
      })),
      extensions: {
        prf: {
          eval: {
            first: toArrayBuffer(prfSalt),
          },
        },
      },
      timeout: 60_000,
    },
  };

  const credential = (await navigator.credentials.create(createOptions)) as PublicKeyCredential | null;
  if (!credential) {
    throw new Error("Authenticator registration was cancelled or returned null");
  }

  const credentialIdB64 = buf2base64(new Uint8Array(credential.rawId));
  const extResults = (credential.getClientExtensionResults?.() ?? {}) as any;

  if (!extResults.prf?.enabled && !extResults.prf?.results?.first) {
    throw new Error(
      "Selected authenticator or browser did not enable the WebAuthn PRF extension. Password authentication remains active."
    );
  }

  if (extResults.prf?.results?.first) {
    const secret = new Uint8Array(extResults.prf.results.first);
    if (secret.length < 32) {
      wipeBytes(secret);
      throw new Error("Authenticator returned an undersized PRF secret");
    }
    return { credentialIdB64, prfSecret: secret, label };
  }

  // Some authenticators advertise prf.enabled during create() and evaluate PRF on get()
  const assertion = await authenticateWithPrf([credentialIdB64], vaultId);
  return {
    credentialIdB64: assertion.credentialIdB64,
    prfSecret: assertion.prfSecret,
    label,
  };
}

/**
 * Authenticates with one of the registered WebAuthn PRF credentials to obtain the ephemeral PRF secret.
 * Never persists the PRF secret.
 */
export async function authenticateWithPrf(
  credentialIdsB64: string[],
  vaultId: string
): Promise<PrfAssertionResult> {
  if (!credentialIdsB64.length) {
    throw new Error("No WebAuthn PRF credentials registered for this vault");
  }
  const cap = await detectWebAuthnPrfSupport();
  if (!cap.webauthnAvailable || !cap.prfSupported) {
    throw new Error(cap.reason);
  }

  const challenge = randomBytes(32);
  const prfSalt = await derivePrfEvalSalt(vaultId);

  const getOptions: any = {
    publicKey: {
      challenge: toArrayBuffer(challenge),
      rpId: window.location.hostname,
      allowCredentials: credentialIdsB64.map((idB64) => ({
        type: "public-key",
        id: toArrayBuffer(base642buf(idB64)),
      })),
      userVerification: "required",
      extensions: {
        prf: {
          eval: {
            first: toArrayBuffer(prfSalt),
          },
        },
      },
      timeout: 60_000,
    },
  };

  const assertion = (await navigator.credentials.get(getOptions)) as PublicKeyCredential | null;
  if (!assertion) {
    throw new Error("WebAuthn authentication cancelled or returned null");
  }

  const extResults = (assertion.getClientExtensionResults?.() ?? {}) as any;
  const firstBuf = extResults.prf?.results?.first;
  if (!firstBuf) {
    throw new Error("Authenticator did not return a WebAuthn PRF evaluation secret");
  }

  const prfSecret = new Uint8Array(firstBuf);
  if (prfSecret.length < 32) {
    wipeBytes(prfSecret);
    throw new Error("Authenticator returned an undersized PRF output");
  }

  return {
    credentialIdB64: buf2base64(new Uint8Array(assertion.rawId)),
    prfSecret,
  };
}
