# Bastion Enclave :: Mathematical & Cryptographic Specification (Sovereign-V6)

This document specifies the exact cryptographic primitives, key hierarchy, authenticated envelope, deterministic credential derivation, and threshold secret sharing used in **Sovereign-V6**.

---

## 1. Key Derivation (Argon2id)

Bastion V6 uses Argon2id (RFC 9106) via WebAssembly (`hash-wasm`) with a unique 16-byte CSPRNG salt per password-derived key slot.

$$
K_{\text{pw}} = \text{Argon2id}(P, S_{16}, t, m, p, \text{dkLen}=32)
$$

* **Default Profile (RFC 9106 memory-constrained browser baseline):** $m = 65536\text{ KiB}$ ($64\text{ MiB}$), $t = 3$, $p = 1$, $\text{dkLen} = 32$.
* **Import Bounds (DoS & Downgrade Resistance):**
  * $16384 \le m \le 262144\text{ KiB}$
  * $1 \le t \le 20$
  * $1 \le p \le 16$
  * $\text{dkLen} = 32$
* **No Silent Fallback:** V6 never silently degrades to PBKDF2. Legacy V5 (`BSTN\x05`) vaults are opened exclusively through an explicit read-only migration path.

---

## 2. 256-Bit Vault Master Key (VMK) & HKDF-SHA-256 Hierarchy

Rather than encrypting vault payloads directly with password-derived keys, V6 separates authentication from bulk encryption:

1. Generate a random 256-bit **Vault Master Key** ($\text{VMK} \xleftarrow{\$} \{0,1\}^{256}$).
2. Expand password or WebAuthn PRF secret into a Key Encryption Key ($\text{KEK}$) via HKDF-SHA-256:
   $$\text{KEK}_{\text{pw}} = \text{HKDF-SHA256}(K_{\text{pw}}, S_{\text{slot}}, \text{"BASTION\_V6\_ARGON2\_KEK"}, 32)$$
   $$\text{KEK}_{\text{prf}} = \text{HKDF-SHA256}(\text{PRF}_{\text{secret}}, S_{\text{slot}}, \text{"BASTION\_V6\_WEBAUTHN\_PRF\_KEK"}, 32)$$
3. Wrap $\text{VMK}$ under each independent `KeySlot` using AES-256-GCM (AAD bound to `slotId|vaultId`).
4. Derive independent domain keys from $\text{VMK}$ via HKDF-SHA-256:
   * `vaultDataKey` — `BASTION_V6_VAULT_DATA_KEY`
   * `backupWrapKey` — `BASTION_V6_BACKUP_WRAP_KEY`
   * `recoveryKeyMaterial` — `BASTION_V6_RECOVERY_KEY_MAT`
   * `deviceKeyMaterial` — `BASTION_V6_DEVICE_KEY_MAT`
   * `credentialPrfKey` — `BASTION_V6_CREDENTIAL_PRF`
   * `lockerKeyMaterial` — `BASTION_V6_LOCKER_KEY_MAT`
   * `anchorMacKey` — `BASTION_V6_ANCHOR_MAC_KEY`

---

## 3. Authenticated Binary Envelope (`BSTN\x06`)

All V6 vaults, portable backups, binaries, and protected fields use a canonical binary header authenticated as AES-256-GCM Additional Authenticated Data (AAD):

| Byte Offset | Size | Field |
| :--- | :--- | :--- |
| `0..4` | 4 | Magic `"BSTN"` (`0x42 0x53 0x54 0x4E`) |
| `4` | 1 | Protocol Version `0x06` |
| `5` | 1 | `EnvelopeMode` (`0x01` Vault, `0x02` Backup, `0x03` Binary, `0x04` Field) |
| `6` | 1 | `CipherAlgId` (`0x01` AES-256-GCM) |
| `7` | 1 | `KdfAlgId` (`0x01` Argon2id, `0x02` WebAuthn PRF) |
| `8..20` | 12 | `memorySizeKiB`, `iterations`, `parallelism` (uint32 LE) |
| `20..24` | 4 | `vaultGeneration` (uint32 LE) |
| `24..40` | 16 | `salt` |
| `40..52` | 12 | `nonce` (CSPRNG) |
| `52..60` | 8 | `keyId` |
| `60..64` | 4 | `metaLen` (uint32 LE, capped at 64 KiB) |
| `64..64+metaLen` | variable | UTF-8 JSON `EnvelopeMetadata` (`vaultId`, `keyId`, `pqReady`, `keySlots`) |

$$C \parallel T = \text{AES-256-GCM}_{K, N}(\text{AAD} = \text{HeaderBytes}, P = \text{FramedPlaintext})$$

Any bit flip in the header (including KDF parameters, version, mode, generation, or key slots) fails GCM tag verification before plaintext is released.

---

## 4. Portable Backup Mode (`EnvelopeMode.BACKUP`)

Portable backups encrypt the serialized vault directly with an Argon2id-derived key using a fresh 16-byte salt and `EnvelopeMode.BACKUP`. Backups never incorporate device-bound secrets (`localStorage` or IndexedDB), guaranteeing cross-device recovery.

---

## 5. Deterministic Credential Derivation (Chaos Engine V6)

Credential derivation binds the normalized context, byte lengths (eliminating delimiter collisions), and explicit credential version into HKDF-SHA-256:

$$\text{info}_c = \text{"BASTION\_CREDENTIAL\_V6::s("} \parallel |S| \parallel \text{"):"} \parallel S \parallel \text{"|u("} \parallel |U| \parallel \text{"):"} \parallel U \parallel \text{"|v:"} \parallel V \parallel \text{"|len:"} \parallel L \parallel \text{"|sym:"} \parallel b_{\text{sym}} \parallel \text{"|ctr:"} \parallel c$$

$$\text{Flux}_c = \text{HKDF-SHA256}(\text{IKM} = E_{\text{seed}}, \text{salt} = \text{"BASTION\_CREDENTIAL\_SALT\_V6"}, \text{info} = \text{info}_c)$$

### Unbiased Rejection Sampling

For an alphabet of size $N$, let $L_{\text{limit}} = \lfloor 256 / N \rfloor \cdot N$. Any byte $b \ge L_{\text{limit}}$ is discarded; accepted bytes select character `alphabet[b mod N]`, guaranteeing exact uniform probability $1/N$.

---

## 6. Threshold Secret Sharing over $\mathbb{F}_p$

Recovery factors are split over the 256-bit prime field:

$$p = 2^{256} - 2^{32} - 977$$

$$f(x) = S + \sum_{i=1}^{k-1} a_i x^i \pmod p, \quad a_i \xleftarrow{\$} [0, p-1]$$

Reconstruction uses Lagrange interpolation at $x=0$ modulo $p$, enforced with duplicate-$x$ rejection, threshold/$setId$/payload-hash binding, and AES-256-GCM capsule authentication with AAD.
