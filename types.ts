export interface VaultConfig {
  id: string;
  name: string; // Service Name
  username: string; // Public Identifier
  version: number; // Incorporated directly into V6 credential derivation
  length: number;
  useSymbols: boolean;
  category: 'login' | 'card' | 'note';
  updatedAt: number;
  customPassword?: string; // Optional: User-defined password (overrides generator)
  url?: string;
  notes?: string;

  // SORTING & METRICS
  createdAt?: number;
  usageCount?: number;
  sortOrder?: number;
}

export interface Note {
  id: string;
  title: string;
  content: string;
  updatedAt: number;
}

export interface Contact {
  id: string;
  name: string;
  email: string;
  phone: string;
  address: string;
  notes: string;
  updatedAt: number;
}

export interface Resonance {
  id: string; // UUID linking to the physical file header
  label: string; // Human readable label
  size: number;
  mime: string;
  key: string; // Hex-encoded 256-bit AES key (stored encrypted inside V6 vault payload via LockerKeyMaterial)
  hash: string; // SHA-256 integrity check of original file
  timestamp: number;
  embedded?: boolean;
}

export type LockerEntry = Resonance;

export enum VaultFlags {
  NONE = 0,
  DEVELOPER = 1 << 0,
  BETA_FEATURES = 1 << 1,
}

export interface VaultState {
  entropy: string; // 32 bytes hex - Deterministic seed for credential derivation
  configs: VaultConfig[];
  notes: Note[];
  contacts: Contact[];
  locker: Resonance[];

  // Monotonic write counter
  version: number;
  /**
   * Legacy field kept only for V5 backwards compatibility; V6 rollback protection
   * stores the trusted monotonic anchor OUTSIDE the encrypted vault.
   */
  highWaterMarkVersion: number;
  lastModified: number;
  flags?: number;
  legacyOrigin?: number;
}

export interface VaultSessionMeta {
  vaultId: string;
  keyIdHex: string;
  protocolVersion: number;
  kdfParams: {
    memorySizeKiB: number;
    iterations: number;
    parallelism: number;
    hashLength: number;
  };
  webauthnSlots: Array<{
    slotId: string;
    credentialIdB64: string;
    label: string;
    createdAt: number;
  }>;
}

export enum SecurityLevel {
  CRITICAL = 'CRITICAL',
  HIGH = 'HIGH',
  MEDIUM = 'MEDIUM',
  LOW = 'LOW',
}

export interface AuditResult {
  score: number;
  level: SecurityLevel;
  suggestions: string[];
  analysis: string;
}

export interface PhishingResult {
  riskLevel: 'SAFE' | 'SUSPICIOUS' | 'DANGEROUS';
  confidence: number;
  indicators: string[];
  analysis: string;
}

export enum AppTab {
  VAULT = 'VAULT',
  NOTES = 'NOTES',
  CONTACTS = 'CONTACTS',
  LOCKER = 'LOCKER',
  GENERATOR = 'GENERATOR',
  SANDBOX = 'SANDBOX',
  DEVELOPER = 'DEVELOPER',
  IDENTITY = 'IDENTITY'
}

export interface LLMStatus {
  status: 'idle' | 'loading' | 'ready' | 'error';
  progress: number;
  message: string;
}

export type PublicPage = 'landing' | 'auth' | 'news' | 'documents' | 'game' | 'docs';
