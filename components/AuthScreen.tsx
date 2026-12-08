import React, { useState, useEffect } from 'react';
import { Button } from './Button';
import { Input } from './Input';
import { TopNav } from './TopNav';
import {
  RefreshCw,
  Copy,
  Check,
  Eye,
  EyeOff,
  ShieldAlert,
  Trash2,
  LogIn,
  UserPlus,
  HelpCircle,
  HardDrive,
  FileText,
  Scan,
  Fingerprint,
  Info,
  Terminal,
  ShieldCheck,
  KeyRound,
} from 'lucide-react';
import { ChaosEngine } from '../services/cryptoService';
import { VaultState, PublicPage, VaultFlags } from '../types';
import { SecurityService } from '../services/securityService';
import { ProvisionalFlagAvatar } from './ProvisionalFlagAvatar';
import {
  authenticateWithPrf,
  DEFAULT_ARGON2ID_PARAMS,
  EnvelopeInspection,
  EnvelopeMode,
  generateUnbiasedRandomString,
  importBackupV6,
  inspectEnvelope,
  migrateV5ToV6,
  RollbackProtectionService,
  SecurityEnforcementService,
  SecurityState,
  utf8Encode,
  V6EnvelopeHeader,
  VaultKeyHierarchy,
  VaultStorageV6,
  wipeBytes,
} from '../src/security';

export interface VaultOpenPayload {
  state: VaultState;
  encryptedBlob: string;
  passwordBytes: Uint8Array | null;
  hierarchy: VaultKeyHierarchy;
  header: V6EnvelopeHeader;
  isNew: boolean;
  detectedVersion: number;
  migratedFromVersion?: number;
}

interface AuthScreenProps {
  onOpen: (payload: VaultOpenPayload) => void;
  onNavigate: (page: PublicPage) => void;
}

export const AuthScreen: React.FC<AuthScreenProps> = ({ onOpen, onNavigate }) => {
  const [tab, setTab] = useState<'open' | 'create'>('open');
  const [password, setPassword] = useState('');
  const [blob, setBlob] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const [showPassword, setShowPassword] = useState(false);
  const [copiedPassword, setCopiedPassword] = useState(false);
  const [isDragging, setIsDragging] = useState(false);
  const [showHelp, setShowHelp] = useState(false);
  const [showClearConfirm, setShowClearConfirm] = useState(false);

  const [localVaultFound, setLocalVaultFound] = useState(false);
  const [restoreOverride, setRestoreOverride] = useState(false);
  const [securityState, setSecurityState] = useState<SecurityState>('normal');
  const [securityReason, setSecurityReason] = useState<string>('');
  const [envelopeInfo, setEnvelopeInfo] = useState<EnvelopeInspection>({
    format: 'UNKNOWN',
    requiresMigration: false,
  });

  const isSeed = /^[0-9a-fA-F]{64}$/i.test(blob.trim());
  const isBackup =
    blob.trim().includes('BASTION SECURE VAULT') || envelopeInfo.format === 'V6_BACKUP';
  const isDevModeTrigger = password.startsWith('dev://');
  const prfCredentialIds =
    envelopeInfo.keySlots
      ?.filter((s) => s.type === 'webauthn-prf' && s.credentialIdB64)
      .map((s) => s.credentialIdB64!) ?? [];

  const refreshIntegrityState = () => {
    const decision = SecurityEnforcementService.authorizeSensitiveOperation('vault_unlock');
    setSecurityState(decision.state);
    setSecurityReason(decision.reason || '');
  };

  useEffect(() => {
    const storedBlob = localStorage.getItem('BASTION_VAULT');
    if (storedBlob) {
      setBlob(storedBlob);
      setLocalVaultFound(true);
    }
    setTab('open');
    refreshIntegrityState();
    const unsub = SecurityEnforcementService.subscribe(refreshIntegrityState);
    const observer = SecurityService.startWatchdog((issue) => {
      const isExt =
        issue.includes('chrome-extension://') || issue.includes('moz-extension://');
      SecurityEnforcementService.reportWatchdogAlert(issue, isExt ? 'warning' : 'critical');
    });
    return () => {
      unsub();
      observer?.disconnect();
    };
  }, []);

  useEffect(() => {
    if (!blob.trim() || /^[0-9a-fA-F]{64}$/i.test(blob.trim())) {
      setEnvelopeInfo({ format: 'UNKNOWN', requiresMigration: false });
      return;
    }
    setEnvelopeInfo(inspectEnvelope(blob));
  }, [blob]);

  const confirmClearLocalVault = async () => {
    if (envelopeInfo.vaultId) {
      await RollbackProtectionService.clearAnchor(envelopeInfo.vaultId);
    }
    localStorage.removeItem('BASTION_VAULT');
    localStorage.removeItem('BASTION_MAX_VERSION');
    setBlob('');
    setLocalVaultFound(false);
    setTab('open');
    setPassword('');
    setShowClearConfirm(false);
  };

  const generateStrongPassword = () => {
    const chars =
      'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=[]{}|;:,.<>?';
    return generateUnbiasedRandomString(32, chars);
  };

  useEffect(() => {
    if (tab === 'create') {
      if (!password) {
        setPassword(generateStrongPassword());
        setShowPassword(true);
      }
    } else {
      setPassword('');
      setShowPassword(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  const handleRegeneratePassword = () => {
    setPassword(generateStrongPassword());
    setCopiedPassword(false);
  };

  const handleCopyPassword = () => {
    navigator.clipboard.writeText(password);
    setCopiedPassword(true);
    setTimeout(() => setCopiedPassword(false), 2000);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (password.length < 8) {
      setError('Password must be at least 8 characters');
      return;
    }
    setLoading(true);
    setError('');

    try {
      let finalPassword = password;
      let flags = VaultFlags.NONE;

      if (password.startsWith('dev://')) {
        finalPassword = password.replace('dev://', '');
        if (finalPassword.length < 8) {
          setError('Developer password too short after stripping prefix.');
          setLoading(false);
          return;
        }
        flags |= VaultFlags.DEVELOPER;
      }

      const entropy = ChaosEngine.generateEntropy();
      const initialState: VaultState = {
        entropy,
        configs: [],
        notes: [],
        contacts: [],
        locker: [],
        version: 1,
        highWaterMarkVersion: 1,
        lastModified: Date.now(),
        flags,
      };

      const pwdBytes = utf8Encode(finalPassword);
      const created = await VaultStorageV6.createNewVault(
        initialState,
        pwdBytes,
        DEFAULT_ARGON2ID_PARAMS
      );

      onOpen({
        state: initialState,
        encryptedBlob: created.blob,
        passwordBytes: pwdBytes,
        hierarchy: created.hierarchy,
        header: created.header,
        isNew: true,
        detectedVersion: 6,
      });
    } catch (err) {
      console.error('Vault creation error:', err);
      setError('Failed to create Sovereign-V6 vault.');
    } finally {
      setLoading(false);
    }
  };

  const handleOpenWithPrf = async () => {
    if (!envelopeInfo.vaultId || prfCredentialIds.length === 0) return;
    setLoading(true);
    setError('');
    try {
      const assertion = await authenticateWithPrf(prfCredentialIds, envelopeInfo.vaultId);
      try {
        const unlocked = await VaultStorageV6.unpackWithPrf(
          blob.trim(),
          assertion.credentialIdB64,
          assertion.prfSecret
        );
        onOpen({
          state: unlocked.state,
          encryptedBlob: blob.trim(),
          passwordBytes: null,
          hierarchy: unlocked.hierarchy,
          header: unlocked.header,
          isNew: false,
          detectedVersion: 6,
        });
      } finally {
        wipeBytes(assertion.prfSecret);
      }
    } catch (err: any) {
      setError(err?.message || 'Hardware key authentication failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleOpen = async (e: React.FormEvent) => {
    e.preventDefault();
    const inputData = blob.trim();

    if (!inputData) {
      setError('Please provide a Backup File or Master Seed.');
      return;
    }
    if (!password) {
      setError('Please enter your Master Password.');
      return;
    }

    setLoading(true);
    setError('');

    try {
      const isHexSeed = /^[0-9a-fA-F]{64}$/.test(inputData);
      let finalPassword = password;
      let isDevMode = false;

      if (password.startsWith('dev://')) {
        finalPassword = password.replace('dev://', '');
        isDevMode = true;
        if (finalPassword.length < 8) {
          setError('Developer password too short after stripping prefix.');
          setLoading(false);
          return;
        }
      }

      const pwdBytes = utf8Encode(finalPassword);

      if (isHexSeed) {
        const recoveredState: VaultState = {
          entropy: inputData.toLowerCase(),
          configs: [],
          notes: [],
          contacts: [],
          locker: [],
          version: 1,
          highWaterMarkVersion: 1,
          lastModified: Date.now(),
          flags: isDevMode ? VaultFlags.DEVELOPER : VaultFlags.NONE,
        };
        const created = await VaultStorageV6.createNewVault(recoveredState, pwdBytes);
        onOpen({
          state: recoveredState,
          encryptedBlob: created.blob,
          passwordBytes: pwdBytes,
          hierarchy: created.hierarchy,
          header: created.header,
          isNew: true,
          detectedVersion: 6,
        });
        return;
      }

      const inspection = inspectEnvelope(inputData);

      if (inspection.format === 'V5_LEGACY') {
        const migrated = await migrateV5ToV6(inputData, pwdBytes);
        onOpen({
          state: migrated.migratedState,
          encryptedBlob: migrated.v6Blob,
          passwordBytes: pwdBytes,
          hierarchy: migrated.hierarchy,
          header: migrated.header,
          isNew: false,
          detectedVersion: 6,
          migratedFromVersion: 5,
        });
        return;
      }

      if (inspection.format === 'V6_BACKUP') {
        const imported = await importBackupV6(inputData, pwdBytes);
        // Re-wrap imported backup into a local V6 VAULT envelope on this device
        const pwdSlot = await imported.hierarchy.wrapVmkWithPassword(
          pwdBytes,
          DEFAULT_ARGON2ID_PARAMS,
          'password-argon2id',
          'Primary Password'
        );
        const packed = await VaultStorageV6.packWithHierarchy(
          imported.state,
          imported.hierarchy,
          [pwdSlot],
          { mode: EnvelopeMode.VAULT }
        );
        onOpen({
          state: imported.state,
          encryptedBlob: packed.blob,
          passwordBytes: pwdBytes,
          hierarchy: imported.hierarchy,
          header: packed.header,
          isNew: false,
          detectedVersion: 6,
        });
        return;
      }

      if (inspection.version && inspection.version > 6) {
        throw new Error(
          `Unsupported future protocol version V${inspection.version}: this client supports Sovereign-V6 (and read-only V5 migration).`
        );
      }
      if (inspection.version && inspection.version < 5) {
        throw new Error(
          `Unsupported legacy protocol version V${inspection.version}.`
        );
      }

      const unlocked = await VaultStorageV6.unpackWithPassword(
        inputData,
        pwdBytes,
        EnvelopeMode.VAULT
      );
      onOpen({
        state: unlocked.state,
        encryptedBlob: inputData,
        passwordBytes: pwdBytes,
        hierarchy: unlocked.hierarchy,
        header: unlocked.header,
        isNew: false,
        detectedVersion: 6,
      });
    } catch (err: any) {
      console.error('Vault opening error:', err);
      await new Promise((r) => setTimeout(r, 400));
      setError(err?.message || 'Incorrect password or corrupted/tampered envelope.');
    } finally {
      setLoading(false);
    }
  };

  const handleFileDrop = async (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files[0];
    if (file) {
      try {
        const text = await file.text();
        if (text.includes('BASTION SECURE VAULT')) {
          const tokenMatch = text.match(/\[2\] VAULT TOKEN[^\n]*\n-+\n([A-Za-z0-9+/=]+)/m);
          if (tokenMatch?.[1]) {
            setBlob(tokenMatch[1].trim());
          } else {
            const seedMatch = text.match(/\[3\] MASTER SEED[^\n]*\n-+\n([0-9a-fA-F]{64})/m);
            if (seedMatch?.[1]) setBlob(seedMatch[1].trim());
          }
        } else {
          setBlob(text.trim());
        }
        if (localVaultFound) {
          setRestoreOverride(true);
        }
      } catch {
        setError('Could not read dropped file.');
      }
    }
  };

  return (
    <div className="min-h-screen flex flex-col relative overflow-hidden bg-slate-950 font-sans text-slate-200">
      <div className="fixed inset-0 z-0 pointer-events-none">
        <div className="absolute inset-0 bg-grid opacity-[0.03]"></div>
        <div className="absolute top-[20%] right-[10%] w-[60%] h-[60%] bg-amber-900/10 rounded-none blur-[120px] animate-pulse"></div>
      </div>

      <TopNav active="auth" onNavigate={onNavigate} />

      <div className="relative z-10 flex-1 flex flex-col items-center justify-center max-w-md mx-auto w-full p-4 pt-24">
        <div className="w-full relative">
          <div className="relative bg-slate-950/80 backdrop-blur-xl rounded-none border border-white/5 overflow-hidden shadow-2xl">
            {securityState === 'normal' ? (
              <div className="bg-emerald-950/50 border-b border-emerald-900/50 py-1.5 flex justify-center items-center gap-2 text-[10px] font-mono font-bold text-emerald-500 uppercase tracking-widest">
                <ShieldCheck size={12} /> Sovereign-V6 • Argon2id Ready
              </div>
            ) : securityState === 'warning' ? (
              <div className="bg-amber-950/60 border-b border-amber-900/50 py-1.5 px-3 flex justify-between items-center gap-2 text-[10px] font-mono font-bold text-amber-400 uppercase tracking-widest">
                <span className="flex items-center gap-1.5">
                  <ShieldAlert size={12} /> Runtime Integrity Warning
                </span>
                <button
                  type="button"
                  onClick={() => {
                    SecurityEnforcementService.reevaluate();
                    refreshIntegrityState();
                  }}
                  className="underline hover:text-white"
                >
                  Re-check
                </button>
              </div>
            ) : (
              <div className="bg-red-950/80 border-b border-red-500/60 py-2 px-3 flex justify-between items-center gap-2 text-[10px] font-mono font-bold text-red-300 uppercase tracking-widest">
                <span className="flex items-center gap-1.5" title={securityReason}>
                  <ShieldAlert size={12} /> Operations Blocked — Integrity Failed
                </span>
                <button
                  type="button"
                  onClick={() => {
                    SecurityEnforcementService.reevaluate();
                    refreshIntegrityState();
                  }}
                  className="underline hover:text-white"
                >
                  Re-check
                </button>
              </div>
            )}

            <div className="flex border-b border-white/5 bg-slate-900/30">
              <button
                onClick={() => {
                  setTab('open');
                  setError('');
                }}
                className={`flex-1 py-4 text-xs font-semibold uppercase tracking-wider flex items-center justify-center gap-2 transition-colors ${
                  tab === 'open'
                    ? 'text-amber-400 bg-amber-500/5 border-b-2 border-amber-500'
                    : 'text-slate-500 hover:text-slate-300 hover:bg-white/5'
                }`}
              >
                <LogIn size={16} /> Unlock Vault
              </button>
              <button
                onClick={() => {
                  setTab('create');
                  setError('');
                }}
                className={`flex-1 py-4 text-xs font-semibold uppercase tracking-wider flex items-center justify-center gap-2 transition-colors ${
                  tab === 'create'
                    ? 'text-amber-400 bg-amber-500/5 border-b-2 border-amber-500'
                    : 'text-slate-500 hover:text-slate-300 hover:bg-white/5'
                }`}
              >
                <UserPlus size={16} /> Create New
              </button>
            </div>

            <div className="p-6">
              <button
                onClick={() => setShowHelp(!showHelp)}
                className="absolute top-16 right-4 text-slate-600 hover:text-amber-400 transition-colors"
              >
                <HelpCircle size={16} />
              </button>

              {showHelp && (
                <div className="absolute inset-0 z-20 bg-slate-950/95 backdrop-blur-md p-8 flex flex-col justify-center animate-in fade-in">
                  <h3 className="font-mono font-bold text-amber-400 mb-4 uppercase tracking-wider text-sm">
                    Bastion Enclave Sovereign-V6
                  </h3>
                  <ul className="space-y-3 text-xs font-mono text-slate-400">
                    <li>
                      <span className="text-amber-500 mr-2">{'>'}</span>
                      <strong>Argon2id + VMK:</strong> Memory-hard 64 MiB KDF unwraps a 256-bit Vault Master Key.
                    </li>
                    <li>
                      <span className="text-amber-500 mr-2">{'>'}</span>
                      <strong>Portable Backups:</strong> V6 backup files restore on any device without browser secrets.
                    </li>
                    <li>
                      <span className="text-amber-500 mr-2">{'>'}</span>
                      <strong>V5 Migration:</strong> Legacy V5 vaults unlock & verify before upgrading to V6.
                    </li>
                    <li>
                      <span className="text-amber-500 mr-2">{'>'}</span>
                      <strong>Dev Mode:</strong> Prefix password with <code>dev://</code> for Developer Console access.
                    </li>
                  </ul>
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => setShowHelp(false)}
                    className="mt-6 w-full"
                  >
                    Acknowledge
                  </Button>
                </div>
              )}

              {tab === 'open' ? (
                <form onSubmit={handleOpen} className="space-y-6 animate-in fade-in slide-in-from-right-4">
                  <div className="text-center">
                    <div className="flex justify-center mb-6">
                      <ProvisionalFlagAvatar
                        seedInput={blob}
                        isVaultFound={localVaultFound}
                        size={160}
                      />
                    </div>
                    {localVaultFound && !restoreOverride ? (
                      <div className="inline-flex items-center justify-center w-12 h-12 rounded-none bg-amber-500/10 text-amber-400 mb-4 border border-amber-500/20">
                        <HardDrive size={24} />
                      </div>
                    ) : (
                      <div className="inline-flex items-center justify-center w-12 h-12 rounded-none bg-slate-900 border border-white/5 text-slate-500 mb-4">
                        <Scan size={24} />
                      </div>
                    )}
                    <h2 className="text-xl font-semibold text-slate-200 tracking-tight">
                      {localVaultFound && !restoreOverride
                        ? 'Decrypt Local Vault'
                        : 'Restore Portable Backup / Seed'}
                    </h2>
                    {envelopeInfo.format === 'V5_LEGACY' && (
                      <div className="mt-2 inline-block px-2 py-0.5 text-[10px] font-mono bg-amber-500/10 border border-amber-500/30 text-amber-300">
                        LEGACY V5 VAULT • WILL MIGRATE TO V6 ON UNLOCK
                      </div>
                    )}
                    {envelopeInfo.version && envelopeInfo.version > 6 && (
                      <div className="mt-2 inline-block px-2 py-0.5 text-[10px] font-mono bg-red-500/10 border border-red-500/30 text-red-300">
                        UNSUPPORTED FUTURE PROTOCOL V{envelopeInfo.version}
                      </div>
                    )}
                    {localVaultFound && (
                      <div className="mt-2">
                        <button
                          type="button"
                          onClick={() => {
                            setError('');
                            if (restoreOverride) {
                              setBlob(localStorage.getItem('BASTION_VAULT') || '');
                              setRestoreOverride(false);
                            } else {
                              setBlob('');
                              setRestoreOverride(true);
                            }
                          }}
                          className="text-[11px] font-mono text-amber-400 hover:text-amber-300 underline"
                        >
                          {restoreOverride ? 'Back to Local Vault' : 'Restore Backup / Seed Instead (Non-Destructive)'}
                        </button>
                      </div>
                    )}
                  </div>

                  {(!localVaultFound || restoreOverride) && (
                    <>
                      <div className="bg-slate-900/50 p-4 rounded-none border border-white/5 text-left animate-in slide-in-from-top-2">
                        <div className="flex items-center gap-2 text-amber-400 font-mono font-bold text-[10px] uppercase tracking-wider mb-2">
                          <Info size={12} /> Cross-Device Recovery
                        </div>
                        <p className="text-xs text-slate-400 leading-relaxed">
                          <span className="text-amber-500 font-medium">A:</span> Drag & drop your{' '}
                          <strong>V6 Backup Kit</strong> (device-independent).
                          <br />
                          <span className="text-emerald-500 font-medium">B:</span> Paste a{' '}
                          <strong>64-hex Master Seed</strong> recovered from Shamir shares.
                          {localVaultFound && (
                            <>
                              <br />
                              <span className="text-slate-300">
                                Your existing local vault remains preserved unless this restore verifies cleanly.
                              </span>
                            </>
                          )}
                        </p>
                      </div>

                      <div
                        className={`relative border border-dashed rounded-none transition-all group overflow-hidden ${
                          isDragging
                            ? 'border-amber-500 bg-amber-500/10'
                            : isSeed
                            ? 'border-emerald-500 bg-emerald-500/10'
                            : isBackup
                            ? 'border-amber-500 bg-amber-500/10'
                            : 'border-white/10 hover:border-amber-500/50 hover:bg-slate-900/50'
                        }`}
                      >
                        {!blob && (
                          <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none p-4 opacity-50 group-focus-within:opacity-20 transition-opacity">
                            <div className="flex gap-3 text-slate-500 mb-2">
                              <FileText size={16} />
                              <Fingerprint size={16} />
                            </div>
                            <p className="text-[10px] font-mono font-bold text-slate-500 uppercase text-center tracking-wider">
                              Drag Backup File
                              <br />
                              <span className="text-[9px] font-normal opacity-70">
                                or paste V6 token / Master Seed
                              </span>
                            </p>
                          </div>
                        )}

                        <textarea
                          value={blob}
                          onChange={(e) => setBlob(e.target.value)}
                          className="w-full h-32 bg-transparent p-4 text-[11px] font-mono text-slate-300 resize-none outline-none relative z-10 placeholder-transparent custom-scrollbar leading-relaxed"
                          spellCheck={false}
                          onDragOver={(e) => {
                            e.preventDefault();
                            setIsDragging(true);
                          }}
                          onDragLeave={() => setIsDragging(false)}
                          onDrop={handleFileDrop}
                        />
                      </div>
                    </>
                  )}

                  <div className="space-y-4">
                    <div className="space-y-2">
                      <label className="text-[10px] font-mono font-bold text-slate-500 uppercase tracking-widest">
                        Master Password
                      </label>
                      <div className="relative">
                        <Input
                          type={showPassword ? 'text' : 'password'}
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          className="pr-10"
                          autoFocus={localVaultFound}
                          placeholder={localVaultFound ? '••••••••' : 'Password for this vault'}
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword(!showPassword)}
                          className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-amber-400"
                        >
                          {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
                        </button>
                      </div>
                      {isDevModeTrigger && (
                        <div className="flex items-center gap-2 text-[9px] font-mono font-bold text-amber-500 mt-1 uppercase tracking-widest">
                          <Terminal size={10} /> DEVELOPER MODE FLAG SET
                        </div>
                      )}
                    </div>

                    {error && (
                      <div className="p-3 bg-red-950/50 border border-red-900/50 rounded-none flex items-center gap-2 text-red-400 text-[10px] font-mono font-bold uppercase tracking-wider">
                        <ShieldAlert size={12} /> {error}
                      </div>
                    )}

                    {showClearConfirm ? (
                      <div className="p-4 bg-red-500/10 border border-red-500/20 rounded-none animate-in fade-in slide-in-from-bottom-2">
                        <div className="text-red-500 text-xs font-semibold text-center mb-3">
                          Remove local vault from this device?
                          <div className="text-xs font-normal mt-1 text-slate-400">
                            Ensure you have a V6 Backup Kit. This clears the vault and its local anchor.
                          </div>
                        </div>
                        <div className="flex gap-2">
                          <Button
                            type="button"
                            variant="ghost"
                            onClick={() => setShowClearConfirm(false)}
                            className="flex-1 h-10"
                          >
                            Cancel
                          </Button>
                          <Button
                            type="button"
                            variant="danger"
                            onClick={confirmClearLocalVault}
                            className="flex-1 h-10"
                          >
                            Yes, Remove
                          </Button>
                        </div>
                      </div>
                    ) : (
                      <div className="space-y-2">
                        <div className="flex gap-2">
                          {localVaultFound && (
                            <button
                              type="button"
                              onClick={() => setShowClearConfirm(true)}
                              className="p-2.5 rounded-none border border-white/5 bg-slate-900/50 text-slate-500 hover:text-red-500 hover:border-red-500/30 transition-colors"
                              title="Clear local data"
                            >
                              <Trash2 size={20} />
                            </button>
                          )}
                          <Button type="submit" className="w-full h-11" isLoading={loading} disabled={securityState === 'blocked'}>
                            {securityState === 'blocked' ? 'Blocked (Integrity Failure)' : isSeed ? 'Recover Vault' : 'Unlock Vault'}
                          </Button>
                        </div>

                        {prfCredentialIds.length > 0 && (
                          <Button
                            type="button"
                            variant="secondary"
                            onClick={handleOpenWithPrf}
                            isLoading={loading}
                            disabled={securityState === 'blocked'}
                            className="w-full h-10 text-emerald-400 border-emerald-500/30"
                          >
                            <KeyRound size={15} /> Unlock with Hardware Key (WebAuthn PRF)
                          </Button>
                        )}
                      </div>
                    )}
                  </div>
                </form>
              ) : (
                <form onSubmit={handleCreate} className="space-y-6 animate-in fade-in slide-in-from-left-4">
                  <div className="text-center mb-6">
                    <h2 className="text-xl font-semibold text-slate-200 tracking-tight">
                      Create Sovereign-V6 Vault
                    </h2>
                    <p className="text-slate-400 text-sm mt-2 leading-relaxed">
                      Encrypted locally with Argon2id (64 MiB) + 256-bit VMK. <br />
                      <span className="text-amber-500">
                        Always export a V6 Backup Kit after setup.
                      </span>
                    </p>
                  </div>

                  <div className="space-y-2">
                    <label className="flex justify-between items-center text-[10px] font-mono font-bold text-slate-500 uppercase tracking-widest">
                      <span>Master Password</span>
                      <button
                        type="button"
                        onClick={handleRegeneratePassword}
                        className="text-amber-500 hover:text-amber-400 flex items-center gap-1"
                      >
                        <RefreshCw size={10} /> Generate
                      </button>
                    </label>
                    <div className="relative group">
                      <Input
                        type={showPassword ? 'text' : 'password'}
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        className={`pr-20 ${isDevModeTrigger ? 'border-amber-500/50 focus:border-amber-500' : ''}`}
                      />
                      <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center gap-1">
                        <button
                          type="button"
                          onClick={handleCopyPassword}
                          className="p-1.5 text-slate-500 hover:text-amber-400 rounded-none"
                        >
                          {copiedPassword ? <Check size={14} className="text-emerald-500" /> : <Copy size={14} />}
                        </button>
                        <button
                          type="button"
                          onClick={() => setShowPassword(!showPassword)}
                          className="p-1.5 text-slate-500 hover:text-amber-400 rounded-none"
                        >
                          {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
                        </button>
                      </div>
                    </div>
                  </div>

                  {error && (
                    <div className="p-3 bg-red-950/50 border border-red-900/50 rounded-none flex items-center gap-2 text-red-400 text-[10px] font-mono font-bold uppercase tracking-wider">
                      <ShieldAlert size={12} /> {error}
                    </div>
                  )}

                  <Button type="submit" className="w-full h-11" isLoading={loading} disabled={securityState === 'blocked'}>
                    {securityState === 'blocked' ? 'Blocked (Integrity Failure)' : isDevModeTrigger ? 'Initialize Dev Vault' : 'Create Vault'}
                  </Button>
                </form>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
