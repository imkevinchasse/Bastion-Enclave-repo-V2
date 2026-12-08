import React, { useState, useEffect } from 'react';
import { Button } from './Button';
import { Input } from './Input';
import {
  ShieldCheck,
  KeyRound,
  Cpu,
  Trash2,
  Plus,
  RefreshCw,
  AlertTriangle,
  X,
  Gauge,
} from 'lucide-react';
import {
  Argon2BenchmarkResult,
  Argon2idParams,
  authenticateWithPrf,
  benchmarkArgon2id,
  DEFAULT_ARGON2ID_PARAMS,
  detectWebAuthnPrfSupport,
  DeviceTrustReport,
  DeviceTrustService,
  KeySlot,
  PrfCapabilityReport,
  ProvenanceReport,
  ProvenanceService,
  registerPrfAuthenticator,
  RollbackCheckReport,
  SecurityEnforcementService,
  utf8Encode,
  VaultKeyHierarchy,
  wipeBytes,
} from '../src/security';

export type RotationAuthFactor =
  | { type: 'password'; passwordBytes: Uint8Array }
  | { type: 'prf'; credentialIdB64: string; prfSecret: Uint8Array };

interface SecurityPanelProps {
  vaultId: string;
  keyIdHex: string;
  keySlots: KeySlot[];
  kdfParams: Argon2idParams;
  hierarchy: VaultKeyHierarchy;
  rollbackReport: RollbackCheckReport | null;
  hasPasswordSession: boolean;
  onRotatePassword: (auth: RotationAuthFactor, newPasswordBytes: Uint8Array) => Promise<void>;
  onRotateVmk: (auth: RotationAuthFactor, newPasswordBytes: Uint8Array) => Promise<void>;
  onUpdateSlots: (nextSlots: KeySlot[]) => Promise<void>;
  onClose: () => void;
}

export const SecurityPanel: React.FC<SecurityPanelProps> = ({
  vaultId,
  keyIdHex,
  keySlots,
  kdfParams,
  hierarchy,
  rollbackReport,
  hasPasswordSession,
  onRotatePassword,
  onRotateVmk,
  onUpdateSlots,
  onClose,
}) => {
  const [trust, setTrust] = useState<DeviceTrustReport | null>(null);
  const [prfCap, setPrfCap] = useState<PrfCapabilityReport | null>(null);
  const [provenance, setProvenance] = useState<ProvenanceReport | null>(null);
  const [benchmark, setBenchmark] = useState<Argon2BenchmarkResult | null>(null);
  const [benchLoading, setBenchLoading] = useState(false);

  const [currentPasswordForPwd, setCurrentPasswordForPwd] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [currentPasswordForVmk, setCurrentPasswordForVmk] = useState('');
  const [vmkPassword, setVmkPassword] = useState('');
  const [keyLabel, setKeyLabel] = useState('Hardware Authenticator');
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const prfSlots = keySlots.filter((s) => s.type === 'webauthn-prf');
  const prfCredentialIds = prfSlots.map((s) => s.credentialIdB64!).filter(Boolean);
  const rotationDecision = SecurityEnforcementService.authorizeSensitiveOperation('key_rotation', vaultId);
  const mutationsBlocked = !rotationDecision.allowed;

  useEffect(() => {
    DeviceTrustService.assessTrust(prfSlots.length).then(setTrust);
    detectWebAuthnPrfSupport().then(setPrfCap);
    ProvenanceService.verify().then(setProvenance);
  }, [prfSlots.length]);

  const handleBenchmark = async () => {
    setBenchLoading(true);
    try {
      const res = await benchmarkArgon2id(kdfParams || DEFAULT_ARGON2ID_PARAMS);
      setBenchmark(res);
    } finally {
      setBenchLoading(false);
    }
  };

  const obtainRotationAuthorization = async (enteredCurrentPassword: string): Promise<RotationAuthFactor> => {
    if (hasPasswordSession) {
      if (!enteredCurrentPassword) {
        throw new Error('Current master password verification is required before rotating keys.');
      }
      return { type: 'password', passwordBytes: utf8Encode(enteredCurrentPassword) };
    }
    if (prfCredentialIds.length === 0) {
      throw new Error('No active authorization factor available to verify identity.');
    }
    const assertion = await authenticateWithPrf(prfCredentialIds, vaultId);
    return {
      type: 'prf',
      credentialIdB64: assertion.credentialIdB64,
      prfSecret: assertion.prfSecret,
    };
  };

  const wipeAuthFactor = (auth: RotationAuthFactor | null) => {
    if (!auth) return;
    if (auth.type === 'password') {
      wipeBytes(auth.passwordBytes);
    } else {
      wipeBytes(auth.prfSecret);
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    setStatusMsg('');
    if (hasPasswordSession && !currentPasswordForPwd) {
      setErrorMsg('Enter your current master password to authorize password rotation.');
      return;
    }
    if (newPassword.length < 8) {
      setErrorMsg('New master password must be at least 8 characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setErrorMsg('Passwords do not match.');
      return;
    }
    setBusy(true);
    let auth: RotationAuthFactor | null = null;
    const pwdBytes = utf8Encode(newPassword);
    try {
      auth = await obtainRotationAuthorization(currentPasswordForPwd);
      await onRotatePassword(auth, pwdBytes);
      setCurrentPasswordForPwd('');
      setNewPassword('');
      setConfirmPassword('');
      setStatusMsg('Master password rotated: VMK re-wrapped without altering record keys.');
    } catch (err: any) {
      setErrorMsg(err?.message || 'Password rotation failed.');
    } finally {
      wipeAuthFactor(auth);
      wipeBytes(pwdBytes);
      setBusy(false);
    }
  };

  const handleVmkRotate = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    setStatusMsg('');
    if (hasPasswordSession && !currentPasswordForVmk) {
      setErrorMsg('Enter your current master password to authorize VMK rotation.');
      return;
    }
    if (!hasPasswordSession && vmkPassword.length < 8) {
      setErrorMsg('Enter a password (min 8 chars) to seal the newly minted VMK.');
      return;
    }
    if (vmkPassword && vmkPassword.length < 8) {
      setErrorMsg('New wrapping password must be at least 8 characters.');
      return;
    }
    setBusy(true);
    let auth: RotationAuthFactor | null = null;
    const targetPassword = vmkPassword || currentPasswordForVmk;
    const pwdBytes = utf8Encode(targetPassword);
    try {
      auth = await obtainRotationAuthorization(currentPasswordForVmk);
      await onRotateVmk(auth, pwdBytes);
      setCurrentPasswordForVmk('');
      setVmkPassword('');
      setStatusMsg('256-bit Vault Master Key rotated and vault re-sealed. Re-enroll hardware keys if needed.');
    } catch (err: any) {
      setErrorMsg(err?.message || 'VMK rotation failed.');
    } finally {
      wipeAuthFactor(auth);
      wipeBytes(pwdBytes);
      setBusy(false);
    }
  };

  const handleEnrollPrf = async () => {
    setErrorMsg('');
    setStatusMsg('');
    setBusy(true);
    try {
      const existingIds = prfSlots.map((s) => s.credentialIdB64!).filter(Boolean);
      const enrolled = await registerPrfAuthenticator(vaultId, keyLabel || 'Security Key', existingIds);
      try {
        const newSlot = await hierarchy.wrapVmkWithPrf(
          enrolled.prfSecret,
          enrolled.credentialIdB64,
          enrolled.label
        );
        await onUpdateSlots([...keySlots, newSlot]);
        setStatusMsg(`Enrolled hardware authenticator "${enrolled.label}". Password recovery remains active.`);
      } finally {
        wipeBytes(enrolled.prfSecret);
      }
    } catch (err: any) {
      setErrorMsg(err?.message || 'WebAuthn PRF enrollment failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleRevokePrf = async (slotId: string) => {
    setErrorMsg('');
    setStatusMsg('');
    const remainingPasswordSlots = keySlots.filter(
      (s) => s.type === 'password-argon2id'
    );
    if (remainingPasswordSlots.length === 0) {
      setErrorMsg('Cannot remove authenticator: at least one password KeySlot must remain.');
      return;
    }
    setBusy(true);
    try {
      await onUpdateSlots(keySlots.filter((s) => s.slotId !== slotId));
      setStatusMsg('Hardware authenticator slot removed from vault header.');
    } catch (err: any) {
      setErrorMsg(err?.message || 'Failed to revoke authenticator.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/85 backdrop-blur-md">
      <div className="bg-slate-900 border border-white/10 w-full max-w-3xl max-h-[90vh] flex flex-col shadow-2xl">
        <div className="flex items-center justify-between px-6 py-4 border-b border-white/10 bg-slate-950/60">
          <div className="flex items-center gap-3">
            <ShieldCheck className="text-amber-400" size={20} />
            <div>
              <h2 className="text-lg font-bold text-white">Sovereign-V6 Security & Key Management</h2>
              <div className="text-[10px] font-mono text-slate-500">
                VAULT_ID: {vaultId.slice(0, 12)}... • KEY_ID: {keyIdHex}
              </div>
            </div>
          </div>
          <button onClick={onClose} className="p-2 text-slate-400 hover:text-white">
            <X size={18} />
          </button>
        </div>

        <div className="p-6 overflow-y-auto custom-scrollbar space-y-6">
          {statusMsg && (
            <div className="p-3 bg-emerald-950/50 border border-emerald-500/30 text-emerald-300 text-xs font-mono">
              {statusMsg}
            </div>
          )}
          {errorMsg && (
            <div className="p-3 bg-red-950/50 border border-red-500/30 text-red-300 text-xs font-mono">
              <AlertTriangle size={12} className="inline mr-1" />
              {errorMsg}
            </div>
          )}

          {/* Device Trust & Provenance */}
          <div className="grid md:grid-cols-2 gap-4">
            <div className="bg-black/30 p-4 border border-white/5 space-y-2">
              <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500 flex items-center gap-1.5">
                <Cpu size={12} /> Device Trust Posture
              </div>
              <div className="text-sm font-bold text-white">{trust?.tierLabel || 'Assessing...'}</div>
              <p className="text-xs text-slate-400 leading-relaxed">{trust?.honestSummary}</p>
            </div>

            <div className="bg-black/30 p-4 border border-white/5 space-y-2">
              <div className="text-[10px] font-mono uppercase tracking-widest text-slate-500">
                External Rollback Anchor & Provenance
              </div>
              <div className="text-xs font-mono text-slate-300">
                Anchor High-Water: v{rollbackReport?.knownMaxGeneration ?? 1} ({rollbackReport?.rollbackState ?? 'verified'}) • {rollbackReport?.assuranceLevel ?? 'BEST_EFFORT'}
              </div>
              <div className="text-xs font-mono text-amber-400">
                Build Provenance: {provenance ? `${provenance.status} (${provenance.issuer})` : 'Checking...'}
              </div>
              <p className="text-[11px] text-slate-500">{rollbackReport?.honestDisclosure}</p>
            </div>
          </div>

          {mutationsBlocked && (
            <div className="p-3 bg-red-950/60 border border-red-500/40 text-red-200 text-xs font-mono">
              <AlertTriangle size={12} className="inline mr-1.5" />
              {rotationDecision.reason}
            </div>
          )}

          {/* Argon2id KDF & Benchmark */}
          <div className="bg-black/30 p-4 border border-white/5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <div className="text-xs font-bold text-white flex items-center gap-2">
                <Gauge size={14} className="text-amber-400" /> Argon2id Key Derivation Profile
              </div>
              <div className="text-xs font-mono text-slate-400 mt-1">
                m={kdfParams.memorySizeKiB} KiB ({Math.round(kdfParams.memorySizeKiB / 1024)} MiB) • t={kdfParams.iterations} • p={kdfParams.parallelism}
              </div>
              {benchmark && (
                <div className="text-xs font-mono text-emerald-400 mt-1">
                  Device benchmark: {benchmark.durationMs} ms
                </div>
              )}
            </div>
            <Button variant="secondary" size="sm" onClick={handleBenchmark} isLoading={benchLoading}>
              Benchmark KDF
            </Button>
          </div>

          {/* WebAuthn PRF Hardware Unlocking */}
          <div className="bg-black/30 p-4 border border-white/5 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-bold text-white flex items-center gap-2">
                  <KeyRound size={15} className="text-emerald-400" /> Hardware-Assisted Unlocking (WebAuthn PRF)
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  {prfCap?.reason || 'Checking browser PRF support...'}
                </p>
              </div>
              <span className="text-[10px] font-mono text-slate-400">{prfSlots.length} enrolled</span>
            </div>

            {prfSlots.length > 0 && (
              <div className="space-y-2">
                {prfSlots.map((slot) => (
                  <div
                    key={slot.slotId}
                    className="flex items-center justify-between p-2.5 bg-slate-950 border border-white/10 text-xs"
                  >
                    <div>
                      <div className="font-bold text-slate-200">{slot.label || 'Hardware Authenticator'}</div>
                      <div className="text-[10px] font-mono text-slate-500">
                        Added {new Date(slot.createdAt).toLocaleDateString()}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleRevokePrf(slot.slotId)}
                      disabled={busy}
                      className="text-red-400 hover:text-red-300 p-1.5"
                      title="Remove authenticator slot"
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                ))}
              </div>
            )}

            <div className="flex flex-col sm:flex-row gap-2">
              <Input
                placeholder="Authenticator label (e.g. YubiKey 5)"
                value={keyLabel}
                onChange={(e) => setKeyLabel(e.target.value)}
                className="flex-1"
              />
              <Button
                type="button"
                variant="secondary"
                onClick={handleEnrollPrf}
                disabled={busy || mutationsBlocked || !prfCap?.prfSupported}
              >
                <Plus size={14} /> Register PRF Key
              </Button>
            </div>
          </div>

          {/* Password Rotation vs VMK Rotation */}
          <div className="grid md:grid-cols-2 gap-4">
            <form onSubmit={handlePasswordChange} className="bg-black/30 p-4 border border-white/5 space-y-3">
              <h3 className="text-sm font-bold text-white">Rotate Master Password</h3>
              <p className="text-xs text-slate-400">
                Re-wraps the existing VMK under a new Argon2id password slot without changing vault record keys.
              </p>
              {hasPasswordSession ? (
                <Input
                  type="password"
                  placeholder="Current master password (required)"
                  value={currentPasswordForPwd}
                  onChange={(e) => setCurrentPasswordForPwd(e.target.value)}
                />
              ) : (
                <div className="text-[11px] font-mono text-emerald-400 bg-emerald-950/30 border border-emerald-500/20 p-2">
                  Hardware key re-authentication will be prompted to authorize rotation.
                </div>
              )}
              <Input
                type="password"
                placeholder="New master password (min 8 chars)"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
              />
              <Input
                type="password"
                placeholder="Confirm new password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
              />
              <Button type="submit" size="sm" className="w-full" isLoading={busy} disabled={mutationsBlocked}>
                Rotate Password Slot
              </Button>
            </form>

            <form onSubmit={handleVmkRotate} className="bg-black/30 p-4 border border-amber-500/20 space-y-3">
              <h3 className="text-sm font-bold text-amber-300 flex items-center gap-2">
                <RefreshCw size={14} /> Rotate Vault Master Key (VMK)
              </h3>
              <p className="text-xs text-slate-400">
                Generates a brand-new 256-bit VMK and re-derives all HKDF domain keys cleanly. Prior WebAuthn PRF slots must be re-enrolled afterwards.
              </p>
              {hasPasswordSession ? (
                <Input
                  type="password"
                  placeholder="Current master password (required)"
                  value={currentPasswordForVmk}
                  onChange={(e) => setCurrentPasswordForVmk(e.target.value)}
                />
              ) : (
                <div className="text-[11px] font-mono text-emerald-400 bg-emerald-950/30 border border-emerald-500/20 p-2">
                  Hardware key re-authentication will be prompted to authorize VMK rotation.
                </div>
              )}
              <Input
                type="password"
                placeholder={hasPasswordSession ? 'New password (optional; blank keeps current)' : 'Password to wrap new VMK (min 8 chars)'}
                value={vmkPassword}
                onChange={(e) => setVmkPassword(e.target.value)}
              />
              <Button type="submit" variant="danger" size="sm" className="w-full" isLoading={busy} disabled={mutationsBlocked}>
                Mint & Seal New 256-bit VMK
              </Button>
            </form>
          </div>
        </div>
      </div>
    </div>
  );
};
