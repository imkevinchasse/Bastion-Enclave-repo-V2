import React, { useState, useEffect } from 'react';
import { RecoveryService, RecoverySetupOutput, RecoveryMeta } from '../services/recoveryService';
import { Button } from './Button';
import { Input } from './Input';
import { ShieldCheck, Copy, Check, AlertTriangle, ArrowRight, RotateCcw, CheckCircle2 } from 'lucide-react';

export const RecoverySetup: React.FC<{ masterSeed: string; onComplete: () => void }> = ({
  masterSeed,
  onComplete,
}) => {
  const [step, setStep] = useState<'intro' | 'shares' | 'verified'>('intro');
  const [setupData, setSetupData] = useState<RecoverySetupOutput | null>(null);
  const [verifyInput, setVerifyInput] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [meta, setMeta] = useState<RecoveryMeta>(() => RecoveryService.getMeta());

  useEffect(() => {
    RecoveryService.getMetaAsync().then(setMeta).catch(() => {});
  }, []);

  const handleSetup = async () => {
    try {
      setLoading(true);
      setError('');
      const data = await RecoveryService.setupRecovery(masterSeed, { requireTotp: true });
      setSetupData(data);
      setMeta(await RecoveryService.getMetaAsync());
      setTotpCode('');
      setVerifyInput('');
      setStep('shares');
    } catch (e: any) {
      setError(e.message || 'Failed to initialize V6 recovery');
    } finally {
      setLoading(false);
    }
  };

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!setupData) return;
    try {
      setLoading(true);
      setError('');
      await RecoveryService.verifyRecoverySetup(
        verifyInput.trim(),
        setupData.recoveryCapsule,
        setupData.totpEnabled ? totpCode.trim() : undefined
      );
      setMeta(await RecoveryService.getMetaAsync());
      setStep('verified');
    } catch (e: any) {
      setError(
        e.message ||
          'Verification failed. Check your Factor 2/3 share and 6-digit authenticator code.'
      );
    } finally {
      setLoading(false);
    }
  };

  const handleRevoke = async () => {
    setLoading(true);
    try {
      const updated = await RecoveryService.revokeRecovery();
      setMeta(updated);
      setSetupData(null);
      setVerifyInput('');
      setTotpCode('');
      setStep('intro');
    } catch (e: any) {
      setError(e?.message || 'Failed to revoke epoch');
    } finally {
      setLoading(false);
    }
  };

  const copyValue = (key: string, value: string) => {
    navigator.clipboard.writeText(value);
    setCopiedField(key);
    setTimeout(() => setCopiedField(null), 2000);
  };

  if (step === 'intro') {
    return (
      <div className="bg-slate-900/50 p-6 border border-white/5 space-y-5">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h3 className="text-lg font-bold text-white flex items-center gap-2">
              <ShieldCheck className="text-amber-500" /> Sovereign-V6 Recovery (2-of-3 Threshold + Local TOTP)
            </h3>
            <p className="text-sm text-slate-400 mt-2 leading-relaxed">
              Creates three mathematically independent Shamir shares over{' '}
              <span className="font-mono text-slate-300">F_p</span> plus an authenticator factor for device-assisted recovery:
            </p>
          </div>
          {meta.epoch > 0 && (
            <div className="text-right font-mono text-[10px]">
              <div className={meta.verified ? 'text-emerald-400' : 'text-amber-400'}>
                EPOCH v{meta.epoch} • {meta.verified ? 'VERIFIED' : 'UNVERIFIED'}
              </div>
              <button
                type="button"
                onClick={handleRevoke}
                className="text-red-400 hover:text-red-300 underline mt-1 inline-flex items-center gap-1"
              >
                <RotateCcw size={10} /> Revoke Local Epoch
              </button>
            </div>
          )}
        </div>

        <ul className="text-xs text-slate-400 space-y-2 bg-black/30 p-4 border border-white/5">
          <li>
            <strong className="text-slate-200">Factor 1 (Device Share):</strong> Encrypted under a non-extractable IndexedDB key and stored solely inside IndexedDB on this browser profile.
          </li>
          <li>
            <strong className="text-amber-400">Factor 2 (Offline Backup Share):</strong> Shown once — store on paper or hardware media. Never saved to browser storage.
          </li>
          <li>
            <strong className="text-emerald-400">Factor 3 (Custodian Share):</strong> Shown once — store with a separate trusted custodian or second device. Never co-located in browser storage.
          </li>
          <li>
            <strong className="text-cyan-400">Local TOTP Factor:</strong> Required for activating this epoch and for device-assisted recovery (replay-protected). Offline Factor 2 + Factor 3 recovery on a fresh device remains independent of browser state.
          </li>
        </ul>

        <div className="p-3 bg-slate-950/70 border border-white/10 text-[11px] text-slate-400">
          <strong className="text-slate-300">Revocation Scope (Local Device Only):</strong>{' '}
          {meta.revocationDisclosure}
        </div>

        {error && (
          <div className="text-red-400 text-xs bg-red-500/10 p-3 border border-red-500/20">
            <AlertTriangle size={14} className="inline mr-1" />
            {error}
          </div>
        )}

        <Button onClick={handleSetup} isLoading={loading} className="w-full">
          Generate Separated 2-of-3 Recovery Epoch
        </Button>
      </div>
    );
  }

  if (step === 'verified') {
    return (
      <div className="bg-slate-900/50 p-6 border border-emerald-500/30 space-y-5">
        <div className="flex items-center gap-3 text-emerald-400">
          <CheckCircle2 size={24} />
          <div>
            <h3 className="text-lg font-bold text-white">Recovery Epoch v{setupData?.epoch} Verified</h3>
            <p className="text-xs text-slate-400">
              Both Shamir threshold reconstruction and TOTP verification passed. Keep Factor 2, Factor 3, and the Recovery Capsule stored separately offline.
            </p>
          </div>
        </div>

        <div className="flex gap-3">
          <Button onClick={handleRevoke} variant="danger" size="sm" isLoading={loading}>
            Revoke Local Epoch
          </Button>
          <Button onClick={onComplete} className="flex-1" variant="primary">
            Finish Setup <ArrowRight size={16} className="ml-2" />
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="bg-slate-900/50 p-6 border border-white/5 space-y-6">
      <div className="flex items-center justify-between">
        <h3 className="text-lg font-bold text-white flex items-center gap-2">
          <ShieldCheck className="text-amber-500" /> Epoch v{setupData?.epoch} — Store Factors Separately
        </h3>
        <Button onClick={handleRevoke} variant="danger" size="sm" isLoading={loading}>
          Revoke & Cancel
        </Button>
      </div>

      <div className="space-y-4">
        <div className="bg-black/20 p-4 border border-white/5">
          <h4 className="text-sm font-bold text-amber-300 mb-1">Factor 2: Offline Paper / Hardware Share</h4>
          <p className="text-xs text-slate-500 mb-3">
            Not stored on this device. Write down or export to offline storage.
          </p>
          <div className="flex items-center gap-2">
            <div className="font-mono text-amber-400 break-all bg-black/40 p-3 flex-1 select-all text-[11px] border border-amber-500/20">
              {setupData?.shareBackup}
            </div>
            <button
              type="button"
              onClick={() => setupData && copyValue('b', setupData.shareBackup)}
              className="p-3 hover:text-white text-amber-500 bg-amber-500/10 border border-amber-500/20"
            >
              {copiedField === 'b' ? <Check size={16} /> : <Copy size={16} />}
            </button>
          </div>
        </div>

        <div className="bg-black/20 p-4 border border-white/5">
          <h4 className="text-sm font-bold text-emerald-300 mb-1">Factor 3: Separate Custodian Share</h4>
          <p className="text-xs text-slate-500 mb-3">
            Not stored in browser storage. Store on a second device or with a trusted custodian.
          </p>
          <div className="flex items-center gap-2">
            <div className="font-mono text-emerald-400 break-all bg-black/40 p-3 flex-1 select-all text-[11px] border border-emerald-500/20">
              {setupData?.shareCustodian}
            </div>
            <button
              type="button"
              onClick={() => setupData && copyValue('c', setupData.shareCustodian)}
              className="p-3 hover:text-white text-emerald-500 bg-emerald-500/10 border border-emerald-500/20"
            >
              {copiedField === 'c' ? <Check size={16} /> : <Copy size={16} />}
            </button>
          </div>
        </div>

        <div className="bg-black/20 p-4 border border-white/5">
          <h4 className="text-sm font-bold text-slate-300 mb-1">Recovery Capsule (Encrypted Seed Container)</h4>
          <p className="text-xs text-slate-500 mb-3">
            Required alongside any 2 shares to decrypt your Master Seed.
          </p>
          <div className="flex items-center gap-2">
            <div className="font-mono text-slate-300 break-all bg-black/40 p-3 flex-1 select-all text-[10px] border border-white/10">
              {setupData?.recoveryCapsule}
            </div>
            <button
              type="button"
              onClick={() => setupData && copyValue('cap', setupData.recoveryCapsule)}
              className="p-3 hover:text-white text-slate-400 bg-slate-800 border border-white/10"
            >
              {copiedField === 'cap' ? <Check size={16} /> : <Copy size={16} />}
            </button>
          </div>
        </div>

        <div className="bg-black/20 p-4 border border-white/5">
          <h4 className="text-sm font-bold text-slate-300 mb-1">Local Authenticator Enrollment (Required)</h4>
          <p className="text-xs text-slate-500 mb-3">
            Scan the offline QR code in your authenticator app. TOTP verification is enforced before activation and during device-assisted recovery.
          </p>
          {setupData?.qrDataUrl && (
            <div className="bg-white p-3 inline-block mb-3">
              <img src={setupData.qrDataUrl} alt="Offline TOTP QR Code" width={160} height={160} />
            </div>
          )}
          <div className="font-mono text-slate-400 break-all bg-black/40 p-2 text-[10px] border border-white/5">
            {setupData?.totpUri}
          </div>
        </div>
      </div>

      <form onSubmit={handleVerify} className="bg-amber-950/20 border border-amber-500/30 p-4 space-y-3">
        <div className="text-xs font-bold uppercase tracking-wider text-amber-400">
          Mandatory Verification Before Activation
        </div>
        <p className="text-xs text-slate-400">
          Paste your saved Factor 2 or Factor 3 share and enter the 6-digit TOTP code from your authenticator app.
        </p>
        <Input
          placeholder="Paste bst_v6_... share to verify"
          value={verifyInput}
          onChange={(e) => setVerifyInput(e.target.value)}
          required
        />
        {setupData?.totpEnabled && (
          <Input
            placeholder="Enter 6-digit authenticator TOTP code"
            value={totpCode}
            onChange={(e) => setTotpCode(e.target.value)}
            maxLength={6}
            required
          />
        )}
        {error && (
          <div className="text-red-400 text-xs bg-red-500/10 p-2 border border-red-500/20">
            {error}
          </div>
        )}
        <Button type="submit" isLoading={loading} className="w-full">
          Verify Recovery Factors & Activate Epoch
        </Button>
      </form>
    </div>
  );
};
