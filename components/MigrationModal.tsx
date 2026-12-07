import React from 'react';
import { ShieldCheck, AlertTriangle, RefreshCw, Layers, Download, ArrowRight, Binary } from 'lucide-react';
import { Button } from './Button';

interface MigrationModalProps {
  onDismiss: () => void;
  onDownloadBackup: () => void;
  fromVersion?: number;
  verifiedRoundTrip?: boolean;
}

export const MigrationModal: React.FC<MigrationModalProps> = ({
  onDismiss,
  onDownloadBackup,
  fromVersion = 5,
  verifiedRoundTrip = true,
}) => {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 animate-in fade-in duration-300">
      <div className="absolute inset-0 bg-slate-950/90 backdrop-blur-md" />

      <div className="bg-slate-900 border border-amber-500/50 rounded-none w-full max-w-2xl relative z-10 shadow-2xl shadow-amber-500/20 overflow-hidden flex flex-col max-h-[90vh]">
        <div className="bg-amber-900/20 px-8 py-6 border-b border-amber-500/20 flex items-start gap-4">
          <div className="p-3 bg-amber-500/20 rounded-none border border-amber-500/40 text-amber-400">
            <RefreshCw size={32} />
          </div>
          <div>
            <h2 className="text-2xl font-bold text-white tracking-tight">Protocol Upgraded to Sovereign-V6</h2>
            <p className="text-amber-200 text-sm mt-1">
              Migrated from legacy V{fromVersion}. {verifiedRoundTrip ? 'Round-trip decryption verified before committing.' : ''}
            </p>
          </div>
        </div>

        <div className="p-8 space-y-8 overflow-y-auto custom-scrollbar">
          <div className="space-y-4">
            <div className="flex gap-4">
              <div className="p-2 bg-emerald-500/10 rounded-none text-emerald-400 h-fit">
                <ShieldCheck size={20} />
              </div>
              <div>
                <h3 className="text-white font-bold text-sm">Argon2id + 256-bit Vault Master Key (VMK)</h3>
                <p className="text-slate-400 text-xs leading-relaxed mt-1">
                  Your vault now uses memory-hard Argon2id (64 MiB default) to unwrap a random 256-bit VMK with HKDF-SHA-256 domain separation and full header AAD authentication (<code className="text-amber-300">BSTN\x06</code>).
                </p>
              </div>
            </div>

            <div className="flex gap-4">
              <div className="p-2 bg-blue-500/10 rounded-none text-blue-400 h-fit">
                <Binary size={20} />
              </div>
              <div>
                <h3 className="text-white font-bold text-sm">Credential Version Binding & Portable Backups</h3>
                <p className="text-slate-400 text-xs leading-relaxed mt-1">
                  Credential rotation now incorporates the version counter into HKDF-SHA-256 derivation, and backups use a dedicated device-independent <code className="text-amber-300">BACKUP</code> envelope mode.
                </p>
              </div>
            </div>
          </div>

          <hr className="border-white/5" />

          <div className="space-y-4">
            <h3 className="text-white font-bold flex items-center gap-2">
              <AlertTriangle size={18} className="text-amber-400" /> Recommended Next Steps
            </h3>

            <div className="grid md:grid-cols-2 gap-4">
              <div className="bg-amber-950/20 border border-amber-500/20 p-4 rounded-none">
                <div className="text-amber-400 font-bold text-xs uppercase tracking-widest mb-2 flex items-center gap-2">
                  <Layers size={14} /> Re-verify Recovery Factors
                </div>
                <p className="text-slate-300 text-xs leading-relaxed">
                  If you used V5 recovery, re-initialize Sovereign-V6 Recovery so factors are separated across independent offline storage.
                </p>
              </div>

              <div className="bg-slate-800/50 border border-white/10 p-4 rounded-none">
                <div className="text-amber-400 font-bold text-xs uppercase tracking-widest mb-2 flex items-center gap-2">
                  <Download size={14} /> Save V6 Portable Backup
                </div>
                <p className="text-slate-300 text-xs leading-relaxed">
                  Download a new V6 Backup Kit so you can restore your migrated vault cleanly on any device.
                </p>
              </div>
            </div>
          </div>
        </div>

        <div className="p-6 bg-slate-950 border-t border-white/5 flex flex-col sm:flex-row justify-end gap-3">
          <Button variant="secondary" onClick={onDownloadBackup} className="w-full sm:w-auto">
            <Download size={16} /> Download V6 Backup
          </Button>
          <Button onClick={onDismiss} className="w-full sm:w-auto bg-amber-600 hover:bg-amber-500">
            Continue to Vault <ArrowRight size={16} />
          </Button>
        </div>
      </div>
    </div>
  );
};
