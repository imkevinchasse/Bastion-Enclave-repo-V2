import React, { useEffect, useState } from 'react';
import { SecurityService } from '../services/securityService';
import { SecurityEnforcementService, SecurityState } from '../src/security';
import { AlertTriangle, X, ShieldAlert, RefreshCw } from 'lucide-react';

export const SecurityMonitor: React.FC<{ vaultId?: string }> = ({ vaultId }) => {
  const [alerts, setAlerts] = useState<string[]>([]);
  const [securityState, setSecurityState] = useState<SecurityState>('normal');
  const [dismissed, setDismissed] = useState(false);

  const syncEnforcement = () => {
    const current = SecurityEnforcementService.getState(vaultId);
    setSecurityState(current.state);
    if (current.issues.length > 0) {
      setAlerts(current.issues);
      if (current.state === 'blocked' || current.state === 'restricted') {
        setDismissed(false);
      }
    } else {
      setAlerts([]);
    }
  };

  useEffect(() => {
    syncEnforcement();
    const unsub = SecurityEnforcementService.subscribe(syncEnforcement);

    const observer = SecurityService.startWatchdog((issue) => {
      const isExt =
        issue.includes('chrome-extension://') || issue.includes('moz-extension://');
      SecurityEnforcementService.reportWatchdogAlert(issue, isExt ? 'warning' : 'critical');
    });

    return () => {
      unsub();
      observer?.disconnect();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vaultId]);

  const handleReevaluate = () => {
    SecurityEnforcementService.reevaluate();
    syncEnforcement();
  };

  if (alerts.length === 0 || (dismissed && securityState === 'warning')) return null;

  const isBlocking = securityState === 'blocked' || securityState === 'restricted';

  return (
    <div className="fixed top-0 left-0 right-0 z-[100] animate-in slide-in-from-top duration-500">
      <div
        className={`${
          isBlocking ? 'bg-red-950/95 border-red-500' : 'bg-amber-950/95 border-amber-500'
        } border-b backdrop-blur-md p-4 shadow-2xl`}
      >
        <div className="max-w-6xl mx-auto flex items-start gap-4">
          <div
            className={`p-2 rounded-none ${
              isBlocking ? 'bg-red-900 text-red-200 animate-pulse' : 'bg-amber-900 text-amber-200'
            }`}
          >
            <ShieldAlert size={24} />
          </div>
          <div className="flex-1">
            <h3 className="text-red-100 font-bold text-sm uppercase tracking-widest mb-1">
              {securityState === 'blocked'
                ? 'Sensitive Operations Blocked — Runtime Integrity Compromised'
                : securityState === 'restricted'
                ? 'Vault Writes Restricted — Unresolved Rollback / Anchor Verification'
                : 'Environment Integrity Warning'}
            </h3>
            <p className="text-red-200/80 text-xs mb-2">
              {securityState === 'blocked'
                ? 'Bastion blocked vault unlock, writes, key rotation, exports, and recovery until the execution environment passes integrity checks.'
                : securityState === 'restricted'
                ? 'Read-only access enabled for inspection. Mutations, key rotation, and exports remain blocked until rollback recovery is explicitly completed.'
                : 'Bastion detected a browser extension script in this tab. For maximum isolation, use a clean profile without third-party extensions.'}
            </p>
            <ul className="space-y-1">
              {alerts.slice(0, 3).map((alert, i) => (
                <li key={i} className="text-[10px] font-mono text-red-300 flex items-center gap-2">
                  <AlertTriangle size={10} /> {alert}
                </li>
              ))}
              {alerts.length > 3 && (
                <li className="text-[10px] font-mono text-red-300 italic">
                  ...and {alerts.length - 3} more issues.
                </li>
              )}
            </ul>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleReevaluate}
              className="px-2.5 py-1.5 text-[11px] font-mono bg-white/10 hover:bg-white/20 text-white border border-white/20 inline-flex items-center gap-1"
              title="Re-evaluate runtime integrity"
            >
              <RefreshCw size={12} /> Re-check
            </button>
            {!isBlocking && (
              <button
                onClick={() => setDismissed(true)}
                className="text-amber-300 hover:text-white transition-colors"
              >
                <X size={20} />
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
