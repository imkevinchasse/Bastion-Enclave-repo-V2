import React, { useState, useEffect, useRef } from 'react';
import { LandingPage } from './components/LandingPage';
import { AuthScreen, VaultOpenPayload } from './components/AuthScreen';
import { Vault } from './components/Vault';
import { Notes } from './components/Notes';
import { Locker } from './components/Locker';
import { Contacts } from './components/Contacts';
import { NewsPage } from './components/NewsPage';
import { DocumentsPage } from './components/DocumentsPage';
import { GamePage } from './components/GamePage';
import { DocsPage } from './components/DocsPage';
import { DeveloperConsole } from './components/DeveloperConsole';
import { SecurityMonitor } from './components/SecurityMonitor';
import { MigrationModal } from './components/MigrationModal';
import { SecurityPanel, RotationAuthFactor } from './components/SecurityPanel';
import { AppTab, VaultState, PublicPage, VaultFlags } from './types';
import { Guardrail } from './services/guardrail';
import { SecurityService } from './services/securityService';
import {
  Shield,
  LogOut,
  Terminal,
  Copy,
  Check,
  Book,
  FileLock2,
  Users,
  Download,
  AlertTriangle,
  AlertOctagon,
  Fingerprint,
  KeyRound,
} from 'lucide-react';
import { Button } from './components/Button';
import { BrandLogo } from './components/BrandLogo';
import { ProvisionalFlagAvatar, generateVisualIdentity } from './components/ProvisionalFlagAvatar';
import {
  Argon2idParams,
  constantTimeEqual,
  DEFAULT_ARGON2ID_PARAMS,
  EnvelopeMode,
  exportBackupV6,
  KeySlot,
  RecoveryService,
  RollbackCheckReport,
  RollbackProtectionService,
  SecurityEnforcementService,
  utf8Encode,
  VaultKeyHierarchy,
  VaultStorageV6,
  wipeBytes,
} from './src/security';

const SidebarBtn = ({ active, onClick, icon, label, activeClass }: any) => (
  <button
    onClick={onClick}
    className={`flex items-center gap-3 px-3 py-2.5 rounded-sm w-full text-sm font-medium transition-all duration-300 group border ${
      active
        ? activeClass || 'bg-slate-800 text-indigo-400 border-indigo-500/30'
        : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border-transparent hover:border-slate-800'
    }`}
  >
    <span className={`transition-transform duration-300 ${active ? 'scale-110' : 'group-hover:scale-110'}`}>
      {icon}
    </span>
    {label}
    {active && <span className="ml-auto w-1.5 h-1.5 rounded-full bg-indigo-500"></span>}
  </button>
);

export default function App() {
  const [vaultState, setVaultState] = useState<VaultState | null>(null);
  const [vaultIdentity, setVaultIdentity] = useState<any>(null);

  // Ephemeral cryptographic session material held only in volatile refs
  const sessionPasswordRef = useRef<Uint8Array | null>(null);
  const sessionHierarchyRef = useRef<VaultKeyHierarchy | null>(null);
  const sessionKeySlotsRef = useRef<KeySlot[]>([]);
  const sessionKdfParamsRef = useRef<Argon2idParams>(DEFAULT_ARGON2ID_PARAMS);
  const sessionCreatedAtRef = useRef<number>(Date.now());

  const [lastBackupTime, setLastBackupTime] = useState<number>(0);
  const [hasCopiedSeed, setHasCopiedSeed] = useState(false);
  const [publicPage, setPublicPage] = useState<PublicPage>('landing');
  const [currentTab, setCurrentTab] = useState<AppTab>(AppTab.VAULT);

  const [showExitModal, setShowExitModal] = useState(false);
  const [showMigrationModal, setShowMigrationModal] = useState(false);
  const [migratedFromVersion, setMigratedFromVersion] = useState<number>(5);
  const [showSecurityPanel, setShowSecurityPanel] = useState(false);
  const [showPrfBackupPrompt, setShowPrfBackupPrompt] = useState(false);
  const [prfBackupPassword, setPrfBackupPassword] = useState('');
  const [prfBackupError, setPrfBackupError] = useState('');
  const lockAfterPrfBackupRef = useRef(false);
  const [bannerError, setBannerError] = useState('');

  const [rollbackReport, setRollbackReport] = useState<RollbackCheckReport | null>(null);
  const [showRollbackModal, setShowRollbackModal] = useState(false);
  const [rollbackMode, setRollbackMode] = useState<'device' | 'external'>('device');
  const [rollbackShareAOrB, setRollbackShareAOrB] = useState('');
  const [rollbackShareC, setRollbackShareC] = useState('');
  const [rollbackCapsule, setRollbackCapsule] = useState('');
  const [rollbackTotp, setRollbackTotp] = useState('');
  const [rollbackAuthError, setRollbackAuthError] = useState('');
  const [rollbackAuthBusy, setRollbackAuthBusy] = useState(false);

  const isDeveloper = vaultState
    ? ((vaultState.flags || 0) & VaultFlags.DEVELOPER) === VaultFlags.DEVELOPER
    : false;

  useEffect(() => {
    if (vaultState) {
      generateVisualIdentity(vaultState.entropy, true).then(setVaultIdentity);
    } else {
      setVaultIdentity(null);
    }
  }, [vaultState]);

  useEffect(() => {
    const syncWatchdog = () => {
      const report = SecurityService.checkIntegrity();
      if (report.shouldBlockSensitiveOps) {
        setBannerError('Runtime Integrity Blocked: ' + report.issues[0]);
      }
    };
    syncWatchdog();
    const unsub = SecurityEnforcementService.subscribe(syncWatchdog);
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
    const handleBeforeUnload = (e: BeforeUnloadEvent) => {
      const hasUnsavedChanges = vaultState && vaultState.lastModified > lastBackupTime;
      if (hasUnsavedChanges && !hasCopiedSeed) {
        e.preventDefault();
        e.returnValue = '';
      }
    };
    window.addEventListener('beforeunload', handleBeforeUnload);
    return () => window.removeEventListener('beforeunload', handleBeforeUnload);
  }, [vaultState, lastBackupTime, hasCopiedSeed]);

  const handleOpenVault = async (payload: VaultOpenPayload) => {
    const { state, encryptedBlob, passwordBytes, hierarchy, header, isNew, migratedFromVersion: fromVer } =
      payload;

    const unlockDecision = SecurityEnforcementService.authorizeSensitiveOperation('vault_unlock');
    if (!unlockDecision.allowed) {
      setBannerError(unlockDecision.reason || 'Vault unlock blocked due to runtime integrity failure.');
      hierarchy.wipe();
      wipeBytes(passwordBytes);
      return;
    }

    try {
      Guardrail.validateSchema(state);
    } catch (e: any) {
      setBannerError('CRITICAL ERROR: Vault Integrity Check Failed — ' + e.message);
      hierarchy.wipe();
      wipeBytes(passwordBytes);
      return;
    }

    if (!state.notes) state.notes = [];
    if (!state.locker) state.locker = [];
    if (!state.contacts) state.contacts = [];
    if (!state.version) state.version = 1;
    if (!state.lastModified) state.lastModified = Date.now();
    if (!state.flags) state.flags = 0;

    // External Rollback Protection Check (Anchor lives outside encrypted vault)
    const rbCheck = await RollbackProtectionService.checkVersion(
      header.metadata.vaultId,
      state.version
    );
    setRollbackReport(rbCheck);

    if (rbCheck.rollbackState === 'verified') {
      await RollbackProtectionService.recordAcceptedVersion(
        header.metadata.vaultId,
        state.version,
        hierarchy.keyIdHex
      );
      localStorage.setItem('BASTION_VAULT', encryptedBlob);
    }

    // Store volatile session refs
    sessionHierarchyRef.current?.wipe();
    wipeBytes(sessionPasswordRef.current);

    sessionHierarchyRef.current = hierarchy;
    sessionPasswordRef.current = passwordBytes;
    sessionKeySlotsRef.current = header.metadata.keySlots;
    sessionKdfParamsRef.current = header.kdfParams;
    sessionCreatedAtRef.current = header.metadata.createdAt;

    setVaultState(state);
    setLastBackupTime(isNew ? 0 : Date.now());
    setHasCopiedSeed(false);
    setBannerError(rbCheck.rollbackState !== 'verified' ? rbCheck.reason || '' : '');

    if (fromVer) {
      setMigratedFromVersion(fromVer);
      setShowMigrationModal(true);
    }
  };

  const commitVaultState = async (
    nextState: VaultState,
    hierarchy: VaultKeyHierarchy,
    slots: KeySlot[],
    silent = false
  ) => {
    const decision = SecurityEnforcementService.authorizeSensitiveOperation(
      'vault_write',
      hierarchy.vaultId
    );
    if (!decision.allowed) {
      setBannerError(decision.reason || 'Vault write blocked by active security posture.');
      throw new Error(decision.reason || 'Vault write blocked.');
    }

    const packed = await VaultStorageV6.packWithHierarchy(nextState, hierarchy, slots, {
      kdfParams: sessionKdfParamsRef.current,
      createdAt: sessionCreatedAtRef.current,
    });

    await RollbackProtectionService.recordAcceptedVersion(
      hierarchy.vaultId,
      nextState.version,
      hierarchy.keyIdHex
    );
    const updatedRb = await RollbackProtectionService.checkVersion(
      hierarchy.vaultId,
      nextState.version
    );
    setRollbackReport(updatedRb);

    sessionKeySlotsRef.current = packed.header.metadata.keySlots;
    localStorage.setItem('BASTION_VAULT', packed.blob);

    if (!silent) {
      setVaultState(nextState);
    }
  };

  const handleUpdateVault = async (newState: VaultState, silent = false) => {
    const hierarchy = sessionHierarchyRef.current;
    if (!hierarchy) return;

    const decision = SecurityEnforcementService.authorizeSensitiveOperation(
      'vault_write',
      hierarchy.vaultId
    );
    if (!decision.allowed) {
      setBannerError(decision.reason || 'Vault write blocked.');
      return;
    }

    const nextVersion = (newState.version || 0) + 1;
    const proposedState: VaultState = {
      ...newState,
      version: nextVersion,
      highWaterMarkVersion: Math.max(newState.highWaterMarkVersion || 0, nextVersion),
      lastModified: Date.now(),
    };

    if (vaultState) {
      try {
        Guardrail.validateTransition(vaultState, proposedState);
      } catch (e: any) {
        setBannerError('Security Protocol Violation: ' + e.message);
        return;
      }
    }

    try {
      await commitVaultState(proposedState, hierarchy, sessionKeySlotsRef.current, silent);
    } catch (e: any) {
      setBannerError(e?.message || 'Vault commit failed.');
    }
  };

  const handleResolveRollback = () => {
    setRollbackAuthError('');
    setShowRollbackModal(true);
  };

  const handleSubmitRollbackAuthorization = async (e: React.FormEvent) => {
    e.preventDefault();
    const hierarchy = sessionHierarchyRef.current;
    if (!vaultState || !hierarchy) return;
    setRollbackAuthError('');
    setRollbackAuthBusy(true);
    try {
      const authToken =
        rollbackMode === 'device'
          ? await RecoveryService.authorizeRollbackRecoveryWithDeviceAndExternalShare({
              vaultId: hierarchy.vaultId,
              expectedMasterSeed: vaultState.entropy,
              trustedGeneration: vaultState.version,
              externalShare: rollbackShareAOrB.trim(),
              recoveryCapsule: rollbackCapsule.trim(),
              totpCode: rollbackTotp.trim(),
            })
          : await RecoveryService.authorizeRollbackRecoveryWithExternalShares({
              vaultId: hierarchy.vaultId,
              expectedMasterSeed: vaultState.entropy,
              trustedGeneration: vaultState.version,
              shareB: rollbackShareAOrB.trim(),
              shareC: rollbackShareC.trim(),
              recoveryCapsule: rollbackCapsule.trim(),
            });

      await RollbackProtectionService.resolveRollbackWithRecovery(
        hierarchy.vaultId,
        vaultState.version,
        hierarchy.keyIdHex,
        authToken
      );
      const packed = await VaultStorageV6.packWithHierarchy(
        vaultState,
        hierarchy,
        sessionKeySlotsRef.current,
        {
          kdfParams: sessionKdfParamsRef.current,
          createdAt: sessionCreatedAtRef.current,
        }
      );
      localStorage.setItem('BASTION_VAULT', packed.blob);
      const refreshed = await RollbackProtectionService.checkVersion(
        hierarchy.vaultId,
        vaultState.version
      );
      setRollbackReport(refreshed);
      setBannerError('');
      setRollbackShareAOrB('');
      setRollbackShareC('');
      setRollbackCapsule('');
      setRollbackTotp('');
      setShowRollbackModal(false);
    } catch (err: any) {
      setRollbackAuthError(err?.message || 'Recovery authorization failed.');
    } finally {
      setRollbackAuthBusy(false);
    }
  };

  const executeBackupDownload = async (pwdBytes: Uint8Array): Promise<boolean> => {
    const hierarchy = sessionHierarchyRef.current;
    if (!vaultState || !hierarchy) return false;
    const exported = await exportBackupV6(
      vaultState,
      hierarchy,
      pwdBytes,
      sessionKdfParamsRef.current
    );
    const blob = new Blob([exported.backupKitText], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `BASTION_V6_BACKUP_${new Date().toISOString().slice(0, 10)}.txt`;
    a.click();
    URL.revokeObjectURL(url);
    setLastBackupTime(Date.now());
    return true;
  };

  const handleBackup = async (options?: { lockAfterPrf?: boolean }): Promise<boolean> => {
    if (!vaultState || !sessionHierarchyRef.current) return false;
    const exportDecision = SecurityEnforcementService.authorizeSensitiveOperation(
      'backup_export',
      sessionHierarchyRef.current.vaultId
    );
    if (!exportDecision.allowed) {
      setBannerError(exportDecision.reason || 'Backup export restricted.');
      return false;
    }
    if (sessionPasswordRef.current) {
      try {
        return await executeBackupDownload(sessionPasswordRef.current);
      } catch (err: any) {
        setBannerError(err?.message || 'Failed to generate portable V6 backup.');
        return false;
      }
    } else {
      // Unlocked via WebAuthn PRF: prompt user for backup encryption password before locking/completing
      lockAfterPrfBackupRef.current = Boolean(options?.lockAfterPrf);
      setPrfBackupError('');
      setShowPrfBackupPrompt(true);
      return false;
    }
  };

  const handlePrfBackupSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setPrfBackupError('');
    if (prfBackupPassword.length < 8) {
      setPrfBackupError('Backup password must be at least 8 characters.');
      return;
    }
    const pwdBytes = utf8Encode(prfBackupPassword);
    try {
      const ok = await executeBackupDownload(pwdBytes);
      if (ok) {
        setPrfBackupPassword('');
        setShowPrfBackupPrompt(false);
        if (lockAfterPrfBackupRef.current) {
          lockAfterPrfBackupRef.current = false;
          performLogout();
        }
      }
    } catch (err: any) {
      setPrfBackupError(err?.message || 'Failed to generate encrypted portable backup.');
    } finally {
      wipeBytes(pwdBytes);
    }
  };

  const verifyRotationAuthorization = async (auth: RotationAuthFactor) => {
    const storedBlob = localStorage.getItem('BASTION_VAULT');
    if (auth.type === 'password') {
      if (!auth.passwordBytes || auth.passwordBytes.length === 0) {
        throw new Error('Current master password verification is required.');
      }
      if (storedBlob) {
        const verified = await VaultStorageV6.unpackWithPassword(
          storedBlob,
          auth.passwordBytes,
          EnvelopeMode.VAULT
        );
        verified.hierarchy.wipe();
        return;
      }
      if (
        !sessionPasswordRef.current ||
        !constantTimeEqual(auth.passwordBytes, sessionPasswordRef.current)
      ) {
        throw new Error('Current master password verification failed.');
      }
      return;
    }

    if (!storedBlob) {
      throw new Error('Local vault envelope unavailable for hardware key verification.');
    }
    const verified = await VaultStorageV6.unpackWithPrf(
      storedBlob,
      auth.credentialIdB64,
      auth.prfSecret
    );
    verified.hierarchy.wipe();
  };

  const handleRotatePassword = async (
    auth: RotationAuthFactor,
    newPasswordBytes: Uint8Array
  ) => {
    const hierarchy = sessionHierarchyRef.current;
    if (!vaultState || !hierarchy) throw new Error('Vault is locked');
    if (newPasswordBytes.length < 8) {
      throw new Error('New master password must be at least 8 characters.');
    }

    await verifyRotationAuthorization(auth);

    const newPwdSlot = await hierarchy.wrapVmkWithPassword(
      newPasswordBytes,
      sessionKdfParamsRef.current,
      'password-argon2id',
      'Primary Password'
    );
    const preserved = sessionKeySlotsRef.current.filter((s) => s.type !== 'password-argon2id');
    const updatedSlots = [newPwdSlot, ...preserved];

    const nextState: VaultState = {
      ...vaultState,
      version: vaultState.version + 1,
      highWaterMarkVersion: Math.max(vaultState.highWaterMarkVersion || 0, vaultState.version + 1),
      lastModified: Date.now(),
    };
    await commitVaultState(nextState, hierarchy, updatedSlots);

    wipeBytes(sessionPasswordRef.current);
    sessionPasswordRef.current = new Uint8Array(newPasswordBytes);
  };

  const handleRotateVmk = async (
    auth: RotationAuthFactor,
    passwordForWrapBytes: Uint8Array
  ) => {
    const oldHierarchy = sessionHierarchyRef.current;
    if (!vaultState || !oldHierarchy) throw new Error('Vault is locked');

    await verifyRotationAuthorization(auth);

    const wrapPwd =
      passwordForWrapBytes.length >= 8
        ? passwordForWrapBytes
        : sessionPasswordRef.current;
    if (!wrapPwd || wrapPwd.length < 8) {
      throw new Error('Password (min 8 chars) required to seal newly minted VMK.');
    }

    const nextHierarchy = await oldHierarchy.rotateVaultMasterKey();
    try {
      const newSlot = await nextHierarchy.wrapVmkWithPassword(
        wrapPwd,
        sessionKdfParamsRef.current,
        'password-argon2id',
        'Primary Password'
      );

      const nextState: VaultState = {
        ...vaultState,
        version: vaultState.version + 1,
        highWaterMarkVersion: Math.max(vaultState.highWaterMarkVersion || 0, vaultState.version + 1),
        lastModified: Date.now(),
      };

      // Prior WebAuthn PRF slots wrapped the old VMK and must be re-enrolled after VMK rotation
      await commitVaultState(nextState, nextHierarchy, [newSlot]);
      oldHierarchy.wipe();
      sessionHierarchyRef.current = nextHierarchy;

      if (wrapPwd !== sessionPasswordRef.current) {
        const nextSessionPwd = new Uint8Array(wrapPwd);
        wipeBytes(sessionPasswordRef.current);
        sessionPasswordRef.current = nextSessionPwd;
      }
    } catch (err) {
      nextHierarchy.wipe();
      throw err;
    }
  };

  const handleUpdateKeySlots = async (nextSlots: KeySlot[]) => {
    const hierarchy = sessionHierarchyRef.current;
    if (!vaultState || !hierarchy) return;
    const nextState: VaultState = {
      ...vaultState,
      version: vaultState.version + 1,
      highWaterMarkVersion: Math.max(vaultState.highWaterMarkVersion || 0, vaultState.version + 1),
      lastModified: Date.now(),
    };
    await commitVaultState(nextState, hierarchy, nextSlots);
  };

  const handleCopySeed = () => {
    if (vaultState) {
      navigator.clipboard.writeText(vaultState.entropy);
      setHasCopiedSeed(true);
    }
  };

  const handleLogout = () => {
    const hasUnsavedChanges = vaultState && vaultState.lastModified > lastBackupTime;
    if (hasUnsavedChanges && !hasCopiedSeed) {
      setShowExitModal(true);
    } else {
      performLogout();
    }
  };

  const performLogout = () => {
    setVaultState(null);
    sessionHierarchyRef.current?.wipe();
    sessionHierarchyRef.current = null;
    wipeBytes(sessionPasswordRef.current);
    sessionPasswordRef.current = null;
    sessionKeySlotsRef.current = [];
    setRollbackReport(null);
    setLastBackupTime(0);
    setHasCopiedSeed(false);
    setShowExitModal(false);
    setShowMigrationModal(false);
    setShowSecurityPanel(false);
    setShowRollbackModal(false);
    setRollbackShareAOrB('');
    setRollbackShareC('');
    setRollbackCapsule('');
    setRollbackTotp('');
    setRollbackAuthError('');
    setBannerError('');
  };

  const renderContent = () => {
    if (publicPage === 'landing' && !vaultState) return <LandingPage onNavigate={setPublicPage} />;
    if (publicPage === 'news' && !vaultState) return <NewsPage onNavigate={setPublicPage} />;
    if (publicPage === 'documents' && !vaultState) return <DocumentsPage onNavigate={setPublicPage} />;
    if (publicPage === 'game' && !vaultState) return <GamePage onNavigate={setPublicPage} />;
    if (publicPage === 'docs' && !vaultState) return <DocsPage onNavigate={setPublicPage} />;
    if (!vaultState) return <AuthScreen onOpen={handleOpenVault} onNavigate={setPublicPage} />;

    return (
      <div className="min-h-screen bg-slate-950 text-slate-200 font-sans flex flex-col md:flex-row">
        <SecurityMonitor vaultId={sessionHierarchyRef.current?.vaultId} />

        <aside className="hidden md:flex w-64 bg-slate-900 border-r border-white/5 flex-col p-4 shrink-0 z-30">
          <div
            className="flex items-center gap-3 px-2 mb-8 mt-2 cursor-pointer group"
            onClick={() => setPublicPage('landing')}
          >
            {vaultState && vaultIdentity ? (
              <ProvisionalFlagAvatar seedInput={vaultState.entropy} isVaultFound={true} size={48} showName={false} />
            ) : (
              <BrandLogo size={32} className="drop-shadow-lg group-hover:brightness-125 transition-all" />
            )}
            <div>
              <h1 className="font-bold text-white text-lg tracking-tight leading-none group-hover:text-amber-400 transition-colors">
                {vaultState && vaultIdentity ? vaultIdentity.name : 'Bastion Enclave'}
              </h1>
              <div className="text-[10px] text-slate-500 font-mono mt-1 flex items-center gap-1">
                <div className="w-1.5 h-1.5 rounded-none bg-emerald-500 animate-pulse"></div>
                SECURE_V6
              </div>
            </div>
          </div>

          <div className="space-y-1 flex-1">
            <div className="text-xs font-bold text-slate-600 uppercase tracking-widest px-3 mb-2 mt-4">
              Vault Access
            </div>
            <SidebarBtn active={currentTab === AppTab.VAULT} onClick={() => setCurrentTab(AppTab.VAULT)} icon={<Shield size={18} />} label="Logins" />
            <SidebarBtn active={currentTab === AppTab.CONTACTS} onClick={() => setCurrentTab(AppTab.CONTACTS)} icon={<Users size={18} />} label="People" />
            <SidebarBtn active={currentTab === AppTab.NOTES} onClick={() => setCurrentTab(AppTab.NOTES)} icon={<Book size={18} />} label="Notes" />
            <SidebarBtn active={currentTab === AppTab.LOCKER} onClick={() => setCurrentTab(AppTab.LOCKER)} icon={<FileLock2 size={18} />} label="Locker" />

            {isDeveloper && (
              <>
                <div className="text-xs font-bold text-amber-600 uppercase tracking-widest px-3 mb-2 mt-6">
                  Root Access
                </div>
                <SidebarBtn
                  active={currentTab === AppTab.DEVELOPER}
                  onClick={() => setCurrentTab(AppTab.DEVELOPER)}
                  icon={<Terminal size={18} />}
                  label="Console"
                  activeClass="bg-amber-900/20 text-amber-400 border-amber-500/20"
                />
              </>
            )}
          </div>

          <div className="mt-auto pt-4 border-t border-white/5 space-y-2">
            <button
              onClick={() => setShowSecurityPanel(true)}
              className="flex items-center gap-3 px-3 py-2.5 rounded-none w-full text-sm font-medium text-emerald-400 hover:text-emerald-300 hover:bg-emerald-500/10 transition-all"
            >
              <KeyRound size={18} /> Security & Keys
            </button>
            <button
              onClick={() => void handleBackup()}
              className="flex items-center gap-3 px-3 py-2.5 rounded-none w-full text-sm font-medium text-slate-400 hover:text-white hover:bg-white/5 transition-all group"
            >
              <Download size={18} className="group-hover:-translate-y-0.5 transition-transform" /> Backup Kit
              {vaultState.lastModified > lastBackupTime && (
                <span className="w-2 h-2 rounded-none bg-amber-500 animate-pulse ml-auto"></span>
              )}
            </button>
            <button
              onClick={handleLogout}
              className="flex items-center gap-3 px-3 py-2.5 rounded-none w-full text-sm font-medium text-red-400 hover:text-red-300 hover:bg-red-500/10 transition-all"
            >
              <LogOut size={18} /> Lock Vault
            </button>
          </div>
        </aside>

        <main className="flex-1 flex flex-col h-screen overflow-hidden relative">
          <header className="md:hidden bg-slate-900/90 backdrop-blur-md border-b border-white/5 h-16 flex items-center justify-between px-4 sticky top-0 z-20">
            <div className="flex items-center gap-3">
              <BrandLogo size={24} />
              <span className="font-bold text-white tracking-tight">
                {vaultState && vaultIdentity ? vaultIdentity.name : 'Bastion Enclave'}
              </span>
            </div>
            <div className="flex items-center gap-3">
              <button onClick={() => setShowSecurityPanel(true)} className="text-emerald-400 hover:text-emerald-300">
                <KeyRound size={18} />
              </button>
              <button onClick={handleLogout} className="text-slate-400 hover:text-white">
                <LogOut size={20} />
              </button>
            </div>
          </header>

          <header className="hidden md:flex bg-slate-900/50 backdrop-blur-md border-b border-white/5 h-16 items-center justify-between px-6 sticky top-0 z-20">
            <div className="flex items-center gap-4 text-sm text-slate-500">
              <button
                onClick={handleCopySeed}
                className={`flex items-center gap-2 px-3 py-1 bg-slate-800 hover:bg-slate-700 rounded-none border transition-all cursor-pointer group ${
                  hasCopiedSeed ? 'border-emerald-500/30 bg-emerald-500/10' : 'border-white/5'
                }`}
                title="Click to copy full Master Seed"
              >
                <Fingerprint size={12} className={hasCopiedSeed ? 'text-emerald-400' : 'text-slate-400'} />
                <span className={`font-mono transition-colors ${hasCopiedSeed ? 'text-emerald-100' : 'text-slate-400'}`}>
                  {vaultState.entropy.substring(0, 12)}...
                </span>
                {hasCopiedSeed ? (
                  <Check size={12} className="text-emerald-400" />
                ) : (
                  <Copy size={12} className="opacity-0 group-hover:opacity-100 transition-opacity text-slate-400" />
                )}
              </button>

              {rollbackReport && rollbackReport.rollbackState !== 'verified' && (
                <div
                  className="flex items-center gap-2 px-3 py-1 bg-red-900/40 text-red-200 rounded-none border border-red-500/40 font-bold text-xs"
                  title={rollbackReport.honestDisclosure}
                >
                  <AlertOctagon size={12} />{' '}
                  {rollbackReport.anchorTampered
                    ? `ANCHOR TAMPERED (${rollbackReport.rollbackState.toUpperCase()})`
                    : `ROLLBACK ${rollbackReport.rollbackState.toUpperCase()} (v${rollbackReport.presentedGeneration} vs anchor v${rollbackReport.knownMaxGeneration})`}
                  <button
                    type="button"
                    onClick={handleResolveRollback}
                    className="ml-2 px-2 py-0.5 bg-red-500/30 hover:bg-red-500/50 border border-red-400/50 text-white text-[10px] font-mono uppercase"
                  >
                    Resolve & Re-Anchor
                  </button>
                </div>
              )}

              {bannerError && (
                <div className="px-3 py-1 bg-red-950/70 border border-red-500/40 text-red-300 text-xs font-mono">
                  {bannerError}
                </div>
              )}
            </div>
            <div className="text-[11px] font-mono text-slate-500">
              GEN v{vaultState.version} • KEY {sessionHierarchyRef.current?.keyIdHex.slice(0, 8)}
            </div>
          </header>

          <div className="flex-1 overflow-y-auto custom-scrollbar p-4 md:p-8 relative">
            <div className="absolute top-0 left-0 w-full h-96 bg-gradient-to-b from-amber-900/10 to-transparent pointer-events-none -z-10"></div>

            <div className="max-w-6xl mx-auto">
              {currentTab === AppTab.VAULT && (
                <Vault
                  configs={vaultState.configs}
                  masterSeed={vaultState.entropy}
                  onAddConfig={(c) => handleUpdateVault({ ...vaultState, configs: [...vaultState.configs, c] })}
                  onDeleteConfig={(id) => handleUpdateVault({ ...vaultState, configs: vaultState.configs.filter((c) => c.id !== id) })}
                  onUpdateConfig={(c) => handleUpdateVault({ ...vaultState, configs: vaultState.configs.map((old) => (old.id === c.id ? c : old)) })}
                  onUpdateAllConfigs={(newConfigs) => handleUpdateVault({ ...vaultState, configs: newConfigs })}
                />
              )}
              {currentTab === AppTab.CONTACTS && (
                <Contacts
                  contacts={vaultState.contacts}
                  onSave={(c) => {
                    const exists = vaultState.contacts.find((x) => x.id === c.id);
                    const newContacts = exists
                      ? vaultState.contacts.map((x) => (x.id === c.id ? c : x))
                      : [...vaultState.contacts, c];
                    handleUpdateVault({ ...vaultState, contacts: newContacts });
                  }}
                  onDelete={(id) => handleUpdateVault({ ...vaultState, contacts: vaultState.contacts.filter((c) => c.id !== id) })}
                />
              )}
              {currentTab === AppTab.NOTES && (
                <Notes
                  notes={vaultState.notes}
                  onSave={(n) => {
                    const exists = vaultState.notes.find((x) => x.id === n.id);
                    const newNotes = exists
                      ? vaultState.notes.map((x) => (x.id === n.id ? n : x))
                      : [...vaultState.notes, n];
                    handleUpdateVault({ ...vaultState, notes: newNotes });
                  }}
                  onDelete={(id) => handleUpdateVault({ ...vaultState, notes: vaultState.notes.filter((n) => n.id !== id) })}
                />
              )}
              {currentTab === AppTab.LOCKER && (
                <Locker
                  entries={vaultState.locker}
                  onLock={(entry) => handleUpdateVault({ ...vaultState, locker: [...vaultState.locker, entry] })}
                  onDelete={(id) => handleUpdateVault({ ...vaultState, locker: vaultState.locker.filter((e) => e.id !== id) })}
                />
              )}
              {currentTab === AppTab.DEVELOPER && isDeveloper && (
                <DeveloperConsole
                  state={vaultState}
                  onUpdate={(next) => handleUpdateVault(next)}
                  onForceExit={performLogout}
                />
              )}
            </div>
          </div>

          {showMigrationModal && (
            <MigrationModal
              fromVersion={migratedFromVersion}
              verifiedRoundTrip={true}
              onDismiss={() => setShowMigrationModal(false)}
              onDownloadBackup={() => {
                void handleBackup();
              }}
            />
          )}

          {showSecurityPanel && sessionHierarchyRef.current && (
            <SecurityPanel
              vaultId={sessionHierarchyRef.current.vaultId}
              keyIdHex={sessionHierarchyRef.current.keyIdHex}
              keySlots={sessionKeySlotsRef.current}
              kdfParams={sessionKdfParamsRef.current}
              hierarchy={sessionHierarchyRef.current}
              rollbackReport={rollbackReport}
              hasPasswordSession={Boolean(sessionPasswordRef.current)}
              onRotatePassword={handleRotatePassword}
              onRotateVmk={handleRotateVmk}
              onUpdateSlots={handleUpdateKeySlots}
              onClose={() => setShowSecurityPanel(false)}
            />
          )}

          {showPrfBackupPrompt && (
            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/85 backdrop-blur-sm">
              <form onSubmit={handlePrfBackupSubmit} className="bg-slate-900 border border-white/10 p-6 max-w-sm w-full space-y-4">
                <h3 className="text-lg font-bold text-white">Encrypt Portable Backup</h3>
                <p className="text-xs text-slate-400">
                  This session was unlocked with WebAuthn PRF. Enter a password to protect your portable V6 backup file across devices.
                </p>
                <input
                  type="password"
                  value={prfBackupPassword}
                  onChange={(e) => setPrfBackupPassword(e.target.value)}
                  placeholder="Backup password (min 8 chars)"
                  className="w-full bg-slate-950 border border-white/10 px-3 py-2 text-sm text-white outline-none"
                  required
                />
                {prfBackupError && (
                  <div className="p-2 bg-red-950/60 border border-red-500/40 text-red-300 text-xs font-mono">
                    {prfBackupError}
                  </div>
                )}
                <div className="flex gap-2">
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={() => {
                      lockAfterPrfBackupRef.current = false;
                      setPrfBackupError('');
                      setPrfBackupPassword('');
                      setShowPrfBackupPrompt(false);
                    }}
                    className="flex-1"
                  >
                    Cancel
                  </Button>
                  <Button type="submit" className="flex-1">
                    Export V6 Backup
                  </Button>
                </div>
              </form>
            </div>
          )}

          {showRollbackModal && vaultState && rollbackReport && (
            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/90 backdrop-blur-sm">
              <form onSubmit={handleSubmitRollbackAuthorization} className="bg-slate-900 border border-red-500/30 p-6 max-w-lg w-full space-y-4">
                <div className="flex items-start gap-3">
                  <AlertOctagon size={20} className="text-red-400 shrink-0 mt-0.5" />
                  <div>
                    <h3 className="text-base font-bold text-white">Authorize Rollback Re-Anchoring</h3>
                    <p className="text-xs text-slate-400 mt-1">
                      An unlocked session alone cannot reset rollback posture (<span className="font-mono text-red-300">{rollbackReport.rollbackState}</span>, presented v{rollbackReport.presentedGeneration} vs anchor v{rollbackReport.knownMaxGeneration}). Verify your offline recovery material to authorize trusting generation v{vaultState.version}.
                    </p>
                  </div>
                </div>

                <div className="flex gap-2 border-b border-white/10 pb-2">
                  <button
                    type="button"
                    onClick={() => { setRollbackMode('device'); setRollbackAuthError(''); }}
                    className={`px-3 py-1 text-[11px] font-mono uppercase ${rollbackMode === 'device' ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40' : 'text-slate-400 hover:text-white'}`}
                  >
                    Device Factor 1 + Share + TOTP
                  </button>
                  <button
                    type="button"
                    onClick={() => { setRollbackMode('external'); setRollbackAuthError(''); }}
                    className={`px-3 py-1 text-[11px] font-mono uppercase ${rollbackMode === 'external' ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40' : 'text-slate-400 hover:text-white'}`}
                  >
                    Offline Factor 2 + Factor 3
                  </button>
                </div>

                <input
                  type="text"
                  value={rollbackShareAOrB}
                  onChange={(e) => setRollbackShareAOrB(e.target.value)}
                  placeholder={rollbackMode === 'device' ? 'Factor 2 or Factor 3 (bst_v6_...)' : 'Factor 2 Backup Share (bst_v6_...)'}
                  className="w-full bg-slate-950 border border-white/10 px-3 py-2 text-xs font-mono text-white outline-none"
                  required
                />

                {rollbackMode === 'external' && (
                  <input
                    type="text"
                    value={rollbackShareC}
                    onChange={(e) => setRollbackShareC(e.target.value)}
                    placeholder="Factor 3 Custodian Share (bst_v6_...)"
                    className="w-full bg-slate-950 border border-white/10 px-3 py-2 text-xs font-mono text-white outline-none"
                    required
                  />
                )}

                <textarea
                  value={rollbackCapsule}
                  onChange={(e) => setRollbackCapsule(e.target.value)}
                  placeholder="Hex Recovery Capsule"
                  className="w-full h-20 bg-slate-950 border border-white/10 px-3 py-2 text-xs font-mono text-white outline-none resize-none"
                  spellCheck={false}
                  required
                />

                {rollbackMode === 'device' && (
                  <input
                    type="text"
                    value={rollbackTotp}
                    onChange={(e) => setRollbackTotp(e.target.value)}
                    placeholder="6-digit TOTP Authenticator Code"
                    maxLength={6}
                    className="w-full bg-slate-950 border border-white/10 px-3 py-2 text-xs font-mono text-white outline-none"
                    required
                  />
                )}

                {rollbackAuthError && (
                  <div className="p-2 bg-red-950/70 border border-red-500/40 text-red-300 text-xs font-mono">
                    {rollbackAuthError}
                  </div>
                )}

                <div className="flex gap-2">
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={() => {
                      setRollbackAuthError('');
                      setShowRollbackModal(false);
                    }}
                    className="flex-1"
                  >
                    Cancel
                  </Button>
                  <Button type="submit" variant="danger" isLoading={rollbackAuthBusy} className="flex-1">
                    Verify & Authorize v{vaultState.version}
                  </Button>
                </div>
              </form>
            </div>
          )}

          {showExitModal && (
            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-in fade-in">
              <div className="bg-slate-900 border border-white/10 rounded-none p-6 max-w-sm w-full shadow-2xl animate-in zoom-in-95">
                <div className="w-12 h-12 bg-amber-500/10 rounded-none flex items-center justify-center mb-4 text-amber-500">
                  <AlertTriangle size={24} />
                </div>
                <h3 className="text-xl font-bold text-white mb-2">Unsaved Changes</h3>
                <p className="text-slate-400 text-sm mb-6">
                  You have changes that haven't been backed up to a portable V6 file yet.
                </p>
                <div className="space-y-3">
                  <Button
                    onClick={async () => {
                      const completed = await handleBackup({ lockAfterPrf: true });
                      if (completed) {
                        performLogout();
                      } else if (!sessionPasswordRef.current) {
                        setShowExitModal(false);
                      }
                    }}
                    className="w-full"
                  >
                    Download Backup & Lock
                  </Button>
                  <Button variant="danger" onClick={performLogout} className="w-full">
                    Discard & Lock
                  </Button>
                  <Button variant="ghost" onClick={() => setShowExitModal(false)} className="w-full">
                    Cancel
                  </Button>
                </div>
              </div>
            </div>
          )}
        </main>
      </div>
    );
  };

  return <>{renderContent()}</>;
}
