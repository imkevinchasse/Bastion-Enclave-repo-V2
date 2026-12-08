
import React, { useState } from 'react';
import { TopNav } from './TopNav';
import { PublicPage } from '../types';
import { Shield, Lock, FileLock2, FileKey, Fingerprint, RefreshCw, BookOpen, Terminal, ChevronRight, Zap, AlertTriangle, ShieldAlert, Wifi, CheckCircle, Copy, Download, History, Binary, Bot, Coffee, FileText, Share2 } from 'lucide-react';
import { Button } from './Button';

interface DocsPageProps {
  onNavigate: (page: PublicPage) => void;
}

type DocSection = 'intro' | 'start' | 'chaos' | 'locker' | 'identity' | 'breach' | 'recovery' | 'changelog';

export const DocsPage: React.FC<DocsPageProps> = ({ onNavigate }) => {
  const [activeSection, setActiveSection] = useState<DocSection>('intro');

  return (
    <div className="min-h-screen flex flex-col bg-slate-950 font-sans text-slate-200">
        <TopNav active="docs" onNavigate={onNavigate} />
        
        <div className="flex-1 max-w-7xl mx-auto w-full pt-24 pb-12 px-4 flex flex-col lg:flex-row gap-8">
            
            {/* SIDEBAR NAVIGATION */}
            <aside className="lg:w-72 shrink-0 space-y-8 lg:sticky lg:top-24 lg:h-[calc(100vh-8rem)] overflow-y-auto custom-scrollbar pr-4">
                <div className="space-y-1">
                    <div className="text-xs font-bold text-slate-500 uppercase tracking-widest px-3 mb-2">User Manual</div>
                    <NavButton active={activeSection === 'intro'} onClick={() => setActiveSection('intro')} icon={<BookOpen size={16}/>} label="Introduction" />
                    <NavButton active={activeSection === 'start'} onClick={() => setActiveSection('start')} icon={<Zap size={16}/>} label="Getting Started" />
                    <NavButton active={activeSection === 'recovery'} onClick={() => setActiveSection('recovery')} icon={<FileKey size={16}/>} label="Backup & Recovery" />
                </div>

                <div className="space-y-1">
                    <div className="text-xs font-bold text-slate-500 uppercase tracking-widest px-3 mb-2">Core Modules</div>
                    <NavButton active={activeSection === 'chaos'} onClick={() => setActiveSection('chaos')} icon={<RefreshCw size={16}/>} label="Chaos Engine" />
                    <NavButton active={activeSection === 'locker'} onClick={() => setActiveSection('locker')} icon={<FileLock2 size={16}/>} label="Bastion Locker" />
                    <NavButton active={activeSection === 'identity'} onClick={() => setActiveSection('identity')} icon={<Fingerprint size={16}/>} label="Sovereign Identity" />
                    <NavButton active={activeSection === 'breach'} onClick={() => setActiveSection('breach')} icon={<ShieldAlert size={16}/>} label="Local Vault Audit" />
                </div>

                <div className="space-y-1">
                    <div className="text-xs font-bold text-slate-500 uppercase tracking-widest px-3 mb-2">Developer</div>
                    <NavButton active={activeSection === 'changelog'} onClick={() => setActiveSection('changelog')} icon={<History size={16}/>} label="Changelog" />
                </div>

                <div className="p-4 bg-amber-900/10 rounded-none border border-amber-500/20 mt-8">
                    <h4 className="font-bold text-amber-400 text-sm mb-2">Status: Operational</h4>
                    <p className="text-xs text-amber-200/80">Version 6.0.0<br/>Protocol: Sovereign-V6 (Active)</p>
                </div>
            </aside>

            {/* MAIN CONTENT AREA */}
            <main className="flex-1 bg-slate-900/30 rounded-none border border-white/5 p-8 min-h-[80vh] relative overflow-hidden">
                <div className="absolute top-0 right-0 p-32 bg-amber-500/5 rounded-none blur-3xl -translate-y-1/2 translate-x-1/2 pointer-events-none"></div>
                
                {activeSection === 'intro' && <IntroContent />}
                {activeSection === 'start' && <StartContent />}
                {activeSection === 'recovery' && <RecoveryContent />}
                {activeSection === 'chaos' && <ChaosContent />}
                {activeSection === 'locker' && <LockerContent />}
                {activeSection === 'identity' && <IdentityContent />}
                {activeSection === 'breach' && <BreachContent />}
                {activeSection === 'changelog' && <ChangelogContent />}
                
            </main>
        </div>
    </div>
  );
};

const IdentityContent = () => (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4">
        <Header icon={<Fingerprint size={32} className="text-emerald-400" />} title="Key Hierarchy & Hardware Trust" />
        <p className="text-lg text-slate-300 leading-relaxed">
            Sovereign-V6 separates user authentication from data encryption using a random 256-bit <strong>Vault Master Key (VMK)</strong> and HKDF-SHA-256 domain expansion.
        </p>

        <div className="bg-emerald-950/30 border border-emerald-500/20 rounded-none p-6">
            <h3 className="text-lg font-bold text-emerald-300 mb-2 flex items-center gap-2">
                <Fingerprint size={20} />
                Domain-Separated Key Hierarchy
            </h3>
            <ul className="list-disc pl-5 space-y-2 text-sm text-slate-300">
                <li><strong>Argon2id KEK:</strong> Derives a Key Encryption Key from your password (RFC 9106: 64 MiB, 3 passes) to unwrap the VMK.</li>
                <li><strong>WebAuthn PRF (Optional):</strong> Hardware-assisted key slot unwraps the same VMK without persisting raw PRF secrets in localStorage.</li>
                <li><strong>Best-Effort Rollback Anchor:</strong> External IndexedDB anchor signed with a non-extractable HMAC key detects older vault restores within the browser profile boundary.</li>
            </ul>
        </div>

        <div>
            <h3 className="text-xl font-bold text-white mb-4">Post-Quantum Readiness</h3>
            <p className="text-slate-400 leading-relaxed mb-4">
                The <code className="text-amber-300">BSTN\x06</code> header reserves algorithm-agility identifiers for NIST FIPS 203 (ML-KEM-768), FIPS 204 (ML-DSA-65), and FIPS 205 (SLH-DSA) without altering existing AES-256-GCM vault stability.
            </p>
        </div>
    </div>
);


const IntroContent = () => (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4">
        <Header icon={<Shield size={32} className="text-amber-400"/>} title="Welcome to Bastion Enclave" />
        <p className="text-lg text-slate-300 leading-relaxed">
            Bastion Enclave is a <strong>local-first browser vault</strong> built for users who prefer not to keep encrypted vaults on centralized servers. 
            All encryption, key derivation, and password calculation execute locally in your browser rather than on a Bastion backend.
        </p>
        <div className="grid md:grid-cols-2 gap-4">
            <FeatureCard 
                icon={<Wifi size={20} className="text-emerald-400"/>}
                title="Offline Execution"
                desc="Once the static bundle loads, encryption and recovery run locally with zero external API calls. Security still relies on your OS, browser integrity, and extensions."
            />
            <FeatureCard 
                icon={<Lock size={20} className="text-amber-400"/>}
                title="No Central Server"
                desc="There are no Bastion user accounts, servers, or telemetry pipelines. We cannot reset your password or recover lost local vaults."
            />
        </div>
    </div>
);

const StartContent = () => (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4">
        <Header icon={<Fingerprint size={32} className="text-emerald-400"/>} title="Getting Started" />
        
        <div className="space-y-6">
            <Step number={1} title="Create Your Master Identity">
                <p>When you launch Bastion Enclave, you create a new Vault. You will set a <strong>Master Password</strong>. This password unlocks your 256-bit Vault Master Key via Argon2id. Make it strong and store it safely.</p>
            </Step>
            <Step number={2} title="Download a Portable V6 Backup Kit">
                <p>Immediately after creating your vault, click <strong>Backup Kit</strong> in the vault sidebar. This text file contains your device-independent <code>BSTN\x06</code> encrypted backup. <strong>If you clear browser storage without a Backup Kit or recovery shares, your vault cannot be recovered.</strong></p>
            </Step>
            <Step number={3} title="Add Credentials">
                <p>Navigate to the "Logins" tab. Enter a Service Name (e.g., "github.com") and Username. Bastion Enclave deterministically derives a password from your vault seed, context, and credential version.</p>
            </Step>
        </div>
    </div>
);

const RecoveryContent = () => (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4">
        <Header icon={<FileKey size={32} className="text-blue-400"/>} title="Backup & Recovery" />
        <div className="p-6 bg-red-900/10 border border-red-500/20 rounded-none">
            <h3 className="font-bold text-red-400 mb-2 flex items-center gap-2"><AlertTriangle size={18} /> Critical Warning</h3>
            <p className="text-sm text-red-200/80 mb-4">
                There is no "Forgot Password" reset. If you lose your Master Password (and any enrolled hardware PRF authenticator) AND have no Backup Kit or Shamir recovery shares, your encrypted vault cannot be decrypted.
            </p>
            <div className="space-y-4">
                <h4 className="font-bold text-white text-sm uppercase tracking-wider">How to backup:</h4>
                <ol className="list-decimal list-inside text-sm text-slate-400 space-y-2">
                    <li>Click the <strong>Backup Kit</strong> button in the unlocked vault sidebar.</li>
                    <li>Save the exported file to offline storage (such as an encrypted USB drive).</li>
                    <li className="text-white">This file is a <strong>static snapshot</strong> of your vault at export time.</li>
                    <li className="text-amber-400 font-bold">Important: Portable Backup Kits do NOT auto-update. Download a fresh Backup Kit whenever you add or edit records.</li>
                </ol>
            </div>
        </div>

        <div className="bg-slate-900/50 rounded-none border border-white/5 overflow-hidden">
            <div className="p-6">
                <h3 className="font-bold text-white text-lg mb-2 flex items-center gap-2">
                    <Share2 size={20} className="text-emerald-400" />
                    Prime Field Sharing (Sharding)
                </h3>
                <p className="text-slate-400 text-sm leading-relaxed mb-4">
                    Bastion Enclave supports Shamir's Secret Sharing over a 256-bit prime field to split your 64-hex Master Seed into separated recovery shares.
                </p>
                <ul className="list-disc pl-5 space-y-2 text-sm text-slate-400">
                    <li><strong>Separated 2-of-3 Custody:</strong> Factor 1 (Device Share A) is encrypted locally under a non-extractable IndexedDB key; Factor 2 (Backup Share B) is printed/scanned offline via local QR; Factor 3 (Custodian Share C) is held externally.</li>
                    <li><strong>Portable V6 Backups:</strong> Backups use an explicit <code>EnvelopeMode.BACKUP</code> format encrypted directly under your password and Argon2id—zero dependency on the originating device.</li>
                    <li><strong>Verified Activation &amp; Revocation:</strong> Setup requires proof-of-custody verification before activation and supports epoch revocation.</li>
                </ul>
            </div>
        </div>
    </div>
);

const ChaosContent = () => (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4">
        <Header icon={<RefreshCw size={32} className="text-violet-400"/>} title="Chaos Engine" />
        <div className="bg-slate-900/50 rounded-none border border-white/5 overflow-hidden">
            <div className="p-6">
                <h3 className="font-bold text-white text-lg mb-2">The Concept</h3>
                <p className="text-slate-400 text-sm leading-relaxed">
                    Bastion Enclave deterministically computes service credentials from your vault seed, normalized service/username context, and explicit credential version.
                    <br/><br/>
                    Rotating a credential version derives an independent output while preserving the ability to look up historical versions when needed.
                </p>
            </div>
            <div className="p-6 bg-black/20 border-t border-white/5">
                <h3 className="font-bold text-amber-400 text-xs uppercase tracking-widest mb-4 flex items-center gap-2">
                    <Terminal size={14}/> Technical Specification (V6)
                </h3>
                <ul className="space-y-3 text-sm text-slate-500 font-mono">
                    <li className="flex gap-3"><ChevronRight size={14} className="shrink-0 mt-0.5"/><span>Algo: HKDF-SHA-256 (RFC 5869)</span></li>
                    <li className="flex gap-3"><ChevronRight size={14} className="shrink-0 mt-0.5"/><span>Context: &quot;BASTION_CREDENTIAL_V6::s(L):service|u(L):user|v:V|len:N|sym:B|ctr:C&quot;</span></li>
                    <li className="flex gap-3"><ChevronRight size={14} className="shrink-0 mt-0.5"/><span>Sampling: Unbiased Rejection Sampling</span></li>
                </ul>
            </div>
        </div>
    </div>
);

const LockerContent = () => (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4">
        <Header icon={<FileLock2 size={32} className="text-amber-400"/>} title="Bastion Locker" />
        <div className="space-y-4">
            <p className="text-slate-300 leading-relaxed">
                You can store files (documents, photos, keys) inside Bastion Enclave. When you drop a file into the Locker, 
                we encrypt it instantly. The file is turned into a <code>.bastion</code> file which looks like random noise to anyone else.
            </p>
            <ul className="space-y-3 text-sm text-slate-400">
                <li className="flex gap-2"><CheckCircle size={16} className="text-emerald-500"/> AES-256-GCM Encryption</li>
                <li className="flex gap-2"><CheckCircle size={16} className="text-emerald-500"/> Unique 256-bit Key Per File</li>
                <li className="flex gap-2"><CheckCircle size={16} className="text-emerald-500"/> Authenticated Integrity Checks</li>
            </ul>
        </div>
    </div>
);

const BreachContent = () => (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4">
        <Header icon={<ShieldAlert size={32} className="text-red-400"/>} title="Local Vault Audit" />
        
        <div className="p-6 bg-slate-800/50 rounded-none border border-white/5">
            <h3 className="font-bold text-white mb-4">Strict Offline Hygiene Checks</h3>
            <p className="text-sm text-slate-400 mb-6 leading-relaxed">
                To enforce Bastion&apos;s zero-egress policy (<code className="text-amber-300">IS_OFFLINE_ONLY = true</code>), V6 does <strong>not</strong> query external breach databases (including HaveIBeenPwned k-anonymity APIs). All password hygiene checks run strictly inside local browser memory.
            </p>
            
            <h3 className="font-bold text-white mb-4 mt-8">Local CLI Audit Filters</h3>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="bg-slate-900 p-4 rounded-none border border-white/5">
                    <div className="text-amber-400 font-bold text-xs uppercase mb-2">Filter 1</div>
                    <div className="text-white text-sm mb-1"><code>!weak</code> Length Check</div>
                    <div className="text-slate-500 text-xs">Flags generated credentials shorter than 12 characters locally without network calls.</div>
                </div>
                <div className="bg-slate-900 p-4 rounded-none border border-white/5">
                    <div className="text-amber-400 font-bold text-xs uppercase mb-2">Filter 2</div>
                    <div className="text-white text-sm mb-1"><code>!old</code> Rotation Age</div>
                    <div className="text-slate-500 text-xs">Identifies entries whose local <code>updatedAt</code> timestamp is older than 6 months.</div>
                </div>
                <div className="bg-slate-900 p-4 rounded-none border border-white/5">
                    <div className="text-amber-400 font-bold text-xs uppercase mb-2">Filter 3</div>
                    <div className="text-white text-sm mb-1">Versioned Rotation</div>
                    <div className="text-slate-500 text-xs">Incrementing an entry&apos;s version derives a fresh HKDF credential while keeping prior versions accessible.</div>
                </div>
            </div>
        </div>
    </div>
);

const ChangelogContent = () => (
    <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4">
        <Header icon={<History size={32} className="text-slate-400"/>} title="Protocol Changelog" />
        
        <div className="space-y-8">
            {/* V6 */}
            <div className="relative border-l-2 border-emerald-500 pl-6 pb-2">
                <div className="absolute -left-[9px] top-0 w-4 h-4 rounded-none bg-emerald-500 border-4 border-slate-950"></div>
                <h3 className="text-xl font-bold text-white mb-1 flex items-center gap-3">
                    Bastion Protocol V6 <span className="text-xs bg-emerald-500/20 text-emerald-300 px-2 py-0.5 rounded-none border border-emerald-500/30">ACTIVE</span>
                </h3>
                <div className="text-xs text-slate-500 font-mono mb-4">Scope: Argon2id + HKDF Hierarchy + Portable Backups + WebAuthn PRF</div>

                <div className="space-y-6 text-sm text-slate-400">
                    <div className="space-y-2">
                        <h4 className="text-white font-bold flex items-center gap-2"><Binary size={14} className="text-emerald-400"/> Key Hierarchy &amp; Authenticated Envelopes</h4>
                        <ul className="list-disc list-outside ml-4 space-y-1 text-slate-400 marker:text-slate-600">
                            <li>Replaced PBKDF2 with bounded Argon2id (64 MiB, t=3, p=1) and standardized <code>BSTN\x06</code> header AAD authentication.</li>
                            <li>Introduced 256-bit Vault Master Key (VMK) with HKDF-SHA-256 domain separation and portable device-independent backups.</li>
                            <li>Fixed credential rotation to incorporate version and length-prefixed context into HKDF derivation, plus historical version lookup.</li>
                            <li>Added optional WebAuthn PRF hardware-assisted unlock slots, external rollback anchors, offline QR recovery, and strict provenance verification.</li>
                        </ul>
                    </div>
                </div>
            </div>

            {/* V5 */}
            <div className="relative border-l-2 border-amber-500 pl-6 pb-2">
                <div className="absolute -left-[9px] top-0 w-4 h-4 rounded-none bg-amber-500 border-4 border-slate-950"></div>
                <h3 className="text-xl font-bold text-white mb-1 flex items-center gap-3">
                    Bastion Protocol V5 <span className="text-xs bg-amber-500/20 text-amber-300 px-2 py-0.5 rounded-none border border-amber-500/30">LEGACY MIGRATION</span>
                </h3>
                <div className="text-xs text-slate-500 font-mono mb-4">Epoch: 2026-03-23 • Scope: Legacy Vault Migration Support</div>

                <div className="space-y-6 text-sm text-slate-400">
                    <div className="space-y-2">
                        <h4 className="text-white font-bold flex items-center gap-2"><Terminal size={14} className="text-amber-400"/> Legacy Support</h4>
                        <ul className="list-disc list-outside ml-4 space-y-1 text-slate-400 marker:text-slate-600">
                            <li>Legacy V5 vaults remain readable for safe, verified round-trip migration into Sovereign-V6.</li>
                        </ul>
                    </div>
                </div>
            </div>
        </div>
    </div>
);

// --- HELPER COMPONENTS ---

const NavButton = ({active, onClick, icon, label}: {active: boolean, onClick: () => void, icon: React.ReactNode, label: string}) => (
    <button onClick={onClick} className={`flex items-center gap-2 px-4 py-2 w-full rounded-none text-sm font-medium transition-all ${active ? 'bg-amber-600/20 text-amber-400 border border-amber-500/30' : 'text-slate-400 hover:text-slate-200 hover:bg-white/5 border border-transparent'}`}>
        {icon} {label}
    </button>
);

const Header = ({ icon, title }: { icon: React.ReactNode, title: string }) => (
    <div className="flex items-center gap-4 border-b border-white/5 pb-6">
        <div className="p-3 bg-slate-900 rounded-none border border-white/10">
            {icon}
        </div>
        <h2 className="text-3xl font-bold text-white tracking-tight">{title}</h2>
    </div>
);

const FeatureCard = ({ icon, title, desc }: { icon: React.ReactNode, title: string, desc: string }) => (
    <div className="bg-slate-900/50 p-6 rounded-none border border-white/5">
        <div className="flex items-center gap-3 mb-3">
            <div className="p-2 bg-slate-800 rounded-none">
                {icon}
            </div>
            <h3 className="font-bold text-white">{title}</h3>
        </div>
        <p className="text-sm text-slate-400 leading-relaxed">{desc}</p>
    </div>
);

const Step = ({ number, title, children }: { number: number, title: string, children?: React.ReactNode }) => (
    <div className="flex gap-4">
        <div className="flex flex-col items-center">
            <div className="w-8 h-8 rounded-none bg-amber-600 flex items-center justify-center text-white font-bold text-sm shadow-lg shadow-amber-500/20">
                {number}
            </div>
            <div className="w-px h-full bg-amber-500/20 my-2"></div>
        </div>
        <div className="pb-8">
            <h4 className="text-white font-bold mb-2 text-lg">{title}</h4>
            <div className="text-slate-400 text-sm leading-relaxed space-y-2">
                {children}
            </div>
        </div>
    </div>
);


