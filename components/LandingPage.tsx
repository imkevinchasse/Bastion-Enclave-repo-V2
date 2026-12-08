
import React, { useState, useEffect } from 'react';
import { TopNav } from './TopNav';
import { LandingFeatures } from './LandingFeatures';
import { Button } from './Button';
import { BrandLogo } from './BrandLogo';
import { ArrowRight, Zap, HardDrive, FileJson, Binary, Shield, ServerOff, Scaling, Terminal, Database, Anchor, RefreshCw, CheckCircle, GitFork } from 'lucide-react';
import { PublicPage } from '../types';
import { ProvenanceService, ProvenanceReport } from '../services/provenance';

interface LandingPageProps {
  onNavigate: (page: PublicPage) => void;
}

const DEMO_STAGES = {
    'input': {
        icon: <FileJson size={20} />,
        label: 'Session Memory',
        desc: 'Plaintext lives in unlocked JS session memory only',
        color: 'text-slate-400',
        borderColor: 'border-slate-500',
        bg: 'bg-slate-500/10',
        code: `{
  "id": "vault_entry_8f92a",
  "service": "github.com",
  "username": "developer@bastion.os",
  "password": "derived-on-demand-via-hkdf",
  "protocol": "SOVEREIGN_V6"
}`
    },
    'process': {
        icon: <Binary size={20} />,
        label: 'Argon2id + HKDF Hierarchy',
        desc: 'Memory-Hard Key Derivation (V6 Standard)',
        color: 'text-amber-400',
        borderColor: 'border-amber-500',
        bg: 'bg-amber-500/10',
        code: `// Sovereign-V6: RFC 9106 Argon2id -> HKDF -> 256-bit VMK
const pdk = await argon2id({
  password: userInput,
  salt: slot.salt,
  parallelism: 1,
  iterations: 3,
  memorySize: 65536, // 64 MiB RAM cost (bounded on import)
  hashLength: 32
});
const kek = await hkdfSha256(pdk, slot.salt, "BASTION_V6_KEK_ARGON2");
const vmk = await unwrapVaultMasterKey(kek, slot);
const vaultKey = await hkdfSha256(vmk, vaultSalt, "BASTION_V6_VAULT_DATA_KEY");`
    },
    'chaos': {
        icon: <RefreshCw size={20} />,
        label: 'Chaos Engine V6',
        desc: 'Version-Separated HKDF + Rejection Sampling',
        color: 'text-orange-400',
        borderColor: 'border-orange-500',
        bg: 'bg-orange-500/10',
        code: `// Chaos V6: Domain-Separated HKDF-SHA-256 + Rejection Sampling
const info = "BASTION_CREDENTIAL_V6::" +
  "s(" + service.length + "):" + service +
  "|u(" + user.length + "):" + user +
  "|v:" + version + "|len:" + length;
const flux = await hkdfSha256(seed, "BASTION_CREDENTIAL_SALT_V6", info);

// Zero-Bias Rejection Sampling Loop
while (out.length < length) {
  const byte = flux[i++];
  if (byte < limit) out += charset[byte % charset.length];
}`
    },
    'storage': {
        icon: <HardDrive size={20} />,
        label: 'Authenticated Envelope',
        desc: 'AES-256-GCM ciphertext + AAD-signed BSTN\\x06 header',
        color: 'text-emerald-400',
        borderColor: 'border-emerald-500',
        bg: 'bg-emerald-500/10',
        code: `// Unencrypted but AAD-Authenticated Header: "BSTN\\x06"
[0x42, 0x53, 0x54, 0x4E, 0x06] + KDF params, vaultId, generation, KeySlots

// Encrypted Payload (AES-256-GCM over full header AAD)
IV:     [12-byte CSPRNG nonce]
TAG:    [16-byte GCM auth tag]
CIPHER: [Framed Encrypted Vault State]

// NETWORK EGRESS: ZERO (Browser localStorage / IndexedDB / File Export)`
    }
};

const COMPARISON_DATA = [
    { feature: "Primary Storage Location", bastion: "Browser Storage + Local Files", lp: "Cloud (Central)", bw: "Cloud (Central)", op: "Cloud (Central)", kp: "Local File (Device)" },
    { feature: "Password Logic", bastion: "Deterministic HKDF + Vault", lp: "Random (Synced)", bw: "Random (Synced)", op: "Random (Synced)", kp: "Random (Local DB)" },
    { feature: "KDF / Hashing Hardness", bastion: "Argon2id (64 MiB default)", lp: "PBKDF2-SHA256", bw: "PBKDF2 or Argon2id (selectable)", op: "PBKDF2 + 128-bit Secret Key", kp: "Argon2id / AES-KDF (KDBX4)" },
    { feature: "Key Hierarchy & Envelope", bastion: "256-bit VMK + HKDF + AAD", lp: "Account Wrap", bw: "Master Key + Org Keys", op: "Secret Key + SRP", kp: "KDBX4 Header Auth" },
    { feature: "Threat Boundary & Trade-offs", bastion: "No server target; bound to browser origin & profile", lp: "Central server target; native apps", bw: "Central server target; native apps", op: "Central server target; native apps", kp: "Native OS process; no browser XSS surface" }
];

export const LandingPage: React.FC<LandingPageProps> = ({ onNavigate }) => {
  const [activeStage, setActiveStage] = useState<'input' | 'process' | 'chaos' | 'storage'>('input');
  const [provenance, setProvenance] = useState<ProvenanceReport | null>(null);
  
  const currentDemo = DEMO_STAGES[activeStage];

  useEffect(() => {
      ProvenanceService.verify().then(setProvenance);
  }, []);

  return (
    <div className="min-h-screen flex flex-col relative overflow-hidden bg-slate-950 font-sans text-slate-200">
        
        {/* Dynamic Space Background */}
        <div className="fixed inset-0 z-0 pointer-events-none">
            <div className="absolute inset-0 bg-[url('data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iMjAiIGhlaWdodD0iMjAiIHhtbG5zPSJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyI+PGNpcmNsZSBjeD0iMSIgY3k9IjEiIHI9IjEiIGZpbGw9InJnYmEoMjU1LDI1NSwyNTUsMC4wNSkiLz48L3N2Zz4=')] opacity-50"></div>
            <div className="absolute -top-[20%] -left-[10%] w-[70%] h-[70%] bg-amber-900/10 rounded-none blur-[120px] animate-pulse"></div>
            <div className="absolute top-[40%] right-[0%] w-[50%] h-[60%] bg-orange-900/10 rounded-none blur-[100px]"></div>
            <div className="absolute inset-0 opacity-60" style={{background: 'radial-gradient(circle at center, transparent 0%, #0a0a0c 100%)'}}></div>
        </div>

        <TopNav active="landing" onNavigate={onNavigate} />

        <div className="relative z-10 flex-1 w-full overflow-y-auto">
            
            {/* 1. HERO SECTION */}
            <div className="max-w-7xl mx-auto px-6 pt-32 pb-20 flex flex-col-reverse lg:flex-row items-center gap-12 lg:gap-24">
                <div className="flex-1 text-center lg:text-left space-y-8 animate-in fade-in slide-in-from-left-8 duration-700">
                        <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-900/80 border border-indigo-500/20 text-indigo-400 text-[11px] font-mono uppercase tracking-widest backdrop-blur-sm">
                        <span className="w-1.5 h-1.5 rounded-full bg-indigo-500 animate-pulse shadow-[0_0_8px_rgba(99,102,241,0.8)]"></span>
                        Protocol V6 Active
                    </div>
                    
                    <h1 className="text-5xl md:text-7xl font-sans font-bold text-slate-100 tracking-tight leading-[1.05]">
                        The Cloud is Compromised. <br/>
                        <span className="text-transparent bg-clip-text bg-gradient-to-r from-indigo-400 to-indigo-600">
                            Go Sovereign.
                        </span>
                    </h1>
                    
                    <p className="text-lg text-slate-400 font-sans leading-relaxed max-w-2xl mx-auto lg:mx-0">
                        Bastion Enclave replaces centralized trust with verifiable cryptography.
                        Every credential is derived on demand using memory-hard functions and deterministic context.
                        Execution is local. Keys are never transmitted.
                        There is no central vault to breach.
                    </p>
                    
                    <div className="flex flex-col sm:flex-row items-center gap-4 justify-center lg:justify-start pt-4">
                        <Button size="lg" onClick={() => onNavigate('auth')} className="w-full sm:w-auto h-12 text-sm px-8 bg-indigo-600 hover:bg-indigo-500 text-white font-semibold border-none rounded-lg">
                            Enter Vault <ArrowRight size={16} />
                        </Button>
                    </div>
                </div>

                <div className="flex-1 flex justify-center animate-in fade-in zoom-in-95 duration-1000">
                    <div className="relative">
                        <div className="absolute inset-0 bg-indigo-500/20 blur-[100px] rounded-full"></div>
                        <BrandLogo size={320} animated={true} className="text-indigo-500 relative z-10" />
                    </div>
                </div>
            </div>

            {/* 2. CORE VALUE PROP (Features) */}
            <div className="bg-slate-900/30 border-y border-slate-800 backdrop-blur-sm">
                <div className="max-w-7xl mx-auto px-6 py-24">
                    <LandingFeatures />
                </div>
            </div>

            {/* 3. ARCHITECTURE & SECURITY */}
            <div className="max-w-7xl mx-auto px-6 py-24">
                <div className="glass-card rounded-2xl overflow-hidden relative shadow-2xl">
                    <div className="absolute top-0 right-0 p-32 bg-indigo-500/10 rounded-full blur-3xl"></div>
                    
                    <div className="grid lg:grid-cols-2 gap-12 p-8 lg:p-16 items-start">
                        <div className="space-y-8">
                            <h2 className="text-3xl md:text-4xl font-sans font-bold text-slate-100 tracking-tight">Trust No One. Not Even Us.</h2>
                            <p className="text-base font-sans text-slate-400 leading-relaxed">
                                Most password managers store encrypted vaults on centralized infrastructure.
                                This creates high-value aggregation targets.
                                Bastion removes this layer entirely.
                                Vault operations execute locally. There is no central database to attack.
                                <br/><br/>
                                Security is distributed across independent clients rather than concentrated in shared infrastructure.
                            </p>
                            
                            {/* Interactive Pipeline Triggers */}
                            <div className="flex flex-col gap-3">
                                <button 
                                    onClick={() => setActiveStage('input')}
                                    className={`flex items-center gap-4 p-4 rounded-xl border transition-all text-left group ${activeStage === 'input' ? 'bg-slate-800/80 border-slate-600 shadow-sm' : 'bg-slate-950/50 border-slate-800/50 hover:border-slate-700 hover:bg-slate-900/50'}`}
                                >
                                    <div className={`p-3 rounded-lg ${activeStage === 'input' ? 'bg-slate-700 text-slate-200' : 'bg-slate-900 text-slate-500'}`}>
                                        <FileJson size={20}/>
                                    </div>
                                    <div>
                                        <h4 className={`font-sans font-semibold text-sm ${activeStage === 'input' ? 'text-slate-200' : 'text-slate-400'}`}>1. Unlocked Session Memory</h4>
                                        <p className="text-xs font-sans text-slate-500 mt-0.5">Held in browser memory while unlocked (byte buffers zeroed on lock).</p>
                                    </div>
                                    <ArrowRight className={`ml-auto ${activeStage === 'input' ? 'text-slate-400' : 'text-slate-700'} group-hover:translate-x-1 transition-transform`} size={16} />
                                </button>

                                <button 
                                    onClick={() => setActiveStage('process')}
                                    className={`flex items-center gap-4 p-4 rounded-sm border transition-all text-left group ${activeStage === 'process' ? 'bg-indigo-500/10 border-indigo-500/50 shadow-sm' : 'bg-slate-950/50 border-slate-800/50 hover:border-slate-700 hover:bg-slate-900/50'}`}
                                >
                                    <div className={`p-3 rounded-sm ${activeStage === 'process' ? 'bg-indigo-500/20 text-indigo-400' : 'bg-slate-900 text-slate-500'}`}>
                                        <Zap size={20}/>
                                    </div>
                                    <div>
                                        <h4 className={`font-sans font-semibold text-sm ${activeStage === 'process' ? 'text-indigo-400' : 'text-slate-400'}`}>2. Argon2id + HKDF Hierarchy</h4>
                                        <p className="text-xs font-sans text-slate-500 mt-0.5">V6 Protocol: Memory-hard key wrapping.</p>
                                    </div>
                                    <ArrowRight className={`ml-auto ${activeStage === 'process' ? 'text-indigo-500' : 'text-slate-700'} group-hover:translate-x-1 transition-transform`} size={16} />
                                </button>

                                <button 
                                    onClick={() => setActiveStage('chaos')}
                                    className={`flex items-center gap-4 p-4 rounded-sm border transition-all text-left group ${activeStage === 'chaos' ? 'bg-orange-500/10 border-orange-500/50 shadow-sm' : 'bg-slate-950/50 border-slate-800/50 hover:border-slate-700 hover:bg-slate-900/50'}`}
                                >
                                    <div className={`p-3 rounded-sm ${activeStage === 'chaos' ? 'bg-orange-500/20 text-orange-400' : 'bg-slate-900 text-slate-500'}`}>
                                        <RefreshCw size={20}/>
                                    </div>
                                    <div>
                                        <h4 className={`font-sans font-semibold text-sm ${activeStage === 'chaos' ? 'text-orange-400' : 'text-slate-400'}`}>3. Chaos Engine V6</h4>
                                        <p className="text-xs font-sans text-slate-500 mt-0.5">Versioned HKDF-SHA-256 derivation.</p>
                                    </div>
                                    <ArrowRight className={`ml-auto ${activeStage === 'chaos' ? 'text-orange-500' : 'text-slate-700'} group-hover:translate-x-1 transition-transform`} size={16} />
                                </button>

                                <button 
                                    onClick={() => setActiveStage('storage')}
                                    className={`flex items-center gap-4 p-4 rounded-sm border transition-all text-left group ${activeStage === 'storage' ? 'bg-emerald-500/10 border-emerald-500/50 shadow-sm' : 'bg-slate-950/50 border-slate-800/50 hover:border-slate-700 hover:bg-slate-900/50'}`}
                                >
                                    <div className={`p-3 rounded-sm ${activeStage === 'storage' ? 'bg-emerald-500/20 text-emerald-400' : 'bg-slate-900 text-slate-500'}`}>
                                        <HardDrive size={20}/>
                                    </div>
                                    <div>
                                        <h4 className={`font-sans font-semibold text-sm ${activeStage === 'storage' ? 'text-emerald-400' : 'text-slate-400'}`}>4. Authenticated Storage</h4>
                                        <p className="text-xs font-sans text-slate-500 mt-0.5">Encrypted payload on disk; envelope header signed via AAD.</p>
                                    </div>
                                    <ArrowRight className={`ml-auto ${activeStage === 'storage' ? 'text-emerald-500' : 'text-slate-700'} group-hover:translate-x-1 transition-transform`} size={16} />
                                </button>
                            </div>
                        </div>
                        
                        {/* Interactive Code Display */}
                        <div className="relative h-full min-h-[500px] flex flex-col bg-[#0d0d12] rounded-sm border border-slate-800/80 shadow-2xl overflow-hidden">
                            {/* Window Header */}
                            <div className="flex items-center gap-2 px-4 py-3 bg-slate-900/80 border-b border-slate-800/80">
                                <div className="flex gap-1.5">
                                    <div className="w-3 h-3 rounded-full bg-slate-700"></div>
                                    <div className="w-3 h-3 rounded-full bg-slate-700"></div>
                                    <div className="w-3 h-3 rounded-full bg-slate-700"></div>
                                </div>
                                <div className="flex-1 text-center font-mono text-[11px] text-slate-500 tracking-wider">
                                    bastion_runtime_env
                                </div>
                            </div>

                            {/* Content */}
                            <div className="flex-1 p-6 font-mono text-xs overflow-auto custom-scrollbar relative">
                                <div className={`absolute top-0 right-0 p-24 ${currentDemo.bg} blur-[80px] rounded-none opacity-20 transition-colors duration-500`}></div>
                                
                                <div className="relative z-10 animate-in fade-in zoom-in-95 duration-300" key={activeStage}>
                                    <div className={`inline-flex items-center gap-2 mb-4 px-3 py-1 rounded-none border ${currentDemo.borderColor} ${currentDemo.bg} ${currentDemo.color} text-[10px] font-bold uppercase tracking-widest`}>
                                        {currentDemo.icon} {currentDemo.label}
                                    </div>
                                    <div className="text-slate-500 mb-6 border-l-2 border-slate-800 pl-3 italic">
                                        // {currentDemo.desc}
                                    </div>
                                    <pre className="text-slate-300 leading-relaxed whitespace-pre-wrap break-all">
                                        {currentDemo.code}
                                    </pre>
                                </div>
                            </div>

                            {/* Status Footer */}
                            <div className="px-4 py-2 bg-slate-900 border-t border-slate-800 text-[10px] font-mono flex justify-between text-slate-500 uppercase tracking-widest">
                                <span>UTF-8</span>
                                <span>{activeStage === 'storage' ? 'ENCRYPTED' : activeStage === 'process' ? 'PROCESSING' : activeStage === 'chaos' ? 'COMPUTING' : 'PLAINTEXT'}</span>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            {/* 4. PROBLEM / SOLUTION */}
            <div className="bg-slate-900/30 border-y border-slate-800/50">
                <div className="max-w-7xl mx-auto px-6 py-24 grid lg:grid-cols-2 gap-16">
                    <div className="space-y-6">
                        <div className="text-orange-500 font-mono font-semibold text-[11px] uppercase tracking-widest flex items-center gap-2">
                            <ServerOff size={14} /> The Risk
                        </div>
                        <h2 className="text-3xl font-sans font-bold text-slate-100 tracking-tight">Centralization is Vulnerability</h2>
                        <p className="text-base font-sans text-slate-400 leading-relaxed">
                            When 50 million passwords are stored on one server, it becomes the ultimate target for nation-state actors. 
                            If that server falls, encryption is the only defense—and history shows that metadata leaks, weak PBKDF2 iterations, and operational errors often render server-side encryption moot.
                        </p>
                    </div>
                    <div className="space-y-6">
                         <div className="text-emerald-500 font-mono font-semibold text-[11px] uppercase tracking-widest flex items-center gap-2">
                             <Shield size={14} /> The Solution
                         </div>
                         <h2 className="text-3xl font-sans font-bold text-slate-100 tracking-tight">Local-First Sovereignty</h2>
                         <p className="text-base font-sans text-slate-400 leading-relaxed">
                            Bastion Enclave removes the central server from the trust chain. By keeping encrypted vaults local, there is no shared database to breach.
                            Compromising a user requires targeting their individual device, browser profile, or runtime rather than one aggregated backend.
                         </p>
                    </div>
                </div>
            </div>

            {/* 5. ARCHITECTURAL COMPARISON */}
            <div className="max-w-7xl mx-auto px-6 py-24">
                <div className="text-center mb-16 space-y-4">
                    <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-none bg-slate-900/80 border border-slate-800 text-slate-400 text-[11px] font-mono uppercase tracking-widest">
                        <Database size={14} className="text-amber-500" /> Architecture Comparison
                    </div>
                    <h2 className="text-3xl md:text-5xl font-sans font-bold text-slate-100 tracking-tight">Local-First Trade-Offs</h2>
                    <p className="text-slate-400 font-sans text-lg max-w-2xl mx-auto">
                        Compare Bastion&apos;s offline browser vault and its explicit threat boundaries against cloud-synced and native password managers.
                    </p>
                </div>

                <div className="overflow-x-auto pb-6">
                    <div className="min-w-[1000px]">
                        <div className="grid grid-cols-[1.5fr_1fr_1fr_1fr_1fr_1fr] gap-4 mb-4 px-4">
                            <div className="font-mono font-semibold text-[11px] text-slate-500 uppercase tracking-widest py-4">Architecture</div>
                            <div className="font-mono font-bold text-xs text-amber-500 uppercase tracking-widest py-2 flex flex-col items-center justify-center bg-amber-500/10 border border-amber-500/30 rounded-none">
                                <BrandLogo size={20} className="mb-2" />
                                Bastion
                            </div>
                            <div className="font-mono font-semibold text-[11px] text-slate-500 uppercase tracking-widest py-4 text-center">LastPass</div>
                            <div className="font-mono font-semibold text-[11px] text-slate-500 uppercase tracking-widest py-4 text-center">Bitwarden</div>
                            <div className="font-mono font-semibold text-[11px] text-slate-500 uppercase tracking-widest py-4 text-center">1Password</div>
                            <div className="font-mono font-semibold text-[11px] text-slate-500 uppercase tracking-widest py-4 text-center">KeePass</div>
                        </div>

                        <div className="space-y-2">
                            {COMPARISON_DATA.map((row, idx) => (
                                <div key={idx} className="grid grid-cols-[1.5fr_1fr_1fr_1fr_1fr_1fr] gap-4 items-center p-4 rounded-none hover:bg-slate-900/80 transition-colors border border-transparent hover:border-slate-800">
                                    <div className="font-sans font-medium text-slate-300 text-sm">{row.feature}</div>
                                    
                                    {/* Bastion Column */}
                                    <div className="text-center font-mono font-bold text-amber-500 text-[11px] uppercase tracking-widest bg-amber-500/5 py-3 rounded-none border border-amber-500/20">
                                        {row.bastion}
                                    </div>
                                    
                                    <div className="text-center font-sans text-xs text-slate-400">{row.lp}</div>
                                    <div className="text-center font-sans text-xs text-slate-400">{row.bw}</div>
                                    <div className="text-center font-sans text-xs text-slate-400">{row.op}</div>
                                    <div className="text-center font-sans text-xs text-slate-400">{row.kp}</div>
                                </div>
                            ))}
                        </div>
                    </div>
                </div>
            </div>

            {/* 6. ARCHITECTURE & HONEST BOUNDARIES */}
            <div className="max-w-7xl mx-auto px-6 py-24 border-t border-slate-800/50">
                <div className="grid md:grid-cols-3 gap-8">
                    <div className="bg-slate-900/50 p-8 rounded-none border border-slate-800 hover:border-amber-500/30 transition-colors shadow-lg">
                        <Anchor size={28} className="text-amber-500 mb-6" />
                        <h3 className="text-xl font-sans font-bold text-slate-100 tracking-tight mb-3">Local Locker Storage</h3>
                        <p className="text-slate-400 font-sans text-sm leading-relaxed">
                            Files sealed in the Locker are encrypted per file with AES-256-GCM into standalone <code className="text-slate-300">.bastion</code> artifacts. File keys stay wrapped inside your vault, with zero cloud uploads or background sync.
                        </p>
                    </div>
                    <div className="bg-slate-900/50 p-8 rounded-none border border-slate-800 hover:border-orange-500/30 transition-colors shadow-lg">
                        <Terminal size={28} className="text-orange-500 mb-6" />
                        <h3 className="text-xl font-sans font-bold text-slate-100 tracking-tight mb-3">Portable V6 Recovery</h3>
                        <p className="text-slate-400 font-sans text-sm leading-relaxed">
                            Backups export in an explicit device-independent <code className="text-slate-300">BSTN\x06</code> backup envelope encrypted with Argon2id—zero dependency on the originating browser profile. Optional WebAuthn PRF slots and 2-of-3 Shamir shares add hardware or split-custody recovery.
                        </p>
                    </div>
                    <div className="bg-slate-900/50 p-8 rounded-none border border-slate-800 hover:border-emerald-500/30 transition-colors shadow-lg">
                        <Shield size={28} className="text-emerald-500 mb-6" />
                        <h3 className="text-xl font-sans font-bold text-slate-100 tracking-tight mb-3">Honest Threat Boundaries</h3>
                        <p className="text-slate-400 font-sans text-sm leading-relaxed">
                            Browser <code className="text-slate-300">localStorage</code> and IndexedDB share one profile boundary, so rollback anchors are best-effort against local filesystem tampering. JavaScript cannot <code className="text-slate-300">mlock</code> heap memory, and this codebase has not yet undergone a third-party audit.
                        </p>
                    </div>
                </div>
            </div>

            {/* 7. CTA */}
            <div className="relative py-32 px-6 overflow-hidden">
                <div className="absolute inset-0 bg-amber-900/5"></div>
                <div className="absolute inset-0 bg-gradient-to-b from-slate-950 via-transparent to-slate-950"></div>
                
                <div className="max-w-4xl mx-auto text-center relative z-10 space-y-8">
                    <h2 className="text-4xl md:text-5xl font-sans font-bold text-slate-100 tracking-tight">
                        Take Back Your Digital Sovereignty
                    </h2>
                    <p className="text-lg font-sans text-slate-400 leading-relaxed max-w-2xl mx-auto">
                        Run an offline-first vault directly in your browser. Inspect the cryptography, export portable V6 Backup Kits, and keep custody of your own keys.
                    </p>
                    <div className="flex flex-col sm:flex-row justify-center gap-4">
                        <a 
                            href="https://donate.stripe.com/eVq3cwceX02x4Jufrx1VK00" 
                            target="_blank" 
                            rel="noopener noreferrer" 
                            className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-8 py-3 text-sm font-sans font-semibold rounded-none bg-slate-200 text-slate-900 hover:bg-white transition-all h-12"
                        >
                            Support Project
                        </a>
                        <Button size="lg" variant="secondary" className="h-12 px-10 text-sm rounded-none border-slate-700 hover:bg-slate-800 text-slate-300" onClick={() => onNavigate('auth')}>
                            Launch Web App
                        </Button>
                    </div>
                </div>
            </div>

            {/* FOOTER */}
            <div className="border-t border-slate-800 bg-slate-950 py-12 px-6">
                <div className="max-w-7xl mx-auto flex flex-col md:flex-row justify-between items-center gap-6">
                    <div className="flex items-center gap-2 opacity-50 text-slate-500">
                        <BrandLogo size={20} />
                        <span className="font-mono font-bold text-xs uppercase tracking-widest">Bastion Enclave</span>
                    </div>
                    <div className="text-sm text-slate-500 font-mono text-center md:text-right">
                        <div className="text-[10px] uppercase tracking-widest">© 2024–2026 BASTION ENCLAVE • OPEN SOURCE PROTOCOL</div>
                        <div className="text-[9px] mt-1 opacity-60 uppercase tracking-widest">NO THIRD-PARTY ANALYTICS. NO TRACKING COOKIES.</div>
                        {provenance && (
                            <div
                                className={`text-[9px] mt-2 flex items-center justify-center md:justify-end gap-1 uppercase tracking-widest ${provenance.verified ? 'text-emerald-500' : 'text-amber-500'}`}
                                title={provenance.details}
                            >
                                {provenance.verified ? <CheckCircle size={10} /> : <GitFork size={10} />}
                                {provenance.status === 'OFFICIAL' && provenance.verified
                                  ? 'OFFICIAL SIGNED BUILD'
                                  : provenance.status === 'INVALID'
                                  ? 'INVALID SIGNATURE'
                                  : 'UNVERIFIED SOURCE BUILD'}
                            </div>
                        )}
                    </div>
                </div>
            </div>
        </div>
    </div>
  );
};
