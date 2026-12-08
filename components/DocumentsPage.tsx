import React, { useState } from 'react';
import { TopNav } from './TopNav';
import { Button } from './Button';
import { ShieldAlert, BookOpen, Fingerprint, ArrowRight, FileText, X, Terminal, Github, ShieldCheck } from 'lucide-react';
import { PublicPage } from '../types';

interface DocumentsPageProps {
  onNavigate: (page: PublicPage) => void;
}

const V6_ARCHITECTURE_SUMMARY = `
# Bastion Enclave Sovereign-V6 :: Cryptography & Threat Model

## Key Hierarchy
User Password -> Argon2id (64 MiB, t=3, p=1) -> HKDF-SHA-256 KEK -> AES-256-GCM Unwraps 256-bit VMK
WebAuthn PRF  -> HKDF-SHA-256 KEK -> AES-256-GCM Unwraps 256-bit VMK (Optional Second Route)

VMK -> HKDF-SHA-256:
  - VaultDataKey        (AES-256-GCM Vault Payload)
  - BackupWrapKey       (Device-Independent Portable Backups)
  - RecoveryKeyMaterial (Recovery Capsule Material)
  - DeviceKeyMaterial   (Device Trust Operations)
  - LockerKeyMaterial   (Per-file Resonance Key Wrapping)
  - AnchorMacKey        (External Rollback Anchor HMAC)

## Security Boundaries (Honest Assessment)
- Browser-profile IndexedDB and localStorage share the same browser profile origin.
  Rollback protection and non-extractable IndexedDB keys are best-effort browser defenses.
- Hardware-assisted security requires a WebAuthn PRF authenticator.
- Zero external network egress: zero CDN fonts, zero external QR APIs, zero JSONP feeds.
- JS Memory Limits: JavaScript runtimes cannot mlock memory or purge immutable strings prior to GC.
- Independent Audit Status: Verified via internal Vitest/KAT suite; not yet externally audited by a third-party firm.
`;

const DOCUMENTS = [
  {
    id: 'v6-spec',
    type: 'Protocol Spec',
    title: 'Sovereign-V6 Cryptographic Architecture & Remediation',
    description:
      'Complete technical specification of Bastion V6: Argon2id KDF, 256-bit VMK hierarchy, BSTN\\x06 AAD envelopes, independent recovery factors, and WebAuthn PRF.',
    date: 'June 2026',
    content: V6_ARCHITECTURE_SUMMARY,
    icon: <ShieldCheck size={32} className="text-emerald-400" />,
    featured: true,
    internal: true,
    link: '#',
  },
  {
    id: 'case-study-2024',
    type: 'Case Study',
    title: 'Password Manager Breaches and Security Failures 2015-2024',
    description:
      'Forensic analysis of major security incidents affecting centralized cloud-based password managers and hot-storage vaults.',
    date: 'February 2024',
    content: '',
    icon: <ShieldAlert size={32} className="text-red-400" />,
    featured: false,
    internal: false,
    link: 'https://www.academia.edu/150252055/Password_Manager_Breaches_and_Security_Failures_2015_2024?source=swp_share',
  },
];

export const DocumentsPage: React.FC<DocumentsPageProps> = ({ onNavigate }) => {
  const [viewingDoc, setViewingDoc] = useState<(typeof DOCUMENTS)[0] | null>(null);

  return (
    <div className="min-h-screen flex flex-col relative overflow-hidden bg-slate-950 font-sans text-slate-200">
      {/* Shared Offline Background (zero external images) */}
      <div className="fixed inset-0 z-0 pointer-events-none">
        <div className="absolute inset-0 bg-grid opacity-20"></div>
        <div className="absolute -top-[20%] -left-[10%] w-[70%] h-[70%] bg-blue-900/10 rounded-none blur-[120px] animate-pulse"></div>
        <div className="absolute top-[40%] right-[0%] w-[50%] h-[60%] bg-amber-900/10 rounded-none blur-[100px]"></div>
        <div className="absolute inset-0 opacity-30" style={{ background: 'radial-gradient(circle at center, transparent 0%, #020617 100%)' }}></div>
      </div>

      <TopNav active="documents" onNavigate={onNavigate} />

      <div className="relative z-10 flex-1 w-full max-w-6xl mx-auto p-6 pt-32 pb-12">
        <div className="text-center mb-16 animate-in fade-in slide-in-from-bottom-4 relative">
          <div className="w-16 h-16 bg-blue-500/10 rounded-none flex items-center justify-center mx-auto mb-6 border border-blue-500/20 shadow-[0_0_30px_-5px_rgba(59,130,246,0.3)] mt-8">
            <BookOpen size={32} className="text-blue-400" />
          </div>
          <h1 className="text-4xl md:text-5xl font-black text-white tracking-tight mb-4">
            Protocol Research & Specs
          </h1>
          <p className="text-lg text-slate-400 max-w-2xl mx-auto leading-relaxed pb-8">
            Offline cryptographic specifications, threat models, and independent security research.
          </p>
        </div>

        <div className="space-y-8">
          {DOCUMENTS.map((doc) => (
            <div
              key={doc.id}
              className={`group relative overflow-hidden rounded-none border transition-all duration-300 ${
                doc.featured
                  ? 'bg-slate-900/60 border-amber-500/30 shadow-2xl shadow-amber-500/10'
                  : 'bg-slate-900/40 border-white/5 hover:border-white/10'
              }`}
            >
              <div className="flex flex-col md:flex-row gap-8 p-8 md:p-10 relative z-10">
                <div className="shrink-0">
                  <div className={`w-20 h-20 rounded-none flex items-center justify-center border shadow-inner ${doc.featured ? 'bg-slate-800 border-white/10' : 'bg-slate-950 border-white/5'}`}>
                    {doc.icon}
                  </div>
                </div>

                <div className="flex-1 space-y-4">
                  <div className="flex items-center gap-3 text-xs font-bold uppercase tracking-widest">
                    <span className={`px-3 py-1 rounded-none ${doc.featured ? 'bg-amber-500 text-white' : 'bg-slate-800 text-slate-400'}`}>
                      {doc.type}
                    </span>
                    <span className="text-slate-500">• {doc.date}</span>
                  </div>

                  <h2 className="text-2xl md:text-3xl font-bold text-white leading-tight group-hover:text-amber-200 transition-colors">
                    {doc.title}
                  </h2>

                  <p className="text-slate-400 text-lg leading-relaxed max-w-3xl">
                    {doc.description}
                  </p>

                  <div className="pt-4">
                    {doc.internal ? (
                      <Button variant="primary" className="group/btn" onClick={() => setViewingDoc(doc)}>
                        Read Specification
                        <ArrowRight size={18} className="group-hover/btn:translate-x-1 transition-transform" />
                      </Button>
                    ) : (
                      <a
                        href={doc.link}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-2 px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 text-sm font-medium border border-white/10 transition-colors"
                      >
                        Read External Paper <ArrowRight size={16} />
                      </a>
                    )}
                  </div>
                </div>
              </div>
            </div>
          ))}
        </div>

        <div className="mt-16 p-8 rounded-none bg-slate-900/30 border border-white/5 flex flex-col md:flex-row items-center justify-between gap-6">
          <div className="flex items-center gap-6">
            <div className="p-4 bg-slate-800 rounded-none">
              <Fingerprint size={24} className="text-slate-400" />
            </div>
            <div>
              <h3 className="font-bold text-white text-lg">Contribute</h3>
              <p className="text-slate-400 text-sm">Submit security findings, test vectors, or code improvements.</p>
            </div>
          </div>
          <a
            href="https://github.com/imkevinchasse/Bastion-Enclave"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-2 px-6 py-3 rounded-none bg-slate-800 hover:bg-slate-700 text-white font-medium transition-colors"
          >
            <Github size={18} /> Source Repository
          </a>
        </div>
      </div>

      {viewingDoc && (
        <div className="fixed inset-0 z-[100] flex items-center justify-center p-4">
          <div className="absolute inset-0 bg-slate-950/90 backdrop-blur-md animate-in fade-in" onClick={() => setViewingDoc(null)}></div>
          <div className="bg-slate-900 border border-white/10 rounded-none w-full max-w-4xl h-[85vh] relative z-10 flex flex-col shadow-2xl animate-in zoom-in-95">
            <div className="flex items-center justify-between p-6 border-b border-white/5 bg-slate-950/50 rounded-none">
              <div className="flex items-center gap-4">
                <div className="p-2 bg-amber-500/10 rounded-none text-amber-400 border border-amber-500/20">
                  <FileText size={20} />
                </div>
                <div>
                  <h3 className="font-bold text-white">{viewingDoc.title}</h3>
                  <div className="flex items-center gap-2 text-xs text-slate-500 font-mono">
                    <Terminal size={10} /> {viewingDoc.id.toUpperCase()}
                  </div>
                </div>
              </div>
              <button onClick={() => setViewingDoc(null)} className="p-2 text-slate-500 hover:text-white hover:bg-white/10 rounded-none transition-colors">
                <X size={20} />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-8 custom-scrollbar">
              <pre className="whitespace-pre-wrap font-mono text-sm leading-relaxed text-slate-300">
                {viewingDoc.content}
              </pre>
            </div>

            <div className="p-4 bg-slate-950/50 border-t border-white/5 rounded-none flex justify-between items-center text-xs text-slate-500 font-mono">
              <div>PROTOCOL: SOVEREIGN-V6</div>
              <div>OFFLINE_BUNDLE</div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
