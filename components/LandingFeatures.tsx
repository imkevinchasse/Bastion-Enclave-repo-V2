
import React, { useState } from 'react';
import { Archive, Atom, Activity, Lock, FileCode2, Zap, X, Terminal, ShieldCheck, Database, FileKey, Share2, Bot, Workflow, Award } from 'lucide-react';

// --- DATA STRUCTURES ---

const FEATURES = [
  {
    id: 'chaos',
    icon: <Atom size={28} className="text-amber-500" />,
    title: "Chaos Engine V6",
    short: "Version-separated, deterministic password computation via HKDF-SHA-256.",
    specs: ["HKDF-SHA-256", "REJECTION SAMPLING", "DOMAIN SEPARATION"]
  },
  {
    id: 'locker',
    icon: <Archive size={28} className="text-orange-500" />,
    title: "Bastion Vault & Locker",
    short: "Authenticated BSTN\\x06 AAD envelopes with Argon2id and a 256-bit VMK hierarchy.",
    specs: ["ARGON2ID", "AES-256-GCM", "AAD ENVELOPE"]
  },
  {
    id: 'identity',
    icon: <Award size={28} className="text-emerald-500" />,
    title: "Hardware & Key Hierarchy",
    short: "256-bit Vault Master Key with HKDF domain keys and optional WebAuthn PRF.",
    specs: ["256-BIT VMK", "WEBAUTHN PRF", "ROLLBACK ANCHOR"]
  },
  {
    id: 'sharding',
    icon: <Share2 size={28} className="text-emerald-500" />,
    title: "Prime Field Sharing",
    short: "Cryptographically split recovery factors over GF(p) with separated custody.",
    specs: ["SHAMIR SECRET SHARING", "FINITE FIELD (Fp)", "FACTOR SEPARATION"]
  }
];

const GLOSSARY: Record<string, { title: string, body: string }> = {
    "ARGON2ID": {
        title: "Argon2id Key Derivation",
        body: "The winner of the Password Hashing Competition (PHC). Unlike older PBKDF2 approaches, Argon2id is memory-hard (64 MiB RFC 9106 baseline with strict upper bounds on import), resisting GPU and ASIC brute-force attacks."
    },
    "HKDF-SHA-256": {
        title: "HKDF-SHA-256 Key Expansion",
        body: "RFC 5869 Extract-and-Expand derivation using SHA-256. Bastion V6 derives domain-separated keys from the 256-bit Vault Master Key and length-prefixed, versioned credential contexts."
    },
    "REJECTION SAMPLING": {
        title: "Unbiased Rejection Sampling",
        body: "Standard modulo arithmetic (`byte % N`) introduces statistical bias when 256 is not divisible by N. We implement strict Rejection Sampling: any byte >= floor(256 / N) * N is discarded to preserve exact uniform probability."
    },
    "DOMAIN SEPARATION": {
        title: "Cryptographic Domain Separation",
        body: "Every credential includes explicit BASTION_CREDENTIAL_V6:: domain separation, length-prefixed service/username fields, and explicit credential version separation so v1 and v2 are independent."
    },
    "AES-256-GCM": {
        title: "Authenticated Encryption (AES-256-GCM)",
        body: "Galois/Counter Mode (GCM) with 12-byte CSPRNG nonces and 16-byte authentication tags guarantees confidentiality and integrity of vault payloads and encrypted locker files."
    },
    "AAD ENVELOPE": {
        title: "Authenticated Header Metadata (AAD)",
        body: "The binary BSTN\\x06 header (protocol version, cipher ID, KDF parameters, salt, nonce, key ID, and generation) is bound as Additional Authenticated Data so header tampering fails decryption."
    },
    "256-BIT VMK": {
        title: "Random 256-bit Vault Master Key",
        body: "Your master password unlocks a Key Encryption Key (KEK) to unwrap a random 256-bit Vault Master Key. Changing passwords or wrapping keys does not require re-encrypting vault records."
    },
    "WEBAUTHN PRF": {
        title: "Hardware-Assisted WebAuthn PRF",
        body: "Compatible authenticators supporting the WebAuthn PRF extension can independently unwrap the Vault Master Key without storing raw PRF secrets in localStorage."
    },
    "ROLLBACK ANCHOR": {
        title: "External Monotonic Rollback Anchor",
        body: "Accepted vault generations are recorded externally in IndexedDB with a non-extractable HMAC key to detect older vault snapshots—explicitly documented as best-effort within the browser profile boundary."
    },
    "SHAMIR SECRET SHARING": {
        title: "Shamir's Secret Sharing",
        body: "Threshold cryptography over GF(p). Split recovery secrets into n shares requiring k to reconstruct; any k-1 shares reveal zero information about the secret."
    },
    "FINITE FIELD (Fp)": {
        title: "256-bit Prime Field Arithmetic",
        body: "Polynomial evaluation and Lagrange interpolation are performed modulo p = 2^256 - 2^32 - 977 using CSPRNG coefficient sampling."
    },
    "FACTOR SEPARATION": {
        title: "Separated Custody Recovery Factors",
        body: "Device Share A stays encrypted locally in IndexedDB, Backup Share B is exported offline (including local QR codes), and Custodian Share C is held externally. All recovery factors are never stored together in localStorage."
    }
};

const DEEP_DIVES: Record<string, { title: string, subtitle: string, desc: string, technical: string[] }> = {
    "chaos": {
        title: "Chaos Engine V6",
        subtitle: "Versioned Deterministic Generator",
        desc: "The Chaos Engine computes credentials deterministically using HKDF-SHA-256 over length-prefixed service and username contexts, explicit credential versions, and unbiased rejection sampling. Rotating a credential's version produces a completely independent output while preserving access to historical versions.",
        technical: ["HKDF-SHA-256", "Version Context Separation", "Zero-Bias Sampling"]
    },
    "locker": {
        title: "Bastion Vault & Locker",
        subtitle: "Sovereign-V6 Protocol",
        desc: "Vault payloads and portable backups use the BSTN\\x06 authenticated envelope. Passwords derive keys via RFC 9106 Argon2id (64 MiB, t=3, p=1) with strict import bounds and full header AAD verification.",
        technical: ["Argon2id (m=64MiB, t=3)", "AES-256-GCM + AAD", "CSPRNG Padding"]
    },
    "identity": {
        title: "Key Hierarchy & Hardware Unlock",
        subtitle: "256-bit VMK Architecture",
        desc: "A random 256-bit Vault Master Key sits at the root of the vault and expands via HKDF-SHA-256 into dedicated domain keys for vault data, backup wrapping, locker files, and anchor integrity. Optional WebAuthn PRF authenticators provide an additional unlock slot.",
        technical: ["256-bit Random VMK", "HKDF-SHA-256 Domains", "WebAuthn PRF Slots"]
    },
    "sharding": {
        title: "Prime Field Sharing",
        subtitle: "Threshold Cryptography Over GF(p)",
        desc: "Recovery secrets are split across separated custody factors using Shamir's Secret Sharing over the 256-bit prime field p = 2^256 - 2^32 - 977. Recovery setup requires verification before activation and supports full epoch revocation.",
        technical: ["Lagrange Interpolation", "GF(p) Arithmetic", "Offline QR Verification"]
    }
};

export const LandingFeatures: React.FC = () => {
  const [selectedSpec, setSelectedSpec] = useState<string | null>(null);
  const [selectedFeature, setSelectedFeature] = useState<string | null>(null);

  const glossaryItem = selectedSpec ? GLOSSARY[selectedSpec] : null;
  const featureItem = selectedFeature ? DEEP_DIVES[selectedFeature] : null;

  return (
    <div className="space-y-16">
      
      {/* Introduction Block */}
      <div className="relative pl-8 border-l-2 border-amber-500/30">
         <h2 className="text-2xl font-sans font-bold text-slate-100 tracking-tight mb-4">Architectural Design &amp; Limits</h2>
         <p className="text-slate-400 font-sans text-base leading-relaxed max-w-3xl">
            Bastion Enclave implements <strong className="text-slate-200">Sovereign-V6</strong>: an offline-first, memory-hard browser vault built around a 256-bit Vault Master Key, HKDF-SHA-256 domain separation, and authenticated binary envelopes. Behavior is covered by an automated internal test suite and KAT vectors; no independent third-party cryptographic audit has been performed yet.
         </p>
      </div>

      {/* Bento Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {FEATURES.map((feature) => (
            <div 
                key={feature.id}
                onClick={() => setSelectedFeature(feature.id)}
                className="group relative bg-slate-900/50 border border-slate-800/80 rounded-none p-8 hover:bg-slate-800/50 hover:border-slate-700 transition-all duration-300 hover:-translate-y-1 overflow-hidden cursor-pointer shadow-lg"
            >
                {/* Hover Glow */}
                <div className="absolute -right-10 -bottom-10 w-32 h-32 bg-amber-500/5 rounded-none blur-3xl group-hover:bg-amber-500/10 transition-all duration-500"></div>
                
                <div className="relative z-10 flex flex-col h-full">
                    <div className="flex justify-between items-start mb-6">
                        <div className="p-4 bg-slate-950/50 border border-slate-800/80 rounded-none shadow-inner group-hover:scale-110 transition-transform duration-300">
                            {feature.icon}
                        </div>
                        <Activity size={20} className="text-slate-700 group-hover:text-amber-500 transition-colors" />
                    </div>
                    
                    <h3 className="text-xl font-sans font-bold text-slate-100 tracking-tight mb-3 group-hover:text-amber-400 flex items-center gap-2 transition-colors">
                        {feature.title}
                        <span className="text-[10px] font-mono tracking-widest uppercase bg-slate-800/80 px-2 py-0.5 rounded-none text-slate-400 group-hover:text-amber-500/80 border border-slate-700/50">V6 SPEC</span>
                    </h3>
                    <p className="text-sm font-sans text-slate-400 leading-relaxed mb-6 flex-1">
                        {feature.short}
                    </p>

                    {/* Tech Specs */}
                    <div className="flex flex-wrap gap-2 pt-4 border-t border-slate-800/50">
                        {feature.specs.map((spec, sIdx) => (
                            <button 
                                key={sIdx} 
                                onClick={(e) => { e.stopPropagation(); setSelectedSpec(spec); }}
                                className="text-[10px] uppercase font-mono font-semibold px-2.5 py-1.5 rounded-none bg-slate-950/50 border border-slate-800/80 text-slate-500 hover:border-amber-500/30 hover:text-amber-400 hover:bg-amber-500/5 transition-colors"
                            >
                                {spec}
                            </button>
                        ))}
                    </div>
                </div>
            </div>
        ))}
      </div>

      {/* GLOSSARY MODAL */}
      {glossaryItem && (
          <div className="fixed inset-0 z-[100] flex items-center justify-center p-4">
              <div className="absolute inset-0 bg-slate-950/80 backdrop-blur-sm animate-in fade-in duration-200" onClick={() => setSelectedSpec(null)}></div>
              <div className="bg-slate-900 border border-slate-800 rounded-none p-8 max-w-lg w-full relative z-10 animate-in zoom-in-95 duration-200 shadow-2xl">
                  <button onClick={() => setSelectedSpec(null)} className="absolute top-4 right-4 text-slate-500 hover:text-slate-300 transition-colors">
                      <X size={20} />
                  </button>
                  <div className="flex items-center gap-3 mb-4 text-amber-500">
                      <Terminal size={24} />
                      <span className="text-[11px] font-mono font-semibold uppercase tracking-widest bg-amber-500/10 px-2 py-1 rounded-none border border-amber-500/20">{selectedSpec}</span>
                  </div>
                  <h3 className="text-2xl font-sans font-bold text-slate-100 tracking-tight mb-4">{glossaryItem.title}</h3>
                  <p className="text-base font-sans text-slate-400 leading-relaxed">{glossaryItem.body}</p>
              </div>
          </div>
      )}

      {/* FEATURE DEEP DIVE MODAL */}
      {featureItem && (
          <div className="fixed inset-0 z-[100] flex items-center justify-center p-4">
              <div className="absolute inset-0 bg-slate-950/80 backdrop-blur-sm animate-in fade-in duration-300" onClick={() => setSelectedFeature(null)}></div>
              <div className="bg-slate-900 border border-slate-800 rounded-none w-full max-w-2xl relative z-10 overflow-hidden animate-in slide-in-from-bottom-8 duration-300 flex flex-col shadow-2xl">
                  {/* Header Graphic */}
                  <div className="h-32 bg-slate-950 relative border-b border-slate-800/80">
                        <div className="absolute inset-0 bg-[url('data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iMjAiIGhlaWdodD0iMjAiIHhtbG5zPSJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyI+PGNpcmNsZSBjeD0iMSIgY3k9IjEiIHI9IjEiIGZpbGw9InJnYmEoMjU1LDI1NSwyNTUsMC4wNSkiLz48L3N2Zz4=')] opacity-50"></div>
                        <div className="absolute bottom-0 left-0 p-8">
                             <div className="flex items-center gap-3 mb-2">
                                <div className="p-2 bg-amber-500/10 border border-amber-500/20 rounded-none text-amber-500">
                                    <Zap size={20} />
                                </div>
                                <h2 className="text-3xl font-sans font-bold text-slate-100 tracking-tight">{featureItem.title}</h2>
                             </div>
                             <p className="text-amber-500 font-mono text-[11px] uppercase tracking-widest">{featureItem.subtitle}</p>
                        </div>
                        <button onClick={() => setSelectedFeature(null)} className="absolute top-6 right-6 p-2 bg-slate-800/50 hover:bg-slate-700 rounded-none text-slate-400 hover:text-slate-200 transition-colors">
                            <X size={20} />
                        </button>
                  </div>
                  
                  <div className="p-8 space-y-8">
                      <div>
                          <h4 className="flex items-center gap-2 text-[11px] font-mono font-semibold text-slate-500 uppercase tracking-widest mb-3">
                              <FileCode2 size={14} /> System Logic
                          </h4>
                          <p className="text-base font-sans text-slate-400 leading-relaxed">
                              {featureItem.desc}
                          </p>
                      </div>

                      <div className="bg-slate-950/50 rounded-none p-6 border border-slate-800/80">
                          <h4 className="flex items-center gap-2 text-[11px] font-mono font-semibold text-slate-500 uppercase tracking-widest mb-4">
                              <Database size={14} /> Technical Stack
                          </h4>
                          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                              {featureItem.technical.map((tech, i) => (
                                  <div key={i} className="flex items-center gap-2 text-[10px] text-amber-500 font-mono bg-amber-500/5 px-3 py-2 rounded-none border border-amber-500/20 uppercase tracking-widest">
                                      <ShieldCheck size={14} /> {tech}
                                  </div>
                              ))}
                          </div>
                      </div>
                  </div>
              </div>
          </div>
      )}

    </div>
  );
};
