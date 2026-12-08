import React, { useState } from 'react';
import { Button } from './Button';
import { Calendar, Signal, ShieldCheck, Upload } from 'lucide-react';

interface LedgerEntry {
  title: string;
  pubDate: string;
  description: string;
  author: string;
  tag: string;
}

interface NewsFeedProps {
  compact?: boolean;
}

const LOCAL_ADVISORIES: LedgerEntry[] = [
  {
    title: 'Sovereign-V6 Architecture Release: Argon2id + VMK Hierarchy',
    pubDate: '2026-06-01',
    tag: 'PROTOCOL_V6',
    author: 'Bastion Security Engineering',
    description:
      'Replaced PBKDF2 with memory-hard Argon2id (64 MiB default), introduced a random 256-bit Vault Master Key wrapped via HKDF-SHA-256 key slots, and unified all storage and backup envelopes under BSTN\\x06 with full header AAD authentication.',
  },
  {
    title: 'Portable Backups, Rollback Anchor Separation & Credential Versioning',
    pubDate: '2026-06-01',
    tag: 'REMEDIATION',
    author: 'Bastion Security Engineering',
    description:
      'Fixed cross-device backup restoration via explicit device-independent BACKUP envelopes, bound credential version counters directly into HKDF-SHA-256 derivation, and moved rollback protection outside the encrypted vault.',
  },
  {
    title: 'Zero-Egress Verification: Offline QR, No JSONP, No External Media',
    pubDate: '2026-06-01',
    tag: 'ZERO_EGRESS',
    author: 'Bastion Security Engineering',
    description:
      'Eliminated JSONP script injection, third-party QR image requests, external stock image URLs, and permissive Trusted Types pass-through policies. Bastion Enclave executes 100% locally with zero third-party network telemetry.',
  },
  {
    title: 'Hardware-Assisted Unlocking via WebAuthn PRF & PQ Agility',
    pubDate: '2026-06-01',
    tag: 'WEBAUTHN_PRF',
    author: 'Bastion Security Engineering',
    description:
      'Added optional WebAuthn PRF multi-authenticator slots that unwrap the VMK alongside password recovery, plus reserved header metadata descriptors for future NIST FIPS 203/204/205 post-quantum migration (payload cipher remains AES-256-GCM).',
  },
];

/**
 * Safely strips HTML markup into plain text using DOMParser without executing scripts or touching innerHTML.
 */
export function extractSafePlainText(html: string): string {
  if (!html) return '';
  if (typeof DOMParser !== 'undefined') {
    const doc = new DOMParser().parseFromString(html, 'text/html');
    return (doc.body?.textContent || '').replace(/\s+/g, ' ').trim();
  }
  return html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
}

export const NewsFeed: React.FC<NewsFeedProps> = ({ compact = false }) => {
  const [posts, setPosts] = useState<LedgerEntry[]>(LOCAL_ADVISORIES);
  const [importError, setImportError] = useState('');

  const handleImportBundle = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setImportError('');
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const entries = Array.isArray(parsed?.entries) ? parsed.entries : Array.isArray(parsed) ? parsed : null;
      if (!entries) {
        throw new Error('Expected JSON array or { entries: [...] } bundle.');
      }
      const normalized: LedgerEntry[] = entries.slice(0, 25).map((item: any) => ({
        title: String(item.title || 'Untitled Advisory'),
        pubDate: String(item.pubDate || new Date().toISOString().slice(0, 10)),
        tag: String(item.tag || 'IMPORTED'),
        author: String(item.author || 'Offline Bundle'),
        description: extractSafePlainText(String(item.description || '')),
      }));
      setPosts([...normalized, ...LOCAL_ADVISORIES]);
    } catch (err: any) {
      setImportError(err?.message || 'Failed to parse offline advisory JSON bundle.');
    }
  };

  return (
    <div className={`space-y-6 mx-auto animate-in fade-in slide-in-from-bottom-8 ${compact ? 'w-full' : 'max-w-4xl'}`}>
      {!compact && (
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-8">
          <div>
            <h2 className="text-2xl font-bold text-white tracking-tight flex items-center gap-3">
              <div className="relative">
                <Signal size={24} className="text-emerald-400" />
                <span className="absolute top-0 right-0 w-2 h-2 bg-emerald-500 rounded-none"></span>
              </div>
              Iron Ledger (Offline Archive)
            </h2>
            <p className="text-slate-500 text-sm mt-1">
              Bundled security advisories & protocol notes — zero external network requests.
            </p>
          </div>
          <label className="cursor-pointer inline-flex">
            <input type="file" accept="application/json" onChange={handleImportBundle} className="hidden" />
            <Button variant="secondary" size="sm" type="button" onClick={(ev) => {
              const input = ev.currentTarget.parentElement?.querySelector('input[type="file"]') as HTMLInputElement | null;
              input?.click();
            }}>
              <Upload size={14} /> Load Local JSON Bundle
            </Button>
          </label>
        </div>
      )}

      {importError && (
        <div className="bg-red-950/30 border border-red-500/30 p-3 text-xs text-red-400 font-mono">
          {importError}
        </div>
      )}

      <div className={`grid gap-6 ${compact ? 'grid-cols-1' : 'md:grid-cols-2'}`}>
        {posts.map((post, index) => (
          <div
            key={index}
            className={`group bg-slate-900/50 border border-white/5 rounded-none hover:border-amber-500/30 hover:bg-slate-900/80 transition-all duration-300 relative overflow-hidden flex flex-col h-full ${compact ? 'p-4' : 'p-6'}`}
          >
            <div className="flex-1">
              <div className="flex items-center justify-between gap-2 text-[10px] font-mono text-emerald-500 uppercase tracking-wider mb-2">
                <span className="flex items-center gap-1.5">
                  <Calendar size={12} />
                  {post.pubDate}
                </span>
                <span className="px-2 py-0.5 bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                  {post.tag}
                </span>
              </div>

              <h3 className={`font-bold text-slate-200 mb-2 group-hover:text-white leading-tight ${compact ? 'text-sm' : 'text-lg'}`}>
                {post.title}
              </h3>

              {!compact && (
                <p className="text-sm text-slate-400 leading-relaxed mb-4">
                  {post.description}
                </p>
              )}
            </div>

            <div className="flex items-center gap-2 text-[11px] font-mono text-slate-500 mt-auto pt-3 border-t border-white/5">
              <ShieldCheck size={12} className="text-emerald-500" />
              <span>{post.author} • BUNDLED_ARCHIVE</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
