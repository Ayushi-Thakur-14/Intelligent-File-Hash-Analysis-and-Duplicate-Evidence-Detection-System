import React from 'react';
import { Copy, Check, Search, Upload } from 'lucide-react';
import { type AnnotatedEvidenceRecord, formatBytes } from '../utils/forensics';
import type { NavSection } from './Sidebar';

interface HashGeneratorViewProps {
  records: AnnotatedEvidenceRecord[];
  onNavigate: (section: NavSection) => void;
}

export function HashGeneratorView({ records, onNavigate }: HashGeneratorViewProps) {
  const [search, setSearch] = React.useState('');
  const [statusFilter, setStatusFilter] = React.useState<'ALL' | 'SUCCESS' | 'EMPTY_FILE' | 'ERROR'>(
    'ALL'
  );
  const [copiedId, setCopiedId] = React.useState<string | null>(null);

  const filtered = records.filter((rec) => {
    if (statusFilter !== 'ALL' && rec.processingStatus !== statusFilter) return false;
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      rec.fileName.toLowerCase().includes(q) ||
      rec.filePath.toLowerCase().includes(q) ||
      (rec.sha256 ?? '').toLowerCase().includes(q)
    );
  });

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // Ignore if clipboard blocked
    }
  };

  return (
    <div className="space-y-6">
      <div className="max-w-3xl">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          SHA-256 Hash Generator
        </h1>
        <p className="mt-1.5 text-sm text-slate-600 leading-relaxed">
          Deterministic 256-bit cryptographic digests computed sequentially using chunk-based
          reading (equivalent to Python&apos;s <code className="font-mono text-xs bg-slate-100 px-1 py-0.5 rounded">hashlib.sha256()</code>{' '}
          with fixed-size reads). SHA-256 hashing is deterministic mathematics, not artificial
          intelligence.
        </p>
      </div>

      {records.length === 0 ? (
        <div className="bg-white border border-slate-200 rounded-lg p-8 text-center">
          <p className="text-sm text-slate-600">
            No hashes calculated yet. Upload evidence files or a folder first.
          </p>
          <button
            type="button"
            onClick={() => onNavigate('upload')}
            className="mt-4 inline-flex items-center gap-2 px-4 py-2 rounded-md bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 transition-colors cursor-pointer"
          >
            <Upload className="w-4 h-4" />
            Go to Upload &amp; Analyse
          </button>
        </div>
      ) : (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3 px-5 py-4 border-b border-slate-200">
            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md w-fit">
              {(
                [
                  { id: 'ALL', label: 'All' },
                  { id: 'SUCCESS', label: 'Hashed' },
                  { id: 'EMPTY_FILE', label: 'Empty' },
                  { id: 'ERROR', label: 'Errors' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setStatusFilter(tab.id)}
                  className={`px-3 py-1 text-xs font-medium rounded-sm transition-colors whitespace-nowrap cursor-pointer ${
                    statusFilter === tab.id
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search file name or SHA-256 hash…"
                className="pl-8 pr-3 py-1.5 text-xs rounded-md border border-slate-300 bg-white text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-700 w-full md:w-72"
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="py-2.5 px-4">File Name</th>
                  <th className="py-2.5 px-4 text-right">Size</th>
                  <th className="py-2.5 px-4 text-right">Chunks</th>
                  <th className="py-2.5 px-4">Complete SHA-256 Digest (64 Hex Chars)</th>
                  <th className="py-2.5 px-4">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {filtered.map((rec) => (
                  <tr key={rec.id} className="hover:bg-slate-50 transition-colors">
                    <td className="py-3 px-4 align-top">
                      <p className="font-medium text-slate-900 whitespace-nowrap">{rec.fileName}</p>
                      <p className="font-mono text-[11px] text-slate-500 mt-0.5 break-all max-w-xs">
                        {rec.filePath}
                      </p>
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-700 whitespace-nowrap align-top">
                      <div>{formatBytes(rec.sizeBytes)}</div>
                      <div className="text-[11px] text-slate-400">
                        {rec.sizeBytes.toLocaleString()} B
                      </div>
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-xs text-slate-600 whitespace-nowrap align-top">
                      <div>{rec.chunksProcessed}</div>
                      <div className="text-[11px] text-slate-400">
                        {rec.durationMs.toFixed(1)} ms
                      </div>
                    </td>
                    <td className="py-3 px-4 align-top">
                      {rec.sha256 ? (
                        <div className="flex items-start gap-2">
                          <code className="font-mono text-[12px] text-slate-800 break-all leading-relaxed select-all">
                            {rec.sha256}
                          </code>
                          <button
                            type="button"
                            onClick={() => handleCopy(rec.id, rec.sha256!)}
                            className="shrink-0 p-1 rounded hover:bg-slate-200/70 text-slate-500 hover:text-slate-900 cursor-pointer"
                            title="Copy full SHA-256 hash"
                            aria-label={`Copy full SHA-256 hash for ${rec.fileName}`}
                          >
                            {copiedId === rec.id ? (
                              <Check className="w-3.5 h-3.5 text-emerald-700" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      ) : (
                        <span className="text-xs text-red-700">
                          {rec.errorMessage ?? 'Hash unavailable'}
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-xs whitespace-nowrap align-top">
                      {rec.processingStatus === 'SUCCESS' && (
                        <span className="text-emerald-700 font-medium">SUCCESS</span>
                      )}
                      {rec.processingStatus === 'EMPTY_FILE' && (
                        <span className="text-slate-700 font-medium">EMPTY_FILE</span>
                      )}
                      {rec.processingStatus === 'ERROR' && (
                        <span className="text-red-700 font-medium">ERROR</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="px-5 py-3 border-t border-slate-200 bg-slate-50 text-xs text-slate-600 flex flex-wrap items-center justify-between gap-2">
            <span>
              Showing {filtered.length} of {records.length} record{records.length === 1 ? '' : 's'}
            </span>
            <span>Empty file (0 bytes) SHA-256 always equals e3b0c442…b855</span>
          </div>
        </section>
      )}
    </div>
  );
}
