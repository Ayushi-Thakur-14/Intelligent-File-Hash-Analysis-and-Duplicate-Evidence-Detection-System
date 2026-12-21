import React from 'react';
import {
  Upload,
  FlaskConical,
  ArrowRight,
  Copy,
  Check,
  ShieldAlert,
  FileCheck2,
} from 'lucide-react';
import {
  type ForensicAnalysis,
  type VerificationLog,
  formatBytes,
  truncateHash,
} from '../utils/forensics';
import type { NavSection } from './Sidebar';

interface DashboardViewProps {
  analysis: ForensicAnalysis;
  verificationLogs: VerificationLog[];
  onLoadSample: () => void;
  isLoadingSample: boolean;
  onNavigate: (section: NavSection) => void;
}

export function DashboardView({
  analysis,
  verificationLogs,
  onLoadSample,
  isLoadingSample,
  onNavigate,
}: DashboardViewProps) {
  const [copiedId, setCopiedId] = React.useState<string | null>(null);

  const mismatchCount = verificationLogs.filter((l) => l.outcome === 'HASH MISMATCH').length;
  const verifiedCount = verificationLogs.filter((l) => l.outcome === 'INTEGRITY VERIFIED').length;

  const uniqueStorageBytes = Math.max(
    0,
    analysis.totalStorageBytes - analysis.redundantStorageBytes
  );
  const redundantPct =
    analysis.totalStorageBytes > 0
      ? (analysis.redundantStorageBytes / analysis.totalStorageBytes) * 100
      : 0;
  const uniquePct = analysis.totalStorageBytes > 0 ? 100 - redundantPct : 0;

  // Extension distribution (top 5)
  const extMap = new Map<string, { count: number; bytes: number }>();
  for (const r of analysis.records) {
    const prev = extMap.get(r.extension) ?? { count: 0, bytes: 0 };
    extMap.set(r.extension, { count: prev.count + 1, bytes: prev.bytes + r.sizeBytes });
  }
  const topExtensions = [...extMap.entries()]
    .sort((a, b) => b[1].count - a[1].count || b[1].bytes - a[1].bytes)
    .slice(0, 5);

  const copyHash = async (id: string, hash: string) => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // Clipboard API may be blocked in restricted contexts
    }
  };

  return (
    <div className="space-y-8">
      {/* Header summary */}
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4">
        <div className="max-w-2xl">
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-slate-900 text-balance">
            Digital Evidence Hash Analysis
          </h1>
          <p className="mt-2 text-sm sm:text-[15px] text-slate-600 leading-relaxed">
            Calculate chunk-based SHA-256 digests, group exact duplicate files across nested
            folders, and verify evidence integrity against previously recorded baseline hashes.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('upload')}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Upload className="w-4 h-4" />
            Analyse Evidence
          </button>
          <button
            type="button"
            onClick={onLoadSample}
            disabled={isLoadingSample}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-white border border-slate-300 text-slate-700 text-sm font-medium hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 disabled:opacity-60 cursor-pointer"
          >
            <FlaskConical className="w-4 h-4" />
            {isLoadingSample ? 'Hashing Samples…' : 'Load Sample Dataset'}
          </button>
        </div>
      </div>

      {/* Primary KPI Grid — 5 requested forensic metrics */}
      <section aria-label="Analysis metrics" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 bg-white border border-slate-200 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Total Files Analysed</p>
          <p className="mt-2 text-3xl font-semibold font-mono tabular-nums text-slate-900">
            {analysis.totalFiles}
          </p>
          <p className="mt-1.5 text-xs text-slate-500">
            {analysis.failedFiles.length > 0
              ? `${analysis.failedFiles.length} unreadable`
              : 'Read-only scan'}
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Unique Content Sets</p>
          <p className="mt-2 text-3xl font-semibold font-mono tabular-nums text-slate-900">
            {analysis.totalUniqueFiles}
          </p>
          <p className="mt-1.5 text-xs text-slate-500">Distinct SHA-256 digests</p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Duplicate Copies</p>
          <p className="mt-2 text-3xl font-semibold font-mono tabular-nums text-amber-700">
            {analysis.totalDuplicateCopies}
          </p>
          <p className="mt-1.5 text-xs text-slate-500">
            Across {analysis.duplicateGroups.length} group
            {analysis.duplicateGroups.length === 1 ? '' : 's'}
          </p>
        </div>

        <div className="p-5">
          <p className="text-xs font-medium text-slate-500">Total Storage Analysed</p>
          <p className="mt-2 text-3xl font-semibold font-mono tabular-nums text-slate-900">
            {formatBytes(analysis.totalStorageBytes)}
          </p>
          <p className="mt-1.5 text-xs text-slate-500 font-mono tabular-nums">
            {analysis.totalStorageBytes.toLocaleString()} bytes
          </p>
        </div>

        <div className="p-5 sm:col-span-2 xl:col-span-1">
          <p className="text-xs font-medium text-slate-500">Integrity Failures</p>
          <p
            className={`mt-2 text-3xl font-semibold font-mono tabular-nums ${
              mismatchCount > 0 ? 'text-red-700' : 'text-slate-900'
            }`}
          >
            {mismatchCount}
          </p>
          <p className="mt-1.5 text-xs text-slate-500">
            {verifiedCount} verified · {verificationLogs.length} total check
            {verificationLogs.length === 1 ? '' : 's'}
          </p>
        </div>
      </section>

      {analysis.totalFiles === 0 ? (
        <section className="bg-white border border-slate-200 rounded-lg p-8 sm:p-10">
          <div className="max-w-2xl">
            <h2 className="text-lg font-semibold text-slate-900">No evidence loaded yet</h2>
            <p className="mt-2 text-sm text-slate-600 leading-relaxed">
              Start by uploading local evidence files or selecting an evidence folder for recursive
              analysis. To immediately explore all five academic test scenarios (identical files
              with different names, content differences, modified file hash mismatch, empty 0-byte
              file, and nested folders), load the built-in sample dataset.
            </p>
            <div className="mt-6 flex flex-wrap gap-3">
              <button
                type="button"
                onClick={onLoadSample}
                disabled={isLoadingSample}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 transition-colors cursor-pointer"
              >
                <FlaskConical className="w-4 h-4" />
                {isLoadingSample ? 'Hashing Sample Dataset…' : 'Load 11 Sample Evidence Files'}
              </button>
              <button
                type="button"
                onClick={() => onNavigate('upload')}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-white border border-slate-300 text-slate-700 text-sm font-medium hover:bg-slate-50 transition-colors cursor-pointer"
              >
                Select Files or Folder
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          </div>

          <div className="mt-8 pt-6 border-t border-slate-200 grid grid-cols-1 md:grid-cols-3 gap-6 text-sm">
            <div>
              <h3 className="font-semibold text-slate-900">1. Chunked SHA-256 Hashing</h3>
              <p className="mt-1 text-slate-600 leading-relaxed">
                Streams files in fixed-size slices so large evidence images do not exhaust memory.
              </p>
            </div>
            <div>
              <h3 className="font-semibold text-slate-900">2. Exact Duplicate Grouping</h3>
              <p className="mt-1 text-slate-600 leading-relaxed">
                Only groups files when complete 64-character SHA-256 digests match identically.
              </p>
            </div>
            <div>
              <h3 className="font-semibold text-slate-900">3. Integrity Verification</h3>
              <p className="mt-1 text-slate-600 leading-relaxed">
                Validates baseline hashes strictly and exports complete RFC-4180 CSV reports.
              </p>
            </div>
          </div>
        </section>
      ) : (
        <>
          {/* Storage Composition & File Extension Breakdown */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <section className="lg:col-span-2 bg-white border border-slate-200 rounded-lg p-6">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h2 className="text-base font-semibold text-slate-900">
                  Storage Allocation: Unique vs Duplicate Copies
                </h2>
                <span className="text-xs font-mono tabular-nums text-slate-500">
                  {formatBytes(analysis.redundantStorageBytes)} redundant of{' '}
                  {formatBytes(analysis.totalStorageBytes)}
                </span>
              </div>

              <div className="mt-5 h-3.5 w-full rounded-sm bg-slate-100 overflow-hidden flex">
                <div
                  className="bg-blue-700 h-full transition-all"
                  style={{ width: `${uniquePct}%` }}
                  title={`Unique content: ${formatBytes(uniqueStorageBytes)}`}
                />
                <div
                  className="bg-amber-600 h-full transition-all"
                  style={{ width: `${redundantPct}%` }}
                  title={`Duplicate copies: ${formatBytes(analysis.redundantStorageBytes)}`}
                />
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-6 text-xs text-slate-600">
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-xs bg-blue-700 inline-block" aria-hidden="true" />
                  <span>
                    Unique content:{' '}
                    <strong className="font-mono tabular-nums text-slate-900">
                      {formatBytes(uniqueStorageBytes)}
                    </strong>{' '}
                    ({uniquePct.toFixed(1)}%)
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-xs bg-amber-600 inline-block" aria-hidden="true" />
                  <span>
                    Duplicate copies:{' '}
                    <strong className="font-mono tabular-nums text-slate-900">
                      {formatBytes(analysis.redundantStorageBytes)}
                    </strong>{' '}
                    ({redundantPct.toFixed(1)}%)
                  </span>
                </div>
              </div>

              <div className="mt-6 pt-5 border-t border-slate-200 flex flex-wrap items-center justify-between gap-3 text-sm">
                <div className="text-slate-600">
                  {analysis.duplicateGroups.length > 0 ? (
                    <>
                      Detected <strong className="text-slate-900">{analysis.duplicateGroups.length}</strong>{' '}
                      exact duplicate group{analysis.duplicateGroups.length === 1 ? '' : 's'} spanning{' '}
                      <strong className="text-slate-900">{analysis.totalFilesInDuplicateGroups}</strong>{' '}
                      files.
                    </>
                  ) : (
                    <>Every analysed file currently has a distinct SHA-256 digest.</>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate('duplicates')}
                  className="inline-flex items-center gap-1.5 text-sm font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap cursor-pointer"
                >
                  Inspect Duplicates
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </section>

            <section className="bg-white border border-slate-200 rounded-lg p-6">
              <h2 className="text-base font-semibold text-slate-900">File Extensions</h2>
              <div className="mt-4 space-y-3">
                {topExtensions.map(([ext, info]) => {
                  const pct = (info.count / analysis.totalFiles) * 100;
                  return (
                    <div key={ext}>
                      <div className="flex items-center justify-between text-xs mb-1">
                        <span className="font-mono text-slate-800 font-medium">{ext}</span>
                        <span className="text-slate-500 font-mono tabular-nums">
                          {info.count} file{info.count === 1 ? '' : 's'} · {formatBytes(info.bytes)}
                        </span>
                      </div>
                      <div className="h-1.5 bg-slate-100 rounded-full overflow-hidden">
                        <div
                          className="h-full bg-slate-700 rounded-full"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          </div>

          {/* Evidence Snapshot Table */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 px-6 py-4 border-b border-slate-200">
              <div>
                <h2 className="text-base font-semibold text-slate-900">Analysed Evidence Ledger</h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Showing first {Math.min(8, analysis.records.length)} of {analysis.records.length}{' '}
                  evidence records
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('hashes')}
                className="inline-flex items-center gap-1.5 text-sm font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap cursor-pointer"
              >
                Open Full Hash Table
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                    <th className="py-2.5 px-4">File Name</th>
                    <th className="py-2.5 px-4">Relative Path</th>
                    <th className="py-2.5 px-4 text-right">Size</th>
                    <th className="py-2.5 px-4">SHA-256 Digest</th>
                    <th className="py-2.5 px-4">Classification</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-sm">
                  {analysis.records.slice(0, 8).map((rec) => (
                    <tr key={rec.id} className="hover:bg-slate-50 transition-colors">
                      <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">
                        {rec.fileName}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-500 max-w-xs truncate" title={rec.filePath}>
                        {rec.filePath}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono tabular-nums text-xs text-slate-700 whitespace-nowrap">
                        {formatBytes(rec.sizeBytes)}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-xs text-slate-700 whitespace-nowrap">
                        {rec.sha256 ? (
                          <span className="inline-flex items-center gap-1.5">
                            <span>{truncateHash(rec.sha256, 10, 8)}</span>
                            <button
                              type="button"
                              onClick={() => copyHash(rec.id, rec.sha256!)}
                              className="text-slate-400 hover:text-slate-700 cursor-pointer"
                              title="Copy full SHA-256 hash"
                              aria-label={`Copy SHA-256 hash for ${rec.fileName}`}
                            >
                              {copiedId === rec.id ? (
                                <Check className="w-3.5 h-3.5 text-emerald-700" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-xs whitespace-nowrap">
                        {rec.processingStatus === 'ERROR' ? (
                          <span className="text-red-700 font-medium">Read Error</span>
                        ) : rec.duplicateStatus === 'DUPLICATE' ? (
                          <span className="text-amber-800 font-medium">
                            Duplicate · {rec.duplicateGroupId}
                          </span>
                        ) : rec.processingStatus === 'EMPTY_FILE' ? (
                          <span className="text-slate-600 font-medium">Unique · 0-byte Empty</span>
                        ) : (
                          <span className="text-emerald-700 font-medium">Unique</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Recent Integrity Checks */}
          <section className="bg-white border border-slate-200 rounded-lg p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-900">
                  Recent Integrity Verifications
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Comparisons between recorded baseline SHA-256 hashes and calculated digests
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('integrity')}
                className="inline-flex items-center gap-1.5 text-sm font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap cursor-pointer"
              >
                Verify a File
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>

            {verificationLogs.length === 0 ? (
              <p className="mt-4 text-sm text-slate-600">
                No integrity verification checks have been run in this session. Open{' '}
                <button
                  type="button"
                  onClick={() => onNavigate('integrity')}
                  className="text-blue-700 hover:underline font-medium cursor-pointer"
                >
                  Integrity Verification
                </button>{' '}
                to compare a file against a previously recorded SHA-256 hash.
              </p>
            ) : (
              <div className="mt-4 divide-y divide-slate-200 border-t border-slate-200">
                {verificationLogs.slice(0, 5).map((log) => (
                  <div
                    key={log.id}
                    className="py-3 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-sm"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      {log.outcome === 'INTEGRITY VERIFIED' ? (
                        <FileCheck2 className="w-4 h-4 text-emerald-700 shrink-0" />
                      ) : (
                        <ShieldAlert className="w-4 h-4 text-red-700 shrink-0" />
                      )}
                      <span className="font-medium text-slate-900 truncate">{log.fileName}</span>
                      <span className="text-slate-300 hidden sm:inline">·</span>
                      <span className="text-xs font-mono text-slate-500 hidden sm:inline">
                        {log.timestamp.slice(11, 19)} UTC
                      </span>
                    </div>
                    <span
                      className={`text-xs font-semibold shrink-0 ${
                        log.outcome === 'INTEGRITY VERIFIED'
                          ? 'text-emerald-700'
                          : log.outcome === 'HASH MISMATCH'
                            ? 'text-red-700'
                            : 'text-amber-700'
                      }`}
                    >
                      {log.outcome}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
