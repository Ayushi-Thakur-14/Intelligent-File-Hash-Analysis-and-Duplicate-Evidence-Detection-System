import React from 'react';
import { Download, Printer, FileJson, Upload } from 'lucide-react';
import {
  type ForensicAnalysis,
  type VerificationLog,
  buildForensicCsv,
  formatBytes,
} from '../utils/forensics';
import type { NavSection } from './Sidebar';

interface ReportsViewProps {
  analysis: ForensicAnalysis;
  verificationLogs: VerificationLog[];
  onNavigate: (section: NavSection) => void;
}

export function ReportsView({ analysis, verificationLogs, onNavigate }: ReportsViewProps) {
  const generatedAt = new Date().toISOString();
  const failureCount = verificationLogs.filter((v) => v.outcome === 'HASH MISMATCH').length;

  const downloadBlob = (content: string, mime: string, filename: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleDownloadCsv = () => {
    const csv = buildForensicCsv(analysis);
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    downloadBlob(csv, 'text/csv;charset=utf-8', `forensic_hash_report_${stamp}.csv`);
  };

  const handleDownloadJson = () => {
    const payload = {
      report_title: 'Intelligent File Hash Analysis and Duplicate Evidence Report',
      generated_at_utc: new Date().toISOString(),
      summary: {
        total_files_analysed: analysis.totalFiles,
        total_unique_content_sets: analysis.totalUniqueFiles,
        duplicate_groups: analysis.duplicateGroups.length,
        duplicate_extra_copies: analysis.totalDuplicateCopies,
        total_storage_bytes: analysis.totalStorageBytes,
        redundant_storage_bytes: analysis.redundantStorageBytes,
        read_errors: analysis.failedFiles.length,
        integrity_verification_checks: verificationLogs.length,
        integrity_verification_failures: failureCount,
      },
      evidence_records: analysis.records.map((r) => ({
        file_name: r.fileName,
        file_path: r.filePath,
        file_extension: r.extension,
        file_size_bytes: r.sizeBytes,
        sha256_hash: r.sha256,
        duplicate_status: r.duplicateStatus,
        duplicate_group_id: r.duplicateGroupId,
        analysis_timestamp: r.analysisTimestamp,
        processing_status: r.processingStatus,
      })),
      integrity_verifications: verificationLogs,
      caveat:
        'A matching SHA-256 hash supports bit-level integrity verification but does not independently establish a complete chain of custody or standalone legal proof of authenticity.',
    };
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    downloadBlob(
      JSON.stringify(payload, null, 2),
      'application/json;charset=utf-8',
      `forensic_manifest_${stamp}.json`
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4 no-print">
        <div className="max-w-2xl">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Forensic Analysis Report
          </h1>
          <p className="mt-1.5 text-sm text-slate-600">
            Review the complete tabular evidence summary and export a standards-compliant CSV or
            JSON manifest containing all required forensic metadata columns.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            disabled={analysis.totalFiles === 0}
            onClick={handleDownloadCsv}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 transition-colors disabled:opacity-50 cursor-pointer"
          >
            <Download className="w-4 h-4" />
            Download CSV Report
          </button>
          <button
            type="button"
            disabled={analysis.totalFiles === 0}
            onClick={handleDownloadJson}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md bg-white border border-slate-300 text-slate-800 text-sm font-medium hover:bg-slate-50 transition-colors disabled:opacity-50 cursor-pointer"
          >
            <FileJson className="w-4 h-4" />
            JSON
          </button>
          <button
            type="button"
            disabled={analysis.totalFiles === 0}
            onClick={() => window.print()}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md bg-white border border-slate-300 text-slate-800 text-sm font-medium hover:bg-slate-50 transition-colors disabled:opacity-50 cursor-pointer"
          >
            <Printer className="w-4 h-4" />
            Print
          </button>
        </div>
      </div>

      {analysis.totalFiles === 0 ? (
        <div className="bg-white border border-slate-200 rounded-lg p-8 text-center">
          <p className="text-sm text-slate-600">
            No analysis results available to export yet. Analyse files first to generate a report.
          </p>
          <button
            type="button"
            onClick={() => onNavigate('upload')}
            className="mt-4 inline-flex items-center gap-2 px-4 py-2 rounded-md bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 cursor-pointer"
          >
            <Upload className="w-4 h-4" />
            Upload &amp; Analyse Files
          </button>
        </div>
      ) : (
        <>
          {/* Summary Block */}
          <section className="bg-white border border-slate-200 rounded-lg p-6">
            <div className="flex flex-wrap items-baseline justify-between gap-2 pb-4 border-b border-slate-200">
              <div>
                <h2 className="text-lg font-semibold text-slate-900">
                  Executive Analysis Summary
                </h2>
                <p className="text-xs font-mono text-slate-500 mt-0.5">
                  Report preview timestamp: {generatedAt}
                </p>
              </div>
              <span className="text-xs text-slate-500">Algorithm: SHA-256 (FIPS 180-4)</span>
            </div>

            <dl className="mt-5 grid grid-cols-2 sm:grid-cols-4 gap-x-6 gap-y-4 text-sm">
              <div>
                <dt className="text-xs text-slate-500">Files Analysed</dt>
                <dd className="mt-1 font-mono font-semibold tabular-nums text-lg text-slate-900">
                  {analysis.totalFiles}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Unique Content Sets</dt>
                <dd className="mt-1 font-mono font-semibold tabular-nums text-lg text-slate-900">
                  {analysis.totalUniqueFiles}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Duplicate Groups / Extra Copies</dt>
                <dd className="mt-1 font-mono font-semibold tabular-nums text-lg text-amber-800">
                  {analysis.duplicateGroups.length} / {analysis.totalDuplicateCopies}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Total Storage Analysed</dt>
                <dd className="mt-1 font-mono font-semibold tabular-nums text-lg text-slate-900">
                  {formatBytes(analysis.totalStorageBytes)}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Redundant Duplicate Storage</dt>
                <dd className="mt-1 font-mono font-semibold tabular-nums text-slate-900">
                  {formatBytes(analysis.redundantStorageBytes)}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Unreadable / Failed Files</dt>
                <dd className="mt-1 font-mono font-semibold tabular-nums text-slate-900">
                  {analysis.failedFiles.length}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Integrity Checks Run</dt>
                <dd className="mt-1 font-mono font-semibold tabular-nums text-slate-900">
                  {verificationLogs.length}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-slate-500">Hash Mismatches</dt>
                <dd
                  className={`mt-1 font-mono font-semibold tabular-nums ${
                    failureCount > 0 ? 'text-red-700' : 'text-slate-900'
                  }`}
                >
                  {failureCount}
                </dd>
              </div>
            </dl>
          </section>

          {/* Full CSV Preview Table */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200">
              <h2 className="text-base font-semibold text-slate-900">
                CSV Report Columns Preview ({analysis.records.length} rows)
              </h2>
              <p className="text-xs text-slate-500 mt-0.5 font-mono">
                file_name, file_path, file_extension, file_size_bytes, sha256_hash,
                duplicate_status, duplicate_group_id, analysis_timestamp, processing_status
              </p>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-600 whitespace-nowrap">
                    <th className="py-2.5 px-3">file_name</th>
                    <th className="py-2.5 px-3">file_path</th>
                    <th className="py-2.5 px-3">ext</th>
                    <th className="py-2.5 px-3 text-right">size_bytes</th>
                    <th className="py-2.5 px-3">sha256_hash</th>
                    <th className="py-2.5 px-3">dup_status</th>
                    <th className="py-2.5 px-3">group_id</th>
                    <th className="py-2.5 px-3">timestamp</th>
                    <th className="py-2.5 px-3">status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 font-mono">
                  {analysis.records.map((r) => (
                    <tr key={r.id} className="hover:bg-slate-50 whitespace-nowrap">
                      <td className="py-2 px-3 font-sans font-medium text-slate-900">
                        {r.fileName}
                      </td>
                      <td className="py-2 px-3 text-slate-600 max-w-[200px] truncate" title={r.filePath}>
                        {r.filePath}
                      </td>
                      <td className="py-2 px-3 text-slate-600">{r.extension}</td>
                      <td className="py-2 px-3 text-right tabular-nums text-slate-800">
                        {r.sizeBytes}
                      </td>
                      <td className="py-2 px-3 text-slate-700" title={r.sha256 ?? ''}>
                        {r.sha256 ? `${r.sha256.slice(0, 12)}…${r.sha256.slice(-6)}` : 'UNAVAILABLE'}
                      </td>
                      <td
                        className={`py-2 px-3 font-sans font-medium ${
                          r.duplicateStatus === 'DUPLICATE'
                            ? 'text-amber-800'
                            : r.duplicateStatus === 'UNIQUE'
                              ? 'text-emerald-700'
                              : 'text-red-700'
                        }`}
                      >
                        {r.duplicateStatus}
                      </td>
                      <td className="py-2 px-3 text-slate-600">{r.duplicateGroupId}</td>
                      <td className="py-2 px-3 text-slate-500">{r.analysisTimestamp.slice(0, 19)}Z</td>
                      <td className="py-2 px-3 text-slate-700">{r.processingStatus}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <p className="text-xs text-slate-500 leading-relaxed">
            Disclaimer: Matching SHA-256 digests support bit-level integrity verification and exact
            duplicate identification. They do not independently establish a complete chain of
            custody or legal proof of authenticity.
          </p>
        </>
      )}
    </div>
  );
}
