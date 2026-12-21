import React from 'react';
import { ShieldCheck, ShieldAlert, AlertTriangle, Upload, Info } from 'lucide-react';
import { computeFileSha256Chunked } from '../utils/sha256';
import {
  type AnnotatedEvidenceRecord,
  type VerificationLog,
  isValidSha256Hex,
  verifyFileIntegrity,
  formatBytes,
} from '../utils/forensics';
import { MODIFIED_FILE_ORIGINAL_V1_HASH } from '../utils/sampleDataset';

interface IntegrityViewProps {
  records: AnnotatedEvidenceRecord[];
  verificationLogs: VerificationLog[];
  chunkSizeBytes: number;
  onLogVerification: (entry: VerificationLog) => void;
}

export function IntegrityView({
  records,
  verificationLogs,
  chunkSizeBytes,
  onLogVerification,
}: IntegrityViewProps) {
  const [sourceMode, setSourceMode] = React.useState<'analysed' | 'upload'>(
    records.length > 0 ? 'analysed' : 'upload'
  );
  const [selectedId, setSelectedId] = React.useState<string>(records[0]?.id ?? '');
  const [uploadedFile, setUploadedFile] = React.useState<File | null>(null);
  const [expectedHash, setExpectedHash] = React.useState('');
  const [isVerifying, setIsVerifying] = React.useState(false);
  const [lastResult, setLastResult] = React.useState<VerificationLog | null>(null);

  React.useEffect(() => {
    if (records.length > 0 && !records.some((r) => r.id === selectedId)) {
      setSelectedId(records[0].id);
    }
  }, [records, selectedId]);

  const trimmed = expectedHash.trim();
  const isHexSyntaxValid = isValidSha256Hex(trimmed);
  const selectedRecord = records.find((r) => r.id === selectedId);

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsVerifying(true);

    let fileName = '';
    let filePath = '';
    let calculatedHash: string | null = null;

    try {
      if (sourceMode === 'analysed') {
        if (!selectedRecord) {
          setIsVerifying(false);
          return;
        }
        fileName = selectedRecord.fileName;
        filePath = selectedRecord.filePath;
        calculatedHash = selectedRecord.sha256;
      } else {
        if (!uploadedFile) {
          setIsVerifying(false);
          return;
        }
        fileName = uploadedFile.name;
        filePath = uploadedFile.name;
        const res = await computeFileSha256Chunked(uploadedFile, chunkSizeBytes);
        calculatedHash = res.sha256;
      }
    } catch {
      calculatedHash = null;
    }

    const { outcome, details } = verifyFileIntegrity(expectedHash, calculatedHash);
    const entry: VerificationLog = {
      id: `ver-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      timestamp: new Date().toISOString(),
      fileName,
      filePath,
      expectedHash: trimmed,
      calculatedHash,
      outcome,
      details,
    };

    setLastResult(entry);
    onLogVerification(entry);
    setIsVerifying(false);
  };

  const applySampleBaseline = (type: 'match' | 'modified') => {
    if (type === 'match' && selectedRecord?.sha256) {
      setSourceMode('analysed');
      setExpectedHash(selectedRecord.sha256);
      setLastResult(null);
    } else if (type === 'modified') {
      const mod = records.find((r) => r.fileName === 'witness_statement_modified.txt');
      if (mod) {
        setSourceMode('analysed');
        setSelectedId(mod.id);
        setExpectedHash(MODIFIED_FILE_ORIGINAL_V1_HASH);
        setLastResult(null);
      }
    }
  };

  const hasModifiedSample = records.some((r) => r.fileName === 'witness_statement_modified.txt');

  return (
    <div className="space-y-6">
      <div className="max-w-3xl">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          Evidence Integrity Verification
        </h1>
        <p className="mt-1.5 text-sm text-slate-600">
          Compare a file&apos;s current SHA-256 hash against a previously recorded baseline hash to
          detect unauthorized modification, corruption, or file substitution.
        </p>
      </div>

      {/* Form */}
      <form
        onSubmit={handleVerify}
        className="bg-white border border-slate-200 rounded-lg p-6 space-y-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
            <button
              type="button"
              onClick={() => {
                setSourceMode('analysed');
                setLastResult(null);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-sm cursor-pointer ${
                sourceMode === 'analysed'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Select Analysed File ({records.length})
            </button>
            <button
              type="button"
              onClick={() => {
                setSourceMode('upload');
                setLastResult(null);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded-sm cursor-pointer ${
                sourceMode === 'upload'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Upload File Directly
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            {sourceMode === 'analysed' && selectedRecord?.sha256 && (
              <button
                type="button"
                onClick={() => applySampleBaseline('match')}
                className="text-blue-700 hover:underline font-medium cursor-pointer"
              >
                Use file&apos;s current hash
              </button>
            )}
            {hasModifiedSample && (
              <button
                type="button"
                onClick={() => applySampleBaseline('modified')}
                className="text-amber-800 hover:underline font-medium cursor-pointer"
              >
                Load modified-file test (v1 baseline)
              </button>
            )}
          </div>
        </div>

        {sourceMode === 'analysed' ? (
          <div>
            <label htmlFor="verify-file-select" className="block text-xs font-medium text-slate-700 mb-1.5">
              Target Evidence File
            </label>
            {records.length === 0 ? (
              <p className="text-sm text-slate-500 border border-dashed border-slate-300 rounded-md p-3">
                No files have been analysed yet. Switch to &ldquo;Upload File Directly&rdquo; or
                analyse files first.
              </p>
            ) : (
              <select
                id="verify-file-select"
                value={selectedId}
                onChange={(e) => {
                  setSelectedId(e.target.value);
                  setLastResult(null);
                }}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-700"
              >
                {records.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.fileName} — {r.filePath} ({formatBytes(r.sizeBytes)})
                  </option>
                ))}
              </select>
            )}
          </div>
        ) : (
          <div>
            <label htmlFor="verify-direct-upload" className="block text-xs font-medium text-slate-700 mb-1.5">
              Select Local File to Re-Hash (Read-Only)
            </label>
            <label
              htmlFor="verify-direct-upload"
              className="flex items-center justify-between gap-3 rounded-md border border-dashed border-slate-300 px-4 py-3 text-sm text-slate-600 hover:border-slate-400 cursor-pointer"
            >
              <span className="truncate">
                {uploadedFile
                  ? `${uploadedFile.name} (${formatBytes(uploadedFile.size)})`
                  : 'Choose a file from disk…'}
              </span>
              <Upload className="w-4 h-4 text-slate-400 shrink-0" />
            </label>
            <input
              id="verify-direct-upload"
              type="file"
              className="hidden"
              onChange={(e) => {
                setUploadedFile(e.target.files?.[0] ?? null);
                setLastResult(null);
              }}
            />
          </div>
        )}

        <div>
          <div className="flex items-center justify-between mb-1.5">
            <label htmlFor="expected-hash-input" className="block text-xs font-medium text-slate-700">
              Previously Recorded SHA-256 Hash (64 Hexadecimal Characters)
            </label>
            <span
              className={`text-xs font-mono tabular-nums ${
                trimmed.length === 0
                  ? 'text-slate-400'
                  : isHexSyntaxValid
                    ? 'text-emerald-700'
                    : 'text-red-700'
              }`}
            >
              {trimmed.length} / 64 hex
            </span>
          </div>
          <input
            id="expected-hash-input"
            type="text"
            value={expectedHash}
            onChange={(e) => setExpectedHash(e.target.value)}
            placeholder="e.g. e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            spellCheck={false}
            className="w-full rounded-md border border-slate-300 bg-white px-3 py-2.5 font-mono text-xs sm:text-[13px] text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-700"
          />
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="submit"
            disabled={
              isVerifying ||
              (sourceMode === 'analysed' && !selectedRecord) ||
              (sourceMode === 'upload' && !uploadedFile)
            }
            className="inline-flex items-center gap-2 px-5 py-2 rounded-md bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 transition-colors disabled:opacity-50 cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4" />
            {isVerifying ? 'Calculating & Comparing…' : 'Verify Integrity'}
          </button>
          {expectedHash && (
            <button
              type="button"
              onClick={() => {
                setExpectedHash('');
                setLastResult(null);
              }}
              className="px-3.5 py-2 rounded-md border border-slate-300 text-sm font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              Clear Input
            </button>
          )}
        </div>
      </form>

      {/* Result Panel */}
      {lastResult && (
        <section
          role="alert"
          className={`rounded-lg border p-6 ${
            lastResult.outcome === 'INTEGRITY VERIFIED'
              ? 'border-emerald-300 bg-emerald-50/70'
              : lastResult.outcome === 'HASH MISMATCH'
                ? 'border-red-300 bg-red-50/70'
                : 'border-amber-300 bg-amber-50/70'
          }`}
        >
          <div className="flex items-start gap-3">
            {lastResult.outcome === 'INTEGRITY VERIFIED' && (
              <ShieldCheck className="w-6 h-6 text-emerald-700 shrink-0 mt-0.5" />
            )}
            {lastResult.outcome === 'HASH MISMATCH' && (
              <ShieldAlert className="w-6 h-6 text-red-700 shrink-0 mt-0.5" />
            )}
            {lastResult.outcome === 'INVALID INPUT' && (
              <AlertTriangle className="w-6 h-6 text-amber-700 shrink-0 mt-0.5" />
            )}
            <div className="min-w-0 flex-1">
              <h2
                className={`text-lg font-semibold tracking-tight ${
                  lastResult.outcome === 'INTEGRITY VERIFIED'
                    ? 'text-emerald-900'
                    : lastResult.outcome === 'HASH MISMATCH'
                      ? 'text-red-900'
                      : 'text-amber-900'
                }`}
              >
                {lastResult.outcome}
              </h2>
              <p className="mt-1 text-sm text-slate-800">{lastResult.details}</p>

              <dl className="mt-4 space-y-2 text-xs">
                <div>
                  <dt className="text-slate-600 font-medium">Target File</dt>
                  <dd className="font-mono text-slate-900 mt-0.5">{lastResult.filePath}</dd>
                </div>
                <div>
                  <dt className="text-slate-600 font-medium">Recorded Baseline Hash</dt>
                  <dd className="font-mono text-slate-900 mt-0.5 break-all">
                    {lastResult.expectedHash || '(empty)'}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-600 font-medium">Calculated Current Hash</dt>
                  <dd className="font-mono text-slate-900 mt-0.5 break-all">
                    {lastResult.calculatedHash ?? 'UNAVAILABLE'}
                  </dd>
                </div>
              </dl>
            </div>
          </div>
        </section>
      )}

      {/* Mandatory Forensic Caveat */}
      <div className="rounded-lg border border-slate-200 bg-white p-5 flex items-start gap-3">
        <Info className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
        <p className="text-xs sm:text-[13px] text-slate-600 leading-relaxed">
          <strong className="text-slate-800">Forensic Limitation Notice:</strong> A matching
          SHA-256 hash supports bit-level integrity verification between two points in time, but it{' '}
          <strong>does not independently establish a complete chain of custody</strong> or provide
          standalone legal proof of authenticity. Always pair cryptographic hashes with signed
          acquisition logs, write-blocker records, and documented evidence handling procedures.
        </p>
      </div>

      {/* Verification Log Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h2 className="text-base font-semibold text-slate-900">
            Session Verification History ({verificationLogs.length})
          </h2>
        </div>
        {verificationLogs.length === 0 ? (
          <p className="p-6 text-sm text-slate-500">
            No verification checks recorded yet in this session.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="py-2.5 px-4">Timestamp (UTC)</th>
                  <th className="py-2.5 px-4">File</th>
                  <th className="py-2.5 px-4">Outcome</th>
                  <th className="py-2.5 px-4">Baseline Prefix</th>
                  <th className="py-2.5 px-4">Current Prefix</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs">
                {verificationLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50">
                    <td className="py-2.5 px-4 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                      {log.timestamp.replace('T', ' ').slice(0, 19)}
                    </td>
                    <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">
                      {log.fileName}
                    </td>
                    <td className="py-2.5 px-4 font-semibold whitespace-nowrap">
                      <span
                        className={
                          log.outcome === 'INTEGRITY VERIFIED'
                            ? 'text-emerald-700'
                            : log.outcome === 'HASH MISMATCH'
                              ? 'text-red-700'
                              : 'text-amber-700'
                        }
                      >
                        {log.outcome}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">
                      {log.expectedHash ? `${log.expectedHash.slice(0, 14)}…` : '—'}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-600 whitespace-nowrap">
                      {log.calculatedHash ? `${log.calculatedHash.slice(0, 14)}…` : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
