import React from 'react';
import { Upload, FolderOpen, FlaskConical, Trash2, Search } from 'lucide-react';
import { computeFileSha256Chunked } from '../utils/sha256';
import {
  type AnnotatedEvidenceRecord,
  type EvidenceRecord,
  formatBytes,
  getExtension,
} from '../utils/forensics';

interface UploadViewProps {
  records: AnnotatedEvidenceRecord[];
  chunkSizeBytes: number;
  onChangeChunkSize: (bytes: number) => void;
  onAddRecords: (newRecords: EvidenceRecord[]) => void;
  onClearAll: () => void;
  onLoadSample: () => void;
  isLoadingSample: boolean;
}

const CHUNK_OPTIONS = [
  { label: '256 KB', value: 256 * 1024 },
  { label: '1 MB (Default)', value: 1024 * 1024 },
  { label: '4 MB', value: 4 * 1024 * 1024 },
];

export function UploadView({
  records,
  chunkSizeBytes,
  onChangeChunkSize,
  onAddRecords,
  onClearAll,
  onLoadSample,
  isLoadingSample,
}: UploadViewProps) {
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const folderInputRef = React.useRef<HTMLInputElement>(null);

  const [isDragging, setIsDragging] = React.useState(false);
  const [processing, setProcessing] = React.useState(false);
  const [progressText, setProgressText] = React.useState('');
  const [progressPct, setProgressPct] = React.useState(0);
  const [query, setQuery] = React.useState('');
  const [statusMessage, setStatusMessage] = React.useState<string | null>(null);

  const processFileList = async (files: FileList | File[]) => {
    const arr = Array.from(files);
    if (arr.length === 0) return;

    setProcessing(true);
    setStatusMessage(null);
    const totalBatchBytes = arr.reduce((acc, f) => acc + f.size, 0);
    let completedBytes = 0;
    const timestamp = new Date().toISOString();
    const added: EvidenceRecord[] = [];
    let errorCount = 0;

    for (let i = 0; i < arr.length; i++) {
      const file = arr[i];
      const relativePath =
        (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
      setProgressText(`Hashing ${i + 1} of ${arr.length}: ${file.name}`);

      const id = `${Date.now()}-${i}-${Math.random().toString(36).slice(2, 8)}`;

      try {
        const result = await computeFileSha256Chunked(
          file,
          chunkSizeBytes,
          (bytesRead) => {
            const pct =
              totalBatchBytes > 0
                ? ((completedBytes + bytesRead) / totalBatchBytes) * 100
                : ((i + 1) / arr.length) * 100;
            setProgressPct(Math.min(100, Math.round(pct)));
          }
        );
        completedBytes += file.size;

        added.push({
          id,
          fileName: file.name,
          filePath: relativePath,
          extension: getExtension(file.name),
          sizeBytes: file.size,
          sha256: result.sha256,
          processingStatus: file.size === 0 ? 'EMPTY_FILE' : 'SUCCESS',
          chunksProcessed: result.chunksProcessed,
          chunkSizeBytes,
          durationMs: result.durationMs,
          analysisTimestamp: timestamp,
          lastModifiedIso: file.lastModified
            ? new Date(file.lastModified).toISOString()
            : undefined,
        });
      } catch (err) {
        errorCount += 1;
        completedBytes += file.size;
        added.push({
          id,
          fileName: file.name,
          filePath: relativePath,
          extension: getExtension(file.name),
          sizeBytes: file.size,
          sha256: null,
          processingStatus: 'ERROR',
          errorMessage:
            err instanceof Error
              ? err.message
              : 'File could not be read (permission denied or inaccessible).',
          chunksProcessed: 0,
          chunkSizeBytes,
          durationMs: 0,
          analysisTimestamp: timestamp,
        });
      }
    }

    onAddRecords(added);
    setProcessing(false);
    setProgressText('');
    setProgressPct(0);
    setStatusMessage(
      `Completed read-only SHA-256 analysis of ${added.length} file${added.length === 1 ? '' : 's'}${
        errorCount > 0 ? ` (${errorCount} failed to read)` : ''
      }.`
    );
  };

  const handleDrop = async (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      await processFileList(e.dataTransfer.files);
    }
  };

  const filtered = records.filter((r) => {
    if (!query.trim()) return true;
    const q = query.toLowerCase();
    return (
      r.fileName.toLowerCase().includes(q) ||
      r.filePath.toLowerCase().includes(q) ||
      r.extension.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4">
        <div className="max-w-2xl">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Upload and Analyse Files
          </h1>
          <p className="mt-1.5 text-sm text-slate-600">
            Select multiple evidence files or a local folder for recursive scanning. Source files
            are accessed read-only and never modified, renamed, or deleted.
          </p>
        </div>

        <div className="flex items-center gap-2 text-xs text-slate-600 shrink-0">
          <label htmlFor="chunk-size-select" className="font-medium whitespace-nowrap">
            Read chunk size
          </label>
          <select
            id="chunk-size-select"
            value={chunkSizeBytes}
            onChange={(e) => onChangeChunkSize(Number(e.target.value))}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-700"
          >
            {CHUNK_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Drop Zone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
        className={`rounded-lg border-2 border-dashed p-8 text-center transition-colors ${
          isDragging
            ? 'border-blue-600 bg-blue-50/50'
            : 'border-slate-300 bg-white hover:border-slate-400'
        }`}
      >
        <Upload className="w-7 h-7 mx-auto text-slate-400" aria-hidden="true" />
        <p className="mt-3 text-sm font-medium text-slate-900">
          Drag and drop evidence files here, or choose files below
        </p>
        <p className="mt-1 text-xs text-slate-500">
          Supports empty 0-byte files, duplicate filenames in separate directories, and large files
          via chunked streaming.
        </p>

        <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
          <button
            type="button"
            disabled={processing}
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 transition-colors cursor-pointer disabled:opacity-60"
          >
            <Upload className="w-4 h-4" />
            Select Multiple Files
          </button>

          <button
            type="button"
            disabled={processing}
            onClick={() => folderInputRef.current?.click()}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-white border border-slate-300 text-slate-800 text-sm font-medium hover:bg-slate-50 transition-colors cursor-pointer disabled:opacity-60"
          >
            <FolderOpen className="w-4 h-4" />
            Select Local Folder
          </button>

          <button
            type="button"
            disabled={processing || isLoadingSample}
            onClick={onLoadSample}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-white border border-slate-300 text-slate-800 text-sm font-medium hover:bg-slate-50 transition-colors cursor-pointer disabled:opacity-60"
          >
            <FlaskConical className="w-4 h-4" />
            {isLoadingSample ? 'Loading Samples…' : 'Load Sample Dataset'}
          </button>
        </div>

        {/* Hidden native pickers */}
        <input
          ref={fileInputRef}
          type="file"
          multiple
          className="hidden"
          onChange={async (e) => {
            if (e.target.files) await processFileList(e.target.files);
            e.target.value = '';
          }}
        />
        <input
          ref={folderInputRef}
          type="file"
          multiple
          webkitdirectory=""
          className="hidden"
          onChange={async (e) => {
            if (e.target.files) await processFileList(e.target.files);
            e.target.value = '';
          }}
        />

        {processing && (
          <div className="mt-6 max-w-md mx-auto text-left">
            <div className="flex items-center justify-between text-xs text-slate-600 mb-1.5">
              <span className="truncate pr-2">{progressText}</span>
              <span className="font-mono tabular-nums shrink-0">{progressPct}%</span>
            </div>
            <div className="h-2 bg-slate-100 rounded-full overflow-hidden">
              <div
                className="h-full bg-blue-700 transition-all"
                style={{ width: `${progressPct}%` }}
              />
            </div>
          </div>
        )}
      </div>

      {statusMessage && (
        <div
          role="status"
          className="rounded-md border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900"
        >
          {statusMessage}
        </div>
      )}

      {/* Loaded File Inventory */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 px-5 py-4 border-b border-slate-200">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Evidence File Inventory ({records.length})
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Original relative paths are retained to prevent collisions between identically named
              files.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter files or paths…"
                className="pl-8 pr-3 py-1.5 text-xs rounded-md border border-slate-300 bg-white text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-700 w-48 sm:w-56"
              />
            </div>
            {records.length > 0 && (
              <button
                type="button"
                onClick={onClearAll}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Clear
              </button>
            )}
          </div>
        </div>

        {records.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">
            No files analysed yet. Upload files, select a local folder, or load the built-in sample
            dataset above.
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">
            No evidence files match “{query}”.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="py-2.5 px-4">File Name</th>
                  <th className="py-2.5 px-4">Extension</th>
                  <th className="py-2.5 px-4 text-right">Size</th>
                  <th className="py-2.5 px-4">Relative Path</th>
                  <th className="py-2.5 px-4">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {filtered.map((rec) => (
                  <tr key={rec.id} className="hover:bg-slate-50 transition-colors">
                    <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">
                      {rec.fileName}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                      {rec.extension}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-xs text-slate-700 whitespace-nowrap">
                      {formatBytes(rec.sizeBytes)}{' '}
                      <span className="text-slate-400">({rec.sizeBytes.toLocaleString()} B)</span>
                    </td>
                    <td
                      className="py-2.5 px-4 font-mono text-xs text-slate-600 max-w-md truncate"
                      title={rec.filePath}
                    >
                      {rec.filePath}
                    </td>
                    <td className="py-2.5 px-4 text-xs whitespace-nowrap">
                      {rec.processingStatus === 'SUCCESS' && (
                        <span className="text-emerald-700 font-medium">Read OK</span>
                      )}
                      {rec.processingStatus === 'EMPTY_FILE' && (
                        <span className="text-slate-600 font-medium">Empty File (0 B)</span>
                      )}
                      {rec.processingStatus === 'ERROR' && (
                        <span className="text-red-700 font-medium" title={rec.errorMessage}>
                          Failed: {rec.errorMessage ?? 'Unreadable'}
                        </span>
                      )}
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
