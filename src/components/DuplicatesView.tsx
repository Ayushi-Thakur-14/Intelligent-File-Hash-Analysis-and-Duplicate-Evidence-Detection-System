import React from 'react';
import { Copy, Check, Upload, Info } from 'lucide-react';
import {
  type ForensicAnalysis,
  formatBytes,
  runMetadataClustering,
} from '../utils/forensics';
import type { NavSection } from './Sidebar';

interface DuplicatesViewProps {
  analysis: ForensicAnalysis;
  onNavigate: (section: NavSection) => void;
}

const CLUSTER_COLORS = ['#1d4ed8', '#b45309', '#0f766e', '#7c2d12', '#475569'];

export function DuplicatesView({ analysis, onNavigate }: DuplicatesViewProps) {
  const [mode, setMode] = React.useState<'exact' | 'clustering'>('exact');
  const [kClusters, setKClusters] = React.useState(3);
  const [copiedGroup, setCopiedGroup] = React.useState<string | null>(null);

  const clustering = React.useMemo(
    () => runMetadataClustering(analysis.records, kClusters),
    [analysis.records, kClusters]
  );

  const copyHash = async (gid: string, hash: string) => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedGroup(gid);
      setTimeout(() => setCopiedGroup(null), 1500);
    } catch {
      // Clipboard may be restricted
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-4">
        <div className="max-w-2xl">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Duplicate Evidence Detection
          </h1>
          <p className="mt-1.5 text-sm text-slate-600">
            Exact duplicate detection groups files strictly when their full 64-character SHA-256
            digests match. Optional metadata clustering is kept strictly separate below.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-md w-fit shrink-0">
          <button
            type="button"
            onClick={() => setMode('exact')}
            className={`px-3 py-1.5 text-xs font-medium rounded-sm transition-colors whitespace-nowrap cursor-pointer ${
              mode === 'exact'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Exact SHA-256 Duplicates
          </button>
          <button
            type="button"
            onClick={() => setMode('clustering')}
            className={`px-3 py-1.5 text-xs font-medium rounded-sm transition-colors whitespace-nowrap cursor-pointer ${
              mode === 'clustering'
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            Optional Metadata Clustering
          </button>
        </div>
      </div>

      {analysis.totalFiles === 0 ? (
        <div className="bg-white border border-slate-200 rounded-lg p-8 text-center">
          <p className="text-sm text-slate-600">
            Upload files or load the sample dataset to detect duplicate evidence.
          </p>
          <button
            type="button"
            onClick={() => onNavigate('upload')}
            className="mt-4 inline-flex items-center gap-2 px-4 py-2 rounded-md bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 transition-colors cursor-pointer"
          >
            <Upload className="w-4 h-4" />
            Upload Evidence Files
          </button>
        </div>
      ) : mode === 'exact' ? (
        <div className="space-y-6">
          {/* Summary Strip */}
          <div className="grid grid-cols-1 sm:grid-cols-3 bg-white border border-slate-200 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
            <div className="p-4">
              <p className="text-xs font-medium text-slate-500">Duplicate Groups</p>
              <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-slate-900">
                {analysis.duplicateGroups.length}
              </p>
              <p className="mt-0.5 text-xs text-slate-500">
                {analysis.totalFilesInDuplicateGroups} total files matched
              </p>
            </div>
            <div className="p-4">
              <p className="text-xs font-medium text-slate-500">Storage Occupied by Duplicates</p>
              <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-amber-700">
                {formatBytes(analysis.redundantStorageBytes)}
              </p>
              <p className="mt-0.5 text-xs text-slate-500 font-mono tabular-nums">
                {analysis.redundantStorageBytes.toLocaleString()} redundant bytes ({analysis.totalDuplicateCopies}{' '}
                extra cop{analysis.totalDuplicateCopies === 1 ? 'y' : 'ies'})
              </p>
            </div>
            <div className="p-4">
              <p className="text-xs font-medium text-slate-500">Unique Files</p>
              <p className="mt-1 text-2xl font-semibold font-mono tabular-nums text-emerald-700">
                {analysis.uniqueFiles.length}
              </p>
              <p className="mt-0.5 text-xs text-slate-500">No matching hash found</p>
            </div>
          </div>

          {/* Duplicate Groups */}
          {analysis.duplicateGroups.length === 0 ? (
            <div className="bg-white border border-slate-200 rounded-lg p-6 text-sm text-slate-600">
              No exact duplicates found. Every successfully hashed file has a unique 256-bit
              SHA-256 digest.
            </div>
          ) : (
            <div className="space-y-4">
              {analysis.duplicateGroups.map((group) => (
                <section
                  key={group.groupId}
                  className="bg-white border border-slate-200 rounded-lg overflow-hidden"
                >
                  <div className="px-5 py-4 border-b border-slate-200 bg-slate-50 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2 text-sm">
                        <span className="font-mono font-semibold text-amber-800">
                          {group.groupId}
                        </span>
                        <span className="text-slate-300">·</span>
                        <span className="font-medium text-slate-900">
                          {group.files.length} identical files
                        </span>
                        <span className="text-slate-300">·</span>
                        <span className="font-mono tabular-nums text-xs text-slate-600">
                          {formatBytes(group.fileSizeBytes)} each ·{' '}
                          {formatBytes(group.redundantBytes)} redundant
                        </span>
                      </div>
                      <div className="mt-1.5 flex items-center gap-1.5">
                        <code className="font-mono text-[11.5px] text-slate-700 break-all">
                          {group.sha256}
                        </code>
                        <button
                          type="button"
                          onClick={() => copyHash(group.groupId, group.sha256)}
                          className="p-1 text-slate-400 hover:text-slate-800 shrink-0 cursor-pointer"
                          title="Copy group SHA-256 hash"
                          aria-label={`Copy SHA-256 hash for ${group.groupId}`}
                        >
                          {copiedGroup === group.groupId ? (
                            <Check className="w-3.5 h-3.5 text-emerald-700" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </div>
                    </div>
                  </div>

                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-sm">
                      <thead>
                        <tr className="border-b border-slate-200 text-xs font-semibold text-slate-500">
                          <th className="py-2 px-5">File Name</th>
                          <th className="py-2 px-5">Full Relative Path</th>
                          <th className="py-2 px-5 text-right">Size (Bytes)</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200">
                        {group.files.map((file, idx) => (
                          <tr key={file.id} className="hover:bg-slate-50">
                            <td className="py-2.5 px-5 font-medium text-slate-900 whitespace-nowrap">
                              {file.fileName}
                              {idx === 0 && (
                                <span className="ml-2 text-xs font-normal text-slate-500">
                                  (First seen)
                                </span>
                              )}
                            </td>
                            <td className="py-2.5 px-5 font-mono text-xs text-slate-600">
                              {file.filePath}
                            </td>
                            <td className="py-2.5 px-5 text-right font-mono tabular-nums text-xs text-slate-700 whitespace-nowrap">
                              {file.sizeBytes.toLocaleString()}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>
              ))}
            </div>
          )}

          {/* Unique Files Separated */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200">
              <h2 className="text-base font-semibold text-slate-900">
                Unique Files ({analysis.uniqueFiles.length})
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Files with no other matching SHA-256 hash in the analysed dataset
              </p>
            </div>
            {analysis.uniqueFiles.length === 0 ? (
              <p className="p-5 text-sm text-slate-500">
                Every analysed file belongs to a duplicate group.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                      <th className="py-2.5 px-5">File Name</th>
                      <th className="py-2.5 px-5">Relative Path</th>
                      <th className="py-2.5 px-5 text-right">Size</th>
                      <th className="py-2.5 px-5">SHA-256 Prefix</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {analysis.uniqueFiles.map((file) => (
                      <tr key={file.id} className="hover:bg-slate-50">
                        <td className="py-2.5 px-5 font-medium text-slate-900 whitespace-nowrap">
                          {file.fileName}
                        </td>
                        <td className="py-2.5 px-5 font-mono text-xs text-slate-600">
                          {file.filePath}
                        </td>
                        <td className="py-2.5 px-5 text-right font-mono tabular-nums text-xs text-slate-700 whitespace-nowrap">
                          {formatBytes(file.sizeBytes)}
                        </td>
                        <td className="py-2.5 px-5 font-mono text-xs text-slate-600 whitespace-nowrap">
                          {file.sha256?.slice(0, 16)}…
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Disclaimer Banner */}
          <div className="rounded-lg border border-amber-200 bg-amber-50 p-4 flex items-start gap-3">
            <Info className="w-4 h-4 text-amber-800 shrink-0 mt-0.5" />
            <div className="text-sm text-amber-950 leading-relaxed">
              <p className="font-semibold">Advisory Similarity Grouping — Not Duplicate Proof</p>
              <p className="mt-1 text-xs sm:text-[13px] text-amber-900">
                This optional feature applies unsupervised <strong>K-Means clustering</strong> to
                file metadata only (log-scaled file size, extension category, and folder depth).
                Files placed in the same cluster share similar metadata traits but may have
                completely different byte contents. SHA-256 hashing is deterministic cryptography,
                not machine learning.
              </p>
            </div>
          </div>

          {!clustering ? (
            <div className="bg-white border border-slate-200 rounded-lg p-6 text-sm text-slate-600">
              Load at least 2 readable evidence files to run K-Means metadata clustering.
            </div>
          ) : (
            <>
              <section className="bg-white border border-slate-200 rounded-lg p-6">
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-5">
                  <div>
                    <h2 className="text-base font-semibold text-slate-900">
                      Metadata Feature Space (Log File Size vs Extension Category)
                    </h2>
                    <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                      Converged in {clustering.iterations} iteration
                      {clustering.iterations === 1 ? '' : 's'} · Inertia:{' '}
                      {clustering.inertia.toFixed(3)} · Features: log10(bytes+1), type, folder depth
                    </p>
                  </div>

                  <div className="flex items-center gap-2 text-xs text-slate-700 shrink-0">
                    <label htmlFor="k-select" className="font-medium whitespace-nowrap">
                      Clusters (k)
                    </label>
                    <select
                      id="k-select"
                      value={kClusters}
                      onChange={(e) => setKClusters(Number(e.target.value))}
                      className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-mono font-medium"
                    >
                      {[2, 3, 4, 5].map((k) => (
                        <option key={k} value={k} disabled={k > analysis.records.length}>
                          k = {k}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                {/* Clean SVG Scatter Plot */}
                <ClusterScatterPlot points={clustering.points} />
              </section>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {clustering.clusters.map((cluster) => {
                  const color = CLUSTER_COLORS[(cluster.clusterId - 1) % CLUSTER_COLORS.length];
                  return (
                    <section
                      key={cluster.clusterId}
                      className="bg-white border border-slate-200 rounded-lg p-5"
                    >
                      <div className="flex items-center gap-2">
                        <span
                          className="w-2.5 h-2.5 rounded-xs shrink-0"
                          style={{ backgroundColor: color }}
                          aria-hidden="true"
                        />
                        <h3 className="text-sm font-semibold text-slate-900">{cluster.label}</h3>
                        <span className="text-xs text-slate-500 ml-auto font-mono tabular-nums">
                          {cluster.fileCount} file{cluster.fileCount === 1 ? '' : 's'}
                        </span>
                      </div>
                      <p className="mt-1.5 text-xs text-slate-600">
                        Dominant type: {cluster.dominantExtensionCategory} · Size:{' '}
                        <span className="font-mono tabular-nums">
                          {formatBytes(cluster.minSizeBytes)} – {formatBytes(cluster.maxSizeBytes)}
                        </span>
                      </p>
                      <ul className="mt-3 pt-3 border-t border-slate-200 space-y-1.5 text-xs">
                        {cluster.files.map((f) => (
                          <li key={f.id} className="flex items-center justify-between gap-2">
                            <span className="text-slate-800 truncate" title={f.filePath}>
                              {f.fileName}
                            </span>
                            <span className="font-mono tabular-nums text-slate-500 shrink-0">
                              {formatBytes(f.sizeBytes)}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </section>
                  );
                })}
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}

function ClusterScatterPlot({
  points,
}: {
  points: {
    record: { id: string; fileName: string; sizeBytes: number; duplicateStatus: string };
    clusterId: number;
    logSize: number;
    extensionCategory: string;
    extensionCode: number;
  }[];
}) {
  const width = 680;
  const height = 260;
  const padL = 62;
  const padR = 24;
  const padT = 20;
  const padB = 42;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const maxLog = Math.max(...points.map((p) => p.logSize), 1);
  const minLog = Math.min(...points.map((p) => p.logSize), 0);
  const logSpan = maxLog - minLog || 1;

  const categories = [
    { label: 'Other', code: 0.05 },
    { label: 'Text/Log', code: 0.2 },
    { label: 'Data/CSV', code: 0.45 },
    { label: 'Document', code: 0.65 },
    { label: 'Image', code: 0.8 },
    { label: 'Binary', code: 1.0 },
  ];

  return (
    <div className="overflow-x-auto">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full max-w-3xl h-auto"
        role="img"
        aria-label="K-Means metadata clustering scatter plot"
      >
        {/* Grid lines */}
        {categories.map((cat) => {
          const y = padT + (1 - cat.code) * plotH;
          return (
            <g key={cat.label}>
              <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="#e2e8f0" strokeWidth="1" />
              <text
                x={padL - 8}
                y={y + 3}
                textAnchor="end"
                className="fill-slate-500 text-[10px]"
              >
                {cat.label}
              </text>
            </g>
          );
        })}

        {/* Axes */}
        <line x1={padL} y1={padT + plotH} x2={width - padR} y2={padT + plotH} stroke="#94a3b8" />
        <line x1={padL} y1={padT} x2={padL} y2={padT + plotH} stroke="#94a3b8" />

        {/* X axis ticks */}
        {[0, 0.25, 0.5, 0.75, 1].map((t) => {
          const x = padL + t * plotW;
          const logVal = minLog + t * logSpan;
          const approxBytes = Math.round(Math.pow(10, logVal) - 1);
          return (
            <text
              key={t}
              x={x}
              y={height - 20}
              textAnchor="middle"
              className="fill-slate-500 text-[10px] font-mono"
            >
              {formatBytes(Math.max(0, approxBytes))}
            </text>
          );
        })}
        <text
          x={padL + plotW / 2}
          y={height - 4}
          textAnchor="middle"
          className="fill-slate-600 text-[10.5px] font-medium"
        >
          File Size (log10 scale)
        </text>

        {/* Data points */}
        {points.map((pt, idx) => {
          const jitterX = ((idx % 5) - 2) * 3.5;
          const cx = padL + ((pt.logSize - minLog) / logSpan) * plotW + jitterX;
          const cy = padT + (1 - pt.extensionCode) * plotH;
          const color = CLUSTER_COLORS[(pt.clusterId - 1) % CLUSTER_COLORS.length];
          return (
            <g key={pt.record.id}>
              <circle
                cx={Math.max(padL + 6, Math.min(width - padR - 6, cx))}
                cy={cy}
                r={6.5}
                fill={color}
                fillOpacity={0.85}
                stroke="#ffffff"
                strokeWidth="1.5"
              >
                <title>{`${pt.record.fileName} · ${formatBytes(pt.record.sizeBytes)} · Cluster ${pt.clusterId}`}</title>
              </circle>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
