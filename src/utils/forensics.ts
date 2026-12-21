export type ProcessingStatus = 'SUCCESS' | 'EMPTY_FILE' | 'ERROR';

export interface EvidenceRecord {
  id: string;
  fileName: string;
  filePath: string;
  extension: string;
  sizeBytes: number;
  sha256: string | null;
  processingStatus: ProcessingStatus;
  errorMessage?: string;
  chunksProcessed: number;
  chunkSizeBytes: number;
  durationMs: number;
  analysisTimestamp: string;
  lastModifiedIso?: string;
  isSample?: boolean;
  /** Present only for the academic modified-file baseline demonstration. */
  note?: string;
}

export interface AnnotatedEvidenceRecord extends EvidenceRecord {
  duplicateStatus: 'UNIQUE' | 'DUPLICATE' | 'UNAVAILABLE';
  duplicateGroupId: string;
}

export interface DuplicateGroup {
  groupId: string;
  sha256: string;
  fileSizeBytes: number;
  files: AnnotatedEvidenceRecord[];
  duplicateCopiesCount: number;
  redundantBytes: number;
  totalGroupBytes: number;
}

export type VerificationOutcome = 'INTEGRITY VERIFIED' | 'HASH MISMATCH' | 'INVALID INPUT';

export interface VerificationLog {
  id: string;
  timestamp: string;
  fileName: string;
  filePath: string;
  expectedHash: string;
  calculatedHash: string | null;
  outcome: VerificationOutcome;
  details: string;
}

export interface ClusterPoint {
  record: AnnotatedEvidenceRecord;
  clusterId: number;
  logSize: number;
  extensionCategory: string;
  extensionCode: number;
  folderDepth: number;
}

export interface ClusterSummary {
  clusterId: number;
  label: string;
  fileCount: number;
  minSizeBytes: number;
  maxSizeBytes: number;
  dominantExtensionCategory: string;
  files: AnnotatedEvidenceRecord[];
}

export interface ClusteringResult {
  k: number;
  points: ClusterPoint[];
  clusters: ClusterSummary[];
  iterations: number;
  inertia: number;
  disclaimer: string;
}

export interface ForensicAnalysis {
  records: AnnotatedEvidenceRecord[];
  duplicateGroups: DuplicateGroup[];
  uniqueFiles: AnnotatedEvidenceRecord[];
  failedFiles: AnnotatedEvidenceRecord[];
  totalFiles: number;
  totalUniqueFiles: number;
  totalDuplicateCopies: number;
  totalFilesInDuplicateGroups: number;
  totalStorageBytes: number;
  redundantStorageBytes: number;
}

const SHA256_HEX_REGEX = /^[0-9a-fA-F]{64}$/;

export function isValidSha256Hex(value: string): boolean {
  return SHA256_HEX_REGEX.test(value.trim());
}

export function getExtension(fileName: string): string {
  const dot = fileName.lastIndexOf('.');
  if (dot <= 0 || dot === fileName.length - 1) return '(none)';
  return fileName.slice(dot).toLowerCase();
}

export function getFolderDepth(filePath: string): number {
  const normalized = filePath.replace(/\\/g, '/').replace(/^\/+/, '');
  const parts = normalized.split('/').filter(Boolean);
  return Math.max(0, parts.length - 1);
}

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, exp);
  return `${exp === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[exp]}`;
}

export function truncateHash(hash: string | null, start = 12, end = 8): string {
  if (!hash) return '—';
  if (hash.length <= start + end + 3) return hash;
  return `${hash.slice(0, start)}…${hash.slice(-end)}`;
}

/**
 * Classifies exact duplicate evidence strictly when complete 64-character
 * SHA-256 digests match. Files with failed hashing remain UNAVAILABLE.
 */
export function analyzeEvidence(records: EvidenceRecord[]): ForensicAnalysis {
  const hashMap = new Map<string, EvidenceRecord[]>();

  for (const rec of records) {
    if (rec.sha256 && (rec.processingStatus === 'SUCCESS' || rec.processingStatus === 'EMPTY_FILE')) {
      const normalized = rec.sha256.toLowerCase();
      const bucket = hashMap.get(normalized);
      if (bucket) {
        bucket.push(rec);
      } else {
        hashMap.set(normalized, [rec]);
      }
    }
  }

  // Assign deterministic group IDs ordered by first appearance
  const groupIdByHash = new Map<string, string>();
  let groupCounter = 1;
  for (const [hash, group] of hashMap.entries()) {
    if (group.length > 1) {
      groupIdByHash.set(hash, `DUP-${String(groupCounter).padStart(3, '0')}`);
      groupCounter += 1;
    }
  }

  const annotated: AnnotatedEvidenceRecord[] = records.map((rec) => {
    if (!rec.sha256 || rec.processingStatus === 'ERROR') {
      return { ...rec, duplicateStatus: 'UNAVAILABLE', duplicateGroupId: 'NONE' };
    }
    const gid = groupIdByHash.get(rec.sha256.toLowerCase());
    if (gid) {
      return { ...rec, duplicateStatus: 'DUPLICATE', duplicateGroupId: gid };
    }
    return { ...rec, duplicateStatus: 'UNIQUE', duplicateGroupId: 'NONE' };
  });

  const duplicateGroups: DuplicateGroup[] = [];
  for (const [hash, gid] of groupIdByHash.entries()) {
    const files = annotated.filter((r) => r.duplicateGroupId === gid);
    const size = files[0]?.sizeBytes ?? 0;
    const duplicateCopiesCount = Math.max(0, files.length - 1);
    duplicateGroups.push({
      groupId: gid,
      sha256: hash,
      fileSizeBytes: size,
      files,
      duplicateCopiesCount,
      redundantBytes: duplicateCopiesCount * size,
      totalGroupBytes: files.reduce((acc, f) => acc + f.sizeBytes, 0),
    });
  }

  const uniqueFiles = annotated.filter((r) => r.duplicateStatus === 'UNIQUE');
  const failedFiles = annotated.filter((r) => r.processingStatus === 'ERROR');
  const totalStorageBytes = annotated.reduce((acc, r) => acc + r.sizeBytes, 0);
  const redundantStorageBytes = duplicateGroups.reduce((acc, g) => acc + g.redundantBytes, 0);
  const totalDuplicateCopies = duplicateGroups.reduce((acc, g) => acc + g.duplicateCopiesCount, 0);
  const totalFilesInDuplicateGroups = duplicateGroups.reduce((acc, g) => acc + g.files.length, 0);

  return {
    records: annotated,
    duplicateGroups,
    uniqueFiles,
    failedFiles,
    totalFiles: annotated.length,
    totalUniqueFiles: uniqueFiles.length + duplicateGroups.length,
    totalDuplicateCopies,
    totalFilesInDuplicateGroups,
    totalStorageBytes,
    redundantStorageBytes,
  };
}

/**
 * Verifies a calculated SHA-256 digest against a previously recorded baseline.
 */
export function verifyFileIntegrity(
  expectedRaw: string,
  calculatedHash: string | null
): { outcome: VerificationOutcome; details: string } {
  const cleaned = expectedRaw.trim();
  if (!isValidSha256Hex(cleaned)) {
    return {
      outcome: 'INVALID INPUT',
      details:
        cleaned.length === 0
          ? 'No baseline SHA-256 hash was supplied. Enter exactly 64 hexadecimal characters (0–9, a–f).'
          : `Supplied value has length ${cleaned.length} and/or contains non-hexadecimal characters. A valid SHA-256 hash must be exactly 64 hexadecimal characters.`,
    };
  }

  if (!calculatedHash || !isValidSha256Hex(calculatedHash)) {
    return {
      outcome: 'INVALID INPUT',
      details: 'Target file hash could not be computed or is unavailable.',
    };
  }

  if (cleaned.toLowerCase() === calculatedHash.toLowerCase()) {
    return {
      outcome: 'INTEGRITY VERIFIED',
      details:
        'All 256 bits (64 hexadecimal characters) match exactly. The file content matches the baseline digest recorded previously.',
    };
  }

  return {
    outcome: 'HASH MISMATCH',
    details:
      'The calculated SHA-256 digest differs from the supplied baseline hash. The file contents may have been altered, truncated, corrupted, or substituted.',
  };
}

/** Safely escape RFC-4180 CSV field and neutralize spreadsheet formula injection. */
function csvEscape(value: string | number): string {
  let str = String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildForensicCsv(analysis: ForensicAnalysis): string {
  const headers = [
    'file_name',
    'file_path',
    'file_extension',
    'file_size_bytes',
    'sha256_hash',
    'duplicate_status',
    'duplicate_group_id',
    'analysis_timestamp',
    'processing_status',
  ];

  const rows = analysis.records.map((r) =>
    [
      r.fileName,
      r.filePath,
      r.extension,
      r.sizeBytes,
      r.sha256 ?? 'UNAVAILABLE',
      r.duplicateStatus,
      r.duplicateGroupId,
      r.analysisTimestamp,
      r.processingStatus,
    ]
      .map(csvEscape)
      .join(',')
  );

  return [headers.join(','), ...rows].join('\r\n');
}

function getExtensionCategory(ext: string): { label: string; code: number } {
  const e = ext.toLowerCase();
  if (['.txt', '.log', '.md', '.rtf'].includes(e)) return { label: 'Text / Log', code: 0.2 };
  if (['.csv', '.json', '.xml', '.tsv'].includes(e)) return { label: 'Structured Data', code: 0.45 };
  if (['.pdf', '.doc', '.docx', '.xls', '.xlsx'].includes(e)) return { label: 'Document', code: 0.65 };
  if (['.png', '.jpg', '.jpeg', '.gif', '.bmp', '.webp'].includes(e)) return { label: 'Image', code: 0.8 };
  if (['.bin', '.dat', '.raw', '.dd', '.img', '.zip'].includes(e)) return { label: 'Binary / Archive', code: 1.0 };
  return { label: 'Other', code: 0.05 };
}

/**
 * Optional deterministic K-Means clustering on file metadata ONLY
 * (log10(size + 1), extension category code, folder depth).
 *
 * Strictly advisory: clusters indicate similarity in metadata characteristics
 * and MUST NEVER be treated as proof that two files are identical.
 */
export function runMetadataClustering(
  records: AnnotatedEvidenceRecord[],
  requestedK = 3
): ClusteringResult | null {
  const valid = records.filter((r) => r.processingStatus !== 'ERROR');
  if (valid.length < 2) return null;

  const k = Math.max(2, Math.min(requestedK, valid.length));

  const rawPoints = valid.map((record) => {
    const logSize = Math.log10(record.sizeBytes + 1);
    const cat = getExtensionCategory(record.extension);
    const folderDepth = getFolderDepth(record.filePath);
    return {
      record,
      logSize,
      extensionCategory: cat.label,
      extensionCode: cat.code,
      folderDepth,
    };
  });

  // Min-max normalize features into [0, 1]
  const minMax = (vals: number[]) => {
    const min = Math.min(...vals);
    const max = Math.max(...vals);
    const span = max - min || 1;
    return { min, span };
  };

  const sizeNorm = minMax(rawPoints.map((p) => p.logSize));
  const depthNorm = minMax(rawPoints.map((p) => p.folderDepth));

  const vectors: [number, number, number][] = rawPoints.map((p) => [
    (p.logSize - sizeNorm.min) / sizeNorm.span,
    p.extensionCode,
    (p.folderDepth - depthNorm.min) / depthNorm.span,
  ]);

  // Deterministic centroid initialization evenly spaced by logSize
  const sortedIndices = rawPoints
    .map((_, idx) => idx)
    .sort((a, b) => vectors[a][0] - vectors[b][0] || vectors[a][1] - vectors[b][1]);

  const centroids: [number, number, number][] = [];
  for (let c = 0; c < k; c++) {
    const idx = sortedIndices[Math.floor((c * (sortedIndices.length - 1)) / (k - 1 || 1))];
    centroids.push([...vectors[idx]]);
  }

  let assignments = new Array<number>(vectors.length).fill(0);
  let iterations = 0;
  const maxIterations = 25;

  const distSq = (a: [number, number, number], b: [number, number, number]) =>
    (a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2;

  for (let iter = 0; iter < maxIterations; iter++) {
    iterations = iter + 1;
    let changed = false;

    for (let i = 0; i < vectors.length; i++) {
      let bestC = 0;
      let bestD = Infinity;
      for (let c = 0; c < k; c++) {
        const d = distSq(vectors[i], centroids[c]);
        if (d < bestD) {
          bestD = d;
          bestC = c;
        }
      }
      if (assignments[i] !== bestC) {
        assignments[i] = bestC;
        changed = true;
      }
    }

    const sums = Array.from({ length: k }, () => [0, 0, 0]);
    const counts = new Array<number>(k).fill(0);

    for (let i = 0; i < vectors.length; i++) {
      const c = assignments[i];
      sums[c][0] += vectors[i][0];
      sums[c][1] += vectors[i][1];
      sums[c][2] += vectors[i][2];
      counts[c] += 1;
    }

    for (let c = 0; c < k; c++) {
      if (counts[c] > 0) {
        centroids[c] = [sums[c][0] / counts[c], sums[c][1] / counts[c], sums[c][2] / counts[c]];
      }
    }

    if (!changed) break;
  }

  let inertia = 0;
  for (let i = 0; i < vectors.length; i++) {
    inertia += distSq(vectors[i], centroids[assignments[i]]);
  }

  const points: ClusterPoint[] = rawPoints.map((p, i) => ({
    ...p,
    clusterId: assignments[i] + 1,
  }));

  const clusters: ClusterSummary[] = [];
  for (let c = 1; c <= k; c++) {
    const members = points.filter((p) => p.clusterId === c);
    if (members.length === 0) continue;

    const sizes = members.map((m) => m.record.sizeBytes);
    const catCounts = new Map<string, number>();
    for (const m of members) {
      catCounts.set(m.extensionCategory, (catCounts.get(m.extensionCategory) ?? 0) + 1);
    }
    const dominantCategory = [...catCounts.entries()].sort((a, b) => b[1] - a[1])[0][0];

    clusters.push({
      clusterId: c,
      label: `Cluster ${c}`,
      fileCount: members.length,
      minSizeBytes: Math.min(...sizes),
      maxSizeBytes: Math.max(...sizes),
      dominantExtensionCategory: dominantCategory,
      files: members.map((m) => m.record),
    });
  }

  return {
    k,
    points,
    clusters,
    iterations,
    inertia,
    disclaimer:
      'K-Means clusters files solely by normalized metadata (log file size, extension category, and folder depth). Two files in the same cluster may have completely different contents. Only a full SHA-256 hash match identifies exact duplicates.',
  };
}
