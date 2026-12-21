import { computeFileSha256Chunked, computeTextSha256 } from './sha256';
import { type EvidenceRecord, getExtension } from './forensics';

export interface SampleCaseSpec {
  id: string;
  fileName: string;
  filePath: string;
  content: string | Uint8Array;
  note: string;
}

export const MODIFIED_FILE_ORIGINAL_V1_CONTENT = [
  'WITNESS STATEMENT - CASE DF-2026-041',
  'Date Recorded: 2026-11-18T14:22:00Z',
  'Investigator: Analyst M. Rao',
  'Observation: Workstation terminal remained locked between 21:00 and 21:45 UTC.',
  'Status: Signed original acquisition copy.',
].join('\n');

export const MODIFIED_FILE_ORIGINAL_V1_HASH = computeTextSha256(
  MODIFIED_FILE_ORIGINAL_V1_CONTENT
);

const IDENTICAL_MEMO_CONTENT = [
  'INTERNAL INCIDENT MEMO #409',
  'System: Finance File Server (fs-02.internal)',
  'Finding: Unauthorized USB mass storage mount detected at 03:14:09 UTC.',
  'Device Serial: KINGSTON-DT-98412A',
  'Preservation: Read-only logical image created.',
].join('\n');

const SHARED_ATTACHMENT_CSV = [
  'timestamp,source_ip,dest_ip,port,action',
  '2026-11-19T08:01:12Z,192.168.14.22,10.20.4.5,443,ALLOW',
  '2026-11-19T08:01:47Z,192.168.14.22,10.20.4.5,445,BLOCK',
  '2026-11-19T08:02:05Z,192.168.14.88,10.20.4.12,22,ALLOW',
  '2026-11-19T08:03:19Z,192.168.14.22,10.20.4.5,445,BLOCK',
].join('\n');

export const SAMPLE_DATASET_SPECS: SampleCaseSpec[] = [
  {
    id: 'sample-1',
    fileName: 'incident_memo_original.txt',
    filePath: 'sample_evidence/case_01/incident_memo_original.txt',
    content: IDENTICAL_MEMO_CONTENT,
    note: 'Test Case 1: Identical content to copied_memo_backup.txt (different filename).',
  },
  {
    id: 'sample-2',
    fileName: 'copied_memo_backup.txt',
    filePath: 'sample_evidence/case_01/archive/copied_memo_backup.txt',
    content: IDENTICAL_MEMO_CONTENT,
    note: 'Test Case 1: Exact byte duplicate of incident_memo_original.txt.',
  },
  {
    id: 'sample-3',
    fileName: 'firewall_log_alpha.log',
    filePath: 'sample_evidence/case_02/firewall_log_alpha.log',
    content: [
      '2026-11-20T10:00:01Z DENY TCP 198.51.100.12:51234 -> 203.0.113.4:22',
      '2026-11-20T10:00:05Z ALLOW TCP 192.0.2.15:44122 -> 203.0.113.9:443',
      '2026-11-20T10:00:09Z DENY UDP 198.51.100.77:53120 -> 203.0.113.4:53',
    ].join('\n'),
    note: 'Test Case 2: Unique firewall log (different content from beta).',
  },
  {
    id: 'sample-4',
    fileName: 'firewall_log_beta.log',
    filePath: 'sample_evidence/case_02/firewall_log_beta.log',
    content: [
      '2026-11-20T10:00:01Z DENY TCP 198.51.100.12:51234 -> 203.0.113.4:22',
      '2026-11-20T10:00:05Z ALLOW TCP 192.0.2.15:44122 -> 203.0.113.9:443',
      '2026-11-20T10:00:09Z ALLOW UDP 198.51.100.77:53120 -> 203.0.113.4:53',
    ].join('\n'),
    note: 'Test Case 2: Differs from alpha by a single word (DENY -> ALLOW), proving avalanche effect.',
  },
  {
    id: 'sample-5',
    fileName: 'witness_statement_modified.txt',
    filePath: 'sample_evidence/case_03/witness_statement_modified.txt',
    content: MODIFIED_FILE_ORIGINAL_V1_CONTENT.replace('21:45 UTC', '22:15 UTC'),
    note: 'Test Case 3: Modified after v1 baseline hash was recorded (timestamp altered 21:45 -> 22:15).',
  },
  {
    id: 'sample-6',
    fileName: 'empty_capture.bin',
    filePath: 'sample_evidence/case_04/empty_capture.bin',
    content: new Uint8Array(0),
    note: 'Test Case 4: Zero-byte empty file (expected SHA-256 e3b0c442...).',
  },
  {
    id: 'sample-7',
    fileName: 'attachment_01.csv',
    filePath: 'sample_evidence/case_05/email/attachment_01.csv',
    content: SHARED_ATTACHMENT_CSV,
    note: 'Test Case 5: Nested folder duplicate (email directory).',
  },
  {
    id: 'sample-8',
    fileName: 'attachment_usb_copy.csv',
    filePath: 'sample_evidence/case_05/usb_backup/attachment_usb_copy.csv',
    content: SHARED_ATTACHMENT_CSV,
    note: 'Test Case 5: Nested folder duplicate (usb_backup directory).',
  },
  {
    id: 'sample-9',
    fileName: 'packet_notes.txt',
    filePath: 'sample_evidence/case_05/network/packet_notes.txt',
    content: [
      'PCAP Review Notes',
      'Observed repeated SMB port 445 probes from internal subnet 192.168.14.0/24.',
      'No external DNS tunneling indicators found in capture window.',
    ].join('\n'),
    note: 'Test Case 5: Unique nested file in network directory.',
  },
  {
    id: 'sample-10',
    fileName: 'evidence_header.bin',
    filePath: 'sample_evidence/case_05/images/evidence_header.bin',
    content: new Uint8Array(
      Array.from({ length: 2048 }, (_, i) => (i * 37 + 13) % 256)
    ),
    note: 'Test Case 5: Larger binary stub (2 KB) for chunking and metadata clustering variety.',
  },
  {
    id: 'sample-11',
    fileName: 'audit_trail_export.csv',
    filePath: 'sample_evidence/case_05/archive/audit_trail_export.csv',
    content: Array.from(
      { length: 40 },
      (_, i) =>
        `2026-11-20T09:${String(i % 60).padStart(2, '0')}:00Z,analyst_${(i % 3) + 1},READ_ONLY_ACCESS,ITEM_${100 + i}`
    ).join('\n'),
    note: 'Test Case 5: Larger CSV log (~2.5 KB) in nested archive directory.',
  },
];

export async function loadSampleEvidenceRecords(
  chunkSizeBytes = 1024 * 1024
): Promise<EvidenceRecord[]> {
  const results: EvidenceRecord[] = [];
  const timestamp = new Date().toISOString();

  for (const spec of SAMPLE_DATASET_SPECS) {
    const blob =
      typeof spec.content === 'string'
        ? new Blob([spec.content], { type: 'text/plain;charset=utf-8' })
        : new Blob([spec.content as BlobPart], { type: 'application/octet-stream' });

    const { sha256, chunksProcessed, durationMs } = await computeFileSha256Chunked(
      blob,
      chunkSizeBytes
    );

    results.push({
      id: spec.id,
      fileName: spec.fileName,
      filePath: spec.filePath,
      extension: getExtension(spec.fileName),
      sizeBytes: blob.size,
      sha256,
      processingStatus: blob.size === 0 ? 'EMPTY_FILE' : 'SUCCESS',
      chunksProcessed,
      chunkSizeBytes,
      durationMs,
      analysisTimestamp: timestamp,
      isSample: true,
      note: spec.note,
    });
  }

  return results;
}

export interface AutomatedTestResult {
  id: string;
  name: string;
  expected: string;
  actual: string;
  passed: boolean;
  explanation: string;
}

/** Runs all 5 required academic test cases live using real SHA-256 calculations. */
export async function runLiveVerificationSuite(): Promise<AutomatedTestResult[]> {
  const results: AutomatedTestResult[] = [];

  // Test 1: Two identical files with different names
  const file1A = new Blob([IDENTICAL_MEMO_CONTENT]);
  const file1B = new Blob([IDENTICAL_MEMO_CONTENT]);
  const h1A = (await computeFileSha256Chunked(file1A)).sha256;
  const h1B = (await computeFileSha256Chunked(file1B)).sha256;
  results.push({
    id: 'TC-01',
    name: 'Two identical files with different names',
    expected: 'Identical 64-char SHA-256 digests; classified as Duplicate Group',
    actual: h1A === h1B ? `MATCH (${h1A.slice(0, 12)}…)` : `MISMATCH`,
    passed: h1A === h1B,
    explanation:
      'SHA-256 depends solely on raw byte contents, not filename or directory location. Identical copies are always grouped together.',
  });

  // Test 2: Two files with different contents (1-word change)
  const alpha = new Blob([SAMPLE_DATASET_SPECS[2].content as string]);
  const beta = new Blob([SAMPLE_DATASET_SPECS[3].content as string]);
  const h2A = (await computeFileSha256Chunked(alpha)).sha256;
  const h2B = (await computeFileSha256Chunked(beta)).sha256;
  results.push({
    id: 'TC-02',
    name: 'Two files with different contents (DENY vs ALLOW)',
    expected: 'Completely distinct SHA-256 digests; classified as Unique',
    actual: h2A !== h2B ? `DISTINCT (${h2A.slice(0, 8)}… ≠ ${h2B.slice(0, 8)}…)` : 'COLLISION',
    passed: h2A !== h2B,
    explanation:
      'Demonstrates the cryptographic avalanche effect: changing a single word alters the entire 256-bit digest.',
  });

  // Test 3: Modified file after baseline hash recorded
  const modified = new Blob([SAMPLE_DATASET_SPECS[4].content as string]);
  const hModified = (await computeFileSha256Chunked(modified)).sha256;
  const mismatch = hModified !== MODIFIED_FILE_ORIGINAL_V1_HASH;
  results.push({
    id: 'TC-03',
    name: 'File modified after original hash was recorded',
    expected: 'HASH MISMATCH against recorded v1 baseline digest',
    actual: mismatch
      ? `HASH MISMATCH (v1: ${MODIFIED_FILE_ORIGINAL_V1_HASH.slice(0, 8)}… ≠ v2: ${hModified.slice(0, 8)}…)`
      : 'VERIFIED (unexpected)',
    passed: mismatch,
    explanation:
      'Altering the witness timestamp from 21:45 UTC to 22:15 UTC invalidates the baseline digest, immediately exposing post-acquisition modification.',
  });

  // Test 4: Empty 0-byte file
  const emptyBlob = new Blob([new Uint8Array(0)]);
  const hEmpty = (await computeFileSha256Chunked(emptyBlob)).sha256;
  const expectedEmpty = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  results.push({
    id: 'TC-04',
    name: 'Empty 0-byte file handling',
    expected: `EMPTY_FILE status with FIPS 180-4 empty hash (${expectedEmpty.slice(0, 12)}…)`,
    actual: hEmpty === expectedEmpty ? `MATCH (${hEmpty.slice(0, 12)}…)` : hEmpty,
    passed: hEmpty === expectedEmpty,
    explanation:
      'Zero-byte files do not raise read errors. The hasher cleanly produces the canonical SHA-256 empty-input digest.',
  });

  // Test 5: Multiple files across nested folders
  const nestedRecords = await loadSampleEvidenceRecords();
  const nestedGroup = nestedRecords.filter(
    (r) =>
      r.filePath.includes('case_05/email/') || r.filePath.includes('case_05/usb_backup/')
  );
  const pathsPreserved =
    nestedGroup.length === 2 &&
    nestedGroup[0].filePath !== nestedGroup[1].filePath &&
    nestedGroup[0].sha256 === nestedGroup[1].sha256;
  results.push({
    id: 'TC-05',
    name: 'Multiple files across different folders',
    expected: 'Relative paths preserved; cross-folder exact duplicates detected',
    actual: pathsPreserved
      ? `2 paths preserved & matched (${nestedGroup[0].sha256?.slice(0, 8)}…)`
      : 'FAILED',
    passed: pathsPreserved,
    explanation:
      'Recursive folder traversal retains full relative paths so duplicate files in separate directories never overwrite one another.',
  });

  return results;
}
