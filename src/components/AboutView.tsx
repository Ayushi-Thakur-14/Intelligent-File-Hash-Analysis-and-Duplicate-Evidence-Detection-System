import React from 'react';
import {
  Play,
  Download,
  Copy,
  Check,
  CheckCircle2,
  XCircle,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  runLiveVerificationSuite,
  type AutomatedTestResult,
} from '../utils/sampleDataset';

import mainPy from '../../python_streamlit_project/main.py?raw';
import enginePy from '../../python_streamlit_project/forensics_engine.py?raw';
import clusteringPy from '../../python_streamlit_project/clustering.py?raw';
import testsPy from '../../python_streamlit_project/test_forensics.py?raw';
import requirementsTxt from '../../python_streamlit_project/requirements.txt?raw';
import readmeMd from '../../python_streamlit_project/README.md?raw';

const PYTHON_FILES = [
  { name: 'main.py', description: 'Streamlit UI with all 7 navigation sections', content: mainPy },
  {
    name: 'forensics_engine.py',
    description: 'Chunked SHA-256 hashing, recursive scan, duplicate detection, CSV export',
    content: enginePy,
  },
  {
    name: 'clustering.py',
    description: 'Optional pure-Python K-Means metadata clustering module',
    content: clusteringPy,
  },
  {
    name: 'test_forensics.py',
    description: 'Automated unittest suite covering all 5 required test cases',
    content: testsPy,
  },
  {
    name: 'requirements.txt',
    description: 'Minimal offline Python dependencies',
    content: requirementsTxt,
  },
  {
    name: 'README.md',
    description: 'Installation, execution, testing, and safety documentation',
    content: readmeMd,
  },
];

export function AboutView() {
  const [testResults, setTestResults] = React.useState<AutomatedTestResult[] | null>(null);
  const [runningTests, setRunningTests] = React.useState(false);
  const [selectedFile, setSelectedFile] = React.useState(PYTHON_FILES[0].name);
  const [copiedCode, setCopiedCode] = React.useState(false);

  const activeFile = PYTHON_FILES.find((f) => f.name === selectedFile) ?? PYTHON_FILES[0];

  const handleRunTests = async () => {
    setRunningTests(true);
    const results = await runLiveVerificationSuite();
    setTestResults(results);
    setRunningTests(false);
  };

  const handleDownloadFile = (name: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleCopyCode = async () => {
    try {
      await navigator.clipboard.writeText(activeFile.content);
      setCopiedCode(true);
      setTimeout(() => setCopiedCode(false), 1500);
    } catch {
      // Clipboard may be restricted
    }
  };

  return (
    <div className="space-y-8">
      {/* Academic Project Overview */}
      <section className="max-w-3xl">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
          About the Project
        </h1>
        <p className="mt-2 text-sm text-slate-600 leading-relaxed">
          The <strong>Intelligent File Hash Analysis and Duplicate Evidence Detection System</strong>{' '}
          is an offline, beginner-friendly digital forensics workbench designed for an{' '}
          <strong>M.Sc. Digital Forensics and Information Security</strong> academic project. It
          requires no paid APIs, external AI services, or GPU hardware.
        </p>
      </section>

      {/* Evidence Safety & Methodology */}
      <section className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-lg p-6">
          <div className="flex items-center gap-2 text-slate-900 font-semibold text-base">
            <ShieldCheck className="w-4 h-4 text-blue-700" />
            <h2>Evidence Safety Principles</h2>
          </div>
          <ul className="mt-3 space-y-2 text-sm text-slate-600 list-disc list-inside leading-relaxed">
            <li>Original evidence files are read strictly read-only and never altered or deleted.</li>
            <li>Chunk-based streaming prevents large files from exhausting memory.</li>
            <li>Relative folder paths are retained so identical filenames in separate directories never collide.</li>
            <li>Empty 0-byte files and unreadable files are safely reported without halting the batch.</li>
            <li>Exact duplicate matching requires full 256-bit (64-hex-character) digest equality.</li>
          </ul>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-6">
          <h2 className="font-semibold text-base text-slate-900">
            Deterministic Cryptography vs. Optional Clustering
          </h2>
          <p className="mt-3 text-sm text-slate-600 leading-relaxed">
            <strong>SHA-256 hashing is NOT artificial intelligence.</strong> It is a deterministic
            cryptographic hash function (FIPS 180-4) where identical bytes always produce the same
            256-bit digest, and even a 1-bit edit changes the entire output.
          </p>
          <p className="mt-3 text-sm text-slate-600 leading-relaxed">
            The optional <strong>K-Means clustering</strong> view groups files strictly by metadata
            (log file size, extension category, and folder depth). It is solely an exploratory triage
            aid and never proves file identity. Likewise, a matching hash supports integrity
            verification but does not independently establish a complete chain of custody.
          </p>
        </div>
      </section>

      {/* Live Automated Test Suite (5 Required Cases) */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Live Verification Test Suite (5 Required Scenarios)
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Executes real chunk-based SHA-256 calculations in the browser and compares actual
              outputs against expected forensic behaviour.
            </p>
          </div>
          <button
            type="button"
            onClick={handleRunTests}
            disabled={runningTests}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-md bg-blue-700 text-white text-sm font-medium hover:bg-blue-800 transition-colors shrink-0 disabled:opacity-60 cursor-pointer"
          >
            <Play className="w-4 h-4" />
            {runningTests ? 'Running Tests…' : 'Run All 5 Tests'}
          </button>
        </div>

        {!testResults ? (
          <div className="p-6 text-sm text-slate-600">
            Click <strong>Run All 5 Tests</strong> to execute live SHA-256 verification checks for
            identical renamed files, modified content (avalanche effect), post-acquisition hash
            mismatch, 0-byte empty file handling, and multi-folder relative paths.
          </div>
        ) : (
          <div className="divide-y divide-slate-200">
            {testResults.map((t) => (
              <div key={t.id} className="p-5 flex items-start gap-3">
                {t.passed ? (
                  <CheckCircle2 className="w-5 h-5 text-emerald-700 shrink-0 mt-0.5" />
                ) : (
                  <XCircle className="w-5 h-5 text-red-700 shrink-0 mt-0.5" />
                )}
                <div className="min-w-0 flex-1 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-slate-500">{t.id}</span>
                    <span className="font-semibold text-slate-900">{t.name}</span>
                    <span
                      className={`text-xs font-semibold ml-auto ${
                        t.passed ? 'text-emerald-700' : 'text-red-700'
                      }`}
                    >
                      {t.passed ? 'PASS' : 'FAIL'}
                    </span>
                  </div>
                  <div className="mt-2 grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
                    <p className="text-slate-600">
                      <span className="font-medium text-slate-800">Expected:</span> {t.expected}
                    </p>
                    <p className="text-slate-600 font-mono">
                      <span className="font-sans font-medium text-slate-800">Actual:</span>{' '}
                      {t.actual}
                    </p>
                  </div>
                  <p className="mt-1.5 text-xs text-slate-500">{t.explanation}</p>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Companion Python & Streamlit Project Source Bundle */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-slate-600" />
              <h2 className="text-base font-semibold text-slate-900">
                Python &amp; Streamlit Source Code Bundle
              </h2>
            </div>
            <p className="text-xs text-slate-500 mt-0.5">
              Download the complete local Python 3 + Streamlit project (<code className="font-mono">python_streamlit_project/</code>) for offline academic submission.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleCopyCode}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
            >
              {copiedCode ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-700" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  Copy
                </>
              )}
            </button>
            <button
              type="button"
              onClick={() => handleDownloadFile(activeFile.name, activeFile.content)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              Download {activeFile.name}
            </button>
          </div>
        </div>

        <div className="flex flex-wrap gap-1 px-4 py-2.5 border-b border-slate-200 bg-slate-50">
          {PYTHON_FILES.map((file) => (
            <button
              key={file.name}
              type="button"
              onClick={() => setSelectedFile(file.name)}
              className={`px-3 py-1.5 text-xs font-mono rounded-sm transition-colors whitespace-nowrap cursor-pointer ${
                selectedFile === file.name
                  ? 'bg-white text-slate-900 font-semibold shadow-xs border border-slate-200'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {file.name}
            </button>
          ))}
        </div>

        <div className="px-6 py-2.5 border-b border-slate-200 bg-white text-xs text-slate-600">
          {activeFile.description}
        </div>

        <pre className="p-5 bg-slate-950 text-slate-100 font-mono text-[12px] leading-relaxed overflow-x-auto max-h-[420px]">
          <code>{activeFile.content}</code>
        </pre>

        <div className="px-6 py-4 border-t border-slate-200 bg-slate-50 text-xs text-slate-700 space-y-1">
          <p className="font-semibold text-slate-900">Run locally with Python &amp; Streamlit:</p>
          <p className="font-mono text-slate-600">
            pip install -r requirements.txt &amp;&amp; streamlit run main.py
          </p>
        </div>
      </section>
    </div>
  );
}
