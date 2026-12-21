import React from 'react';
import { Menu, Download, FlaskConical } from 'lucide-react';
import { Sidebar, NAV_ITEMS, type NavSection } from './components/Sidebar';
import { DashboardView } from './components/DashboardView';
import { UploadView } from './components/UploadView';
import { HashGeneratorView } from './components/HashGeneratorView';
import { DuplicatesView } from './components/DuplicatesView';
import { IntegrityView } from './components/IntegrityView';
import { ReportsView } from './components/ReportsView';
import { AboutView } from './components/AboutView';
import {
  type EvidenceRecord,
  type VerificationLog,
  analyzeEvidence,
  buildForensicCsv,
} from './utils/forensics';
import { loadSampleEvidenceRecords } from './utils/sampleDataset';

export default function App() {
  const [activeSection, setActiveSection] = React.useState<NavSection>('dashboard');
  const [mobileMenuOpen, setMobileMenuOpen] = React.useState(false);
  const [records, setRecords] = React.useState<EvidenceRecord[]>([]);
  const [verificationLogs, setVerificationLogs] = React.useState<VerificationLog[]>([]);
  const [chunkSizeBytes, setChunkSizeBytes] = React.useState<number>(1024 * 1024);
  const [isLoadingSample, setIsLoadingSample] = React.useState(false);

  const analysis = React.useMemo(() => analyzeEvidence(records), [records]);
  const failureCount = React.useMemo(
    () => verificationLogs.filter((v) => v.outcome === 'HASH MISMATCH').length,
    [verificationLogs]
  );

  const currentNav = NAV_ITEMS.find((n) => n.id === activeSection) ?? NAV_ITEMS[0];

  const handleAddRecords = (newRecords: EvidenceRecord[]) => {
    setRecords((prev) => [...prev, ...newRecords]);
  };

  const handleClearAll = () => {
    setRecords([]);
  };

  const handleLoadSample = async () => {
    setIsLoadingSample(true);
    try {
      const sample = await loadSampleEvidenceRecords(chunkSizeBytes);
      // Avoid duplicating identical sample IDs if clicked more than once
      setRecords((prev) => {
        const existingIds = new Set(prev.map((r) => r.id));
        const fresh = sample.filter((s) => !existingIds.has(s.id));
        return fresh.length > 0 ? [...prev, ...fresh] : prev;
      });
    } finally {
      setIsLoadingSample(false);
    }
  };

  const handleLogVerification = (entry: VerificationLog) => {
    setVerificationLogs((prev) => [entry, ...prev]);
  };

  const handleQuickExportCsv = () => {
    if (analysis.totalFiles === 0) return;
    const csv = buildForensicCsv(analysis);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `forensic_hash_report_${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen flex bg-[#F7F8FA] text-slate-900">
      <Sidebar
        active={activeSection}
        onSelect={setActiveSection}
        fileCount={analysis.totalFiles}
        duplicateGroupCount={analysis.duplicateGroups.length}
        verificationFailureCount={failureCount}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        {/* Clean Top Bar: breadcrumb on left, 1 primary action on right */}
        <header className="sticky top-0 z-30 h-16 bg-white/95 backdrop-blur-xs border-b border-slate-200 px-4 sm:px-8 flex items-center justify-between gap-4 no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 rounded-md text-slate-600 hover:bg-slate-100 hover:text-slate-900"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0 whitespace-nowrap">
              <span className="text-slate-500 hidden sm:inline">Forensic Hash Lab</span>
              <span className="text-slate-300 hidden sm:inline" aria-hidden="true">
                /
              </span>
              <span className="font-semibold text-slate-900 truncate">{currentNav.label}</span>
            </div>
          </div>

          <div className="shrink-0">
            {analysis.totalFiles > 0 ? (
              <button
                type="button"
                onClick={handleQuickExportCsv}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                Export CSV
              </button>
            ) : (
              <button
                type="button"
                onClick={handleLoadSample}
                disabled={isLoadingSample}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 disabled:opacity-60 cursor-pointer"
              >
                <FlaskConical className="w-3.5 h-3.5" />
                {isLoadingSample ? 'Hashing…' : 'Load Samples'}
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 px-4 sm:px-8 py-6 sm:py-8 max-w-[1320px] w-full mx-auto">
          {activeSection === 'dashboard' && (
            <DashboardView
              analysis={analysis}
              verificationLogs={verificationLogs}
              onLoadSample={handleLoadSample}
              isLoadingSample={isLoadingSample}
              onNavigate={setActiveSection}
            />
          )}

          {activeSection === 'upload' && (
            <UploadView
              records={analysis.records}
              chunkSizeBytes={chunkSizeBytes}
              onChangeChunkSize={setChunkSizeBytes}
              onAddRecords={handleAddRecords}
              onClearAll={handleClearAll}
              onLoadSample={handleLoadSample}
              isLoadingSample={isLoadingSample}
            />
          )}

          {activeSection === 'hashes' && (
            <HashGeneratorView records={analysis.records} onNavigate={setActiveSection} />
          )}

          {activeSection === 'duplicates' && (
            <DuplicatesView analysis={analysis} onNavigate={setActiveSection} />
          )}

          {activeSection === 'integrity' && (
            <IntegrityView
              records={analysis.records}
              verificationLogs={verificationLogs}
              chunkSizeBytes={chunkSizeBytes}
              onLogVerification={handleLogVerification}
            />
          )}

          {activeSection === 'reports' && (
            <ReportsView
              analysis={analysis}
              verificationLogs={verificationLogs}
              onNavigate={setActiveSection}
            />
          )}

          {activeSection === 'about' && <AboutView />}
        </main>
      </div>
    </div>
  );
}
