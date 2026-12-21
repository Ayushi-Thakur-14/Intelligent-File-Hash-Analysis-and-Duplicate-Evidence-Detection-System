import React from 'react';
import {
  LayoutDashboard,
  FolderUp,
  Hash,
  CopyCheck,
  ShieldCheck,
  FileSpreadsheet,
  BookOpen,
  X,
} from 'lucide-react';

export type NavSection =
  | 'dashboard'
  | 'upload'
  | 'hashes'
  | 'duplicates'
  | 'integrity'
  | 'reports'
  | 'about';

interface NavItem {
  id: NavSection;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

export const NAV_ITEMS: NavItem[] = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'upload', label: 'Upload & Analyse', icon: FolderUp },
  { id: 'hashes', label: 'SHA-256 Generator', icon: Hash },
  { id: 'duplicates', label: 'Duplicate Detection', icon: CopyCheck },
  { id: 'integrity', label: 'Integrity Verification', icon: ShieldCheck },
  { id: 'reports', label: 'Forensic Reports', icon: FileSpreadsheet },
  { id: 'about', label: 'About the Project', icon: BookOpen },
];

interface SidebarProps {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  fileCount: number;
  duplicateGroupCount: number;
  verificationFailureCount: number;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export function Sidebar({
  active,
  onSelect,
  fileCount,
  duplicateGroupCount,
  verificationFailureCount,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const handlePick = (id: NavSection) => {
    onSelect(id);
    onCloseMobile();
  };

  const getCountText = (id: NavSection): string | null => {
    if (id === 'upload' && fileCount > 0) return String(fileCount);
    if (id === 'duplicates' && duplicateGroupCount > 0) return String(duplicateGroupCount);
    if (id === 'integrity' && verificationFailureCount > 0) {
      return String(verificationFailureCount);
    }
    return null;
  };

  const navContent = (
    <div className="flex h-full flex-col bg-white border-r border-slate-200">
      <div className="flex items-center justify-between px-5 h-16 border-b border-slate-200">
        <div className="flex items-center gap-2.5 min-w-0">
          <svg
            width="24"
            height="24"
            viewBox="0 0 24 24"
            fill="none"
            className="shrink-0 text-blue-700"
            aria-hidden="true"
          >
            <rect
              x="2.5"
              y="2.5"
              width="19"
              height="19"
              rx="4"
              stroke="currentColor"
              strokeWidth="1.75"
            />
            <path
              d="M8.5 7v10M15.5 7v10M7 9.5h10M7 14.5h10"
              stroke="currentColor"
              strokeWidth="1.6"
              strokeLinecap="round"
            />
          </svg>
          <span className="font-semibold text-[15px] tracking-tight text-slate-900 whitespace-nowrap truncate">
            Forensic Hash Lab
          </span>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          className="lg:hidden p-1.5 rounded-md text-slate-500 hover:bg-slate-100 hover:text-slate-900"
          aria-label="Close navigation"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-0.5 overflow-y-auto" aria-label="Primary navigation">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = active === item.id;
          const count = getCountText(item.id);
          const isAlert = item.id === 'integrity' && verificationFailureCount > 0;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => handlePick(item.id)}
              aria-current={isActive ? 'page' : undefined}
              className={`w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-md text-[13.5px] font-medium transition-colors whitespace-nowrap text-left cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-700 ${
                isActive
                  ? 'bg-slate-100 text-slate-900'
                  : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
              }`}
            >
              <span className="flex items-center gap-2.5 min-w-0">
                <Icon
                  className={`w-4 h-4 shrink-0 ${isActive ? 'text-blue-700' : 'text-slate-400'}`}
                />
                <span className="truncate">{item.label}</span>
              </span>
              {count !== null && (
                <span
                  className={`font-mono tabular-nums text-xs shrink-0 ${
                    isAlert ? 'text-red-700 font-semibold' : 'text-slate-400'
                  }`}
                >
                  {count}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="px-5 py-4 border-t border-slate-200 text-xs text-slate-500 leading-relaxed">
        <p className="font-medium text-slate-700">Read-Only Local Processing</p>
        <p className="mt-1">
          Files are read in memory chunks inside your browser. Original evidence is never altered
          or uploaded.
        </p>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop sidebar */}
      <aside className="hidden lg:block lg:w-64 lg:shrink-0 lg:sticky lg:top-0 lg:h-screen no-print">
        {navContent}
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/30"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-64 max-w-[82vw] h-full shadow-xl">{navContent}</aside>
        </div>
      )}
    </>
  );
}
