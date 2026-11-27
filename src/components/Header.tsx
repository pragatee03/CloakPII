import { memo } from 'react';
import { ShieldCheck, Lock, HelpCircle, Cpu, Layers } from 'lucide-react';

export type ActiveNavTab = 'workspace' | 'how-it-works' | 'privacy' | 'help';

interface HeaderProps {
  activeTab: ActiveNavTab;
  onSelectTab: (tab: ActiveNavTab) => void;
}

const NAV_ITEMS: ReadonlyArray<{
  id: ActiveNavTab;
  label: string;
  icon: typeof Layers;
}> = [
  { id: 'workspace', label: 'Dashboard', icon: Layers },
  { id: 'how-it-works', label: 'How It Works', icon: Cpu },
  { id: 'privacy', label: 'Privacy & Security', icon: Lock },
  { id: 'help', label: 'Help & Docs', icon: HelpCircle },
];

export const Header = memo(function Header({ activeTab, onSelectTab }: HeaderProps) {
  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-[#070d19]/95 backdrop-blur-md">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/40 bg-gradient-to-br from-cyan-500/20 via-teal-500/15 to-blue-600/20 shadow-lg shadow-cyan-950/40">
            <ShieldCheck className="h-5 w-5 text-cyan-300" aria-hidden="true" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-lg font-bold tracking-tight text-white">Cloak-PII</span>
              <span className="rounded-full border border-cyan-500/30 bg-cyan-950/60 px-2 py-0.5 text-[11px] font-medium text-cyan-300">
                Client-Side
              </span>
            </div>
            <p className="text-xs text-slate-400">Your Data. Your Browser. Your Privacy.</p>
          </div>
        </div>

        <nav aria-label="Primary navigation" className="flex flex-wrap items-center gap-1.5">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${
                  isActive
                    ? 'border border-cyan-500/40 bg-cyan-500/15 text-cyan-200'
                    : 'border border-transparent text-slate-300 hover:bg-slate-800/70 hover:text-white'
                }`}
              >
                <Icon className="h-4 w-4" aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div
          className="inline-flex items-center gap-2 rounded-full border border-teal-500/35 bg-teal-950/40 px-3 py-1 text-xs font-medium text-teal-200"
          title="All parsing, PII detection, checksum validation, and redaction run locally inside browser memory or a local Web Worker. No document content is transmitted to external servers or persisted to browser storage."
        >
          <span
            className="h-2 w-2 rounded-full bg-teal-400 shadow-[0_0_8px_rgba(45,212,191,0.8)]"
            aria-hidden="true"
          />
          <span>Local Browser Processing • No Server Uploads</span>
        </div>
      </div>
    </header>
  );
});
