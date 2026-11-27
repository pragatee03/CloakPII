import { lazy, Suspense, useCallback, useState } from 'react';
import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';
import { AuditDashboard } from './components/AuditDashboard.js';
import { CategoryCards } from './components/CategoryCards.js';
import { ErrorBoundary } from './components/ErrorBoundary.js';
import { Header, type ActiveNavTab } from './components/Header.js';
import { InputWorkspace } from './components/InputWorkspace.js';
import { ProcessingLog } from './components/ProcessingLog.js';
import { RedactionControls } from './components/RedactionControls.js';
import { SideBySideDiff } from './components/SideBySideDiff.js';
import { usePrivacyGuard } from './hooks/usePrivacyGuard.js';

const InfoViews = lazy(() =>
  import('./components/InfoViews.js').then((mod) => ({ default: mod.InfoViews })),
);

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveNavTab>('workspace');
  const pg = usePrivacyGuard();
  const { setNotice } = pg;

  const handleReturnToWorkspace = useCallback(() => {
    setActiveTab('workspace');
  }, []);

  const handleDismissNotice = useCallback(() => {
    setNotice(null);
  }, [setNotice]);

  return (
    <div className="flex min-h-screen flex-col bg-[#060b14] text-slate-100">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-3 focus:z-50 focus:rounded-lg focus:bg-cyan-500 focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-slate-950"
      >
        Skip to main content
      </a>

      {/* Subtle cybersecurity radial backdrop */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-x-0 top-0 h-80 bg-gradient-to-b from-cyan-950/20 via-teal-950/10 to-transparent"
      />

      <Header activeTab={activeTab} onSelectTab={setActiveTab} />

      {/* Screen-reader live region for scan, mode, and export announcements */}
      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {pg.announcement}
      </div>

      <main id="main-content" className="relative mx-auto w-full max-w-7xl flex-1 space-y-6 px-4 py-6 sm:px-6">
        <ErrorBoundary onResetSession={pg.clearDocument}>
          {pg.notice && (
            <div
              role="status"
              className={`flex items-center justify-between gap-3 rounded-xl border px-4 py-2.5 text-xs ${
                pg.notice.type === 'success'
                  ? 'border-emerald-500/40 bg-emerald-950/40 text-emerald-100'
                  : pg.notice.type === 'error'
                    ? 'border-rose-500/40 bg-rose-950/40 text-rose-100'
                    : 'border-cyan-500/40 bg-cyan-950/40 text-cyan-100'
              }`}
            >
              <div className="flex items-center gap-2">
                {pg.notice.type === 'success' ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                ) : pg.notice.type === 'error' ? (
                  <AlertCircle className="h-4 w-4 text-rose-400" aria-hidden="true" />
                ) : (
                  <Info className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                )}
                <span>{pg.notice.message}</span>
              </div>
              <button
                type="button"
                onClick={handleDismissNotice}
                aria-label="Dismiss notification"
                className="rounded p-1.5 text-slate-300 hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
          )}

          {activeTab !== 'workspace' ? (
            <Suspense
              fallback={
                <div className="rounded-2xl border border-slate-800 bg-[#0b1220] p-6 text-sm text-slate-300">
                  Loading documentation view...
                </div>
              }
            >
              <InfoViews tab={activeTab} onReturnToWorkspace={handleReturnToWorkspace} />
            </Suspense>
          ) : (
            <>
              <InputWorkspace
                rawText={pg.rawText}
                documentMeta={pg.documentMeta}
                lifecycleStatus={pg.lifecycleStatus}
                errorMessage={pg.errorMessage}
                onChangeText={pg.updateRawText}
                onChangeFormat={pg.changeDocumentFormat}
                onUploadFile={pg.loadUploadedFile}
                onLoadSample={pg.loadSampleDocument}
                onClearDocument={pg.clearDocument}
                onResetPseudonyms={pg.resetPseudonyms}
              />

              <RedactionControls
                redactionMode={pg.redactionMode}
                analysis={pg.analysis}
                onChangeMode={pg.changeRedactionMode}
                onCopySanitized={pg.copySanitizedToClipboard}
                onDownloadTxt={pg.downloadTxt}
                onDownloadCsv={pg.downloadCsv}
                onDownloadAuditReport={pg.downloadAuditReport}
              />

              <CategoryCards
                analysis={pg.analysis}
                activeFilter={pg.categoryFilter}
                onSelectFilter={pg.setCategoryFilter}
              />

              <SideBySideDiff
                analysis={pg.analysis}
                selectedDetectionId={pg.selectedDetectionId}
                onSelectDetection={pg.setSelectedDetectionId}
              />

              <AuditDashboard
                analysis={pg.analysis}
                lifecycleStatus={pg.lifecycleStatus}
                categoryFilter={pg.categoryFilter}
                selectedDetectionId={pg.selectedDetectionId}
                onSelectDetection={pg.setSelectedDetectionId}
              />

              <ProcessingLog logs={pg.processingLogs} onClearLogs={pg.clearLogs} />
            </>
          )}
        </ErrorBoundary>
      </main>

      <footer className="border-t border-slate-800/80 bg-[#070d19] py-4 text-center text-xs text-slate-400">
        <div className="mx-auto max-w-7xl px-4 sm:px-6">
          Cloak-PII processes all text, TXT, and CSV files locally in volatile browser memory.
          Format and checksum checks (Luhn / Verhoeff) identify candidate patterns only and do not
          verify issued identities or active accounts.
        </div>
      </footer>
    </div>
  );
}

export default App;
