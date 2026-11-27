import { Check, Copy, Download, FileSpreadsheet, FileText, Shield } from 'lucide-react';
import { memo, useState } from 'react';
import type { RedactionMode } from '../types/pii.js';
import type { AuthoritativeAnalysisResult } from '../types/workspace.js';
import { REDACTION_MODE_OPTIONS } from '../utils/categoryMeta.js';

interface RedactionControlsProps {
  redactionMode: RedactionMode;
  analysis: AuthoritativeAnalysisResult | null;
  onChangeMode: (mode: RedactionMode) => void;
  onCopySanitized: () => Promise<void>;
  onDownloadTxt: () => void;
  onDownloadCsv: () => void;
  onDownloadAuditReport: () => void;
}

export const RedactionControls = memo(function RedactionControls({
  redactionMode,
  analysis,
  onChangeMode,
  onCopySanitized,
  onDownloadTxt,
  onDownloadCsv,
  onDownloadAuditReport,
}: RedactionControlsProps) {
  const [copiedRecently, setCopiedRecently] = useState(false);
  const hasSanitized = Boolean(analysis && analysis.sanitizedText.length > 0);

  const handleCopy = async () => {
    await onCopySanitized();
    setCopiedRecently(true);
    window.setTimeout(() => setCopiedRecently(false), 1800);
  };

  return (
    <div className="grid gap-4 lg:grid-cols-[1.5fr_1fr]">
      <section
        aria-labelledby="redaction-settings-heading"
        className="rounded-2xl border border-slate-800/90 bg-[#0b1220] p-5 shadow-lg shadow-black/25"
      >
        <div className="flex items-center justify-between gap-2">
          <h2 id="redaction-settings-heading" className="text-sm font-semibold text-white">
            Redaction Mode
          </h2>
          <span className="text-xs text-slate-400">Instant in-memory regeneration</span>
        </div>

        <div
          role="radiogroup"
          aria-labelledby="redaction-settings-heading"
          className="mt-3 grid gap-2.5 sm:grid-cols-3"
        >
          {REDACTION_MODE_OPTIONS.map((option) => {
            const isSelected = redactionMode === option.mode;
            return (
              <button
                key={option.mode}
                type="button"
                role="radio"
                aria-checked={isSelected}
                onClick={() => onChangeMode(option.mode)}
                className={`flex flex-col justify-between rounded-xl border p-3.5 text-left transition-all ${
                  isSelected
                    ? 'border-cyan-400 bg-cyan-950/35 shadow-md shadow-cyan-950/30'
                    : 'border-slate-800 bg-[#070d19] hover:border-slate-700'
                }`}
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-white">{option.label}</span>
                    <span
                      className={`h-3.5 w-3.5 rounded-full border ${
                        isSelected
                          ? 'border-cyan-300 bg-cyan-400 ring-2 ring-cyan-500/30'
                          : 'border-slate-600 bg-transparent'
                      }`}
                      aria-hidden="true"
                    />
                  </div>
                  <p className="mt-1.5 text-[11px] leading-snug text-slate-400">
                    {option.description}
                  </p>
                </div>
                <p className="mt-2.5 truncate rounded bg-slate-900/90 px-2 py-1 font-mono text-[11px] text-cyan-300">
                  {option.example}
                </p>
              </button>
            );
          })}
        </div>
      </section>

      <section
        aria-labelledby="export-center-heading"
        className="rounded-2xl border border-slate-800/90 bg-[#0b1220] p-5 shadow-lg shadow-black/25"
      >
        <div className="flex items-center justify-between gap-2">
          <h2 id="export-center-heading" className="text-sm font-semibold text-white">
            Export Center
          </h2>
          <span className="text-[11px] text-teal-300">Sanitized output only</span>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Exports never include original PII, raw text, or pseudonymization maps.
        </p>

        <div className="mt-3.5 grid grid-cols-2 gap-2.5">
          <button
            type="button"
            onClick={handleCopy}
            disabled={!hasSanitized}
            className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/15 px-3 py-2.5 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/25 disabled:cursor-not-allowed disabled:opacity-45"
          >
            {copiedRecently ? (
              <Check className="h-3.5 w-3.5 text-emerald-300" aria-hidden="true" />
            ) : (
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{copiedRecently ? 'Copied' : 'Copy Sanitized'}</span>
          </button>

          <button
            type="button"
            onClick={onDownloadTxt}
            disabled={!hasSanitized}
            className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2.5 text-xs font-semibold text-slate-100 transition-colors hover:border-cyan-500/50 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <FileText className="h-3.5 w-3.5 text-cyan-300" aria-hidden="true" />
            <span>Download .TXT</span>
          </button>

          <button
            type="button"
            onClick={onDownloadCsv}
            disabled={!hasSanitized}
            className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2.5 text-xs font-semibold text-slate-100 transition-colors hover:border-teal-500/50 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <FileSpreadsheet className="h-3.5 w-3.5 text-teal-300" aria-hidden="true" />
            <span>Download .CSV</span>
          </button>

          <button
            type="button"
            onClick={onDownloadAuditReport}
            disabled={!analysis}
            className="inline-flex items-center justify-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2.5 text-xs font-semibold text-slate-100 transition-colors hover:border-blue-500/50 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <Download className="h-3.5 w-3.5 text-blue-300" aria-hidden="true" />
            <span>Audit Report</span>
          </button>
        </div>

        <div className="mt-3 flex items-center gap-1.5 text-[11px] text-slate-400">
          <Shield className="h-3.5 w-3.5 shrink-0 text-teal-400" aria-hidden="true" />
          <span>
            Blob URLs are revoked immediately after download; CSV cells are formula-guarded. In
            Excel, use Data → From Text/CSV and set ID columns to Text to avoid scientific
            notation.
          </span>
        </div>
      </section>
    </div>
  );
});
