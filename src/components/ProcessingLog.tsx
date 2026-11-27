import { memo } from 'react';
import { Activity, Trash2 } from 'lucide-react';
import type { ProcessingLogEntry } from '../types/workspace.js';

interface ProcessingLogProps {
  logs: readonly ProcessingLogEntry[];
  onClearLogs: () => void;
}

const EVENT_BADGE: Record<ProcessingLogEntry['event'], string> = {
  DOCUMENT_LOADED: 'border-blue-500/40 bg-blue-950/60 text-blue-200',
  SCAN_STARTED: 'border-amber-500/40 bg-amber-950/60 text-amber-200',
  DETECTION_COMPLETED: 'border-cyan-500/40 bg-cyan-950/60 text-cyan-200',
  VALIDATION_COMPLETED: 'border-teal-500/40 bg-teal-950/60 text-teal-200',
  MODE_CHANGED: 'border-indigo-500/40 bg-indigo-950/60 text-indigo-200',
  SANITIZATION_COMPLETED: 'border-emerald-500/40 bg-emerald-950/60 text-emerald-200',
  EXPORT_GENERATED: 'border-sky-500/40 bg-sky-950/60 text-sky-200',
  SESSION_RESET: 'border-slate-600 bg-slate-800 text-slate-200',
  ERROR: 'border-rose-500/40 bg-rose-950/60 text-rose-200',
};

export const ProcessingLog = memo(function ProcessingLog({ logs, onClearLogs }: ProcessingLogProps) {
  return (
    <section
      aria-labelledby="processing-log-heading"
      className="rounded-2xl border border-slate-800/90 bg-[#0b1220] p-5 shadow-xl shadow-black/30"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3.5">
        <div className="flex items-center gap-2">
          <Activity className="h-4 w-4 text-cyan-400" aria-hidden="true" />
          <div>
            <h2 id="processing-log-heading" className="text-base font-semibold text-white">
              Local Processing Log
            </h2>
            <p className="text-xs text-slate-400">
              In-memory pipeline telemetry (aggregate counts only; never stores text, PII, or
              pseudonyms).
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={onClearLogs}
          disabled={logs.length === 0}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-45"
        >
          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Clear Log</span>
        </button>
      </div>

      {logs.length === 0 ? (
        <p className="mt-4 text-xs text-slate-400">
          No processing events recorded in this session yet.
        </p>
      ) : (
        <ul
          tabIndex={0}
          aria-label="Processing log entries"
          className="mt-3 max-h-64 space-y-2 overflow-auto pr-1"
        >
          {logs.map((entry) => (
            <li
              key={entry.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/90 bg-[#060b14] px-3 py-2 text-xs"
            >
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[11px] text-slate-400">{entry.timestamp}</span>
                <span
                  className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${EVENT_BADGE[entry.event]}`}
                >
                  {entry.event}
                </span>
                <span className="text-slate-200">{entry.description}</span>
              </div>

              {entry.aggregateCounts && (
                <div className="flex flex-wrap gap-2 font-mono text-[11px] text-cyan-300">
                  {Object.entries(entry.aggregateCounts).map(([key, val]) => (
                    <span key={key} className="rounded bg-slate-900 px-1.5 py-0.5">
                      {key}={val}
                    </span>
                  ))}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
});
