import { memo, useEffect, useMemo, useState } from 'react';
import { AlertCircle, Eye, ShieldAlert } from 'lucide-react';
import type { PiiCategory } from '../types/pii.js';
import type {
  AuthoritativeAnalysisResult,
  DocumentLifecycleStatus,
} from '../types/workspace.js';
import { CATEGORY_META, VALIDATION_STATUS_LABELS } from '../utils/categoryMeta.js';

interface AuditDashboardProps {
  analysis: AuthoritativeAnalysisResult | null;
  lifecycleStatus: DocumentLifecycleStatus;
  categoryFilter: PiiCategory | 'ALL';
  selectedDetectionId: string | null;
  onSelectDetection: (id: string) => void;
}

const INITIAL_VISIBLE_ROWS = 100;

export const AuditDashboard = memo(function AuditDashboard({
  analysis,
  lifecycleStatus,
  categoryFilter,
  selectedDetectionId,
  onSelectDetection,
}: AuditDashboardProps) {
  const [visibleLimit, setVisibleLimit] = useState(INITIAL_VISIBLE_ROWS);

  useEffect(() => {
    setVisibleLimit(INITIAL_VISIBLE_ROWS);
  }, [analysis, categoryFilter]);

  const stats = analysis?.stats;

  const filteredDetections = useMemo(
    () =>
      analysis?.detections.filter(
        (d) => categoryFilter === 'ALL' || d.category === categoryFilter,
      ) ?? [],
    [analysis, categoryFilter],
  );
  const visibleDetections = useMemo(
    () => filteredDetections.slice(0, visibleLimit),
    [filteredDetections, visibleLimit],
  );

  const metrics = useMemo(() => {
    const validatedCount = stats
      ? stats.byValidationStatus.CHECKSUM_VALID + stats.byValidationStatus.SYNTAX_VALID
      : 0;
    const formatOnlyCount = stats ? stats.byValidationStatus.FORMAT_VALID : 0;
    return [
      {
        label: 'Characters Scanned',
        value: stats ? stats.inputLength.toLocaleString() : '0',
      },
      {
        label: 'Detected Entities',
        value: stats ? String(stats.totalMatches) : '0',
      },
      {
        label: 'Validated (Checksum/Syntax)',
        value: String(validatedCount),
      },
      {
        label: 'Format Candidates (PAN / Aadhaar)',
        value: String(formatOnlyCount),
      },
      {
        label: 'Rejected Candidates',
        value: stats ? String(stats.rejectedCandidateCount) : '0',
      },
      {
        label: 'Total Redacted',
        value: analysis ? String(analysis.detections.length) : '0',
      },
      {
        label: 'Active Mode',
        value: analysis ? analysis.mode.replace('_', ' ') : '—',
      },
      {
        label: 'Duration / Status',
        value: stats ? `${stats.durationMs} ms • ${lifecycleStatus}` : lifecycleStatus,
      },
    ];
  }, [analysis, lifecycleStatus, stats]);

  return (
    <section
      aria-labelledby="audit-dashboard-heading"
      className="rounded-2xl border border-slate-800/90 bg-[#0b1220] p-5 shadow-xl shadow-black/30"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3.5">
        <div>
          <h2 id="audit-dashboard-heading" className="text-base font-semibold text-white">
            Audit Dashboard &amp; Masked Detection Registry
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Shows aggregate metrics and masked previews only. Full original PII values are never
            stored in audit records.
          </p>
        </div>
        {categoryFilter !== 'ALL' && (
          <span className="rounded-full border border-cyan-500/40 bg-cyan-950/60 px-2.5 py-0.5 text-xs text-cyan-200">
            Filtered: {CATEGORY_META[categoryFilter].label}
          </span>
        )}
      </div>

      <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {metrics.map((m) => (
          <div
            key={m.label}
            className="rounded-xl border border-slate-800 bg-[#070d19] px-3.5 py-2.5"
          >
            <p className="text-[11px] font-medium text-slate-400">{m.label}</p>
            <p className="mt-1 text-base font-semibold tabular-nums text-white">{m.value}</p>
          </div>
        ))}
      </div>

      <div className="mt-5">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Detection Details ({filteredDetections.length})
          </h3>
          {filteredDetections.length > visibleLimit && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setVisibleLimit((prev) => prev + 100)}
                className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-cyan-200 hover:bg-slate-800"
              >
                Show +100 more
              </button>
              <button
                type="button"
                onClick={() => setVisibleLimit(filteredDetections.length)}
                className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
              >
                Show all ({filteredDetections.length})
              </button>
            </div>
          )}
        </div>

        {filteredDetections.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-800 bg-[#070d19] p-6 text-center text-xs text-slate-400">
            {analysis
              ? 'No detections match the current filter.'
              : 'Detection records will appear here after scanning a document.'}
          </div>
        ) : (
          <div
            tabIndex={0}
            role="region"
            aria-label="Detection details table"
            className="max-h-80 overflow-auto rounded-xl border border-slate-800 bg-[#060b14]"
          >
            <table className="w-full border-collapse text-left text-xs">
              <thead className="sticky top-0 bg-[#0d1628] text-[11px] uppercase tracking-wider text-slate-300">
                <tr>
                  <th scope="col" className="px-3 py-2.5">
                    #
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    Category
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    Location
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    Validation
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    Masked Preview
                  </th>
                  <th scope="col" className="px-3 py-2.5">
                    Replacement
                  </th>
                  <th scope="col" className="px-3 py-2.5 text-right">
                    Action
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {visibleDetections.map((det) => {
                  const catMeta = CATEGORY_META[det.category];
                  const valMeta = VALIDATION_STATUS_LABELS[det.validationStatus];
                  const isSelected = det.id === selectedDetectionId;

                  return (
                    <tr
                      key={det.id}
                      className={isSelected ? 'bg-cyan-950/35' : 'hover:bg-slate-900/60'}
                    >
                      <td className="px-3 py-2.5 font-mono text-slate-400">
                        {det.occurrenceIndex + 1}
                      </td>
                      <td className="px-3 py-2.5">
                        <span
                          className={`inline-flex rounded border px-1.5 py-0.5 text-[10px] font-semibold ${catMeta.badgeClass}`}
                        >
                          {catMeta.shortTag}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-slate-300">
                        {det.csvLocation
                          ? `R${det.csvLocation.row}:C${det.csvLocation.col}${
                              det.csvLocation.header ? ` (${det.csvLocation.header})` : ''
                            }`
                          : `Ln ${det.line}, Col ${det.column}`}
                      </td>
                      <td className="px-3 py-2.5">
                        <span
                          title={det.explanation}
                          className={`inline-flex rounded border px-1.5 py-0.5 text-[10px] font-medium ${valMeta.badgeClass}`}
                        >
                          {valMeta.label}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-slate-200">
                        {det.maskedPreview}
                      </td>
                      <td className="px-3 py-2.5 font-mono text-teal-300">
                        {det.replacementText}
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        <button
                          type="button"
                          onClick={() => onSelectDetection(det.id)}
                          aria-label={`Inspect occurrence ${det.occurrenceIndex + 1} in diff view`}
                          className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-cyan-200 hover:border-cyan-500/60 hover:bg-slate-800"
                        >
                          <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>Inspect</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {analysis && analysis.discardedOverlaps.length > 0 && (
        <div className="mt-4 rounded-xl border border-amber-800/40 bg-amber-950/20 p-3.5 text-xs">
          <div className="flex items-center gap-2 font-semibold text-amber-200">
            <ShieldAlert className="h-4 w-4 text-amber-400" aria-hidden="true" />
            <span>
              Deterministic Overlap Resolutions ({analysis.discardedOverlaps.length})
            </span>
          </div>
          <ul className="mt-2 space-y-1 text-slate-300">
            {analysis.discardedOverlaps.map((overlap, idx) => (
              <li key={idx} className="flex items-start gap-1.5">
                <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
                <span>
                  <code>{overlap.category}</code> [{overlap.start}, {overlap.end}): {overlap.reason}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
});
