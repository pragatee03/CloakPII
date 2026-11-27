import { memo, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowLeftRight, Info, Link2 } from 'lucide-react';
import type {
  AuthoritativeAnalysisResult,
  DiffSegment,
  EnrichedDetection,
} from '../types/workspace.js';
import { CATEGORY_META } from '../utils/categoryMeta.js';

interface SideBySideDiffProps {
  analysis: AuthoritativeAnalysisResult | null;
  selectedDetectionId: string | null;
  onSelectDetection: (id: string | null) => void;
}

const PREVIEW_CHAR_LIMIT = 120_000;
const PREVIEW_MAX_ENTITIES = 1_500;

function truncateSegmentsForPreview(
  segments: readonly DiffSegment[],
  charLimit: number,
  entityLimit: number,
): { visible: DiffSegment[]; wasTruncated: boolean } {
  const visible: DiffSegment[] = [];
  let charCount = 0;
  let entityCount = 0;

  for (const seg of segments) {
    if (charCount >= charLimit || entityCount >= entityLimit) {
      return { visible, wasTruncated: true };
    }
    if (seg.type === 'entity') {
      entityCount += 1;
    }
    if (charCount + seg.text.length <= charLimit) {
      visible.push(seg);
      charCount += seg.text.length;
    } else if (seg.type === 'text') {
      visible.push({
        type: 'text',
        text: seg.text.slice(0, charLimit - charCount),
      });
      return { visible, wasTruncated: true };
    } else {
      visible.push(seg);
      return { visible, wasTruncated: true };
    }
  }

  return { visible, wasTruncated: false };
}

export const SideBySideDiff = memo(function SideBySideDiff({
  analysis,
  selectedDetectionId,
  onSelectDetection,
}: SideBySideDiffProps) {
  const [syncScroll, setSyncScroll] = useState(true);
  const leftPaneRef = useRef<HTMLDivElement>(null);
  const rightPaneRef = useRef<HTMLDivElement>(null);
  const isSyncingRef = useRef(false);

  const leftEntityRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const rightEntityRefs = useRef<Map<string, HTMLButtonElement>>(new Map());

  useEffect(() => {
    if (!selectedDetectionId) return;
    const leftEl = leftEntityRefs.current.get(selectedDetectionId);
    const rightEl = rightEntityRefs.current.get(selectedDetectionId);
    if (leftEl && typeof leftEl.scrollIntoView === 'function') {
      leftEl.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
    if (rightEl && typeof rightEl.scrollIntoView === 'function') {
      rightEl.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  }, [selectedDetectionId]);

  const handleScroll = (source: 'left' | 'right') => {
    if (!syncScroll || isSyncingRef.current) return;
    const srcEl = source === 'left' ? leftPaneRef.current : rightPaneRef.current;
    const dstEl = source === 'left' ? rightPaneRef.current : leftPaneRef.current;
    if (!srcEl || !dstEl) return;

    isSyncingRef.current = true;
    const maxSrc = Math.max(1, srcEl.scrollHeight - srcEl.clientHeight);
    const maxDst = Math.max(1, dstEl.scrollHeight - dstEl.clientHeight);
    dstEl.scrollTop = (srcEl.scrollTop / maxSrc) * maxDst;
    window.requestAnimationFrame(() => {
      isSyncingRef.current = false;
    });
  };

  const detectionById = useMemo(() => {
    if (!analysis) return null;
    const map = new Map<string, EnrichedDetection>();
    for (const det of analysis.detections) {
      map.set(det.id, det);
    }
    return map;
  }, [analysis]);

  const selectedDetection =
    selectedDetectionId && detectionById ? (detectionById.get(selectedDetectionId) ?? null) : null;

  const { origPreview, sanPreview, previewTruncated } = useMemo(() => {
    if (!analysis) {
      return {
        origPreview: [] as DiffSegment[],
        sanPreview: [] as DiffSegment[],
        previewTruncated: false,
      };
    }
    const orig = truncateSegmentsForPreview(
      analysis.originalSegments,
      PREVIEW_CHAR_LIMIT,
      PREVIEW_MAX_ENTITIES,
    );
    const san = truncateSegmentsForPreview(
      analysis.sanitizedSegments,
      PREVIEW_CHAR_LIMIT,
      PREVIEW_MAX_ENTITIES,
    );
    return {
      origPreview: orig.visible,
      sanPreview: san.visible,
      previewTruncated: orig.wasTruncated || san.wasTruncated,
    };
  }, [analysis]);

  const renderSegments = (segments: readonly DiffSegment[], side: 'original' | 'sanitized') => {
    return segments.map((segment, index) => {
      if (segment.type === 'text' || !segment.detectionId || !segment.category) {
        return <span key={`${side}-txt-${index}`}>{segment.text}</span>;
      }

      const meta = CATEGORY_META[segment.category];
      const isSelected = segment.detectionId === selectedDetectionId;
      const refMap = side === 'original' ? leftEntityRefs.current : rightEntityRefs.current;

      return (
        <button
          key={`${side}-${segment.detectionId}`}
          ref={(el) => {
            if (el) {
              refMap.set(segment.detectionId!, el);
            } else {
              refMap.delete(segment.detectionId!);
            }
          }}
          type="button"
          data-detection-id={segment.detectionId}
          data-side={side}
          data-selected={isSelected ? 'true' : 'false'}
          onClick={() => onSelectDetection(isSelected ? null : segment.detectionId!)}
          aria-pressed={isSelected}
          title={`${meta.label} (${side})`}
          className={`mx-0.5 inline-flex items-baseline gap-1 rounded px-1.5 py-0.5 font-mono text-xs transition-all ${
            isSelected ? meta.selectedHighlightClass : meta.highlightClass
          }`}
        >
          <span className="select-none rounded bg-black/40 px-1 text-[10px] font-bold tracking-tight text-slate-200">
            {meta.shortTag}
          </span>
          <span>{segment.text}</span>
        </button>
      );
    });
  };

  return (
    <section
      aria-labelledby="diff-view-heading"
      className="rounded-2xl border border-slate-800/90 bg-[#0b1220] p-5 shadow-xl shadow-black/30"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3.5">
        <div>
          <div className="flex items-center gap-2">
            <ArrowLeftRight className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <h2 id="diff-view-heading" className="text-base font-semibold text-white">
              Side-by-Side Comparison
            </h2>
          </div>
          <p className="mt-0.5 text-xs text-slate-400">
            Select any highlighted entity or audit row to inspect both the original occurrence and
            its sanitized replacement.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {selectedDetection && (
            <div className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-950/50 px-2.5 py-1 text-xs text-cyan-100">
              <Link2 className="h-3.5 w-3.5 text-cyan-300" aria-hidden="true" />
              <span>
                Selected #{selectedDetection.occurrenceIndex + 1}:{' '}
                <strong>{CATEGORY_META[selectedDetection.category].shortTag}</strong> →{' '}
                <code className="text-emerald-300">{selectedDetection.replacementText}</code>
              </span>
              <button
                type="button"
                onClick={() => onSelectDetection(null)}
                className="ml-1 rounded px-1.5 py-0.5 text-xs text-slate-200 underline hover:text-white"
              >
                Clear
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={() => setSyncScroll((prev) => !prev)}
            aria-pressed={syncScroll}
            className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
              syncScroll
                ? 'border-teal-500/40 bg-teal-950/40 text-teal-200'
                : 'border-slate-700 bg-slate-900 text-slate-300'
            }`}
          >
            Sync Scroll: {syncScroll ? 'On' : 'Off'}
          </button>
        </div>
      </div>

      {analysis?.csvSummary && (
        <div className="mt-3 flex items-start gap-2.5 rounded-xl border border-blue-800/50 bg-blue-950/25 px-3.5 py-2.5 text-xs text-blue-100">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-400" aria-hidden="true" />
          <div>
            <p className="font-medium text-blue-200">
              CSV Structured Mode ({analysis.csvSummary.rowCount} rows ×{' '}
              {analysis.csvSummary.columnCount} columns
              {analysis.csvSummary.formulaEscapedCount > 0
                ? ` • ${analysis.csvSummary.formulaEscapedCount} formula-guarded cell(s)`
                : ''}
              )
            </p>
            <p className="mt-0.5 text-slate-300">{analysis.csvSummary.limitationNote}</p>
          </div>
        </div>
      )}

      {previewTruncated && (
        <div className="mt-3 rounded-xl border border-amber-700/40 bg-amber-950/25 px-3.5 py-2 text-xs text-amber-200">
          Visual diff preview capped at {PREVIEW_CHAR_LIMIT.toLocaleString()} characters /{' '}
          {PREVIEW_MAX_ENTITIES.toLocaleString()} highlighted tokens for browser responsiveness.
          Full sanitization and file exports still include the entire document.
        </div>
      )}

      {!analysis ? (
        <div className="mt-4 rounded-xl border border-dashed border-slate-800 bg-[#070d19] p-8 text-center text-sm text-slate-400">
          No document scanned yet. Paste text, upload a <code>.txt</code>/<code>.csv</code> file, or
          load the synthetic sample to inspect side-by-side redaction.
        </div>
      ) : (
        <div className="mt-4 grid gap-4 lg:grid-cols-2">
          <div className="flex flex-col rounded-xl border border-slate-800 bg-[#060b14]">
            <div className="flex items-center justify-between border-b border-slate-800 px-3.5 py-2">
              <span className="text-xs font-semibold uppercase tracking-wide text-slate-300">
                Original Document (Detected Entities)
              </span>
              <span className="text-[11px] text-slate-400">
                {analysis.detections.length} occurrence(s)
              </span>
            </div>
            <div
              ref={leftPaneRef}
              onScroll={() => handleScroll('left')}
              role="region"
              aria-label="Original document diff panel"
              tabIndex={0}
              className="max-h-96 overflow-auto p-4 font-mono text-xs leading-6 whitespace-pre-wrap break-words text-slate-200"
            >
              {renderSegments(origPreview, 'original')}
            </div>
          </div>

          <div className="flex flex-col rounded-xl border border-slate-800 bg-[#060b14]">
            <div className="flex items-center justify-between border-b border-slate-800 px-3.5 py-2">
              <span className="text-xs font-semibold uppercase tracking-wide text-teal-300">
                Sanitized Output ({analysis.mode.replace('_', ' ')})
              </span>
              <span className="text-[11px] text-slate-400">Safe to export</span>
            </div>
            <div
              ref={rightPaneRef}
              onScroll={() => handleScroll('right')}
              role="region"
              aria-label="Sanitized document diff panel"
              tabIndex={0}
              className="max-h-96 overflow-auto p-4 font-mono text-xs leading-6 whitespace-pre-wrap break-words text-slate-100"
            >
              {renderSegments(sanPreview, 'sanitized')}
            </div>
          </div>
        </div>
      )}
    </section>
  );
});
