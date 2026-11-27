import { memo, useMemo } from 'react';
import {
  CreditCard,
  FileBadge2,
  Fingerprint,
  Globe,
  Mail,
  Phone,
} from 'lucide-react';
import { PII_CATEGORIES, type PiiCategory } from '../types/pii.js';
import type { AuthoritativeAnalysisResult } from '../types/workspace.js';
import { CATEGORY_META } from '../utils/categoryMeta.js';

interface CategoryCardsProps {
  analysis: AuthoritativeAnalysisResult | null;
  activeFilter: PiiCategory | 'ALL';
  onSelectFilter: (filter: PiiCategory | 'ALL') => void;
}

const CATEGORY_ICONS: Record<PiiCategory, typeof Mail> = {
  EMAIL: Mail,
  PHONE_IN: Phone,
  IP_ADDRESS: Globe,
  PAN: FileBadge2,
  AADHAAR: Fingerprint,
  CREDIT_CARD: CreditCard,
};

function getValidationSummary(
  category: PiiCategory,
  analysis: AuthoritativeAnalysisResult | null,
  aadhaarSummary: { checksumValid: number; formatOnly: number },
): string {
  if (!analysis) return 'Awaiting input';
  const count = analysis.stats.byCategory[category];
  const rejected = analysis.stats.rejectedByCategory[category];

  if (count === 0) {
    return rejected > 0 ? `0 valid (${rejected} rejected)` : 'No matches detected';
  }

  if (category === 'AADHAAR') {
    return `${aadhaarSummary.checksumValid} Verhoeff valid • ${aadhaarSummary.formatOnly} format candidate`;
  }

  if (category === 'CREDIT_CARD') {
    return `${count} Luhn verified${rejected > 0 ? ` • ${rejected} failed` : ''}`;
  }

  if (category === 'PAN') {
    return `${count} structural match${count === 1 ? '' : 'es'}`;
  }

  return `${count} syntax verified${rejected > 0 ? ` • ${rejected} rejected` : ''}`;
}

export const CategoryCards = memo(function CategoryCards({
  analysis,
  activeFilter,
  onSelectFilter,
}: CategoryCardsProps) {
  const aadhaarSummary = useMemo(() => {
    let checksumValid = 0;
    let formatOnly = 0;
    if (analysis && analysis.stats.byCategory.AADHAAR > 0) {
      for (const det of analysis.detections) {
        if (det.category === 'AADHAAR') {
          if (det.validationStatus === 'CHECKSUM_VALID') {
            checksumValid += 1;
          } else if (det.validationStatus === 'FORMAT_VALID') {
            formatOnly += 1;
          }
        }
      }
    }
    return { checksumValid, formatOnly };
  }, [analysis]);
  return (
    <section aria-labelledby="category-cards-heading">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 id="category-cards-heading" className="text-sm font-semibold uppercase tracking-wider text-slate-300">
          PII Detection Dashboard (6 Categories)
        </h2>
        {activeFilter !== 'ALL' && (
          <button
            type="button"
            onClick={() => onSelectFilter('ALL')}
            className="text-xs font-medium text-cyan-300 hover:text-cyan-200"
          >
            Show all categories
          </button>
        )}
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        {PII_CATEGORIES.map((category) => {
          const meta = CATEGORY_META[category];
          const Icon = CATEGORY_ICONS[category];
          const count = analysis?.stats.byCategory[category] ?? 0;
          const isSelected = activeFilter === category;
          const isActive = count > 0;

          return (
            <button
              key={category}
              type="button"
              onClick={() => onSelectFilter(isSelected ? 'ALL' : category)}
              aria-pressed={isSelected}
              className={`group flex flex-col justify-between rounded-xl border p-4 text-left transition-all ${
                isSelected
                  ? 'border-cyan-400 bg-cyan-950/35 shadow-md shadow-cyan-950/40'
                  : 'border-slate-800/90 bg-[#0b1220] hover:border-slate-700'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <span
                  className={`inline-flex h-8 w-8 items-center justify-center rounded-lg border ${meta.badgeClass}`}
                >
                  <Icon className="h-4 w-4" aria-hidden="true" />
                </span>
                <span
                  className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                    isActive
                      ? 'border-emerald-500/40 bg-emerald-950/60 text-emerald-300'
                      : 'border-slate-700 bg-slate-900 text-slate-400'
                  }`}
                >
                  {isActive ? 'DETECTED' : 'CLEAR'}
                </span>
              </div>

              <div className="mt-3">
                <p className="text-2xl font-bold tabular-nums text-white">{count}</p>
                <p className="mt-0.5 text-xs font-semibold text-slate-200">{meta.label}</p>
                <p className="mt-1 text-[11px] leading-snug text-slate-400">
                  {getValidationSummary(category, analysis, aadhaarSummary)}
                </p>
              </div>
            </button>
          );
        })}
      </div>
    </section>
  );
});
