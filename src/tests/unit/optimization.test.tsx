import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ErrorBoundary } from '../../components/ErrorBoundary.js';
import { resolveOverlaps } from '../../detection/detectors.js';
import {
  analyzeAndSanitizeCsv,
  buildCsvAuthoritativeResult,
  scanCsvDocument,
} from '../../files/csvProcessor.js';
import { countWords } from '../../files/txtProcessor.js';
import { Pseudonymizer } from '../../pseudonymization/pseudonymizer.js';
import type { PiiEntity } from '../../types/pii.js';
import { computeUtf8ByteLength, extractDigits } from '../../utils/limits.js';

function ThrowingChild({ shouldThrow }: { shouldThrow: boolean }) {
  if (shouldThrow) {
    throw new Error('Synthetic render failure');
  }
  return <div>Healthy Workspace Child</div>;
}

describe('Code Quality & Efficiency Optimizations', () => {
  it('computes exact UTF-8 byte lengths matching TextEncoder across ASCII, BMP, surrogate pairs, and lone surrogates', () => {
    const encoder = new TextEncoder();
    const samples = [
      '',
      'hello world',
      'café naïve — ₹1,000',
      'हिंदी देवनागरी पाठ',
      'Security 🔒🛡️🚀 keys',
      `mix-${'\uD800'}-lone-${'\uDFFF'}-end`,
    ];

    for (const sample of samples) {
      expect(computeUtf8ByteLength(sample)).toBe(encoder.encode(sample).length);
    }
  });

  it('counts words identically to whitespace tokenization without allocating arrays', () => {
    expect(countWords('')).toBe(0);
    expect(countWords('   \t\r\n  ')).toBe(0);
    expect(countWords('single')).toBe(1);
    expect(countWords('  alpha   beta\tgamma\n\ndelta\u00A0epsilon  ')).toBe(5);
  });

  it('extracts ASCII digits cleanly with and without non-digit separators', () => {
    expect(extractDigits('9876543210')).toBe('9876543210');
    expect(extractDigits(' +91 9876-543-210 ')).toBe('919876543210');
    expect(extractDigits('abc')).toBe('');
  });

  it('produces identical CSV authoritative results from scanCsvDocument + buildCsvAuthoritativeResult vs analyzeAndSanitizeCsv', () => {
    const csv = [
      'name,email,notes,formula',
      '"Sharma, Rahul",rahul@gmail.com,"PAN: ABCPK1234F, ""quoted"" note",=SUM(A1:A2)',
      'Anita,,+91 9876543210 and 192.168.1.25,-1234',
      'Rohan,rahul@gmail.com,No PII here,plain',
    ].join('\r\n');

    const cache = scanCsvDocument(csv);

    for (const mode of ['FULL_MASK', 'PARTIAL_MASK', 'PSEUDONYMIZE'] as const) {
      const directPseudonymizer = mode === 'PSEUDONYMIZE' ? new Pseudonymizer() : undefined;
      const cachedPseudonymizer = mode === 'PSEUDONYMIZE' ? new Pseudonymizer() : undefined;

      const direct = analyzeAndSanitizeCsv(csv, mode, {
        pseudonymizer: directPseudonymizer,
      });
      const cached = buildCsvAuthoritativeResult(cache, mode, cachedPseudonymizer);

      expect(cached.originalDisplayText).toBe(direct.originalDisplayText);
      expect(cached.sanitizedText).toBe(direct.sanitizedText);
      expect(cached.originalSegments).toEqual(direct.originalSegments);
      expect(cached.sanitizedSegments).toEqual(direct.sanitizedSegments);
      expect(cached.detections).toEqual(direct.detections);
      expect(cached.csvSummary).toEqual(direct.csvSummary);
      expect(cached.uniquePseudonymCounts).toEqual(direct.uniquePseudonymCounts);
      expect({ ...cached.stats, durationMs: 0 }).toEqual({ ...direct.stats, durationMs: 0 });
    }
  });

  it('catches rendering errors in ErrorBoundary and recovers when reset is triggered', async () => {
    const user = userEvent.setup();
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onResetSession = vi.fn();
    let shouldThrow = true;

    const { rerender } = render(
      <ErrorBoundary
        onResetSession={() => {
          shouldThrow = false;
          onResetSession();
        }}
      >
        <ThrowingChild shouldThrow={shouldThrow} />
      </ErrorBoundary>,
    );

    expect(screen.getByRole('alert')).toHaveTextContent('Workspace Recovery Mode');
    rerender(
      <ErrorBoundary
        onResetSession={() => {
          shouldThrow = false;
          onResetSession();
        }}
      >
        <ThrowingChild shouldThrow={false} />
      </ErrorBoundary>,
    );

    await user.click(screen.getByRole('button', { name: /Reset Session & Recover/i }));

    expect(onResetSession).toHaveBeenCalledTimes(1);
    expect(screen.getByText('Healthy Workspace Child')).toBeInTheDocument();
    consoleSpy.mockRestore();
  });

  it('matches JS whitespace splitting across extended Unicode separators in countWords', () => {
    const unicodeSample =
      '\uFEFF  alpha\u1680beta\u2003gamma\u2028delta\u2029epsilon\u202Fzeta\u205Feta\u3000theta \u00A0 ';
    const expected = unicodeSample.trim().split(/\s+/).length;
    expect(countWords(unicodeSample)).toBe(expected);
  });

  it('resolves non-overlapping clusters, duplicates, nested spans, and chains deterministically in resolveOverlaps', () => {
    const makeEntity = (
      category: PiiEntity['category'],
      start: number,
      end: number,
      validationStatus: PiiEntity['validationStatus'] = 'SYNTAX_VALID',
    ): PiiEntity => ({
      id: `${category}:${start}:${end}`,
      category,
      value: 'x'.repeat(end - start),
      start,
      end,
      validationStatus,
      normalizedValue: 'x',
      confidence: 'HIGH',
      explanation: 'test',
    });

    // Fast path: strictly disjoint sorted entities
    const disjoint = [makeEntity('PAN', 20, 30, 'FORMAT_VALID'), makeEntity('EMAIL', 0, 10)];
    const disjointRes = resolveOverlaps(disjoint);
    expect(disjointRes.entities.map((e) => e.id)).toEqual(['EMAIL:0:10', 'PAN:20:30']);
    expect(disjointRes.discardedOverlaps).toEqual([]);

    // Exact duplicate + overlapping chain A=[0,12) CHECKSUM_VALID, B=[8,20) FORMAT_VALID, C=[14,25) SYNTAX_VALID
    // A wins, B conflicts with A and is discarded, C does NOT overlap A so C wins!
    // Plus nested span inside disjoint region [40,55) CHECKSUM_VALID superseding [42,50) FORMAT_VALID.
    const chain = [
      makeEntity('PHONE_IN', 8, 20, 'FORMAT_VALID'),
      makeEntity('CREDIT_CARD', 0, 12, 'CHECKSUM_VALID'),
      makeEntity('CREDIT_CARD', 0, 12, 'CHECKSUM_VALID'), // exact duplicate
      makeEntity('EMAIL', 14, 25, 'SYNTAX_VALID'),
      makeEntity('AADHAAR', 42, 50, 'FORMAT_VALID'),
      makeEntity('CREDIT_CARD', 40, 55, 'CHECKSUM_VALID'),
    ];
    const chainRes = resolveOverlaps(chain);
    expect(chainRes.entities.map((e) => e.id)).toEqual([
      'CREDIT_CARD:0:12',
      'EMAIL:14:25',
      'CREDIT_CARD:40:55',
    ]);
    expect(chainRes.discardedOverlaps).toHaveLength(2);
    expect(chainRes.discardedOverlaps[0]).toMatchObject({
      category: 'PHONE_IN',
      start: 8,
      end: 20,
      supersededByCategory: 'CREDIT_CARD',
      supersededByStart: 0,
      supersededByEnd: 12,
    });
    expect(chainRes.discardedOverlaps[0]!.reason).toBe(
      'Overlaps with higher-priority CREDIT_CARD (CHECKSUM_VALID) at [0, 12).',
    );
    expect(chainRes.discardedOverlaps[1]).toMatchObject({
      category: 'AADHAAR',
      start: 42,
      end: 50,
      supersededByCategory: 'CREDIT_CARD',
      supersededByStart: 40,
      supersededByEnd: 55,
    });
  });
});
