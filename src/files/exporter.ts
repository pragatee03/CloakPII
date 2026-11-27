import type {
  AggregateAuditReport,
  AuthoritativeAnalysisResult,
  DocumentLifecycleStatus,
  LoadedDocumentMeta,
} from '../types/workspace.js';

/**
 * Generates a safe download filename stripped of directory separators and unsafe characters.
 */
export function buildSafeExportFilename(
  originalFilename: string,
  suffix: string,
  extension: 'txt' | 'csv' | 'json',
): string {
  const leafName = originalFilename.split(/[\\/]/).pop() ?? originalFilename;
  const baseName = leafName
    .replace(/\.[^.]+$/, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '_')
    .replace(/^[._]+|[._]+$/g, '')
    .slice(0, 64);

  const safeBase = baseName || 'privacyguard_document';
  return `${safeBase}_${suffix}.${extension}`;
}

/**
 * Triggers a browser download using an ephemeral Blob URL that is immediately revoked.
 */
export function triggerSanitizedDownload(
  content: string,
  filename: string,
  mimeType: string,
): void {
  if (content.length === 0) {
    throw new Error('Cannot export empty content.');
  }

  const blob = new Blob([content], { type: `${mimeType};charset=utf-8` });
  const url = URL.createObjectURL(blob);

  try {
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    anchor.rel = 'noopener noreferrer';
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
  } finally {
    URL.revokeObjectURL(url);
  }
}

/**
 * Builds an aggregate-only audit report JSON object.
 * Strictly excludes original document text, sanitized text, raw PII, and pseudonym mappings.
 */
export function buildAggregateAuditReport(
  analysis: AuthoritativeAnalysisResult,
  meta: LoadedDocumentMeta,
  lifecycleStatus: DocumentLifecycleStatus,
): AggregateAuditReport {
  const validatedEntities =
    analysis.stats.byValidationStatus.CHECKSUM_VALID +
    analysis.stats.byValidationStatus.SYNTAX_VALID;

  return {
    tool: 'PrivacyGuard',
    generatedAt: new Date().toISOString(),
    redactionMode: analysis.mode,
    documentFormat: analysis.format,
    filename: meta.filename,
    lifecycleStatus,
    metrics: {
      totalCharactersScanned: analysis.stats.inputLength,
      totalDetectedEntities: analysis.stats.totalMatches,
      totalRedactedEntities: analysis.detections.length,
      validatedEntities,
      formatOnlyCandidates: analysis.stats.byValidationStatus.FORMAT_VALID,
      rejectedCandidates: analysis.stats.rejectedCandidateCount,
      discardedOverlaps: analysis.stats.discardedOverlapCount,
      processingDurationMs: analysis.stats.durationMs,
      truncated: analysis.stats.truncated,
    },
    categoryBreakdown: analysis.stats.byCategory,
    rejectedByCategory: analysis.stats.rejectedByCategory,
    uniquePseudonymCounts: analysis.uniquePseudonymCounts,
    csvSummary: analysis.csvSummary,
    discardedOverlapNotes: analysis.discardedOverlaps.map((item) => ({
      category: item.category,
      supersededByCategory: item.supersededByCategory,
      reason: item.reason,
    })),
    privacyNotice:
      'Generated locally inside the browser. Contains aggregate counts and safe diagnostics only; original text, raw PII values, and pseudonym mappings are excluded.',
  };
}
