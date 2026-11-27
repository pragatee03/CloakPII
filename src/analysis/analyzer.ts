import { detectPii } from '../detection/detectors.js';
import { analyzeAndSanitizeCsv } from '../files/csvProcessor.js';
import { buildLineIndex, offsetToLineColumn } from '../files/txtProcessor.js';
import { Pseudonymizer } from '../pseudonymization/pseudonymizer.js';
import { maskEntity } from '../redaction/redactor.js';
import type { DetectionOptions, DetectionResult, RedactionMode } from '../types/pii.js';
import type {
  AuthoritativeAnalysisResult,
  DiffSegment,
  DocumentFormat,
  EnrichedDetection,
} from '../types/workspace.js';

/**
 * Builds an authoritative TXT analysis result from raw text and precomputed (or fresh) detections
 * so Original segments, Sanitized segments, and Audit Table entries always share identical offsets.
 */
export function buildTxtAuthoritativeResult(
  sourceText: string,
  mode: RedactionMode,
  detection: DetectionResult,
  pseudonymizer?: Pseudonymizer,
): AuthoritativeAnalysisResult {
  const boundedSource = detection.stats.truncated
    ? sourceText.slice(0, detection.stats.inputLength)
    : sourceText;

  const activePseudonymizer =
    mode === 'PSEUDONYMIZE' ? (pseudonymizer ?? new Pseudonymizer()) : undefined;

  const lineStarts = buildLineIndex(boundedSource);
  const originalSegments: DiffSegment[] = [];
  const sanitizedSegments: DiffSegment[] = [];
  const sanitizedParts: string[] = [];
  const detections: EnrichedDetection[] = [];

  let origCursor = 0;
  let sanOffset = 0;

  for (let i = 0; i < detection.entities.length; i++) {
    const entity = detection.entities[i]!;
    if (entity.start > origCursor) {
      const unchanged = boundedSource.slice(origCursor, entity.start);
      originalSegments.push({ type: 'text', text: unchanged });
      sanitizedSegments.push({ type: 'text', text: unchanged });
      sanitizedParts.push(unchanged);
      sanOffset += unchanged.length;
    }

    const replacement = maskEntity(entity, mode, activePseudonymizer);
    const maskedPreview = maskEntity(entity, 'PARTIAL_MASK');
    const pos = offsetToLineColumn(lineStarts, entity.start);
    const detectionId = `txt-occ-${i}`;

    const sanitizedStart = sanOffset;
    const sanitizedEnd = sanOffset + replacement.length;

    originalSegments.push({
      type: 'entity',
      text: entity.value,
      detectionId,
      category: entity.category,
      validationStatus: entity.validationStatus,
      maskedPreview,
    });

    sanitizedSegments.push({
      type: 'entity',
      text: replacement,
      detectionId,
      category: entity.category,
      validationStatus: entity.validationStatus,
      maskedPreview,
    });

    sanitizedParts.push(replacement);
    sanOffset = sanitizedEnd;
    origCursor = entity.end;

    detections.push({
      id: detectionId,
      occurrenceIndex: i,
      category: entity.category,
      validationStatus: entity.validationStatus,
      confidence: entity.confidence,
      explanation: entity.explanation,
      metadata: entity.metadata,
      line: pos.line,
      column: pos.column,
      maskedPreview,
      replacementText: replacement,
      originalStart: entity.start,
      originalEnd: entity.end,
      sanitizedStart,
      sanitizedEnd,
    });
  }

  if (origCursor < boundedSource.length) {
    const trailing = boundedSource.slice(origCursor);
    originalSegments.push({ type: 'text', text: trailing });
    sanitizedSegments.push({ type: 'text', text: trailing });
    sanitizedParts.push(trailing);
  }

  return {
    format: 'txt',
    mode,
    originalDisplayText: boundedSource,
    sanitizedText: sanitizedParts.join(''),
    detections,
    originalSegments,
    sanitizedSegments,
    discardedOverlaps: detection.discardedOverlaps,
    stats: detection.stats,
    uniquePseudonymCounts: activePseudonymizer?.getSummaryCounts(),
  };
}

/**
 * Single authoritative entry point for both TXT/raw text and RFC-4180 CSV documents.
 */
export function analyzeAndSanitizeDocument(
  sourceText: string,
  format: DocumentFormat,
  mode: RedactionMode,
  options: DetectionOptions & { pseudonymizer?: Pseudonymizer } = {},
): AuthoritativeAnalysisResult {
  if (format === 'csv') {
    return analyzeAndSanitizeCsv(sourceText, mode, options);
  }

  const { pseudonymizer, ...detectionOptions } = options;
  const detection = detectPii(sourceText, detectionOptions);
  return buildTxtAuthoritativeResult(sourceText, mode, detection, pseudonymizer);
}
