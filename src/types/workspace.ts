import type {
  DetectionStats,
  DiscardedOverlap,
  PiiCategory,
  PiiEntity,
  RedactionMode,
} from './pii.js';

export type DocumentLifecycleStatus =
  | 'EMPTY'
  | 'LOADING'
  | 'READY'
  | 'SCANNING'
  | 'SANITIZED'
  | 'ERROR';

export type DocumentFormat = 'txt' | 'csv';

export interface LoadedDocumentMeta {
  filename: string;
  sizeBytes: number;
  format: DocumentFormat;
  encoding: string;
  isSample: boolean;
}

export interface CsvCellLocation {
  row: number;
  col: number;
  header?: string;
}

/**
 * Enriched detection item used by the UI, Diff Viewer, and Audit Table.
 * Notice: `maskedPreview` is always safe to render in audit dashboards; raw `value`
 * is kept only inside the authoritative Diff segment model.
 */
export interface EnrichedDetection {
  id: string;
  occurrenceIndex: number;
  category: PiiCategory;
  validationStatus: PiiEntity['validationStatus'];
  confidence: PiiEntity['confidence'];
  explanation: string;
  metadata?: PiiEntity['metadata'];
  line: number;
  column: number;
  /** Masked preview safe for audit tables (never exposes full original PII). */
  maskedPreview: string;
  /** Replacement text generated under the active RedactionMode. */
  replacementText: string;
  /** Exact span in originalDisplayText. */
  originalStart: number;
  originalEnd: number;
  /** Exact span in sanitizedText. */
  sanitizedStart: number;
  sanitizedEnd: number;
  csvLocation?: CsvCellLocation;
}

export interface DiffSegment {
  type: 'text' | 'entity';
  text: string;
  detectionId?: string;
  category?: PiiCategory;
  validationStatus?: PiiEntity['validationStatus'];
  maskedPreview?: string;
}

export interface CsvAnalysisSummary {
  rowCount: number;
  columnCount: number;
  headers: string[];
  hasRaggedRows: boolean;
  formulaEscapedCount: number;
  newlineStyle: '\r\n' | '\n';
  limitationNote: string;
}

export interface AuthoritativeAnalysisResult {
  format: DocumentFormat;
  mode: RedactionMode;
  originalDisplayText: string;
  sanitizedText: string;
  detections: EnrichedDetection[];
  originalSegments: DiffSegment[];
  sanitizedSegments: DiffSegment[];
  discardedOverlaps: DiscardedOverlap[];
  stats: DetectionStats;
  csvSummary?: CsvAnalysisSummary;
  uniquePseudonymCounts?: Record<PiiCategory, number>;
}

export interface ProcessingLogEntry {
  id: string;
  timestamp: string;
  event:
    | 'DOCUMENT_LOADED'
    | 'SCAN_STARTED'
    | 'DETECTION_COMPLETED'
    | 'VALIDATION_COMPLETED'
    | 'MODE_CHANGED'
    | 'SANITIZATION_COMPLETED'
    | 'EXPORT_GENERATED'
    | 'SESSION_RESET'
    | 'ERROR';
  description: string;
  aggregateCounts?: Record<string, number | string>;
}

export interface AggregateAuditReport {
  tool: 'PrivacyGuard';
  generatedAt: string;
  redactionMode: RedactionMode;
  documentFormat: DocumentFormat;
  filename: string;
  lifecycleStatus: DocumentLifecycleStatus;
  metrics: {
    totalCharactersScanned: number;
    totalDetectedEntities: number;
    totalRedactedEntities: number;
    validatedEntities: number;
    formatOnlyCandidates: number;
    rejectedCandidates: number;
    discardedOverlaps: number;
    processingDurationMs: number;
    truncated: boolean;
  };
  categoryBreakdown: Record<PiiCategory, number>;
  rejectedByCategory: Record<PiiCategory, number>;
  uniquePseudonymCounts?: Record<PiiCategory, number>;
  csvSummary?: CsvAnalysisSummary;
  discardedOverlapNotes: Array<{
    category: PiiCategory;
    supersededByCategory: PiiCategory;
    reason: string;
  }>;
  privacyNotice: string;
}
