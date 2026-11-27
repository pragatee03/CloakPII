import { detectPii } from '../detection/detectors.js';
import { Pseudonymizer } from '../pseudonymization/pseudonymizer.js';
import { maskEntity } from '../redaction/redactor.js';
import type {
  DetectionOptions,
  DetectionStats,
  DiscardedOverlap,
  PiiCategory,
  PiiEntity,
  RedactionMode,
  ValidationStatus,
} from '../types/pii.js';
import type {
  AuthoritativeAnalysisResult,
  CsvAnalysisSummary,
  DiffSegment,
  EnrichedDetection,
} from '../types/workspace.js';
import { createEmptyCategoryCounts } from '../utils/limits.js';
import { buildLineIndex, offsetToLineColumn } from './txtProcessor.js';

export class CsvParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CsvParseError';
  }
}

export interface ParsedCsv {
  rows: string[][];
  newlineStyle: '\r\n' | '\n';
  columnCount: number;
  hasRaggedRows: boolean;
}

export const CSV_LIMITATION_NOTE =
  'CSV records are parsed into individual cells before scanning. PII split across two separate columns is intentionally not merged across cell boundaries.';

/**
 * Standards-compliant RFC-4180 CSV parser supporting quoted fields, embedded commas,
 * escaped double quotes (""), multiline quoted fields, empty cells, and CRLF/LF newlines.
 */
export function parseCsv(rawInput: string): ParsedCsv {
  const text = rawInput.startsWith('\uFEFF') ? rawInput.slice(1) : rawInput;
  if (text.trim().length === 0) {
    throw new CsvParseError('CSV input is empty and contains no records.');
  }

  const newlineStyle: '\r\n' | '\n' = text.includes('\r\n') ? '\r\n' : '\n';
  const rows: string[][] = [];
  const blankLineFlags: boolean[] = [];
  let currentRow: string[] = [];
  let currentField = '';
  let inQuotes = false;
  let fieldJustClosed = false;
  let fieldStartRow = 1;
  let fieldStartCol = 1;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;

    if (inQuotes) {
      if (ch === '"') {
        const next = text[i + 1];
        if (next === '"') {
          currentField += '"';
          i += 1;
        } else {
          inQuotes = false;
          fieldJustClosed = true;
        }
      } else {
        currentField += ch;
      }
      continue;
    }

    if (fieldJustClosed) {
      if (ch === ',') {
        currentRow.push(currentField);
        currentField = '';
        fieldJustClosed = false;
        continue;
      }
      if (ch === '\r' || ch === '\n') {
        if (ch === '\r' && text[i + 1] === '\n') {
          i += 1;
        }
        currentRow.push(currentField);
        rows.push(currentRow);
        blankLineFlags.push(false);
        currentRow = [];
        currentField = '';
        fieldJustClosed = false;
        continue;
      }
      throw new CsvParseError(
        `Malformed CSV: unexpected character "${ch}" after closing quote at row ${rows.length + 1}, column ${currentRow.length + 1}.`,
      );
    }

    if (ch === '"') {
      if (currentField.length > 0) {
        throw new CsvParseError(
          `Malformed CSV: unexpected quote inside unquoted field at row ${rows.length + 1}, column ${currentRow.length + 1}.`,
        );
      }
      inQuotes = true;
      fieldStartRow = rows.length + 1;
      fieldStartCol = currentRow.length + 1;
    } else if (ch === ',') {
      currentRow.push(currentField);
      currentField = '';
    } else if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && text[i + 1] === '\n') {
        i += 1;
      }
      const isBlankLine = currentRow.length === 0 && currentField === '';
      currentRow.push(currentField);
      rows.push(currentRow);
      blankLineFlags.push(isBlankLine);
      currentRow = [];
      currentField = '';
    } else {
      currentField += ch;
    }
  }

  if (inQuotes) {
    throw new CsvParseError(
      `Malformed CSV: unterminated quoted field starting at row ${fieldStartRow}, column ${fieldStartCol}.`,
    );
  }

  // Push trailing row only if there is content or a trailing delimiter on the final line
  const hasTrailingRowContent =
    currentField.length > 0 || fieldJustClosed || currentRow.length > 0;
  if (hasTrailingRowContent) {
    currentRow.push(currentField);
    rows.push(currentRow);
    blankLineFlags.push(false);
  }

  // Trim unquoted trailing blank lines at EOF so extra trailing newlines never create phantom rows
  while (rows.length > 1 && blankLineFlags[blankLineFlags.length - 1]) {
    rows.pop();
    blankLineFlags.pop();
  }

  if (rows.length === 0) {
    throw new CsvParseError('CSV input contains no valid rows.');
  }

  const headerLen = rows[0]!.length;
  const hasRaggedRows = rows.some((r) => r.length !== headerLen);
  const maxColumns = rows.reduce((max, r) => Math.max(max, r.length), 0);

  return {
    rows,
    newlineStyle,
    columnCount: maxColumns,
    hasRaggedRows,
  };
}

/**
 * Neutralizes spreadsheet formula injection (CWE-1236) in exported cells
 * while preserving ordinary negative numbers like -42.5.
 */
export function neutralizeCsvFormulaInjection(cellValue: string): {
  value: string;
  escaped: boolean;
} {
  if (cellValue.length === 0) {
    return { value: cellValue, escaped: false };
  }

  const startsWithFormulaTrigger = /^[=+\t\r@]/.test(cellValue);
  const startsWithSuspiciousMinus = /^-(?![0-9]+(?:\.[0-9]+)?$)/.test(cellValue);

  if (startsWithFormulaTrigger || startsWithSuspiciousMinus) {
    return { value: `'${cellValue}`, escaped: true };
  }
  return { value: cellValue, escaped: false };
}

const CSV_NEEDS_QUOTES_REGEX = /[",\r\n]/;
const CSV_QUOTE_REGEX = /"/g;

interface SerializedCsvCell {
  serialized: string;
  localToSerializedStart?: number[];
  localToSerializedEnd?: number[];
}

/**
 * Serializes a single CSV cell per RFC-4180 and optionally returns character offset maps
 * from cell-local indices to the serialized cell string when quoting/escaping changes offsets.
 */
function serializeCsvCell(cellValue: string, computeOffsets: boolean): SerializedCsvCell {
  if (!CSV_NEEDS_QUOTES_REGEX.test(cellValue)) {
    return { serialized: cellValue };
  }

  if (!computeOffsets) {
    return { serialized: `"${cellValue.replace(CSV_QUOTE_REGEX, '""')}"` };
  }

  const localToSerializedStart = new Array<number>(cellValue.length);
  const localToSerializedEnd = new Array<number>(cellValue.length);

  let out = '"';
  for (let i = 0; i < cellValue.length; i++) {
    localToSerializedStart[i] = out.length;
    const ch = cellValue[i]!;
    if (ch === '"') {
      out += '""';
    } else {
      out += ch;
    }
    localToSerializedEnd[i] = out.length;
  }
  out += '"';

  return { serialized: out, localToSerializedStart, localToSerializedEnd };
}

function buildDiffSegments(
  text: string,
  detections: readonly EnrichedDetection[],
  useSanitizedOffsets: boolean,
): DiffSegment[] {
  const segments: DiffSegment[] = [];
  let cursor = 0;

  for (let i = 0; i < detections.length; i++) {
    const det = detections[i]!;
    const start = useSanitizedOffsets ? det.sanitizedStart : det.originalStart;
    const end = useSanitizedOffsets ? det.sanitizedEnd : det.originalEnd;

    if (start > cursor) {
      segments.push({
        type: 'text',
        text: text.slice(cursor, start),
      });
    }
    segments.push({
      type: 'entity',
      text: text.slice(start, end),
      detectionId: det.id,
      category: det.category,
      validationStatus: det.validationStatus,
      maskedPreview: det.maskedPreview,
    });
    cursor = end;
  }

  if (cursor < text.length) {
    segments.push({
      type: 'text',
      text: text.slice(cursor),
    });
  }

  return segments;
}

export interface CsvScannedEntity {
  entity: PiiEntity;
  occurrenceIndex: number;
  maskedPreview: string;
  originalStart: number;
  originalEnd: number;
  line: number;
  column: number;
}

export interface CsvScannedCell {
  row: number;
  col: number;
  entities: CsvScannedEntity[];
}

/**
 * Structured-cloneable CSV parse and PII detection cache so redaction mode changes
 * do not re-parse RFC-4180 CSV or re-run PII regex scanners across every cell.
 */
export interface CsvScanCache {
  parsed: ParsedCsv;
  originalDisplayText: string;
  originalSegments: DiffSegment[];
  entityCells: CsvScannedCell[];
  discardedOverlaps: DiscardedOverlap[];
  byCategory: Record<PiiCategory, number>;
  byValidationStatus: Record<ValidationStatus, number>;
  rejectedByCategory: Record<PiiCategory, number>;
  totalMatches: number;
  totalCharactersScanned: number;
  anyTruncated: boolean;
  scanDurationMs: number;
}

/**
 * Stage 1 of the CSV pipeline: parses RFC-4180 records, scans each cell once with `detectPii`,
 * and records authoritative Original display offsets and DiffSegments.
 */
export function scanCsvDocument(rawCsv: string, options: DetectionOptions = {}): CsvScanCache {
  const startTime = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const parsed = parseCsv(rawCsv);
  const headers = parsed.rows[0] ?? [];

  const originalParts: string[] = [];
  let origOffset = 0;
  let occurrenceCounter = 0;
  let totalCharactersScanned = 0;
  let anyTruncated = false;

  const allDiscardedOverlaps: DiscardedOverlap[] = [];
  const byCategory = createEmptyCategoryCounts();
  const rejectedByCategory = createEmptyCategoryCounts();
  const byValidationStatus: Record<ValidationStatus, number> = {
    CHECKSUM_VALID: 0,
    SYNTAX_VALID: 0,
    FORMAT_VALID: 0,
  };

  interface PendingScanEntity {
    cellListIndex: number;
    entity: PiiEntity;
    occurrenceIndex: number;
    maskedPreview: string;
    originalStart: number;
    originalEnd: number;
    row: number;
    col: number;
    header?: string;
  }

  const entityCells: CsvScannedCell[] = [];
  const pendingEntities: PendingScanEntity[] = [];

  for (let rowIdx = 0; rowIdx < parsed.rows.length; rowIdx++) {
    const row = parsed.rows[rowIdx]!;
    if (rowIdx > 0) {
      originalParts.push(parsed.newlineStyle);
      origOffset += parsed.newlineStyle.length;
    }

    for (let colIdx = 0; colIdx < row.length; colIdx++) {
      if (colIdx > 0) {
        originalParts.push(',');
        origOffset += 1;
      }

      const cellValue = row[colIdx]!;
      totalCharactersScanned += cellValue.length;

      const cellDetection = detectPii(cellValue, options);
      if (cellDetection.stats.truncated) {
        anyTruncated = true;
      }
      for (let i = 0; i < cellDetection.discardedOverlaps.length; i++) {
        allDiscardedOverlaps.push(cellDetection.discardedOverlaps[i]!);
      }

      for (const cat of Object.keys(rejectedByCategory) as PiiCategory[]) {
        rejectedByCategory[cat] += cellDetection.stats.rejectedByCategory[cat];
      }

      const cellEntities = cellDetection.entities;
      const origSerialized = serializeCsvCell(cellValue, cellEntities.length > 0);
      const cellOrigBase = origOffset;

      originalParts.push(origSerialized.serialized);
      origOffset += origSerialized.serialized.length;

      if (cellEntities.length > 0) {
        const cellListIndex = entityCells.length;
        entityCells.push({ row: rowIdx, col: colIdx, entities: [] });

        for (let i = 0; i < cellEntities.length; i++) {
          const entity = cellEntities[i]!;
          const originalStart =
            cellOrigBase +
            (origSerialized.localToSerializedStart
              ? (origSerialized.localToSerializedStart[entity.start] ?? 0)
              : entity.start);
          const originalEnd =
            cellOrigBase +
            (origSerialized.localToSerializedEnd
              ? (origSerialized.localToSerializedEnd[entity.end - 1] ?? 0)
              : entity.end);

          byCategory[entity.category] += 1;
          byValidationStatus[entity.validationStatus] += 1;

          pendingEntities.push({
            cellListIndex,
            entity,
            occurrenceIndex: occurrenceCounter++,
            maskedPreview: maskEntity(entity, 'PARTIAL_MASK'),
            originalStart,
            originalEnd,
            row: rowIdx,
            col: colIdx,
            header: headers[colIdx],
          });
        }
      }
    }
  }

  const originalDisplayText = originalParts.join('');
  const lineStarts = buildLineIndex(originalDisplayText);
  const placeholderDetections: EnrichedDetection[] = new Array<EnrichedDetection>(
    pendingEntities.length,
  );

  for (let i = 0; i < pendingEntities.length; i++) {
    const item = pendingEntities[i]!;
    const pos = offsetToLineColumn(lineStarts, item.originalStart);
    const scanned: CsvScannedEntity = {
      entity: item.entity,
      occurrenceIndex: item.occurrenceIndex,
      maskedPreview: item.maskedPreview,
      originalStart: item.originalStart,
      originalEnd: item.originalEnd,
      line: pos.line,
      column: pos.column,
    };
    entityCells[item.cellListIndex]!.entities.push(scanned);

    placeholderDetections[i] = {
      id: `csv-occ-${item.occurrenceIndex}`,
      occurrenceIndex: item.occurrenceIndex,
      category: item.entity.category,
      validationStatus: item.entity.validationStatus,
      confidence: item.entity.confidence,
      explanation: item.entity.explanation,
      metadata: item.entity.metadata,
      line: pos.line,
      column: pos.column,
      maskedPreview: item.maskedPreview,
      replacementText: item.maskedPreview,
      originalStart: item.originalStart,
      originalEnd: item.originalEnd,
      sanitizedStart: item.originalStart,
      sanitizedEnd: item.originalEnd,
      csvLocation: {
        row: item.row + 1,
        col: item.col + 1,
        header: item.header,
      },
    };
  }

  const originalSegments = buildDiffSegments(originalDisplayText, placeholderDetections, false);
  const endTime = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const scanDurationMs = Math.max(0, Number((endTime - startTime).toFixed(2)));

  return {
    parsed,
    originalDisplayText,
    originalSegments,
    entityCells,
    discardedOverlaps: allDiscardedOverlaps,
    byCategory,
    byValidationStatus,
    rejectedByCategory,
    totalMatches: occurrenceCounter,
    totalCharactersScanned,
    anyTruncated,
    scanDurationMs,
  };
}

/**
 * Stage 2 of the CSV pipeline: applies the chosen RedactionMode and formula injection protection
 * using a cached `CsvScanCache` without re-parsing CSV or re-running PII scanners.
 */
export function buildCsvAuthoritativeResult(
  cache: CsvScanCache,
  mode: RedactionMode,
  existingPseudonymizer?: Pseudonymizer,
): AuthoritativeAnalysisResult {
  const { parsed, entityCells } = cache;
  const headers = parsed.rows[0] ?? [];
  const activePseudonymizer =
    mode === 'PSEUDONYMIZE' ? (existingPseudonymizer ?? new Pseudonymizer()) : undefined;

  const sanitizedParts: string[] = [];
  const detections = new Array<EnrichedDetection>(cache.totalMatches);
  let sanOffset = 0;
  let formulaEscapedCount = 0;
  let nextEntityCellCursor = 0;
  let nextEntityCell = entityCells[0];

  for (let rowIdx = 0; rowIdx < parsed.rows.length; rowIdx++) {
    const row = parsed.rows[rowIdx]!;
    if (rowIdx > 0) {
      sanitizedParts.push(parsed.newlineStyle);
      sanOffset += parsed.newlineStyle.length;
    }

    for (let colIdx = 0; colIdx < row.length; colIdx++) {
      if (colIdx > 0) {
        sanitizedParts.push(',');
        sanOffset += 1;
      }

      const cellValue = row[colIdx]!;

      if (!nextEntityCell || nextEntityCell.row !== rowIdx || nextEntityCell.col !== colIdx) {
        const safeFormula = neutralizeCsvFormulaInjection(cellValue);
        if (safeFormula.escaped) {
          formulaEscapedCount += 1;
        }
        const sanSerialized = serializeCsvCell(safeFormula.value, false);
        sanitizedParts.push(sanSerialized.serialized);
        sanOffset += sanSerialized.serialized.length;
        continue;
      }

      const cellEntities = nextEntityCell.entities;
      nextEntityCellCursor += 1;
      nextEntityCell = entityCells[nextEntityCellCursor];

      let sanCell = '';
      let cursor = 0;
      const cellEntitySpans = new Array<{
        scanned: CsvScannedEntity;
        replacementText: string;
        sanCellStart: number;
        sanCellEnd: number;
      }>(cellEntities.length);

      for (let i = 0; i < cellEntities.length; i++) {
        const scanned = cellEntities[i]!;
        const { entity } = scanned;
        if (entity.start > cursor) {
          sanCell += cellValue.slice(cursor, entity.start);
        }
        const replacementText = maskEntity(entity, mode, activePseudonymizer);
        const sanCellStart = sanCell.length;
        sanCell += replacementText;
        const sanCellEnd = sanCell.length;

        cellEntitySpans[i] = {
          scanned,
          replacementText,
          sanCellStart,
          sanCellEnd,
        };
        cursor = entity.end;
      }
      if (cursor < cellValue.length) {
        sanCell += cellValue.slice(cursor);
      }

      const safeFormula = neutralizeCsvFormulaInjection(sanCell);
      let formulaShift = 0;
      if (safeFormula.escaped) {
        formulaEscapedCount += 1;
        formulaShift = 1;
      }

      const sanSerialized = serializeCsvCell(safeFormula.value, true);
      const cellSanBase = sanOffset;
      sanitizedParts.push(sanSerialized.serialized);
      sanOffset += sanSerialized.serialized.length;

      const header = headers[colIdx];
      for (let i = 0; i < cellEntitySpans.length; i++) {
        const item = cellEntitySpans[i]!;
        const { scanned, replacementText, sanCellStart, sanCellEnd } = item;
        const { entity } = scanned;

        const shiftedSanStart = sanCellStart + formulaShift;
        const shiftedSanEnd = sanCellEnd + formulaShift;
        const sanitizedStart =
          cellSanBase +
          (sanSerialized.localToSerializedStart
            ? (sanSerialized.localToSerializedStart[shiftedSanStart] ?? 0)
            : shiftedSanStart);
        const sanitizedEnd =
          cellSanBase +
          (sanSerialized.localToSerializedEnd
            ? (sanSerialized.localToSerializedEnd[shiftedSanEnd - 1] ?? 0)
            : shiftedSanEnd);

        detections[scanned.occurrenceIndex] = {
          id: `csv-occ-${scanned.occurrenceIndex}`,
          occurrenceIndex: scanned.occurrenceIndex,
          category: entity.category,
          validationStatus: entity.validationStatus,
          confidence: entity.confidence,
          explanation: entity.explanation,
          metadata: entity.metadata,
          line: scanned.line,
          column: scanned.column,
          maskedPreview: scanned.maskedPreview,
          replacementText,
          originalStart: scanned.originalStart,
          originalEnd: scanned.originalEnd,
          sanitizedStart,
          sanitizedEnd,
          csvLocation: {
            row: rowIdx + 1,
            col: colIdx + 1,
            header,
          },
        };
      }
    }
  }

  const sanitizedText = sanitizedParts.join('');
  const sanitizedSegments = buildDiffSegments(sanitizedText, detections, true);
  const rejectedCandidateCount = Object.values(cache.rejectedByCategory).reduce((a, b) => a + b, 0);

  const stats: DetectionStats = {
    totalMatches: detections.length,
    byCategory: cache.byCategory,
    byValidationStatus: cache.byValidationStatus,
    discardedOverlapCount: cache.discardedOverlaps.length,
    rejectedCandidateCount,
    rejectedByCategory: cache.rejectedByCategory,
    inputLength: cache.totalCharactersScanned,
    truncated: cache.anyTruncated,
    durationMs: cache.scanDurationMs,
  };

  const csvSummary: CsvAnalysisSummary = {
    rowCount: parsed.rows.length,
    columnCount: parsed.columnCount,
    headers,
    hasRaggedRows: parsed.hasRaggedRows,
    formulaEscapedCount,
    newlineStyle: parsed.newlineStyle,
    limitationNote: CSV_LIMITATION_NOTE,
  };

  return {
    format: 'csv',
    mode,
    originalDisplayText: cache.originalDisplayText,
    sanitizedText,
    detections,
    originalSegments: cache.originalSegments,
    sanitizedSegments,
    discardedOverlaps: cache.discardedOverlaps,
    stats,
    csvSummary,
    uniquePseudonymCounts: activePseudonymizer?.getSummaryCounts(),
  };
}

/**
 * Builds a single authoritative CSV analysis & sanitization result:
 * 1. Parses CSV into structured records and cells.
 * 2. Scans each cell independently using Stage 2 `detectPii`.
 * 3. Applies the chosen RedactionMode per cell + formula injection protection.
 * 4. Serializes both Original and Sanitized RFC-4180 views with synchronized Diff spans.
 */
export function analyzeAndSanitizeCsv(
  rawCsv: string,
  mode: RedactionMode,
  options: DetectionOptions & { pseudonymizer?: Pseudonymizer } = {},
): AuthoritativeAnalysisResult {
  const { pseudonymizer, ...detectionOptions } = options;
  const cache = scanCsvDocument(rawCsv, detectionOptions);
  return buildCsvAuthoritativeResult(cache, mode, pseudonymizer);
}
