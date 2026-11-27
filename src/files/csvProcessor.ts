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

/**
 * Serializes a single CSV cell per RFC-4180 and returns exact character offset map
 * from cell-local indices to the serialized cell string.
 */
function serializeCsvCellWithOffsets(cellValue: string): {
  serialized: string;
  localToSerializedStart: number[];
  localToSerializedEnd: number[];
} {
  const needsQuotes = /[",\r\n]/.test(cellValue);
  const localToSerializedStart = new Array<number>(cellValue.length);
  const localToSerializedEnd = new Array<number>(cellValue.length);

  if (!needsQuotes) {
    for (let i = 0; i < cellValue.length; i++) {
      localToSerializedStart[i] = i;
      localToSerializedEnd[i] = i + 1;
    }
    return { serialized: cellValue, localToSerializedStart, localToSerializedEnd };
  }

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
  const startTime = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const { pseudonymizer: existingPseudonymizer, ...detectionOptions } = options;
  const parsed = parseCsv(rawCsv);

  const activePseudonymizer =
    mode === 'PSEUDONYMIZE' ? (existingPseudonymizer ?? new Pseudonymizer()) : undefined;

  const headers = parsed.rows[0] ?? [];
  const originalParts: string[] = [];
  const sanitizedParts: string[] = [];

  let origOffset = 0;
  let sanOffset = 0;
  let occurrenceCounter = 0;
  let formulaEscapedCount = 0;

  const allDiscardedOverlaps: DiscardedOverlap[] = [];
  const byCategory: Record<PiiCategory, number> = {
    EMAIL: 0,
    PHONE_IN: 0,
    IP_ADDRESS: 0,
    PAN: 0,
    AADHAAR: 0,
    CREDIT_CARD: 0,
  };
  const rejectedByCategory: Record<PiiCategory, number> = {
    EMAIL: 0,
    PHONE_IN: 0,
    IP_ADDRESS: 0,
    PAN: 0,
    AADHAAR: 0,
    CREDIT_CARD: 0,
  };
  const byValidationStatus: Record<ValidationStatus, number> = {
    CHECKSUM_VALID: 0,
    SYNTAX_VALID: 0,
    FORMAT_VALID: 0,
  };

  let totalCharactersScanned = 0;
  let anyTruncated = false;

  interface TempDetection {
    entity: PiiEntity;
    occurrenceIndex: number;
    maskedPreview: string;
    replacementText: string;
    originalStart: number;
    originalEnd: number;
    sanitizedStart: number;
    sanitizedEnd: number;
    row: number;
    col: number;
    header?: string;
  }

  const collectedDetections: TempDetection[] = [];

  for (let rowIdx = 0; rowIdx < parsed.rows.length; rowIdx++) {
    const row = parsed.rows[rowIdx]!;
    if (rowIdx > 0) {
      originalParts.push(parsed.newlineStyle);
      sanitizedParts.push(parsed.newlineStyle);
      origOffset += parsed.newlineStyle.length;
      sanOffset += parsed.newlineStyle.length;
    }

    for (let colIdx = 0; colIdx < row.length; colIdx++) {
      if (colIdx > 0) {
        originalParts.push(',');
        sanitizedParts.push(',');
        origOffset += 1;
        sanOffset += 1;
      }

      const cellValue = row[colIdx]!;
      totalCharactersScanned += cellValue.length;

      const cellDetection = detectPii(cellValue, detectionOptions);
      if (cellDetection.stats.truncated) {
        anyTruncated = true;
      }
      allDiscardedOverlaps.push(...cellDetection.discardedOverlaps);

      for (const cat of Object.keys(rejectedByCategory) as PiiCategory[]) {
        rejectedByCategory[cat] += cellDetection.stats.rejectedByCategory[cat];
      }

      // Build sanitized cell string & track entity-local replacement offsets
      const cellEntities = cellDetection.entities;
      let sanCell = '';
      let cursor = 0;
      const cellEntityLocalSpans: Array<{
        entity: PiiEntity;
        replacementText: string;
        sanCellStart: number;
        sanCellEnd: number;
      }> = [];

      for (const entity of cellEntities) {
        if (entity.start > cursor) {
          sanCell += cellValue.slice(cursor, entity.start);
        }
        const replacementText = maskEntity(entity, mode, activePseudonymizer);
        const sanCellStart = sanCell.length;
        sanCell += replacementText;
        const sanCellEnd = sanCell.length;

        cellEntityLocalSpans.push({
          entity,
          replacementText,
          sanCellStart,
          sanCellEnd,
        });
        cursor = entity.end;
      }
      if (cursor < cellValue.length) {
        sanCell += cellValue.slice(cursor);
      }

      // Formula injection protection on sanitized cell
      const safeFormula = neutralizeCsvFormulaInjection(sanCell);
      let formulaShift = 0;
      if (safeFormula.escaped) {
        formulaEscapedCount += 1;
        formulaShift = 1; // Leading "'" shifted every character index by +1
      }
      const finalSanCell = safeFormula.value;

      const origSerialized = serializeCsvCellWithOffsets(cellValue);
      const sanSerialized = serializeCsvCellWithOffsets(finalSanCell);

      const cellOrigBase = origOffset;
      const cellSanBase = sanOffset;

      originalParts.push(origSerialized.serialized);
      sanitizedParts.push(sanSerialized.serialized);
      origOffset += origSerialized.serialized.length;
      sanOffset += sanSerialized.serialized.length;

      for (const item of cellEntityLocalSpans) {
        const { entity, replacementText, sanCellStart, sanCellEnd } = item;
        const originalStart =
          cellOrigBase + (origSerialized.localToSerializedStart[entity.start] ?? 0);
        const originalEnd =
          cellOrigBase + (origSerialized.localToSerializedEnd[entity.end - 1] ?? 0);

        const shiftedSanStart = sanCellStart + formulaShift;
        const shiftedSanEnd = sanCellEnd + formulaShift;
        const sanitizedStart =
          cellSanBase + (sanSerialized.localToSerializedStart[shiftedSanStart] ?? 0);
        const sanitizedEnd =
          cellSanBase + (sanSerialized.localToSerializedEnd[shiftedSanEnd - 1] ?? 0);

        byCategory[entity.category] += 1;
        byValidationStatus[entity.validationStatus] += 1;

        collectedDetections.push({
          entity,
          occurrenceIndex: occurrenceCounter++,
          maskedPreview: maskEntity(entity, 'PARTIAL_MASK'),
          replacementText,
          originalStart,
          originalEnd,
          sanitizedStart,
          sanitizedEnd,
          row: rowIdx + 1,
          col: colIdx + 1,
          header: headers[colIdx],
        });
      }
    }
  }

  const originalDisplayText = originalParts.join('');
  const sanitizedText = sanitizedParts.join('');
  const lineStarts = buildLineIndex(originalDisplayText);

  const detections: EnrichedDetection[] = collectedDetections.map((item) => {
    const pos = offsetToLineColumn(lineStarts, item.originalStart);
    return {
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
      replacementText: item.replacementText,
      originalStart: item.originalStart,
      originalEnd: item.originalEnd,
      sanitizedStart: item.sanitizedStart,
      sanitizedEnd: item.sanitizedEnd,
      csvLocation: {
        row: item.row,
        col: item.col,
        header: item.header,
      },
    };
  });

  // Build synchronized Original & Sanitized DiffSegments from the authoritative offsets
  const originalSegments: DiffSegment[] = [];
  let origCursor = 0;
  for (const det of detections) {
    if (det.originalStart > origCursor) {
      originalSegments.push({
        type: 'text',
        text: originalDisplayText.slice(origCursor, det.originalStart),
      });
    }
    originalSegments.push({
      type: 'entity',
      text: originalDisplayText.slice(det.originalStart, det.originalEnd),
      detectionId: det.id,
      category: det.category,
      validationStatus: det.validationStatus,
      maskedPreview: det.maskedPreview,
    });
    origCursor = det.originalEnd;
  }
  if (origCursor < originalDisplayText.length) {
    originalSegments.push({
      type: 'text',
      text: originalDisplayText.slice(origCursor),
    });
  }

  const sanitizedSegments: DiffSegment[] = [];
  let sanCursor = 0;
  for (const det of detections) {
    if (det.sanitizedStart > sanCursor) {
      sanitizedSegments.push({
        type: 'text',
        text: sanitizedText.slice(sanCursor, det.sanitizedStart),
      });
    }
    sanitizedSegments.push({
      type: 'entity',
      text: sanitizedText.slice(det.sanitizedStart, det.sanitizedEnd),
      detectionId: det.id,
      category: det.category,
      validationStatus: det.validationStatus,
      maskedPreview: det.maskedPreview,
    });
    sanCursor = det.sanitizedEnd;
  }
  if (sanCursor < sanitizedText.length) {
    sanitizedSegments.push({
      type: 'text',
      text: sanitizedText.slice(sanCursor),
    });
  }

  const endTime = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const durationMs = Math.max(0, Number((endTime - startTime).toFixed(2)));
  const rejectedCandidateCount = Object.values(rejectedByCategory).reduce((a, b) => a + b, 0);

  const stats: DetectionStats = {
    totalMatches: detections.length,
    byCategory,
    byValidationStatus,
    discardedOverlapCount: allDiscardedOverlaps.length,
    rejectedCandidateCount,
    rejectedByCategory,
    inputLength: totalCharactersScanned,
    truncated: anyTruncated,
    durationMs,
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
    originalDisplayText,
    sanitizedText,
    detections,
    originalSegments,
    sanitizedSegments,
    discardedOverlaps: allDiscardedOverlaps,
    stats,
    csvSummary,
    uniquePseudonymCounts: activePseudonymizer?.getSummaryCounts(),
  };
}
