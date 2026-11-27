import { describe, expect, it } from 'vitest';
import {
  analyzeAndSanitizeCsv,
  CsvParseError,
  neutralizeCsvFormulaInjection,
  parseCsv,
} from '../../files/csvProcessor.js';
import {
  buildAggregateAuditReport,
  buildSafeExportFilename,
} from '../../files/exporter.js';
import {
  FileValidationError,
  MAX_UPLOAD_BYTES,
  validateAndReadUploadedFile,
} from '../../files/fileValidator.js';
import { Pseudonymizer } from '../../pseudonymization/pseudonymizer.js';
import { computeVerhoeffCheckDigit } from '../../validators/aadhaarValidator.js';

describe('CSV Processor (RFC-4180)', () => {
  it('parses and sanitizes quoted commas, escaped quotes, multiline fields, and empty cells', () => {
    const csv = [
      'name,contact,notes',
      '"Sharma, Rahul",rahul@gmail.com,"Line 1 ""PAN"": ABCPK1234F',
      'Line 2 Mobile: +91 9876543210"',
      'Anita,,No PII here',
    ].join('\r\n');

    const parsed = parseCsv(csv);
    expect(parsed.rows).toHaveLength(3);
    expect(parsed.rows[1]![0]).toBe('Sharma, Rahul');
    expect(parsed.rows[1]![2]).toContain('Line 1 "PAN": ABCPK1234F\r\nLine 2 Mobile: +91 9876543210');
    expect(parsed.rows[2]![1]).toBe('');

    const pseudonymizer = new Pseudonymizer();
    const res = analyzeAndSanitizeCsv(csv, 'PSEUDONYMIZE', { pseudonymizer });

    expect(res.format).toBe('csv');
    expect(res.stats.totalMatches).toBe(3);
    expect(res.sanitizedText).toContain('"Sharma, Rahul",EMAIL_01,"Line 1 ""PAN"": PAN_01');
    expect(res.sanitizedText).toContain('Line 2 Mobile: PHONE_01"');
    expect(res.sanitizedText).toContain('Anita,,No PII here');

    // Synchronized Diff spans must match exact substrings in both views
    for (const det of res.detections) {
      expect(res.originalDisplayText.slice(det.originalStart, det.originalEnd).length).toBeGreaterThan(0);
      expect(res.sanitizedText.slice(det.sanitizedStart, det.sanitizedEnd)).toBe(det.replacementText);
    }
  });

  it('rejects malformed CSV with unclosed quotes or invalid trailing characters', () => {
    expect(() => parseCsv('name,email\n"Rahul,rahul@gmail.com')).toThrow(CsvParseError);
    expect(() => parseCsv('name,email\n"Rahul"bad,rahul@gmail.com')).toThrow(CsvParseError);
  });

  it('neutralizes spreadsheet formula injection while preserving ordinary negative numbers', () => {
    expect(neutralizeCsvFormulaInjection('=CMD("calc")')).toEqual({
      value: "'=CMD(\"calc\")",
      escaped: true,
    });
    expect(neutralizeCsvFormulaInjection('@SUM(A1:A2)')).toEqual({
      value: "'@SUM(A1:A2)",
      escaped: true,
    });
    expect(neutralizeCsvFormulaInjection('-42.5')).toEqual({
      value: '-42.5',
      escaped: false,
    });
  });

  it('preserves exactly 10 rows and 9 columns in CSV round-trip without changing non-PII fields or adding lines', () => {
    const headers = ['id', 'name', 'email', 'phone', 'ip', 'pan', 'card', 'notes', 'status'];
    const rows = [headers.join(',')];
    for (let i = 1; i <= 9; i++) {
      rows.push(
        `${i},"User, ${i}",user${i}@example.com,+91 98765 4321${i % 10},10.0.0.${i},FGHPE123${i}K,4532-0151-1281-1234,"Notes ""quoted"" ${i}",active`,
      );
    }
    const rawCsv = rows.join('\r\n');

    const result = analyzeAndSanitizeCsv(rawCsv, 'FULL_MASK');
    expect(result.csvSummary?.rowCount).toBe(10);
    expect(result.csvSummary?.columnCount).toBe(9);
    expect(result.csvSummary?.headers).toEqual(headers);

    // Parse sanitized CSV back to verify structural preservation
    const parsedSanitized = parseCsv(result.sanitizedText);
    expect(parsedSanitized.rows.length).toBe(10);
    for (let r = 0; r < parsedSanitized.rows.length; r++) {
      expect(parsedSanitized.rows[r]!.length).toBe(9);
    }

    // Verify header and non-PII values remain identical
    expect(parsedSanitized.rows[0]).toEqual(headers);
    expect(parsedSanitized.rows[1]![0]).toBe('1');
    expect(parsedSanitized.rows[1]![1]).toBe('User, 1');
    expect(parsedSanitized.rows[1]![2]).toBe('[REDACTED]'); // email
    expect(parsedSanitized.rows[1]![3]).toBe('[REDACTED]'); // phone
    expect(parsedSanitized.rows[1]![4]).toBe('[REDACTED]'); // ip
    expect(parsedSanitized.rows[1]![5]).toBe('[REDACTED]'); // valid PAN FGHPE1231K
    expect(parsedSanitized.rows[1]![6]).toBe('[REDACTED]'); // card
    expect(parsedSanitized.rows[1]![7]).toBe('Notes "quoted" 1');
    expect(parsedSanitized.rows[1]![8]).toBe('active');
  });

  it('does NOT redact invalid PAN candidates in CSV cells (e.g. ABCDE1234F)', () => {
    const csv = [
      'id,pan_candidate,expected_action',
      '1,ABCDE1234F,keep_unmodified',
      '2,FGHPE1234K,redact_pan',
      '3,BCDEF1234G,keep_unmodified',
      '4,JKLPA6789D,redact_pan',
      '5,ABCDE1234X,keep_unmodified',
      '6,LMNPA4567Q,redact_pan',
      '7,PQRST1234L,keep_unmodified',
    ].join('\r\n');

    const result = analyzeAndSanitizeCsv(csv, 'FULL_MASK');
    expect(result.stats.byCategory.PAN).toBe(3); // only the 3 valid ones
    expect(result.stats.rejectedByCategory.PAN).toBe(4); // the 4 invalid ones rejected

    // Verify sanitized CSV contains invalid PANs untouched and valid PANs redacted
    expect(result.sanitizedText).toContain('1,ABCDE1234F,keep_unmodified');
    expect(result.sanitizedText).toContain('2,[REDACTED],redact_pan');
    expect(result.sanitizedText).toContain('3,BCDEF1234G,keep_unmodified');
    expect(result.sanitizedText).toContain('4,[REDACTED],redact_pan');
    expect(result.sanitizedText).toContain('5,ABCDE1234X,keep_unmodified');
    expect(result.sanitizedText).toContain('6,[REDACTED],redact_pan');
    expect(result.sanitizedText).toContain('7,PQRST1234L,keep_unmodified');
  });

  it('ignores trailing unquoted blank lines at EOF so 10-row x 9-column exports never grow phantom rows', () => {
    const headers = ['id', 'name', 'email', 'phone', 'ip', 'pan', 'card', 'notes', 'status'];
    const rows = [headers.join(',')];
    for (let i = 1; i <= 9; i++) {
      rows.push(
        `${i},User ${i},user${i}@example.com,+91 98765 4321${i % 10},10.0.0.${i},FGHPE123${i}K,4532-0151-1281-1234,ok,active`,
      );
    }
    const rawWithExtraTrailingNewlines = `${rows.join('\r\n')}\r\n\r\n\r\n`;

    const result = analyzeAndSanitizeCsv(rawWithExtraTrailingNewlines, 'FULL_MASK');
    expect(result.csvSummary?.rowCount).toBe(10);
    expect(result.csvSummary?.columnCount).toBe(9);
    expect(result.csvSummary?.hasRaggedRows).toBe(false);

    const parsedOut = parseCsv(result.sanitizedText);
    expect(parsedOut.rows).toHaveLength(10);
    expect(parsedOut.rows.every((r) => r.length === 9)).toBe(true);
    // Exactly one header + 9 unique record IDs (no duplicates)
    expect(parsedOut.rows[0]).toEqual(headers);
    expect(parsedOut.rows.slice(1).map((r) => r[0])).toEqual([
      '1',
      '2',
      '3',
      '4',
      '5',
      '6',
      '7',
      '8',
      '9',
    ]);
  });

  it('preserves exact numeric identifier strings and masks without scientific notation or unsafe formula wrapping', () => {
    const validAadhaar12 = `23412341234${computeVerhoeffCheckDigit('23412341234')}`;
    const csv = [
      'id,aadhaar_valid,unredacted_12digit,invalid_card16,valid_card16,phone_in,pan_valid,ip_v4,ip_v6',
      `1,${validAadhaar12},012345678901,4532015112830367,4532-0151-1281-1234,+91 9876543210,FGHPE1234K,10.42.108.19,2001:db8::42`,
    ].join('\r\n');

    const full = analyzeAndSanitizeCsv(csv, 'FULL_MASK');
    const fullRow = parseCsv(full.sanitizedText).rows[1]!;
    expect(fullRow).toEqual([
      '1',
      '[REDACTED]',
      '012345678901',
      '4532015112830367',
      '[REDACTED]',
      '[REDACTED]',
      '[REDACTED]',
      '[REDACTED]',
      '[REDACTED]',
    ]);
    expect(full.sanitizedText).not.toContain('="');
    expect(full.sanitizedText).not.toMatch(/e\+\d+/i);

    const partial = analyzeAndSanitizeCsv(csv, 'PARTIAL_MASK');
    const partialRow = parseCsv(partial.sanitizedText).rows[1]!;
    expect(partialRow[1]).toBe(`XXXX XXXX ${validAadhaar12.slice(-4)}`);
    expect(partialRow[2]).toBe('012345678901');
    expect(partialRow[3]).toBe('4532015112830367');
    expect(partialRow[4]).toBe('XXXX-XXXX-XXXX-1234');
    expect(partialRow[5]).toBe('******3210');
    expect(partialRow[6]).toBe('FG*****34K');
    expect(partialRow[7]).toBe('10.42.***.***');
    expect(partialRow[8]).toBe('2001:db8::****');

    const pseudo = analyzeAndSanitizeCsv(csv, 'PSEUDONYMIZE');
    const pseudoRow = parseCsv(pseudo.sanitizedText).rows[1]!;
    expect(pseudoRow).toEqual([
      '1',
      'AADHAAR_01',
      '012345678901',
      '4532015112830367',
      'CARD_01',
      'PHONE_01',
      'PAN_01',
      'IP_01',
      'IP_02',
    ]);
  });

  it('handles formula injection payloads, Unicode, quotes, commas, and empty cells safely in CSV export', () => {
    const csv = [
      'col1,col2,col3,col4,col5,col6,col7',
      '=1+1,+cmd,@SUM(A1),-SUM(A1),-42.5,"नमस्ते 👋, ""quoted""",',
    ].join('\r\n');

    const res = analyzeAndSanitizeCsv(csv, 'FULL_MASK');
    const parsedOut = parseCsv(res.sanitizedText);
    expect(parsedOut.rows).toHaveLength(2);
    expect(parsedOut.rows[1]).toEqual([
      "'=1+1",
      "'+cmd",
      "'@SUM(A1)",
      "'-SUM(A1)",
      '-42.5',
      'नमस्ते 👋, "quoted"',
      '',
    ]);
    expect(res.csvSummary?.formulaEscapedCount).toBe(4);
  });
});

describe('File Validator & Exporter', () => {
  it('rejects unsupported extensions, empty files, oversized files, binary signatures, and bad UTF-8', async () => {
    const badExt = new File(['hello'], 'notes.pdf', { type: 'application/pdf' });
    await expect(validateAndReadUploadedFile(badExt)).rejects.toThrow(FileValidationError);

    const emptyTxt = new File([], 'empty.txt', { type: 'text/plain' });
    await expect(validateAndReadUploadedFile(emptyTxt)).rejects.toThrow(/empty/i);

    const pdfBytes = new File([new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d])], 'fake.txt', {
      type: 'text/plain',
    });
    await expect(validateAndReadUploadedFile(pdfBytes)).rejects.toThrow(/binary/i);

    const invalidUtf8 = new File([new Uint8Array([0xff, 0xfe, 0xfd])], 'bad.txt', {
      type: 'text/plain',
    });
    await expect(validateAndReadUploadedFile(invalidUtf8)).rejects.toThrow(/UTF-8/i);

    const oversized = {
      name: 'huge.txt',
      size: MAX_UPLOAD_BYTES + 1,
      type: 'text/plain',
      arrayBuffer: async () => new ArrayBuffer(0),
    } as unknown as File;
    await expect(validateAndReadUploadedFile(oversized)).rejects.toThrow(/exceeds/i);
  });

  it('accepts valid UTF-8 txt/csv files even when MIME type is blank', async () => {
    const file = new File(['Email: rahul@gmail.com'], 'contacts.txt', { type: '' });
    const result = await validateAndReadUploadedFile(file);
    expect(result.meta.format).toBe('txt');
    expect(result.text).toBe('Email: rahul@gmail.com');
  });

  it('builds safe filenames and aggregate-only audit reports without raw PII', () => {
    expect(buildSafeExportFilename('../../my report (1).csv', 'sanitized', 'csv')).toBe(
      'my_report_1_sanitized.csv',
    );

    const csvRes = analyzeAndSanitizeCsv('email,pan\nrahul@gmail.com,ABCPK1234F', 'FULL_MASK');
    const report = buildAggregateAuditReport(
      csvRes,
      {
        filename: 'clients.csv',
        sizeBytes: 38,
        format: 'csv',
        encoding: 'UTF-8',
        isSample: false,
      },
      'SANITIZED',
    );
    const serialized = JSON.stringify(report);
    expect(serialized).not.toContain('rahul@gmail.com');
    expect(serialized).not.toContain('ABCPK1234F');
    expect(report.metrics.totalDetectedEntities).toBe(2);
  });
});
