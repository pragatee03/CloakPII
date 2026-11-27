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

describe('CSV Processor (RFC-4180)', () => {
  it('parses and sanitizes quoted commas, escaped quotes, multiline fields, and empty cells', () => {
    const csv = [
      'name,contact,notes',
      '"Sharma, Rahul",rahul@gmail.com,"Line 1 ""PAN"": ABCDE1234F',
      'Line 2 Mobile: +91 9876543210"',
      'Anita,,No PII here',
    ].join('\r\n');

    const parsed = parseCsv(csv);
    expect(parsed.rows).toHaveLength(3);
    expect(parsed.rows[1]![0]).toBe('Sharma, Rahul');
    expect(parsed.rows[1]![2]).toContain('Line 1 "PAN": ABCDE1234F\r\nLine 2 Mobile: +91 9876543210');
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

    const csvRes = analyzeAndSanitizeCsv('email,pan\nrahul@gmail.com,ABCDE1234F', 'FULL_MASK');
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
    expect(serialized).not.toContain('ABCDE1234F');
    expect(report.metrics.totalDetectedEntities).toBe(2);
  });
});
