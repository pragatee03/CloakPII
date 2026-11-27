import { describe, expect, it } from 'vitest';
import { detectPii } from '../../detection/detectors.js';
import { computeVerhoeffCheckDigit } from '../../validators/aadhaarValidator.js';

describe('Detection Engine', () => {
  const validAadhaar12 = `23412341234${computeVerhoeffCheckDigit('23412341234')}`;
  const validAadhaarSpaced = `${validAadhaar12.slice(0, 4)} ${validAadhaar12.slice(4, 8)} ${validAadhaar12.slice(8, 12)}`;

  it('detects all six mandatory PII categories accurately in real sample input', () => {
    const sample = [
      'Customer: Rahul.Sharma@Example.CO.IN',
      'Mobile: +91 98765-43210',
      'Server IP: 10.24.192.8 and IPv6 2001:db8::42',
      'PAN: ABCPK1234F',
      `Aadhaar: ${validAadhaarSpaced}`,
      'Card: 4532-0151-1283-0366',
    ].join('\n');

    const result = detectPii(sample);
    expect(result.stats.totalMatches).toBe(7);
    expect(result.stats.byCategory).toEqual({
      EMAIL: 1,
      PHONE_IN: 1,
      IP_ADDRESS: 2,
      PAN: 1,
      AADHAAR: 1,
      CREDIT_CARD: 1,
    });

    const email = result.entities.find((e) => e.category === 'EMAIL')!;
    expect(email.value).toBe('Rahul.Sharma@Example.CO.IN');
    expect(sample.slice(email.start, email.end)).toBe('Rahul.Sharma@Example.CO.IN');
    expect(email.normalizedValue).toBe('rahul.sharma@example.co.in');

    const aadhaar = result.entities.find((e) => e.category === 'AADHAAR')!;
    expect(aadhaar.validationStatus).toBe('CHECKSUM_VALID');

    const card = result.entities.find((e) => e.category === 'CREDIT_CARD')!;
    expect(card.validationStatus).toBe('CHECKSUM_VALID');
    expect(card.metadata?.cardNetwork).toBe('Visa');
  });

  it('distinguishes Verhoeff checksum-valid Aadhaar from format-valid Aadhaar candidates', () => {
    const wrongCheckDigit = String((Number(validAadhaar12[11]) + 1) % 10);
    const formatOnly = `${validAadhaar12.slice(0, 4)}-${validAadhaar12.slice(4, 8)}-${validAadhaar12.slice(8, 11)}${wrongCheckDigit}`;

    const result = detectPii(`Valid: ${validAadhaarSpaced} | Candidate: ${formatOnly}`);
    expect(result.entities).toHaveLength(2);
    expect(result.entities[0]!.validationStatus).toBe('CHECKSUM_VALID');
    expect(result.entities[1]!.validationStatus).toBe('FORMAT_VALID');
  });

  it('rejects random numerical strings, invalid cards, and malformed IP/email strings', () => {
    const noise = [
      'Order ID: 123456789012345678',
      'Invalid Card: 4532-0151-1283-0367',
      'All zeros: 0000-0000-0000-0000',
      'Repeated Aadhaar: 2222 2222 2222',
      'Leading zero Aadhaar: 0123 4567 8901',
      'Timestamp: 12:34:56',
      'Bad IPv4: 999.10.10.10 and 1.2.3.4.5',
      'Bad Email: broken@@test..com and user@localhost',
      'US Phone: +1 9876543210',
      'Short ref: 98765432',
    ].join('\n');

    const result = detectPii(noise);
    expect(result.entities).toEqual([]);
    expect(result.stats.totalMatches).toBe(0);
  });

  it('resolves overlapping matches deterministically and documents discarded overlaps', () => {
    // IPv6 with embedded IPv4 tail: both IPv6 and IPv4 scanners match, IPv6 must win
    const ipv6Mapped = 'Client connected from ::ffff:192.0.2.128 on port 443';
    const mappedResult = detectPii(ipv6Mapped);
    expect(mappedResult.entities).toHaveLength(1);
    expect(mappedResult.entities[0]!.value).toBe('::ffff:192.0.2.128');
    expect(mappedResult.entities[0]!.metadata?.ipVersion).toBe('IPv6');
    expect(mappedResult.discardedOverlaps).toHaveLength(1);
    expect(mappedResult.discardedOverlaps[0]!.supersededByCategory).toBe('IP_ADDRESS');

    // 12-digit string starting with 91 + valid Indian mobile number (ambiguous between Phone and Aadhaar candidate)
    const ambiguous = 'Contact 919876543210 immediately';
    const ambiguousResult = detectPii(ambiguous);
    expect(ambiguousResult.entities).toHaveLength(1);
    expect(ambiguousResult.discardedOverlaps.length).toBeGreaterThanOrEqual(1);
    expect(ambiguousResult.discardedOverlaps[0]!.reason).toContain('Overlaps with higher-priority');
  });

  it('handles empty input, multiline text, and preserves exact UTF-16 offsets around Unicode', () => {
    expect(detectPii('').entities).toEqual([]);
    expect(detectPii('').stats.totalMatches).toBe(0);

    const unicodeMultiline =
      'नमस्ते 👋\r\nEmail: rahul@gmail.com 🚀\nPAN: ABCPK1234F ✅\r\nEnd 🎉';
    const result = detectPii(unicodeMultiline);

    expect(result.entities).toHaveLength(2);
    for (const entity of result.entities) {
      expect(unicodeMultiline.slice(entity.start, entity.end)).toBe(entity.value);
    }
  });

  it('supports Indian phone punctuation variations, category filters, and input size guards', () => {
    const phones = detectPii(
      'A: (+91) 98765-43210 | B: (987) 654-3210 | C: 09876543210 | D: 9876543210',
    );
    expect(phones.entities).toHaveLength(4);
    expect(phones.entities.every((e) => e.category === 'PHONE_IN')).toBe(true);
    expect(phones.entities[0]!.normalizedValue).toBe('+919876543210');

    const filtered = detectPii('rahul@gmail.com ABCPK1234F 192.168.1.1', {
      categories: ['EMAIL', 'PAN'],
    });
    expect(filtered.entities.map((e) => e.category)).toEqual(['EMAIL', 'PAN']);

    const bounded = detectPii('rahul@gmail.com and ABCPK1234F', { maxInputLength: 16 });
    expect(bounded.stats.truncated).toBe(true);
    expect(bounded.entities.map((e) => e.category)).toEqual(['EMAIL']);
  });

  it('prevents false positives on embedded PANs, alphanumeric IDs, decimal numbers, and foreign phones', () => {
    const falsePositives = [
      'Embedded PANs: PREABCPK1234F ABCPK1234F9 ABCD12345F',
      'Alphanumeric IDs: ORD9876543210 TXN9876543210AB',
      'Decimal values: 9876543210.50 and 123.9876543210',
      'Foreign phones: +1-987-654-3210 (+1) 9876543210 +44 9876543210',
      'Invalid 16-digit cards: 4111-1111-1111-1112 5500-0000-0000-0005',
      'Invalid IPv6: 2001:db8:85a3::8a2e:370:7334:192.0.2.1 2001:db8:1:2:3:4:5',
    ].join('\n');

    const res = detectPii(falsePositives);
    expect(res.entities).toEqual([]);
  });

  it('resolves email-vs-PAN and email-vs-phone overlaps cleanly and preserves exact offsets', () => {
    const text = 'Alerts: ABCPK1234F@company.in and 9876543210@example.com';
    const res = detectPii(text);
    expect(res.entities.map((e) => e.category)).toEqual(['EMAIL', 'EMAIL']);
    expect(res.discardedOverlaps.length).toBe(2);
    for (const entity of res.entities) {
      expect(text.slice(entity.start, entity.end)).toBe(entity.value);
    }
  });

  it('verifies PAN 4th-character validation across the 7 user-specified examples and avoids false redaction', () => {
    const text = [
      'Invalid1: ABCDE1234F', // 'D' invalid
      'Valid1: FGHPE1234K',   // 'P' valid
      'Invalid2: BCDEF1234G', // 'E' invalid
      'Valid2: JKLPA6789D',   // 'P' valid
      'Invalid3: ABCDE1234X', // 'D' invalid
      'Valid3: LMNPA4567Q',   // 'P' valid
      'Invalid4: PQRST1234L', // 'S' invalid
    ].join('\n');

    const res = detectPii(text);
    // Exactly the 3 valid PANs must be detected
    expect(res.entities.map((e) => e.value)).toEqual(['FGHPE1234K', 'JKLPA6789D', 'LMNPA4567Q']);
    expect(res.stats.byCategory.PAN).toBe(3);
    // The 4 invalid 4th-character candidates must be counted in rejectedByCategory.PAN
    expect(res.stats.rejectedByCategory.PAN).toBe(4);
  });
});
