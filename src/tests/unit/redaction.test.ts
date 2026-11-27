import { describe, expect, it } from 'vitest';
import { Pseudonymizer } from '../../pseudonymization/pseudonymizer.js';
import { FULL_MASK_TOKEN, sanitizeText } from '../../redaction/redactor.js';
import { computeVerhoeffCheckDigit } from '../../validators/aadhaarValidator.js';

describe('Redaction & Pseudonymization Engine', () => {
  const validAadhaar = `2341 2341 234${computeVerhoeffCheckDigit('23412341234')}`;

  it('applies FULL_MASK across all categories while preserving line breaks and surrounding text', () => {
    const input = [
      'Line 1: rahul@gmail.com',
      'Line 2: +91 9876543210',
      'Line 3: ABCPK1234F',
      `Line 4: ${validAadhaar}`,
      'Line 5: 4532-0151-1283-0366',
      'Line 6: 192.168.1.45',
    ].join('\r\n');

    const result = sanitizeText(input, 'FULL_MASK');
    expect(result.sanitizedText).toBe(
      [
        `Line 1: ${FULL_MASK_TOKEN}`,
        `Line 2: ${FULL_MASK_TOKEN}`,
        `Line 3: ${FULL_MASK_TOKEN}`,
        `Line 4: ${FULL_MASK_TOKEN}`,
        `Line 5: ${FULL_MASK_TOKEN}`,
        `Line 6: ${FULL_MASK_TOKEN}`,
      ].join('\r\n'),
    );
  });

  it('applies entity-specific PARTIAL_MASK without leaking unnecessary characters', () => {
    const input =
      'Email: rahul@gmail.com | Short: a@x.co ab@x.co | Phone: +91-98765-43210 | PAN: ABCPK1234F | Aadhaar: 2345 6789 9012 | Card: 4532-0151-1281-1234 | IPv4: 192.168.10.25 | IPv6: 2001:0db8:85a3::1';

    const result = sanitizeText(input, 'PARTIAL_MASK');
    expect(result.sanitizedText).toContain('ra***@gmail.com');
    expect(result.sanitizedText).toContain('***@x.co');
    expect(result.sanitizedText).toContain('a***@x.co');
    expect(result.sanitizedText).toContain('******3210');
    expect(result.sanitizedText).toContain('AB*****34F');
    expect(result.sanitizedText).toContain('XXXX XXXX 9012');
    expect(result.sanitizedText).toContain('XXXX-XXXX-XXXX-1234');
    expect(result.sanitizedText).toContain('192.168.***.***');
    expect(result.sanitizedText).toContain('2001:0db8::****');

    // Original sensitive values must not remain
    expect(result.sanitizedText).not.toContain('rahul@gmail.com');
    expect(result.sanitizedText).not.toContain('98765');
    expect(result.sanitizedText).not.toContain('ABCPK1234F');
    expect(result.sanitizedText).not.toContain('4532-0151');
  });

  it('applies consistent session-scoped PSEUDONYMIZE placeholders with separate namespaces', () => {
    const pseudonymizer = new Pseudonymizer();
    const doc1 = [
      'Primary: Rahul@gmail.com, Mobile: +91 9876543210, PAN: ABCPK1234F',
      'Repeat: rahul@gmail.com, Mobile: 98765-43210, Alt: anita@yahoo.in',
    ].join('\n');

    const res1 = sanitizeText(doc1, 'PSEUDONYMIZE', { pseudonymizer });
    expect(res1.sanitizedText).toBe(
      [
        'Primary: EMAIL_01, Mobile: PHONE_01, PAN: PAN_01',
        'Repeat: EMAIL_01, Mobile: PHONE_01, Alt: EMAIL_02',
      ].join('\n'),
    );

    // Ensure JSON serialization / audit summaries never expose original values or mapping pairs
    const serialized = JSON.stringify(pseudonymizer);
    expect(serialized).not.toContain('rahul');
    expect(serialized).not.toContain('9876543210');
    expect(serialized).not.toContain('ABCPK1234F');
    expect(JSON.parse(serialized)).toEqual({
      EMAIL: 2,
      PHONE_IN: 1,
      IP_ADDRESS: 0,
      PAN: 1,
      AADHAAR: 0,
      CREDIT_CARD: 0,
    });

    // Resetting clears all mappings for a new document
    pseudonymizer.reset();
    const res2 = sanitizeText('New doc: anita@yahoo.in', 'PSEUDONYMIZE', { pseudonymizer });
    expect(res2.sanitizedText).toBe('New doc: EMAIL_01');
  });

  it('preserves Unicode text and never corrupts surrounding indices on multiple redactions', () => {
    const input = '🌟 शुरू rahul@gmail.com मध्य +91 9876543210 अंत 🏁';
    const result = sanitizeText(input, 'FULL_MASK');
    expect(result.sanitizedText).toBe('🌟 शुरू [REDACTED] मध्य [REDACTED] अंत 🏁');
  });

  it('maintains pseudonym consistency across canonical IPv6 and spaced/plain Aadhaar forms', () => {
    const pseudonymizer = new Pseudonymizer();
    const input = [
      'IP1: 2001:DB8::1 | IP2: 2001:0db8:0000:0000:0000:0000:0000:0001',
      `UID1: ${validAadhaar} | UID2: ${validAadhaar.replace(/\s+/g, '')}`,
    ].join('\r\n');

    const result = sanitizeText(input, 'PSEUDONYMIZE', { pseudonymizer });
    expect(result.sanitizedText).toBe(
      ['IP1: IP_01 | IP2: IP_01', 'UID1: AADHAAR_01 | UID2: AADHAAR_01'].join('\r\n'),
    );
  });
});
