import { describe, expect, it } from 'vitest';
import {
  computeVerhoeffCheckDigit,
  passesVerhoeffChecksum,
  validateAadhaarCandidate,
} from '../../validators/aadhaarValidator.js';
import { validateIPv4, validateIPv6 } from '../../validators/ipValidator.js';
import { passesLuhnChecksum, validateCreditCard } from '../../validators/luhn.js';
import {
  validateEmail,
  validateIndianPan,
  validateIndianPhone,
} from '../../validators/validators.js';

describe('Validators: Credit Card & Luhn', () => {
  it('validates Luhn-valid Visa, Mastercard, and Amex cards', () => {
    const visa = validateCreditCard('4532-0151-1283-0366');
    expect(visa.isValid).toBe(true);
    expect(visa.cardNetwork).toBe('Visa');
    expect(visa.digits).toBe('4532015112830366');

    const amex = validateCreditCard('3782 822463 10005');
    expect(amex.isValid).toBe(true);
    expect(amex.cardNetwork).toBe('American Express');
    expect(amex.digits).toBe('378282246310005');
  });

  it('rejects candidates failing Luhn checksum, invalid lengths, and all-zero digits', () => {
    expect(passesLuhnChecksum('4532015112830367')).toBe(false);
    expect(validateCreditCard('4532-0151-1283-0367').isValid).toBe(false);
    expect(validateCreditCard('0000-0000-0000-0000').isValid).toBe(false);
    expect(validateCreditCard('411111111111').isValid).toBe(false); // 12 digits
    expect(validateCreditCard('41111111111111111111').isValid).toBe(false); // 20 digits
  });
});

describe('Validators: Aadhaar & Verhoeff Checksum', () => {
  it('verifies Verhoeff checksum-valid Aadhaar candidates and catches single-digit/transposition errors', () => {
    const payload = '23456789012';
    const checkDigit = computeVerhoeffCheckDigit(payload);
    const validAadhaar = `${payload}${checkDigit}`;

    expect(passesVerhoeffChecksum(validAadhaar)).toBe(true);

    const res = validateAadhaarCandidate(
      `${validAadhaar.slice(0, 4)} ${validAadhaar.slice(4, 8)} ${validAadhaar.slice(8, 12)}`,
    );
    expect(res.isCandidate).toBe(true);
    expect(res.isChecksumValid).toBe(true);
    expect(res.status).toBe('CHECKSUM_VALID');
    expect(res.reason.toLowerCase()).toContain('do not verify a genuinely issued');

    // Mutate one digit -> must fail Verhoeff and drop to FORMAT_VALID
    const mutatedDigit = ((Number(validAadhaar[5]) + 1) % 10).toString();
    const invalidChecksum = `${validAadhaar.slice(0, 5)}${mutatedDigit}${validAadhaar.slice(6)}`;
    expect(passesVerhoeffChecksum(invalidChecksum)).toBe(false);

    const formatOnly = validateAadhaarCandidate(invalidChecksum);
    expect(formatOnly.isCandidate).toBe(true);
    expect(formatOnly.isChecksumValid).toBe(false);
    expect(formatOnly.status).toBe('FORMAT_VALID');

    // Adjacent digit transposition must also fail Verhoeff
    const transposed = `${validAadhaar.slice(0, 3)}${validAadhaar[4]}${validAadhaar[3]}${validAadhaar.slice(5)}`;
    expect(passesVerhoeffChecksum(transposed)).toBe(false);
  });

  it('rejects Aadhaar numbers starting with 0 or 1 and repeated-digit sequences', () => {
    expect(validateAadhaarCandidate('0123 4567 8901').isCandidate).toBe(false);
    expect(validateAadhaarCandidate('1234-5678-9012').isCandidate).toBe(false);
    expect(validateAadhaarCandidate('2222 2222 2222').isCandidate).toBe(false);
    expect(validateAadhaarCandidate('2345 2345 2345').isCandidate).toBe(false);
    expect(validateAadhaarCandidate('23456789012').isCandidate).toBe(false);
  });
});

describe('Validators: IPv4 and IPv6', () => {
  it('accepts valid IPv4 and rejects out-of-range or malformed octets', () => {
    expect(validateIPv4('192.168.1.1')).toMatchObject({ isValid: true, version: 'IPv4' });
    expect(validateIPv4('0.0.0.0').isValid).toBe(true);
    expect(validateIPv4('255.255.255.255').isValid).toBe(true);

    expect(validateIPv4('256.168.1.1').isValid).toBe(false);
    expect(validateIPv4('192.168.01.1').isValid).toBe(false);
    expect(validateIPv4('192.168.1').isValid).toBe(false);
    expect(validateIPv4('192.168.1.1.5').isValid).toBe(false);
  });

  it('accepts full, compressed, and IPv4-mapped IPv6 addresses and rejects invalid syntax', () => {
    expect(validateIPv6('2001:0db8:85a3:0000:0000:8a2e:0370:7334')).toMatchObject({
      isValid: true,
      version: 'IPv6',
    });
    const compressed = validateIPv6('2001:DB8::1');
    expect(compressed.isValid).toBe(true);
    expect(compressed.normalized).toBe('2001:0db8:0000:0000:0000:0000:0000:0001');

    expect(validateIPv6('::1').isValid).toBe(true);
    expect(validateIPv6('::ffff:192.0.2.128').isValid).toBe(true);

    expect(validateIPv6('12:34:56').isValid).toBe(false); // timestamp, not IPv6
    expect(validateIPv6('2001::db8::1').isValid).toBe(false); // double ::
    expect(validateIPv6('2001:db8::gggg').isValid).toBe(false); // non-hex
    expect(validateIPv6('::ffff:999.0.2.128').isValid).toBe(false); // invalid IPv4 tail
  });
});

describe('Validators: Email, Indian Phone, Indian PAN', () => {
  it('validates email addresses and rejects malformed strings', () => {
    expect(validateEmail('Rahul.Sharma@Gmail.COM')).toMatchObject({
      isValid: true,
      normalized: 'rahul.sharma@gmail.com',
    });
    expect(validateEmail('rahul..sharma@gmail.com').isValid).toBe(false);
    expect(validateEmail('.rahul@gmail.com').isValid).toBe(false);
    expect(validateEmail('rahul@localhost').isValid).toBe(false);
    expect(validateEmail('rahul@.com').isValid).toBe(false);
  });

  it('validates and normalizes Indian mobile numbers', () => {
    expect(validateIndianPhone('+91 98765-43210')).toMatchObject({
      isValid: true,
      normalized: '+919876543210',
    });
    expect(validateIndianPhone('(+91) 98765 43210').normalized).toBe('+919876543210');
    expect(validateIndianPhone('09876543210').normalized).toBe('+919876543210');
    expect(validateIndianPhone('919876543210').normalized).toBe('+919876543210');
    expect(validateIndianPhone('9876543210').normalized).toBe('+919876543210');

    expect(validateIndianPhone('+1 9876543210').isValid).toBe(false);
    expect(validateIndianPhone('5876543210').isValid).toBe(false);
    expect(validateIndianPhone('9876543210123').isValid).toBe(false);
  });

  it('validates Indian PAN format and enforces 4th-character entity holder code', () => {
    // 7 user-specified test cases:
    expect(validateIndianPan('ABCDE1234F').isValid).toBe(false); // Invalid fourth-character code 'D'
    expect(validateIndianPan('FGHPE1234K').isValid).toBe(true);  // Structurally valid ('P')
    expect(validateIndianPan('BCDEF1234G').isValid).toBe(false); // Invalid fourth-character code 'E'
    expect(validateIndianPan('JKLPA6789D').isValid).toBe(true);  // Structurally valid ('P')
    expect(validateIndianPan('ABCDE1234X').isValid).toBe(false); // Invalid fourth-character code 'D'
    expect(validateIndianPan('LMNPA4567Q').isValid).toBe(true);  // Structurally valid ('P')
    expect(validateIndianPan('PQRST1234L').isValid).toBe(false); // Invalid fourth-character code 'S'

    // Additional valid entity codes:
    expect(validateIndianPan('ABCPK9999Z').isValid).toBe(true);  // 'P'
    expect(validateIndianPan('AAACA1234M').isValid).toBe(true);  // 'C' (Company)
    expect(validateIndianPan('AAATA1234M').isValid).toBe(true);  // 'T' (Trust)
    expect(validateIndianPan('AAAGA1234M').isValid).toBe(true);  // 'G' (Government)

    // Structural length / character rejects:
    expect(validateIndianPan('abcde1234f').isValid).toBe(false); // Lowercase
    expect(validateIndianPan('ABCD12345F').isValid).toBe(false); // 5 digits
    expect(validateIndianPan('ABCDE12345').isValid).toBe(false); // No final letter
  });
});
