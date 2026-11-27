import { extractDigits, isAllSameCharacter } from '../utils/limits.js';

export type AadhaarValidationLevel = 'CHECKSUM_VALID' | 'FORMAT_VALID' | 'INVALID';

export interface AadhaarValidationResult {
  isCandidate: boolean;
  isChecksumValid: boolean;
  status: AadhaarValidationLevel;
  normalized: string;
  reason: string;
}

const VERHOEFF_D: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VERHOEFF_P: readonly (readonly number[])[] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const VERHOEFF_INV: readonly number[] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

/**
 * Verifies the Verhoeff dihedral-group checksum used by 12-digit Aadhaar numbers.
 */
export function passesVerhoeffChecksum(digits: string): boolean {
  if (!/^\d+$/.test(digits) || digits.length === 0) {
    return false;
  }

  let checksum = 0;
  for (let i = 0; i < digits.length; i++) {
    const digit = digits.charCodeAt(digits.length - 1 - i) - 48;
    const permRow = VERHOEFF_P[i % 8]!;
    const dRow = VERHOEFF_D[checksum]!;
    checksum = dRow[permRow[digit]!]!;
  }

  return checksum === 0;
}

const ASCII_DIGITS_REGEX = /^\d+$/;
const AADHAAR_GROUPING_REGEX = /^(?:\d{12}|\d{4}[ -]\d{4}[ -]\d{4})$/;

/**
 * Computes the Verhoeff check digit for an 11-digit payload (useful for testing/verification).
 */
export function computeVerhoeffCheckDigit(payloadDigits: string): number {
  if (!ASCII_DIGITS_REGEX.test(payloadDigits) || payloadDigits.length === 0) {
    throw new Error('Verhoeff payload must consist solely of ASCII digits.');
  }

  let checksum = 0;
  for (let i = 0; i < payloadDigits.length; i++) {
    const digit = payloadDigits.charCodeAt(payloadDigits.length - 1 - i) - 48;
    const permRow = VERHOEFF_P[(i + 1) % 8]!;
    const dRow = VERHOEFF_D[checksum]!;
    checksum = dRow[permRow[digit]!]!;
  }

  return VERHOEFF_INV[checksum]!;
}

/**
 * Checks for trivial repeated patterns such as 222222222222 or 2345 2345 2345.
 */
function hasRepeatedDigitPattern(digits: string): boolean {
  if (isAllSameCharacter(digits)) {
    return true;
  }
  const block = digits.slice(0, 4);
  if (digits === block.repeat(3)) {
    return true;
  }
  const pair = digits.slice(0, 2);
  if (digits === pair.repeat(6)) {
    return true;
  }
  return false;
}

/**
 * Validates a candidate 12-digit Aadhaar number.
 * Explicitly distinguishes format-valid candidates from Verhoeff checksum-valid candidates
 * and never claims to verify an issued identity.
 */
export function validateAadhaarCandidate(rawValue: string): AadhaarValidationResult {
  // Accept only 12 continuous digits or 4-4-4 space/hyphen grouped digits
  const trimmed = rawValue.trim();
  const isAcceptedGrouping = AADHAAR_GROUPING_REGEX.test(trimmed);
  const digits = extractDigits(trimmed);

  if (!isAcceptedGrouping || digits.length !== 12) {
    return {
      isCandidate: false,
      isChecksumValid: false,
      status: 'INVALID',
      normalized: digits,
      reason: 'Does not match 12-digit Aadhaar grouping (DDDDDDDDDDDD or DDDD-DDDD-DDDD).',
    };
  }

  const firstDigit = digits.charCodeAt(0) - 48;
  if (firstDigit < 2) {
    return {
      isCandidate: false,
      isChecksumValid: false,
      status: 'INVALID',
      normalized: digits,
      reason: 'Aadhaar candidates cannot begin with 0 or 1.',
    };
  }

  if (hasRepeatedDigitPattern(digits)) {
    return {
      isCandidate: false,
      isChecksumValid: false,
      status: 'INVALID',
      normalized: digits,
      reason: 'Rejected repeated-digit sequence as an invalid Aadhaar candidate.',
    };
  }

  if (passesVerhoeffChecksum(digits)) {
    return {
      isCandidate: true,
      isChecksumValid: true,
      status: 'CHECKSUM_VALID',
      normalized: digits,
      reason:
        'Matches 12-digit Aadhaar format and passed Verhoeff checksum. Note: format and checksum validation do not verify a genuinely issued Aadhaar identity.',
    };
  }

  return {
    isCandidate: true,
    isChecksumValid: false,
    status: 'FORMAT_VALID',
    normalized: digits,
    reason:
      'Matches 12-digit Aadhaar format candidate (starts with 2–9) but failed Verhoeff checksum. Note: format validation does not verify a genuinely issued Aadhaar identity.',
  };
}
