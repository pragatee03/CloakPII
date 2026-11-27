import { extractDigits } from '../utils/limits.js';

export { validateCreditCard, passesLuhnChecksum, inferCardNetwork } from './luhn.js';
export {
  validateAadhaarCandidate,
  passesVerhoeffChecksum,
  computeVerhoeffCheckDigit,
} from './aadhaarValidator.js';
export { validateIPv4, validateIPv6, validateIpAddress } from './ipValidator.js';

export interface SimpleValidationResult {
  isValid: boolean;
  normalized: string;
  reason: string;
  metadata?: {
    panEntityCode?: string;
  };
}

/**
 * Standard Indian Income Tax Department entity holder codes for the 4th character of PAN:
 * A - Association of Persons (AOP)
 * B - Body of Individuals (BOI)
 * C - Company
 * F - Firm / Limited Liability Partnership
 * G - Government Agency
 * H - Hindu Undivided Family (HUF)
 * J - Artificial Juridical Person
 * L - Local Authority
 * P - Person / Individual
 * T - Trust
 */
export const PAN_ENTITY_HOLDERS = new Set(['A', 'B', 'C', 'F', 'G', 'H', 'J', 'L', 'P', 'T']);

/**
 * Validates Indian PAN structural pattern:
 * - First 3 characters: [A-Z]
 * - 4th character: Entity holder code in {A, B, C, F, G, H, J, L, P, T}
 * - 5th character: [A-Z] (last name / surname initial)
 * - Next 4 characters: [0-9]{4}
 * - Final character: [A-Z] (check letter)
 *
 * Notice: Format validation establishes mathematical structural plausibility only
 * and does not claim to verify a genuinely issued or active PAN identity.
 */
export function validateEmail(rawValue: string): SimpleValidationResult {
  if (rawValue.length < 5 || rawValue.length > 254) {
    return { isValid: false, normalized: rawValue.toLowerCase(), reason: 'Email length out of bounds.' };
  }

  const atIndex = rawValue.indexOf('@');
  if (atIndex <= 0 || atIndex !== rawValue.lastIndexOf('@')) {
    return { isValid: false, normalized: rawValue.toLowerCase(), reason: 'Missing or duplicate "@" separator.' };
  }

  const local = rawValue.slice(0, atIndex);
  const domain = rawValue.slice(atIndex + 1);

  if (local.length > 64 || local.startsWith('.') || local.endsWith('.') || local.includes('..')) {
    return { isValid: false, normalized: rawValue.toLowerCase(), reason: 'Malformed email local part.' };
  }

  if (!/^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+$/.test(local)) {
    return { isValid: false, normalized: rawValue.toLowerCase(), reason: 'Invalid characters in email local part.' };
  }

  if (domain.length > 253 || domain.startsWith('.') || domain.endsWith('.') || domain.includes('..')) {
    return { isValid: false, normalized: rawValue.toLowerCase(), reason: 'Malformed email domain.' };
  }

  const labels = domain.split('.');
  if (labels.length < 2) {
    return { isValid: false, normalized: rawValue.toLowerCase(), reason: 'Email domain must include a top-level domain.' };
  }

  const labelRegex = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
  for (const label of labels) {
    if (!labelRegex.test(label)) {
      return { isValid: false, normalized: rawValue.toLowerCase(), reason: `Invalid domain label "${label}".` };
    }
  }

  const tld = labels[labels.length - 1]!;
  if (!/^(?:[A-Za-z]{2,24}|xn--[A-Za-z0-9]{2,59})$/i.test(tld)) {
    return { isValid: false, normalized: rawValue.toLowerCase(), reason: `Invalid top-level domain "${tld}".` };
  }

  return {
    isValid: true,
    normalized: rawValue.toLowerCase(),
    reason: 'Valid email syntax and domain structure.',
  };
}

/**
 * Validates Indian mobile numbers in +91, 91, 0-prefixed, or 10-digit formats.
 * Normalizes valid numbers to "+91XXXXXXXXXX".
 */
export function validateIndianPhone(rawValue: string): SimpleValidationResult {
  const trimmed = rawValue.trim();
  if (!trimmed) {
    return { isValid: false, normalized: '', reason: 'Empty phone candidate.' };
  }

  // Reject unexpected prefixes (e.g., +1, +44) or excessive digits
  if (trimmed.startsWith('+') && !/^\+?91\b|^\(\+91\)/.test(trimmed.replace(/[\s()-]/g, ' ').trim()) && !/^\+\s*91/.test(trimmed)) {
    // Allow "(+91)" or "+91" explicitly; reject other country codes
    const compact = trimmed.replace(/[()\s-]/g, '');
    if (!compact.startsWith('+91')) {
      return { isValid: false, normalized: '', reason: 'Non-Indian country calling code.' };
    }
  }

  const digits = extractDigits(trimmed);

  let subscriber10 = '';
  if (digits.length === 10) {
    subscriber10 = digits;
  } else if (digits.length === 11 && digits.startsWith('0')) {
    subscriber10 = digits.slice(1);
  } else if (digits.length === 12 && digits.startsWith('91')) {
    subscriber10 = digits.slice(2);
  } else {
    return {
      isValid: false,
      normalized: digits,
      reason: `Expected 10-digit subscriber (optionally with 0 or +91/91 prefix); found ${digits.length} digits.`,
    };
  }

  const firstDigit = subscriber10.charCodeAt(0) - 48;
  if (firstDigit < 6 || firstDigit > 9) {
    return {
      isValid: false,
      normalized: subscriber10,
      reason: 'Indian mobile numbers must start with digits 6, 7, 8, or 9.',
    };
  }

  return {
    isValid: true,
    normalized: `+91${subscriber10}`,
    reason: 'Valid Indian mobile phone format.',
  };
}

/**
 * Validates Indian PAN structure: 5 uppercase letters, 4 digits, 1 uppercase letter (e.g., ABCDE1234F).
 */
export function validateIndianPan(rawValue: string): SimpleValidationResult {
  if (!/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(rawValue)) {
    return {
      isValid: false,
      normalized: rawValue.toUpperCase(),
      reason: 'Does not match standard 10-character PAN structure [A-Z]{5}[0-9]{4}[A-Z].',
    };
  }

  const fourthChar = rawValue[3]!;
  if (!PAN_ENTITY_HOLDERS.has(fourthChar)) {
    return {
      isValid: false,
      normalized: rawValue,
      reason: `Invalid PAN 4th-character entity code "${fourthChar}". Must be one of A, B, C, F, G, H, J, L, P, T.`,
    };
  }

  return {
    isValid: true,
    normalized: rawValue,
    reason: `Matches Indian PAN structural pattern with valid 4th-character entity code "${fourthChar}". Note: structural validation does not establish an officially issued PAN identity.`,
    metadata: {
      panEntityCode: fourthChar,
    },
  };
}
