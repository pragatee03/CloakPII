import { extractDigits, isAllSameCharacter } from '../utils/limits.js';

export interface LuhnValidationResult {
  isValid: boolean;
  digits: string;
  cardNetwork: string;
  reason: string;
}

const LUHN_DIGITS_REGEX = /^\d{13,19}$/;
const VISA_REGEX = /^4\d{12}(?:\d{3})?(?:\d{3})?$/;
const MASTERCARD_LEGACY_REGEX = /^(?:5[1-5])\d{14}$/;
const MASTERCARD_2SERIES_REGEX = /^(?:222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720)\d{12}$/;
const AMEX_REGEX = /^3[47]\d{13}$/;
const RUPAY_REGEX = /^(?:60|6521|6522|81|82|508)\d+$/;
const DISCOVER_REGEX = /^(?:6011|65|64[4-9])\d+$/;
const DINERS_REGEX = /^(?:30[0-5]|36|38)\d{11}$/;

/**
 * Computes whether a digit string satisfies the ISO/IEC 7812 Luhn mod-10 checksum.
 */
export function passesLuhnChecksum(digits: string): boolean {
  if (!LUHN_DIGITS_REGEX.test(digits)) {
    return false;
  }

  let sum = 0;
  let shouldDouble = false;

  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }

  return sum % 10 === 0;
}

/**
 * Infers likely payment card network from IIN/BIN prefix and digit length.
 */
export function inferCardNetwork(digits: string): string {
  const len = digits.length;
  if (VISA_REGEX.test(digits)) {
    return 'Visa';
  }
  if (
    len === 16 &&
    (MASTERCARD_LEGACY_REGEX.test(digits) || MASTERCARD_2SERIES_REGEX.test(digits))
  ) {
    return 'Mastercard';
  }
  if (len === 15 && AMEX_REGEX.test(digits)) {
    return 'American Express';
  }
  if (len === 16 && RUPAY_REGEX.test(digits)) {
    return 'RuPay';
  }
  if (len === 16 && DISCOVER_REGEX.test(digits)) {
    return 'Discover';
  }
  if (len === 14 && DINERS_REGEX.test(digits)) {
    return 'Diners Club';
  }
  return 'Unknown Network';
}

/**
 * Validates a candidate credit/debit card string using length bounds,
 * repeated-digit rejection, and the Luhn algorithm.
 */
export function validateCreditCard(rawValue: string): LuhnValidationResult {
  const digits = extractDigits(rawValue);

  if (digits.length < 13 || digits.length > 19) {
    return {
      isValid: false,
      digits,
      cardNetwork: 'Unknown',
      reason: `Card candidate has ${digits.length} digits; expected 13–19 digits.`,
    };
  }

  if (isAllSameCharacter(digits)) {
    return {
      isValid: false,
      digits,
      cardNetwork: 'Unknown',
      reason: 'Rejected trivial all-identical-digit sequence.',
    };
  }

  if (!passesLuhnChecksum(digits)) {
    return {
      isValid: false,
      digits,
      cardNetwork: inferCardNetwork(digits),
      reason: 'Failed Luhn mod-10 checksum verification.',
    };
  }

  const cardNetwork = inferCardNetwork(digits);
  return {
    isValid: true,
    digits,
    cardNetwork,
    reason: `Passed Luhn mod-10 checksum (${digits.length} digits, network: ${cardNetwork}).`,
  };
}
