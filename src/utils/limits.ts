/**
 * Input size guards and low-level text helpers for safe, bounded client-side processing.
 */

import type { PiiCategory } from '../types/pii.js';

/** Default maximum character length processed in a single pass (~2 MB of ASCII / 1 MB UTF-16). */
export const DEFAULT_MAX_INPUT_CHARS = 2_000_000;

/** Hard safety ceiling to protect browser tabs from out-of-memory errors. */
export const HARD_MAX_INPUT_CHARS = 5_000_000;

export function resolveMaxInputLength(requested?: number): number {
  if (requested === undefined || !Number.isFinite(requested) || requested <= 0) {
    return DEFAULT_MAX_INPUT_CHARS;
  }
  return Math.min(Math.floor(requested), HARD_MAX_INPUT_CHARS);
}

/**
 * Creates a fresh zeroed per-category counter map.
 */
export function createEmptyCategoryCounts(): Record<PiiCategory, number> {
  return {
    EMAIL: 0,
    PHONE_IN: 0,
    IP_ADDRESS: 0,
    PAN: 0,
    AADHAAR: 0,
    CREDIT_CARD: 0,
  };
}

/**
 * Extracts ASCII digits from an input string without allocating intermediate regex arrays.
 * Returns the original string untouched when it already contains only ASCII digits.
 */
export function extractDigits(value: string): string {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 48 || code > 57) {
      let digits = i > 0 ? value.slice(0, i) : '';
      for (let j = i + 1; j < value.length; j++) {
        const nextCode = value.charCodeAt(j);
        if (nextCode >= 48 && nextCode <= 57) {
          digits += value[j];
        }
      }
      return digits;
    }
  }
  return value;
}

/**
 * Computes exact UTF-8 byte length matching TextEncoder without allocating a Uint8Array.
 */
export function computeUtf8ByteLength(text: string): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < text.length) {
        const next = text.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          bytes += 4;
          i++;
          continue;
        }
      }
      // Unpaired high surrogate is encoded as U+FFFD (3 bytes) by TextEncoder.
      bytes += 3;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/**
 * Returns true if every character in the string is identical (e.g., "000000000000").
 */
export function isAllSameCharacter(value: string): boolean {
  if (value.length === 0) return false;
  const first = value[0];
  for (let i = 1; i < value.length; i++) {
    if (value[i] !== first) return false;
  }
  return true;
}
