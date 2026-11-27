/**
 * Input size guards and low-level text helpers for safe, bounded client-side processing.
 */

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
 * Extracts ASCII digits from an input string without allocating intermediate regex arrays.
 */
export function extractDigits(value: string): string {
  let digits = '';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      digits += value[i];
    }
  }
  return digits;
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
