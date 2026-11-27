/**
 * Builds a line-start offset index so any UTF-16 character index maps to 1-based (line, column) in O(log L).
 */
export function buildLineIndex(text: string): number[] {
  const lineStarts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '\n') {
      lineStarts.push(i + 1);
    }
  }
  return lineStarts;
}

export function offsetToLineColumn(
  lineStarts: readonly number[],
  offset: number,
): { line: number; column: number } {
  let low = 0;
  let high = lineStarts.length - 1;

  while (low <= high) {
    const mid = (low + high) >> 1;
    const start = lineStarts[mid]!;
    if (start <= offset) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }

  const lineIndex = Math.max(0, high);
  const lineStart = lineStarts[lineIndex] ?? 0;
  return {
    line: lineIndex + 1,
    column: offset - lineStart + 1,
  };
}

const ASCII_WHITESPACE_TABLE = new Uint8Array(161);
for (const code of [9, 10, 11, 12, 13, 32, 160]) {
  ASCII_WHITESPACE_TABLE[code] = 1;
}

function isExtendedUnicodeWhitespace(code: number): boolean {
  return (
    code === 0x1680 ||
    (code >= 0x2000 && code <= 0x200a) ||
    code === 0x2028 ||
    code === 0x2029 ||
    code === 0x202f ||
    code === 0x205f ||
    code === 0x3000 ||
    code === 0xfeff
  );
}

/**
 * Counts whitespace-delimited words in O(N) without regex array allocations,
 * matching ECMAScript `\s` semantics across ASCII and Unicode whitespace.
 */
export function countWords(text: string): number {
  let count = 0;
  let i = 0;
  const len = text.length;

  while (i < len) {
    while (i < len) {
      const code = text.charCodeAt(i);
      if (code <= 160 ? ASCII_WHITESPACE_TABLE[code] === 0 : !isExtendedUnicodeWhitespace(code)) {
        break;
      }
      i++;
    }
    if (i >= len) break;
    count++;
    i++;
    while (i < len) {
      const code = text.charCodeAt(i);
      if (code <= 160 ? ASCII_WHITESPACE_TABLE[code] === 1 : isExtendedUnicodeWhitespace(code)) {
        break;
      }
      i++;
    }
  }

  return count;
}
