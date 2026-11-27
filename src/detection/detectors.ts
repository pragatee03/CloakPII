import {
  PII_CATEGORIES,
  type DetectionOptions,
  type DetectionResult,
  type DetectionStats,
  type DiscardedOverlap,
  type PiiCategory,
  type PiiEntity,
  type ValidationStatus,
} from '../types/pii.js';
import { resolveMaxInputLength } from '../utils/limits.js';
import {
  validateAadhaarCandidate,
  validateCreditCard,
  validateEmail,
  validateIPv4,
  validateIPv6,
  validateIndianPan,
  validateIndianPhone,
} from '../validators/validators.js';

const CATEGORY_PRIORITY: Record<PiiCategory, number> = {
  EMAIL: 6,
  IP_ADDRESS: 5,
  CREDIT_CARD: 4,
  PAN: 3,
  AADHAAR: 2,
  PHONE_IN: 1,
};

const VALIDATION_PRIORITY: Record<ValidationStatus, number> = {
  CHECKSUM_VALID: 3,
  SYNTAX_VALID: 2,
  FORMAT_VALID: 1,
};

interface CategoryScanOutput {
  entities: PiiEntity[];
  rejectedCount: number;
}

function emptyCategoryCounts(): Record<PiiCategory, number> {
  return {
    EMAIL: 0,
    PHONE_IN: 0,
    IP_ADDRESS: 0,
    PAN: 0,
    AADHAAR: 0,
    CREDIT_CARD: 0,
  };
}

function scanEmails(text: string): CategoryScanOutput {
  const entities: PiiEntity[] = [];
  let rejectedCount = 0;
  const regex =
    /(?<![A-Za-z0-9!#$%&'*+/=?^_`{|}~.-])[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+@[A-Za-z0-9.-]+/g;

  for (const match of text.matchAll(regex)) {
    let raw = match[0];
    const start = match.index ?? 0;
    let end = start + raw.length;

    const nextChar = text[end];
    if (
      raw.endsWith('.') &&
      !raw.endsWith('..') &&
      (nextChar === undefined || /[\s,;:)>"'\]]/.test(nextChar))
    ) {
      raw = raw.slice(0, -1);
      end -= 1;
    }

    const validation = validateEmail(raw);
    if (!validation.isValid) {
      rejectedCount += 1;
      continue;
    }

    entities.push({
      id: `EMAIL:${start}:${end}`,
      category: 'EMAIL',
      value: raw,
      start,
      end,
      validationStatus: 'SYNTAX_VALID',
      normalizedValue: validation.normalized,
      confidence: 'HIGH',
      explanation: validation.reason,
    });
  }

  return { entities, rejectedCount };
}

/**
 * Detects valid email addresses while preserving exact source offsets and casing.
 */
export function detectEmails(text: string): PiiEntity[] {
  return scanEmails(text).entities;
}

function scanIndianPhones(text: string): CategoryScanOutput {
  const entities: PiiEntity[] = [];
  let rejectedCount = 0;
  const regex =
    /(?<![A-Za-z\d.])(?:(?:\(\+?91\)|\+?91|0)[\s-]?)?(?:\([6-9]\d{4}\)[\s-]?\d{5}|\([6-9]\d{2}\)[\s-]?\d{3}[\s-]?\d{4}|[6-9]\d{4}[\s-]\d{5}|[6-9]\d{2}[\s-]\d{3}[\s-]\d{4}|[6-9]\d{9})(?![A-Za-z\d]|\.\d)/g;

  for (const match of text.matchAll(regex)) {
    const raw = match[0];
    const start = match.index ?? 0;
    const end = start + raw.length;

    const before = text.slice(Math.max(0, start - 7), start);
    if (
      /(?:\(\+\d{1,3}\)|\+\d{1,3})[\s-]?$/.test(before) &&
      !raw.startsWith('+') &&
      !raw.startsWith('(+')
    ) {
      rejectedCount += 1;
      continue;
    }
    if (/\d-$/.test(before) || /^-\d/.test(text.slice(end, end + 2))) {
      rejectedCount += 1;
      continue;
    }

    const validation = validateIndianPhone(raw);
    if (!validation.isValid) {
      rejectedCount += 1;
      continue;
    }

    entities.push({
      id: `PHONE_IN:${start}:${end}`,
      category: 'PHONE_IN',
      value: raw,
      start,
      end,
      validationStatus: 'SYNTAX_VALID',
      normalizedValue: validation.normalized,
      confidence: raw.includes('91') || raw.startsWith('0') ? 'HIGH' : 'MEDIUM',
      explanation: validation.reason,
    });
  }

  return { entities, rejectedCount };
}

/**
 * Detects Indian mobile numbers (+91, 91, 0, or 10-digit formats) with normalization.
 */
export function detectIndianPhones(text: string): PiiEntity[] {
  return scanIndianPhones(text).entities;
}

function scanIpAddresses(text: string): CategoryScanOutput {
  const entities: PiiEntity[] = [];
  let rejectedCount = 0;
  const rejectedIpv6Spans: Array<{ start: number; end: number }> = [];

  const ipv6Regex =
    /(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:\.\d{1,3}){0,3}(?![A-Za-z0-9:])/g;

  for (const match of text.matchAll(ipv6Regex)) {
    const raw = match[0];
    const start = match.index ?? 0;
    const end = start + raw.length;

    const validation = validateIPv6(raw);
    if (!validation.isValid) {
      rejectedCount += 1;
      rejectedIpv6Spans.push({ start, end });
      continue;
    }

    entities.push({
      id: `IP_ADDRESS:${start}:${end}`,
      category: 'IP_ADDRESS',
      value: raw,
      start,
      end,
      validationStatus: 'SYNTAX_VALID',
      normalizedValue: validation.normalized,
      confidence: 'HIGH',
      explanation: validation.reason,
      metadata: { ipVersion: 'IPv6' },
    });
  }

  const ipv4Regex = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)/g;

  for (const match of text.matchAll(ipv4Regex)) {
    const raw = match[0];
    const start = match.index ?? 0;
    const end = start + raw.length;

    const prevChar = start > 0 ? text[start - 1] : undefined;
    if (prevChar !== undefined && /[A-Za-z]/.test(prevChar)) {
      rejectedCount += 1;
      continue;
    }

    // Do not extract an IPv4 tail out of a malformed IPv6 token rejected above
    if (rejectedIpv6Spans.some((span) => start >= span.start && end <= span.end)) {
      continue;
    }

    const validation = validateIPv4(raw);
    if (!validation.isValid) {
      rejectedCount += 1;
      continue;
    }

    entities.push({
      id: `IP_ADDRESS:${start}:${end}`,
      category: 'IP_ADDRESS',
      value: raw,
      start,
      end,
      validationStatus: 'SYNTAX_VALID',
      normalizedValue: validation.normalized,
      confidence: 'HIGH',
      explanation: validation.reason,
      metadata: { ipVersion: 'IPv4' },
    });
  }

  return { entities, rejectedCount };
}

/**
 * Detects valid IPv4 and IPv6 addresses.
 */
export function detectIpAddresses(text: string): PiiEntity[] {
  return scanIpAddresses(text).entities;
}

function scanIndianPan(text: string): CategoryScanOutput {
  const entities: PiiEntity[] = [];
  let rejectedCount = 0;
  const regex = /(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])/g;

  for (const match of text.matchAll(regex)) {
    const raw = match[0];
    const start = match.index ?? 0;
    const end = start + raw.length;

    const validation = validateIndianPan(raw);
    if (!validation.isValid) {
      rejectedCount += 1;
      continue;
    }

    entities.push({
      id: `PAN:${start}:${end}`,
      category: 'PAN',
      value: raw,
      start,
      end,
      validationStatus: 'FORMAT_VALID',
      normalizedValue: validation.normalized,
      confidence: 'HIGH',
      explanation: validation.reason,
      metadata: validation.metadata,
    });
  }

  return { entities, rejectedCount };
}

/**
 * Detects Indian Permanent Account Numbers (PAN) matching [A-Z]{5}[0-9]{4}[A-Z].
 */
export function detectIndianPan(text: string): PiiEntity[] {
  return scanIndianPan(text).entities;
}

function scanAadhaar(text: string, includeFormatOnly = true): CategoryScanOutput {
  const entities: PiiEntity[] = [];
  let rejectedCount = 0;
  const regex = /(?<!\d)(?<!\d[ -])(?:\d{12}|\d{4}[ -]\d{4}[ -]\d{4})(?!\d)(?![ -]\d)/g;

  for (const match of text.matchAll(regex)) {
    const raw = match[0];
    const start = match.index ?? 0;
    const end = start + raw.length;

    const validation = validateAadhaarCandidate(raw);
    if (!validation.isCandidate) {
      rejectedCount += 1;
      continue;
    }
    if (!includeFormatOnly && !validation.isChecksumValid) {
      rejectedCount += 1;
      continue;
    }

    entities.push({
      id: `AADHAAR:${start}:${end}`,
      category: 'AADHAAR',
      value: raw,
      start,
      end,
      validationStatus: validation.status === 'CHECKSUM_VALID' ? 'CHECKSUM_VALID' : 'FORMAT_VALID',
      normalizedValue: validation.normalized,
      confidence: validation.isChecksumValid ? 'HIGH' : 'LOW',
      explanation: validation.reason,
    });
  }

  return { entities, rejectedCount };
}

/**
 * Detects 12-digit Aadhaar candidates (plain, space-separated, or hyphen-separated).
 * Distinguishes Verhoeff checksum-valid candidates from format-valid candidates.
 */
export function detectAadhaar(text: string, includeFormatOnly = true): PiiEntity[] {
  return scanAadhaar(text, includeFormatOnly).entities;
}

function scanCreditCards(text: string): CategoryScanOutput {
  const entities: PiiEntity[] = [];
  let rejectedCount = 0;
  const regex = /(?<!\d)(?<!\d[ -])(?:\d[ -]?){12,18}\d(?![ -]?\d)/g;

  for (const match of text.matchAll(regex)) {
    const raw = match[0];
    const start = match.index ?? 0;
    const end = start + raw.length;

    const validation = validateCreditCard(raw);
    if (!validation.isValid) {
      rejectedCount += 1;
      continue;
    }

    entities.push({
      id: `CREDIT_CARD:${start}:${end}`,
      category: 'CREDIT_CARD',
      value: raw,
      start,
      end,
      validationStatus: 'CHECKSUM_VALID',
      normalizedValue: validation.digits,
      confidence: 'HIGH',
      explanation: validation.reason,
      metadata: { cardNetwork: validation.cardNetwork },
    });
  }

  return { entities, rejectedCount };
}

/**
 * Detects Luhn-verified credit/debit card numbers (13–19 digits with optional spaces/hyphens).
 */
export function detectCreditCards(text: string): PiiEntity[] {
  return scanCreditCards(text).entities;
}

function compareEntityPriority(a: PiiEntity, b: PiiEntity): number {
  const validationDiff =
    VALIDATION_PRIORITY[b.validationStatus] - VALIDATION_PRIORITY[a.validationStatus];
  if (validationDiff !== 0) return validationDiff;

  const spanDiff = b.end - b.start - (a.end - a.start);
  if (spanDiff !== 0) return spanDiff;

  const categoryDiff = CATEGORY_PRIORITY[b.category] - CATEGORY_PRIORITY[a.category];
  if (categoryDiff !== 0) return categoryDiff;

  return a.start - b.start;
}

function spansOverlap(a: PiiEntity, b: PiiEntity): boolean {
  return a.start < b.end && b.start < a.end;
}

const OVERLAP_BUCKET_SHIFT = 8; // 256-character buckets for O(1) average overlap lookup

/**
 * Deduplicates identical matches and deterministically resolves overlapping spans in O(K log K),
 * documenting every discarded overlap without silently dropping ambiguous candidates.
 */
export function resolveOverlaps(candidates: readonly PiiEntity[]): {
  entities: PiiEntity[];
  discardedOverlaps: DiscardedOverlap[];
} {
  const uniqueMap = new Map<string, PiiEntity>();
  for (const candidate of candidates) {
    const key = `${candidate.category}:${candidate.start}:${candidate.end}`;
    if (!uniqueMap.has(key)) {
      uniqueMap.set(key, candidate);
    }
  }

  const ranked = Array.from(uniqueMap.values()).sort(compareEntityPriority);
  const accepted: PiiEntity[] = [];
  const discardedOverlaps: DiscardedOverlap[] = [];
  const buckets = new Map<number, PiiEntity[]>();

  for (const candidate of ranked) {
    const startBucket = candidate.start >> OVERLAP_BUCKET_SHIFT;
    const endBucket = Math.max(startBucket, (candidate.end - 1) >> OVERLAP_BUCKET_SHIFT);

    let conflict: PiiEntity | undefined;
    for (let b = startBucket; b <= endBucket; b++) {
      const bucketItems = buckets.get(b);
      if (!bucketItems) continue;
      for (const existing of bucketItems) {
        if (spansOverlap(existing, candidate)) {
          conflict = existing;
          break;
        }
      }
      if (conflict) break;
    }

    if (!conflict) {
      accepted.push(candidate);
      for (let b = startBucket; b <= endBucket; b++) {
        let bucketItems = buckets.get(b);
        if (!bucketItems) {
          bucketItems = [];
          buckets.set(b, bucketItems);
        }
        bucketItems.push(candidate);
      }
      continue;
    }

    discardedOverlaps.push({
      category: candidate.category,
      start: candidate.start,
      end: candidate.end,
      validationStatus: candidate.validationStatus,
      supersededByCategory: conflict.category,
      supersededByStart: conflict.start,
      supersededByEnd: conflict.end,
      reason: `Overlaps with higher-priority ${conflict.category} (${conflict.validationStatus}) at [${conflict.start}, ${conflict.end}).`,
    });
  }

  accepted.sort((a, b) => a.start - b.start || a.end - b.end);
  discardedOverlaps.sort((a, b) => a.start - b.start || a.end - b.end);

  return { entities: accepted, discardedOverlaps };
}

function buildStats(
  entities: readonly PiiEntity[],
  discardedOverlaps: readonly DiscardedOverlap[],
  rejectedByCategory: Record<PiiCategory, number>,
  inputLength: number,
  truncated: boolean,
  durationMs: number,
): DetectionStats {
  const byCategory = emptyCategoryCounts();
  const byValidationStatus: Record<ValidationStatus, number> = {
    CHECKSUM_VALID: 0,
    SYNTAX_VALID: 0,
    FORMAT_VALID: 0,
  };

  for (const entity of entities) {
    byCategory[entity.category] += 1;
    byValidationStatus[entity.validationStatus] += 1;
  }

  const rejectedCandidateCount = Object.values(rejectedByCategory).reduce(
    (sum, val) => sum + val,
    0,
  );

  return {
    totalMatches: entities.length,
    byCategory,
    byValidationStatus,
    discardedOverlapCount: discardedOverlaps.length,
    rejectedCandidateCount,
    rejectedByCategory,
    inputLength,
    truncated,
    durationMs,
  };
}

/**
 * Runs the complete local PII detection pipeline on raw input text without mutating it.
 */
export function detectPii(text: string, options: DetectionOptions = {}): DetectionResult {
  const startTime = typeof performance !== 'undefined' ? performance.now() : Date.now();

  if (text.length === 0) {
    return {
      entities: [],
      discardedOverlaps: [],
      stats: buildStats([], [], emptyCategoryCounts(), 0, false, 0),
    };
  }

  const maxLength = resolveMaxInputLength(options.maxInputLength);
  const truncated = text.length > maxLength;
  const boundedText = truncated ? text.slice(0, maxLength) : text;

  const activeCategories = new Set<PiiCategory>(options.categories ?? PII_CATEGORIES);
  const includeFormatOnlyAadhaar = options.includeFormatOnlyAadhaar ?? true;

  const candidates: PiiEntity[] = [];
  const rejectedByCategory = emptyCategoryCounts();

  if (activeCategories.has('EMAIL')) {
    const out = scanEmails(boundedText);
    candidates.push(...out.entities);
    rejectedByCategory.EMAIL = out.rejectedCount;
  }
  if (activeCategories.has('IP_ADDRESS')) {
    const out = scanIpAddresses(boundedText);
    candidates.push(...out.entities);
    rejectedByCategory.IP_ADDRESS = out.rejectedCount;
  }
  if (activeCategories.has('CREDIT_CARD')) {
    const out = scanCreditCards(boundedText);
    candidates.push(...out.entities);
    rejectedByCategory.CREDIT_CARD = out.rejectedCount;
  }
  if (activeCategories.has('PAN')) {
    const out = scanIndianPan(boundedText);
    candidates.push(...out.entities);
    rejectedByCategory.PAN = out.rejectedCount;
  }
  if (activeCategories.has('AADHAAR')) {
    const out = scanAadhaar(boundedText, includeFormatOnlyAadhaar);
    candidates.push(...out.entities);
    rejectedByCategory.AADHAAR = out.rejectedCount;
  }
  if (activeCategories.has('PHONE_IN')) {
    const out = scanIndianPhones(boundedText);
    candidates.push(...out.entities);
    rejectedByCategory.PHONE_IN = out.rejectedCount;
  }

  const { entities, discardedOverlaps } = resolveOverlaps(candidates);
  const endTime = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const durationMs = Math.max(0, Number((endTime - startTime).toFixed(2)));

  return {
    entities,
    discardedOverlaps,
    stats: buildStats(
      entities,
      discardedOverlaps,
      rejectedByCategory,
      boundedText.length,
      truncated,
      durationMs,
    ),
  };
}
