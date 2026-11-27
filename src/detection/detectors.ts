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
import { createEmptyCategoryCounts, resolveMaxInputLength } from '../utils/limits.js';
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

const EMAIL_SCAN_REGEX =
  /(?<![A-Za-z0-9!#$%&'*+/=?^_`{|}~.-])[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+@[A-Za-z0-9.-]+/g;
const EMAIL_TRAILING_NEXT_REGEX = /[\s,;:)>"'\]]/;
const PHONE_SCAN_REGEX =
  /(?<![A-Za-z\d.])(?:(?:\(\+?91\)|\+?91|0)[\s-]?)?(?:\([6-9]\d{4}\)[\s-]?\d{5}|\([6-9]\d{2}\)[\s-]?\d{3}[\s-]?\d{4}|[6-9]\d{4}[\s-]\d{5}|[6-9]\d{2}[\s-]\d{3}[\s-]\d{4}|[6-9]\d{9})(?![A-Za-z\d]|\.\d)/g;
const PHONE_INTL_PREFIX_REGEX = /(?:\(\+\d{1,3}\)|\+\d{1,3})[\s-]?$/;
const PHONE_LEADING_HYPHEN_REGEX = /\d-$/;
const PHONE_TRAILING_HYPHEN_REGEX = /^-\d/;
const IPV6_SCAN_REGEX =
  /(?<![A-Za-z0-9:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:\.\d{1,3}){0,3}(?![A-Za-z0-9:])/g;
const IPV4_SCAN_REGEX = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)/g;
const ASCII_LETTER_REGEX = /[A-Za-z]/;
const PAN_SCAN_REGEX = /(?<![A-Za-z0-9])[A-Z]{5}[0-9]{4}[A-Z](?![A-Za-z0-9])/g;
const AADHAAR_SCAN_REGEX = /(?<!\d)(?<!\d[ -])(?:\d{12}|\d{4}[ -]\d{4}[ -]\d{4})(?!\d)(?![ -]\d)/g;
const CREDIT_CARD_SCAN_REGEX = /(?<!\d)(?<!\d[ -])(?:\d[ -]?){12,18}\d(?![ -]?\d)/g;

function scanEmails(text: string, targetEntities: PiiEntity[] = []): CategoryScanOutput {
  if (text.length < 5 || !text.includes('@')) {
    return { entities: targetEntities, rejectedCount: 0 };
  }

  let rejectedCount = 0;
  EMAIL_SCAN_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = EMAIL_SCAN_REGEX.exec(text)) !== null) {
    let raw = match[0];
    const start = match.index;
    let end = start + raw.length;

    const nextChar = text[end];
    if (
      raw.endsWith('.') &&
      !raw.endsWith('..') &&
      (nextChar === undefined || EMAIL_TRAILING_NEXT_REGEX.test(nextChar))
    ) {
      raw = raw.slice(0, -1);
      end -= 1;
    }

    const validation = validateEmail(raw);
    if (!validation.isValid) {
      rejectedCount += 1;
      continue;
    }

    targetEntities.push({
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

  return { entities: targetEntities, rejectedCount };
}

/**
 * Detects valid email addresses while preserving exact source offsets and casing.
 */
export function detectEmails(text: string): PiiEntity[] {
  return scanEmails(text).entities;
}

function scanIndianPhones(text: string, targetEntities: PiiEntity[] = []): CategoryScanOutput {
  if (text.length < 10) {
    return { entities: targetEntities, rejectedCount: 0 };
  }

  let rejectedCount = 0;
  PHONE_SCAN_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = PHONE_SCAN_REGEX.exec(text)) !== null) {
    const raw = match[0];
    const start = match.index;
    const end = start + raw.length;

    const before = text.slice(Math.max(0, start - 7), start);
    if (
      PHONE_INTL_PREFIX_REGEX.test(before) &&
      !raw.startsWith('+') &&
      !raw.startsWith('(+')
    ) {
      rejectedCount += 1;
      continue;
    }
    if (PHONE_LEADING_HYPHEN_REGEX.test(before) || PHONE_TRAILING_HYPHEN_REGEX.test(text.slice(end, end + 2))) {
      rejectedCount += 1;
      continue;
    }

    const validation = validateIndianPhone(raw);
    if (!validation.isValid) {
      rejectedCount += 1;
      continue;
    }

    targetEntities.push({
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

  return { entities: targetEntities, rejectedCount };
}

/**
 * Detects Indian mobile numbers (+91, 91, 0, or 10-digit formats) with normalization.
 */
export function detectIndianPhones(text: string): PiiEntity[] {
  return scanIndianPhones(text).entities;
}

function scanIpAddresses(text: string, targetEntities: PiiEntity[] = []): CategoryScanOutput {
  const hasColon = text.length >= 2 && text.includes(':');
  const hasDot = text.length >= 7 && text.includes('.');
  if (!hasColon && !hasDot) {
    return { entities: targetEntities, rejectedCount: 0 };
  }

  let rejectedCount = 0;
  const rejectedIpv6Spans: Array<{ start: number; end: number }> = [];

  if (hasColon) {
    IPV6_SCAN_REGEX.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = IPV6_SCAN_REGEX.exec(text)) !== null) {
      const raw = match[0];
      const start = match.index;
      const end = start + raw.length;

      const validation = validateIPv6(raw);
      if (!validation.isValid) {
        rejectedCount += 1;
        rejectedIpv6Spans.push({ start, end });
        continue;
      }

      targetEntities.push({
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
  }

  if (hasDot) {
    IPV4_SCAN_REGEX.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = IPV4_SCAN_REGEX.exec(text)) !== null) {
      const raw = match[0];
      const start = match.index;
      const end = start + raw.length;

      const prevChar = start > 0 ? text[start - 1] : undefined;
      if (prevChar !== undefined && ASCII_LETTER_REGEX.test(prevChar)) {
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

      targetEntities.push({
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
  }

  return { entities: targetEntities, rejectedCount };
}

/**
 * Detects valid IPv4 and IPv6 addresses.
 */
export function detectIpAddresses(text: string): PiiEntity[] {
  return scanIpAddresses(text).entities;
}

function scanIndianPan(text: string, targetEntities: PiiEntity[] = []): CategoryScanOutput {
  if (text.length < 10) {
    return { entities: targetEntities, rejectedCount: 0 };
  }

  let rejectedCount = 0;
  PAN_SCAN_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = PAN_SCAN_REGEX.exec(text)) !== null) {
    const raw = match[0];
    const start = match.index;
    const end = start + raw.length;

    const validation = validateIndianPan(raw);
    if (!validation.isValid) {
      rejectedCount += 1;
      continue;
    }

    targetEntities.push({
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

  return { entities: targetEntities, rejectedCount };
}

/**
 * Detects Indian Permanent Account Numbers (PAN) matching [A-Z]{5}[0-9]{4}[A-Z].
 */
export function detectIndianPan(text: string): PiiEntity[] {
  return scanIndianPan(text).entities;
}

function scanAadhaar(
  text: string,
  includeFormatOnly = true,
  targetEntities: PiiEntity[] = [],
): CategoryScanOutput {
  if (text.length < 12) {
    return { entities: targetEntities, rejectedCount: 0 };
  }

  let rejectedCount = 0;
  AADHAAR_SCAN_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = AADHAAR_SCAN_REGEX.exec(text)) !== null) {
    const raw = match[0];
    const start = match.index;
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

    targetEntities.push({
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

  return { entities: targetEntities, rejectedCount };
}

/**
 * Detects 12-digit Aadhaar candidates (plain, space-separated, or hyphen-separated).
 * Distinguishes Verhoeff checksum-valid candidates from format-valid candidates.
 */
export function detectAadhaar(text: string, includeFormatOnly = true): PiiEntity[] {
  return scanAadhaar(text, includeFormatOnly).entities;
}

function scanCreditCards(text: string, targetEntities: PiiEntity[] = []): CategoryScanOutput {
  if (text.length < 13) {
    return { entities: targetEntities, rejectedCount: 0 };
  }

  let rejectedCount = 0;
  CREDIT_CARD_SCAN_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = CREDIT_CARD_SCAN_REGEX.exec(text)) !== null) {
    const raw = match[0];
    const start = match.index;
    const end = start + raw.length;

    const validation = validateCreditCard(raw);
    if (!validation.isValid) {
      rejectedCount += 1;
      continue;
    }

    targetEntities.push({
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

  return { entities: targetEntities, rejectedCount };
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

function resolveOverlapCluster(
  cluster: readonly PiiEntity[],
  accepted: PiiEntity[],
  discardedOverlaps: DiscardedOverlap[],
): void {
  const uniqueMap = new Map<string, PiiEntity>();
  for (let i = 0; i < cluster.length; i++) {
    const candidate = cluster[i]!;
    const key = `${candidate.category}:${candidate.start}:${candidate.end}`;
    if (!uniqueMap.has(key)) {
      uniqueMap.set(key, candidate);
    }
  }

  if (uniqueMap.size === 1) {
    const only = uniqueMap.values().next().value;
    if (only) {
      accepted.push(only);
    }
    return;
  }

  const ranked = Array.from(uniqueMap.values()).sort(compareEntityPriority);
  const clusterAccepted: PiiEntity[] = [];
  const useBuckets = ranked.length > 64;
  const buckets = useBuckets ? new Map<number, PiiEntity[]>() : null;

  for (let i = 0; i < ranked.length; i++) {
    const candidate = ranked[i]!;
    let conflict: PiiEntity | undefined;

    if (buckets) {
      const startBucket = candidate.start >> OVERLAP_BUCKET_SHIFT;
      const endBucket = Math.max(startBucket, (candidate.end - 1) >> OVERLAP_BUCKET_SHIFT);
      for (let b = startBucket; b <= endBucket; b++) {
        const bucketItems = buckets.get(b);
        if (!bucketItems) continue;
        for (let j = 0; j < bucketItems.length; j++) {
          const existing = bucketItems[j]!;
          if (spansOverlap(existing, candidate)) {
            conflict = existing;
            break;
          }
        }
        if (conflict) break;
      }

      if (!conflict) {
        clusterAccepted.push(candidate);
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
    } else {
      for (let j = 0; j < clusterAccepted.length; j++) {
        const existing = clusterAccepted[j]!;
        if (spansOverlap(existing, candidate)) {
          conflict = existing;
          break;
        }
      }

      if (!conflict) {
        clusterAccepted.push(candidate);
        continue;
      }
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

  if (clusterAccepted.length > 1) {
    clusterAccepted.sort((a, b) => a.start - b.start || a.end - b.end);
  }
  for (let i = 0; i < clusterAccepted.length; i++) {
    accepted.push(clusterAccepted[i]!);
  }
}

/**
 * Deduplicates identical matches and deterministically resolves overlapping spans in O(K log K),
 * documenting every discarded overlap without silently dropping ambiguous candidates.
 */
export function resolveOverlaps(candidates: readonly PiiEntity[]): {
  entities: PiiEntity[];
  discardedOverlaps: DiscardedOverlap[];
} {
  if (candidates.length === 0) {
    return { entities: [], discardedOverlaps: [] };
  }
  if (candidates.length === 1) {
    return { entities: [candidates[0]!], discardedOverlaps: [] };
  }

  const byStart = candidates.slice().sort((a, b) => a.start - b.start || a.end - b.end);
  const accepted: PiiEntity[] = [];
  const discardedOverlaps: DiscardedOverlap[] = [];

  let i = 0;
  const len = byStart.length;
  while (i < len) {
    const first = byStart[i]!;
    let maxEnd = first.end;
    let prev = first;
    let clusterEnd = i + 1;

    while (clusterEnd < len) {
      const next = byStart[clusterEnd]!;
      if (next.start < maxEnd || (next.start === prev.start && next.end === prev.end)) {
        if (next.end > maxEnd) {
          maxEnd = next.end;
        }
        prev = next;
        clusterEnd++;
      } else {
        break;
      }
    }

    if (clusterEnd - i === 1) {
      accepted.push(first);
    } else {
      resolveOverlapCluster(byStart.slice(i, clusterEnd), accepted, discardedOverlaps);
    }

    i = clusterEnd;
  }

  if (discardedOverlaps.length > 1) {
    discardedOverlaps.sort((a, b) => a.start - b.start || a.end - b.end);
  }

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
  const byCategory = createEmptyCategoryCounts();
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
      stats: buildStats([], [], createEmptyCategoryCounts(), 0, false, 0),
    };
  }

  const maxLength = resolveMaxInputLength(options.maxInputLength);
  const truncated = text.length > maxLength;
  const boundedText = truncated ? text.slice(0, maxLength) : text;

  const activeCategories = new Set<PiiCategory>(options.categories ?? PII_CATEGORIES);
  const includeFormatOnlyAadhaar = options.includeFormatOnlyAadhaar ?? true;

  const candidates: PiiEntity[] = [];
  const rejectedByCategory = createEmptyCategoryCounts();

  if (activeCategories.has('EMAIL')) {
    rejectedByCategory.EMAIL = scanEmails(boundedText, candidates).rejectedCount;
  }
  if (activeCategories.has('IP_ADDRESS')) {
    rejectedByCategory.IP_ADDRESS = scanIpAddresses(boundedText, candidates).rejectedCount;
  }
  if (activeCategories.has('CREDIT_CARD')) {
    rejectedByCategory.CREDIT_CARD = scanCreditCards(boundedText, candidates).rejectedCount;
  }
  if (activeCategories.has('PAN')) {
    rejectedByCategory.PAN = scanIndianPan(boundedText, candidates).rejectedCount;
  }
  if (activeCategories.has('AADHAAR')) {
    rejectedByCategory.AADHAAR = scanAadhaar(
      boundedText,
      includeFormatOnlyAadhaar,
      candidates,
    ).rejectedCount;
  }
  if (activeCategories.has('PHONE_IN')) {
    rejectedByCategory.PHONE_IN = scanIndianPhones(boundedText, candidates).rejectedCount;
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
