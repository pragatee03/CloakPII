import { detectPii } from '../detection/detectors.js';
import { Pseudonymizer } from '../pseudonymization/pseudonymizer.js';
import type {
  DetectionOptions,
  PiiEntity,
  RedactionMode,
  RedactionResult,
  RedactionSegment,
} from '../types/pii.js';
import { extractDigits } from '../utils/limits.js';

export const FULL_MASK_TOKEN = '[REDACTED]';

/**
 * Masks an email address while preserving minimal domain context (e.g., "ra***@gmail.com").
 */
export function partialMaskEmail(email: string): string {
  const atIndex = email.indexOf('@');
  if (atIndex <= 0) return FULL_MASK_TOKEN;

  const local = email.slice(0, atIndex);
  const domain = email.slice(atIndex + 1);

  if (local.length <= 1) {
    return `***@${domain}`;
  }
  if (local.length === 2) {
    return `${local[0]}***@${domain}`;
  }
  return `${local.slice(0, 2)}***@${domain}`;
}

/**
 * Masks an Indian phone number, retaining only the last 4 subscriber digits ("******3210").
 */
export function partialMaskPhone(phone: string): string {
  const digits = extractDigits(phone);
  if (digits.length < 4) return FULL_MASK_TOKEN;
  return `******${digits.slice(-4)}`;
}

/**
 * Masks an Indian PAN number, retaining only minimal outer context ("AB*****34F" / "AB**23F" style without exposing middle characters).
 */
export function partialMaskPan(pan: string): string {
  if (pan.length !== 10) return FULL_MASK_TOKEN;
  return `${pan.slice(0, 2)}*****${pan.slice(-3)}`;
}

/**
 * Masks a 12-digit Aadhaar candidate, retaining only the last 4 digits ("XXXX XXXX 9012").
 */
export function partialMaskAadhaar(aadhaar: string): string {
  const digits = extractDigits(aadhaar);
  if (digits.length !== 12) return FULL_MASK_TOKEN;
  return `XXXX XXXX ${digits.slice(-4)}`;
}

/**
 * Masks a credit card number, retaining only the last 4 digits ("XXXX-XXXX-XXXX-1234").
 */
export function partialMaskCreditCard(card: string): string {
  const digits = extractDigits(card);
  if (digits.length < 4) return FULL_MASK_TOKEN;
  return `XXXX-XXXX-XXXX-${digits.slice(-4)}`;
}

/**
 * Masks an IPv4 or IPv6 address while preserving only high-level network prefix context.
 */
export function partialMaskIp(ip: string, ipVersion?: 'IPv4' | 'IPv6'): string {
  if (ipVersion === 'IPv6' || ip.includes(':')) {
    const parts = ip.split(':').filter((p) => p.length > 0);
    const prefix = parts.slice(0, 2).join(':');
    return prefix ? `${prefix}::****` : '::****';
  }

  const octets = ip.split('.');
  if (octets.length !== 4) return FULL_MASK_TOKEN;
  return `${octets[0]}.${octets[1]}.***.***`;
}

/**
 * Computes the replacement string for a single entity under the chosen redaction mode.
 */
export function maskEntity(
  entity: PiiEntity,
  mode: RedactionMode,
  pseudonymizer?: Pseudonymizer,
): string {
  if (mode === 'FULL_MASK') {
    return FULL_MASK_TOKEN;
  }

  if (mode === 'PSEUDONYMIZE') {
    if (!pseudonymizer) {
      throw new Error('Pseudonymizer instance is required for PSEUDONYMIZE mode.');
    }
    return pseudonymizer.getPlaceholder(entity.category, entity.normalizedValue);
  }

  switch (entity.category) {
    case 'EMAIL':
      return partialMaskEmail(entity.value);
    case 'PHONE_IN':
      return partialMaskPhone(entity.value);
    case 'PAN':
      return partialMaskPan(entity.value);
    case 'AADHAAR':
      return partialMaskAadhaar(entity.value);
    case 'CREDIT_CARD':
      return partialMaskCreditCard(entity.value);
    case 'IP_ADDRESS':
      return partialMaskIp(entity.value, entity.metadata?.ipVersion);
  }
}

/**
 * Applies entity replacements in a single forward pass over non-overlapping, offset-sorted spans,
 * preserving exact line breaks, Unicode characters, and all unrecognized text.
 */
export function applyRedactions(
  source: string,
  entities: readonly PiiEntity[],
  mode: RedactionMode,
  pseudonymizer?: Pseudonymizer,
): { sanitizedText: string; segments: RedactionSegment[] } {
  if (entities.length === 0 || source.length === 0) {
    return {
      sanitizedText: source,
      segments: source.length > 0 ? [{ type: 'text', text: source }] : [],
    };
  }

  // Sort defensively by start index without mutating caller's array
  const sorted = [...entities].sort((a, b) => a.start - b.start || a.end - b.end);

  const outputParts: string[] = [];
  const segments: RedactionSegment[] = [];
  let cursor = 0;

  for (const entity of sorted) {
    if (entity.start < 0 || entity.end > source.length || entity.start >= entity.end) {
      throw new Error(
        `Invalid entity offsets [${entity.start}, ${entity.end}) for input length ${source.length}.`,
      );
    }
    if (entity.start < cursor) {
      throw new Error(
        `Overlapping entity detected at [${entity.start}, ${entity.end}) after cursor ${cursor}.`,
      );
    }

    if (entity.start > cursor) {
      const unchanged = source.slice(cursor, entity.start);
      outputParts.push(unchanged);
      segments.push({ type: 'text', text: unchanged });
    }

    const replacement = maskEntity(entity, mode, pseudonymizer);
    outputParts.push(replacement);
    segments.push({ type: 'redacted', text: replacement, entity });
    cursor = entity.end;
  }

  if (cursor < source.length) {
    const trailing = source.slice(cursor);
    outputParts.push(trailing);
    segments.push({ type: 'text', text: trailing });
  }

  return {
    sanitizedText: outputParts.join(''),
    segments,
  };
}

/**
 * Convenience end-to-end pipeline: detects PII and applies the requested redaction mode.
 * Creates a fresh Pseudonymizer per document unless an active session instance is supplied.
 */
export function sanitizeText(
  source: string,
  mode: RedactionMode,
  options: DetectionOptions & { pseudonymizer?: Pseudonymizer } = {},
): RedactionResult {
  const { pseudonymizer: existingPseudonymizer, ...detectionOptions } = options;
  const detection = detectPii(source, detectionOptions);

  const boundedSource = detection.stats.truncated
    ? source.slice(0, detection.stats.inputLength)
    : source;

  const activePseudonymizer =
    mode === 'PSEUDONYMIZE' ? (existingPseudonymizer ?? new Pseudonymizer()) : undefined;

  const { sanitizedText } = applyRedactions(
    boundedSource,
    detection.entities,
    mode,
    activePseudonymizer,
  );

  return {
    sanitizedText,
    mode,
    entities: detection.entities,
    discardedOverlaps: detection.discardedOverlaps,
    stats: detection.stats,
    uniquePseudonymCounts: activePseudonymizer?.getSummaryCounts(),
  };
}
