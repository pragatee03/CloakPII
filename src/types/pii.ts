/**
 * Core TypeScript interfaces and types for PrivacyGuard's PII detection and redaction engine.
 */

export const PII_CATEGORIES = [
  'EMAIL',
  'PHONE_IN',
  'IP_ADDRESS',
  'PAN',
  'AADHAAR',
  'CREDIT_CARD',
] as const;

export type PiiCategory = (typeof PII_CATEGORIES)[number];

export type RedactionMode = 'FULL_MASK' | 'PARTIAL_MASK' | 'PSEUDONYMIZE';

export type ValidationStatus = 'CHECKSUM_VALID' | 'SYNTAX_VALID' | 'FORMAT_VALID';

export type ConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW';

export type IpVersion = 'IPv4' | 'IPv6';

/**
 * Represents a single validated PII detection in the source text.
 * Offsets are UTF-16 code unit indices compatible with String.prototype.slice.
 */
export interface PiiEntity {
  id: string;
  category: PiiCategory;
  /** Exact matched substring from the original input. */
  value: string;
  /** Inclusive start index in the original input. */
  start: number;
  /** Exclusive end index in the original input. */
  end: number;
  /** Validation level achieved by the category-specific validator. */
  validationStatus: ValidationStatus;
  /** Canonical normalized form used for deduplication and consistent pseudonymization. */
  normalizedValue: string;
  /** Confidence tier based on structural and mathematical checks. */
  confidence: ConfidenceLevel;
  /** Human-readable explanation of why this match was accepted and any caveats. */
  explanation: string;
  /** Optional category-specific non-sensitive metadata (e.g., IPv4/IPv6, card network). */
  metadata?: {
    ipVersion?: IpVersion;
    cardNetwork?: string;
    panEntityCode?: string;
  };
}

/**
 * Documents an ambiguous or overlapping match that was discarded during overlap resolution.
 * Intentionally excludes raw PII values so diagnostics remain safe to inspect.
 */
export interface DiscardedOverlap {
  category: PiiCategory;
  start: number;
  end: number;
  validationStatus: ValidationStatus;
  supersededByCategory: PiiCategory;
  supersededByStart: number;
  supersededByEnd: number;
  reason: string;
}

export interface DetectionOptions {
  /** Subset of categories to scan; defaults to all six mandatory categories. */
  categories?: readonly PiiCategory[];
  /** Override maximum allowed input character length (defaults to DEFAULT_MAX_INPUT_CHARS). */
  maxInputLength?: number;
  /** Whether to include format-valid Aadhaar candidates that fail Verhoeff checksum (default: true). */
  includeFormatOnlyAadhaar?: boolean;
}

export interface DetectionStats {
  totalMatches: number;
  byCategory: Record<PiiCategory, number>;
  byValidationStatus: Record<ValidationStatus, number>;
  discardedOverlapCount: number;
  rejectedCandidateCount: number;
  rejectedByCategory: Record<PiiCategory, number>;
  inputLength: number;
  truncated: boolean;
  durationMs: number;
}

export interface DetectionResult {
  entities: PiiEntity[];
  discardedOverlaps: DiscardedOverlap[];
  stats: DetectionStats;
}

export interface RedactionSegment {
  type: 'text' | 'redacted';
  text: string;
  entity?: PiiEntity;
}

export interface RedactionResult {
  sanitizedText: string;
  mode: RedactionMode;
  entities: PiiEntity[];
  discardedOverlaps: DiscardedOverlap[];
  stats: DetectionStats;
  /** Non-sensitive unique entity counts per category (never exposes original-to-placeholder mappings). */
  uniquePseudonymCounts?: Record<PiiCategory, number>;
}
