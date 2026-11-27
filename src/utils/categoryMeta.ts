import type { PiiCategory, RedactionMode, ValidationStatus } from '../types/pii.js';

export interface CategoryDisplayInfo {
  label: string;
  shortTag: string;
  description: string;
  badgeClass: string;
  highlightClass: string;
  selectedHighlightClass: string;
  accentTextClass: string;
}

export const CATEGORY_META: Record<PiiCategory, CategoryDisplayInfo> = {
  EMAIL: {
    label: 'Email Addresses',
    shortTag: 'EMAIL',
    description: 'RFC-5322 syntactic addresses with valid domains',
    badgeClass: 'bg-cyan-950/70 text-cyan-300 border-cyan-700/60',
    highlightClass: 'bg-cyan-950/70 text-cyan-200 border-b-2 border-cyan-400',
    selectedHighlightClass: 'bg-cyan-500/30 text-white ring-2 ring-cyan-300',
    accentTextClass: 'text-cyan-400',
  },
  PHONE_IN: {
    label: 'Indian Phone Numbers',
    shortTag: 'PHONE',
    description: '+91, 91, 0-prefixed & 10-digit [6–9] mobile numbers',
    badgeClass: 'bg-teal-950/70 text-teal-300 border-teal-700/60',
    highlightClass: 'bg-teal-950/70 text-teal-200 border-b-2 border-teal-400',
    selectedHighlightClass: 'bg-teal-500/30 text-white ring-2 ring-teal-300',
    accentTextClass: 'text-teal-400',
  },
  IP_ADDRESS: {
    label: 'IP Addresses (v4 / v6)',
    shortTag: 'IP',
    description: 'Strict IPv4 (0–255) & IPv6 compressed/mapped addresses',
    badgeClass: 'bg-sky-950/70 text-sky-300 border-sky-700/60',
    highlightClass: 'bg-sky-950/70 text-sky-200 border-b-2 border-sky-400',
    selectedHighlightClass: 'bg-sky-500/30 text-white ring-2 ring-sky-300',
    accentTextClass: 'text-sky-400',
  },
  PAN: {
    label: 'Indian PAN',
    shortTag: 'PAN',
    description: 'Permanent Account Number [A-Z]{3}[ABCFGHJLPT][A-Z][0-9]{4}[A-Z]',
    badgeClass: 'bg-blue-950/70 text-blue-300 border-blue-700/60',
    highlightClass: 'bg-blue-950/70 text-blue-200 border-b-2 border-blue-400',
    selectedHighlightClass: 'bg-blue-500/30 text-white ring-2 ring-blue-300',
    accentTextClass: 'text-blue-400',
  },
  AADHAAR: {
    label: 'Aadhaar Candidates',
    shortTag: 'AADHAAR',
    description: '12-digit candidates with Verhoeff checksum distinction',
    badgeClass: 'bg-amber-950/70 text-amber-300 border-amber-700/60',
    highlightClass: 'bg-amber-950/70 text-amber-200 border-b-2 border-amber-400',
    selectedHighlightClass: 'bg-amber-500/30 text-white ring-2 ring-amber-300',
    accentTextClass: 'text-amber-400',
  },
  CREDIT_CARD: {
    label: 'Credit Cards',
    shortTag: 'CARD',
    description: '13–19 digit payment cards verified by Luhn mod-10',
    badgeClass: 'bg-indigo-950/70 text-indigo-300 border-indigo-700/60',
    highlightClass: 'bg-indigo-950/70 text-indigo-200 border-b-2 border-indigo-400',
    selectedHighlightClass: 'bg-indigo-500/30 text-white ring-2 ring-indigo-300',
    accentTextClass: 'text-indigo-400',
  },
};

export const VALIDATION_STATUS_LABELS: Record<
  ValidationStatus,
  { label: string; badgeClass: string }
> = {
  CHECKSUM_VALID: {
    label: 'Checksum Valid',
    badgeClass: 'bg-emerald-950/80 text-emerald-300 border-emerald-700/60',
  },
  SYNTAX_VALID: {
    label: 'Syntax Valid',
    badgeClass: 'bg-cyan-950/80 text-cyan-300 border-cyan-700/60',
  },
  FORMAT_VALID: {
    label: 'Format Candidate',
    badgeClass: 'bg-amber-950/80 text-amber-300 border-amber-700/60',
  },
};

export const REDACTION_MODE_OPTIONS: ReadonlyArray<{
  mode: RedactionMode;
  label: string;
  example: string;
  description: string;
}> = [
  {
    mode: 'FULL_MASK',
    label: 'Full Mask',
    example: '[REDACTED]',
    description: 'Replaces every validated entity uniformly with [REDACTED].',
  },
  {
    mode: 'PARTIAL_MASK',
    label: 'Partial Mask',
    example: 'ra***@gmail.com • XXXX-XXXX-XXXX-1234',
    description: 'Retains minimal identifying context while masking sensitive characters.',
  },
  {
    mode: 'PSEUDONYMIZE',
    label: 'Consistent Pseudonymization',
    example: 'EMAIL_01 • PHONE_01 • PAN_01',
    description: 'Deterministic session-only placeholders per normalized value and category.',
  },
];
