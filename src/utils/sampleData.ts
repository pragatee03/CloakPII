import { computeVerhoeffCheckDigit } from '../validators/aadhaarValidator.js';

const syntheticAadhaarPayload = '23412341234';
const syntheticAadhaarValid = `${syntheticAadhaarPayload.slice(0, 4)} ${syntheticAadhaarPayload.slice(4, 8)} ${syntheticAadhaarPayload.slice(8)}${computeVerhoeffCheckDigit(syntheticAadhaarPayload)}`;

/**
 * Fictional, synthetic sample dataset created solely for demonstrating PrivacyGuard's
 * local detection, checksum validation, noise rejection, and repeated-entity pseudonymization.
 */
export const SYNTHETIC_SAMPLE_TEXT = `# FICTIONAL SYNTHETIC SAMPLE DOCUMENT (FOR DEMONSTRATION ONLY)
# Ticket: INC-2026-8841 | Environment: Staging-IN-West | Status: Review

Customer Contact Summary (All records below are synthetic/fictional):
Primary Email: Ananya.Verma@fictional-corp.in
Secondary Contact: ananya.verma@fictional-corp.in (repeated entity test)
Support Escalation: security.desk@example.org

Phone Directory:
Primary Mobile: +91 98765-43210
Callback Number: 9876543210 (same normalized number as above)
Alternate Desk: (+91) 91234 56789

Network Telemetry:
Ingress IPv4: 10.42.108.19
Gateway IPv6: 2001:0db8:85a3::8a2e:0370:7334
Invalid IP (should be rejected): 999.42.10.1 and timestamp 14:32:08

Tax & Identity Records (Synthetic):
Primary PAN: ABCPV1234K
Confirm PAN: ABCPV1234K
Synthetic Aadhaar (Verhoeff-valid): ${syntheticAadhaarValid}
Synthetic Aadhaar (format-only candidate): 2345-6789-0124

Billing & Noise Checks:
Synthetic Luhn-valid Card: 4532-0151-1281-1234
Invalid Card Candidate (fails Luhn, must be rejected): 4532-0151-1283-0367
Ordinary Text & Order Reference (must not be redacted): Batch #4092 processed 48 items cleanly.`;

export const SYNTHETIC_SAMPLE_FILENAME = 'synthetic_sample_log.txt';
