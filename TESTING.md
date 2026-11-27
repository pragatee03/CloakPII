# PrivacyGuard — Comprehensive Testing & Quality Assurance Documentation

This document describes the test strategy, test categories, automated regression suites, and reproduction steps for PrivacyGuard.

---

## 1. Test Architecture Overview

PrivacyGuard employs a multi-tiered testing strategy:

```
┌────────────────────────────────────────────────────────┐
│            Playwright Real-Browser E2E Audit           │
│ (Zero Network Egress, Storage Verification, WCAG 2.2 AA)│
├────────────────────────────────────────────────────────┤
│        React Testing Library Component Tests           │
│  (Acceptance Tests 1–10, UI Lifecycles, Accessibility) │
├────────────────────────────────────────────────────────┤
│             Security Regression Test Suite             │
│   (ReDoS, Formula Injection, Storage/Log Leaks, XSS)   │
├────────────────────────────────────────────────────────┤
│           Pure TypeScript Unit Test Suites             │
│ (Luhn, Verhoeff, IPv4/v6, Scanners, Overlap Resolver)  │
└────────────────────────────────────────────────────────┘
```

---

## 2. Test Execution Commands

```bash
# 1. TypeScript Strict Type Check
npm run typecheck

# 2. Static Analysis & Linting
npm run lint

# 3. Unit, Security, Accessibility & Integration Tests with Coverage
npm run test:coverage

# 4. Playwright End-to-End Suite in Headless Google Chrome
npm run test:e2e

# 5. Full Production Build Validation
npm run build
```

---

## 3. Test Suites & Coverage Breakdown

### A. Validators (`src/tests/unit/validators.test.ts`)
- **Luhn Checksum:** Validates Visa (16 digits), Amex (15 digits), Mastercard; verifies failure on mutated check digits, all-zero sequences, and length violations (<13 or >19 digits).
- **Verhoeff Checksum (Aadhaar):** Verifies 12-digit valid payloads, catches single-digit mutations, and detects adjacent transposition errors.
- **Aadhaar Rules:** Enforces rejection of leading `0` and `1`, and repeated block patterns (`2222 2222 2222`, `2345 2345 2345`).
- **IPv4 / IPv6:** Tests octet ranges `0–255`, leading zeroes, full IPv6, `::` compression, IPv4-mapped addresses (`::ffff:192.0.2.128`), and malformed colon syntax.
- **Email, Indian Phone & PAN:** Validates domain labels, Indian phone prefixes (`+91`, `91`, `0`, 10-digit), and PAN structure (`[A-Z]{5}[0-9]{4}[A-Z]`).

### B. Detection Engine (`src/tests/unit/detection.test.ts`)
- **6-Category Accuracy:** Detects all categories simultaneously on realistic input while keeping exact character offsets.
- **Checksum vs. Format Distinction:** Differentiates `CHECKSUM_VALID` Aadhaar from format-only candidates.
- **Noise Rejection:** Verifies non-detection on random numeric strings, invalid cards, timestamps, and order numbers.
- **Overlap Resolution:** Resolves IPv6 vs. embedded IPv4, and email vs. phone/PAN collisions using spatial indexing.
- **False Positive Elimination:** Rejects alphanumeric IDs (`ORD9876543210`), decimal numbers (`9876543210.50`), and foreign phone numbers (`+1 9876543210`).

### C. Redaction & Pseudonymization (`src/tests/unit/redaction.test.ts`)
- **Full Mask:** Replaces all validated entities with `[REDACTED]`.
- **Partial Mask:** Verifies entity-specific formats (`ra***@gmail.com`, `******3210`, `AB*****34F`, `XXXX XXXX 9012`, `XXXX-XXXX-XXXX-1234`, `192.168.***.***`, `2001:0db8::****`).
- **Consistent Pseudonymization:** Ensures repeated normalized entities receive identical tokens (`EMAIL_01`, `PHONE_01`) and separate category namespaces.
- **Unicode & Multiline:** Verifies Devanagari text, emoji surrogate pairs, and CRLF line breaks remain intact.

### D. File & CSV Processing (`src/tests/unit/csvAndFiles.test.ts`)
- **RFC-4180 Compliance:** Handles commas in quotes, escaped double quotes (`""`), multiline quoted cells, and empty fields.
- **Formula Injection Neutralization:** Escapes formula triggers (`=`, `+`, `-`, `@`) with a leading `'` while preserving ordinary numbers (`-42.5`).
- **File Validation:** Enforces 5 MB limit, UTF-8 validation, and binary magic byte rejection (PDF, PNG, ZIP, EXE).

### E. Security Regression Suite (`src/tests/security/securityRegression.test.tsx`)
- **Zero Storage Persistence:** Asserts zero calls to `Storage.prototype.setItem` and zero cookie creation.
- **Zero Network Transmission:** Confirms `fetch`, `XMLHttpRequest`, and `sendBeacon` are never called during data operations.
- **XSS Safety:** Verifies HTML/script injection strings are rendered as inert text nodes without script execution.
- **Log Hygiene:** Asserts processing logs and serialized `Pseudonymizer` instances never contain original sensitive values.
- **ReDoS Resistance:** Benchmarks 50,000–100,000 character adversarial patterns, ensuring all complete in <500 ms.

### F. Accessibility Audit (`src/tests/components/accessibility.test.tsx` & `e2e/privacyguard.spec.ts`)
- **Axe-Core Evaluation:** Automated testing against **WCAG 2.0, 2.1, 2.2 AA** rules with **0 violations**.
- **Keyboard & Screen Reader:** Focusable scroll containers, skip links, semantic landmarks, and `aria-live` announcements.

### G. Acceptance Tests 1–10 (`src/tests/components/acceptance.test.tsx`)
- Covers the full 10-step user journey: load sample, Full Mask, Partial Mask, Pseudonymization, entity highlight inspection, TXT upload, CSV upload, clipboard copy, aggregate audit report export, and destructive reset.

---

## 4. Benchmark & Performance Summary

| Test Scenario | Data Density | Execution Target | Measured Result |
| :--- | :--- | :--- | :--- |
| **High-Density PII Stress Test** | 528 KB text file (24,000 PII entities) | Headless Google Chrome | **837 ms** end-to-end |
| **Adversarial ReDoS Payloads** | 100,000 repeated chars / nested colons | Vitest V8 Engine | **< 35 ms** per scanner |
| **Production Bundle Size** | Entire client-side application | Gzip Compression | **96.93 kB** JS / **8.54 kB** CSS |
