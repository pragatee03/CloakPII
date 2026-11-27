# PrivacyGuard — Client-Side PII Detection & Data Sanitization Tool

> **Tagline:** Your data. Your browser. Your privacy.  
> **Architecture:** 100% Client-Side, Zero-Trust In-Browser Processing (No server uploads, zero external telemetry)  
> **Production Deployment:** Google Cloud Run + Docker (Nginx on Port 8080)  
> **Repository:** [https://github.com/pragatee03/CloakPII](https://github.com/pragatee03/CloakPII)

---

## 1. Project Overview & Motivation

Organizations and individuals frequently need to sanitize sensitive personal logs, customer support tickets, database exports, and emails before sharing them with third-party tools, LLM prompts, or open teams. Traditional PII redaction services transmit confidential raw documents across the wire to external cloud APIs, creating severe regulatory, data leakage, and compliance vulnerabilities.

**PrivacyGuard** eliminates this risk by processing documents **100% inside client-side browser memory**. Files uploaded or pasted never leave the user's browser:
- **Zero Cloud API Transmissions:** No Gemini API, external PII webhooks, or telemetry servers process user content.
- **Zero Storage Persistence:** Original sensitive values and pseudonym maps reside strictly in volatile memory and are purged on document clear or session reset.
- **Hardware-Accelerated Web Workers:** Offloads heavy regex and spatial indexing to background threads, maintaining 60 FPS UI responsiveness on multi-megabyte files.

---

## 2. Key Features

1. **Flexible Ingestion:**
   - Raw text editor with paste support.
   - Local drag-and-drop & file browser for `.txt` and `.csv` files up to **5.00 MB**.
   - One-click **Synthetic Fictional Sample Loader** demonstrating all detection and noise cases.
2. **Deterministic Detection & Validation Engine:**
   - Detects 6 mandatory categories with structural and mathematical validators.
   - High-performance spatial bucket index ($O(K \log K)$) for collision-free overlap resolution.
3. **Three Redaction Modes:**
   - **Full Mask:** Uniform `[REDACTED]` replacement.
   - **Partial Mask:** Entity-specific context retention (e.g. `ra***@gmail.com`, `******3210`, `XXXX-XXXX-XXXX-1234`).
   - **Consistent Pseudonymization:** Deterministic, session-scoped placeholders (`EMAIL_01`, `PHONE_01`, `PAN_01`) mapped per normalized entity without persisting maps.
4. **Interactive Dashboard & Synchronized Diff:**
   - Side-by-side original vs. sanitized view with bidirectional click-to-highlight tracking.
   - Non-color-only accessible badges (`[EMAIL]`, `[PAN]`, `[CARD]`).
   - Category summary cards & masked-only audit registry.
   - Transparent in-memory processing log (no sensitive data logged).
5. **Secure Safe Export Center:**
   - Ephemeral Blob downloads for sanitized `.txt` and RFC-4180 `.csv` files with immediate `URL.revokeObjectURL`.
   - Spreadsheet formula injection protection (CWE-1236 neutralization).
   - Non-sensitive aggregate JSON audit report.

---

## 3. Supported PII Categories & Validation Techniques

| Category | Detection Pattern | Validation & Filtering Strategy | Confidence & Caveats |
| :--- | :--- | :--- | :--- |
| **Email Addresses** | Practical RFC-5322 subset regex | Rejects consecutive dots, malformed domain labels, invalid TLDs, and leading/trailing periods. | `HIGH` (Syntax Valid) |
| **Indian Phone Numbers** | `+91`, `91`, `0`, or 10-digit formats with spaces/hyphens | Validates 10-digit subscriber starts with `6, 7, 8, 9`. Rejects foreign country codes, alphanumeric IDs, and decimal numbers. Normalized to `+91XXXXXXXXXX`. | `HIGH` (+91/0 prefixed) / `MEDIUM` |
| **IP Addresses** | Dotted-quad IPv4 & colon-hex IPv6 | Strict IPv4 octet bounds (`0–255`, no invalid leading zeros). Validates full, `::` compressed, and IPv4-mapped IPv6 syntax. | `HIGH` (Syntax Valid) |
| **Indian PAN** | `[A-Z]{5}[0-9]{4}[A-Z]` | Validates 10-character structure. Inspects 4th entity code (`P, C, H, A, B, G, J, L, F, T`). Boundary guards prevent alphanumeric substring matching. | `HIGH` (Format Valid) |
| **Aadhaar Candidates** | 12 continuous digits or `4-4-4` spaced/hyphenated | Rejects leading `0` or `1`, repeated patterns (`2222 2222 2222`). Applies **Verhoeff dihedral checksum**. | `CHECKSUM_VALID` vs `FORMAT_VALID`. *Note: Mathematical validation only; does not verify an issued identity.* |
| **Credit Cards** | 13–19 digits with optional spaces/hyphens | Validates length, rejects repeated numbers, detects card brand (Visa, Mastercard, Amex, RuPay), and enforces **ISO/IEC 7812 Luhn mod-10**. | `HIGH` (Checksum Valid). *Note: Does not verify active bank accounts.* |

---

## 4. System Architecture

```mermaid
flowchart TD
    User([User / Browser]) -->|Paste Text / Drag & Drop| InputWorkspace[Input Workspace\nFile Validator & Safety Bounds]
    InputWorkspace -->|Text >= 25k chars| Worker[Web Worker Thread\npiiWorker.ts]
    InputWorkspace -->|Text < 25k chars| SyncEngine[Main Thread Engine\ndetectors.ts]
    
    subgraph DetectionEngine [Detection & Mathematical Validation Engine]
        direction TB
        Scanners[6 Category Scanners\nEmail, Phone, IP, PAN, Aadhaar, Cards]
        Validators[Validators\nLuhn mod-10, Verhoeff, IPv4/v6, RFC-5322]
        SpatialIndex[Spatial Bucketed Overlap Resolver\nO(K log K) Conflict Resolution]
        Scanners --> Validators --> SpatialIndex
    end

    Worker --> DetectionEngine
    SyncEngine --> DetectionEngine

    DetectionEngine -->|Authoritative Analysis Result| Transformer[Transformation Layer\nredactor.ts & pseudonymizer.ts]
    
    Transformer -->|Full Mask| OutFull[Full Mask: [REDACTED]]
    Transformer -->|Partial Mask| OutPart[Partial Mask: Category Context]
    Transformer -->|Pseudonymize| OutPseudo[Session Map: EMAIL_01, PHONE_01]

    Transformer --> DiffView[Synchronized Side-by-Side Diff]
    Transformer --> AuditDash[Masked Audit Registry & Stats]
    Transformer --> Exporter[Safe Exporter\nSanitized TXT, RFC-4180 CSV, Audit JSON]
```

---

## 5. Technology Stack

- **Frontend Core:** React 19, TypeScript 5.8 (Strict Mode), Vite 7
- **Styling & UI:** Tailwind CSS v4, Lucide React (Local SVGs, zero CDN dependencies)
- **Testing Suite:** Vitest 3.2, `@testing-library/react`, `@testing-library/user-event`, `vitest-axe`
- **End-to-End & Performance:** Playwright Test (Headless Google Chrome), `@axe-core/playwright`
- **Containerization & Deployment:** Docker (Multi-stage build), Nginx 1.27 Alpine, Google Cloud Run (Port 8080)
- **CI/CD:** GitHub Actions (`.github/workflows/ci.yml`)

---

## 6. Installation & Local Development

### Prerequisites
- Node.js `v20+` (tested on Node `v24.19.0`)
- npm `v10+`

### Setup Steps
```bash
# Clone the repository
git clone https://github.com/pragatee03/CloakPII.git
cd CloakPII

# Install dependencies strictly from lockfile
npm ci

# Start Vite development server
npm run dev
```

Visit `http://localhost:5173` to access PrivacyGuard locally.

---

## 7. Testing & Verification

PrivacyGuard features a layered test suite with **100% passing tests** and **>88% code coverage**:

```bash
# Typecheck TypeScript
npm run typecheck

# Run ESLint
npm run lint

# Run all unit, security regression, accessibility, and integration tests with coverage
npm run test:coverage

# Run Playwright real-browser E2E and WCAG 2.2 AA audit (requires Chrome)
npm run test:e2e

# Build production bundle
npm run build
```

---

## 8. Docker & Google Cloud Run Deployment

PrivacyGuard is packaged as a multi-stage Docker image serving static assets via an unprivileged, hardened Nginx instance on **Port 8080**.

### Local Docker Build & Run
```bash
# Build production Docker container
docker build -t privacyguard:latest .

# Run container on port 8080
docker run -p 8080:8080 --rm privacyguard:latest
```
Open `http://localhost:8080` in your browser.

### Deploying to Google Cloud Run
```bash
# 1. Authenticate with Google Cloud
gcloud auth login
gcloud config set project YOUR_PROJECT_ID

# 2. Build and submit image via Cloud Build
gcloud builds submit --tag gcr.io/YOUR_PROJECT_ID/privacyguard:latest .

# 3. Deploy to Cloud Run (Public HTTPS, port 8080, minimal footprint)
gcloud run deploy privacyguard \
  --image gcr.io/YOUR_PROJECT_ID/privacyguard:latest \
  --platform managed \
  --region us-central1 \
  --port 8080 \
  --allow-unauthenticated \
  --memory 256Mi \
  --cpu 1
```

---

## 9. Privacy & Security Guarantees

1. **Strict Content Security Policy:** Ships with `connect-src 'none'; default-src 'self'; worker-src 'self'; frame-ancestors 'none';`. Network APIs are strictly forbidden from transmitting document text.
2. **Zero In-Browser Storage:** Verified zero entries in `localStorage`, `sessionStorage`, `IndexedDB`, or cookies.
3. **No External AI APIs:** Eliminates prompt-injection risks and third-party data leakage by running all redactions deterministically on device.
4. **Memory Hygiene:** Clicking "Clear Document" or "Reset Session" purges all in-memory arrays and drops the pseudonymization table immediately.
5. **Spreadsheet Formula Protection:** Prepends single-quotes to formula trigger characters (`=`, `+`, `-`, `@`) in CSV exports to prevent Excel/Sheets code execution (CWE-1236).

---

## 10. Limitations & Disclaimers

- **Identity Verification Disclaimer:** Format validation and Verhoeff/Luhn checksum algorithms establish mathematical candidate plausibility only. PrivacyGuard makes **no claim** that a valid candidate represents an issued identity or active account.
- **CSV Cross-Cell Boundary:** Scanning operates on discrete cell values; PII split intentionally across multiple columns is not reconstructed across cell boundaries.
- **Spreadsheet Numeric Formatting (Excel):** Exported CSVs preserve exact numeric identifier strings verbatim without unsafe formula wrapping (`="..."`). When opening exported CSVs in Microsoft Excel, import via **Data → From Text/CSV** (or Format Cells as **Text**) so Excel does not auto-format long 12–16 digit numeric identifiers into scientific notation.
- **Host Header Limits:** GitHub Pages / CDN static hosts without custom server header injection cannot configure HTTP `Permissions-Policy` or `X-Frame-Options` via HTML `<meta>` tags alone; full HTTP headers are enforced in the Cloud Run Nginx container.

---

## 11. License

MIT License. Designed and engineered for privacy-preserving technical evaluation.
