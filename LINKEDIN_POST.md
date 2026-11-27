# LinkedIn Competition Announcement Draft

*Note: Review and adjust the bracketed links once the repository is pushed and Google Cloud Run deployment is completed.*

---

### Post Content (Ready to Copy)

🚀 Excited to announce **PrivacyGuard** — a zero-trust, 100% client-side PII detection and data sanitization tool!

When sanitizing sensitive logs, support tickets, or CSV datasets before feeding them to AI models or sharing them across teams, conventional tools transmit your raw documents to external cloud APIs. This introduces severe regulatory and privacy risks.

I developed **PrivacyGuard** with a strict privacy-first principle: **Your data. Your browser. Your privacy.**

### 🔍 How it Works
Everything runs completely inside the browser's volatile memory or local Web Workers. Zero text, original PII, or pseudonym mappings are ever sent to an external server or stored in browser storage.

### 🛡️ Key Capabilities
- **6 PII Categories:** Detects Emails, Indian Phone Numbers (+91/91/0/10-digit), IPv4 & IPv6 addresses, Indian PAN numbers, 12-digit Aadhaar candidates, and Credit Cards.
- **Mathematical & Algorithmic Validation:** Enforces the ISO/IEC 7812 Luhn mod-10 algorithm for cards and the Verhoeff dihedral group checksum for Aadhaar candidates (distinguishing mathematical candidates from genuine identity claims).
- **3 Redaction Modes:** Full Mask (`[REDACTED]`), Context-preserving Partial Mask (`ra***@gmail.com`), and Consistent Pseudonymization (`EMAIL_01`, `PHONE_01`).
- **Live Side-by-Side Diff:** Real-time synchronized comparison with bidirectional entity highlighting.
- **RFC-4180 CSV & TXT Engine:** Full cell-level CSV parsing supporting quoted commas, multiline values, and spreadsheet formula injection protection (CWE-1236).
- **Strict Security:** Enforced by Content Security Policy (`connect-src 'none'`), zero-persistence memory hygiene, and verified WCAG 2.2 AA accessibility.

### ⚙️ Tech Stack
React 19 • TypeScript (Strict) • Vite • Tailwind CSS • Web Workers • Vitest • Playwright • Docker • Nginx • Google Cloud Run

💻 **GitHub Repository:** https://github.com/pragatee03/CloakPII  
🌐 **Live Cloud Run Application:** [https://privacyguard-XXXXX-uc.a.run.app]

Feedback and thoughts are welcome!

#CyberSecurity #DataPrivacy #PrivacyFirst #TypeScript #React #GoogleCloud #CloudRun #WebDevelopment #OpenSource #DevOps
