import { CheckCircle2, Cpu, HelpCircle, Lock, ShieldAlert } from 'lucide-react';
import type { ActiveNavTab } from './Header.js';

interface InfoViewsProps {
  tab: Exclude<ActiveNavTab, 'workspace'>;
  onReturnToWorkspace: () => void;
}

export function InfoViews({ tab, onReturnToWorkspace }: InfoViewsProps) {
  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <button
          type="button"
          onClick={onReturnToWorkspace}
          className="rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3.5 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
        >
          ← Back to Dashboard
        </button>
      </div>

      {tab === 'how-it-works' && (
        <section className="rounded-2xl border border-slate-800 bg-[#0b1220] p-6">
          <div className="flex items-center gap-2.5">
            <Cpu className="h-5 w-5 text-cyan-400" aria-hidden="true" />
            <h1 className="text-xl font-bold text-white">How PrivacyGuard Works</h1>
          </div>
          <p className="mt-2 text-sm text-slate-300">
            PrivacyGuard executes a deterministic, 4-stage pipeline entirely inside your browser
            without calling external AI models or cloud APIs.
          </p>
          <div className="mt-5 grid gap-4 md:grid-cols-2">
            {[
              {
                title: '1. Safe Local File Ingestion',
                body: 'Uploaded .txt and .csv files are verified by extension, size (≤ 5 MB), binary magic-byte rejection, and strict fatal UTF-8 decoding. CSV files are parsed cell-by-cell using an RFC-4180 state machine.',
              },
              {
                title: '2. Pattern Scanning & Mathematical Validation',
                body: 'Six independent TypeScript scanners identify candidate Emails, Indian Mobile Numbers, IPv4/IPv6 addresses, Indian PANs, Aadhaar candidates, and 13–19 digit cards. Cards must pass Luhn mod-10; Aadhaar candidates distinguish Verhoeff checksum-valid from format-valid.',
              },
              {
                title: '3. Deterministic Overlap Resolution',
                body: 'When two matches overlap (for example, an IPv4 tail inside an IPv6 address), PrivacyGuard selects the highest-validation, longest-span match and records the discarded candidate reason without leaking raw values.',
              },
              {
                title: '4. Single-Pass Offset-Safe Redaction',
                body: 'All redactions (Full Mask, Partial Mask, or Consistent Pseudonymization) are generated from a single authoritative analysis pass so Side-by-Side Diff highlights and exported files never drift.',
              },
            ].map((card) => (
              <div key={card.title} className="rounded-xl border border-slate-800 bg-[#070d19] p-4">
                <h2 className="text-sm font-semibold text-cyan-200">{card.title}</h2>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-300">{card.body}</p>
              </div>
            ))}
          </div>
        </section>
      )}

      {tab === 'privacy' && (
        <section className="rounded-2xl border border-slate-800 bg-[#0b1220] p-6">
          <div className="flex items-center gap-2.5">
            <Lock className="h-5 w-5 text-teal-400" aria-hidden="true" />
            <h1 className="text-xl font-bold text-white">Privacy &amp; Security Architecture</h1>
          </div>
          <ul className="mt-4 space-y-3 text-sm text-slate-300">
            <li className="flex items-start gap-2.5">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-teal-400" aria-hidden="true" />
              <span>
                <strong>Strict Zero-Egress CSP:</strong> The application ships with{' '}
                <code className="text-cyan-300">connect-src &apos;none&apos;</code> so browser
                networking APIs cannot transmit document data externally.
              </span>
            </li>
            <li className="flex items-start gap-2.5">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-teal-400" aria-hidden="true" />
              <span>
                <strong>Zero Browser Storage Persistence:</strong> Original text, detected PII,
                pseudonymization maps, and logs reside strictly in volatile React/Worker memory and
                are never written to <code>localStorage</code>, <code>sessionStorage</code>, or{' '}
                <code>IndexedDB</code>.
              </span>
            </li>
            <li className="flex items-start gap-2.5">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-teal-400" aria-hidden="true" />
              <span>
                <strong>XSS &amp; Formula Injection Protection:</strong> All user text renders as
                safe React text nodes (never <code>dangerouslySetInnerHTML</code>), and CSV exports
                neutralize cells starting with spreadsheet formula triggers.
              </span>
            </li>
            <li className="flex items-start gap-2.5">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
              <span>
                <strong>Honest Validation Boundaries:</strong> Format and Verhoeff checksum checks on
                12-digit Aadhaar candidates identify mathematically plausible candidates only—they do
                not establish or verify a genuinely issued identity. Likewise, browser-side
                execution cannot protect against compromised local OS environments or screen capture.
              </span>
            </li>
          </ul>
        </section>
      )}

      {tab === 'help' && (
        <section className="rounded-2xl border border-slate-800 bg-[#0b1220] p-6">
          <div className="flex items-center gap-2.5">
            <HelpCircle className="h-5 w-5 text-blue-400" aria-hidden="true" />
            <h1 className="text-xl font-bold text-white">Documentation &amp; Supported Formats</h1>
          </div>
          <div className="mt-4 grid gap-4 md:grid-cols-2 text-xs text-slate-300">
            <div className="rounded-xl border border-slate-800 bg-[#070d19] p-4">
              <h2 className="text-sm font-semibold text-white">Supported PII Categories</h2>
              <ul className="mt-2 space-y-1.5">
                <li>• <strong>Email:</strong> Standard RFC-5322 email addresses</li>
                <li>• <strong>Indian Phone:</strong> +91, 91, 0, and 10-digit [6–9] numbers</li>
                <li>• <strong>IPv4 &amp; IPv6:</strong> Dotted-quad 0–255 &amp; compressed/mapped IPv6</li>
                <li>• <strong>Indian PAN:</strong> 10-character <code>[A-Z]&#123;5&#125;[0-9]&#123;4&#125;[A-Z]</code></li>
                <li>• <strong>Aadhaar Candidates:</strong> 12 digits (space/hyphen/plain) + Verhoeff</li>
                <li>• <strong>Credit Cards:</strong> 13–19 digits passing Luhn mod-10</li>
              </ul>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#070d19] p-4">
              <h2 className="text-sm font-semibold text-white">CSV Processing &amp; Limitations</h2>
              <p className="mt-2 leading-relaxed">
                CSV files are parsed into rows and cells before scanning, preserving headers,
                commas inside quotes, escaped double quotes, and multiline quoted cells. PII split
                across two distinct columns is intentionally not merged across cell boundaries.
              </p>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
