import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from '../../App.js';
import { detectPii } from '../../detection/detectors.js';
import { analyzeAndSanitizeCsv } from '../../files/csvProcessor.js';
import { buildAggregateAuditReport, buildSafeExportFilename } from '../../files/exporter.js';
import { Pseudonymizer } from '../../pseudonymization/pseudonymizer.js';

describe('Security Regression Suite', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    delete (window as unknown as Record<string, unknown>).__xssTriggered;
  });

  it('never writes to localStorage/sessionStorage or makes outbound network calls during full UI flow', async () => {
    const localSetSpy = vi.spyOn(Storage.prototype, 'setItem');
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
    const xhrOpenSpy = vi.spyOn(XMLHttpRequest.prototype, 'open');

    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: /Load Sample Data/i }));
    await user.click(screen.getByRole('radio', { name: /Partial Mask/i }));
    await user.click(screen.getByRole('radio', { name: /Consistent Pseudonymization/i }));

    expect(localSetSpy).not.toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(xhrOpenSpy).not.toHaveBeenCalled();
    expect(document.cookie).toBe('');
  });

  it('safely renders HTML/XSS payloads as inert text nodes without script execution', async () => {
    const user = userEvent.setup();
    render(<App />);

    const xssPayload =
      '<img src="x" onerror="window.__xssTriggered=true"><script>window.__xssTriggered=true</script> rahul@gmail.com';
    const editor = screen.getByLabelText(/Source Document Text/i);
    await user.click(editor);
    await user.paste(xssPayload);

    const originalPanel = await screen.findByLabelText('Original document diff panel');
    expect((window as unknown as Record<string, unknown>).__xssTriggered).toBeUndefined();
    expect(originalPanel.querySelector('script')).toBeNull();
    expect(originalPanel.querySelector('img')).toBeNull();
    expect(originalPanel.textContent).toContain('<img src="x"');
  });

  it('never leaks raw PII or pseudonym mappings in processing logs, Pseudonymizer serialization, or audit reports', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: /Load Sample Data/i }));
    await user.click(screen.getByRole('radio', { name: /Consistent Pseudonymization/i }));

    const logSection = screen.getByRole('region', { name: /Local Processing Log/i });
    expect(logSection.textContent).not.toContain('Ananya.Verma@fictional-corp.in');
    expect(logSection.textContent).not.toContain('ABCPV1234K');
    expect(logSection.textContent).not.toContain('4532-0151-1281-1234');

    const p = new Pseudonymizer();
    p.getPlaceholder('EMAIL', 'secret@domain.com');
    p.getPlaceholder('PAN', 'ABCPK1234F');
    expect(JSON.stringify(p)).not.toContain('secret@domain.com');
    expect(JSON.stringify(p)).not.toContain('ABCPK1234F');
    expect(Object.keys(p)).toEqual([]);

    const csvRes = analyzeAndSanitizeCsv('email\nsecret@domain.com', 'PSEUDONYMIZE', {
      pseudonymizer: p,
    });
    const report = JSON.stringify(
      buildAggregateAuditReport(
        csvRes,
        {
          filename: 'audit.csv',
          sizeBytes: 24,
          format: 'csv',
          encoding: 'UTF-8',
          isSample: false,
        },
        'SANITIZED',
      ),
    );
    expect(report).not.toContain('secret@domain.com');
    expect(report).not.toContain('EMAIL_01');
  });

  it('sanitizes dangerous download filenames and neutralizes CSV formula injection vectors', () => {
    expect(buildSafeExportFilename('..\\..\\evil\0name?.csv', 'sanitized', 'csv')).not.toContain(
      '..',
    );
    expect(buildSafeExportFilename('..\\..\\evil\0name?.csv', 'sanitized', 'csv')).not.toContain(
      '/',
    );

    const csv = [
      'user,formula1,formula2,formula3,neg',
      'rahul@gmail.com,"=CMD(""calc"")",+SUM(A1:A2),"@HYPERLINK(""http://x"")",-42.5',
    ].join('\n');
    const res = analyzeAndSanitizeCsv(csv, 'FULL_MASK');
    expect(res.sanitizedText).toContain("'=CMD");
    expect(res.sanitizedText).toContain("'+SUM");
    expect(res.sanitizedText).toContain("'@HYPERLINK");
    expect(res.sanitizedText).toContain(',-42.5');
    expect(res.csvSummary?.formulaEscapedCount).toBe(3);
  });

  it('resists ReDoS on large adversarial inputs (repeated digits, separators, emails, colons, whitespace)', () => {
    const adversarialInputs = [
      '9'.repeat(100_000),
      '1-'.repeat(50_000),
      `${'a.b'.repeat(15_000)}@invalid`,
      '::'.repeat(25_000),
      'a:'.repeat(25_000),
      ' \t\n'.repeat(33_333),
    ];

    for (const payload of adversarialInputs) {
      const t0 = performance.now();
      detectPii(payload);
      const elapsed = performance.now() - t0;
      expect(elapsed).toBeLessThan(500);
    }
  });
});
