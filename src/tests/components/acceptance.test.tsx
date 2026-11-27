import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../../App.js';

function readBlobText(blob: Blob): Promise<string> {
  if (typeof blob.text === 'function') {
    return blob.text();
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ''));
    reader.onerror = () => reject(new Error('Failed to read blob'));
    reader.readAsText(blob);
  });
}

describe('PrivacyGuard Acceptance Tests (Tests 1–10)', () => {
  const originalCreateObjectURL = URL.createObjectURL;
  const originalRevokeObjectURL = URL.revokeObjectURL;
  let capturedBlobs: Blob[] = [];
  let revokeSpy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    capturedBlobs = [];
    revokeSpy = vi.fn();
    URL.createObjectURL = vi.fn((blob: Blob | MediaSource) => {
      if (blob instanceof Blob) {
        capturedBlobs.push(blob);
      }
      return 'blob:privacyguard-test';
    });
    URL.revokeObjectURL = revokeSpy;

    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  });

  afterEach(() => {
    URL.createObjectURL = originalCreateObjectURL;
    URL.revokeObjectURL = originalRevokeObjectURL;
    vi.restoreAllMocks();
  });

  it('TEST 1–5 & 8–10: sample load, Full/Partial/Pseudonymize modes, entity selection, clipboard copy, audit export, and full clear', async () => {
    const user = userEvent.setup();
    const clipboardSpy = vi.spyOn(navigator.clipboard, 'writeText');
    render(<App />);

    // TEST 1: Load sample data
    await user.click(screen.getByRole('button', { name: /Load Sample Data/i }));

    const sanitizedPanel = screen.getByLabelText('Sanitized document diff panel');
    const originalPanel = screen.getByLabelText('Original document diff panel');

    expect(screen.getByText('Fictional Synthetic Sample')).toBeInTheDocument();
    expect(screen.getAllByText(/Email Addresses/i).length).toBeGreaterThan(0);

    // TEST 2: Full Mask (default or explicitly clicked)
    await user.click(screen.getByRole('radio', { name: /Full Mask/i }));
    expect(sanitizedPanel.textContent).toContain('[REDACTED]');
    expect(sanitizedPanel.textContent).not.toContain('Ananya.Verma@fictional-corp.in');

    // TEST 3: Partial Mask
    await user.click(screen.getByRole('radio', { name: /Partial Mask/i }));
    expect(sanitizedPanel.textContent).toContain('An***@fictional-corp.in');
    expect(sanitizedPanel.textContent).toContain('******3210');
    expect(sanitizedPanel.textContent).toContain('AB*****34K');
    expect(sanitizedPanel.textContent).toContain('XXXX-XXXX-XXXX-1234');
    expect(sanitizedPanel.textContent).toContain('10.42.***.***');

    // TEST 4: Consistent Pseudonymization
    await user.click(screen.getByRole('radio', { name: /Consistent Pseudonymization/i }));
    const email01Matches = sanitizedPanel.textContent?.match(/EMAIL_01/g) ?? [];
    expect(email01Matches.length).toBe(2); // Repeated email with different casing maps to EMAIL_01
    const phone01Matches = sanitizedPanel.textContent?.match(/PHONE_01/g) ?? [];
    expect(phone01Matches.length).toBe(2); // +91 98765-43210 and 9876543210 map to PHONE_01
    const pan01Matches = sanitizedPanel.textContent?.match(/PAN_01/g) ?? [];
    expect(pan01Matches.length).toBe(2);

    // TEST 5: Select a detected email -> highlights both original and sanitized occurrences
    const inspectButtons = screen.getAllByRole('button', { name: /Inspect occurrence/i });
    expect(inspectButtons.length).toBeGreaterThan(0);
    await user.click(inspectButtons[0]!);

    const selectedLeft = originalPanel.querySelector('[data-selected="true"]');
    const selectedRight = sanitizedPanel.querySelector('[data-selected="true"]');
    expect(selectedLeft).not.toBeNull();
    expect(selectedRight).not.toBeNull();
    expect(selectedLeft?.getAttribute('data-detection-id')).toBe(
      selectedRight?.getAttribute('data-detection-id'),
    );

    // TEST 9: Copy sanitized content -> only sanitized content reaches clipboard
    await user.click(screen.getByRole('button', { name: /Copy Sanitized/i }));
    expect(clipboardSpy).toHaveBeenCalledTimes(1);
    const copiedText = clipboardSpy.mock.calls[0]![0] as string;
    expect(copiedText).toContain('EMAIL_01');
    expect(copiedText).not.toContain('Ananya.Verma@fictional-corp.in');
    expect(copiedText).not.toContain('ABCPV1234K');

    // TEST 10: Export audit report -> aggregate only, zero raw PII
    await user.click(screen.getByRole('button', { name: /Audit Report/i }));
    expect(capturedBlobs.length).toBe(1);
    expect(revokeSpy).toHaveBeenCalledTimes(1);
    const reportText = await readBlobText(capturedBlobs[0]!);
    const reportJson = JSON.parse(reportText) as { metrics: { totalDetectedEntities: number } };
    expect(reportJson.metrics.totalDetectedEntities).toBeGreaterThan(5);
    expect(reportText).not.toContain('Ananya.Verma@fictional-corp.in');
    expect(reportText).not.toContain('ABCPV1234K');
    expect(reportText).not.toContain('4532-0151-1281-1234');

    // Audit table must never show full original email
    const table = screen.getByRole('table');
    expect(within(table).queryByText('Ananya.Verma@fictional-corp.in')).toBeNull();

    // TEST 8: Clear document (with confirmation) resets input, previews, audit state, and pseudonyms
    await user.click(screen.getByRole('button', { name: /Clear Document/i }));
    await user.click(screen.getByRole('button', { name: /Confirm Clear/i }));
    const editor = screen.getByLabelText(/Source Document Text/i) as HTMLTextAreaElement;
    expect(editor.value).toBe('');
    expect(screen.queryByLabelText('Sanitized document diff panel')).toBeNull();
  });

  it('TEST 6 & 7: uploads and exports TXT and RFC-4180 CSV with quoted commas and multiline cells', async () => {
    const user = userEvent.setup();
    render(<App />);

    // TEST 6: Upload TXT file
    const fileInput = screen.getByLabelText(/Upload TXT or CSV file/i) as HTMLInputElement;
    const txtFile = new File(['Contact: dev@example.com\nPAN: ABCPK1234F'], 'ticket.txt', {
      type: 'text/plain',
    });
    await user.upload(fileInput, txtFile);

    const sanitizedPanel = await screen.findByLabelText('Sanitized document diff panel');
    const redactedTokens = Array.from(sanitizedPanel.querySelectorAll('[data-detection-id]'));
    expect(redactedTokens).toHaveLength(2);
    expect(redactedTokens.every((el) => el.textContent?.includes('[REDACTED]'))).toBe(true);

    await user.click(screen.getByRole('button', { name: /Download \.TXT/i }));
    expect(capturedBlobs).toHaveLength(1);
    expect(revokeSpy).toHaveBeenCalledTimes(1);
    const exportedTxt = await readBlobText(capturedBlobs[0]!);
    expect(exportedTxt).toBe('Contact: [REDACTED]\nPAN: [REDACTED]');

    // TEST 7: Upload CSV file with quoted commas and multiline fields
    const csvContent =
      'customer,email,notes\r\n"Verma, Ananya",ananya@example.com,"Row 1: +91 9876543210\r\nRow 2: ABCPK1234F"';
    const csvFile = new File([csvContent], 'customers.csv', { type: 'text/csv' });
    await user.upload(fileInput, csvFile);

    expect(await screen.findByText(/CSV Structured Mode/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Download \.CSV/i }));
    expect(capturedBlobs).toHaveLength(2);
    expect(revokeSpy).toHaveBeenCalledTimes(2);
    const exportedCsv = await readBlobText(capturedBlobs[1]!);
    expect(exportedCsv).toBe(
      'customer,email,notes\r\n"Verma, Ananya",[REDACTED],"Row 1: [REDACTED]\r\nRow 2: [REDACTED]"',
    );
  });

  it('supports header navigation views and clearing the in-memory processing log', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: /Load Sample Data/i }));
    expect(screen.getByText(/DOCUMENT_LOADED/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Clear Log/i }));
    expect(screen.getByText(/No processing events recorded/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /How It Works/i }));
    expect(
      await screen.findByRole('heading', { name: /How PrivacyGuard Works/i }),
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Privacy & Security/i }));
    expect(
      await screen.findByRole('heading', { name: /Privacy & Security Architecture/i }),
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Help & Docs/i }));
    expect(
      await screen.findByRole('heading', { name: /Documentation & Supported Formats/i }),
    ).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Back to Dashboard/i }));
    expect(screen.getByRole('heading', { name: /Document Input Workspace/i })).toBeInTheDocument();
  });
});
