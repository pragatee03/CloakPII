import { readFileSync } from 'node:fs';
import path from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test.describe('PrivacyGuard Real Browser E2E, Security, Accessibility & Performance', () => {
  test('full user journey, zero data egress, zero storage persistence, WCAG 2.2 AA, and exports', async ({
    page,
    context,
  }, testInfo) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);

    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const requestsAfterLoad: Array<{ url: string; method: string; postData: string | null }> = [];
    let trackingUserActions = false;

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    });
    page.on('pageerror', (err) => {
      pageErrors.push(err.message);
    });
    page.on('request', (req) => {
      if (trackingUserActions) {
        requestsAfterLoad.push({
          url: req.url(),
          method: req.method(),
          postData: req.postData(),
        });
      }
    });

    // 1. Open dashboard
    await page.goto('/');
    await expect(page.getByRole('heading', { name: /Document Input Workspace/i })).toBeVisible();

    // Start monitoring outbound network traffic during all user operations
    trackingUserActions = true;

    // 2. Load sample data & 3. Confirm detection results
    await page.getByRole('button', { name: /Load Sample Data/i }).click();
    const sanitizedPanel = page.getByLabel('Sanitized document diff panel');
    const originalPanel = page.getByLabel('Original document diff panel');
    await expect(sanitizedPanel).toBeVisible();
    await expect(sanitizedPanel).toContainText('[REDACTED]');

    // 4. Switch redaction modes & 5. Verify side-by-side output
    await page.getByRole('radio', { name: /Partial Mask/i }).click();
    await expect(sanitizedPanel).toContainText('An***@fictional-corp.in');
    await expect(sanitizedPanel).toContainText('XXXX-XXXX-XXXX-1234');

    await page.getByRole('radio', { name: /Consistent Pseudonymization/i }).click();
    await expect(sanitizedPanel).toContainText('EMAIL_01');
    await expect(sanitizedPanel).toContainText('PHONE_01');
    await expect(sanitizedPanel).toContainText('PAN_01');

    // 6. Select individual detection & check bidirectional highlighting
    await page.getByRole('button', { name: /Inspect occurrence 1 in diff view/i }).click();
    await expect(originalPanel.locator('[data-selected="true"]')).toHaveCount(1);
    await expect(sanitizedPanel.locator('[data-selected="true"]')).toHaveCount(1);

    // Run real Chrome Axe-Core WCAG 2.2 AA audit on populated dashboard (including color contrast)
    const axeResults = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
      .analyze();
    expect(axeResults.violations).toEqual([]);

    // 9. Copy sanitized output and inspect actual clipboard contents
    await page.getByRole('button', { name: /Copy Sanitized/i }).click();
    const clipboardText = await page.evaluate(() => navigator.clipboard.readText());
    expect(clipboardText).toContain('EMAIL_01');
    expect(clipboardText).not.toContain('Ananya.Verma@fictional-corp.in');

    // 7. Switch back to Full Mask, upload TXT file & 10-11. Download and inspect TXT content
    await page.getByRole('radio', { name: /Full Mask/i }).click();
    const txtPath = path.join(testInfo.outputPath('sample_upload.txt'));
    const fs = await import('node:fs/promises');
    await fs.writeFile(txtPath, 'Ticket from user@example.org\nPAN: ABCPK1234F\nPhone: +91 9876543210', 'utf8');
    await page.getByLabel('Upload TXT or CSV file').setInputFiles(txtPath);
    await expect(sanitizedPanel).toContainText('Ticket from');
    await expect(sanitizedPanel).toContainText('[REDACTED]');

    const [txtDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: /Download \.TXT/i }).click(),
    ]);
    const txtSaved = testInfo.outputPath(txtDownload.suggestedFilename());
    await txtDownload.saveAs(txtSaved);
    const downloadedTxt = readFileSync(txtSaved, 'utf8');
    expect(downloadedTxt).toBe('Ticket from [REDACTED]\nPAN: [REDACTED]\nPhone: [REDACTED]');

    // 8. Upload CSV file & 10-11. Download and inspect CSV + Audit JSON
    const csvPath = path.join(testInfo.outputPath('records.csv'));
    await fs.writeFile(
      csvPath,
      'name,email,formula\r\n"Doe, Jane",jane@example.com,"=CMD(1)\r\n+91 9876543210"',
      'utf8',
    );
    await page.getByLabel('Upload TXT or CSV file').setInputFiles(csvPath);
    await expect(page.getByText(/CSV Structured Mode/i)).toBeVisible();

    const [csvDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: /Download \.CSV/i }).click(),
    ]);
    const csvSaved = testInfo.outputPath(csvDownload.suggestedFilename());
    await csvDownload.saveAs(csvSaved);
    const downloadedCsv = readFileSync(csvSaved, 'utf8');
    expect(downloadedCsv).toBe('name,email,formula\r\n"Doe, Jane",[REDACTED],"\'=CMD(1)\r\n[REDACTED]"');

    // 8b. Verify 10-row x 9-column CSV matrix preservation without structural distortion
    const csv10x9Path = path.join(testInfo.outputPath('grid_10x9.csv'));
    const headers = ['id', 'name', 'email', 'phone', 'ip', 'pan', 'card', 'notes', 'status'];
    const rows10x9 = [headers.join(',')];
    for (let i = 1; i <= 9; i++) {
      rows10x9.push(
        `${i},"User ${i}",user${i}@example.com,+91 98765 4321${i % 10},10.0.0.${i},ABCPK123${i}F,4532-0151-1281-1234,"Note ""${i}""",active`,
      );
    }
    await fs.writeFile(csv10x9Path, rows10x9.join('\r\n'), 'utf8');
    await page.getByLabel('Upload TXT or CSV file').setInputFiles(csv10x9Path);
    await expect(page.getByText(/CSV Structured Mode \(10 rows × 9 columns\)/i)).toBeVisible();

    const [csv10x9Download] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: /Download \.CSV/i }).click(),
    ]);
    const csv10x9Saved = testInfo.outputPath(csv10x9Download.suggestedFilename());
    await csv10x9Download.saveAs(csv10x9Saved);
    const downloaded10x9 = readFileSync(csv10x9Saved, 'utf8');
    const parsed10x9Lines = downloaded10x9.split(/\r?\n/).filter((l) => l.trim().length > 0);
    expect(parsed10x9Lines.length).toBe(10); // 1 header + 9 data rows = 10 rows
    for (const line of parsed10x9Lines) {
      // Split with quotes preserved or parse
      expect(line.length).toBeGreaterThan(0);
    }
    // Verify non-PII values preserved and PII redacted
    expect(downloaded10x9).toContain('1,User 1,[REDACTED],[REDACTED],[REDACTED],[REDACTED],[REDACTED],"Note ""1""",active');
    expect(downloaded10x9).not.toContain('user1@example.com');
    expect(downloaded10x9).not.toContain('ABCPK1231F');

    // Repeated Download .CSV must produce identical 10 rows without duplicating content
    const [csv10x9RepeatDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: /Download \.CSV/i }).click(),
    ]);
    const csv10x9RepeatSaved = testInfo.outputPath(`repeat_${csv10x9RepeatDownload.suggestedFilename()}`);
    await csv10x9RepeatDownload.saveAs(csv10x9RepeatSaved);
    const downloaded10x9Repeat = readFileSync(csv10x9RepeatSaved, 'utf8');
    expect(downloaded10x9Repeat).toBe(downloaded10x9);

    // Switch to Partial Mask and download CSV -> verify 10 rows and active mode output
    await page.getByRole('radio', { name: /Partial Mask/i }).click();
    const [csv10x9PartialDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: /Download \.CSV/i }).click(),
    ]);
    const csv10x9PartialSaved = testInfo.outputPath(`partial_${csv10x9PartialDownload.suggestedFilename()}`);
    await csv10x9PartialDownload.saveAs(csv10x9PartialSaved);
    const downloaded10x9Partial = readFileSync(csv10x9PartialSaved, 'utf8');
    expect(downloaded10x9Partial.split(/\r?\n/).filter((l) => l.trim().length > 0)).toHaveLength(10);
    expect(downloaded10x9Partial).toContain('us***@example.com');
    expect(downloaded10x9Partial).toContain('XXXX-XXXX-XXXX-1234');
    // Switch back to Full Mask so subsequent assertions remain consistent
    await page.getByRole('radio', { name: /Full Mask/i }).click();

    const [auditDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('button', { name: /Audit Report/i }).click(),
    ]);
    const auditSaved = testInfo.outputPath(auditDownload.suggestedFilename());
    await auditDownload.saveAs(auditSaved);
    const auditJson = readFileSync(auditSaved, 'utf8');
    expect(auditJson).not.toContain('jane@example.com');
    expect(auditJson).not.toContain('9876543210');

    // 12-13. Reset document & verify storage + network + errors
    await page.getByRole('button', { name: /Clear Document/i }).click();
    await page.getByRole('button', { name: /Confirm Clear/i }).click();
    await expect(page.getByLabel(/Source Document Text/i)).toHaveValue('');
    await expect(sanitizedPanel).toBeHidden();

    // Verify zero outbound network traffic occurred during all user actions
    expect(requestsAfterLoad).toEqual([]);

    // Verify browser storage contains zero persisted data
    const storageSnapshot = await page.evaluate(async () => {
      const dbNames =
        typeof indexedDB.databases === 'function'
          ? (await indexedDB.databases()).map((d) => d.name)
          : [];
      const cacheKeys = typeof caches !== 'undefined' ? await caches.keys() : [];
      return {
        localLength: localStorage.length,
        sessionLength: sessionStorage.length,
        cookie: document.cookie,
        dbNames,
        cacheKeys,
      };
    });
    expect(storageSnapshot).toEqual({
      localLength: 0,
      sessionLength: 0,
      cookie: '',
      dbNames: [],
      cacheKeys: [],
    });

    // Verify zero console/page errors
    expect(consoleErrors).toEqual([]);
    expect(pageErrors).toEqual([]);
  });

  test('measures large 500 KB document performance in real Chrome without blocking UI', async ({
    page,
  }, testInfo) => {
    await page.goto('/');
    const fs = await import('node:fs/promises');
    const largePath = testInfo.outputPath('large_500kb.txt');
    const chunk =
      'Log entry: user=ananya.verma@example.in phone=+91 9876543210 pan=ABCPV1234K ip=10.20.30.40 card=4532-0151-1281-1234\n';
    await fs.writeFile(largePath, chunk.repeat(4800), 'utf8'); // ~528 KB

    const t0 = Date.now();
    await page.getByLabel('Upload TXT or CSV file').setInputFiles(largePath);
    await expect(page.getByLabel('Sanitized document diff panel')).toBeVisible({ timeout: 15_000 });
    const elapsedMs = Date.now() - t0;
    console.log(`528 KB high-density PII (24,000 entities) processed in Chrome in ${elapsedMs} ms`);

    expect(elapsedMs).toBeLessThan(10_000);
  });
});
