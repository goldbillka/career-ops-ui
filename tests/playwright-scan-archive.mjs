import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
let playwright;
try { playwright = require('playwright'); } catch { /* optional browser dependency */ }
const root = mkdtempSync(join(tmpdir(), 'scan-archive-browser-'));
let browser, server, base, scanRunners, realEn;
before(async () => {
  if (!playwright) return;
  process.env.CAREER_OPS_ROOT = root;
  const { startScanRun } = await import('../server/lib/scan-run-archive.mjs');
  const run = startScanRun('ats', true);
  run.record('start', { script: 'en-scanner', companyName: 'secret-token' });
  run.record('done', { counts: { raw: 7, fresh: 2 }, final: true });
  run.finish('done');
  const { createApp } = await import('../server/index.mjs');
  ({ __scanRunners: scanRunners } = await import('../server/lib/routes/scan.mjs'));
  realEn = scanRunners.en;
  server = createApp().listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
  browser = await playwright.chromium.launch({
    headless: true,
    ...(existsSync('/usr/bin/chromium') ? { executablePath: '/usr/bin/chromium' } : {}),
    args: ['--no-sandbox'],
  });
});
after(async () => {
  if (scanRunners) scanRunners.en = realEn;
  if (browser) await browser.close();
  if (server) { server.closeAllConnections?.(); await new Promise((resolve) => server.close(resolve)); }
  rmSync(root, { recursive: true, force: true });
  delete process.env.CAREER_OPS_ROOT;
});

test('Activity archive browses a scan after full reload without affecting action filters', { skip: !playwright }, async () => {
  const page = await browser.newPage();
  try {
    await page.goto(base + '/#/activity');
    const details = page.locator('#scan-runs details');
    await details.first().waitFor();
    assert.match(await details.first().locator('summary').textContent(), /ATS adapters.*Scan complete/);
    await details.first().locator('summary').click();
    assert.match(await details.first().locator('pre').textContent(), /NEW=2/);
    assert.doesNotMatch(await page.locator('#scan-runs').textContent(), /secret-token/);
    await page.reload();
    await page.locator('#scan-runs details').first().waitFor();
    assert.match(await page.locator('#scan-runs details').first().textContent(), /NEW=2/);
    await page.locator('[data-filter="scan."]').click();
    assert.equal(await page.locator('#scan-runs details').count(), 1);
  } finally { await page.close(); }
});

test('Stop closes live SSE and archives a stopped run without changing controls', { skip: !playwright }, async () => {
  scanRunners.en = async ({ signal, onLog }) => {
    onLog('stdout', 'secret-never-archive');
    await new Promise((resolve) => signal.addEventListener('abort', resolve, { once: true }));
    return { counts: { raw: 0, fresh: 0 }, errors: [] };
  };
  const page = await browser.newPage();
  try {
    await page.goto(base + '/#/scan');
    await page.locator('.scan-run-btn').click();
    await page.locator('.scan-stop-btn:visible').waitFor();
    await page.locator('.scan-stop-btn').click();
    assert.equal(await page.locator('.scan-run-btn').isDisabled(), false);
    await page.waitForFunction(async () => {
      const r = await fetch('/api/scan/runs').then((v) => v.json());
      return r.runs[0]?.status === 'stopped';
    });
    const runs = await page.evaluate(() => fetch('/api/scan/runs').then((r) => r.json()));
    assert.equal(runs.runs[0].status, 'stopped');
    assert.doesNotMatch(JSON.stringify(runs), /secret-never-archive/);
  } finally { await page.close(); scanRunners.en = realEn; }
});
