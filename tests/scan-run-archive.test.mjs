import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, writeFileSync, rmSync, renameSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

let root, startScanRun, readScanRuns, MAX_RUNS, MAX_EVENTS, __scanRunners;
let server, base, realEn;
before(async () => {
  root = mkdtempSync(join(tmpdir(), 'scan-archive-'));
  process.env.CAREER_OPS_ROOT = root;
  ({ startScanRun, readScanRuns, MAX_RUNS, MAX_EVENTS } = await import('../server/lib/scan-run-archive.mjs'));
  const { createApp } = await import('../server/index.mjs');
  ({ __scanRunners } = await import('../server/lib/routes/scan.mjs'));
  realEn = __scanRunners.en;
  server = createApp().listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(async () => {
  __scanRunners.en = realEn;
  server.closeAllConnections?.();
  await new Promise((resolve) => server.close(resolve));
  rmSync(root, { recursive: true, force: true });
  delete process.env.CAREER_OPS_ROOT;
});

test('SSE run survives API reload and module restart; raw log, error, query and company secrets never reach disk or archive', async () => {
  const secret = 'secret-NEVER-ARCHIVE';
  __scanRunners.en = async ({ onLog, onProgress }) => {
    onLog('stderr', `authorization: Bearer ${secret} https://site.invalid/?token=${secret}`);
    onProgress(1, 2);
    return { counts: { raw: 3, fresh: 1 }, errors: [] };
  };
  const stream = await fetch(`${base}/api/stream/scan?source=ats&dryRun=1&company=${secret}`);
  assert.equal(stream.status, 200);
  assert.match(await stream.text(), /event: done/);
  const response = await fetch(`${base}/api/scan/runs`);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const { runs } = await response.json();
  assert.equal(runs[0].status, 'done');
  assert.equal(runs[0].dryRun, true);
  assert.equal(runs[0].events.at(-1).fresh, 1);
  assert.ok(runs[0].events.some((e) => e.type === 'progress'));
  const files = readdirSync(join(root, 'data', 'scan-runs'));
  assert.equal(files.length, 1);
  assert.equal(readFileSync(join(root, 'data', 'scan-runs', files[0]), 'utf8').includes(secret), false);
  assert.equal(JSON.stringify(runs).includes(secret), false);
  const restarted = await import('../server/lib/scan-run-archive.mjs?restart=' + Date.now());
  assert.deepEqual(restarted.readScanRuns()[0].events, runs[0].events);
});

test('interrupted after restart, explicit stop, and failures retain safe terminal state', async () => {
  const run = startScanRun('regional', false);
  run.record('start', { script: 'ru-scanner', companyName: 'secret' });
  assert.equal(readScanRuns()[0].status, 'running');
  const restarted = await import('../server/lib/scan-run-archive.mjs?interrupted=' + Date.now());
  assert.equal(restarted.readScanRuns()[0].status, 'interrupted');
  run.finish('stopped');
  assert.equal(readScanRuns()[0].status, 'stopped');
  __scanRunners.en = async () => { throw new Error('password=hidden'); };
  const stream = await fetch(`${base}/api/stream/scan?source=ats`);
  assert.match(await stream.text(), /event: error/);
  assert.equal(readScanRuns()[0].status, 'failed');
  assert.equal(JSON.stringify(readScanRuns()).includes('hidden'), false);
});

test('invalid source is rejected without rotating the archive', async () => {
  const idsBefore = readScanRuns().map((r) => r.id);
  for (let i = 0; i < MAX_RUNS + 1; i++) {
    const response = await fetch(`${base}/api/stream/scan?source=invalid`);
    assert.match(await response.text(), /unknown source/);
  }
  assert.deepEqual(readScanRuns().map((r) => r.id), idsBefore);
});

test('retains at most 20 runs and 128 events, sanitizes corrupt/forged disk fields', () => {
  for (let i = 0; i < MAX_RUNS + 3; i++) {
    const run = startScanRun('ats', false);
    for (let n = 0; n < MAX_EVENTS + 10; n++) run.record('start', { script: 'en-scanner', token: 'secret' });
    run.record('done', { counts: { raw: 4, fresh: 2 }, errors: 0 });
    run.finish('done');
  }
  assert.equal(readdirSync(join(root, 'data', 'scan-runs')).length, MAX_RUNS);
  const runs = readScanRuns();
  assert.equal(runs.length, MAX_RUNS);
  assert.ok(runs.every((r) => r.events.length <= MAX_EVENTS && r.events.at(-1).type === 'done'));
  const file = readdirSync(join(root, 'data', 'scan-runs'))[0];
  const path = join(root, 'data', 'scan-runs', file);
  const poisoned = JSON.parse(readFileSync(path, 'utf8'));
  poisoned.events.push({ type: 'log', line: 'secret' });
  poisoned.events[0].secret = 'secret';
  poisoned.source = 'secret';
  writeFileSync(path, JSON.stringify(poisoned));
  assert.equal(JSON.stringify(readScanRuns()).includes('secret'), false);
});

test('both phase terminal counts survive a full archive', () => {
  const run = startScanRun('both', true);
  run.record('start', { script: 'en-scanner' });
  run.record('progress', { done: 1, total: 0 });
  for (let n = 0; n < MAX_EVENTS; n++) run.record('start', { script: 'en-scanner' });
  run.record('done', { counts: { raw: 3 }, final: false });
  run.record('start', { script: 'ru-scanner' });
  run.record('progress', { done: 1, total: 0 });
  run.record('done', { counts: { raw: 5 }, final: true });
  run.finish('done');
  const events = readScanRuns()[0].events;
  assert.equal(events.length, MAX_EVENTS);
  assert.ok(events.some((e) => e.type === 'start' && e.script === 'ru-scanner'));
  assert.deepEqual(events.filter((e) => e.type === 'done').map((e) => e.raw), [3, 5]);
});

test('progress sampling restarts for the regional phase and unknown totals', () => {
  const run = startScanRun('both', true);
  run.record('start', { script: 'en-scanner' });
  run.record('progress', { done: 1, total: 0 });
  run.record('progress', { done: 11, total: 0 });
  run.record('start', { script: 'ru-scanner' });
  run.record('progress', { done: 1, total: 0 });
  run.finish('done');
  assert.deepEqual(readScanRuns()[0].events.filter((e) => e.type === 'progress').map((e) => e.done), [1, 11, 1]);
});

test('progress flood preserves both phase starts and both terminal counts', () => {
  const run = startScanRun('both', true);
  run.record('start', { script: 'en-scanner' });
  for (let n = 0; n < MAX_EVENTS; n++) run.record('progress', { done: n * 10, total: 0 });
  run.record('done', { counts: { raw: 3 }, final: false });
  run.record('start', { script: 'ru-scanner' });
  run.record('done', { counts: { raw: 5 }, final: true });
  run.finish('done');
  const events = readScanRuns()[0].events;
  assert.equal(events.length, MAX_EVENTS);
  assert.deepEqual(events.filter((e) => e.type === 'start').map((e) => e.script), ['en-scanner', 'ru-scanner']);
  assert.deepEqual(events.filter((e) => e.type === 'done').map((e) => e.raw), [3, 5]);
});

test('a backward clock jump does not evict the new run', () => {
  const now = Date.now;
  for (let n = 0; n < MAX_RUNS; n++) startScanRun('ats', true).finish('done');
  const oldIds = new Set(readScanRuns().map((r) => r.id));
  assert.equal(oldIds.size, MAX_RUNS);
  try {
    Date.now = () => now() - 60_000;
    const run = startScanRun('ats', true);
    run.finish('done');
    assert.equal(readScanRuns().length, MAX_RUNS);
    assert.equal(oldIds.has(readScanRuns()[0].id), false);
  } finally { Date.now = now; }
});

test('an extreme future timestamp cannot make new runs invisible or unbounded', () => {
  const dir = join(root, 'data', 'scan-runs');
  for (let n = 0; n < MAX_RUNS; n++) startScanRun('ats', true).finish('done');
  const name = '9999999999999-00000000-0000-4000-8000-000000000000.json';
  writeFileSync(join(dir, name), JSON.stringify({ status: 'done', events: [] }));
  const oldIds = new Set(readScanRuns().map((r) => r.id));
  try {
    const run = startScanRun('ats', true);
    run.finish('done');
    assert.equal(readdirSync(dir).filter((f) => f.endsWith('.json')).length, MAX_RUNS);
    assert.equal(readScanRuns().length, MAX_RUNS);
    assert.ok(readScanRuns().some((r) => !oldIds.has(r.id)));
  } finally { rmSync(join(dir, name), { force: true }); }
});

test('archive write failure is fail-open for the scan and read returns no records', () => {
  const dir = join(root, 'data', 'scan-runs');
  const saved = join(root, 'data', 'saved-scan-runs');
  renameSync(dir, saved);
  try {
    writeFileSync(dir, 'not-a-directory');
    const run = startScanRun('ats', false);
    assert.doesNotThrow(() => {
      run.record('log', { line: 'secret' });
      run.finish('done');
    });
    assert.deepEqual(readScanRuns(), []);
  } finally {
    rmSync(dir, { force: true });
    renameSync(saved, dir);
  }
});
