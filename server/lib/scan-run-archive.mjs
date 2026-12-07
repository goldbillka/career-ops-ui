/** Bounded, best-effort scan SSE archive in the user's data directory. */
import { randomUUID } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { PATHS } from './paths.mjs';

export const MAX_RUNS = 20;
export const MAX_EVENTS = 128;
const DIR = PATHS.scanRunsDir;
const SOURCE = new Set(['ats', 'regional', 'both']);
const SCRIPT = new Set(['en-scanner', 'ru-scanner']);
const liveRuns = new Set();
const number = (v) => Number.isFinite(v) ? Math.max(0, Math.min(1_000_000, Math.trunc(v))) : 0;

// Scanner output is third-party text. A blacklist cannot guarantee that an
// arbitrary credential is absent. Archive only these fixed-shape, server-made
// facts; never write raw log/error/company/query strings or request URLs.
function safeEvent(type, data) {
  if (type === 'start') return { type, script: SCRIPT.has(data?.script) ? data.script : 'scanner' };
  if (type === 'progress') return { type, done: number(data?.done), total: number(data?.total) };
  if (type === 'done') return {
    type, raw: number(data?.counts?.raw ?? data?.raw), fresh: number(data?.counts?.fresh ?? data?.fresh),
    errors: number(data?.errors), final: data?.final !== false,
  };
  if (type === 'error') return { type, message: data?.code === 'SCAN_BUSY' ? 'Scan busy' : 'Scan failed' };
  return null; // log lines can contain arbitrary secrets
}

function files() {
  try { return readdirSync(DIR).filter((f) => /^\d{13}-[0-9a-f-]{36}\.json$/.test(f)).sort().reverse(); }
  catch { return []; }
}

function save(file, run) {
  const tmp = join(DIR, `.${file}.${randomUUID()}.tmp`);
  try {
    writeFileSync(tmp, JSON.stringify(run), { mode: 0o600 });
    renameSync(tmp, join(DIR, file));
  } finally {
    try { rmSync(tmp, { force: true }); } catch { /* best effort */ }
  }
}

export function startScanRun(source, dryRun) {
  const startedAt = new Date().toISOString();
  const id = randomUUID();
  const file = `${Date.now()}-${id}.json`;
  const run = { id, startedAt, source: SOURCE.has(source) ? source : 'both', dryRun: dryRun === true, status: 'running', events: [] };
  try {
    mkdirSync(DIR, { recursive: true, mode: 0o700 });
    save(file, run);
    for (const old of files().slice(MAX_RUNS)) rmSync(join(DIR, old), { force: true });
  } catch { return { record() {}, finish() {} }; } // never break live SSE
  liveRuns.add(id);
  let lastProgress = -1;
  return {
    record(type, data) {
      const event = safeEvent(type, data);
      if (!event) return;
      if (type === 'progress') {
        const bucket = event.total ? Math.floor(event.done * 10 / event.total) : 0;
        if (bucket === lastProgress) return;
        lastProgress = bucket;
      }
      if (run.events.length >= MAX_EVENTS) {
        if (type !== 'done' && type !== 'error') return;
        run.events.pop(); // reserve the end of a long run for terminal events
      }
      run.events.push(event);
      try { save(file, run); } catch { /* archive failure is non-fatal */ }
    },
    finish(status) {
      run.status = ['done', 'failed', 'stopped'].includes(status) ? status : 'interrupted';
      try { save(file, run); } catch { /* archive failure is non-fatal */ }
      liveRuns.delete(id);
    },
  };
}

export function readScanRuns() {
  return files().slice(0, MAX_RUNS).flatMap((file) => {
    try {
      const data = JSON.parse(readFileSync(join(DIR, file), 'utf8'));
      if (!data || typeof data !== 'object' || !Array.isArray(data.events)) return [];
      // Re-project even disk data: never serve arbitrary fields from a
      // damaged/legacy file. A process restart leaves running -> interrupted.
      return [{
        id: file.slice(14, -5), startedAt: typeof data.startedAt === 'string' &&
          /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(data.startedAt) ? data.startedAt : '',
        source: SOURCE.has(data.source) ? data.source : 'both', dryRun: data.dryRun === true,
        status: data.status === 'running' ? (liveRuns.has(file.slice(14, -5)) ? 'running' : 'interrupted') :
          (['done', 'failed', 'stopped', 'interrupted'].includes(data.status) ? data.status : 'interrupted'),
        events: data.events.slice(0, MAX_EVENTS).map((e) => safeEvent(e?.type, e)).filter(Boolean),
      }];
    } catch { return []; }
  });
}
