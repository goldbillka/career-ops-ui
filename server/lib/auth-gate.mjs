import { createHash, timingSafeEqual } from 'node:crypto';
import { hostnameOf } from './request-guard.mjs';
import { isLoopbackHost } from './security.mjs';

// Browser HTTP Basic works for the SPA's native EventSource as well as fetch;
// API clients may use Bearer. No credential is ever carried in a URL or asset.
const REALM = 'career-ops-ui';
const BASIC_USER = 'career-ops';
const MIN_TOKEN_LENGTH = 32;
const MAX_AUTH_HEADER = 4096;

export function validToken(token) {
  return typeof token === 'string' && token.length >= MIN_TOKEN_LENGTH
    && token.length <= 2048 && /^[\x21-\x7e]+$/.test(token);
}

// An empty WEB_UI_AUTH_TOKEN (a blank line in .env) means unset, not opt-in.
function normalizeToken(token) {
  return typeof token === 'string' && token.trim() === '' ? undefined : token;
}

/**
 * Why this configuration cannot serve, or null when it can. A non-loopback bind
 * needs a valid token; a token that is set must be valid wherever it is set.
 * @returns {null | { fatal: boolean, message: string }}
 */
export function authConfigProblem({ bindHost = '127.0.0.1', token } = {}) {
  const t = normalizeToken(token);
  if (t !== undefined && !validToken(t)) {
    return { fatal: !isLoopbackHost(bindHost),
      message: 'WEB_UI_AUTH_TOKEN is set but invalid: it needs 32-2048 printable ASCII characters (e.g. `openssl rand -hex 32`). ' };
  }
  if (t === undefined && !isLoopbackHost(bindHost)) {
    return { fatal: true,
      message: `HOST=${bindHost} is not loopback, so WEB_UI_AUTH_TOKEN is required (see docs/AUTH-DEPLOYMENT.md). Refusing to start.` };
  }
  return null;
}

const PRIVATE_CACHE = 'private, no-store';

// Once a response is gated, no later middleware may weaken its caching: a
// shared cache must never store a page or API body that sat behind the gate.
function pinPrivateCache(res) {
  const setHeader = res.setHeader;
  res.setHeader = function pinned(name, value) {
    if (String(name).toLowerCase() === 'cache-control') value = PRIVATE_CACHE;
    return setHeader.call(this, name, value);
  };
  // SSE routes pass Cache-Control straight to writeHead, which skips setHeader.
  const writeHead = res.writeHead;
  res.writeHead = function pinnedHead(...args) {
    const headers = args.find((a, i) => i > 0 && a && typeof a === 'object' && !Array.isArray(a));
    if (headers) {
      for (const key of Object.keys(headers)) {
        if (key.toLowerCase() === 'cache-control') headers[key] = PRIVATE_CACHE;
      }
    }
    return writeHead.apply(this, args);
  };
  res.setHeader('Cache-Control', PRIVATE_CACHE);
}

function submittedToken(header) {
  if (typeof header !== 'string' || header.length > MAX_AUTH_HEADER) return null;
  const bearer = /^Bearer ([\x21-\x7e]+)$/i.exec(header);
  if (bearer) return bearer[1];
  const basic = /^Basic ([A-Za-z0-9+/]+={0,2})$/i.exec(header);
  if (!basic) return null;
  const decoded = Buffer.from(basic[1], 'base64');
  if (decoded.toString('base64') !== basic[1]) return null;
  const text = decoded.toString('utf8');
  if (!text.startsWith(`${BASIC_USER}:`)) return null;
  return text.slice(BASIC_USER.length + 1);
}

export function authGate({ bindHost = '127.0.0.1', token: rawToken } = {}) {
  const token = normalizeToken(rawToken);
  // Snapshot configuration at app creation: a later /api/config edit cannot
  // turn off the gate on an already listening non-loopback socket.
  const configured = validToken(token);
  const expected = configured ? createHash('sha256').update(token).digest() : null;
  const declaredExposed = !isLoopbackHost(bindHost);
  return function requireAuth(req, res, next) {
    // A TLS proxy may connect to the loopback socket while forwarding a
    // public Host. Treat that as exposed too; do not infer trust solely from
    // the socket address. The Host allowlist runs before this middleware.
    const exposed = declaredExposed || !isLoopbackHost(req.socket.localAddress)
      || !isLoopbackHost(hostnameOf(req.headers.host));
    const protectedApp = exposed || token !== undefined;
    if (!protectedApp) return next();
    pinPrivateCache(res);
    // Public liveness only. /api/health contains user-specific diagnostics.
    // Express routing is non-strict, so /api/ping/ reaches the same handler.
    if ((req.method === 'GET' || req.method === 'HEAD') && /^\/api\/ping\/?$/i.test(req.path)) return next();
    if (!configured) return res.status(503).json({ error: 'authentication not configured' });
    const supplied = submittedToken(req.headers.authorization);
    if (supplied !== null) {
      const digest = createHash('sha256').update(supplied).digest();
      if (timingSafeEqual(digest, expected)) {
        return next();
      }
    }
    res.setHeader('WWW-Authenticate', `Basic realm="${REALM}", charset="UTF-8"`);
    return res.status(401).json({ error: 'authentication required' });
  };
}
