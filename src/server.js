'use strict';

const crypto = require('crypto');
const express = require('express');
const fs = require('fs');
const http = require('http');
const httpProxy = require('http-proxy');
const path = require('path');
const { spawn } = require('child_process');

const PORT = Number(process.env.PORT || 8080);
const GATEWAY_HOST = process.env.ZEROCLAW_GATEWAY_HOST || '127.0.0.1';
const GATEWAY_PORT = Number(process.env.ZEROCLAW_GATEWAY_PORT || 18789);
const DEFAULT_WORKSPACE = process.env.ZEROCLAW_WORKSPACE_DIR || '/data/workspace';
const HOME_DIR = process.env.HOME || '/data';
const SETUP_PASSWORD = process.env.SETUP_PASSWORD;
const SESSION_COOKIE = 'setup_auth';
const SESSION_TTL_SECONDS = 60 * 60 * 12;
const AUTH_WINDOW_MS = 15 * 60 * 1000;
const AUTH_MAX_ATTEMPTS = 8;
const SETUP_COMMAND_TIMEOUT_MS = 2 * 60 * 1000;
const PROXY_TIMEOUT_MS = Number(process.env.PROXY_TIMEOUT_MS || 30000);
const REQUEST_TIMEOUT_MS = Number(process.env.REQUEST_TIMEOUT_MS || 20000);
const HEADERS_TIMEOUT_MS = Number(process.env.HEADERS_TIMEOUT_MS || 25000);
const KEEP_ALIVE_TIMEOUT_MS = Number(process.env.KEEP_ALIVE_TIMEOUT_MS || 5000);
const MAX_HEADER_COUNT = Number(process.env.MAX_HEADER_COUNT || 100);
const MAX_URL_LENGTH = Number(process.env.MAX_URL_LENGTH || 2048);
const SETUP_LOCK_AFTER_SUCCESS = String(process.env.SETUP_LOCK_AFTER_SUCCESS || 'true').toLowerCase() !== 'false';
const SETUP_LOCK_FILE = process.env.SETUP_LOCK_FILE || path.join(HOME_DIR, '.zeroclaw', 'setup.lock');

process.env.HOME = HOME_DIR;

if (!SETUP_PASSWORD) {
  console.error('Missing required environment variable: SETUP_PASSWORD');
  process.exit(1);
}

if (SETUP_PASSWORD.length < 12) {
  console.error('SETUP_PASSWORD must be at least 12 characters');
  process.exit(1);
}

fs.mkdirSync(HOME_DIR, { recursive: true });
fs.mkdirSync(DEFAULT_WORKSPACE, { recursive: true });
fs.mkdirSync(path.join(HOME_DIR, '.zeroclaw'), { recursive: true });

let gatewayProcess = null;
let setupInProgress = false;
const authAttempts = new Map();

let gatewayState = {
  running: false,
  pid: null,
  lastStartedAt: null,
  lastExitCode: null,
  lastSignal: null,
  lastError: null
};

function auditLog(event, details = {}) {
  const payload = {
    ts: new Date().toISOString(),
    event,
    ...details
  };
  console.log(`[audit] ${JSON.stringify(payload)}`);
}

function parseCookies(rawCookie) {
  const cookies = {};
  if (!rawCookie) {
    return cookies;
  }

  for (const part of rawCookie.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) {
      continue;
    }

    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    try {
      cookies[key] = decodeURIComponent(value);
    } catch {
      cookies[key] = value;
    }
  }

  return cookies;
}

function safeEquals(a, b) {
  const aBuf = Buffer.from(a, 'utf8');
  const bBuf = Buffer.from(b, 'utf8');
  if (aBuf.length !== bBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function signSession(exp) {
  return crypto.createHmac('sha256', SETUP_PASSWORD).update(exp).digest('hex');
}

function createSessionToken() {
  const exp = String(Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS);
  const sig = signSession(exp);
  return `${exp}.${sig}`;
}

function requestProto(req) {
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return forwardedProto || 'http';
}

function hasForwardedProto(req) {
  return Boolean(String(req.headers['x-forwarded-proto'] || '').trim());
}

function cookieSecure(req) {
  const force = String(process.env.COOKIE_SECURE || '').toLowerCase();
  if (force === 'true') {
    return true;
  }
  if (force === 'false') {
    return false;
  }
  return requestProto(req) === 'https';
}

function requestHost(req) {
  return String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim().toLowerCase();
}

function sameOrigin(req) {
  const origin = String(req.headers.origin || '').trim();
  if (!origin) {
    return true;
  }

  let parsed;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }

  const expectedHost = requestHost(req);
  if (!expectedHost) {
    return false;
  }

  if (parsed.host.toLowerCase() !== expectedHost) {
    return false;
  }

  if (hasForwardedProto(req)) {
    const expectedProto = requestProto(req);
    return parsed.protocol === `${expectedProto}:`;
  }

  return true;
}

function sanitizeText(text, secrets) {
  let out = String(text || '');
  for (const secret of secrets) {
    if (!secret) {
      continue;
    }
    out = out.split(secret).join('[REDACTED]');
  }
  return out;
}

function clientIp(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return forwarded || req.socket.remoteAddress || 'unknown';
}

function rateLimitStatus(ip) {
  const now = Date.now();
  const current = authAttempts.get(ip);

  if (!current || current.resetAt <= now) {
    const next = { count: 0, resetAt: now + AUTH_WINDOW_MS };
    authAttempts.set(ip, next);
    return next;
  }

  return current;
}

function isAuthorized(req) {
  const cookies = parseCookies(req.headers.cookie || '');
  const token = cookies[SESSION_COOKIE];
  if (!token || !token.includes('.')) {
    return false;
  }

  const [exp, sig] = token.split('.', 2);
  const expNum = Number(exp);
  if (!Number.isFinite(expNum) || expNum < Math.floor(Date.now() / 1000)) {
    return false;
  }

  const expectedSig = signSession(exp);
  return safeEquals(sig, expectedSig);
}

function requireAuth(req, res, next) {
  if (!isAuthorized(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }
  return next();
}

function requireSameOrigin(req, res, next) {
  if (!sameOrigin(req)) {
    auditLog('setup.origin_rejected', {
      ip: clientIp(req),
      method: req.method,
      path: req.path
    });
    return res.status(403).json({ ok: false, error: 'Origin check failed' });
  }
  return next();
}

function validateWorkspace(inputPath) {
  const workspace = path.resolve(String(inputPath || DEFAULT_WORKSPACE).trim());
  if (!(workspace === '/data' || workspace.startsWith('/data/'))) {
    return { ok: false, error: 'workspace must be under /data' };
  }
  return { ok: true, workspace };
}

function isSetupLocked() {
  return SETUP_LOCK_AFTER_SUCCESS && fs.existsSync(SETUP_LOCK_FILE);
}

function writeSetupLock(provider, workspace) {
  if (!SETUP_LOCK_AFTER_SUCCESS) {
    return;
  }

  const payload = {
    lockedAt: new Date().toISOString(),
    provider,
    workspace
  };
  fs.mkdirSync(path.dirname(SETUP_LOCK_FILE), { recursive: true });
  fs.writeFileSync(SETUP_LOCK_FILE, `${JSON.stringify(payload)}\n`, { mode: 0o600 });
}

function runCommand(command, args, secrets) {
  return new Promise((resolve) => {
    let settled = false;
    const child = spawn(command, args, {
      env: process.env,
      stdio: ['ignore', 'pipe', 'pipe']
    });

    let stdout = '';
    let stderr = '';
    let timedOut = false;

    const timeout = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, SETUP_COMMAND_TIMEOUT_MS);

    child.stdout.on('data', (chunk) => {
      stdout += chunk.toString();
    });

    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString();
    });

    child.on('error', (err) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timeout);
      resolve({
        code: 1,
        stdout: sanitizeText(stdout, secrets).trim(),
        stderr: sanitizeText(`${stderr}\n${String(err.message || err)}`, secrets).trim()
      });
    });

    child.on('close', (code) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timeout);
      const timeoutText = timedOut ? '\nCommand timed out.' : '';
      const exitCode = Number.isInteger(code) ? code : 1;
      resolve({
        code: exitCode,
        stdout: sanitizeText(stdout, secrets).trim(),
        stderr: sanitizeText(`${stderr}${timeoutText}`, secrets).trim()
      });
    });
  });
}

function startGateway() {
  if (gatewayProcess) {
    return;
  }

  const args = ['gateway', '--host', GATEWAY_HOST, '--port', String(GATEWAY_PORT)];
  gatewayProcess = spawn('zeroclaw', args, {
    env: process.env,
    stdio: ['ignore', 'pipe', 'pipe']
  });

  gatewayState.running = true;
  gatewayState.pid = gatewayProcess.pid;
  gatewayState.lastStartedAt = new Date().toISOString();
  gatewayState.lastError = null;

  gatewayProcess.stdout.on('data', (chunk) => {
    process.stdout.write(`[gateway] ${chunk}`);
  });

  gatewayProcess.stderr.on('data', (chunk) => {
    process.stderr.write(`[gateway] ${chunk}`);
  });

  gatewayProcess.on('error', (err) => {
    gatewayState.lastError = String(err.message || err);
    auditLog('gateway.error', { error: gatewayState.lastError });
  });

  gatewayProcess.on('exit', (code, signal) => {
    gatewayState.running = false;
    gatewayState.pid = null;
    gatewayState.lastExitCode = code;
    gatewayState.lastSignal = signal;
    gatewayProcess = null;
    auditLog('gateway.exit', { code, signal });
  });

  auditLog('gateway.start', { pid: gatewayState.pid, host: GATEWAY_HOST, port: GATEWAY_PORT });
}

function stopGateway() {
  return new Promise((resolve) => {
    if (!gatewayProcess) {
      resolve();
      return;
    }

    const proc = gatewayProcess;
    const timeout = setTimeout(() => {
      if (proc.exitCode === null) {
        proc.kill('SIGKILL');
      }
    }, 5000);

    proc.once('exit', () => {
      clearTimeout(timeout);
      resolve();
    });

    proc.kill('SIGTERM');
  });
}

async function restartGateway() {
  await stopGateway();
  startGateway();
  auditLog('gateway.restart');
}

function publicGatewayState(req) {
  const authorized = isAuthorized(req);
  if (!authorized) {
    return {
      running: gatewayState.running,
      lastStartedAt: gatewayState.lastStartedAt,
      lastExitCode: gatewayState.lastExitCode
    };
  }

  return {
    host: GATEWAY_HOST,
    port: GATEWAY_PORT,
    running: gatewayState.running,
    lastStartedAt: gatewayState.lastStartedAt,
    lastExitCode: gatewayState.lastExitCode,
    lastSignal: gatewayState.lastSignal,
    lastError: gatewayState.lastError
  };
}

const app = express();
const proxy = httpProxy.createProxyServer({
  target: `http://${GATEWAY_HOST}:${GATEWAY_PORT}`,
  ws: true,
  xfwd: true,
  proxyTimeout: PROXY_TIMEOUT_MS,
  timeout: PROXY_TIMEOUT_MS
});

app.disable('x-powered-by');

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Content-Security-Policy', "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
  next();
});

app.use(express.json({ limit: '256kb' }));
app.use((req, res, next) => {
  if (req.originalUrl && req.originalUrl.length > MAX_URL_LENGTH) {
    return res.status(414).json({ ok: false, error: 'URI too long' });
  }
  if (req.method === 'TRACE' || req.method === 'TRACK' || req.method === 'CONNECT') {
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }
  return next();
});

proxy.on('error', (_err, _req, res) => {
  if (res && !res.headersSent) {
    res.writeHead(502, { 'Content-Type': 'application/json' });
  }
  if (res && !res.writableEnded) {
    res.end(JSON.stringify({ ok: false, error: 'Gateway unavailable. Complete setup at /setup.' }));
  }
});

app.get('/healthz', (_req, res) => {
  const gatewayReady = gatewayState.running;
  res.status(gatewayReady ? 200 : 503).json({
    ok: gatewayReady,
    wrapper: 'ok',
    gateway: {
      running: gatewayState.running,
      lastStartedAt: gatewayState.lastStartedAt,
      lastExitCode: gatewayState.lastExitCode,
      lastError: gatewayState.lastError
    }
  });
});

app.get('/setup', (_req, res) => {
  res.sendFile(path.join(__dirname, 'setup.html'));
});

app.get('/setup.css', (_req, res) => {
  res.sendFile(path.join(__dirname, 'setup.css'));
});

app.get('/setup.js', (_req, res) => {
  res.sendFile(path.join(__dirname, 'setup.js'));
});

app.get('/setup/status', (req, res) => {
  res.json({
    ok: true,
    authorized: isAuthorized(req),
    setupInProgress,
    setupLocked: isSetupLocked(),
    gateway: publicGatewayState(req)
  });
});

app.post('/setup/auth', requireSameOrigin, (req, res) => {
  if (isSetupLocked()) {
    return res.status(423).json({ ok: false, error: 'Setup is locked after initial success' });
  }

  const ip = clientIp(req);
  const state = rateLimitStatus(ip);
  const now = Date.now();

  if (state.count >= AUTH_MAX_ATTEMPTS && state.resetAt > now) {
    auditLog('setup.auth_rate_limited', { ip });
    return res.status(429).json({
      ok: false,
      error: 'Too many login attempts. Try again later.',
      retryAfterSeconds: Math.ceil((state.resetAt - now) / 1000)
    });
  }

  const password = String(req.body && req.body.password ? req.body.password : '');
  if (!safeEquals(password, SETUP_PASSWORD)) {
    state.count += 1;
    auditLog('setup.auth_failed', { ip });
    return res.status(401).json({ ok: false, error: 'Invalid password' });
  }

  authAttempts.delete(ip);
  const token = createSessionToken();
  const secure = cookieSecure(req);

  const cookieParts = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'Path=/setup',
    'SameSite=Strict',
    `Max-Age=${SESSION_TTL_SECONDS}`
  ];

  if (secure) {
    cookieParts.push('Secure');
  }

  res.setHeader('Set-Cookie', cookieParts.join('; '));
  auditLog('setup.auth_success', { ip });
  return res.json({ ok: true });
});

app.post('/setup/logout', requireSameOrigin, (_req, res) => {
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; HttpOnly; Path=/setup; SameSite=Strict; Max-Age=0`);
  res.json({ ok: true });
});

app.post('/setup/run', requireSameOrigin, requireAuth, async (req, res) => {
  if (isSetupLocked()) {
    return res.status(423).json({ ok: false, error: 'Setup is locked after initial success' });
  }

  if (setupInProgress) {
    return res.status(409).json({ ok: false, error: 'Setup is already running' });
  }

  const provider = String(req.body && req.body.provider ? req.body.provider : '').trim();
  const apiKey = String(req.body && req.body.apiKey ? req.body.apiKey : '').trim();
  const model = String(req.body && req.body.model ? req.body.model : '').trim();
  const workspaceInput = String(req.body && req.body.workspace ? req.body.workspace : DEFAULT_WORKSPACE).trim();

  if (!/^[a-z0-9._-]{2,40}$/i.test(provider)) {
    return res.status(400).json({ ok: false, error: 'provider format is invalid' });
  }

  if (!apiKey || apiKey.length < 8) {
    return res.status(400).json({ ok: false, error: 'apiKey is required' });
  }

  if (model.length > 200) {
    return res.status(400).json({ ok: false, error: 'model is too long' });
  }

  const workspaceResult = validateWorkspace(workspaceInput);
  if (!workspaceResult.ok) {
    auditLog('setup.run_rejected', { reason: workspaceResult.error, ip: clientIp(req) });
    return res.status(400).json({ ok: false, error: workspaceResult.error });
  }

  const workspace = workspaceResult.workspace;
  fs.mkdirSync(workspace, { recursive: true });

  const args = [
    'setup',
    '--provider',
    provider,
    '--api-key',
    apiKey,
    '--workspace',
    workspace,
    '--gateway-host',
    GATEWAY_HOST,
    '--gateway-port',
    String(GATEWAY_PORT),
    '--no-start-gateway'
  ];

  if (model) {
    args.push('--model', model);
  }

  setupInProgress = true;
  auditLog('setup.run_started', { ip: clientIp(req), provider, workspace });
  const result = await runCommand('zeroclaw', args, [apiKey]);
  setupInProgress = false;

  if (result.code !== 0) {
    auditLog('setup.run_failed', { ip: clientIp(req), provider, code: result.code });
    return res.status(400).json({
      ok: false,
      error: 'ZeroClaw setup failed',
      details: result.stderr || result.stdout || 'Unknown error'
    });
  }

  writeSetupLock(provider, workspace);
  await restartGateway();
  auditLog('setup.run_succeeded', { ip: clientIp(req), provider, workspace, lockEnabled: SETUP_LOCK_AFTER_SUCCESS });

  return res.json({
    ok: true,
    message: 'Setup complete. Gateway restarted.',
    output: result.stdout || 'Setup completed.'
  });
});

app.use((req, res) => {
  proxy.web(req, res);
});

const server = http.createServer(app);
server.requestTimeout = REQUEST_TIMEOUT_MS;
server.headersTimeout = HEADERS_TIMEOUT_MS;
server.keepAliveTimeout = KEEP_ALIVE_TIMEOUT_MS;
server.maxHeadersCount = MAX_HEADER_COUNT;

server.on('upgrade', (req, socket, head) => {
  if (req.url && (req.url.startsWith('/setup') || req.url.startsWith('/healthz'))) {
    socket.destroy();
    return;
  }
  proxy.ws(req, socket, head);
});

let shuttingDown = false;

const shutdown = async () => {
  if (shuttingDown) {
    return;
  }
  shuttingDown = true;

  const forceExit = setTimeout(() => {
    process.exit(1);
  }, 8000);

  await stopGateway();
  server.close(() => {
    clearTimeout(forceExit);
    process.exit(0);
  });
};

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

startGateway();

server.listen(PORT, '0.0.0.0', () => {
  console.log(`Wrapper listening on 0.0.0.0:${PORT}`);
  console.log(`Proxy target is http://${GATEWAY_HOST}:${GATEWAY_PORT}`);
});
