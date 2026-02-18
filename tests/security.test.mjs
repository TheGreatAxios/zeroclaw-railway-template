import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import test from 'node:test';
import assert from 'node:assert/strict';

const SERVER_START_TIMEOUT_MS = 8000;

function waitForServerStart(child) {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('server start timeout')), SERVER_START_TIMEOUT_MS);
    const onData = (chunk) => {
      if (String(chunk).includes('Wrapper listening on')) {
        cleanup();
        resolve();
      }
    };
    const onExit = (code) => {
      cleanup();
      reject(new Error(`server exited early with code ${code}`));
    };
    const cleanup = () => {
      clearTimeout(timeout);
      child.stdout.off('data', onData);
      child.off('exit', onExit);
    };

    child.stdout.on('data', onData);
    child.on('exit', onExit);
  });
}

function startServer(env) {
  const child = spawn('node', ['src/server.js'], {
    cwd: process.cwd(),
    env: { ...process.env, ...env },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  return child;
}

async function stopServer(child) {
  if (!child || child.exitCode !== null) {
    return;
  }

  child.kill('SIGTERM');
  await new Promise((resolve) => {
    const timeout = setTimeout(resolve, 3000);
    child.on('exit', () => {
      clearTimeout(timeout);
      resolve();
    });
  });
}

function randomPort() {
  return 31000 + Math.floor(Math.random() * 2000);
}

test('rejects weak setup password at startup', async () => {
  const port = randomPort();
  const child = startServer({
    PORT: String(port),
    SETUP_PASSWORD: 'short',
    HOME: path.join(os.tmpdir(), 'zeroclaw-test-weak-pass'),
    ZEROCLAW_WORKSPACE_DIR: path.join(os.tmpdir(), 'zeroclaw-test-weak-pass', 'workspace')
  });

  const exitCode = await new Promise((resolve) => child.on('exit', resolve));
  assert.equal(exitCode, 1);
});

test('enforces setup lock-after-success', async () => {
  const port = randomPort();
  const tempHome = await mkdtemp(path.join(os.tmpdir(), 'zeroclaw-test-locked-'));
  await mkdir(path.join(tempHome, '.zeroclaw'), { recursive: true });
  await writeFile(path.join(tempHome, '.zeroclaw', 'setup.lock'), '{"locked":true}\n');

  const child = startServer({
    PORT: String(port),
    SETUP_PASSWORD: 'very-secure-password',
    HOME: tempHome,
    SETUP_LOCK_AFTER_SUCCESS: 'true',
    ZEROCLAW_WORKSPACE_DIR: path.join(tempHome, 'workspace')
  });

  try {
    await waitForServerStart(child);
    const res = await fetch(`http://127.0.0.1:${port}/setup/auth`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: `http://127.0.0.1:${port}`
      },
      body: JSON.stringify({ password: 'very-secure-password' })
    });

    assert.equal(res.status, 423);
  } finally {
    await stopServer(child);
    await rm(tempHome, { recursive: true, force: true });
  }
});

test('rejects setup run outside /data workspace', async () => {
  const port = randomPort();
  const tempHome = await mkdtemp(path.join(os.tmpdir(), 'zeroclaw-test-workspace-'));

  const child = startServer({
    PORT: String(port),
    SETUP_PASSWORD: 'very-secure-password',
    HOME: tempHome,
    SETUP_LOCK_AFTER_SUCCESS: 'false',
    ZEROCLAW_WORKSPACE_DIR: path.join(tempHome, 'workspace')
  });

  try {
    await waitForServerStart(child);

    const authRes = await fetch(`http://127.0.0.1:${port}/setup/auth`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: `http://127.0.0.1:${port}`
      },
      body: JSON.stringify({ password: 'very-secure-password' })
    });

    assert.equal(authRes.status, 200);
    const cookie = authRes.headers.get('set-cookie');
    assert.ok(cookie);

    const runRes = await fetch(`http://127.0.0.1:${port}/setup/run`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: `http://127.0.0.1:${port}`,
        cookie
      },
      body: JSON.stringify({
        provider: 'openrouter',
        apiKey: 'sk-test-key-12345',
        workspace: '/tmp/not-allowed'
      })
    });

    assert.equal(runRes.status, 400);
    const payload = await runRes.json();
    assert.equal(payload.error, 'workspace must be under /data');
  } finally {
    await stopServer(child);
    await rm(tempHome, { recursive: true, force: true });
  }
});

test('rejects mismatched origin on setup auth', async () => {
  const port = randomPort();
  const tempHome = await mkdtemp(path.join(os.tmpdir(), 'zeroclaw-test-origin-'));

  const child = startServer({
    PORT: String(port),
    SETUP_PASSWORD: 'very-secure-password',
    HOME: tempHome,
    ZEROCLAW_WORKSPACE_DIR: path.join(tempHome, 'workspace')
  });

  try {
    await waitForServerStart(child);

    const res = await fetch(`http://127.0.0.1:${port}/setup/auth`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'http://malicious.example'
      },
      body: JSON.stringify({ password: 'very-secure-password' })
    });

    assert.equal(res.status, 403);
  } finally {
    await stopServer(child);
    await rm(tempHome, { recursive: true, force: true });
  }
});
