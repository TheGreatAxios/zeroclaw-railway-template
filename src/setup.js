'use strict';

const authForm = document.getElementById('auth-form');
const setupForm = document.getElementById('setup-form');
const statusEl = document.getElementById('status');

async function getStatus() {
  const res = await fetch('/setup/status');
  const data = await res.json();
  statusEl.textContent = JSON.stringify(data, null, 2);
  return data;
}

async function refresh() {
  try {
    const data = await getStatus();
    setupForm.querySelector('button').disabled = !data.authorized;
    if (!data.authorized) {
      statusEl.textContent += '\n\nUnlock setup to run configuration.';
    }
  } catch (err) {
    statusEl.textContent = `Failed to load status: ${err.message}`;
  }
}

authForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(authForm);
  const payload = { password: String(form.get('password') || '') };

  const res = await fetch('/setup/auth', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });

  const data = await res.json();
  if (!res.ok) {
    statusEl.textContent = JSON.stringify(data, null, 2);
    return;
  }

  authForm.reset();
  await refresh();
});

setupForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  const form = new FormData(setupForm);

  const payload = {
    provider: String(form.get('provider') || ''),
    apiKey: String(form.get('apiKey') || ''),
    model: String(form.get('model') || ''),
    workspace: String(form.get('workspace') || '')
  };

  statusEl.textContent = 'Running setup...';

  const res = await fetch('/setup/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });

  const data = await res.json();
  statusEl.textContent = JSON.stringify(data, null, 2);

  if (res.ok) {
    setupForm.reset();
  }

  await refresh();
});

refresh();
setInterval(refresh, 10000);
