'use strict';

const CSRF_HEADER = { 'X-Requested-With': 'cua-hub-admin', 'Content-Type': 'application/json' };
const $ = (id) => document.getElementById(id);

function toast(msg) {
  const el = $('status');
  el.textContent = msg;
  el.classList.add('show');
  setTimeout(() => el.classList.remove('show'), 2500);
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    credentials: 'same-origin',
    headers: opts.method && opts.method !== 'GET' ? CSRF_HEADER : {},
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

function mcpUrl(secret) {
  const base = location.href.replace(/\/admin\/?.*$/, '');
  return `${base}/mcp/${secret}`;
}

function makeBadge(text, cls) {
  const span = document.createElement('span');
  span.className = `badge ${cls}`;
  span.textContent = text;
  return span;
}

function makeBtn(text, cls, onClick) {
  const b = document.createElement('button');
  b.type = 'button';
  if (cls) b.className = cls;
  b.textContent = text;
  b.addEventListener('click', onClick);
  return b;
}

async function loadMachines(check = false) {
  const data = await api(`api/machines${check ? '?check=1' : ''}`);
  const body = $('machines-body');
  body.textContent = '';
  $('machines-empty').hidden = data.machines.length > 0;
  for (const m of data.machines) {
    const tr = document.createElement('tr');
    const tdName = document.createElement('td');
    tdName.textContent = m.name;
    const tdUrl = document.createElement('td');
    tdUrl.className = 'mono';
    tdUrl.textContent = m.url;
    const tdEn = document.createElement('td');
    tdEn.appendChild(makeBadge(m.enabled ? '有効' : '無効', m.enabled ? 'ok' : 'off'));
    const tdOn = document.createElement('td');
    if (check) {
      tdOn.appendChild(makeBadge(m.online ? `online (${m.driver_version || '?'})` : 'offline', m.online ? 'ok' : 'off'));
    } else {
      tdOn.textContent = '-';
    }
    const tdNote = document.createElement('td');
    tdNote.textContent = m.note || '';
    const tdOps = document.createElement('td');
    tdOps.className = 'btn-row';
    tdOps.appendChild(makeBtn('編集', '', () => openMachineEdit(m)));
    tdOps.appendChild(makeBtn(m.enabled ? '無効化' : '有効化', '', async () => {
      await api(`api/machines/${m.id}/update`, { method: 'POST', body: JSON.stringify({ enabled: !m.enabled }) });
      await loadMachines(check);
      toast('マシン状態を更新しました');
    }));
    tdOps.appendChild(makeBtn('削除', 'danger', async () => {
      if (!confirm(`マシン "${m.name}" を削除しますか？`)) return;
      await api(`api/machines/${m.id}/delete`, { method: 'POST', body: '{}' });
      await loadMachines(check);
      toast('マシンを削除しました');
    }));
    tr.append(tdName, tdUrl, tdEn, tdOn, tdNote, tdOps);
    body.appendChild(tr);
  }
}

async function loadTokens() {
  const data = await api('api/tokens');
  const body = $('tokens-body');
  body.textContent = '';
  $('tokens-empty').hidden = data.tokens.length > 0;
  for (const t of data.tokens) {
    const tr = document.createElement('tr');
    const tdId = document.createElement('td');
    tdId.textContent = String(t.id);
    const tdOwner = document.createElement('td');
    tdOwner.textContent = t.owner;
    if (t.note) {
      const noteEl = document.createElement('div');
      noteEl.className = 'muted';
      noteEl.textContent = t.note;
      tdOwner.appendChild(noteEl);
    }
    const tdRole = document.createElement('td');
    tdRole.appendChild(makeBadge(t.read_only ? '読取専用' : 'フル操作', t.read_only ? 'ro' : 'ok'));
    const tdAllowed = document.createElement('td');
    tdAllowed.textContent = t.allowed_machines ? t.allowed_machines.join(', ') : '全台 (*)';
    const tdEn = document.createElement('td');
    tdEn.appendChild(makeBadge(t.enabled ? '有効' : '無効', t.enabled ? 'ok' : 'off'));
    const tdLast = document.createElement('td');
    tdLast.textContent = t.last_used_at || '-';
    const tdOps = document.createElement('td');
    tdOps.className = 'btn-row';
    tdOps.appendChild(makeBtn('URL コピー', '', async () => {
      await navigator.clipboard.writeText(mcpUrl(t.secret));
      toast('コネクタ URL をコピーしました');
    }));
    tdOps.appendChild(makeBtn('編集', '', () => openTokenEdit(t)));
    tdOps.appendChild(makeBtn(t.enabled ? '無効化' : '有効化', '', async () => {
      await api(`api/tokens/${t.id}/update`, { method: 'POST', body: JSON.stringify({ enabled: !t.enabled }) });
      await loadTokens();
      toast('トークン状態を更新しました');
    }));
    tdOps.appendChild(makeBtn('削除', 'danger', async () => {
      if (!confirm(`トークン "${t.owner}" (ID:${t.id}) を削除しますか？`)) return;
      await api(`api/tokens/${t.id}/delete`, { method: 'POST', body: '{}' });
      await loadTokens();
      toast('トークンを削除しました');
    }));
    tr.append(tdId, tdOwner, tdRole, tdAllowed, tdEn, tdLast, tdOps);
    body.appendChild(tr);
  }
}

async function loadAudit() {
  const qs = new URLSearchParams();
  const m = $('audit-machine').value.trim();
  const o = $('audit-owner').value.trim();
  const ok = $('audit-ok').value;
  if (m) qs.set('machine', m);
  if (o) qs.set('owner', o);
  if (ok) qs.set('ok', ok);
  const data = await api(`api/audit?${qs.toString()}`);
  const body = $('audit-body');
  body.textContent = '';
  $('audit-empty').hidden = data.logs.length > 0;
  for (const l of data.logs) {
    const tr = document.createElement('tr');
    const cells = [
      l.ts,
      l.token_owner || '-',
      l.remote_ip,
      l.machine || '-',
      l.tool,
    ];
    for (const c of cells) {
      const td = document.createElement('td');
      td.textContent = c;
      tr.appendChild(td);
    }
    const tdOk = document.createElement('td');
    tdOk.appendChild(makeBadge(l.ok ? 'OK' : 'NG', l.ok ? 'ok' : 'off'));
    const tdMs = document.createElement('td');
    tdMs.textContent = `${l.duration_ms}ms`;
    const tdSum = document.createElement('td');
    tdSum.className = 'mono';
    tdSum.textContent = l.summary || '';
    tr.append(tdOk, tdMs, tdSum);
    body.appendChild(tr);
  }
}

async function init() {
  const sess = await api('api/session');
  $('loading').hidden = true;
  if (!sess.logged_in) {
    $('login-view').hidden = false;
    $('not-configured').hidden = sess.configured;
    return;
  }
  $('logout').hidden = false;
  $('admin-view').hidden = false;
  await Promise.all([loadMachines(false), loadTokens(), loadAudit()]);
}

document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach((p) => { p.hidden = true; });
    btn.classList.add('active');
    $(`tab-${btn.dataset.tab}`).hidden = false;
    if (btn.dataset.tab === 'audit') loadAudit();
  });
});

$('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('login-error').textContent = '';
  try {
    await api('api/login', {
      method: 'POST',
      body: JSON.stringify({ username: $('username').value, password: $('password').value }),
    });
    location.reload();
  } catch (err) {
    $('login-error').textContent = err.message;
  }
});

$('logout').addEventListener('click', async () => {
  await api('api/logout', { method: 'POST', body: '{}' });
  location.reload();
});

$('machine-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('machine-error').textContent = '';
  try {
    await api('api/machines', {
      method: 'POST',
      body: JSON.stringify({
        name: $('m-name').value,
        url: $('m-url').value,
        secret: $('m-secret').value,
        note: $('m-note').value,
      }),
    });
    e.target.reset();
    await loadMachines(true);
    toast('マシンを追加しました');
  } catch (err) {
    $('machine-error').textContent = err.message;
  }
});

$('check-machines').addEventListener('click', () => loadMachines(true));
$('refresh-tools').addEventListener('click', async () => {
  const res = await api('api/tools/refresh', { method: 'POST', body: '{}' });
  toast(`ツール定義を更新しました（${res.count} 件）`);
});

$('token-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('token-error').textContent = '';
  try {
    const rawAllowed = $('t-allowed').value.trim();
    const allowed = rawAllowed ? rawAllowed.split(',').map((s) => s.trim()).filter(Boolean) : null;
    const res = await api('api/tokens', {
      method: 'POST',
      body: JSON.stringify({
        owner: $('t-owner').value,
        allowed_machines: allowed,
        read_only: $('t-ro').checked,
        note: $('t-note').value,
      }),
    });
    $('issued-box').hidden = false;
    $('issued-url').value = mcpUrl(res.secret);
    $('issued-secret').value = res.secret;
    e.target.reset();
    await loadTokens();
    toast('トークンを発行しました');
  } catch (err) {
    $('token-error').textContent = err.message;
  }
});

$('reload-tokens').addEventListener('click', loadTokens);
$('reload-audit').addEventListener('click', loadAudit);

document.querySelectorAll('[data-copy]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    const target = $(btn.dataset.copy);
    await navigator.clipboard.writeText(target.value);
    toast('コピーしました');
  });
});

let editingMachineId = null;
let editingTokenId = null;

function openMachineEdit(m) {
  editingMachineId = m.id;
  $('me-name-label').textContent = m.name;
  $('me-url').value = m.url;
  $('me-secret').value = '';
  $('me-note').value = m.note || '';
  $('me-error').textContent = '';
  $('machine-edit-dialog').showModal();
}

function openTokenEdit(t) {
  editingTokenId = t.id;
  $('te-owner').value = t.owner;
  $('te-allowed').value = t.allowed_machines ? t.allowed_machines.join(', ') : '';
  $('te-note').value = t.note || '';
  $('te-ro').checked = Boolean(t.read_only);
  $('te-error').textContent = '';
  $('token-edit-dialog').showModal();
}

$('me-cancel').addEventListener('click', () => $('machine-edit-dialog').close());
$('te-cancel').addEventListener('click', () => $('token-edit-dialog').close());

$('machine-edit-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('me-error').textContent = '';
  try {
    await api(`api/machines/${editingMachineId}/update`, {
      method: 'POST',
      body: JSON.stringify({
        url: $('me-url').value,
        secret: $('me-secret').value,
        note: $('me-note').value,
      }),
    });
    $('machine-edit-dialog').close();
    await loadMachines(false);
    toast('マシンを更新しました');
  } catch (err) {
    $('me-error').textContent = err.message;
  }
});

$('token-edit-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('te-error').textContent = '';
  try {
    const rawAllowed = $('te-allowed').value.trim();
    const allowed = rawAllowed ? rawAllowed.split(',').map((s) => s.trim()).filter(Boolean) : null;
    await api(`api/tokens/${editingTokenId}/update`, {
      method: 'POST',
      body: JSON.stringify({
        owner: $('te-owner').value,
        allowed_machines: allowed,
        note: $('te-note').value,
        read_only: $('te-ro').checked,
      }),
    });
    $('token-edit-dialog').close();
    await loadTokens();
    toast('トークンを更新しました');
  } catch (err) {
    $('te-error').textContent = err.message;
  }
});

init();
