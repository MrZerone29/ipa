// ipa web UI: a dependency-free single-page app over the JSON API.

'use strict';

const app = {
  status: null,
  selectedApp: null,
  jobPoll: null,
  openJob: null,
};

// ---- tiny helpers ----------------------------------------------------------

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

function fmtBytes(n) {
  if (!n) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}

function fmtDate(s) {
  if (!s) return '';
  const d = new Date(s);
  if (isNaN(d)) return '';
  return d.toLocaleString();
}

let toastTimer = null;
function toast(msg, kind = '') {
  const t = $('#toast');
  t.textContent = msg;
  t.className = `toast ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), 4500);
}

// API token: only needed when the server was started with one.
const token = new URLSearchParams(location.search).get('token') || '';
if (token) localStorage.setItem('ipa.token', token);
const apiToken = token || localStorage.getItem('ipa.token') || '';

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (apiToken) headers['X-IPA-Token'] = apiToken;
  if (opts.json !== undefined) {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(opts.json);
    delete opts.json;
  }

  const res = await fetch(path, Object.assign({}, opts, { headers }));
  const text = await res.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = { error: text }; }

  if (!res.ok) {
    const err = new Error((body && body.error) || res.statusText);
    err.code = body && body.code;
    err.status = res.status;

    if (err.code === 'auth_code_required' || err.code === 'token_expired') {
      openLogin();
      $('#loginMsg').textContent = 'Session expired: sign in again with a fresh 2FA code.';
    }

    throw err;
  }
  return body;
}

// ---- navigation ------------------------------------------------------------

function showView(name) {
  $$('.tab').forEach((t) => t.classList.toggle('active', t.dataset.view === name));
  $$('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${name}`));

  if (name === 'library') loadFiles();
  if (name === 'jobs') loadJobs();
  if (name === 'settings') refreshCredentialStatus();
}

$$('.tab').forEach((t) => t.addEventListener('click', () => showView(t.dataset.view)));

// ---- status / account ------------------------------------------------------

async function refreshStatus() {
  try {
    app.status = await api('/api/status');
  } catch (e) {
    app.status = null;
  }
  renderAccount();
  renderAbout();
}

function renderAccount() {
  const box = $('#account');
  box.innerHTML = '';
  const acc = app.status && app.status.account;

  if (acc) {
    box.append(
      el('span', { class: 'who', text: `${acc.name || acc.email}${acc.country ? ' · ' + acc.country : ''}` }),
      el('button', { class: 'btn ghost', onclick: logout }, 'Sign out'),
    );
  } else {
    box.append(el('button', { class: 'btn ghost', id: 'loginBtn', onclick: openLogin }, 'Sign in'));
  }
}

function renderAbout() {
  const box = $('#aboutBox');
  if (!box) return;
  box.innerHTML = '';
  if (!app.status) {
    box.append(el('div', { class: 'k', text: 'Server' }), el('div', { class: 'v', text: 'unreachable' }));
    return;
  }
  box.append(
    el('div', { class: 'k', text: 'Version' }),
    el('div', { class: 'v' }, app.status.version, ' ', updateBtn()),
    el('div', { class: 'k', text: 'Data dir' }), el('div', { class: 'v', text: app.status.dataDir }),
    el('div', { class: 'k', text: 'Account' }), el('div', { class: 'v', text: app.status.account ? app.status.account.email : 'signed out' }),
    el('div', { class: 'k', text: 'Jobs' }), el('div', { class: 'v', text: String(app.status.jobs) }),
  );
}

// ---- self update -----------------------------------------------------------

function updateBtn(label = 'Check for updates') {
  return el('button', {
    class: 'btn ghost', id: 'updateBtn', type: 'button',
    onclick: () => checkUpdate(),
  }, label);
}

async function checkUpdate() {
  const btn = $('#updateBtn');
  if (btn) { btn.disabled = true; btn.textContent = 'Checking…'; }

  try {
    const info = await api('/api/update');
    if (!info.available) {
      toast(`ipa ${info.current} is up to date`, 'ok');
      return;
    }
    const ok = confirm(`Update ipa ${info.current} → ${info.latest}?\n\nThe new binary replaces this one; restart ipa afterwards.`);
    if (!ok) return;

    if (btn) btn.textContent = 'Updating…';
    const res = await api('/api/update', { method: 'POST' });
    toast(`Installed ${res.to} (${fmtBytes(res.bytes)}). Restart ipa to use it.`, 'ok');
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    const b = $('#updateBtn');
    if (b) { b.disabled = false; b.textContent = 'Check for updates'; }
  }
}

// ---- login -----------------------------------------------------------------

function openLogin() {
  $('#loginMsg').textContent = '';
  $('#loginForm').reset();
  $('#authCodeRow').classList.add('hidden');
  $('#loginDialog').showModal();
}

$('#loginCancel').addEventListener('click', () => $('#loginDialog').close());

$('#loginForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = $('#loginSubmit');
  const msg = $('#loginMsg');

  btn.disabled = true;
  msg.textContent = 'Signing in…';

  try {
    const res = await api('/api/login', {
      method: 'POST',
      json: {
        email: $('#loginEmail').value.trim(),
        password: $('#loginPassword').value,
        authCode: $('#loginAuthCode').value.trim(),
      },
    });

    if (res.authCodeRequired) {
      $('#authCodeRow').classList.remove('hidden');
      msg.textContent = 'Apple sent a two-factor code. Enter it and sign in again.';
      $('#loginAuthCode').focus();
      return;
    }

    $('#loginDialog').close();
    toast(`Signed in as ${res.email}`, 'ok');
    await refreshStatus();
    if (app.status && app.status.account) showView('store');
  } catch (e) {
    msg.textContent = e.message;
  } finally {
    btn.disabled = false;
  }
});

async function logout() {
  try {
    await api('/api/logout', { method: 'POST' });
    toast('Signed out', 'ok');
  } catch (e) {
    toast(e.message, 'err');
  }
  await refreshStatus();
}

// ---- search ----------------------------------------------------------------

$('#searchForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const term = $('#searchInput').value.trim();
  if (!term) return;

  const list = $('#searchResults');
  list.className = 'list';
  list.innerHTML = '';
  list.append(el('div', { class: 'muted', text: 'Searching…' }));

  try {
    const res = await api(`/api/search?q=${encodeURIComponent(term)}`);
    renderSearchResults(res.results || []);
  } catch (e) {
    list.className = 'list empty';
    list.textContent = e.code === 'not_logged_in' ? 'Sign in first.' : e.message;
  }
});

function renderSearchResults(results) {
  const list = $('#searchResults');
  list.innerHTML = '';

  if (!results.length) {
    list.className = 'list empty';
    list.textContent = 'No results.';
    return;
  }

  list.className = 'list';
  for (const r of results) {
    list.append(el('div', {
      class: 'item',
      onclick: (ev) => selectApp(r, ev.currentTarget),
    },
      el('div', {},
        el('div', { class: 'title', text: r.name }),
        el('div', { class: 'sub', text: `${r.bundleId} · id ${r.id}${r.version ? ' · v' + r.version : ''}` }),
      ),
      el('div', { class: 'right' },
        r.price ? el('span', { class: 'pill warn', text: `$${r.price}` }) : el('span', { class: 'pill ok', text: 'free' }),
      ),
    ));
  }
}

// ---- app detail -------------------------------------------------------------

async function selectApp(r, node) {
  $$('#searchResults .item').forEach((n) => n.classList.remove('selected'));
  if (node) node.classList.add('selected');

  app.selectedApp = r;
  renderAppDetail(r);
  loadVersions(r);
}

function renderAppDetail(r) {
  const box = $('#appDetail');
  box.className = 'list';
  box.innerHTML = '';

  box.append(
    el('div', { class: 'app-head' },
      el('div', { class: 'app-icon', text: (r.name || '?').slice(0, 1).toUpperCase() }),
      el('div', { class: 'app-meta' },
        el('div', { class: 'name', text: r.name }),
        el('div', { class: 'bid', text: r.bundleId }),
      ),
    ),
    el('div', { class: 'actions' },
      el('button', { class: 'btn', id: 'licenseBtn', onclick: (ev) => purchase(r, ev.currentTarget) }, 'Get license'),
      el('button', { class: 'btn ghost', onclick: () => download(r, false) }, 'Download IPA'),
      el('button', { class: 'btn ghost', onclick: () => download(r, true) }, 'Download + decrypt'),
    ),
    el('div', { class: 'muted', id: 'licenseMsg' }),
    el('h2', { text: 'Versions' }),
    el('div', { class: 'versions', id: 'versionList' }, el('div', { class: 'muted', text: 'Loading…' })),
  );
}

async function loadVersions(r) {
  const box = $('#versionList');
  if (!box) return;

  const ref = r.id ? String(r.id) : r.bundleId;

  try {
    const res = await api(`/api/apps/${encodeURIComponent(ref)}/versions`);
    box.innerHTML = '';

    const known = new Map((res.versions || []).map((v) => [v.externalId, v]));

    for (const id of res.versionIds || []) {
      const v = known.get(id) || { externalId: id };
      const label = el('div', { class: 'v', text: v.displayVersion || id });
      const date = el('span', { class: 'date', text: v.releaseDate ? fmtDate(v.releaseDate) : '' });

      const row = el('div', { class: 'version-row' },
        el('div', {},
          label,
          el('div', { class: 'id', text: `externalId ${id}` }),
        ),
        el('div', { class: 'row' },
          date,
          v.displayVersion ? null : el('button', {
            class: 'btn ghost',
            onclick: async (e) => {
              e.target.disabled = true;
              try {
                const meta = await api(`/api/apps/${encodeURIComponent(ref)}/versions/${encodeURIComponent(id)}`);
                label.textContent = meta.displayVersion || id;
                if (meta.releaseDate) date.textContent = fmtDate(meta.releaseDate);
                e.target.remove();
              } catch (err) {
                e.target.disabled = false;
                toast(err.message, 'err');
              }
            },
          }, 'Load info'),
          el('button', { class: 'btn ghost', onclick: () => download(r, false, id) }, 'Download'),
        ),
      );

      box.append(row);
    }

    if (!box.children.length) box.append(el('div', { class: 'muted', text: 'No versions listed.' }));
  } catch (e) {
    box.innerHTML = '';
    box.append(el('div', { class: 'muted', text: e.message }));
  }
}

async function purchase(r, btn) {
  const msg = $('#licenseMsg');
  const label = btn ? btn.textContent : '';

  if (btn) { btn.disabled = true; btn.innerHTML = ''; btn.append(el('span', { class: 'spin' }), ' Getting license…'); }
  if (msg) { msg.className = 'muted'; msg.textContent = 'Contacting the App Store…'; }

  try {
    await api('/api/purchase', { method: 'POST', json: { bundleId: r.bundleId, appId: r.id ? String(r.id) : '' } });
    if (msg) { msg.className = 'muted ok-text'; msg.textContent = 'License acquired ✓ You can download it now.'; }
    toast('License acquired', 'ok');
  } catch (e) {
    if (msg) { msg.className = 'muted err-text'; msg.textContent = 'Could not get license: ' + e.message; }
    toast(e.message, 'err');

    // auth_code_required / token_expired already reopen the login dialog in api().
    if (e.code === 'not_logged_in') openLogin();
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = label; }
  }
}

async function download(r, decrypt, versionId = '') {
  const body = { bundleId: r.bundleId, appId: r.id ? String(r.id) : '', versionId };

  try {
    const job = await api(decrypt ? '/api/download-and-decrypt' : '/api/downloads', { method: 'POST', json: body });
    toast(decrypt ? 'Download + decrypt started' : 'Download started', 'ok');
    openJobDialog(job);
    loadJobs();
  } catch (e) {
    toast(e.message, 'err');
  }
}

// ---- library / files ---------------------------------------------------------

$('#refreshFiles').addEventListener('click', loadFiles);
$('#fileRoot').addEventListener('change', loadFiles);

$('#uploadInput').addEventListener('change', async (ev) => {
  const file = ev.target.files[0];
  if (!file) return;

  const form = new FormData();
  form.append('file', file);

  toast(`Uploading ${file.name} (${fmtBytes(file.size)})…`);

  try {
    const res = await api('/api/uploads', { method: 'POST', body: form });
    toast(`Uploaded ${res.name}`, 'ok');
    $('#fileRoot').value = 'uploads';
    loadFiles();
  } catch (e) {
    toast(e.message, 'err');
  } finally {
    ev.target.value = '';
  }
});

async function loadFiles() {
  const dir = $('#fileRoot').value;
  const list = $('#fileList');

  try {
    const res = await api(`/api/files?dir=${encodeURIComponent(dir)}`);
    list.className = 'list';
    list.innerHTML = '';

    const entries = res.entries || [];
    if (!entries.length) {
      list.className = 'list empty';
      list.textContent = 'No files in ' + res.dir + '.';
      return;
    }

    for (const f of entries) {
      const isIPA = f.name.toLowerCase().endsWith('.ipa');
      list.append(el('div', { class: 'item' },
        el('div', {},
          el('div', { class: 'title', text: f.name }),
          el('div', { class: 'sub', text: `${fmtBytes(f.size)} · ${fmtDate(f.modTime)}` }),
        ),
        el('div', { class: 'right' },
          el('a', { class: 'btn ghost', href: fileHref(f.path), target: '_blank' }, 'Download'),
          isIPA ? el('button', { class: 'btn ghost', onclick: () => decryptFile(f.path) }, 'Decrypt') : null,
          el('button', { class: 'btn danger', onclick: () => deleteFile(f.path) }, 'Delete'),
        ),
      ));
    }
  } catch (e) {
    list.className = 'list empty';
    list.textContent = e.message;
  }
}

async function decryptFile(path) {
  try {
    const job = await api('/api/decrypt', { method: 'POST', json: { path } });
    toast('Decryption started', 'ok');
    openJobDialog(job);
    loadJobs();
  } catch (e) {
    toast(e.message, 'err');
  }
}

async function deleteFile(path) {
  if (!confirm(`Delete ${path}?`)) return;
  try {
    await api(`/api/files/${encodeURIComponent(path).replace(/%2F/g, '/')}`, { method: 'DELETE' });
    toast('Deleted', 'ok');
    loadFiles();
  } catch (e) {
    toast(e.message, 'err');
  }
}

// ---- jobs ----------------------------------------------------------------

$('#refreshJobs').addEventListener('click', loadJobs);

const jobBadgeText = { queued: 'queued', running: 'running', done: 'done', failed: 'failed', canceled: 'canceled' };

// fileHref links a data-root relative path to the file download endpoint,
// carrying the API token in the query so a plain anchor works.
function fileHref(path) {
  const encoded = String(path).split('/').map(encodeURIComponent).join('/');
  return `/api/files/${encoded}${apiToken ? '?token=' + encodeURIComponent(apiToken) : ''}`;
}

async function loadJobs() {
  const list = $('#jobList');
  try {
    const res = await api('/api/jobs');
    const jobs = res.jobs || [];

    $('#jobBadge').classList.toggle('hidden', !jobs.some((j) => j.state === 'running' || j.state === 'queued'));
    $('#jobBadge').textContent = jobs.filter((j) => j.state === 'running' || j.state === 'queued').length;

    list.className = 'list';
    list.innerHTML = '';

    if (!jobs.length) {
      list.className = 'list empty';
      list.textContent = 'No jobs yet. Downloads and decryptions show up here.';
      return;
    }

    for (const j of jobs) {
      const pct = j.total ? Math.round((j.progress / j.total) * 100) : null;
      list.append(el('div', { class: 'item', onclick: () => openJobDialog(j) },
        el('div', {},
          el('div', { class: 'title', text: j.title }),
          el('div', { class: 'sub', text: `${j.kind} · ${j.stage || j.state}${pct !== null ? ' · ' + pct + '%' : ''}${j.error ? ' · ' + j.error : ''}` }),
        ),
        el('div', { class: 'right' },
          j.outputFile && j.state === 'done'
            ? el('a', { class: 'btn ghost', href: fileHref(j.outputFile), target: '_blank', onclick: (e) => e.stopPropagation() }, 'Download')
            : null,
          el('span', { class: `pill ${j.state === 'done' ? 'ok' : j.state === 'failed' ? 'err' : j.state === 'running' ? 'warn' : ''}`, text: jobBadgeText[j.state] || j.state }),
        ),
      ));
    }
  } catch (e) {
    list.className = 'list empty';
    list.textContent = e.message;
  }
}

function openJobDialog(job) {
  app.openJob = job.id;
  $('#jobTitle').textContent = job.title;
  $('#jobDialog').showModal();
  refreshJob();

  clearInterval(app.jobPoll);
  app.jobPoll = setInterval(refreshJob, 1200);
}

$('#jobClose').addEventListener('click', () => {
  clearInterval(app.jobPoll);
  $('#jobDialog').close();
  loadJobs();
});

$('#jobCancel').addEventListener('click', async () => {
  if (!app.openJob) return;
  try {
    await api(`/api/jobs/${encodeURIComponent(app.openJob)}/cancel`, { method: 'POST' });
    toast('Cancel requested', 'ok');
  } catch (e) {
    toast(e.message, 'err');
  }
});

async function refreshJob() {
  if (!app.openJob) return;

  try {
    const job = await api(`/api/jobs/${encodeURIComponent(app.openJob)}`);
    const pct = job.total ? Math.min(100, Math.round((job.progress / job.total) * 100)) : (job.state === 'done' ? 100 : 0);

    $('#jobBar').style.width = pct + '%';
    $('#jobMeta').innerHTML = '';
    // append() would stringify nulls into the DOM ("nullnull"), so drop them.
    $('#jobMeta').append(...[
      el('div', { class: 'k', text: 'State' }), el('div', { class: 'v', text: job.state }),
      el('div', { class: 'k', text: 'Stage' }), el('div', { class: 'v', text: job.stage || '–' }),
      el('div', { class: 'k', text: 'Progress' }), el('div', { class: 'v', text: job.total ? `${fmtBytes(job.progress)} / ${fmtBytes(job.total)}` : '–' }),
      job.output ? el('div', { class: 'k', text: 'Output' }) : null,
      job.output
        ? el('div', { class: 'v' },
          el('span', { text: job.output }),
          job.outputFile && job.state === 'done'
            ? el('a', { class: 'btn ghost', href: fileHref(job.outputFile), target: '_blank' }, 'Download')
            : null,
        )
        : null,
      job.error ? el('div', { class: 'k', text: 'Error' }) : null,
      job.error ? el('div', { class: 'v', text: job.error }) : null,
    ].filter(Boolean));

    try {
      const log = await api(`/api/jobs/${encodeURIComponent(app.openJob)}/log`);
      const pre = $('#jobLog');
      const stick = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
      pre.textContent = log.log || '(no output yet)';
      if (stick) pre.scrollTop = pre.scrollHeight;
    } catch { /* log not ready */ }

    if (['done', 'failed', 'canceled'].includes(job.state)) {
      clearInterval(app.jobPoll);
      if (job.state === 'done') toast('Job finished', 'ok');
      if (job.state === 'failed') toast('Job failed: ' + (job.error || 'unknown error'), 'err');
      loadJobs();
    }
  } catch (e) {
    clearInterval(app.jobPoll);
  }
}

// ---- settings / credentials -------------------------------------------------

async function refreshCredentialStatus() {
  const box = $('#credStatus');
  try {
    const st = await api('/api/credentials');
    box.innerHTML = '';
    box.append(
      el('div', { class: 'k', text: 'Account' }), el('div', { class: 'v', text: st.email || 'signed out' }),
      el('div', { class: 'k', text: 'DSID' }), el('div', { class: 'v', text: st.dsid || '–' }),
      el('div', { class: 'k', text: 'Standard' }), el('div', { class: 'v', text: st.standard ? 'cached ✓' : 'missing' }),
      el('div', { class: 'k', text: 'Arcade' }), el('div', { class: 'v', text: st.arcade ? 'cached ✓' : 'missing' }),
    );
  } catch (e) {
    box.textContent = e.message;
  }
}

$('#credForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const kind = $('#credKind').value;
  const file = $('#credFile').files[0];
  try {
    let body;
    if (file) {
      body = { base64: await fileToBase64(file) };
    } else {
      body = { hex: $('#credHex').value.trim() };
    }
    await api(`/api/credentials/${kind}`, { method: 'PUT', json: body });
    toast('Credential saved', 'ok');
    $('#credHex').value = '';
    $('#credFile').value = '';
    refreshCredentialStatus();
  } catch (e) {
    toast(e.message, 'err');
  }
});

// fileToBase64 reads a picked file as base64, without the data: prefix.
function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(reader.error || new Error('could not read file'));
    reader.onload = () => {
      const out = String(reader.result).split(',')[1] || '';
      resolve(out);
    };
    reader.readAsDataURL(file);
  });
}

$('#credDelete').addEventListener('click', async () => {
  const kind = $('#credKind').value;
  try {
    await api(`/api/credentials/${kind}`, { method: 'DELETE' });
    toast('Credential deleted', 'ok');
    refreshCredentialStatus();
  } catch (e) {
    toast(e.message, 'err');
  }
});

// ---- boot ---------------------------------------------------------------

(async function boot() {
  await refreshStatus();
  if (app.status && app.status.account) showView('store');
  loadJobs();
})();
