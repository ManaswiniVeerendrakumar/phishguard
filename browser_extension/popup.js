'use strict';
const $ = (id) => document.getElementById(id);
const show = (id, on = true) => $(id).classList.toggle('hidden', !on);
const text = (id, t) => { $(id).textContent = t; };

async function currentTab() { const [t] = await chrome.tabs.query({ active: true, currentWindow: true }); return t; }

function renderResult(r, label) {
  const box = $('result'); box.className = 'result ' + r.risk.level; box.replaceChildren();
  const lvl = document.createElement('div'); lvl.className = 'lvl'; lvl.textContent = `${r.risk.level} risk (${r.risk.score}/100) - ${label}`;
  const sum = document.createElement('div'); sum.textContent = r.risk.summary;
  const ml = document.createElement('div'); ml.className = 'muted';
  ml.textContent = `ML: ${r.prediction.class_name}, phishing probability ${(r.prediction.phishing_probability * 100).toFixed(1)}%. ` +
    r.threat_intel.results.map((t) => `${t.provider}: ${t.status.replace('_', ' ')}`).join('; ') + '.';
  box.append(lvl, sum, ml);
  const caveat = r.risk.caveats.find((c) => c.startsWith('ML verdict is outside'));
  if (caveat) { const c = document.createElement('div'); c.className = 'muted'; c.textContent = 'Note: URL-only ML is less reliable for this URL shape.'; box.append(c); }
  show('result');
}

function showError(e) {
  const kind = e.kind || 'error';
  if (kind === 'auth') { show('main', false); show('auth'); text('auth-msg', e.message); return; }
  text('status', kind === 'unreachable' ? 'Backend unreachable. Is the server running? Check the URL in Settings.' : e.message);
  show('status');
}

async function refresh() {
  const s = await getSettings(); const { token, alerts = [] } = await chrome.storage.local.get(['token', 'alerts']);
  show('auth', !token); show('main', !!token);
  if (!token) return;
  $('monitoring').checked = s.monitoring; text('mon-state', s.monitoring ? 'On - top-level page addresses are checked.' : 'Off - no URLs are being sent.');
  $('backend').value = s.backendUrl; $('strip').checked = s.stripQuery; $('notify').checked = s.notify; $('allow').value = s.allowlist.join('\n');
  const err = (await chrome.storage.session.get('lastError')).lastError;
  if (err && s.monitoring) { text('status', err.kind === 'unreachable' ? 'Last check failed: backend unreachable.' : 'Last check failed: ' + err.message); show('status'); } else show('status', false);
  const ul = $('alerts'); ul.replaceChildren();
  if (!alerts.length) { const li = document.createElement('li'); li.className = 'muted'; li.textContent = 'None.'; ul.append(li); }
  alerts.forEach((a) => { const li = document.createElement('li'); li.textContent = `[${a.level}] ${a.url}`; ul.append(li); });
}

async function ensureBackendPermission(url) {
  const origin = new URL(url).origin + '/*';
  if (await chrome.permissions.contains({ origins: [origin] })) return true;
  return chrome.permissions.request({ origins: [origin] });       // explicit, user-approved, single origin
}

$('login').addEventListener('click', async () => {
  const s = await getSettings(); text('auth-msg', 'Signing in…');
  try {
    if (!(await ensureBackendPermission(s.backendUrl))) { text('auth-msg', 'Permission for the backend address was denied.'); return; }
    const res = await fetch(s.backendUrl.replace(/\/$/, '') + '/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: $('email').value, password: $('password').value }) });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) { text('auth-msg', typeof d.detail === 'string' ? d.detail : 'Sign-in failed'); return; }
    await chrome.storage.local.set({ token: d.access_token }); $('password').value = ''; text('auth-msg', ''); refresh();
  } catch { text('auth-msg', 'Backend unreachable at ' + s.backendUrl); }
});

$('monitoring').addEventListener('change', async (e) => { await chrome.storage.local.set({ monitoring: e.target.checked }); refresh(); });

$('check').addEventListener('click', async () => {
  show('status', false); const s = await getSettings(); const tab = await currentTab();
  const url = sanitizeUrl(tab.url, s.stripQuery);
  if (!url) { text('status', 'This page cannot be checked (not a public http/https address).'); show('status'); return; }
  try { renderResult(await scanUrl(url), 'URL-only'); } catch (e) { showError(e); }
});

$('analyse').addEventListener('click', () => show('consent'));
$('consent-no').addEventListener('click', () => show('consent', false));
$('consent-yes').addEventListener('click', async () => {
  show('consent', false); show('status', false); const s = await getSettings(); const tab = await currentTab();
  const url = sanitizeUrl(tab.url, s.stripQuery);
  if (!url) { text('status', 'This page cannot be analysed (not a public http/https address).'); show('status'); return; }
  try {
    const [inj] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['content.js'] });   // runs once, on user click
    renderResult(await scanPage(url, inj.result), 'webpage-enriched');
  } catch (e) { showError(e.kind ? e : Object.assign(new Error('Could not read this page (restricted pages cannot be analysed).'), { kind: 'page' })); }
});

$('save').addEventListener('click', async () => {
  const backendUrl = $('backend').value.trim().replace(/\/$/, '') || DEFAULTS.backendUrl;
  try { new URL(backendUrl); } catch { text('set-msg', 'Invalid backend URL'); return; }
  if (!(await ensureBackendPermission(backendUrl))) { text('set-msg', 'Permission denied for that address.'); return; }
  await chrome.storage.local.set({ backendUrl, stripQuery: $('strip').checked, notify: $('notify').checked,
    allowlist: $('allow').value.split('\n').map((x) => x.trim().toLowerCase()).filter(Boolean) });
  text('set-msg', 'Saved.'); refresh();
});
$('logout').addEventListener('click', async () => { await chrome.storage.local.remove('token'); refresh(); });
$('clear-alerts').addEventListener('click', async () => { await chrome.storage.local.set({ alerts: [] }); refresh(); });
refresh();
