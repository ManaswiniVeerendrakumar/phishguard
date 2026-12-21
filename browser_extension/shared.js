/* Shared by the service worker (importScripts) and the popup (<script>). Pure helpers + backend client. */
'use strict';
const DEFAULTS = { monitoring: false, backendUrl: 'http://127.0.0.1:8000', stripQuery: true, notify: true, allowlist: [] };

async function getSettings() { return Object.assign({}, DEFAULTS, await chrome.storage.local.get(Object.keys(DEFAULTS))); }

/** Is this host private/loopback/internal (never sent to the backend)? */
function isPrivateHost(host) {
  host = (host || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host === 'localhost' || !host.includes('.') && !host.includes(':')) return true;
  if (/\.(local|localhost|internal|intranet|lan|corp)$/.test(host)) return true;
  const m = host.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (m) { const [a, b] = [Number(m[1]), Number(m[2])];
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a >= 224 || (a === 100 && b >= 64 && b <= 127); }
  if (host.includes(':')) return host === '::1' || host.startsWith('fe80') || host.startsWith('fc') || host.startsWith('fd') || host === '::';
  return false;
}

/** URL actually sent to the backend: http(s) only, no credentials, no fragment, query optional. Returns null if it must not be sent. */
function sanitizeUrl(raw, stripQuery) {
  let u; try { u = new URL(raw); } catch { return null; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  if (isPrivateHost(u.hostname)) return null;
  u.username = ''; u.password = ''; u.hash = '';
  if (stripQuery) u.search = '';
  return u.toString();
}

const isAllowlisted = (host, list) => (list || []).some((h) => h && host.toLowerCase() === h.toLowerCase());

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

class BackendError extends Error { constructor(kind, message) { super(message); this.kind = kind; } }

async function backendFetch(path, body) {
  const s = await getSettings();
  const { token } = await chrome.storage.local.get('token');
  if (!token) throw new BackendError('auth', 'Sign in from the extension popup first.');
  let res;
  try {
    res = await fetch(s.backendUrl.replace(/\/$/, '') + path, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }, body: JSON.stringify(body) });
  } catch { throw new BackendError('unreachable', 'Backend unreachable at ' + s.backendUrl); }
  if (res.status === 401) { await chrome.storage.local.remove('token'); throw new BackendError('auth', 'Session expired - sign in again.'); }
  if (res.status === 429) throw new BackendError('rate', 'Rate limit reached - slow down.');
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new BackendError('http', typeof data.detail === 'string' ? data.detail : 'Backend error ' + res.status);
  return data;
}

const scanUrl = (url) => backendFetch('/api/scan/url', { url, source: 'extension' });
const scanPage = (url, features) => backendFetch('/api/scan/webpage', { url, webpage_features: features, source: 'extension' });

if (typeof module !== 'undefined') module.exports = { isPrivateHost, sanitizeUrl, isAllowlisted, DEFAULTS };
