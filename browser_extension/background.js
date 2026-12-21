/* Service worker: checks top-level navigations while monitoring is ON. Stores no browsing history:
   only a short-lived hashed cache (session storage) and the last few FLAGGED sites. */
'use strict';
importScripts('shared.js');

const CACHE_TTL_MS = 10 * 60 * 1000;
const BADGE = { Low: ['OK', '#2fb67c'], Medium: ['?', '#e5a13a'], High: ['!', '#f0733c'], Critical: ['!!', '#e5484d'] };

async function setBadge(tabId, text, color) {
  if (tabId < 0) return;
  try { await chrome.action.setBadgeText({ tabId, text }); await chrome.action.setBadgeBackgroundColor({ tabId, color }); } catch { /* tab closed */ }
}

async function recordAlert(entry) {
  const { alerts = [] } = await chrome.storage.local.get('alerts');
  await chrome.storage.local.set({ alerts: [entry, ...alerts.filter((a) => a.url !== entry.url)].slice(0, 20) });
}

async function checkNavigation(details) {
  if (details.frameId !== 0) return;                       // top-level navigations only
  const s = await getSettings();
  if (!s.monitoring) return;
  const url = sanitizeUrl(details.url, s.stripQuery);
  if (!url) { await setBadge(details.tabId, '', '#000000'); return; }
  const host = new URL(url).hostname;
  if (isAllowlisted(host, s.allowlist)) { await setBadge(details.tabId, '', '#000000'); return; }

  const key = 'c:' + await sha256Hex(url);
  const cached = (await chrome.storage.session.get(key))[key];
  let level, summary;
  if (cached && Date.now() - cached.ts < CACHE_TTL_MS) ({ level, summary } = cached);
  else {
    try {
      const r = await scanUrl(url);
      level = r.risk.level; summary = r.risk.summary;
      await chrome.storage.session.set({ [key]: { level, summary, ts: Date.now() } });
    } catch (e) {
      await setBadge(details.tabId, e.kind === 'auth' ? 'login' : '–', '#6c7893');
      await chrome.storage.session.set({ lastError: { kind: e.kind || 'error', message: e.message, ts: Date.now() } });
      return;
    }
  }
  await chrome.storage.session.remove('lastError');
  const [text, color] = BADGE[level] || ['', '#000'];
  await setBadge(details.tabId, text, color);
  if (level === 'High' || level === 'Critical') {
    await recordAlert({ url, level, summary, ts: Date.now() });
    if (s.notify) chrome.notifications.create({ type: 'basic', iconUrl: 'icon.png', title: `${level} risk: ${host}`,
      message: 'This site was flagged as likely phishing. Do not enter credentials. Open the extension for details.', priority: 2 });
  }
}

chrome.webNavigation.onCommitted.addListener((d) => { checkNavigation(d).catch((e) => console.warn('check failed', e)); });
chrome.runtime.onInstalled.addListener(() => { chrome.storage.local.get(Object.keys(DEFAULTS)).then((cur) => chrome.storage.local.set(Object.assign({}, DEFAULTS, cur))); });
