/* Shared helpers: safe DOM building, API client, auth guard, layouts (sidebar shell + floating public nav). */
const App = (() => {
  const TOKEN = 'soc_token', USER = 'soc_user';
  const RANK = { viewer: 1, analyst: 2, admin: 3 };
  /* ---- icon set (24x24 stroke icons, lucide-style) ---- */
  const ICONS = {
    'shield': 'M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5l8-3z',
    'shield-check': 'M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5l8-3z M8.5 12l2.5 2.5 4.5-5',
    'search': 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z M21 21l-4.3-4.3',
    'cpu': 'M6 6h12v12H6z M10 10h4v4h-4z M9 2v4 M15 2v4 M9 18v4 M15 18v4 M2 9h4 M2 15h4 M18 9h4 M18 15h4',
    'radar': 'M19.07 4.93A10 10 0 0 0 6.99 3.34 M4 6h.01 M2.29 9.62A10 10 0 1 0 21.31 8.35 M16.24 7.76A6 6 0 1 0 8.23 16.67 M12 18h.01 M17.99 11.66A6 6 0 0 1 15.77 16.67 M12 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4z M13.4 10.6l5.7-5.7',
    'database': 'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6 M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6',
    'activity': 'M22 12h-4l-3 9L9 3l-3 9H2',
    'users': 'M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2 M9 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8z M23 21v-2a4 4 0 0 0-3-3.87 M16 3.13a4 4 0 0 1 0 7.75',
    'alert': 'M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z M12 9v4 M12 17h.01',
    'file': 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z M14 2v6h6 M8 13h8 M8 17h8',
    'globe': 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z M2 12h20 M12 2a15 15 0 0 1 4 10 15 15 0 0 1-4 10 15 15 0 0 1-4-10 15 15 0 0 1 4-10z',
    'lock': 'M5 11h14v10H5z M8 11V7a4 4 0 0 1 8 0v4',
    'zap': 'M13 2L3 14h9l-1 8 10-12h-9l1-8z',
    'chart': 'M3 3v18h18 M7 15l4-4 3 3 5-6',
    'eye': 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8S1 12 1 12z M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
    'layers': 'M12 2L2 7l10 5 10-5-10-5z M2 17l10 5 10-5 M2 12l10 5 10-5',
    'link': 'M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7 M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7',
    'check': 'M20 6L9 17l-5-5',
    'x': 'M18 6L6 18M6 6l12 12',
    'arrow-right': 'M5 12h14M12 5l7 7-7 7',
    'scan': 'M3 7V5a2 2 0 0 1 2-2h2 M17 3h2a2 2 0 0 1 2 2v2 M21 17v2a2 2 0 0 1-2 2h-2 M7 21H5a2 2 0 0 1-2-2v-2 M7 12h10',
    'target': 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z M12 6a6 6 0 1 0 0 12 6 6 0 0 0 0-12z M12 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4z',
    'mail': 'M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z M22 6l-10 7L2 6',
    'key': 'M21 2l-2 2 M11.4 11.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8z M11.4 11.6L15.5 7.5 M15.5 7.5l3 3L22 7l-3-3',
    'clipboard': 'M9 2h6v4H9z M9 4H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2h-3 M9 13l2 2 4-4',
    'sparkles': 'M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z M19 15l.9 2.1L22 18l-2.1.9L19 21l-.9-2.1L16 18l2.1-.9L19 15z',
    'terminal': 'M4 17l6-6-6-6 M12 19h8',
    'puzzle': 'M20 7h-3a2 2 0 0 0-2-2V3a2 2 0 0 0-4 0v2a2 2 0 0 0-2 2H6a2 2 0 0 0-2 2v3h2a2 2 0 0 1 0 4H4v3a2 2 0 0 0 2 2h3v-2a2 2 0 0 1 4 0v2h3a2 2 0 0 0 2-2v-3h-2a2 2 0 0 1 0-4h2V9a2 2 0 0 0-2-2z',
    'help': 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3 M12 17h.01',
    'info': 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20z M12 16v-4 M12 8h.01',
    'home': 'M3 11l9-8 9 8 M5 10v10h14V10',
    'dashboard': 'M3 3h8v8H3z M13 3h8v5h-8z M13 10h8v11h-8z M3 13h8v8H3z',
    'book': 'M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5v14z M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5',
    'chevron-down': 'M6 9l6 6 6-6',
    'fish': 'M2 12c3-5 8-7 13-5l5-3v16l-5-3c-5 2-10 0-13-5z M16 10h.01',
    'bars': 'M4 20V10 M10 20V4 M16 20v-7 M22 20H2',
  };
  const SVGNS = 'http://www.w3.org/2000/svg';
  function icon(name, size = 20, cls = '') {
    const svg = document.createElementNS(SVGNS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('width', size); svg.setAttribute('height', size);
    svg.setAttribute('fill', 'none'); svg.setAttribute('stroke', 'currentColor'); svg.setAttribute('stroke-width', '1.8');
    svg.setAttribute('stroke-linecap', 'round'); svg.setAttribute('stroke-linejoin', 'round'); svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('class', ('ico ' + cls).trim());
    const path = document.createElementNS(SVGNS, 'path'); path.setAttribute('d', ICONS[name] || ICONS.info); svg.appendChild(path);
    return svg;
  }
  /* Replace <i data-icon="name" data-size="24"> placeholders with real SVGs. */
  function hydrateIcons(root = document) {
    root.querySelectorAll('[data-icon]').forEach((n) => { if (!n.firstChild) n.appendChild(icon(n.dataset.icon, Number(n.dataset.size) || 20)); });
  }


  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k.startsWith('on') && typeof v === 'function') n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) { if (kid === null || kid === undefined || kid === false) continue; n.appendChild(kid.nodeType ? kid : document.createTextNode(String(kid))); }
    return n;
  }
  const clear = (n) => { while (n.firstChild) n.removeChild(n.firstChild); return n; };
  const $ = (sel, root = document) => root.querySelector(sel);

  class ApiError extends Error { constructor(status, message, body) { super(message); this.status = status; this.body = body; } }
  const base = () => (window.SOC_API_BASE || '').replace(/\/$/, '');
  const token = () => sessionStorage.getItem(TOKEN);
  const user = () => { try { return JSON.parse(sessionStorage.getItem(USER) || 'null'); } catch { return null; } };
  function errMessage(body, status) {
    const d = body && body.detail;
    if (typeof d === 'string') return d;
    if (Array.isArray(d)) return d.map((e) => (e.loc ? e.loc.slice(1).join('.') + ': ' : '') + e.msg).join('; ');
    if (d && d.message) return d.message;
    return `Request failed (${status})`;
  }
  async function api(path, { method = 'GET', body, auth = true } = {}) {
    const headers = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (auth && token()) headers.Authorization = 'Bearer ' + token();
    let res;
    try { res = await fetch(base() + path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined }); }
    catch (e) { throw new ApiError(0, 'Cannot reach the backend. Is the server running?'); }
    let data = null; try { data = await res.json(); } catch { /* empty */ }
    if (res.status === 401 && auth) { logout(false); location.href = 'login.html?next=' + encodeURIComponent(location.pathname.split('/').pop() + location.search); throw new ApiError(401, 'Session expired'); }
    if (!res.ok) throw new ApiError(res.status, errMessage(data, res.status), data);
    return data;
  }
  const qs = (o) => { const p = new URLSearchParams(); Object.entries(o).forEach(([k, v]) => { if (v !== '' && v !== null && v !== undefined) p.set(k, v); }); const s = p.toString(); return s ? '?' + s : ''; };
  function logout(redirect = true) { sessionStorage.removeItem(TOKEN); sessionStorage.removeItem(USER); if (redirect) location.href = 'login.html'; }
  function requireAuth(minRole = 'viewer') {
    const u = user();
    if (!token() || !u) { location.href = 'login.html?next=' + encodeURIComponent(location.pathname.split('/').pop() + location.search); return null; }
    if (RANK[u.role] < RANK[minRole]) { location.href = 'dashboard.html'; return null; }
    return u;
  }
  const can = (role) => { const u = user(); return !!u && RANK[u.role] >= RANK[role]; };

  /* ---------- layouts ---------- */
  const NAV = [['dashboard.html', 'Dashboard', 'viewer', 'dashboard'], ['scan.html', 'Scan', 'viewer', 'scan'], ['investigations.html', 'Cases', 'analyst', 'clipboard'],
    ['analytics.html', 'Analytics', 'viewer', 'chart'], ['learn.html', 'Guide', null, 'book']];
  const logo = () => el('span', { class: 'logo' }, icon('shield-check', 20));
  function shell(active, title, subtitle) {                     // sidebar layout for signed-in pages
    const u = user();
    const side = $('#side'), top = $('#top');
    clear(side).append(
      el('a', { class: 'brand', href: 'index.html' }, logo(), el('span', null, 'PhishGuard', el('small', { text: 'SOC PLATFORM' }))),
      ...NAV.filter(([, , r]) => !r || (u && RANK[u.role] >= RANK[r])).map(([href, label, , ic]) => el('a', { class: 'nl' + (href === active ? ' on' : ''), href }, icon(ic, 19), label)),
      el('div', { class: 'sp' }),
      u ? el('div', { class: 'me' }, el('b', { text: u.email }), el('small', { text: u.role }), el('div', { style: 'margin-top:.6rem' }, el('button', { class: 'btn sm ghost', onclick: () => logout() }, icon('lock', 14), 'Sign out'))) : null);
    clear(top).append(el('div', null, el('h1', null, title), subtitle ? el('div', { class: 'sub', text: subtitle }) : null), el('div', { class: 'row', id: 'top-actions' }));
  }
  function publicNav(active) {                                   // floating pill nav for public pages
    const u = user();
    const host = $('#pnav'); if (!host) return;
    clear(host).append(el('a', { class: 'brand', href: 'index.html' }, logo(), el('span', { text: 'PhishGuard' })),
      el('a', { class: 'nl' + (active === 'index.html' ? ' on' : ''), href: 'index.html', text: 'Home' }),
      el('a', { class: 'nl' + (active === 'learn.html' ? ' on' : ''), href: 'learn.html', text: 'Guide' }),
      u ? el('a', { class: 'btn sm primary', href: 'dashboard.html' }, 'Open app') : el('a', { class: 'btn sm primary', href: 'login.html' }, icon('lock', 14), 'Sign in'));
  }

  function toast(msg, kind = '') {
    let host = $('.toast-host'); if (!host) { host = el('div', { class: 'toast-host' }); document.body.appendChild(host); }
    const t = el('div', { class: 'toast ' + kind, text: msg }); host.appendChild(t); setTimeout(() => t.remove(), 5000);
  }
  const spinner = (text = 'Loading…') => el('div', { class: 'loading' }, el('span', { class: 'spinner' }), text);
  const empty = (text) => el('div', { class: 'empty', text });
  const errorBox = (e) => el('div', { class: 'notice err', text: e && e.message ? e.message : String(e) });
  const riskBadge = (lvl) => el('span', { class: 'badge ' + lvl, text: lvl });
  const badge = (text, cls) => el('span', { class: 'badge ' + (cls || 'neutral'), text });
  const pct = (x, d = 1) => (x === null || x === undefined ? '–' : (x * 100).toFixed(d) + '%');
  function fmtDate(v) { if (!v) return '–'; const d = new Date(v); return isNaN(d) ? '–' : d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }); }
  function ago(v) { const s = (Date.now() - new Date(v).getTime()) / 1000; if (isNaN(s)) return '–'; if (s < 60) return 'just now'; if (s < 3600) return Math.floor(s / 60) + ' min ago'; if (s < 86400) return Math.floor(s / 3600) + ' h ago'; return Math.floor(s / 86400) + ' d ago'; }
  const label = (s) => String(s).replace(/_/g, ' ');
  const COLORS = { Low: '#3ddc97', Medium: '#f5b942', High: '#ff7a3d', Critical: '#ff3347' };

  function plot(id, data, layout = {}) {
    const node = typeof id === 'string' ? document.getElementById(id) : id;
    if (!window.Plotly) { clear(node).appendChild(empty('Charts unavailable.')); return; }
    const grid = 'rgba(255,255,255,.07)', zero = 'rgba(255,255,255,.14)';
    const b = { paper_bgcolor: 'rgba(0,0,0,0)', plot_bgcolor: 'rgba(0,0,0,0)', font: { color: '#ab9fa6', family: 'Inter, Segoe UI, system-ui, sans-serif', size: 12 },
      margin: { l: 50, r: 20, t: 10, b: 40 }, xaxis: { gridcolor: grid, zerolinecolor: zero, linecolor: zero }, yaxis: { gridcolor: grid, zerolinecolor: zero, linecolor: zero }, legend: { orientation: 'h', y: -0.2 } };
    const m = Object.assign({}, b, layout, { xaxis: Object.assign({}, b.xaxis, layout.xaxis), yaxis: Object.assign({}, b.yaxis, layout.yaxis) });
    window.Plotly.react(node, data, m, { displayModeBar: false, responsive: true });
  }
  return { icon, hydrateIcons, el, clear, $, api, qs, ApiError, user, token, logout, requireAuth, can, shell, publicNav, toast, spinner, empty, errorBox, riskBadge, badge, pct, fmtDate, ago, label, plot, COLORS, base };
})();
document.addEventListener('DOMContentLoaded', () => {
  App.hydrateIcons();
  const fx = document.createElement('script'); fx.src = 'js/fx.js'; fx.defer = true; document.head.appendChild(fx);
});
