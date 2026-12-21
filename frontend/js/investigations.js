(() => {
  const { el, $, clear, api, icon } = App;
  const me = App.requireAuth('analyst'); if (!me) return; App.shell('investigations.html', 'Cases');
  let users = [], all = [];
  const drawer = $('#drawer'), scrim = $('#scrim');
  const kv = (k, v) => el('div', { class: 'stat' }, el('span', { class: 'muted', text: k }), el('span', { text: v }));
  const sel = (opts, value) => { const s = el('select'); opts.forEach(([v, t]) => s.appendChild(el('option', { value: v, text: t, selected: v === value }))); return s; };
  const BUCKET = { open: 'open', in_progress: 'prog', resolved: 'done', false_positive: 'done', closed: 'done' };

  function openDrawer(title, ...content) {
    clear(drawer).append(el('div', { class: 'dh' }, el('h3', { text: title }), el('button', { class: 'btn sm ghost', onclick: closeDrawer }, icon('x', 16))), ...content);
    drawer.classList.add('on'); scrim.classList.add('on');
  }
  function closeDrawer() { drawer.classList.remove('on'); scrim.classList.remove('on'); history.replaceState(null, '', location.pathname); }
  scrim.addEventListener('click', closeDrawer); document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeDrawer(); });

  function board() {
    const q = $('#f-q').value.trim().toLowerCase(), pr = $('#f-priority').value;
    const rows = all.filter((i) => (!pr || i.priority === pr) && (!q || (i.title + ' ' + i.url).toLowerCase().includes(q)));
    const cols = { open: $('#b-open'), prog: $('#b-prog'), done: $('#b-done') }, counts = { open: 0, prog: 0, done: 0 };
    Object.values(cols).forEach(clear);
    rows.forEach((i, n) => { const b = BUCKET[i.status]; counts[b]++;
      cols[b].appendChild(el('div', { class: 'kcard', style: '--rc:' + (App.COLORS[i.risk_level] || '#888') + ';animation-delay:' + n * 0.025 + 's', onclick: () => open(i.id) },
        el('b', { text: '#' + i.id + ' ' + i.title }), el('div', { class: 'u', title: i.url, text: i.url }),
        el('div', { class: 'row', style: 'margin-top:.5rem' }, App.badge(i.priority, i.priority), i.risk_level ? App.riskBadge(i.risk_level) : null, el('span', { class: 'small faint', text: i.assigned_to ? i.assigned_to.email.split('@')[0] : 'unassigned' })))); });
    Object.entries(cols).forEach(([k, node]) => { if (!node.firstChild) node.appendChild(App.empty('Empty')); });
    $('#n-open').textContent = counts.open; $('#n-prog').textContent = counts.prog; $('#n-done').textContent = counts.done;
  }
  async function load() {
    try { all = (await api('/api/investigations?limit=200')).items; board(); }
    catch (e) { $('#b-open').replaceChildren(App.errorBox(e)); }
  }

  async function open(id) {
    history.replaceState(null, '', '?id=' + id);
    openDrawer('Case #' + id, App.spinner());
    try { const inv = await api('/api/investigations/' + id); render(inv, await api('/api/scans/' + inv.scan_id)); }
    catch (e) { openDrawer('Case #' + id, App.errorBox(e)); }
  }

  function render(inv, sc) {
    const status = sel([['open', 'Open'], ['in_progress', 'In progress'], ['resolved', 'Resolved'], ['false_positive', 'False positive'], ['closed', 'Closed']], inv.status);
    const prio = sel([['low', 'Low'], ['medium', 'Medium'], ['high', 'High'], ['critical', 'Critical']], inv.priority);
    const owner = sel([['', 'Unassigned'], ...users.map((u) => [String(u.id), u.email])], inv.assigned_to ? String(inv.assigned_to.id) : '');
    const resolution = el('textarea', { placeholder: 'Resolution (required to close)', style: 'min-height:70px;font-family:inherit' }); resolution.value = inv.resolution || '';
    const save = el('button', { class: 'btn primary' }, icon('check', 16), 'Save');
    save.addEventListener('click', async () => {
      const body = { status: status.value, priority: prio.value, resolution: resolution.value }; if (owner.value) body.assigned_to_id = Number(owner.value); else body.unassign = true;
      try { render(await api('/api/investigations/' + inv.id, { method: 'PATCH', body }), sc); App.toast('Saved', 'ok'); load(); } catch (e) { App.toast(e.message, 'err'); }
    });
    const p = sc.prediction, r = sc.risk;
    const noteIn = el('textarea', { placeholder: 'Add a note…', style: 'min-height:64px;font-family:inherit', maxlength: 5000 });
    const correct = sel([['true', 'Model was right'], ['false', 'Model was wrong']], 'true'), label = sel([['', 'True label (auto)'], ['phishing', 'Phishing'], ['legitimate', 'Legitimate'], ['unsure', 'Unsure']], '');
    const comment = el('input', { type: 'text', placeholder: 'Comment', maxlength: 500 });
    openDrawer('Case #' + inv.id,
      el('div', { class: 'row' }, App.riskBadge(r.level), el('span', { class: 'muted', text: r.score + '/100' }), App.badge(sc.mode === 'url_only' ? 'URL' : 'Page', 'info')),
      el('div', { class: 'mono small', style: 'word-break:break-all;margin:.6rem 0', text: sc.url }),
      el('div', { class: 'row' }, el('div', { class: 'grow' }, el('label', { text: 'Status' }), status), el('div', { class: 'grow' }, el('label', { text: 'Priority' }), prio)),
      el('label', { text: 'Assignee' }), owner, el('label', { text: 'Resolution' }), resolution, el('div', { style: 'margin-top:.8rem' }, save),
      el('h2', { class: 'sec', text: 'Evidence' }), kv('AI model', p.class_name + ' · ' + App.pct(p.phishing_probability, 0)),
      ...sc.threat_intel.results.map((t) => kv(t.provider, App.label(t.status))), el('a', { class: 'small', href: 'scan.html?url=' + encodeURIComponent(sc.url), text: 'Re-scan →' }),
      el('h2', { class: 'sec', text: 'Notes' }), ...inv.notes.map((n) => el('div', { class: 'note' }, el('div', { text: n.body }), el('div', { class: 'who', text: (n.author ? n.author.email : 'system') + ' · ' + App.fmtDate(n.created_at) }))),
      noteIn, el('button', { class: 'btn sm', style: 'margin-top:.5rem', text: 'Add note', onclick: async () => { if (!noteIn.value.trim()) return; try { await api('/api/investigations/' + inv.id + '/notes', { method: 'POST', body: { body: noteIn.value } }); open(inv.id); } catch (e) { App.toast(e.message, 'err'); } } }),
      el('h2', { class: 'sec', text: 'Feedback' }), ...inv.feedback.map((f) => el('div', { class: 'note small' }, (f.prediction_correct ? '✓ right' : '✗ wrong') + ' · ' + f.true_label + ' · ' + f.review_status)),
      el('div', { class: 'row' }, el('div', { class: 'grow' }, correct), el('div', { class: 'grow' }, label)), el('div', { style: 'margin-top:.5rem' }, comment),
      el('button', { class: 'btn sm', style: 'margin-top:.5rem', text: 'Submit feedback', onclick: async () => {
        try { await api('/api/feedback', { method: 'POST', body: { scan_id: inv.scan_id, investigation_id: inv.id, prediction_correct: correct.value === 'true', true_label: label.value || null, comment: comment.value } }); App.toast('Feedback stored', 'ok'); open(inv.id); } catch (e) { App.toast(e.message, 'err'); } } }));
  }

  async function feedbackReview() {
    openDrawer('Feedback review', App.spinner());
    try {
      const d = await api('/api/feedback?limit=100');
      const list = d.items.length ? d.items.map((f) => el('div', { class: 'prov' }, el('div', { class: 'pn' }, el('div', { class: 'urlcell', title: f.url, text: f.url }), el('small', { text: 'model ' + f.predicted + ' · analyst ' + (f.prediction_correct ? '✓ ' : '✗ ') + f.true_label })),
        App.badge(f.review_status, f.review_status === 'approved' ? 'Low' : f.review_status === 'rejected' ? 'High' : 'neutral'),
        f.exported_at ? el('span', { class: 'small faint', text: 'exported' }) : el('span', { class: 'row' }, el('button', { class: 'btn sm', text: '✓', onclick: () => rv(f.id, 'approved') }), el('button', { class: 'btn sm', text: '✗', onclick: () => rv(f.id, 'rejected') })))) : [App.empty('No feedback yet.')];
      openDrawer('Feedback review', el('button', { class: 'btn', style: 'margin-bottom:1rem', onclick: async () => { try { const r = await api('/api/feedback/export', { method: 'POST' }); App.toast(r.exported ? `Exported ${r.exported} → ${r.path}` : 'Nothing approved to export', r.exported ? 'ok' : ''); feedbackReview(); } catch (e) { App.toast(e.message, 'err'); } } }, icon('file', 16), 'Export approved CSV'), ...list);
    } catch (e) { openDrawer('Feedback review', App.errorBox(e)); }
  }
  async function rv(id, s) { try { await api('/api/feedback/' + id + '/review', { method: 'PATCH', body: { review_status: s } }); feedbackReview(); } catch (e) { App.toast(e.message, 'err'); } }
  if (App.can('admin')) $('#top-actions').appendChild(el('button', { class: 'btn', onclick: feedbackReview }, icon('users', 16), 'Feedback review'));

  $('#f-priority').addEventListener('change', board); let t; $('#f-q').addEventListener('input', () => { clearTimeout(t); t = setTimeout(board, 200); });
  (async () => { try { users = await api('/api/auth/users'); } catch { users = []; } await load(); const id = Number(new URLSearchParams(location.search).get('id')); if (id) open(id); })();
})();
