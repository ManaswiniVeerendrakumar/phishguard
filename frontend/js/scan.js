(() => {
  const { el, $, clear, api, icon } = App;
  if (!App.requireAuth()) return; App.shell('scan.html', 'Scan');
  const box = $('#result');
  const kv = (k, v) => el('div', { class: 'stat' }, el('span', { class: 'muted', text: k }), el('span', { class: 'mono', text: v }));
  const SAFE = /^https:\/\/(urlhaus\.abuse\.ch|(www\.)?phishtank\.(com|org))\//;

  function ring(level, score) {
    const c = App.COLORS[level], w = el('div', { class: 'ringwrap', style: '--rc:' + c });
    w.innerHTML = '<svg viewBox="0 0 120 120"><circle class="ring-bg" cx="60" cy="60" r="52"/><circle class="ring-fg" cx="60" cy="60" r="52"/></svg>';
    w.appendChild(el('div', { class: 'mid' }, el('b', { text: level }), el('small', { text: score + ' / 100' })));
    setTimeout(() => { const fg = w.querySelector('.ring-fg'); fg.style.strokeDashoffset = 326.7 * (1 - score / 100); }, 60);
    return w;
  }
  function provider(r) {
    const d = r.detail || {}, ref = d.reference || d.detail_url;
    return el('div', { class: 'prov ' + r.status }, el('span', { class: 'dot' }),
      el('div', { class: 'pn' }, r.provider === 'phishtank' ? 'PhishTank' : 'URLhaus', el('small', { text: (r.source === 'local_feed' ? 'local feed · ' : r.source === 'api' ? 'live · ' : '') + App.fmtDate(r.checked_at) })),
      ref && SAFE.test(ref) ? el('a', { href: ref, target: '_blank', rel: 'noopener noreferrer', class: 'small', text: 'record ↗' }) : null, App.badge(App.label(r.status), r.status));
  }
  function shap(node, exp) {
    const f = (exp.features || []).slice().reverse();
    App.plot(node, [{ type: 'bar', orientation: 'h', x: f.map((x) => x.shap_value), y: f.map((x) => (x.label || x.feature) + ' = ' + (x.value === null ? 'n/a' : +Number(x.value).toPrecision(3))),
      marker: { color: f.map((x) => (x.shap_value < 0 ? '#ff3347' : '#3ddc97')) }, hovertemplate: '%{y}<br>SHAP %{x:.4f}<extra></extra>' }],
      { margin: { l: 240, r: 15, t: 5, b: 38 }, height: 320, xaxis: { title: '← phishing        legitimate →' } });
  }

  function render(r) {
    clear(box);
    const p = r.prediction, k = r.risk;
    const verdict = el('section', { class: 'tile c5' }, el('h2', null, 'Verdict', el('span', { class: 'row' }, App.badge(r.mode === 'url_only' ? 'URL' : 'Page', 'info'), App.badge(r.source, 'neutral'))),
      ring(k.level, k.score), el('div', { class: 'mono small', style: 'word-break:break-all;margin-top:1rem;text-align:center', text: r.url }),
      ...(r.notices || []).map((n) => el('div', { class: 'notice warn small', text: n })), el('div', { class: 'small faint', style: 'text-align:center;margin-top:.5rem', text: App.fmtDate(r.scanned_at) }));
    const missing = p.missing_feature_names || [];
    const ml = el('section', { class: 'tile c4' }, el('h2', null, 'AI model', icon('cpu', 16)),
      el('div', { class: 'row' }, el('span', { class: 'badge ' + (p.class_name === 'phishing' ? 'High' : 'Low'), text: p.class_name }), el('span', { class: 'small faint', text: p.model_used })),
      el('div', { class: 'big', style: 'margin:.9rem 0 .5rem', text: App.pct(p.phishing_probability, 0) }), el('div', { class: 'meter' }, el('i', { style: 'width:' + (p.phishing_probability * 100).toFixed(1) + '%' })),
      el('div', { class: 'small muted', style: 'margin:.4rem 0 .8rem', text: 'phishing probability' }),
      kv('Confidence', App.pct(p.confidence)), kv('Threshold', String(+p.threshold.toFixed(2))),
      p.applicability && !p.applicability.in_validated_scope ? el('div', { class: 'notice warn small', text: 'Unusual URL shape for this model. Verdict capped.' }) : null,
      missing.length ? el('details', { style: 'margin-top:.6rem' }, el('summary', null, missing.length + ' imputed features', el('i', { class: 'chev' }, icon('chevron-down', 16))), el('div', { class: 'dbody', text: missing.join(', ') })) : null);
    const ti = el('section', { class: 'tile c3' }, el('h2', null, 'Threat intel', icon('radar', 16)), ...r.threat_intel.results.map(provider), el('div', { class: 'small faint', text: 'No match ≠ safe.' }));
    const shapDiv = el('div', { id: 'shap-chart', class: 'chart' });
    const why = el('section', { class: 'tile c7' }, el('h2', null, 'Why', icon('sparkles', 16)), r.explanation ? el('div', null, shapDiv,
      el('details', { style: 'margin-top:.6rem' }, el('summary', null, 'In words', el('i', { class: 'chev' }, icon('chevron-down', 16))), el('div', { class: 'dbody' }, el('ul', null, (r.explanation.narrative || []).map((s) => el('li', { text: s })))))) : App.empty('No explanation.'));
    const cav = k.caveats.filter((c) => !k.evidence.some((e) => e.detail === c));
    const ev = el('section', { class: 'tile c5' }, el('h2', null, 'Evidence', icon('layers', 16)),
      ...k.evidence.map((e) => el('div', { class: 'ev ' + e.status }, el('div', { class: 'en' }, e.provider || App.label(e.source), el('small', { text: e.detail })), el('span', { class: 'pts', text: '+' + e.points }))),
      k.rules_applied.length ? el('details', { style: 'margin-top:.6rem' }, el('summary', null, 'Rules applied', el('i', { class: 'chev' }, icon('chevron-down', 16))), el('div', { class: 'dbody' }, el('ul', null, k.rules_applied.map((x) => el('li', { text: x }))))) : null,
      cav.length ? el('details', null, el('summary', null, 'Caveats', el('i', { class: 'chev' }, icon('chevron-down', 16))), el('div', { class: 'dbody' }, el('ul', null, cav.map((x) => el('li', { text: x }))))) : null);
    box.appendChild(el('div', { class: 'bento' }, verdict, ml, ti, why, ev, el('section', { class: 'tile c12' }, actions(r))));
    if (r.explanation) shap(shapDiv, r.explanation);
    box.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function actions(r) {
    if (!App.can('analyst')) return el('div', { class: 'muted', text: 'Analyst role needed for cases and feedback.' });
    const msg = el('span', { class: 'small muted' }), note = el('input', { type: 'text', placeholder: 'Feedback comment (optional)', maxlength: 500, style: 'max-width:320px' });
    const open = el('button', { class: 'btn primary' }, icon('clipboard', 16), r.open_investigation_id ? 'Case #' + r.open_investigation_id : 'Open case');
    open.addEventListener('click', async () => {
      if (r.open_investigation_id) { location.href = 'investigations.html?id=' + r.open_investigation_id; return; }
      try { const i = await api('/api/investigations', { method: 'POST', body: { scan_id: r.scan_id } }); location.href = 'investigations.html?id=' + i.id; }
      catch (e) { if (e.status === 409 && e.body && e.body.detail.existing_investigation_id) location.href = 'investigations.html?id=' + e.body.detail.existing_investigation_id; else App.toast(e.message, 'err'); }
    });
    const fb = (ok) => async () => { try { await api('/api/feedback', { method: 'POST', body: { scan_id: r.scan_id, prediction_correct: ok, comment: note.value } }); msg.textContent = 'Saved for review.'; App.toast('Feedback saved', 'ok'); } catch (e) { App.toast(e.message, 'err'); } };
    return el('div', { class: 'row' }, open, el('button', { class: 'btn', onclick: fb(true) }, icon('check', 16), 'Model right'), el('button', { class: 'btn', onclick: fb(false) }, icon('x', 16), 'Model wrong'), note, msg);
  }

  async function recent() {
    const host = clear($('#recent')); host.appendChild(App.spinner());
    try {
      const d = await api('/api/scans?limit=14'); clear(host);
      if (!d.items.length) { host.appendChild(App.empty('No scans yet.')); return; }
      d.items.forEach((s) => { const c = el('div', { class: 'rchip', style: '--rc:' + App.COLORS[s.risk_level] }, el('div', { class: 'u', title: s.url, text: s.url }), el('div', { class: 'row' }, App.riskBadge(s.risk_level), el('span', { class: 'small faint', text: App.ago(s.scanned_at) })));
        c.addEventListener('click', async () => { try { box.replaceChildren(App.spinner()); render(await api('/api/scans/' + s.scan_id)); } catch (e) { box.replaceChildren(App.errorBox(e)); } }); host.appendChild(c); });
    } catch (e) { clear(host).appendChild(App.errorBox(e)); }
  }

  document.querySelectorAll('input[name=mode]').forEach((r) => r.addEventListener('change', () => $('#page-input').classList.toggle('hidden', document.querySelector('input[name=mode]:checked').value !== 'page')));
  $('#html-file').addEventListener('change', async (e) => { const f = e.target.files[0]; if (!f) return; if (f.size > 1.4e6) { App.toast('File over 1.4 MB', 'err'); return; } $('#html').value = await f.text(); });
  $('#scan-form').addEventListener('submit', async (ev) => {
    ev.preventDefault(); const err = $('#scan-error'), btn = $('#scan-btn'); err.classList.add('hidden');
    const url = $('#url').value.trim();
    if (!/^https?:\/\//i.test(url)) { err.textContent = 'Start with http:// or https://'; err.classList.remove('hidden'); return; }
    const page = document.querySelector('input[name=mode]:checked').value === 'page', html = $('#html').value;
    if (page && !html.trim()) { err.textContent = 'Paste or upload the page HTML.'; err.classList.remove('hidden'); return; }
    btn.disabled = true; btn.textContent = 'Analysing…'; box.replaceChildren(App.spinner('Analysing…'));
    try { render(page ? await api('/api/scan/webpage', { method: 'POST', body: { url, html, source: 'web' } }) : await api('/api/scan/url', { method: 'POST', body: { url, source: 'web' } })); recent(); }
    catch (e) { box.replaceChildren(); err.textContent = e.message; err.classList.remove('hidden'); } finally { btn.disabled = false; btn.textContent = 'Analyse'; }
  });
  const pre = new URLSearchParams(location.search).get('url'); if (pre) $('#url').value = pre;
  recent();
})();
