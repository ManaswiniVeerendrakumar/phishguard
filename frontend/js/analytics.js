(() => {
  const { el, $, clear, api } = App;
  if (!App.requireAuth()) return; App.shell('analytics.html', 'Analytics');
  const none = (id, t) => clear(document.getElementById(id)).appendChild(App.empty(t));
  (async () => {
    try {
      const [v, ti, hosts, s, m] = await Promise.all([api('/api/analytics/verdicts'), api('/api/analytics/threat-intel'), api('/api/analytics/top-hosts'), api('/api/analytics/summary'), api('/api/analytics/model-metrics')]);
      const modes = Object.keys(v.by_mode), RED = '#ff3347', GREEN = '#3ddc97', GREY = '#6f656b';
      if (!modes.length) ['c-modes', 'c-hist', 'c-ti', 'c-hosts', 'c-src'].forEach((i) => none(i, 'No scans yet.'));
      else {
        App.plot('c-modes', ['phishing', 'legitimate'].map((c) => ({ type: 'bar', name: c, x: modes.map(App.label), y: modes.map((k) => v.by_mode[k][c] || 0), marker: { color: c === 'phishing' ? RED : GREEN } })), { barmode: 'group', yaxis: { dtick: 1, rangemode: 'tozero' } });
        const order = ['0-24', '25-49', '50-74', '75-100'], h = Object.fromEntries(v.score_histogram.map((b) => [b.bucket, b.count]));
        App.plot('c-hist', [{ type: 'bar', x: ['Low', 'Medium', 'High', 'Critical'], y: order.map((o) => h[o] || 0), marker: { color: ['Low', 'Medium', 'High', 'Critical'].map((l) => App.COLORS[l]) } }], { yaxis: { dtick: 1, rangemode: 'tozero' } });
        const provs = Object.keys(ti);
        if (provs.length) App.plot('c-ti', [['match', RED], ['no_match', GREY], ['unavailable', '#f5b942']].map(([k, c]) => ({ type: 'bar', name: App.label(k), x: provs, y: provs.map((p) => ti[p][k] || 0), marker: { color: c } })), { barmode: 'stack' }); else none('c-ti', 'No lookups yet.');
        if (hosts.length) App.plot('c-hosts', [{ type: 'bar', orientation: 'h', y: hosts.map((x) => x.host).reverse(), x: hosts.map((x) => x.scans).reverse(), marker: { color: RED } }], { margin: { l: 150, r: 15, t: 5, b: 35 }, xaxis: { dtick: 1 } }); else none('c-hosts', 'None flagged yet.');
        const src = Object.keys(v.by_source); App.plot('c-src', [{ type: 'pie', hole: .6, labels: src, values: src.map((k) => v.by_source[k]), marker: { colors: [RED, '#ab9fa6', '#ffb3bf'], line: { color: '#09080b', width: 3 } }, textinfo: 'value', textfont: { color: '#fff' } }], { margin: { l: 10, r: 10, t: 10, b: 30 }, legend: { orientation: 'h', y: -.05 } });
      }
      const f = s.feedback, fb = clear($('#fb'));
      if (!f.total) fb.appendChild(App.empty('No feedback yet.'));
      else { fb.append(...[['Submitted', f.total], ['Marked right', f.marked_correct], ['Marked wrong', f.marked_incorrect], ['Pending review', f.pending_review], ['Agreement', App.pct(f.analyst_agreement_rate)]].map(([k, val]) => el('div', { class: 'stat' }, el('span', { class: 'muted', text: k }), el('b', { text: String(val) })))); }
      const mb = clear($('#metrics'));
      if (!m.available) { mb.appendChild(App.empty('No evaluation reports found.')); return; }
      const rows = [['accuracy', 'Accuracy'], ['f1_phishing', 'F1'], ['roc_auc', 'ROC-AUC'], ['false_positive_rate', 'False positives'], ['false_negative_rate', 'False negatives']];
      const fmt = (x) => (x === undefined ? '–' : (x * 100).toFixed(2) + '%');
      mb.appendChild(el('div', { class: 'mgrid' }, ...rows.flatMap(([k, t]) => [el('div', { class: 'metric' }, el('span', { text: t + ' · URL' }), el('b', { text: fmt(m.url && m.url[k]) })), el('div', { class: 'metric' }, el('span', { text: t + ' · Page' }), el('b', { text: fmt(m.webpage && m.webpage[k]) }))])));
    } catch (e) { $('#c-modes').replaceChildren(App.errorBox(e)); }
  })();
})();
