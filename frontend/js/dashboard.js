(() => {
  const { el, $, clear, api, icon } = App;
  if (!App.requireAuth()) return; App.shell('dashboard.html', 'Dashboard');
  $('#top-actions').appendChild(el('a', { class: 'btn primary', href: 'scan.html' }, icon('scan', 16), 'New scan'));
  const kpi = (l, v, hot) => el('div', { class: 'kpi' + (hot ? ' hot' : '') }, el('b', { text: String(v) }), el('span', { text: l }));
  async function load() {
    try {
      const [s, ts, feed, invs] = await Promise.all([api('/api/analytics/summary'), api('/api/analytics/timeseries?days=14'), api('/api/scans?limit=12'), App.can('analyst') ? api('/api/investigations?status=active&limit=8') : Promise.resolve(null)]);
      clear($('#kpis')).append(kpi('Total scans', s.total_scans), kpi('Last 24 h', s.scans_last_24h), kpi('High / Critical', s.flagged_scans, s.flagged_scans > 0), kpi('Open cases', s.open_investigations));
      const levels = ['Low', 'Medium', 'High', 'Critical'], present = levels.filter((l) => s.by_risk[l] > 0);
      if (!s.total_scans) { clear($('#donut')).appendChild(App.empty('No scans yet.')); clear($('#time-chart')).appendChild(App.empty('No scans yet.')); }
      else {
        App.plot('donut', [{ type: 'pie', hole: .66, labels: present, values: present.map((l) => s.by_risk[l]), marker: { colors: present.map((l) => App.COLORS[l]), line: { color: '#09080b', width: 3 } }, textinfo: 'value', textfont: { color: '#fff', size: 14 }, sort: false }],
          { margin: { l: 10, r: 10, t: 10, b: 30 }, showlegend: true, legend: { orientation: 'h', x: .5, xanchor: 'center', y: -.05 } });
        App.plot('time-chart', [{ type: 'bar', name: 'All', x: ts.points.map((p) => p.date), y: ts.points.map((p) => p.total), marker: { color: '#3a3238' } },
          { type: 'bar', name: 'High / Critical', x: ts.points.map((p) => p.date), y: ts.points.map((p) => p.flagged), marker: { color: '#ff3347' } }], { barmode: 'overlay', yaxis: { dtick: 1, rangemode: 'tozero' } });
      }
      const f = clear($('#feed'));
      if (!feed.items.length) f.appendChild(App.empty('Nothing scanned yet.'));
      feed.items.forEach((x, i) => f.appendChild(el('div', { class: 'frow', style: '--rc:' + App.COLORS[x.risk_level] + ';animation-delay:' + i * 0.03 + 's', onclick: () => { location.href = 'scan.html?url=' + encodeURIComponent(x.url); } },
        el('i'), el('div', { class: 'u', title: x.url, text: x.url }), App.riskBadge(x.risk_level), el('span', { class: 'small faint nowrap', text: App.ago(x.scanned_at) }))));
      const ib = clear($('#invs'));
      if (invs === null) ib.appendChild(App.empty('Analyst role needed.'));
      else if (!invs.items.length) ib.appendChild(App.empty('No active cases.'));
      else invs.items.forEach((i) => ib.appendChild(el('div', { class: 'kcard', style: '--rc:' + (App.COLORS[i.risk_level] || '#888'), onclick: () => { location.href = 'investigations.html?id=' + i.id; } },
        el('b', { text: '#' + i.id + ' ' + i.title }), el('div', { class: 'row' }, App.badge(i.priority, i.priority), el('span', { class: 'small faint', text: App.label(i.status) })))));
    } catch (e) { clear($('#feed')).appendChild(App.errorBox(e)); }
  }
  load(); setInterval(load, 30000);
})();
