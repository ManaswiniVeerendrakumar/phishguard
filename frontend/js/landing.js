App.publicNav('index.html');
(() => {
  const { el, icon } = App;
  const typed = document.getElementById('demo-typed'), fg = document.getElementById('g-fg'), gauge = document.getElementById('gauge');
  const lvl = document.getElementById('g-level'), score = document.getElementById('g-score'), sigs = document.getElementById('signals');
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const SCEN = [
    { url: 'http://paypa1-secure-login.xyz/verify', level: 'Critical', n: 92, color: '#ff3347', sig: [['cpu', 'ML model', 'Phishing', 'bad'], ['radar', 'PhishTank', 'Listed', 'bad'], ['sparkles', 'Top signal', 'Odd domain', 'bad']] },
    { url: 'https://www.wikipedia.org', level: 'Low', n: 6, color: '#3ddc97', sig: [['cpu', 'ML model', 'Legitimate', 'ok'], ['radar', 'PhishTank', 'No match', ''], ['sparkles', 'Top signal', 'Clean URL', 'ok']] },
    { url: 'https://login-update.example-bank.top/signin', level: 'High', n: 63, color: '#ff7a3d', sig: [['cpu', 'ML model', 'Phishing', 'bad'], ['radar', 'URLhaus', 'No match', ''], ['sparkles', 'Top signal', 'Long subdomain', 'bad']] },
  ];
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  async function show(s, fast) {
    gauge.style.setProperty('--gc', '#ab9fa6'); sigs.replaceChildren(); lvl.textContent = '···'; score.textContent = 'analysing';
    fg.style.transition = 'none'; fg.style.opacity = 0; fg.style.strokeDashoffset = 157; void fg.getBoundingClientRect(); fg.style.transition = '';
    typed.textContent = '';
    for (const ch of s.url) { typed.textContent += ch; if (!fast) await sleep(38); }
    if (!fast) await sleep(300);
    sigs.appendChild(el('div', { class: 'analysing' }, el('span', { class: 'spinner' }), 'Analysing…'));
    if (!fast) await sleep(900);
    sigs.replaceChildren(); gauge.style.setProperty('--gc', s.color); fg.style.opacity = 1; fg.style.strokeDashoffset = 157 * (1 - s.n / 100);
    lvl.textContent = s.level; score.textContent = 'score ' + s.n + ' / 100';
    s.sig.forEach(([ic, label, val, kind], i) => sigs.appendChild(el('div', { class: 'sig ' + kind, style: 'animation-delay:' + (i * 0.18) + 's' }, el('span', { class: 'si' }, icon(ic, 17)), el('span', { class: 'sl', text: label }), el('span', { class: 'sv', text: val }))));
  }
  (async () => { if (reduce) { await show(SCEN[0], true); return; } let i = 0; for (;;) { await show(SCEN[i % SCEN.length]); await sleep(3800); i++; if (document.hidden) await sleep(2000); } })();
})();
