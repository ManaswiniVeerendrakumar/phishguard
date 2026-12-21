/* Ambient effects: glittering red/rose particles, scroll reveal, card tilt, count-up. No blue. */
(() => {
  if (window.__fx) return; window.__fx = true;
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches, body = document.body;
  ['fx-grid', 'fx-vig'].forEach((c) => { const d = document.createElement('div'); d.className = c; body.prepend(d); });
  const cv = document.createElement('canvas'); cv.id = 'fx'; body.prepend(cv);
  const ctx = cv.getContext('2d'); let W = 0, H = 0, parts = [], mx = 0, my = 0, tx = 0, ty = 0, run = true;
  const dpr = Math.min(devicePixelRatio || 1, 2);
  const COL = [[255, 51, 71], [255, 51, 71], [200, 16, 46], [255, 128, 149], [255, 214, 220]];
  const make = (init) => { const star = Math.random() < 0.25; return { x: Math.random() * W, y: init ? Math.random() * H : H + 10, r: star ? 1.5 + Math.random() * 2 : 0.4 + Math.random() * 1.4,
    vx: (Math.random() - 0.5) * 0.1, vy: -(0.05 + Math.random() * 0.25), c: COL[Math.floor(Math.random() * COL.length)], star, ph: Math.random() * 6.28, sp: 0.6 + Math.random() * 1.8, z: 0.3 + Math.random() }; };
  function resize() { W = innerWidth; H = innerHeight; cv.width = W * dpr; cv.height = H * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0); parts = Array.from({ length: Math.min(120, Math.floor(W * H / 15000)) }, () => make(true)); }
  function star(x, y, r, a, c) { ctx.save(); ctx.translate(x, y); ctx.fillStyle = `rgba(${c[0]},${c[1]},${c[2]},${a})`; ctx.beginPath(); for (let i = 0; i < 8; i++) { const rr = i % 2 ? r * 0.28 : r * 2.3, g = Math.PI / 4 * i; ctx.lineTo(Math.cos(g) * rr, Math.sin(g) * rr); } ctx.closePath(); ctx.fill(); ctx.restore(); }
  function frame(t) {
    if (!run) return; ctx.clearRect(0, 0, W, H); ctx.globalCompositeOperation = 'lighter'; mx += (tx - mx) * 0.04; my += (ty - my) * 0.04;
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i]; p.x += p.vx; p.y += p.vy; if (p.y < -10 || p.x < -10 || p.x > W + 10) parts[i] = make(false);
      const tw = 0.5 + 0.5 * Math.sin(t * 0.001 * p.sp + p.ph), a = (p.star ? 0.35 : 0.18) + tw * (p.star ? 0.65 : 0.5), x = p.x + mx * 24 * p.z, y = p.y + my * 24 * p.z, c = p.c;
      if (p.star) star(x, y, p.r * (0.7 + tw * 0.6), a, c);
      const R = p.r * (p.star ? 7 : 4), g = ctx.createRadialGradient(x, y, 0, x, y, R); g.addColorStop(0, `rgba(${c[0]},${c[1]},${c[2]},${a})`); g.addColorStop(1, `rgba(${c[0]},${c[1]},${c[2]},0)`);
      ctx.fillStyle = g; ctx.beginPath(); ctx.arc(x, y, R, 0, 6.283); ctx.fill();
    }
    ctx.globalCompositeOperation = 'source-over'; requestAnimationFrame(frame);
  }
  resize(); addEventListener('resize', resize);
  addEventListener('pointermove', (e) => { tx = e.clientX / W - 0.5; ty = e.clientY / H - 0.5; }, { passive: true });
  document.addEventListener('visibilitychange', () => { run = !document.hidden; if (run && !reduce) requestAnimationFrame(frame); });
  if (reduce) { frame(0); run = false; } else requestAnimationFrame(frame);

  const countUp = (n) => { const end = Number(n.dataset.count), t0 = performance.now(); if (reduce) { n.textContent = end.toLocaleString(); return; }
    const s = (t) => { const k = Math.min(1, (t - t0) / 1600), e = 1 - Math.pow(1 - k, 3); n.textContent = Math.round(end * e).toLocaleString(); if (k < 1) requestAnimationFrame(s); }; requestAnimationFrame(s); };
  const io = 'IntersectionObserver' in window ? new IntersectionObserver((es) => es.forEach((en) => { if (!en.isIntersecting) return; en.target.classList.add('in'); en.target.querySelectorAll('[data-count]').forEach(countUp); if (en.target.dataset.count) countUp(en.target); io.unobserve(en.target); }), { threshold: 0.12 }) : null;
  document.querySelectorAll('.reveal,[data-count]').forEach((n) => { if (io) io.observe(n); else { n.classList.add('in'); if (n.dataset.count) countUp(n); } });
})();
