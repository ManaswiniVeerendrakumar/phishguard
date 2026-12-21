App.publicNav('login.html');
(async () => {
  const s = App.$('#backend-status');
  try { const h = await App.api('/api/health', { auth: false }); s.textContent = `Backend ${h.status} · DB ${h.database} · models ${Object.entries(h.models).map(([k, v]) => k + (v ? ' ✓' : ' ✗')).join(' ')}`; }
  catch (e) { s.textContent = 'Backend unreachable'; }
})();
App.$('#login-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const err = App.$('#login-error'), btn = App.$('#login-btn'); err.classList.add('hidden'); btn.disabled = true; btn.textContent = 'Signing in…';
  try {
    const r = await App.api('/api/auth/login', { method: 'POST', auth: false, body: { email: App.$('#email').value, password: App.$('#password').value } });
    sessionStorage.setItem('soc_token', r.access_token); sessionStorage.setItem('soc_user', JSON.stringify(r.user));
    const next = new URLSearchParams(location.search).get('next');
    location.href = next && /^[a-z]+\.html(\?.*)?$/.test(next) ? next : 'dashboard.html';
  } catch (e) { err.textContent = e.message; err.classList.remove('hidden'); btn.disabled = false; btn.textContent = 'Sign in'; }
});
