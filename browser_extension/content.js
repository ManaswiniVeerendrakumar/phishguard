/* Injected ONLY when the user clicks "Analyse page content" in the popup (activeTab + scripting).
   It measures page indicators locally and RETURNS NUMBERS ONLY - the page HTML is never transmitted. */
(() => {
  const html = document.documentElement.outerHTML || '';
  const low = html.toLowerCase();
  const q = (sel) => document.querySelectorAll(sel).length;
  const host = location.hostname.toLowerCase().replace(/^www\./, '');
  let self = 0, empty = 0, external = 0;
  document.querySelectorAll('a').forEach((a) => {
    const href = (a.getAttribute('href') || '').trim();
    if (href === '' || href === '#' || /^(javascript|mailto|tel):/i.test(href)) { empty++; return; }
    if (/^(https?:)?\/\//i.test(href)) { try { const h = new URL(href, location.href).hostname.toLowerCase().replace(/^www\./, ''); h === host ? self++ : external++; } catch { external++; } }
    else self++;
  });
  const lines = html.split('\n');
  const has = (b) => (b ? 1 : 0);
  const metaName = (n) => !!document.querySelector(`meta[name="${n}" i]`);
  const forms = Array.from(document.forms);
  return {
    LineOfCode: lines.length, LargestLineLength: lines.reduce((m, l) => Math.max(m, l.length), 0),
    HasTitle: has((document.title || '').trim()), HasFavicon: has(document.querySelector('link[rel~="icon" i]')),
    Robots: has(metaName('robots')), IsResponsive: has(metaName('viewport')), HasDescription: has(metaName('description')),
    NoOfURLRedirect: has(document.querySelector('meta[http-equiv="refresh" i]')), NoOfPopup: has(low.includes('window.open')),
    NoOfiFrame: q('iframe'), NoOfJS: q('script'), NoOfCSS: q('link[rel="stylesheet" i]'), NoOfImage: q('img'),
    HasPasswordField: has(q('input[type="password" i]')), HasHiddenFields: has(q('input[type="hidden" i]')),
    HasSubmitButton: has(q('button[type="submit" i], input[type="submit" i]')),
    HasExternalFormSubmit: has(forms.some((f) => /^https?:\/\//i.test(f.getAttribute('action') || ''))),
    HasSocialNet: has(['facebook.com', 'instagram.com', 'linkedin.com', 'twitter.com', 'x.com'].some((d) => low.includes(d))),
    HasCopyrightInfo: has(low.includes('copyright') || html.includes('\u00a9')),
    NoOfSelfRef: self, NoOfEmptyRef: empty, NoOfExternalRef: external,
    Bank: has(['bank', 'banking', 'iban', 'swift code'].some((w) => low.includes(w))),
    Pay: has(['payment', 'paypal', 'checkout', 'credit card', 'debit card'].some((w) => low.includes(w))),
    Crypto: has(['bitcoin', 'crypto', 'ethereum', 'wallet', 'blockchain'].some((w) => low.includes(w))),
  };
})();
