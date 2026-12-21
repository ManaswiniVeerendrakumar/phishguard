"""Extract webpage indicators from caller-provided HTML; never fetches URLs."""
from html.parser import HTMLParser

class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True); self.title=False; self.title_text=[]; self.tags=[]; self.line_lengths=[]
    def handle_starttag(self, tag, attrs):
        d=dict(attrs); self.tags.append((tag.lower(),{str(k).lower():v for k,v in d.items()}))
        if tag.lower()=="title": self.title=True
    def handle_endtag(self,tag):
        if tag.lower()=="title": self.title=False
    def handle_data(self,data):
        if self.title:self.title_text.append(data)

# Page-derived model inputs a caller may legitimately supply (everything except URL-derived columns).
PAGE_FEATURE_NAMES=("LineOfCode","LargestLineLength","HasTitle","DomainTitleMatchScore","URLTitleMatchScore","HasFavicon","Robots","IsResponsive",
 "NoOfURLRedirect","NoOfSelfRedirect","HasDescription","NoOfPopup","NoOfiFrame","HasExternalFormSubmit","HasSocialNet","HasSubmitButton",
 "HasHiddenFields","HasPasswordField","Bank","Pay","Crypto","HasCopyrightInfo","NoOfImage","NoOfCSS","NoOfJS","NoOfSelfRef","NoOfEmptyRef","NoOfExternalRef")

def sanitize_page_features(features):
    """Keep only known page-feature names with finite, bounded numeric values (client-supplied input is untrusted)."""
    import math
    clean={}
    for name,value in (features or {}).items():
        if name not in PAGE_FEATURE_NAMES: continue
        try: v=float(value)
        except (TypeError,ValueError): continue
        if math.isfinite(v) and 0<=v<=1e8: clean[name]=v
    return clean

def _link_counts(tags, url):
    """Approximate the dataset's link indicators: same-site (relative or same host), empty and external hyperlinks."""
    from urllib.parse import urlsplit
    try: host=(urlsplit(url if "://" in url else "http://"+url).hostname or "").lower().removeprefix("www.")
    except ValueError: host=""
    self_ref=empty=external=0
    for t,a in tags:
        if t!="a": continue
        href=(a.get("href") or "").strip()
        if href in ("","#") or href.lower().startswith(("javascript:","mailto:","tel:")): empty+=1; continue
        if href.lower().startswith(("http://","https://","//")):
            try: h=(urlsplit(href if not href.startswith("//") else "http:"+href).hostname or "").lower().removeprefix("www.")
            except ValueError: h=""
            if h and h==host: self_ref+=1
            else: external+=1
        else: self_ref+=1
    return self_ref,empty,external

def extract_webpage_features(html: str, url: str | None = None):
    """Page indicators from caller-supplied HTML. With ``url`` also adds link-count and keyword indicators
    (approximations of the dataset's definitions; title-match scores remain unsupported and are imputed)."""
    if not isinstance(html,str): raise TypeError("html must be a string supplied by the caller")
    p=_PageParser(); p.feed(html); tags=p.tags
    def count(tag): return sum(t==tag for t,a in tags)
    def has(tag): return int(count(tag)>0)
    title=" ".join(p.title_text).strip()
    meta=any(a.get("name","").lower()=="description" for t,a in tags if t=="meta")
    password=any(t=="input" and a.get("type","").lower()=="password" for t,a in tags)
    hidden=any(t=="input" and a.get("type","").lower()=="hidden" for t,a in tags)
    ext_form=any(t=="form" and a.get("action","").startswith(("http://","https://")) for t,a in tags)
    out={"LineOfCode":html.count("\n")+1,"LargestLineLength":max((len(x) for x in html.splitlines()),default=0),
      "HasTitle":int(bool(title)),"HasDescription":int(meta),"HasFavicon":int(any(t=="link" and "icon" in a.get("rel","").lower() for t,a in tags)),
      "NoOfiFrame":count("iframe"),"NoOfJS":sum(t=="script" for t,a in tags),"NoOfCSS":sum(t=="link" and a.get("rel","").lower()=="stylesheet" for t,a in tags),
      "HasPasswordField":int(password),"HasHiddenFields":int(hidden),"HasExternalFormSubmit":int(ext_form),
      "HasSubmitButton":int(any(t=="button" and a.get("type","").lower()=="submit" for t,a in tags) or any(t=="input" and a.get("type","").lower()=="submit" for t,a in tags)),
      "NoOfImage":count("img"),"NoOfPopup":int("window.open" in html.lower()),"NoOfURLRedirect":int("http-equiv=\"refresh\"" in html.lower() or "http-equiv='refresh'" in html.lower()),
      "HasSocialNet":int(any(x in html.lower() for x in ("facebook.com","instagram.com","linkedin.com","twitter.com","x.com"))),
      "HasCopyrightInfo":int("copyright" in html.lower() or "©" in html),"IsResponsive":int("name=\"viewport\"" in html.lower() or "name='viewport'" in html.lower()),
      "Robots":int(any(t=="meta" and a.get("name","").lower()=="robots" for t,a in tags))}
    if url is not None:
        low=html.lower(); sr,er,xr=_link_counts(tags,url)
        out.update({"NoOfSelfRef":sr,"NoOfEmptyRef":er,"NoOfExternalRef":xr,
          "Bank":int(any(w in low for w in ("bank","banking","iban","swift code"))),
          "Pay":int(any(w in low for w in ("payment","paypal","checkout","credit card","debit card"))),
          "Crypto":int(any(w in low for w in ("bitcoin","crypto","ethereum","wallet","blockchain")))})
    return out

def extract_webpage_features_from_url(url, *, timeout=5):
    """Disabled by design: callers must retrieve content in an SSRF-hardened service."""
    raise NotImplementedError("Network fetching is intentionally not implemented; pass safely obtained HTML to extract_webpage_features().")
