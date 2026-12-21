"""Pure URL string feature extraction; performs no network requests."""
from urllib.parse import urlsplit
import ipaddress, re
from ml_engine.preprocessing.prepare_features import URL_FEATURES

def extract_url_features(url: str):
    if not isinstance(url,str) or not url.strip(): raise ValueError("url must be a non-empty string")
    raw=url.strip(); candidate=raw if "://" in raw else "http://"+raw
    try: parts=urlsplit(candidate); host=parts.hostname or ""
    except ValueError as exc: raise ValueError(f"Invalid URL: {exc}") from exc
    try: ipaddress.ip_address(host); is_ip=1
    except ValueError: is_ip=0
    labels=[p for p in host.split(".") if p]
    tld=labels[-1] if len(labels)>1 else ""
    www_dot=host.lower().startswith("www.")
    lexical_host=host[4:] if www_dot else host
    feature_text=lexical_host+parts.path+(("?"+parts.query) if parts.query else "")+(("#"+parts.fragment) if parts.fragment else "")
    special=sum(not ch.isalnum() for ch in feature_text)
    obscured=len(re.findall(r"%[0-9a-fA-F]{2}|(?:0x[0-9a-fA-F]+)",raw))
    count=len(raw) or 1
    return {"URLLength":len(raw),"DomainLength":len(host),"IsDomainIP":is_ip,"TLDLength":len(tld),
      "NoOfSubDomain":max(0,host.count(".")-int(www_dot)),"HasObfuscation":int(obscured>0),"NoOfObfuscatedChar":obscured,
      "ObfuscationRatio":obscured/count,"NoOfLettersInURL":sum(c.isalpha() for c in feature_text),
      "LetterRatioInURL":sum(c.isalpha() for c in feature_text)/count,"NoOfDegitsInURL":sum(c.isdigit() for c in feature_text),
      "DegitRatioInURL":sum(c.isdigit() for c in feature_text)/count,"NoOfEqualsInURL":raw.count("="),
      "NoOfQMarkInURL":raw.count("?"),"NoOfAmpersandInURL":raw.count("&"),
      "NoOfOtherSpecialCharsInURL":special,"SpacialCharRatioInURL":special/count,
      "IsHTTPS":int(parts.scheme.lower()=="https")}

def to_ordered_vector(url, feature_names=URL_FEATURES):
    row=extract_url_features(url)
    missing=set(feature_names)-row.keys()
    if missing: raise ValueError(f"Unsupported URL feature schema: {sorted(missing)}")
    return {name:row[name] for name in feature_names}
