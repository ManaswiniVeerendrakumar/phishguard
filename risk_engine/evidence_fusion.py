"""Evidence fusion: turn model output, threat intelligence and page indicators into separate, visible evidence items.

Nothing here averages unrelated percentages. Each source contributes *points* under a documented rubric
(see risk_scoring.py); the raw probability is always kept next to its points so analysts can audit the result.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
TRUSTED_FILE = ROOT / "data" / "external" / "trusted_domains.txt"

# ---- documented rubric (see documentation/reports/risk_scoring.md) -------------------------------------------
ML_POINTS = {"phish_very_high": 55, "phish_high": 45, "phish_other": 30, "legit_borderline": 10}
ML_CAP_UNVALIDATED_SCOPE = 35      # URL shape never seen as 'legitimate' in training data
ML_CAP_MANY_MISSING = 40           # webpage model with >= MISSING_FEATURE_LIMIT features imputed
MISSING_FEATURE_LIMIT = 5
TI_POINTS = {"phishtank_verified": 60, "phishtank_unverified": 25, "urlhaus_online": 60, "urlhaus_offline": 35, "urlhaus_other": 30}
TI_CORROBORATION_BONUS = 10
TI_CAP = 70
PAGE_CAP = 15


@lru_cache(maxsize=4)
def _load_trusted(path: str, mtime: float) -> frozenset:
    hosts = set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            hosts.add(line)
    return frozenset(hosts)


def trusted_hosts(path: Path | str | None = None) -> frozenset:
    p = Path(path or os.getenv("TRUSTED_DOMAINS_FILE", TRUSTED_FILE))
    return _load_trusted(str(p), p.stat().st_mtime) if p.is_file() else frozenset()


def model_applicability(url: str, model_kind: str = "url", missing_features: list | None = None) -> dict:
    """Is this URL inside the data distribution for which the model's phishing verdicts were validated?

    Measured on the supplied PhiUSIIL CSV: 100% of legitimate rows are https://www.<domain> with no path/query,
    so for every other URL shape the false-positive rate of a 'phishing' verdict has NOT been measured.
    """
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    notes, in_scope = [], True
    if parts.scheme != "https":
        in_scope = False; notes.append("scheme is not https")
    if not host.startswith("www."):
        in_scope = False; notes.append("host does not start with 'www.'")
    if parts.path not in ("", "/") or parts.query:
        in_scope = False; notes.append("URL has a path or query string")
    missing = list(missing_features or [])
    many_missing = model_kind == "webpage" and len(missing) >= MISSING_FEATURE_LIMIT
    if many_missing:
        notes.append(f"{len(missing)} webpage features could not be measured and were imputed")
    return {"in_validated_scope": in_scope, "many_features_imputed": many_missing, "reasons": notes,
            "explanation": ("URL matches the only legitimate shape in the training data (https://www.<domain>)."
                            if in_scope else
                            "The training data's legitimate class only contains https://www.<domain> root URLs; the model's "
                            "phishing verdicts on other URL shapes have an unmeasured false-positive rate.")}


def _ml_evidence(prediction: dict, url: str, trusted: frozenset) -> tuple[dict, dict]:
    kind = prediction.get("model_kind", "url")
    p_phish = float(prediction["phishing_probability"])
    is_phish = prediction.get("class_name") == "phishing" or prediction.get("predicted_class") == 0
    applic = model_applicability(url, kind, prediction.get("missing_feature_names"))
    host = (urlsplit(url).hostname or "").lower()
    source = f"ml_{kind}_model"
    base = {"source": source, "family": "ml", "probability": round(p_phish, 4),
            "model": f"{prediction.get('model_used')} v{prediction.get('model_version')}"}
    if is_phish:
        pts = ML_POINTS["phish_very_high"] if p_phish >= 0.90 else ML_POINTS["phish_high"] if p_phish >= 0.75 else ML_POINTS["phish_other"]
        raw_pts = pts
        reasons = []
        if not applic["in_validated_scope"]:
            pts = min(pts, ML_CAP_UNVALIDATED_SCOPE); reasons.append("unvalidated URL shape")
        if applic["many_features_imputed"]:
            pts = min(pts, ML_CAP_MANY_MISSING); reasons.append("many imputed page features")
        if host in trusted:
            pts = 0; reasons.append("host is on the analyst-managed trusted list")
        detail = f"Model predicts phishing (phishing probability {p_phish:.1%})."
        if pts != raw_pts:
            detail += f" Points reduced {raw_pts}->{pts}: {', '.join(reasons)}."
        return {**base, "signal": "ml_predicts_phishing", "status": "supports_phishing" if pts else "context",
                "points": pts, "detail": detail}, applic
    pts = ML_POINTS["legit_borderline"] if p_phish >= 0.30 else 0
    if host in trusted:
        pts = 0
    detail = (f"Model predicts legitimate (phishing probability {p_phish:.1%})."
              + (" Probability is borderline, small contribution added." if pts else ""))
    return {**base, "signal": "ml_predicts_legitimate", "status": "supports_phishing" if pts else "neutral",
            "points": pts, "detail": detail}, applic


def _ti_evidence(result: dict) -> dict:
    prov, status, d = result["provider"], result["status"], result.get("detail", {})
    base = {"source": prov, "family": "threat_intel", "provider": prov, "checked_at": result.get("checked_at"),
            "lookup_source": result.get("source")}
    if status == "match":
        if prov == "phishtank":
            if d.get("valid") is False:
                return {**base, "signal": "listed_but_invalid", "status": "context", "points": 0,
                        "detail": "PhishTank lists this URL but marks the entry as invalid/not phishing."}
            verified = bool(d.get("verified", False))
            return {**base, "signal": "confirmed_listing", "status": "supports_phishing",
                    "points": TI_POINTS["phishtank_verified" if verified else "phishtank_unverified"],
                    "detail": "Listed in PhishTank" + (" (community-verified phish)." if verified else " (submission not yet verified).")}
        st = str(d.get("url_status", "")).lower()
        key = "urlhaus_online" if st == "online" else "urlhaus_offline" if st == "offline" else "urlhaus_other"
        return {**base, "signal": "confirmed_listing", "status": "supports_phishing", "points": TI_POINTS[key],
                "detail": f"Listed in URLhaus (status: {st or 'unknown'}, threat: {d.get('threat') or 'n/a'})."}
    if status == "no_match":
        return {**base, "signal": "no_match", "status": "no_match", "points": 0,
                "detail": f"{prov} has no record of this URL. This is NOT evidence that the URL is safe."}
    return {**base, "signal": "lookup_unavailable", "status": "unavailable", "points": 0,
            "detail": f"{prov} lookup unavailable: {result.get('reason') or 'unknown reason'}. Coverage gap, not a safe verdict."}


def _page_evidence(features: dict | None) -> dict | None:
    if not features:
        return None
    pts, notes = 0, []
    if features.get("HasPasswordField") and features.get("HasExternalFormSubmit"):
        pts += 10; notes.append("password field on a page whose form submits to another site")
    elif features.get("HasPasswordField"):
        pts += 5; notes.append("page asks for a password (normal on genuine login pages)")
    if (features.get("NoOfiFrame") or 0) > 0:
        pts += 3; notes.append("contains iframes")
    if (features.get("NoOfPopup") or 0) > 0:
        pts += 2; notes.append("opens pop-up windows")
    pts = min(pts, PAGE_CAP)
    return {"source": "page_indicators", "family": "page", "signal": "page_indicators",
            "status": "supports_phishing" if pts else "neutral", "points": pts,
            "detail": ("Observed: " + "; ".join(notes) + ".") if notes else "No risky page indicators observed in the supplied page features."}


def build_evidence(prediction: dict, ti_results: list[dict], url: str, page_features: dict | None = None,
                   trusted: frozenset | None = None) -> tuple[list[dict], dict]:
    trusted = trusted_hosts() if trusted is None else trusted
    ml, applic = _ml_evidence(prediction, url, trusted)
    ti = [_ti_evidence(r) for r in ti_results]
    evidence = [ml, *ti]
    page = _page_evidence(page_features)
    if page:
        evidence.append(page)
    return evidence, applic
