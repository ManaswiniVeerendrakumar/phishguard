"""Risk scoring: thresholds, evidence separation, rules and caveats."""
import pytest

from risk_engine.evidence_fusion import model_applicability, trusted_hosts
from risk_engine.risk_scoring import assess_risk, level_for


def pred(cls="phishing", p=0.99, kind="url", missing=None):
    return {"class_name": cls, "predicted_class": 0 if cls == "phishing" else 1, "phishing_probability": p, "legitimate_probability": 1 - p,
            "model_kind": kind, "model_used": "RF", "model_version": "1", "missing_feature_names": missing or []}


def ti(provider, status, **detail):
    return {"provider": provider, "status": status, "detail": detail, "reason": "x", "checked_at": "2026-01-01T00:00:00+00:00", "source": "api"}


NOMATCH = [ti("phishtank", "no_match"), ti("urlhaus", "no_match")]
EVIL = "https://evil.xyz/login"


@pytest.mark.parametrize("score,level", [(0, "Low"), (24, "Low"), (25, "Medium"), (49, "Medium"), (50, "High"), (74, "High"), (75, "Critical"), (100, "Critical")])
def test_level_thresholds(score, level):
    assert level_for(score) == level


def test_ml_alone_outside_validated_scope_is_capped_at_medium():
    r = assess_risk(pred(p=0.999), NOMATCH, EVIL)
    assert r["level"] == "Medium" and r["breakdown"]["ml"] == 35
    assert any("outside the validated URL shape" in c for c in r["caveats"])


def test_ml_alone_in_validated_scope_can_reach_high():
    r = assess_risk(pred(p=0.97), NOMATCH, "https://www.suspicious.xyz")
    assert r["level"] == "High" and r["breakdown"]["ml"] == 55


def test_confirmed_ti_alone_is_high_not_critical():
    r = assess_risk(pred("legitimate", 0.01), [ti("phishtank", "match", verified=True, valid=True), ti("urlhaus", "no_match")], "https://www.x.com")
    assert r["level"] == "High" and r["breakdown"]["threat_intel"] == 60
    assert any(x.startswith("R5") for x in r["rules_applied"])          # model/intel disagreement flagged


def test_ml_plus_ti_is_critical_and_evidence_stays_separate():
    r = assess_risk(pred(p=0.99), [ti("phishtank", "match", verified=True, valid=True), ti("urlhaus", "match", url_status="online")], EVIL)
    assert r["level"] == "Critical" and r["score"] == 100
    sources = {e["source"] for e in r["evidence"]}
    assert {"ml_url_model", "phishtank", "urlhaus"} <= sources and any(x.startswith("R3") for x in r["rules_applied"])


def test_no_match_and_unavailable_add_zero_and_are_never_safe():
    r = assess_risk(pred("legitimate", 0.01), [ti("phishtank", "no_match"), ti("urlhaus", "unavailable")], "https://www.x.com")
    assert r["level"] == "Low" and r["breakdown"]["threat_intel"] == 0
    assert any("not proof of safety" in c or "unavailable" in c for c in r["caveats"]) and any(x.startswith("R4") for x in r["rules_applied"])


def test_ti_provider_unverified_and_offline_points():
    assert assess_risk(pred("legitimate", .01), [ti("phishtank", "match", verified=False, valid=True)], "https://www.x.com")["breakdown"]["threat_intel"] == 25
    assert assess_risk(pred("legitimate", .01), [ti("urlhaus", "match", url_status="offline")], "https://www.x.com")["breakdown"]["threat_intel"] == 35
    assert assess_risk(pred("legitimate", .01), [ti("phishtank", "match", verified=True, valid=False)], "https://www.x.com")["breakdown"]["threat_intel"] == 0


def test_trusted_host_suppresses_only_ml():
    assert "github.com" in trusted_hosts()
    r = assess_risk(pred(p=0.99), NOMATCH, "https://github.com/anthropics")
    assert r["level"] == "Low" and r["breakdown"]["ml"] == 0
    r = assess_risk(pred(p=0.99), [ti("urlhaus", "match", url_status="online")], "https://github.com/x/y")
    assert r["level"] == "High"                                         # TI still counts in full


def test_page_indicators_and_missing_feature_cap():
    page = {"HasPasswordField": 1, "HasExternalFormSubmit": 1, "NoOfiFrame": 1}
    r = assess_risk(pred(p=0.99, kind="webpage", missing=list("abcdef")), NOMATCH, "https://www.x.com/a", page_features=page)
    assert r["breakdown"]["page"] == 13 and r["breakdown"]["ml"] == 35        # unvalidated shape + imputed -> min cap
    assert any("imputed" in c for c in r["caveats"])


def test_applicability():
    assert model_applicability("https://www.example.com")["in_validated_scope"]
    assert not model_applicability("https://example.com")["in_validated_scope"]
    assert not model_applicability("http://www.example.com")["in_validated_scope"]
    assert not model_applicability("https://www.example.com/path")["in_validated_scope"]


def test_summary_lists_contributions():
    r = assess_risk(pred(p=0.99), NOMATCH, EVIL)
    assert "ml_url_model" in r["summary"] and str(r["score"]) in r["summary"]
