"""End-to-end API tests (FastAPI TestClient, in-memory DB, offline fake threat-intel provider)."""
import csv
from pathlib import Path

import pytest

from threat_intelligence.base import MATCH, UNAVAILABLE, ProviderResult
from database import connection
from database.models import Scan

URL = "https://secure-login-paypal.verify-account.xyz/signin?id=123"


def scan(client, h, url=URL, **kw):
    return client.post("/api/scan/url", json={"url": url, **kw}, headers=h)


def test_health_is_public(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["database"] == "ok" and r.json()["models"] == {"url": True, "webpage": True}


def test_security_headers_and_frontend(client):
    r = client.get("/")
    assert r.status_code == 200 and "PhishGuard" in r.text
    assert r.headers["x-frame-options"] == "DENY" and "script-src 'self'" in r.headers["content-security-policy"]
    assert client.get("/api/health").headers["cache-control"] == "no-store"
    for page in ("login", "learn", "scan", "dashboard", "investigations", "analytics"):
        assert client.get(f"/{page}.html").status_code == 200


# ---------------------------------------------------------------- auth & RBAC
def test_login_failures_and_lockout(client):
    assert client.post("/api/auth/login", json={"email": "admin@test.io", "password": "wrong"}).status_code == 401
    assert client.post("/api/auth/login", json={"email": "nobody@test.io", "password": "x"}).status_code == 401
    codes = [client.post("/api/auth/login", json={"email": "admin@test.io", "password": "bad"}).status_code for _ in range(10)]
    assert 429 in codes


def test_endpoints_require_auth(client):
    for method, path in (("get", "/api/scans"), ("post", "/api/scan/url"), ("get", "/api/analytics/summary"), ("get", "/api/investigations")):
        assert getattr(client, method)(path).status_code == 401
    assert client.get("/api/scans", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_roles(client, viewer, analyst, admin):
    assert scan(client, viewer).status_code == 200                           # viewers can scan
    assert client.get("/api/investigations", headers=viewer).status_code == 403
    assert client.get("/api/investigations", headers=analyst).status_code == 200
    assert client.post("/api/feedback/export", headers=analyst).status_code == 403
    assert client.post("/api/auth/users", headers=analyst, json={"email": "n@e.io", "password": "LongPassword1!"}).status_code == 403
    r = client.post("/api/auth/users", headers=admin, json={"email": "new@e.io", "password": "LongPassword1!", "role": "analyst"})
    assert r.status_code == 201 and "password" not in r.text
    assert client.post("/api/auth/users", headers=admin, json={"email": "new@e.io", "password": "LongPassword1!"}).status_code == 409
    assert client.post("/api/auth/users", headers=admin, json={"email": "weak@e.io", "password": "short"}).status_code == 422


# ---------------------------------------------------------------- scanning
def test_url_scan_full_contract(client, viewer):
    r = scan(client, viewer)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["mode"] == "url_only" and d["host"] == "secure-login-paypal.verify-account.xyz"
    p = d["prediction"]
    assert p["class_name"] in ("phishing", "legitimate") and 0 <= p["phishing_probability"] <= 1 and "not its accuracy" in p["confidence_note"]
    assert d["explanation"]["features"] and d["explanation"]["narrative"]
    assert [t["provider"] for t in d["threat_intel"]["results"]] == ["phishtank", "urlhaus"]
    assert all(t["checked_at"] for t in d["threat_intel"]["results"])
    assert d["risk"]["level"] in ("Low", "Medium", "High", "Critical") and d["risk"]["evidence"] and d["risk"]["caveats"]


def test_scan_is_persisted_and_retrievable(client, viewer):
    sid = scan(client, viewer).json()["scan_id"]
    again = client.get(f"/api/scans/{sid}", headers=viewer).json()
    assert again["scan_id"] == sid and again["risk"]["summary"] and again["explanation"]["features"]
    assert client.get("/api/scans/9999", headers=viewer).status_code == 404
    lst = client.get("/api/scans?limit=5", headers=viewer).json()
    assert lst["total"] == 1 and lst["items"][0]["scan_id"] == sid


def test_confirmed_ti_raises_risk_and_attributes_provider(client, viewer, checker, match_result):
    checker.results["phishtank"] = match_result
    d = scan(client, viewer).json()
    assert d["risk"]["level"] in ("High", "Critical") and d["threat_intel"]["summary"] == "Confirmed by: phishtank"
    ev = [e for e in d["risk"]["evidence"] if e["source"] == "phishtank"][0]
    assert ev["status"] == "supports_phishing" and ev["points"] == 60


def test_unavailable_ti_is_visible_and_not_safe(client, viewer, checker, unavailable_result):
    checker.results["urlhaus"] = unavailable_result
    d = scan(client, viewer, url="https://www.wikipedia.org").json()
    ev = [e for e in d["risk"]["evidence"] if e["source"] == "urlhaus"][0]
    assert ev["status"] == "unavailable" and ev["points"] == 0
    assert any("not proof of safety" in c.lower() or "unavailable" in c.lower() for c in d["risk"]["caveats"])


@pytest.mark.parametrize("bad", ["", "not a url", "ftp://x.com/a", "javascript:alert(1)", "http://127.0.0.1/admin", "http://169.254.169.254/",
                                 "http://localhost:8000/", "http://[::1]/", "https://x.com/" + "a" * 5000])
def test_invalid_and_internal_urls_rejected(client, viewer, bad):
    r = scan(client, viewer, url=bad)
    assert r.status_code == 422
    with connection.SessionLocal() as db:
        assert db.query(Scan).count() == 0                                    # nothing stored for rejected input


def test_scan_rejects_missing_body_and_bad_source(client, viewer):
    assert client.post("/api/scan/url", json={}, headers=viewer).status_code == 422
    assert scan(client, viewer, source="hacker").status_code == 422


def test_embedded_credentials_redacted_and_notice(client, viewer):
    d = scan(client, viewer, url="https://paypal.com:hunter2@evil.example/login").json()
    assert "hunter2" not in d["url"] and any("credentials" in n for n in d["notices"])


def test_webpage_scan_from_html_and_features(client, viewer):
    html = '<title>x</title><form action="https://other.example"><input type="password"></form>'
    r = client.post("/api/scan/webpage", json={"url": URL, "html": html}, headers=viewer)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["mode"] == "webpage_enriched" and d["prediction"]["model_kind"] == "webpage" and d["prediction"]["missing_feature_names"]
    assert any(e["source"] == "page_indicators" and e["points"] > 0 for e in d["risk"]["evidence"])
    r = client.post("/api/scan/webpage", json={"url": URL, "webpage_features": {"HasPasswordField": 1, "NoOfJS": 3}, "source": "extension"}, headers=viewer)
    assert r.status_code == 200 and any("not sent to the server" in n for n in r.json()["notices"])


def test_webpage_scan_input_validation(client, viewer):
    assert client.post("/api/scan/webpage", json={"url": URL}, headers=viewer).status_code == 422
    assert client.post("/api/scan/webpage", json={"url": URL, "webpage_features": {"bogus": 1}}, headers=viewer).status_code == 422
    assert client.post("/api/scan/webpage", json={"url": URL, "html": "x" * 1_600_000}, headers=viewer).status_code == 422


def test_predict_endpoint_does_not_store(client, viewer):
    r = client.post("/api/predict", json={"url": URL}, headers=viewer)
    assert r.status_code == 200 and r.json()["prediction"]["explanation"]["features"]
    assert client.get("/api/scans", headers=viewer).json()["total"] == 0
    assert "explanation" not in client.post("/api/predict", json={"url": URL, "explain": False}, headers=viewer).json()["prediction"]


def test_threat_lookup_and_status(client, viewer, checker, match_result):
    checker.results["phishtank"] = match_result
    r = client.post("/api/threat/lookup", json={"url": URL}, headers=viewer).json()
    assert {x["provider"]: x["status"] for x in r["results"]} == {"phishtank": MATCH, "urlhaus": "no_match"}
    assert client.get("/api/threat/status", headers=viewer).status_code == 200
    assert client.post("/api/threat/feeds/refresh", headers=viewer).status_code == 403


def test_risk_assess_endpoint(client, viewer):
    body = {"url": "https://evil.example/x", "prediction": {"class_name": "phishing", "phishing_probability": 0.97},
            "threat_intel": [{"provider": "urlhaus", "status": "match", "detail": {"url_status": "online"}}]}
    r = client.post("/api/risk/assess", json=body, headers=viewer)
    assert r.status_code == 200 and r.json()["level"] == "Critical"
    body["prediction"]["phishing_probability"] = 1.5
    assert client.post("/api/risk/assess", json=body, headers=viewer).status_code == 422


def test_scan_rate_limit(client, viewer, monkeypatch):
    from backend.config import Settings, get_settings
    monkeypatch.setattr("backend.api.deps.get_settings", lambda: Settings(scan_rate_limit_per_minute=2))
    codes = [scan(client, viewer).status_code for _ in range(4)]
    assert codes[:2] == [200, 200] and codes[2:] == [429, 429]


def test_model_unavailable_returns_503(client, viewer, monkeypatch):
    from backend.services import detection_service as ds
    def boom(*a, **k): raise FileNotFoundError("model missing")
    monkeypatch.setattr(ds, "predict_url", boom)
    r = scan(client, viewer)
    assert r.status_code == 503 and r.json()["error"] == "model_unavailable"


def test_cors_blocks_unknown_origin(client):
    r = client.options("/api/scan/url", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in r.headers
    r = client.options("/api/scan/url", headers={"Origin": "http://localhost:8000", "Access-Control-Request-Method": "POST"})
    assert r.headers.get("access-control-allow-origin") == "http://localhost:8000"


# ---------------------------------------------------------------- investigations & feedback
def test_investigation_lifecycle(client, analyst, viewer):
    sid = scan(client, analyst).json()["scan_id"]
    r = client.post("/api/investigations", json={"scan_id": sid, "note": "first look"}, headers=analyst)
    assert r.status_code == 201, r.text
    inv = r.json(); iid = inv["id"]
    assert inv["status"] == "open" and len(inv["notes"]) == 2 and inv["priority"] in ("low", "medium", "high", "critical")
    dup = client.post("/api/investigations", json={"scan_id": sid}, headers=analyst)
    assert dup.status_code == 409 and dup.json()["detail"]["existing_investigation_id"] == iid
    assert client.post("/api/investigations", json={"scan_id": 9999}, headers=analyst).status_code == 404

    assert client.patch(f"/api/investigations/{iid}", json={"status": "resolved"}, headers=analyst).status_code == 422   # needs resolution
    upd = client.patch(f"/api/investigations/{iid}", json={"status": "in_progress", "priority": "critical"}, headers=analyst).json()
    assert upd["status"] == "in_progress" and upd["priority"] == "critical" and any("status open -> in_progress" in n["body"] for n in upd["notes"])
    done = client.patch(f"/api/investigations/{iid}", json={"status": "false_positive", "resolution": "Legitimate vendor site"}, headers=analyst).json()
    assert done["closed_at"] and done["status"] == "false_positive"
    assert client.patch(f"/api/investigations/{iid}", json={"assigned_to_id": 9999}, headers=analyst).status_code == 422

    n = client.post(f"/api/investigations/{iid}/notes", json={"body": "  checked WHOIS  "}, headers=analyst)
    assert n.status_code == 201 and n.json()["body"] == "checked WHOIS"
    assert client.post(f"/api/investigations/{iid}/notes", json={"body": "   "}, headers=analyst).status_code == 422
    lst = client.get("/api/investigations?status=all_bogus", headers=analyst)
    assert lst.status_code == 422
    assert client.get("/api/investigations?status=false_positive", headers=analyst).json()["total"] == 1
    assert client.get("/api/investigations?status=active", headers=analyst).json()["total"] == 0
    assert client.get("/api/investigations/999", headers=analyst).status_code == 404


def test_feedback_validation_review_and_controlled_export(client, analyst, admin, tmp_path, monkeypatch):
    d = scan(client, analyst).json(); sid, predicted = d["scan_id"], d["prediction"]["class_name"]
    opposite = "legitimate" if predicted == "phishing" else "phishing"
    assert client.post("/api/feedback", json={"scan_id": sid, "prediction_correct": True, "true_label": opposite}, headers=analyst).status_code == 422
    assert client.post("/api/feedback", json={"scan_id": sid, "prediction_correct": False, "true_label": predicted}, headers=analyst).status_code == 422
    assert client.post("/api/feedback", json={"scan_id": 9999, "prediction_correct": True}, headers=analyst).status_code == 404
    ok = client.post("/api/feedback", json={"scan_id": sid, "prediction_correct": False, "comment": "it is my own site"}, headers=analyst)
    assert ok.status_code == 201 and ok.json()["true_label"] == opposite and ok.json()["review_status"] == "pending"
    fid = ok.json()["id"]

    export_dir = tmp_path / "exports"
    from backend.services import investigation_service as isvc
    monkeypatch.setattr(isvc, "EXPORT_DIR", export_dir)
    assert client.post("/api/feedback/export", headers=admin).json() == {"exported": 0, "path": None}   # nothing approved yet: no auto-use
    assert client.patch(f"/api/feedback/{fid}/review", json={"review_status": "approved"}, headers=analyst).status_code == 403
    assert client.patch(f"/api/feedback/{fid}/review", json={"review_status": "approved", "review_note": "verified"}, headers=admin).status_code == 200
    out = client.post("/api/feedback/export", headers=admin).json()
    assert out["exported"] == 1
    rows = list(csv.DictReader(next(export_dir.glob("*.csv")).open()))
    assert rows[0]["true_label"] == opposite and rows[0]["url"] == d["url"]
    assert client.post("/api/feedback/export", headers=admin).json()["exported"] == 0                  # never exported twice
    assert client.patch(f"/api/feedback/{fid}/review", json={"review_status": "rejected"}, headers=admin).status_code == 422
    assert client.get("/api/feedback?review_status=approved", headers=analyst).json()["total"] == 1


# ---------------------------------------------------------------- analytics
def test_analytics_empty_then_real(client, viewer, analyst, checker, match_result):
    s = client.get("/api/analytics/summary", headers=viewer).json()
    assert s["total_scans"] == 0 and s["feedback"]["analyst_agreement_rate"] is None
    checker.results["phishtank"] = match_result
    scan(client, analyst); scan(client, analyst, url="https://www.wikipedia.org")
    sid = scan(client, analyst, url="https://evil2.example/a").json()["scan_id"]
    client.post("/api/investigations", json={"scan_id": sid}, headers=analyst)
    client.post("/api/feedback", json={"scan_id": sid, "prediction_correct": True}, headers=analyst)
    s = client.get("/api/analytics/summary", headers=viewer).json()
    assert s["total_scans"] == 3 and sum(s["by_risk"].values()) == 3 and s["open_investigations"] == 1
    assert s["scans_with_ti_match"] == 3 and s["feedback"]["total"] == 1 and s["feedback"]["analyst_agreement_rate"] == 1.0
    ts = client.get("/api/analytics/timeseries?days=7", headers=viewer).json()
    assert sum(p["total"] for p in ts["points"]) == 3
    assert client.get("/api/analytics/timeseries?days=1000", headers=viewer).status_code == 422
    assert client.get("/api/analytics/threat-intel", headers=viewer).json()["phishtank"]["match"] == 3
    assert client.get("/api/analytics/top-hosts", headers=viewer).json()
    assert "by_mode" in client.get("/api/analytics/verdicts", headers=viewer).json()
    assert client.get("/api/analytics/model-metrics", headers=viewer).json()["available"] is True
    fl = client.get("/api/scans?flagged_only=true", headers=viewer).json()
    assert fl["total"] == 3 and all(i["risk_level"] in ("High", "Critical") for i in fl["items"])
    assert client.get("/api/scans?q=wikipedia", headers=viewer).json()["total"] == 1
    assert client.get("/api/scans?risk_level=Bogus", headers=viewer).status_code == 422
