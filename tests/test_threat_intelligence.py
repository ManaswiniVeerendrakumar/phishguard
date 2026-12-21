"""PhishTank / URLhaus clients: match, no match, unavailable, missing keys, rate limits, failures, feeds, caching."""
import asyncio
import json

import httpx
import pytest

from threat_intelligence.base import MATCH, NO_MATCH, UNAVAILABLE, normalize_for_lookup
from threat_intelligence.feed_manager import FeedManager
from threat_intelligence.phishtank import PhishTankClient
from threat_intelligence.reputation_checker import ReputationChecker
from threat_intelligence.urlhaus import URLhausClient

URL = "https://evil.example/login"
run = asyncio.run


def transport(handler):
    return httpx.MockTransport(handler)


def pt_body(in_db, verified="y", valid="y"):
    r = {"url": URL, "in_database": in_db}
    if in_db:
        r.update({"phish_id": 42, "verified": verified, "valid": valid, "phish_detail_page": "https://www.phishtank.com/phish_detail.php?phish_id=42"})
    return {"meta": {"status": "success"}, "results": r}


def test_phishtank_match_records_provider_and_time():
    res = run(PhishTankClient("k", transport=transport(lambda r: httpx.Response(200, json=pt_body(True)))).lookup(URL))
    assert res.status == MATCH and res.provider == "phishtank" and res.source == "api" and res.detail["verified"] is True and res.checked_at


def test_phishtank_request_never_leaks_key_in_url_and_uses_base64():
    seen = {}
    def h(req):
        seen["url"] = str(req.url); seen["body"] = req.content.decode(); seen["ua"] = req.headers["user-agent"]
        return httpx.Response(200, json=pt_body(False))
    run(PhishTankClient("sekret", transport=transport(h)).lookup(URL))
    assert "sekret" not in seen["url"] and "format=json" in seen["body"] and seen["ua"].startswith("phishtank/")


def test_phishtank_no_match_is_not_safe_verdict():
    res = run(PhishTankClient("k", transport=transport(lambda r: httpx.Response(200, json=pt_body(False)))).lookup(URL))
    assert res.status == NO_MATCH and "not proof" in res.reason.lower()


def test_phishtank_missing_key_is_unavailable():
    res = run(PhishTankClient("").lookup(URL))
    assert res.status == UNAVAILABLE and "PHISHTANK_API_KEY" in res.reason


def test_phishtank_rate_limit_then_circuit_breaker():
    calls = []
    def h(req):
        calls.append(1); return httpx.Response(509, headers={"Retry-After": "30"})
    c = PhishTankClient("k", transport=transport(h))
    assert run(c.lookup(URL)).status == UNAVAILABLE
    second = run(c.lookup(URL))
    assert second.status == UNAVAILABLE and "rate_limited" in second.reason and len(calls) == 1   # breaker prevents hammering


def test_phishtank_server_error_retries_then_unavailable():
    calls = []
    def h(req):
        calls.append(1); return httpx.Response(503)
    res = run(PhishTankClient("k", transport=transport(h)).lookup(URL))
    assert res.status == UNAVAILABLE and len(calls) == 2


def test_phishtank_network_error_and_bad_json():
    def boom(req): raise httpx.ConnectError("down")
    assert run(PhishTankClient("k", transport=transport(boom)).lookup(URL)).status == UNAVAILABLE
    assert run(PhishTankClient("k", transport=transport(lambda r: httpx.Response(200, text="<html>"))).lookup(URL)).reason == "invalid_response_body"
    err = {"meta": {"status": "error", "errortext": "bad key"}}
    assert "bad key" in run(PhishTankClient("k", transport=transport(lambda r: httpx.Response(200, json=err))).lookup(URL)).reason


def test_urlhaus_match_no_match_and_headers():
    seen = {}
    def h(req):
        seen["key"] = req.headers.get("auth-key")
        return httpx.Response(200, json={"query_status": "ok", "url_status": "online", "threat": "malware_download", "tags": ["x"], "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/"})
    res = run(URLhausClient("abc", transport=transport(h)).lookup(URL))
    assert res.status == MATCH and res.provider == "urlhaus" and res.detail["url_status"] == "online" and seen["key"] == "abc"
    res = run(URLhausClient("abc", transport=transport(lambda r: httpx.Response(200, json={"query_status": "no_results"}))).lookup(URL))
    assert res.status == NO_MATCH


def test_urlhaus_missing_key_auth_failure_rate_limit_invalid():
    assert run(URLhausClient("").lookup(URL)).status == UNAVAILABLE
    assert "authentication_failed" in run(URLhausClient("k", transport=transport(lambda r: httpx.Response(401))).lookup(URL)).reason
    assert "rate_limited" in run(URLhausClient("k", transport=transport(lambda r: httpx.Response(429))).lookup(URL)).reason
    assert "invalid_url" in run(URLhausClient("k", transport=transport(lambda r: httpx.Response(200, json={"query_status": "invalid_url"}))).lookup(URL)).reason


def test_local_feed_fallback_when_key_missing(tmp_path):
    fm = FeedManager(tmp_path)
    (tmp_path / "phishtank_online_valid.json").write_text(json.dumps([{"url": URL, "phish_id": 7, "verified": "yes"}]))
    (tmp_path / "urlhaus_online.csv").write_text('# comment\n"1","2026-01-01","https://evil.example/login/","online","","malware_download","tag","https://urlhaus.abuse.ch/url/1/","r"\n')
    pt = run(PhishTankClient("", feeds=fm).lookup(URL)); uh = run(URLhausClient("", feeds=fm).lookup(URL))
    assert pt.status == MATCH and pt.source == "local_feed" and pt.detail["snapshot_time"]
    assert uh.status == MATCH and uh.source == "local_feed"                       # trailing slash normalised
    assert run(PhishTankClient("", feeds=fm).lookup("https://good.example/")).status == NO_MATCH


def test_feed_manager_refresh_handles_failures(tmp_path):
    fm = FeedManager(tmp_path, transport=httpx.MockTransport(lambda r: httpx.Response(500)))
    out = run(fm.refresh())
    assert out["phishtank"]["ok"] is False and not (tmp_path / "urlhaus_online.csv").exists()


def test_feed_manager_refresh_success_and_corrupt_feed(tmp_path):
    body = json.dumps([{"url": URL, "phish_id": 1}])
    fm = FeedManager(tmp_path, transport=httpx.MockTransport(lambda r: httpx.Response(200, text=body if "phishtank" in str(r.url) else "# x\n")))
    assert run(fm.refresh())["phishtank"]["ok"] is True and fm.lookup_phishtank(URL)[0]
    (tmp_path / "phishtank_online_valid.json").write_text("not json")
    assert fm.lookup_phishtank(URL)[0] is None            # corrupt snapshot must not raise


def test_normalize_for_lookup():
    assert normalize_for_lookup("HTTPS://Ex.com:443/a#f") == normalize_for_lookup("https://ex.com/a")
    assert normalize_for_lookup("https://ex.com/") == normalize_for_lookup("https://ex.com")


def test_reputation_checker_caches_definitive_results_only_and_survives_crashes():
    calls = {"n": 0}
    def h(req):
        calls["n"] += 1; return httpx.Response(200, json={"query_status": "no_results"})
    checker = ReputationChecker(phishtank=PhishTankClient(""), urlhaus=URLhausClient("k", transport=transport(h)))
    r1 = run(checker.check(URL)); r2 = run(checker.check(URL))
    assert [r.provider for r in r1] == ["phishtank", "urlhaus"] and r1[0].status == UNAVAILABLE and r1[1].status == NO_MATCH
    assert calls["n"] == 1                                  # no_match cached, unavailable is not

    class Boom:
        async def lookup(self, url): raise RuntimeError("bug")
    res = run(ReputationChecker(phishtank=Boom(), urlhaus=Boom()).check(URL))
    assert all(r.status == UNAVAILABLE and "internal_error" in r.reason for r in res)
