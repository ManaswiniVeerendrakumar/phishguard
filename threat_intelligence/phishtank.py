"""PhishTank integration (Check URL API: https://phishtank.org/api_info.php) with local-feed fallback."""
from __future__ import annotations

import base64
import logging
import os

import httpx

from threat_intelligence.base import (MATCH, NO_MATCH, SOURCE_API, SOURCE_FEED, UNAVAILABLE, ProviderResult,
                                      RateLimitGuard, parse_retry_after, utcnow_iso)
from threat_intelligence.feed_manager import FeedManager

LOG = logging.getLogger("phishing_soc.phishtank")
API_URL = "https://checkurl.phishtank.com/checkurl/"
PROVIDER = "phishtank"


def _truthy(v) -> bool:
    return v is True or str(v).lower() in ("y", "yes", "true", "1")


class PhishTankClient:
    def __init__(self, api_key: str | None = None, user_agent: str | None = None, timeout: float = 8.0,
                 transport: httpx.AsyncBaseTransport | None = None, feeds: FeedManager | None = None,
                 api_url: str = API_URL) -> None:
        self.api_key = api_key if api_key is not None else os.getenv("PHISHTANK_API_KEY", "").strip()
        self.user_agent = user_agent or os.getenv("PHISHTANK_USER_AGENT", "phishtank/phishing-soc-platform")
        self.timeout, self.transport, self.feeds, self.api_url = timeout, transport, feeds, api_url
        self.guard = RateLimitGuard()

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def _from_feed(self, url: str, why: str) -> ProviderResult | None:
        if not self.feeds:
            return None
        entry, snap = self.feeds.lookup_phishtank(url)
        if snap is None:
            return None
        if entry:
            return ProviderResult(PROVIDER, MATCH, source=SOURCE_FEED, reason=f"Listed in local PhishTank feed snapshot ({why})",
                                  detail={**entry, "listed": True, "verified": True, "valid": True, "snapshot_time": snap,
                                          "feed": "online-valid"})
        return ProviderResult(PROVIDER, NO_MATCH, source=SOURCE_FEED,
                              reason=f"Not in local PhishTank online-valid snapshot taken {snap} ({why}). Not proof of safety.",
                              detail={"snapshot_time": snap})

    async def lookup(self, url: str) -> ProviderResult:
        if not self.api_key:
            fb = self._from_feed(url, "API key not configured")
            return fb or ProviderResult(PROVIDER, UNAVAILABLE, reason="PHISHTANK_API_KEY is not configured and no local feed snapshot exists")
        if self.guard.remaining() > 0:
            fb = self._from_feed(url, "API rate-limited")
            return fb or ProviderResult(PROVIDER, UNAVAILABLE, reason=f"rate_limited: retry in {int(self.guard.remaining())}s")
        data = {"url": base64.b64encode(url.encode()).decode(), "format": "json", "app_key": self.api_key}
        last_err = "unknown_error"
        for attempt in range(2):                      # one retry on transient failures
            try:
                async with httpx.AsyncClient(timeout=self.timeout, transport=self.transport, follow_redirects=False,
                                             headers={"User-Agent": self.user_agent}) as client:
                    resp = await client.post(self.api_url, data=data)
            except httpx.HTTPError as exc:
                last_err = f"network_error: {exc.__class__.__name__}"
                continue
            if resp.status_code in (429, 509):
                self.guard.block(parse_retry_after(resp.headers.get("Retry-After")))
                return self._from_feed(url, "API rate-limited") or ProviderResult(
                    PROVIDER, UNAVAILABLE, reason="rate_limited", detail={"http_status": resp.status_code})
            if resp.status_code >= 500:
                last_err = f"http_{resp.status_code}"
                continue
            if resp.status_code != 200:
                return self._from_feed(url, f"API http {resp.status_code}") or ProviderResult(
                    PROVIDER, UNAVAILABLE, reason=f"http_{resp.status_code}")
            try:
                body = resp.json()
                meta, results = body.get("meta", {}), body.get("results", {})
            except (ValueError, AttributeError):
                return ProviderResult(PROVIDER, UNAVAILABLE, reason="invalid_response_body")
            if meta.get("status") != "success":
                return ProviderResult(PROVIDER, UNAVAILABLE, reason=f"api_error: {meta.get('errortext') or 'unknown'}")
            if results.get("in_database"):
                verified, valid = _truthy(results.get("verified")), _truthy(results.get("valid"))
                return ProviderResult(PROVIDER, MATCH, source=SOURCE_API, checked_at=utcnow_iso(),
                                      reason="URL is listed in PhishTank",
                                      detail={"listed": True, "verified": verified, "valid": valid,
                                              "phish_id": results.get("phish_id"), "detail_url": results.get("phish_detail_page"),
                                              "verified_at": results.get("verified_at")})
            return ProviderResult(PROVIDER, NO_MATCH, source=SOURCE_API, checked_at=utcnow_iso(),
                                  reason="URL not found in PhishTank. This is not proof the URL is safe.")
        fb = self._from_feed(url, f"API failed: {last_err}")
        return fb or ProviderResult(PROVIDER, UNAVAILABLE, reason=last_err)
