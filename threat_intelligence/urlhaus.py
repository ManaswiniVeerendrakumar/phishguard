"""URLhaus integration (abuse.ch URL lookup API: https://urlhaus-api.abuse.ch/) with local-feed fallback."""
from __future__ import annotations

import logging
import os

import httpx

from threat_intelligence.base import (MATCH, NO_MATCH, SOURCE_API, SOURCE_FEED, UNAVAILABLE, ProviderResult,
                                      RateLimitGuard, parse_retry_after, utcnow_iso)
from threat_intelligence.feed_manager import FeedManager

LOG = logging.getLogger("phishing_soc.urlhaus")
API_URL = "https://urlhaus-api.abuse.ch/v1/url/"
PROVIDER = "urlhaus"


class URLhausClient:
    def __init__(self, auth_key: str | None = None, timeout: float = 8.0, transport: httpx.AsyncBaseTransport | None = None,
                 feeds: FeedManager | None = None, api_url: str = API_URL) -> None:
        self.auth_key = auth_key if auth_key is not None else os.getenv("URLHAUS_AUTH_KEY", "").strip()
        self.timeout, self.transport, self.feeds, self.api_url = timeout, transport, feeds, api_url
        self.guard = RateLimitGuard()

    @property
    def configured(self) -> bool:
        return bool(self.auth_key)

    def _from_feed(self, url: str, why: str) -> ProviderResult | None:
        if not self.feeds:
            return None
        entry, snap = self.feeds.lookup_urlhaus(url)
        if snap is None:
            return None
        if entry:
            return ProviderResult(PROVIDER, MATCH, source=SOURCE_FEED, reason=f"Listed in local URLhaus feed snapshot ({why})",
                                  detail={**entry, "snapshot_time": snap, "feed": "csv_online"})
        return ProviderResult(PROVIDER, NO_MATCH, source=SOURCE_FEED,
                              reason=f"Not in local URLhaus online snapshot taken {snap} ({why}). Not proof of safety.",
                              detail={"snapshot_time": snap})

    async def lookup(self, url: str) -> ProviderResult:
        if not self.auth_key:
            return self._from_feed(url, "API key not configured") or ProviderResult(
                PROVIDER, UNAVAILABLE, reason="URLHAUS_AUTH_KEY is not configured and no local feed snapshot exists")
        if self.guard.remaining() > 0:
            return self._from_feed(url, "API rate-limited") or ProviderResult(
                PROVIDER, UNAVAILABLE, reason=f"rate_limited: retry in {int(self.guard.remaining())}s")
        last_err = "unknown_error"
        for attempt in range(2):
            try:
                async with httpx.AsyncClient(timeout=self.timeout, transport=self.transport, follow_redirects=False) as client:
                    resp = await client.post(self.api_url, data={"url": url}, headers={"Auth-Key": self.auth_key})
            except httpx.HTTPError as exc:
                last_err = f"network_error: {exc.__class__.__name__}"
                continue
            if resp.status_code == 429:
                self.guard.block(parse_retry_after(resp.headers.get("Retry-After")))
                return self._from_feed(url, "API rate-limited") or ProviderResult(PROVIDER, UNAVAILABLE, reason="rate_limited")
            if resp.status_code in (401, 403):
                return ProviderResult(PROVIDER, UNAVAILABLE, reason="authentication_failed: check URLHAUS_AUTH_KEY")
            if resp.status_code >= 500:
                last_err = f"http_{resp.status_code}"
                continue
            if resp.status_code != 200:
                return ProviderResult(PROVIDER, UNAVAILABLE, reason=f"http_{resp.status_code}")
            try:
                body = resp.json()
                qs = body.get("query_status")
            except (ValueError, AttributeError):
                return ProviderResult(PROVIDER, UNAVAILABLE, reason="invalid_response_body")
            if qs == "ok":
                return ProviderResult(PROVIDER, MATCH, source=SOURCE_API, checked_at=utcnow_iso(),
                                      reason="URL is listed in URLhaus",
                                      detail={"url_status": body.get("url_status"), "threat": body.get("threat"),
                                              "tags": body.get("tags") or [], "date_added": body.get("date_added"),
                                              "reference": body.get("urlhaus_reference"), "id": body.get("id")})
            if qs == "no_results":
                return ProviderResult(PROVIDER, NO_MATCH, source=SOURCE_API, checked_at=utcnow_iso(),
                                      reason="URL not found in URLhaus. This is not proof the URL is safe.")
            return ProviderResult(PROVIDER, UNAVAILABLE, reason=f"api_status: {qs}")
        return self._from_feed(url, f"API failed: {last_err}") or ProviderResult(PROVIDER, UNAVAILABLE, reason=last_err)
