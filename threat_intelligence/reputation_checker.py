"""Run all providers concurrently and expose one combined, provider-attributed result list."""
from __future__ import annotations

import asyncio
import logging
import time

from threat_intelligence.base import UNAVAILABLE, ProviderResult, normalize_for_lookup
from threat_intelligence.feed_manager import FeedManager
from threat_intelligence.phishtank import PhishTankClient
from threat_intelligence.urlhaus import URLhausClient

LOG = logging.getLogger("phishing_soc.reputation")


class ReputationChecker:
    CACHE_TTL = 600.0   # seconds; only definitive answers (match / no_match) are cached

    def __init__(self, phishtank: PhishTankClient | None = None, urlhaus: URLhausClient | None = None,
                 feeds: FeedManager | None = None) -> None:
        self.feeds = feeds or FeedManager()
        self.phishtank = phishtank or PhishTankClient(feeds=self.feeds)
        self.urlhaus = urlhaus or URLhausClient(feeds=self.feeds)
        self._cache: dict[tuple[str, str], tuple[float, ProviderResult]] = {}

    async def _one(self, client, name: str, url: str) -> ProviderResult:
        key = (name, normalize_for_lookup(url))
        hit = self._cache.get(key)
        if hit and time.monotonic() - hit[0] < self.CACHE_TTL:
            return hit[1]
        try:
            res = await client.lookup(url)
        except Exception as exc:     # a provider bug must never break a scan
            LOG.exception("%s lookup crashed", name)
            res = ProviderResult(name, UNAVAILABLE, reason=f"internal_error: {exc.__class__.__name__}")
        if res.status != UNAVAILABLE:
            if len(self._cache) > 5000:
                self._cache.clear()
            self._cache[key] = (time.monotonic(), res)
        return res

    async def check(self, url: str) -> list[ProviderResult]:
        return list(await asyncio.gather(self._one(self.phishtank, "phishtank", url), self._one(self.urlhaus, "urlhaus", url)))

    def provider_status(self) -> dict:
        return {"phishtank": {"api_key_configured": self.phishtank.configured, "rate_limited_for_s": int(self.phishtank.guard.remaining())},
                "urlhaus": {"api_key_configured": self.urlhaus.configured, "rate_limited_for_s": int(self.urlhaus.guard.remaining())},
                "feeds": self.feeds.status()}
