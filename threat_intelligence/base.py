"""Shared types and helpers for threat-intelligence providers.

Every lookup returns a ``ProviderResult`` with one of three statuses:

* ``match``       - the provider lists this URL (confirmed evidence, attributed to that provider)
* ``no_match``    - the provider was reachable and does NOT list the URL. This is NOT proof the URL is safe.
* ``unavailable`` - the lookup could not be completed (missing key, rate limit, network error, bad response)
"""
from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

MATCH, NO_MATCH, UNAVAILABLE = "match", "no_match", "unavailable"
SOURCE_API, SOURCE_FEED, SOURCE_NONE = "api", "local_feed", "none"


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class ProviderResult:
    provider: str
    status: str
    checked_at: str = field(default_factory=utcnow_iso)
    source: str = SOURCE_NONE
    reason: str = ""
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def confirmed(self) -> bool:
        return self.status == MATCH


def normalize_for_lookup(url: str) -> str:
    """Canonical key for exact-URL matching: lowercase scheme/host, no fragment/credentials, no trailing slash."""
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower()
    if parts.port and not ((parts.scheme == "http" and parts.port == 80) or (parts.scheme == "https" and parts.port == 443)):
        host = f"{host}:{parts.port}"
    path = parts.path.rstrip("/") or "/"          # '/login/' and '/login' are the same resource for feed matching
    key = urlunsplit((parts.scheme.lower(), host, path, parts.query, ""))
    return key[:-1] if key.endswith("/") and not parts.query and path == "/" else key


class RateLimitGuard:
    """Tiny circuit-breaker: after a 429/509 the provider is skipped until ``blocked_until`` (monotonic clock)."""

    def __init__(self) -> None:
        self.blocked_until = 0.0

    def block(self, seconds: float) -> None:
        self.blocked_until = time.monotonic() + max(1.0, min(seconds, 3600.0))

    def remaining(self) -> float:
        return max(0.0, self.blocked_until - time.monotonic())


def parse_retry_after(value: str | None, default: float = 60.0) -> float:
    try:
        return float(value) if value else default
    except ValueError:
        return default
