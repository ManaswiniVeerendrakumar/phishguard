"""Central application settings, read from environment variables / .env (never hard-coded)."""
from __future__ import annotations

import logging
import os
import secrets
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")
LOG = logging.getLogger("phishing_soc.config")

_EPHEMERAL = secrets.token_urlsafe(48)   # used only when SECRET_KEY is missing/blank; changes on every restart


def _csv(name: str, default: str) -> list[str]:
    return [v.strip() for v in os.getenv(name, default).split(",") if v.strip()]


@dataclass(frozen=True)
class Settings:
    secret_key: str = field(default_factory=lambda: os.getenv("SECRET_KEY", "").strip() or _EPHEMERAL)
    access_token_minutes: int = field(default_factory=lambda: int(os.getenv("ACCESS_TOKEN_MINUTES", "480")))
    cors_origins: list[str] = field(default_factory=lambda: _csv(
        "CORS_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000"))
    # Browser extensions call from a chrome-extension:// origin. Set to the extension id origin, e.g.
    # chrome-extension://abcdefghijklmnopabcdefghijklmnop, to allow it. Empty = not allowed.
    cors_extension_origins: list[str] = field(default_factory=lambda: _csv("CORS_EXTENSION_ORIGINS", ""))
    admin_email: str = field(default_factory=lambda: os.getenv("ADMIN_EMAIL", "").strip().lower())
    admin_password: str = field(default_factory=lambda: os.getenv("ADMIN_PASSWORD", ""))
    scan_rate_limit_per_minute: int = field(default_factory=lambda: int(os.getenv("SCAN_RATE_LIMIT_PER_MINUTE", "60")))
    max_html_chars: int = field(default_factory=lambda: int(os.getenv("MAX_HTML_CHARS", "1500000")))
    serve_frontend: bool = field(default_factory=lambda: os.getenv("SERVE_FRONTEND", "1") != "0")
    phishtank_api_key: str = field(default_factory=lambda: os.getenv("PHISHTANK_API_KEY", "").strip())
    urlhaus_auth_key: str = field(default_factory=lambda: os.getenv("URLHAUS_AUTH_KEY", "").strip())

    def warn_if_insecure(self) -> None:
        if self.secret_key == _EPHEMERAL:
            LOG.warning("SECRET_KEY is missing or blank in .env: using a temporary random key. Logins will be reset "
                        "on every restart. Set SECRET_KEY in .env (python -c \"import secrets; print(secrets.token_urlsafe(48))\").")


@lru_cache
def get_settings() -> Settings:
    return Settings()