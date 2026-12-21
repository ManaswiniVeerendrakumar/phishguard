"""Local snapshots of public threat feeds (PhishTank online-valid, URLhaus online CSV).

Feeds provide a second, API-independent evidence path (and work when only an anonymous download is possible).
They store exact URLs only. Downloads go to fixed, trusted provider hosts - never to user-supplied URLs.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import os
import threading
from datetime import datetime, timezone
from pathlib import Path

import httpx

from threat_intelligence.base import normalize_for_lookup

LOG = logging.getLogger("phishing_soc.feeds")
ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DIR = ROOT / "data" / "external"
PHISHTANK_FEED_URL = "https://data.phishtank.com/data/{key}online-valid.json"
URLHAUS_FEED_URL = "https://urlhaus.abuse.ch/downloads/csv_online/"
MAX_FEED_BYTES = 120 * 1024 * 1024


class FeedManager:
    def __init__(self, directory: Path | str | None = None, phishtank_key: str | None = None,
                 urlhaus_key: str | None = None, transport: httpx.BaseTransport | None = None) -> None:
        self.dir = Path(directory) if directory else Path(os.getenv("FEED_DIR", DEFAULT_DIR))
        self.phishtank_key = phishtank_key if phishtank_key is not None else os.getenv("PHISHTANK_API_KEY", "")
        self.urlhaus_key = urlhaus_key if urlhaus_key is not None else os.getenv("URLHAUS_AUTH_KEY", "")
        self.transport = transport
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, dict]] = {}   # file -> (mtime, {url_key: detail})

    # ---- paths -------------------------------------------------------------------------------------------
    @property
    def phishtank_path(self) -> Path:
        return self.dir / "phishtank_online_valid.json"

    @property
    def urlhaus_path(self) -> Path:
        return self.dir / "urlhaus_online.csv"

    # ---- loading -----------------------------------------------------------------------------------------
    def _load(self, path: Path, parser) -> dict:
        if not path.is_file():
            return {}
        mtime = path.stat().st_mtime
        with self._lock:
            cached = self._cache.get(str(path))
            if cached and cached[0] == mtime:
                return cached[1]
            try:
                data = parser(path)
            except Exception as exc:  # corrupt/partial download must not break scanning
                LOG.error("Could not parse feed %s: %s", path, exc)
                data = {}
            self._cache[str(path)] = (mtime, data)
            return data

    @staticmethod
    def _parse_phishtank(path: Path) -> dict:
        out = {}
        for row in json.loads(path.read_text(encoding="utf-8")):
            url = row.get("url")
            if url:
                out[normalize_for_lookup(url)] = {"phish_id": row.get("phish_id"), "verified": row.get("verified"),
                                                  "verification_time": row.get("verification_time"),
                                                  "target": row.get("target"), "detail_url": row.get("phish_detail_url")}
        return out

    @staticmethod
    def _parse_urlhaus(path: Path) -> dict:
        out = {}
        lines = [ln for ln in path.read_text(encoding="utf-8", errors="replace").splitlines() if ln and not ln.startswith("#")]
        for row in csv.reader(lines):
            if len(row) >= 8:   # id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
                out[normalize_for_lookup(row[2])] = {"id": row[0], "date_added": row[1], "url_status": row[3],
                                                     "threat": row[5], "tags": row[6], "reference": row[7]}
        return out

    # ---- lookups -----------------------------------------------------------------------------------------
    def snapshot_time(self, path: Path) -> str | None:
        return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(timespec="seconds") if path.is_file() else None

    def lookup_phishtank(self, url: str) -> tuple[dict | None, str | None]:
        """Return (entry-or-None, snapshot_time). snapshot_time is None when no snapshot exists."""
        data = self._load(self.phishtank_path, self._parse_phishtank)
        return data.get(normalize_for_lookup(url)), self.snapshot_time(self.phishtank_path)

    def lookup_urlhaus(self, url: str) -> tuple[dict | None, str | None]:
        data = self._load(self.urlhaus_path, self._parse_urlhaus)
        return data.get(normalize_for_lookup(url)), self.snapshot_time(self.urlhaus_path)

    def status(self) -> dict:
        def info(path, parser):
            data = self._load(path, parser)
            return {"present": path.is_file(), "entries": len(data), "snapshot_time": self.snapshot_time(path)}
        return {"phishtank": info(self.phishtank_path, self._parse_phishtank), "urlhaus": info(self.urlhaus_path, self._parse_urlhaus)}

    # ---- refresh -----------------------------------------------------------------------------------------
    async def _download(self, url: str, dest: Path, headers: dict | None = None) -> dict:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        try:
            async with httpx.AsyncClient(timeout=60.0, transport=self.transport, follow_redirects=False) as client:
                async with client.stream("GET", url, headers=headers or {}) as resp:
                    if resp.status_code in (429, 509):
                        return {"ok": False, "error": "rate_limited"}
                    if resp.status_code != 200:
                        return {"ok": False, "error": f"http_{resp.status_code}"}
                    size = 0
                    with tmp.open("wb") as fh:
                        async for chunk in resp.aiter_bytes():
                            size += len(chunk)
                            if size > MAX_FEED_BYTES:
                                return {"ok": False, "error": "feed_too_large"}
                            fh.write(chunk)
            tmp.replace(dest)           # atomic swap: never leave a half-written feed in place
            return {"ok": True, "bytes": size}
        except httpx.HTTPError as exc:
            return {"ok": False, "error": f"network_error: {exc.__class__.__name__}"}
        finally:
            tmp.unlink(missing_ok=True)

    async def refresh(self) -> dict:
        key = f"{self.phishtank_key}/" if self.phishtank_key else ""
        pt = await self._download(PHISHTANK_FEED_URL.format(key=key), self.phishtank_path,
                                  {"User-Agent": os.getenv("PHISHTANK_USER_AGENT", "phishtank/phishing-soc-platform")})
        uh_headers = {"Auth-Key": self.urlhaus_key} if self.urlhaus_key else {}
        uh = await self._download(URLHAUS_FEED_URL, self.urlhaus_path, uh_headers)
        self._cache.clear()
        return {"phishtank": pt, "urlhaus": uh}
