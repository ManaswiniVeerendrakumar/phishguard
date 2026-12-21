"""Shared fixtures. Environment is set BEFORE the app is imported so no real database, key or feed is ever touched."""
import os
import tempfile

_TMP = tempfile.mkdtemp(prefix="phishsoc_tests_")
os.environ.update({"DATABASE_URL": "sqlite://", "SECRET_KEY": "test-secret-key-test-secret-key-1234", "ADMIN_EMAIL": "admin@test.io",
                   "ADMIN_PASSWORD": "AdminPass!12345", "PHISHTANK_API_KEY": "", "URLHAUS_AUTH_KEY": "", "FEED_DIR": _TMP,
                   "SERVE_FRONTEND": "1", "SCAN_RATE_LIMIT_PER_MINUTE": "1000"})

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from backend.api import deps  # noqa: E402
from backend.api.scan_routes import get_detection_service  # noqa: E402
from backend.main import app  # noqa: E402
from backend.security.auth import hash_password  # noqa: E402
from backend.services.detection_service import DetectionService  # noqa: E402
from database import connection  # noqa: E402
from database.models import User  # noqa: E402
from threat_intelligence.base import MATCH, NO_MATCH, UNAVAILABLE, ProviderResult  # noqa: E402


def reset_database():
    """Fresh schema per test. Set TEST_DATABASE_URL=postgresql://... to run the suite against PostgreSQL (it DROPS all tables there)."""
    from database.connection import Base
    connection.configure_engine(os.getenv("TEST_DATABASE_URL", "sqlite://"))
    from database import models  # noqa: F401
    Base.metadata.drop_all(connection.engine)


class FakeChecker:
    """Stands in for ReputationChecker: deterministic, offline provider results."""
    def __init__(self):
        self.results = {"phishtank": ProviderResult("phishtank", NO_MATCH, source="api"),
                       "urlhaus": ProviderResult("urlhaus", NO_MATCH, source="api")}
        class _P:  # minimal attribute surface used by /api/health and /api/threat/status
            configured = False
        self.phishtank, self.urlhaus = _P(), _P()
        class _F:
            async def refresh(self_inner): return {"phishtank": {"ok": False, "error": "offline"}, "urlhaus": {"ok": False, "error": "offline"}}
        self.feeds = _F()

    async def check(self, url):
        return [self.results["phishtank"], self.results["urlhaus"]]

    def provider_status(self):
        return {"phishtank": {"api_key_configured": False}, "urlhaus": {"api_key_configured": False}, "feeds": {}}


@pytest.fixture()
def checker():
    return FakeChecker()


@pytest.fixture()
def client(checker):
    reset_database()
    deps.scan_limiter.reset(); deps.login_limiter.reset()
    app.dependency_overrides[get_detection_service] = lambda: DetectionService(checker)
    with TestClient(app) as c:
        with connection.SessionLocal() as db:
            for email, role in (("analyst@test.io", "analyst"), ("viewer@test.io", "viewer")):
                db.add(User(email=email, role=role, full_name=role, password_hash=hash_password("UserPass!12345")))
            db.commit()
        yield c
    app.dependency_overrides.clear()


def _login(client, email, password):
    r = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["access_token"]}


@pytest.fixture()
def admin(client):
    return _login(client, "admin@test.io", "AdminPass!12345")


@pytest.fixture()
def analyst(client):
    return _login(client, "analyst@test.io", "UserPass!12345")


@pytest.fixture()
def viewer(client):
    return _login(client, "viewer@test.io", "UserPass!12345")


@pytest.fixture()
def match_result():
    return ProviderResult("phishtank", MATCH, source="api", detail={"listed": True, "verified": True, "valid": True, "phish_id": 1})


@pytest.fixture()
def unavailable_result():
    return ProviderResult("urlhaus", UNAVAILABLE, reason="URLHAUS_AUTH_KEY is not configured")
