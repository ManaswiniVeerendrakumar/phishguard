"""FastAPI application entry point.

Run:  uvicorn backend.main:app --reload          (serves the API at /api and the web UI at /)
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select, text

from backend.api import analytics_routes, analyst_routes, auth_routes, scan_routes, threat_routes
from backend.config import ROOT, get_settings
from backend.security.auth import hash_password
from backend.security.url_validation import URLValidationError
from backend.services.detection_service import InputError, ModelUnavailableError
from database import connection
from database.models import User

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
LOG = logging.getLogger("phishing_soc")
FRONTEND = ROOT / "frontend"

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    # Plotly injects inline styles; scripts are restricted to same-origin files only.
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                               "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
}


def seed_admin() -> None:
    s = get_settings()
    with connection.SessionLocal() as db:
        if s.admin_email and s.admin_password:
            if not db.scalar(select(User.id).where(User.email == s.admin_email)):
                db.add(User(email=s.admin_email, full_name="Administrator", role="admin", password_hash=hash_password(s.admin_password)))
                db.commit()
                LOG.info("Created initial admin user %s", s.admin_email)
        elif not db.scalar(select(User.id).limit(1)):
            LOG.warning("No users exist. Set ADMIN_EMAIL and ADMIN_PASSWORD in .env (or run `python -m database.init_db --create-admin`).")


@asynccontextmanager
async def lifespan(app: FastAPI):
    get_settings().warn_if_insecure()
    connection.init_db()
    seed_admin()
    yield


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(title="Explainable Phishing Detection Platform", version="1.0.0", lifespan=lifespan,
                  description="Academic SOC-support prototype: ML + SHAP + PhishTank/URLhaus + evidence-based risk scoring.")
    origins = s.cors_origins + s.cors_extension_origins
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=False,
                       allow_methods=["GET", "POST", "PATCH", "OPTIONS"], allow_headers=["Authorization", "Content-Type"])

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            resp.headers.setdefault(k, v)
        if request.url.path.startswith("/api"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.exception_handler(URLValidationError)
    async def _url_error(_: Request, exc: URLValidationError):
        return JSONResponse(status_code=422, content={"detail": str(exc), "error": "invalid_url"})

    @app.exception_handler(InputError)
    async def _input_error(_: Request, exc: InputError):
        return JSONResponse(status_code=422, content={"detail": str(exc), "error": "invalid_input"})

    @app.exception_handler(ModelUnavailableError)
    async def _model_error(_: Request, exc: ModelUnavailableError):
        LOG.error("model unavailable: %s", exc)
        return JSONResponse(status_code=503, content={"detail": "Detection model is not available. Train the models first (see README).",
                                                      "error": "model_unavailable"})

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception):
        LOG.exception("unhandled error")
        return JSONResponse(status_code=500, content={"detail": "Internal server error", "error": "internal_error"})

    @app.get("/api/health", tags=["health"])
    def health():
        db_ok = True
        try:
            with connection.engine.connect() as c:
                c.execute(text("SELECT 1"))
        except Exception:
            db_ok = False
        from ml_engine.preprocessing.clean_data import ROOT as MROOT
        models = {k: (MROOT / "trained_models" / f"{k}_model" / "model.joblib").is_file() for k in ("url", "webpage")}
        svc = scan_routes.get_detection_service()
        body = {"status": "ok" if db_ok and all(models.values()) else "degraded", "database": "ok" if db_ok else "unreachable",
                "models": models, "threat_intelligence": {
                    "phishtank_api_key_configured": svc.checker.phishtank.configured,
                    "urlhaus_api_key_configured": svc.checker.urlhaus.configured}, "version": "1.0.0"}
        return JSONResponse(status_code=200 if db_ok else 503, content=body)

    for r in (auth_routes.router, scan_routes.router, threat_routes.router, analyst_routes.router, analytics_routes.router):
        app.include_router(r)

    if s.serve_frontend and FRONTEND.is_dir():
        app.mount("/", StaticFiles(directory=FRONTEND, html=True), name="frontend")
    return app


app = create_app()
