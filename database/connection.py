"""Database engine/session management.

PostgreSQL is the target database (``DATABASE_URL``). If ``DATABASE_URL`` is not set, a local SQLite file
is used *for development convenience only* and a warning is logged. All models are portable across both.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")
LOG = logging.getLogger("phishing_soc.db")


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


def normalize_database_url(url: str) -> str:
    """Map generic postgres URLs onto the psycopg (v3) SQLAlchemy driver used by requirements.txt."""
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://"):]
    return url


def get_database_url() -> str:
    url = os.getenv("DATABASE_URL", "").strip()
    if not url:
        path = ROOT / "data" / "processed" / "phishing_soc_dev.db"
        path.parent.mkdir(parents=True, exist_ok=True)
        LOG.warning("DATABASE_URL is not set - falling back to a local SQLite dev database at %s. "
                    "Use PostgreSQL (see README) for real use.", path)
        return f"sqlite:///{path.as_posix()}"
    return normalize_database_url(url)


def make_engine(url: str | None = None) -> Engine:
    url = normalize_database_url(url) if url else get_database_url()
    if url.startswith("sqlite"):
        kwargs: dict = {"connect_args": {"check_same_thread": False}}
        if url in ("sqlite://", "sqlite:///:memory:"):
            kwargs["poolclass"] = StaticPool
        eng = create_engine(url, **kwargs)

        @event.listens_for(eng, "connect")
        def _fk_pragma(dbapi_conn, _):  # SQLite ignores foreign keys unless asked
            cur = dbapi_conn.cursor(); cur.execute("PRAGMA foreign_keys=ON"); cur.close()
        return eng
    return create_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=10)


engine: Engine = make_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def configure_engine(url: str | None = None) -> Engine:
    """Re-point the module-level engine/session factory (used by tests and tooling)."""
    global engine, SessionLocal
    engine = make_engine(url)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    return engine


def get_db():
    """FastAPI dependency: one session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Create all tables if they do not exist (see database/schema.sql for the reference DDL)."""
    from database import models  # noqa: F401  (register tables)
    Base.metadata.create_all(bind=engine)
