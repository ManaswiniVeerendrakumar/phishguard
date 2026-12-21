"""Dashboard and analytics endpoints (all figures computed from stored scans, investigations and feedback)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from backend.api.deps import require_role
from backend.services import analytics_service as svc
from database.connection import get_db
from database.models import User

router = APIRouter(prefix="/api/analytics", tags=["analytics"])


@router.get("/summary")
def summary(db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    return svc.summary(db)


@router.get("/timeseries")
def timeseries(days: int = Query(14, ge=1, le=90), db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    return svc.timeseries(db, days)


@router.get("/threat-intel")
def threat_intel(db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    return svc.ti_providers(db)


@router.get("/top-hosts")
def top_hosts(limit: int = Query(10, ge=1, le=50), db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    return svc.top_flagged_hosts(db, limit)


@router.get("/verdicts")
def verdicts(db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    return {**svc.verdict_breakdown(db), "score_histogram": svc.score_histogram(db)}


@router.get("/model-metrics")
def model_metrics(user: User = Depends(require_role("viewer"))):
    return svc.model_metrics()
