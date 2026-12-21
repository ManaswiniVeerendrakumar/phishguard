"""URL scanning, prediction and risk-assessment endpoints."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from backend.api.deps import require_role, scan_rate_limit
from backend.schemas import PredictRequest, RiskAssessRequest, ScanList, ScanRequest, ScanResponse, WebpageScanRequest
from backend.services.detection_service import DetectionService
from backend.security.url_validation import validate_scan_url
from database.connection import get_db
from database.models import User
from risk_engine.risk_scoring import assess_risk

router = APIRouter(prefix="/api", tags=["scanning"])
_service: DetectionService | None = None


def get_detection_service() -> DetectionService:
    """Lazily created singleton (keeps the TI cache between requests). Tests override this dependency."""
    global _service
    if _service is None:
        _service = DetectionService()
    return _service


@router.post("/scan/url", response_model=ScanResponse, summary="URL-only scan (ML + threat intel + risk)")
async def scan_url(body: ScanRequest, db: Session = Depends(get_db), user: User = Depends(scan_rate_limit),
                   svc: DetectionService = Depends(get_detection_service)):
    return await svc.scan(db, user, body.url, source=body.source)


@router.post("/scan/webpage", response_model=ScanResponse, summary="Webpage-enriched scan from supplied HTML or browser-measured features")
async def scan_webpage(body: WebpageScanRequest, db: Session = Depends(get_db), user: User = Depends(scan_rate_limit),
                       svc: DetectionService = Depends(get_detection_service)):
    return await svc.scan(db, user, body.url, source=body.source, html=body.html, features=body.webpage_features)


@router.post("/predict", summary="ML prediction + SHAP only (not stored)")
async def predict(body: PredictRequest, user: User = Depends(scan_rate_limit), svc: DetectionService = Depends(get_detection_service)):
    return await svc.predict_only(body.url, body.html, body.webpage_features, body.explain)


@router.post("/risk/assess", summary="Compute a risk assessment from supplied evidence (not stored)")
def risk_assess(body: RiskAssessRequest, user: User = Depends(require_role("viewer"))):
    v = validate_scan_url(body.url)
    pred = body.prediction.model_dump()
    pred["predicted_class"] = 0 if pred["class_name"] == "phishing" else 1
    pred["legitimate_probability"] = 1 - pred["phishing_probability"]
    ti = [{**t.model_dump(), "checked_at": t.checked_at or "", "source": t.source or "api"} for t in body.threat_intel]
    return assess_risk(pred, ti, v.url, page_features=body.page_features)


@router.get("/scans", response_model=ScanList, summary="List stored scans")
def list_scans(db: Session = Depends(get_db), user: User = Depends(require_role("viewer")),
               risk_level: Literal["Low", "Medium", "High", "Critical"] | None = None,
               mode: Literal["url_only", "webpage_enriched"] | None = None, q: str | None = Query(None, max_length=100),
               flagged_only: bool = False, limit: int = Query(25, ge=1, le=200), offset: int = Query(0, ge=0)):
    return DetectionService.list_scans(db, risk_level, mode, q, flagged_only, limit, offset)


@router.get("/scans/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))):
    scan = DetectionService.get_scan(db, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    return DetectionService.scan_to_response(scan)
