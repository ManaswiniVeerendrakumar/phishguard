"""Threat-intelligence lookups, status and feed management."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.api.deps import require_role, scan_rate_limit
from backend.api.scan_routes import get_detection_service
from backend.schemas import ThreatLookupRequest
from backend.services.detection_service import DetectionService
from database.models import User

router = APIRouter(prefix="/api/threat", tags=["threat-intelligence"])


@router.post("/lookup", summary="Query PhishTank and URLhaus for a URL (not stored)")
async def lookup(body: ThreatLookupRequest, user: User = Depends(scan_rate_limit), svc: DetectionService = Depends(get_detection_service)):
    return await svc.lookup_threats(body.url)


@router.get("/status", summary="Provider configuration and local feed snapshot status")
def status_(user: User = Depends(require_role("viewer")), svc: DetectionService = Depends(get_detection_service)):
    return svc.checker.provider_status()


@router.post("/feeds/refresh", summary="Download fresh PhishTank/URLhaus feed snapshots (admin)")
async def refresh_feeds(admin: User = Depends(require_role("admin")), svc: DetectionService = Depends(get_detection_service)):
    return await svc.checker.feeds.refresh()
