"""Analyst workflow: investigations, notes, feedback and the controlled feedback review process."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from backend.api.deps import require_role
from backend.schemas import FeedbackCreate, FeedbackReview, InvestigationCreate, InvestigationUpdate, NoteCreate
from backend.services import investigation_service as svc
from database.connection import get_db
from database.models import User

router = APIRouter(prefix="/api", tags=["analyst"])
analyst = require_role("analyst")


def _translate(exc: Exception) -> HTTPException:
    if isinstance(exc, svc.NotFoundError):
        return HTTPException(status.HTTP_404_NOT_FOUND, str(exc))
    if isinstance(exc, svc.ConflictError):
        return HTTPException(status.HTTP_409_CONFLICT, {"message": str(exc), "existing_investigation_id": exc.existing_id})
    return HTTPException(422, str(exc))


_ERRORS = (svc.NotFoundError, svc.ConflictError, svc.RuleError)


@router.post("/investigations", status_code=status.HTTP_201_CREATED)
def create_investigation(body: InvestigationCreate, db: Session = Depends(get_db), user: User = Depends(analyst)):
    try:
        return svc.create_investigation(db, user, body.scan_id, body.title, body.priority, body.assigned_to_id, body.note)
    except _ERRORS as exc:
        raise _translate(exc) from exc


@router.get("/investigations")
def list_investigations(db: Session = Depends(get_db), user: User = Depends(analyst),
                        status_: str | None = Query(None, alias="status", pattern="^(active|open|in_progress|resolved|false_positive|closed)$"),
                        priority: Literal["low", "medium", "high", "critical"] | None = None, q: str | None = Query(None, max_length=100),
                        assigned_to_id: int | None = None, limit: int = Query(25, ge=1, le=200), offset: int = Query(0, ge=0)):
    return svc.list_investigations(db, status_, priority, q, assigned_to_id, limit, offset)


@router.get("/investigations/{inv_id}")
def get_investigation(inv_id: int, db: Session = Depends(get_db), user: User = Depends(analyst)):
    try:
        return svc.get_investigation(db, inv_id)
    except _ERRORS as exc:
        raise _translate(exc) from exc


@router.patch("/investigations/{inv_id}")
def update_investigation(inv_id: int, body: InvestigationUpdate, db: Session = Depends(get_db), user: User = Depends(analyst)):
    try:
        return svc.update_investigation(db, user, inv_id, body.model_dump(exclude_unset=True))
    except _ERRORS as exc:
        raise _translate(exc) from exc


@router.post("/investigations/{inv_id}/notes", status_code=status.HTTP_201_CREATED)
def add_note(inv_id: int, body: NoteCreate, db: Session = Depends(get_db), user: User = Depends(analyst)):
    try:
        return svc.add_note(db, user, inv_id, body.body)
    except _ERRORS as exc:
        raise _translate(exc) from exc


@router.post("/feedback", status_code=status.HTTP_201_CREATED, summary="Mark a prediction correct/incorrect (stored for review)")
def submit_feedback(body: FeedbackCreate, db: Session = Depends(get_db), user: User = Depends(analyst)):
    try:
        return svc.submit_feedback(db, user, body.scan_id, body.investigation_id, body.prediction_correct, body.true_label, body.comment)
    except _ERRORS as exc:
        raise _translate(exc) from exc


@router.get("/feedback")
def list_feedback(db: Session = Depends(get_db), user: User = Depends(analyst),
                  review_status: Literal["pending", "approved", "rejected"] | None = None,
                  limit: int = Query(25, ge=1, le=200), offset: int = Query(0, ge=0)):
    return svc.list_feedback(db, review_status, limit, offset)


@router.patch("/feedback/{feedback_id}/review", summary="Approve or reject feedback for future training (admin)")
def review_feedback(feedback_id: int, body: FeedbackReview, db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    try:
        return svc.review_feedback(db, admin, feedback_id, body.review_status, body.review_note)
    except _ERRORS as exc:
        raise _translate(exc) from exc


@router.post("/feedback/export", summary="Export approved feedback to CSV for a manual training run (admin)")
def export_feedback(db: Session = Depends(get_db), admin: User = Depends(require_role("admin"))):
    return svc.export_approved_feedback(db)
