"""Investigation workflow and analyst-feedback handling (including the controlled feedback-review/export process)."""
from __future__ import annotations

import csv
import logging
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from database.models import Feedback, Investigation, InvestigationNote, Scan, User

LOG = logging.getLogger("phishing_soc.investigations")
ROOT = Path(__file__).resolve().parents[2]
EXPORT_DIR = ROOT / "data" / "processed" / "feedback_review"
CLOSED = ("resolved", "false_positive", "closed")
PRIORITY_FOR_LEVEL = {"Low": "low", "Medium": "medium", "High": "high", "Critical": "critical"}


class NotFoundError(LookupError):
    pass


class ConflictError(RuntimeError):
    def __init__(self, message: str, existing_id: int | None = None):
        super().__init__(message)
        self.existing_id = existing_id


class RuleError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _user_ref(u: User | None) -> dict | None:
    return {"id": u.id, "email": u.email, "full_name": u.full_name} if u else None


def _inv_summary(i: Investigation) -> dict:
    return {"id": i.id, "scan_id": i.scan_id, "title": i.title, "status": i.status, "priority": i.priority,
            "url": i.scan.url, "host": i.scan.host, "risk_level": i.scan.risk.level if i.scan.risk else None,
            "assigned_to": _user_ref(i.assigned_to), "created_by": _user_ref(i.created_by),
            "created_at": i.created_at, "updated_at": i.updated_at, "closed_at": i.closed_at}


def _feedback_out(f: Feedback) -> dict:
    return {"id": f.id, "scan_id": f.scan_id, "investigation_id": f.investigation_id, "prediction_correct": f.prediction_correct,
            "true_label": f.true_label, "comment": f.comment, "review_status": f.review_status, "review_note": f.review_note,
            "submitted_by": _user_ref(f.submitted_by), "created_at": f.created_at, "reviewed_at": f.reviewed_at,
            "exported_at": f.exported_at, "url": f.scan.url,
            "predicted": f.scan.prediction.class_name if f.scan.prediction else None}


_LOAD = (joinedload(Investigation.scan).joinedload(Scan.risk), joinedload(Investigation.assigned_to), joinedload(Investigation.created_by))


def _get(db: Session, inv_id: int) -> Investigation:
    inv = db.scalar(select(Investigation).where(Investigation.id == inv_id).options(*_LOAD))
    if inv is None:
        raise NotFoundError("Investigation not found")
    return inv


def _add_note(db: Session, inv: Investigation, author: User | None, body: str) -> InvestigationNote:
    note = InvestigationNote(investigation_id=inv.id, author_id=author.id if author else None, body=body)
    db.add(note)
    return note


def create_investigation(db: Session, user: User, scan_id: int, title: str | None, priority: str | None,
                         assigned_to_id: int | None, note: str | None) -> dict:
    scan = db.scalar(select(Scan).where(Scan.id == scan_id).options(joinedload(Scan.risk)))
    if scan is None:
        raise NotFoundError("Scan not found")
    existing = db.scalar(select(Investigation.id).where(Investigation.scan_id == scan_id, Investigation.status.not_in(CLOSED)))
    if existing:
        raise ConflictError("An open investigation already exists for this scan", existing)
    if assigned_to_id is not None and db.get(User, assigned_to_id) is None:
        raise RuleError("assigned_to_id does not refer to an existing user")
    inv = Investigation(scan_id=scan_id, title=(title or f"Review {scan.host}")[:200],
                        priority=priority or PRIORITY_FOR_LEVEL.get(scan.risk.level if scan.risk else "Medium", "medium"),
                        assigned_to_id=assigned_to_id, created_by_id=user.id)
    db.add(inv)
    db.flush()
    _add_note(db, inv, user, f"Investigation opened by {user.email}.")
    if note:
        _add_note(db, inv, user, note)
    db.commit()
    return get_investigation(db, inv.id)


def list_investigations(db: Session, status: str | None, priority: str | None, q: str | None, assigned_to_id: int | None,
                        limit: int, offset: int) -> dict:
    stmt = select(Investigation).join(Scan)
    if status == "active":
        stmt = stmt.where(Investigation.status.not_in(CLOSED))
    elif status:
        stmt = stmt.where(Investigation.status == status)
    if priority:
        stmt = stmt.where(Investigation.priority == priority)
    if assigned_to_id:
        stmt = stmt.where(Investigation.assigned_to_id == assigned_to_id)
    if q:
        like = f"%{q.lower().replace('%', '').replace('_', '')[:100]}%"
        stmt = stmt.where(or_(func.lower(Investigation.title).like(like), func.lower(Scan.url).like(like)))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.options(*_LOAD).order_by(Investigation.updated_at.desc()).limit(limit).offset(offset)).unique().all()
    return {"items": [_inv_summary(i) for i in rows], "total": total}


def get_investigation(db: Session, inv_id: int) -> dict:
    inv = _get(db, inv_id)
    out = _inv_summary(inv)
    out["resolution"] = inv.resolution
    out["notes"] = [{"id": n.id, "body": n.body, "author": _user_ref(n.author), "created_at": n.created_at} for n in inv.notes]
    fb = db.scalars(select(Feedback).where(Feedback.scan_id == inv.scan_id).options(
        joinedload(Feedback.scan).joinedload(Scan.prediction), joinedload(Feedback.submitted_by)).order_by(Feedback.created_at)).unique().all()
    out["feedback"] = [_feedback_out(f) for f in fb]
    return out


def update_investigation(db: Session, user: User, inv_id: int, data: dict) -> dict:
    inv = _get(db, inv_id)
    changes = []
    if data.get("title") and data["title"] != inv.title:
        inv.title = data["title"]; changes.append("title updated")
    if data.get("priority") and data["priority"] != inv.priority:
        changes.append(f"priority {inv.priority} -> {data['priority']}"); inv.priority = data["priority"]
    if data.get("status") and data["status"] != inv.status:
        changes.append(f"status {inv.status} -> {data['status']}")
        inv.status = data["status"]
        inv.closed_at = _now() if data["status"] in CLOSED else None
    if data.get("unassign"):
        if inv.assigned_to_id is not None:
            changes.append("unassigned")
        inv.assigned_to_id = None
    elif data.get("assigned_to_id") is not None and data["assigned_to_id"] != inv.assigned_to_id:
        target = db.get(User, data["assigned_to_id"])
        if target is None or not target.is_active:
            raise RuleError("assigned_to_id does not refer to an active user")
        inv.assigned_to_id = target.id; changes.append(f"assigned to {target.email}")
    if data.get("resolution") is not None and data["resolution"] != inv.resolution:
        inv.resolution = data["resolution"]; changes.append("resolution updated")
    if inv.status in CLOSED and not inv.resolution.strip():
        raise RuleError("A resolution summary is required when resolving or closing an investigation")
    if changes:
        inv.updated_at = _now()
        _add_note(db, inv, user, f"{user.email}: " + "; ".join(changes))
    db.commit()
    return get_investigation(db, inv_id)


def add_note(db: Session, user: User, inv_id: int, body: str) -> dict:
    inv = _get(db, inv_id)
    n = _add_note(db, inv, user, body)
    inv.updated_at = _now()
    db.commit()
    return {"id": n.id, "body": n.body, "author": _user_ref(user), "created_at": n.created_at}


# ------------------------------------------------------------------------------------------ feedback
def submit_feedback(db: Session, user: User, scan_id: int, investigation_id: int | None, prediction_correct: bool,
                    true_label: str | None, comment: str) -> dict:
    scan = db.scalar(select(Scan).where(Scan.id == scan_id).options(joinedload(Scan.prediction)))
    if scan is None:
        raise NotFoundError("Scan not found")
    if investigation_id is not None:
        inv = db.get(Investigation, investigation_id)
        if inv is None or inv.scan_id != scan_id:
            raise RuleError("investigation_id does not belong to this scan")
    predicted = scan.prediction.class_name
    opposite = "legitimate" if predicted == "phishing" else "phishing"
    if true_label in (None, ""):
        true_label = predicted if prediction_correct else opposite
    if prediction_correct and true_label not in (predicted, "unsure"):
        raise RuleError(f"prediction_correct=true contradicts true_label={true_label} (model predicted {predicted})")
    if not prediction_correct and true_label == predicted:
        raise RuleError("prediction_correct=false contradicts true_label equal to the model's prediction")
    fb = Feedback(scan_id=scan_id, investigation_id=investigation_id, submitted_by_id=user.id,
                  prediction_correct=prediction_correct, true_label=true_label, comment=comment.strip())
    db.add(fb)
    db.commit()
    db.refresh(fb)
    return _feedback_out(db.scalar(select(Feedback).where(Feedback.id == fb.id).options(
        joinedload(Feedback.scan).joinedload(Scan.prediction), joinedload(Feedback.submitted_by))))


def list_feedback(db: Session, review_status: str | None, limit: int, offset: int) -> dict:
    stmt = select(Feedback)
    if review_status:
        stmt = stmt.where(Feedback.review_status == review_status)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.options(joinedload(Feedback.scan).joinedload(Scan.prediction), joinedload(Feedback.submitted_by))
                      .order_by(Feedback.created_at.desc()).limit(limit).offset(offset)).unique().all()
    return {"items": [_feedback_out(f) for f in rows], "total": total}


def review_feedback(db: Session, admin: User, feedback_id: int, status: str, note: str) -> dict:
    fb = db.scalar(select(Feedback).where(Feedback.id == feedback_id).options(
        joinedload(Feedback.scan).joinedload(Scan.prediction), joinedload(Feedback.submitted_by)))
    if fb is None:
        raise NotFoundError("Feedback not found")
    if fb.exported_at is not None:
        raise RuleError("Feedback already exported for training review; it can no longer be changed")
    fb.review_status, fb.review_note, fb.reviewed_by_id, fb.reviewed_at = status, note.strip(), admin.id, _now()
    db.commit()
    return _feedback_out(fb)


def export_approved_feedback(db: Session, export_dir: Path | None = None) -> dict:
    """Write approved, labelled feedback to a CSV for MANUAL inclusion in the next training run.
    Models are never retrained automatically; see README 'Feedback-based model improvement'."""
    rows = db.scalars(select(Feedback).where(Feedback.review_status == "approved", Feedback.exported_at.is_(None),
                                             Feedback.true_label != "unsure").options(
        joinedload(Feedback.scan).joinedload(Scan.prediction), joinedload(Feedback.scan).joinedload(Scan.risk))).unique().all()
    if not rows:
        return {"exported": 0, "path": None}
    out_dir = Path(export_dir or EXPORT_DIR)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"feedback_export_{_now().strftime('%Y%m%dT%H%M%SZ')}.csv"
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["feedback_id", "scan_id", "url", "mode", "model_kind", "model_version", "predicted_class", "phishing_probability",
                    "risk_level", "true_label", "label_dataset_convention", "review_note"])
        for f in rows:
            s, p = f.scan, f.scan.prediction
            w.writerow([f.id, s.id, s.url, s.mode, p.model_kind, p.model_version, p.class_name, round(p.phishing_probability, 6),
                        s.risk.level if s.risk else "", f.true_label, 1 if f.true_label == "legitimate" else 0, f.review_note])
            f.exported_at = _now()
    db.commit()
    return {"exported": len(rows), "path": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)}
