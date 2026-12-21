"""Aggregate queries behind the dashboard and analytics pages (all values come from the database)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from database.models import (RISK_LEVELS, Feedback, Investigation, Prediction, RiskAssessment, Scan, ThreatIntelResult)

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / "research" / "evaluation_reports"


def _since(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=days)


def summary(db: Session) -> dict:
    total = db.scalar(select(func.count(Scan.id))) or 0
    last24 = db.scalar(select(func.count(Scan.id)).where(Scan.created_at >= _since(1))) or 0
    by_risk = {lvl: 0 for lvl in RISK_LEVELS}
    for lvl, n in db.execute(select(RiskAssessment.level, func.count()).group_by(RiskAssessment.level)):
        by_risk[lvl] = n
    by_status = dict(db.execute(select(Investigation.status, func.count()).group_by(Investigation.status)).all())
    open_inv = sum(by_status.get(s, 0) for s in ("open", "in_progress"))
    ti_scans = db.scalar(select(func.count(func.distinct(ThreatIntelResult.scan_id))).where(ThreatIntelResult.status == "match")) or 0
    fb_total = db.scalar(select(func.count(Feedback.id))) or 0
    fb_correct = db.scalar(select(func.count(Feedback.id)).where(Feedback.prediction_correct.is_(True))) or 0
    fb_pending = db.scalar(select(func.count(Feedback.id)).where(Feedback.review_status == "pending")) or 0
    return {"total_scans": total, "scans_last_24h": last24, "by_risk": by_risk,
            "flagged_scans": by_risk["High"] + by_risk["Critical"], "open_investigations": open_inv,
            "investigations_by_status": by_status, "scans_with_ti_match": ti_scans,
            "feedback": {"total": fb_total, "marked_correct": fb_correct, "marked_incorrect": fb_total - fb_correct,
                         "pending_review": fb_pending,
                         "analyst_agreement_rate": round(fb_correct / fb_total, 4) if fb_total else None}}


def timeseries(db: Session, days: int = 14) -> dict:
    since = _since(days)
    rows = db.execute(select(Scan.created_at, RiskAssessment.level).join(RiskAssessment).where(Scan.created_at >= since)).all()
    buckets: dict[str, dict] = {}
    for i in range(days + 1):
        d = (since + timedelta(days=i)).date().isoformat()
        buckets[d] = {"date": d, "total": 0, "flagged": 0}
    for ts, lvl in rows:
        key = ts.date().isoformat()
        if key in buckets:
            buckets[key]["total"] += 1
            buckets[key]["flagged"] += lvl in ("High", "Critical")
    return {"days": days, "points": list(buckets.values())}


def ti_providers(db: Session) -> dict:
    out: dict = {}
    for provider, status, n in db.execute(select(ThreatIntelResult.provider, ThreatIntelResult.status, func.count())
                                          .group_by(ThreatIntelResult.provider, ThreatIntelResult.status)):
        out.setdefault(provider, {"match": 0, "no_match": 0, "unavailable": 0})[status] = n
    return out


def top_flagged_hosts(db: Session, limit: int = 10) -> list[dict]:
    stmt = (select(Scan.host, func.count(Scan.id).label("n"), func.max(RiskAssessment.score).label("max_score"))
            .join(RiskAssessment).where(RiskAssessment.level.in_(("High", "Critical")))
            .group_by(Scan.host).order_by(func.count(Scan.id).desc(), func.max(RiskAssessment.score).desc()).limit(limit))
    return [{"host": h, "scans": n, "max_score": s} for h, n, s in db.execute(stmt)]


def verdict_breakdown(db: Session) -> dict:
    rows = db.execute(select(Scan.mode, Prediction.class_name, func.count()).join(Prediction).group_by(Scan.mode, Prediction.class_name)).all()
    out: dict = {}
    for mode, cls, n in rows:
        out.setdefault(mode, {"phishing": 0, "legitimate": 0})[cls] = n
    src = dict(db.execute(select(Scan.source, func.count()).group_by(Scan.source)).all())
    return {"by_mode": out, "by_source": src}


def score_histogram(db: Session) -> list[dict]:
    bucket = case((RiskAssessment.score < 25, "0-24"), (RiskAssessment.score < 50, "25-49"), (RiskAssessment.score < 75, "50-74"), else_="75-100")
    return [{"bucket": b, "count": n} for b, n in db.execute(select(bucket, func.count()).group_by(bucket))]


def model_metrics() -> dict:
    """Offline evaluation results produced by the training scripts (not live traffic)."""
    out: dict = {"available": False}
    for key, fname in (("url", "url_metrics.json"), ("webpage", "webpage_metrics.json"), ("comparison", "url_vs_webpage_comparison.json"),
                       ("robustness", "robustness_report.json")):
        p = REPORTS / fname
        if p.is_file():
            out[key] = json.loads(p.read_text(encoding="utf-8")); out["available"] = True
    return out
