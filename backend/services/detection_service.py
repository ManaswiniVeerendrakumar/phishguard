"""Detection orchestration: validate -> ML prediction (+SHAP) -> threat intelligence -> risk -> persist."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from backend.config import get_settings
from backend.security.url_validation import ValidatedURL, validate_scan_url
from database.models import (Explanation, Investigation, Prediction, RiskAssessment, Scan, ThreatIntelResult, User)
from ml_engine.feature_extraction.webpage_features import extract_webpage_features, sanitize_page_features
from ml_engine.prediction.predictor import predict_url, predict_webpage
from risk_engine.risk_scoring import assess_risk
from threat_intelligence.reputation_checker import ReputationChecker

LOG = logging.getLogger("phishing_soc.detection")
OPEN_STATUSES = ("open", "in_progress")


class ModelUnavailableError(RuntimeError):
    """Trained model artifacts are missing or unusable."""


class InputError(ValueError):
    """Client supplied unusable input (maps to HTTP 422)."""


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


class DetectionService:
    def __init__(self, checker: ReputationChecker | None = None) -> None:
        self.checker = checker or ReputationChecker()

    # ------------------------------------------------------------------ ML
    def _page_features(self, validated: ValidatedURL, html: str | None, features: dict | None) -> dict | None:
        if html:
            if len(html) > get_settings().max_html_chars:
                raise InputError(f"html is larger than {get_settings().max_html_chars} characters")
            return extract_webpage_features(html, url=validated.url)
        if features:
            clean = sanitize_page_features(features)
            if not clean:
                raise InputError("webpage_features contained no recognised numeric page features")
            return clean
        return None

    def _predict_sync(self, url: str, page: dict | None, explain: bool) -> dict:
        def run(exp: bool) -> dict:
            return predict_webpage(url, webpage_features=page, explain=exp) if page is not None else predict_url(url, explain=exp)
        try:
            try:
                return run(explain)
            except RuntimeError as exc:             # SHAP failure must not block the verdict
                if "SHAP" not in str(exc):
                    raise
                LOG.warning("SHAP explanation failed, returning prediction without it: %s", exc)
                result = run(False)
                result["explanation_error"] = str(exc)
                return result
        except FileNotFoundError as exc:
            raise ModelUnavailableError(str(exc)) from exc

    async def predict_only(self, raw_url: str, html: str | None = None, features: dict | None = None, explain: bool = True) -> dict:
        v = validate_scan_url(raw_url)
        page = self._page_features(v, html, features)
        prediction = await run_in_threadpool(self._predict_sync, v.url, page, explain)
        return {"url": v.url, "mode": "webpage_enriched" if page is not None else "url_only", "prediction": prediction}

    async def lookup_threats(self, raw_url: str) -> dict:
        v = validate_scan_url(raw_url)
        results = await self.checker.check(v.url)
        return {"url": v.url, "results": [r.to_dict() for r in results]}

    # ------------------------------------------------------------------ scan
    async def scan(self, db: Session, user: User, raw_url: str, source: str = "web", html: str | None = None,
                   features: dict | None = None) -> dict:
        v = validate_scan_url(raw_url)
        page = self._page_features(v, html, features)
        prediction, ti = await asyncio.gather(run_in_threadpool(self._predict_sync, v.url, page, True), self.checker.check(v.url))
        ti_dicts = [r.to_dict() for r in ti]
        risk = assess_risk(prediction, ti_dicts, v.url, page_features=page)

        notices = []
        if v.has_userinfo:
            notices.append("URL contains embedded credentials (user@host) - a common phishing trick. Password component redacted before storage.")
        if v.is_punycode:
            notices.append("Host uses punycode (xn--): possible look-alike (homograph) domain.")
        if page is not None and html is None:
            notices.append("Page indicators were measured in the browser; page content was not sent to the server.")

        scan = Scan(url=v.url, normalized_url=v.normalized, url_sha256=v.sha256, host=v.host,
                    mode="webpage_enriched" if page is not None else "url_only", source=source, submitted_by_id=user.id)
        scan.prediction = Prediction(
            predicted_class=prediction["predicted_class"], class_name=prediction["class_name"],
            phishing_probability=prediction["phishing_probability"], legitimate_probability=prediction["legitimate_probability"],
            confidence=prediction["confidence"], model_kind=prediction["model_kind"], model_name=prediction["model_used"],
            model_version=prediction["model_version"], threshold=prediction["threshold"],
            missing_features=prediction.get("missing_feature_names", []), applicability=risk["applicability"])
        exp = prediction.get("explanation")
        if exp:
            scan.explanation = Explanation(explainer=exp["explainer"], explained_prediction=exp["explained_prediction"],
                                           features=exp["features"], human_readable=exp["human_readable"], narrative=exp.get("narrative", []))
        for r in ti_dicts:
            scan.threat_results.append(ThreatIntelResult(
                provider=r["provider"], status=r["status"], source=r["source"], reason=r["reason"], detail=r["detail"],
                checked_at=datetime.fromisoformat(r["checked_at"])))
        scan.risk = RiskAssessment(level=risk["level"], score=risk["score"], evidence=risk["evidence"], rules_applied=risk["rules_applied"],
                                   caveats=risk["caveats"], summary=risk["summary"], scoring_version=risk["scoring_version"])
        db.add(scan)
        db.commit()
        return self.scan_to_response(scan, notices=notices)

    # ------------------------------------------------------------------ read models
    @staticmethod
    def scan_to_response(scan: Scan, notices: list[str] | None = None) -> dict:
        p, e, r = scan.prediction, scan.explanation, scan.risk
        results = [{"provider": t.provider, "status": t.status, "source": t.source, "reason": t.reason, "detail": t.detail,
                    "checked_at": _iso(t.checked_at)} for t in sorted(scan.threat_results, key=lambda t: t.provider)]
        open_inv = next((i.id for i in scan.investigations if i.status in OPEN_STATUSES), None)
        return {
            "scan_id": scan.id, "url": scan.url, "normalized_url": scan.normalized_url, "host": scan.host, "mode": scan.mode,
            "source": scan.source, "scanned_at": scan.created_at,
            "prediction": {"predicted_class": p.predicted_class, "class_name": p.class_name, "phishing_probability": p.phishing_probability,
                           "legitimate_probability": p.legitimate_probability, "confidence": p.confidence, "model_used": p.model_name,
                           "model_kind": p.model_kind, "model_version": p.model_version, "threshold": p.threshold,
                           "missing_feature_names": p.missing_features, "applicability": p.applicability,
                           "confidence_note": "Confidence is the model's probability for its predicted class, not its accuracy."},
            "explanation": ({"explainer": e.explainer, "explained_prediction": e.explained_prediction, "features": e.features,
                             "human_readable": e.human_readable, "narrative": e.narrative} if e else None),
            "threat_intel": {"results": results,
                             "summary": ("Confirmed by: " + ", ".join(x["provider"] for x in results if x["status"] == "match")) if any(
                                 x["status"] == "match" for x in results) else "No provider confirmed this URL (not proof of safety)."},
            "risk": {"level": r.level, "score": r.score, "evidence": r.evidence, "rules_applied": r.rules_applied, "caveats": r.caveats,
                     "summary": r.summary, "scoring_version": r.scoring_version},
            "open_investigation_id": open_inv, "notices": notices or [],
        }

    @staticmethod
    def get_scan(db: Session, scan_id: int) -> Scan | None:
        return db.scalar(select(Scan).where(Scan.id == scan_id).options(
            joinedload(Scan.prediction), joinedload(Scan.explanation), joinedload(Scan.risk),
            joinedload(Scan.threat_results), joinedload(Scan.investigations)))

    @staticmethod
    def list_scans(db: Session, risk_level: str | None, mode: str | None, q: str | None, only_flagged: bool,
                   limit: int, offset: int) -> dict:
        stmt = select(Scan).join(RiskAssessment).join(Prediction)
        if risk_level:
            stmt = stmt.where(RiskAssessment.level == risk_level)
        if only_flagged:
            stmt = stmt.where(RiskAssessment.level.in_(("High", "Critical")))
        if mode:
            stmt = stmt.where(Scan.mode == mode)
        if q:
            like = f"%{q.lower().replace('%', '').replace('_', '')[:100]}%"
            stmt = stmt.where(or_(func.lower(Scan.url).like(like), func.lower(Scan.host).like(like)))
        total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        rows = db.scalars(stmt.options(joinedload(Scan.prediction), joinedload(Scan.risk), joinedload(Scan.threat_results),
                                       joinedload(Scan.investigations)).order_by(Scan.created_at.desc(), Scan.id.desc())
                          .limit(limit).offset(offset)).unique().all()
        items = [{"scan_id": s.id, "url": s.url, "host": s.host, "mode": s.mode, "source": s.source, "scanned_at": s.created_at,
                  "class_name": s.prediction.class_name, "phishing_probability": s.prediction.phishing_probability,
                  "risk_level": s.risk.level, "risk_score": s.risk.score,
                  "ti_matches": sorted(t.provider for t in s.threat_results if t.status == "match"),
                  "investigation_id": next((i.id for i in s.investigations if i.status in OPEN_STATUSES), None)} for s in rows]
        return {"items": items, "total": total}
