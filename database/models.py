"""SQLAlchemy ORM models: scans, predictions, explanations, threat intelligence, risk, investigations, feedback."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, CheckConstraint, DateTime, Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database.connection import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")
ROLES = ("viewer", "analyst", "admin")
RISK_LEVELS = ("Low", "Medium", "High", "Critical")
INVESTIGATION_STATUSES = ("open", "in_progress", "resolved", "false_positive", "closed")
PRIORITIES = ("low", "medium", "high", "critical")
REVIEW_STATUSES = ("pending", "approved", "rejected")
TRUE_LABELS = ("phishing", "legitimate", "unsure")
TI_STATUSES = ("match", "no_match", "unavailable")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(120), default="")
    password_hash: Mapped[str] = mapped_column(String(128))
    role: Mapped[str] = mapped_column(String(16), default="viewer")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    __table_args__ = (CheckConstraint("role in ('viewer','analyst','admin')", name="ck_users_role"),)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    url: Mapped[str] = mapped_column(Text)                       # submitted URL (password component redacted)
    normalized_url: Mapped[str] = mapped_column(Text)
    url_sha256: Mapped[str] = mapped_column(String(64), index=True)
    host: Mapped[str] = mapped_column(String(255), index=True)
    mode: Mapped[str] = mapped_column(String(24), default="url_only")      # url_only | webpage_enriched
    source: Mapped[str] = mapped_column(String(16), default="web")         # web | extension | api
    submitted_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    prediction: Mapped["Prediction"] = relationship(back_populates="scan", uselist=False, cascade="all, delete-orphan")
    explanation: Mapped["Explanation"] = relationship(back_populates="scan", uselist=False, cascade="all, delete-orphan")
    threat_results: Mapped[list["ThreatIntelResult"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    risk: Mapped["RiskAssessment"] = relationship(back_populates="scan", uselist=False, cascade="all, delete-orphan")
    investigations: Mapped[list["Investigation"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    feedback: Mapped[list["Feedback"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    submitted_by: Mapped["User | None"] = relationship()
    __table_args__ = (CheckConstraint("mode in ('url_only','webpage_enriched')", name="ck_scans_mode"),
                      Index("ix_scans_host_created", "host", "created_at"))


class Prediction(Base):
    __tablename__ = "predictions"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), unique=True)
    predicted_class: Mapped[int] = mapped_column(Integer)       # dataset convention: 1 legitimate, 0 phishing
    class_name: Mapped[str] = mapped_column(String(16), index=True)
    phishing_probability: Mapped[float] = mapped_column(Float)
    legitimate_probability: Mapped[float] = mapped_column(Float)
    confidence: Mapped[float] = mapped_column(Float)            # max class probability - NOT model accuracy
    model_kind: Mapped[str] = mapped_column(String(16))
    model_name: Mapped[str] = mapped_column(String(64))
    model_version: Mapped[str] = mapped_column(String(32))
    threshold: Mapped[float] = mapped_column(Float)
    missing_features: Mapped[list] = mapped_column(JSONType, default=list)
    applicability: Mapped[dict] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    scan: Mapped[Scan] = relationship(back_populates="prediction")
    __table_args__ = (CheckConstraint("phishing_probability between 0 and 1", name="ck_pred_prob"),)


class Explanation(Base):
    __tablename__ = "explanations"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), unique=True)
    explainer: Mapped[str] = mapped_column(String(24), default="SHAP")
    explained_prediction: Mapped[str] = mapped_column(String(16))
    features: Mapped[list] = mapped_column(JSONType, default=list)       # top contributions
    human_readable: Mapped[str] = mapped_column(Text, default="")
    narrative: Mapped[list] = mapped_column(JSONType, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    scan: Mapped[Scan] = relationship(back_populates="explanation")


class ThreatIntelResult(Base):
    __tablename__ = "threat_intel_results"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(24), index=True)         # phishtank | urlhaus
    status: Mapped[str] = mapped_column(String(16), index=True)           # match | no_match | unavailable
    source: Mapped[str] = mapped_column(String(16), default="api")        # api | local_feed | none
    reason: Mapped[str] = mapped_column(Text, default="")
    detail: Mapped[dict] = mapped_column(JSONType, default=dict)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    scan: Mapped[Scan] = relationship(back_populates="threat_results")
    __table_args__ = (CheckConstraint("status in ('match','no_match','unavailable')", name="ck_ti_status"),)


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), unique=True)
    level: Mapped[str] = mapped_column(String(10), index=True)
    score: Mapped[int] = mapped_column(Integer)
    evidence: Mapped[list] = mapped_column(JSONType, default=list)
    rules_applied: Mapped[list] = mapped_column(JSONType, default=list)
    caveats: Mapped[list] = mapped_column(JSONType, default=list)
    summary: Mapped[str] = mapped_column(Text, default="")
    scoring_version: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    scan: Mapped[Scan] = relationship(back_populates="risk")
    __table_args__ = (CheckConstraint("level in ('Low','Medium','High','Critical')", name="ck_risk_level"),
                      CheckConstraint("score between 0 and 100", name="ck_risk_score"))


class Investigation(Base):
    __tablename__ = "investigations"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)
    priority: Mapped[str] = mapped_column(String(10), default="medium", index=True)
    assigned_to_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    resolution: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    scan: Mapped[Scan] = relationship(back_populates="investigations")
    notes: Mapped[list["InvestigationNote"]] = relationship(back_populates="investigation", cascade="all, delete-orphan",
                                                            order_by="InvestigationNote.created_at")
    feedback: Mapped[list["Feedback"]] = relationship(back_populates="investigation")
    assigned_to: Mapped["User | None"] = relationship(foreign_keys=[assigned_to_id])
    created_by: Mapped["User | None"] = relationship(foreign_keys=[created_by_id])
    __table_args__ = (
        CheckConstraint("status in ('open','in_progress','resolved','false_positive','closed')", name="ck_inv_status"),
        CheckConstraint("priority in ('low','medium','high','critical')", name="ck_inv_priority"))


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"
    id: Mapped[int] = mapped_column(primary_key=True)
    investigation_id: Mapped[int] = mapped_column(ForeignKey("investigations.id", ondelete="CASCADE"), index=True)
    author_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    investigation: Mapped[Investigation] = relationship(back_populates="notes")
    author: Mapped["User | None"] = relationship()


class Feedback(Base):
    """Analyst verdict on a prediction. Stored for controlled review - never used to retrain automatically."""
    __tablename__ = "feedback"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    investigation_id: Mapped[int | None] = mapped_column(ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    submitted_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    prediction_correct: Mapped[bool] = mapped_column(Boolean)
    true_label: Mapped[str] = mapped_column(String(12))
    comment: Mapped[str] = mapped_column(Text, default="")
    review_status: Mapped[str] = mapped_column(String(10), default="pending", index=True)
    reviewed_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_note: Mapped[str] = mapped_column(Text, default="")
    exported_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    scan: Mapped[Scan] = relationship(back_populates="feedback")
    investigation: Mapped["Investigation | None"] = relationship(back_populates="feedback")
    submitted_by: Mapped["User | None"] = relationship(foreign_keys=[submitted_by_id])
    __table_args__ = (
        CheckConstraint("true_label in ('phishing','legitimate','unsure')", name="ck_fb_label"),
        CheckConstraint("review_status in ('pending','approved','rejected')", name="ck_fb_review"))
