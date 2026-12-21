"""Pydantic request/response models shared by all routes."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Source = Literal["web", "extension", "api"]
Priority = Literal["low", "medium", "high", "critical"]
InvStatus = Literal["open", "in_progress", "resolved", "false_positive", "closed"]
Role = Literal["viewer", "analyst", "admin"]


# ---------------------------------------------------------------- auth
class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: str
    full_name: str
    role: Role
    is_active: bool = True


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class UserCreate(BaseModel):
    email: str = Field(min_length=3, max_length=254, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    full_name: str = Field(default="", max_length=120)
    password: str = Field(min_length=10, max_length=128)
    role: Role = "analyst"


# ---------------------------------------------------------------- scanning
class ScanRequest(BaseModel):
    url: str = Field(max_length=4096)
    source: Source = "web"


class WebpageScanRequest(BaseModel):
    """Webpage-enriched scan. Supply EITHER the page HTML (the backend parses it, never fetches the URL) OR page features
    extracted in the browser (preferred: the page content never leaves the machine)."""
    url: str = Field(max_length=4096)
    html: str | None = None
    webpage_features: dict[str, float] | None = None
    source: Source = "web"

    @model_validator(mode="after")
    def _one_input(self):
        if not self.html and not self.webpage_features:
            raise ValueError("Provide 'html' or 'webpage_features'")
        return self


class PredictRequest(BaseModel):
    """Prediction only (nothing is stored). URL-only unless page HTML / features are supplied."""
    url: str = Field(max_length=4096)
    html: str | None = None
    webpage_features: dict[str, float] | None = None
    explain: bool = True


class ThreatLookupRequest(BaseModel):
    url: str = Field(max_length=4096)


class PredictionIn(BaseModel):
    class_name: Literal["phishing", "legitimate"]
    phishing_probability: float = Field(ge=0, le=1)
    model_kind: Literal["url", "webpage"] = "url"
    model_used: str = "external"
    model_version: str = "n/a"
    missing_feature_names: list[str] = []


class TIResultIn(BaseModel):
    provider: Literal["phishtank", "urlhaus"]
    status: Literal["match", "no_match", "unavailable"]
    reason: str = ""
    detail: dict[str, Any] = {}
    checked_at: str | None = None
    source: str | None = None


class RiskAssessRequest(BaseModel):
    url: str = Field(max_length=4096)
    prediction: PredictionIn
    threat_intel: list[TIResultIn] = []
    page_features: dict[str, float] | None = None


class ScanResponse(BaseModel):
    scan_id: int
    url: str
    normalized_url: str
    host: str
    mode: str
    source: str
    scanned_at: datetime
    prediction: dict[str, Any]
    explanation: dict[str, Any] | None
    threat_intel: dict[str, Any]
    risk: dict[str, Any]
    open_investigation_id: int | None = None
    notices: list[str] = []


class ScanSummary(BaseModel):
    scan_id: int
    url: str
    host: str
    mode: str
    source: str
    scanned_at: datetime
    class_name: str | None
    phishing_probability: float | None
    risk_level: str | None
    risk_score: int | None
    ti_matches: list[str] = []
    investigation_id: int | None = None


class ScanList(BaseModel):
    items: list[ScanSummary]
    total: int


# ---------------------------------------------------------------- investigations & feedback
class InvestigationCreate(BaseModel):
    scan_id: int
    title: str | None = Field(default=None, max_length=200)
    priority: Priority | None = None
    assigned_to_id: int | None = None
    note: str | None = Field(default=None, max_length=5000)


class InvestigationUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    status: InvStatus | None = None
    priority: Priority | None = None
    assigned_to_id: int | None = None
    resolution: str | None = Field(default=None, max_length=5000)
    unassign: bool = False


class NoteCreate(BaseModel):
    body: str = Field(min_length=1, max_length=5000)

    @field_validator("body")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Note must not be blank")
        return v


class FeedbackCreate(BaseModel):
    scan_id: int
    investigation_id: int | None = None
    prediction_correct: bool
    true_label: Literal["phishing", "legitimate", "unsure"] | None = None
    comment: str = Field(default="", max_length=2000)


class FeedbackReview(BaseModel):
    review_status: Literal["approved", "rejected"]
    review_note: str = Field(default="", max_length=2000)
