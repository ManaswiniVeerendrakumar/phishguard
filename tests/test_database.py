"""ORM models: relationships, constraints, cascades."""
import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from database import connection
from database.models import (Explanation, Feedback, Investigation, InvestigationNote, Prediction, RiskAssessment, Scan, ThreatIntelResult, User)


@pytest.fixture()
def db():
    from tests.conftest import reset_database
    reset_database(); connection.init_db()
    with connection.SessionLocal() as s:
        yield s


def make_scan(db, url="https://evil.example/"):
    s = Scan(url=url, normalized_url=url, url_sha256="a" * 64, host="evil.example")
    s.prediction = Prediction(predicted_class=0, class_name="phishing", phishing_probability=.9, legitimate_probability=.1, confidence=.9,
                              model_kind="url", model_name="RF", model_version="1", threshold=.36)
    s.explanation = Explanation(explained_prediction="phishing", features=[{"feature": "x"}])
    s.threat_results.append(ThreatIntelResult(provider="phishtank", status="match", source="api", detail={"a": 1}))
    s.risk = RiskAssessment(level="High", score=60, scoring_version="1.0")
    db.add(s); db.commit()
    return s


def test_full_scan_graph_roundtrip(db):
    s = make_scan(db)
    got = db.scalar(select(Scan).where(Scan.id == s.id))
    assert got.prediction.class_name == "phishing" and got.threat_results[0].detail == {"a": 1} and got.risk.level == "High"
    assert got.created_at is not None


@pytest.mark.parametrize("make", [
    lambda s: RiskAssessment(scan_id=s.id + 1000, level="Bogus", score=1, scoring_version="1"),
    lambda s: User(email="x@y.z", password_hash="h", role="root"),
    lambda s: ThreatIntelResult(scan_id=s.id, provider="p", status="maybe"),
    lambda s: Investigation(scan_id=s.id, title="t", status="weird"),
    lambda s: Feedback(scan_id=s.id, prediction_correct=True, true_label="malware"),
])
def test_check_constraints_reject_bad_values(db, make):
    s = make_scan(db)
    db.add(make(s))
    with pytest.raises(IntegrityError):
        db.commit()


def test_unique_email_and_one_prediction_per_scan(db):
    db.add_all([User(email="a@b.c", password_hash="h"), User(email="a@b.c", password_hash="h")])
    with pytest.raises(IntegrityError):
        db.commit()
    db.rollback(); s = make_scan(db)
    db.add(Prediction(scan_id=s.id, predicted_class=1, class_name="legitimate", phishing_probability=.1, legitimate_probability=.9, confidence=.9,
                      model_kind="url", model_name="RF", model_version="1", threshold=.5))
    with pytest.raises(IntegrityError):
        db.commit()


def test_cascade_delete_and_investigation_notes(db):
    s = make_scan(db)
    inv = Investigation(scan_id=s.id, title="t"); inv.notes.append(InvestigationNote(body="hello")); db.add(inv)
    db.add(Feedback(scan_id=s.id, prediction_correct=True, true_label="phishing")); db.commit()
    db.delete(s); db.commit()
    for model in (Prediction, Investigation, InvestigationNote, Feedback, ThreatIntelResult, RiskAssessment, Explanation):
        assert db.scalar(select(model)) is None


def test_sql_injection_strings_are_stored_literally(db):
    evil = "https://x.example/'; DROP TABLE scans;--"
    make_scan(db, evil)
    assert db.scalar(select(Scan).where(Scan.url == evil)) is not None and db.scalar(select(Scan)) is not None
