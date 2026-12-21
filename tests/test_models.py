"""Trained-model loading, prediction contract and SHAP explanations (uses the real saved artifacts)."""
import pytest

from ml_engine.prediction.predictor import load_model, predict_url, predict_webpage
from ml_engine.preprocessing.clean_data import ROOT

pytestmark = pytest.mark.skipif(not (ROOT / "trained_models/url_model/model.joblib").is_file(), reason="models not trained")


@pytest.mark.parametrize("kind", ["url", "webpage"])
def test_artifact_schema(kind):
    a = load_model(kind)
    assert {"pipeline", "feature_names", "kind", "model_name", "label_mapping", "version", "threshold"} <= set(a)
    assert a["label_mapping"] == {"0": "phishing", "1": "legitimate"}


def test_load_model_rejects_unknown_kind_and_missing_file(tmp_path):
    with pytest.raises(ValueError):
        load_model("bogus")
    with pytest.raises(FileNotFoundError):
        load_model("url", model_path=tmp_path / "nope.joblib")


def test_url_prediction_contract_and_shap():
    r = predict_url("https://secure-login-paypal.verify-account.xyz/signin?id=123")
    assert r["class_name"] in ("phishing", "legitimate") and r["model_kind"] == "url"
    assert r["phishing_probability"] + r["legitimate_probability"] == pytest.approx(1.0)
    assert r["confidence"] == pytest.approx(max(r["phishing_probability"], r["legitimate_probability"]))
    exp = r["explanation"]
    assert exp["explainer"] == "SHAP" and 1 <= len(exp["features"]) <= 8 and exp["narrative"]
    assert all({"feature", "shap_value", "direction", "label"} <= set(f) for f in exp["features"])
    assert any(f["shap_value"] < 0 for f in exp["features"]) or any(f["shap_value"] > 0 for f in exp["features"])


def test_obvious_phish_vs_dataset_style_legit():
    assert predict_url("http://paypa1-secure-update.tk/login", explain=False)["class_name"] == "phishing"
    assert predict_url("https://www.wikipedia.org", explain=False)["class_name"] == "legitimate"


def test_explain_false_skips_shap():
    assert "explanation" not in predict_url("https://example.com", explain=False)


def test_webpage_mode_reports_unmeasured_features():
    r = predict_webpage("https://example.com/login", html='<title>x</title><input type="password">', explain=False)
    assert r["model_kind"] == "webpage" and "DomainTitleMatchScore" in r["missing_feature_names"]


def test_webpage_requires_input():
    with pytest.raises(ValueError):
        predict_webpage("https://example.com")
