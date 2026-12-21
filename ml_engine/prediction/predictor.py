"""Prediction API for saved URL-only and webpage-enriched pipelines."""
from pathlib import Path
import joblib, pandas as pd
from ml_engine.preprocessing.clean_data import ROOT
from ml_engine.feature_extraction.url_features import extract_url_features
from ml_engine.feature_extraction.webpage_features import extract_webpage_features

_ARTIFACT_CACHE={}  # (path, mtime) -> artifact; avoids re-reading joblib files on every request

def load_model(kind="url", model_path=None):
    if kind not in ("url","webpage"): raise ValueError("kind must be 'url' or 'webpage'")
    path=Path(model_path) if model_path else ROOT/"trained_models"/("url_model" if kind=="url" else "webpage_model")/"model.joblib"
    if not path.is_file(): raise FileNotFoundError(f"Trained {kind} model not found: {path}; train it first")
    key=(str(path),path.stat().st_mtime_ns)
    if key in _ARTIFACT_CACHE: return _ARTIFACT_CACHE[key]
    artifact=joblib.load(path)
    required={"pipeline","feature_names","kind","model_name","label_mapping","version"}
    if not required.issubset(artifact): raise ValueError("Model artifact is missing schema/metadata")
    _ARTIFACT_CACHE.clear() if len(_ARTIFACT_CACHE)>8 else None
    _ARTIFACT_CACHE[key]=artifact
    return artifact

def predict_url(url, webpage_features=None, model_kind=None, explain=True):
    kind=model_kind or ("webpage" if webpage_features is not None else "url")
    artifact=load_model(kind); row=extract_url_features(url)
    if kind=="webpage":
        if webpage_features is None: raise ValueError("webpage model requires explicit webpage_features or html")
        row.update(webpage_features)
    cols=artifact["feature_names"]
    missing=[c for c in cols if c not in row]
    # Dataset-only measurements are not inferred from a URL. Keep missing values as NaN for the fitted imputer.
    frame=pd.DataFrame([{c:row.get(c,float("nan")) for c in cols}],columns=cols)
    p_legit=float(artifact["pipeline"].predict_proba(frame)[0,1]); pred=int(p_legit>=artifact.get("threshold",.5))
    result={"predicted_class":pred,"class_name":"legitimate" if pred==1 else "phishing",
      "phishing_probability":1-p_legit,"legitimate_probability":p_legit,"confidence":max(p_legit,1-p_legit),
      "model_used":artifact["model_name"],"model_kind":kind,"model_version":artifact["version"],
      "threshold":artifact.get("threshold",.5),"missing_feature_names":missing}
    if explain:
        from ml_engine.explainability.shap_explainer import explain_instance
        result["explanation"]=explain_instance(artifact,frame,save_plot=False)
    return result

def predict_webpage(url, html=None, webpage_features=None, explain=True):
    if webpage_features is None:
        if html is None: raise ValueError("Pass HTML or explicit webpage_features; no network request is made")
        webpage_features=extract_webpage_features(html)
    return predict_url(url,webpage_features,model_kind="webpage",explain=explain)
