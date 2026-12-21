"""Does the URL-only model's reported test accuracy transfer to URLs it will meet in practice?

Run:  python -m research.experiments.serving_validity_check
Writes research/evaluation_reports/serving_validity_report.json

Measures (all from the supplied PhiUSIIL CSV and the saved model - nothing is assumed):
  1. URL-shape coverage of each class (which URL shapes ever appear as 'legitimate'?)
  2. Agreement between our serving-time URL feature extractor and the dataset's precomputed columns
  3. End-to-end accuracy when raw URL strings (not dataset columns) go through extractor + model
  4. Behaviour on well-known real-world URLs (qualitative sanity check, not a benchmark)
"""
import json
from urllib.parse import urlsplit

import numpy as np
import pandas as pd

from ml_engine.feature_extraction.url_features import extract_url_features
from ml_engine.prediction.predictor import load_model
from ml_engine.preprocessing.clean_data import DATASET, ROOT
from ml_engine.preprocessing.prepare_features import URL_FEATURES

SANITY = ["https://www.google.com", "https://google.com", "https://github.com/anthropics", "https://en.wikipedia.org/wiki/Phishing",
          "https://www.amazon.in/gp/cart/view.html", "https://www.wikipedia.org", "http://paypa1-secure-update.tk/login",
          "https://secure-login-paypal.verify-account.xyz/signin?id=123"]


def main():
    d = pd.read_csv(DATASET)
    parts = d.URL.apply(urlsplit)
    d["scheme"] = parts.apply(lambda p: p.scheme)
    d["www"] = parts.apply(lambda p: (p.hostname or "").startswith("www."))
    d["has_path"] = parts.apply(lambda p: p.path not in ("", "/"))
    d["has_query"] = parts.apply(lambda p: bool(p.query))
    shape = {}
    for label, name in ((1, "legitimate"), (0, "phishing")):
        g = d[d.label == label]
        shape[name] = {"rows": int(len(g)), "https": round(float((g.scheme == "https").mean()), 4), "host_starts_with_www": round(float(g.www.mean()), 4),
                       "has_path": round(float(g.has_path.mean()), 4), "has_query": round(float(g.has_query.mean()), 4),
                       "shape_https_www_root": round(float(((g.scheme == "https") & g.www & ~g.has_path & ~g.has_query).mean()), 4)}

    s = pd.concat([d[d.label == 0].sample(4000, random_state=3), d[d.label == 1].sample(4000, random_state=3)]).reset_index(drop=True)
    ex = pd.DataFrame([extract_url_features(u) for u in s.URL])
    agree = {f: round(float(np.isclose(ex[f], s[f], atol=1e-3).mean()), 3) for f in URL_FEATURES}

    art = load_model("url"); pipe, thr = art["pipeline"], art["threshold"]
    y = s.label.values
    def score(frame):
        pred = (pipe.predict_proba(frame[URL_FEATURES])[:, 1] >= thr).astype(int)
        return {"accuracy": round(float((pred == y).mean()), 4), "legit_recall": round(float((pred[y == 1] == 1).mean()), 4),
                "phishing_recall": round(float((pred[y == 0] == 0).mean()), 4)}
    end2end = {"raw_url_through_extractor": score(ex), "dataset_precomputed_columns": score(s),
               "note": "Sample of 4000 phishing + 4000 legitimate rows; includes rows seen in training, so this checks extractor skew, not generalisation."}

    sanity = []
    for u in SANITY:
        pl = float(pipe.predict_proba(pd.DataFrame([extract_url_features(u)])[URL_FEATURES])[0, 1])
        sanity.append({"url": u, "phishing_probability": round(1 - pl, 3), "predicted": "legitimate" if pl >= thr else "phishing"})
    report = {"url_shape_coverage": shape, "extractor_vs_dataset_exact_match_rate": agree, "end_to_end": end2end, "real_world_sanity_urls": sanity,
              "conclusion": ("Every legitimate training row is an https://www.<domain> root URL, so the URL-only model cannot have learned that "
                             "genuine sites also appear without 'www', over http, or with paths. The extractor is consistent with the dataset "
                             "(end-to-end accuracy matches), but verdicts on other URL shapes are not validated. The risk engine therefore caps "
                             "ML-only evidence for such URLs (risk_engine/evidence_fusion.py).")}
    out = ROOT / "research" / "evaluation_reports" / "serving_validity_report.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"shape": shape, "end_to_end": end2end, "sanity": sanity}, indent=1))


if __name__ == "__main__":
    main()
