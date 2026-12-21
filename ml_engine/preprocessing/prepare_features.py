"""Dataset-specific leakage-aware feature schema and processed exports."""
from pathlib import Path
import json
import pandas as pd
from .clean_data import ROOT, load_dataset, inspection

URL_FEATURES = ["URLLength", "DomainLength", "IsDomainIP", "TLDLength", "NoOfSubDomain",
 "HasObfuscation", "NoOfObfuscatedChar", "ObfuscationRatio", "NoOfLettersInURL",
 "LetterRatioInURL", "NoOfDegitsInURL", "DegitRatioInURL", "NoOfEqualsInURL",
 "NoOfQMarkInURL", "NoOfAmpersandInURL", "NoOfOtherSpecialCharsInURL",
 "SpacialCharRatioInURL", "IsHTTPS"]
WEBPAGE_FEATURES = ["LineOfCode", "LargestLineLength", "HasTitle", "DomainTitleMatchScore",
 "URLTitleMatchScore", "HasFavicon", "Robots", "IsResponsive", "NoOfURLRedirect",
 "NoOfSelfRedirect", "HasDescription", "NoOfPopup", "NoOfiFrame", "HasExternalFormSubmit",
 "HasSocialNet", "HasSubmitButton", "HasHiddenFields", "HasPasswordField", "Bank", "Pay",
 "Crypto", "HasCopyrightInfo", "NoOfImage", "NoOfCSS", "NoOfJS", "NoOfSelfRef",
 "NoOfEmptyRef", "NoOfExternalRef"]
TARGET="label"
IDENTIFIERS=["FILENAME", "URL", "Domain", "TLD", "Title"]

def feature_columns(kind, data=None):
    cols = URL_FEATURES if kind == "url" else URL_FEATURES + WEBPAGE_FEATURES
    if data is not None:
        absent = set(cols) - set(data.columns)
        if absent: raise ValueError(f"Dataset missing expected features: {sorted(absent)}")
    return cols

def prepare(path=None, output_dir=None):
    data = load_dataset(path) if path else load_dataset()
    # Dataset has no nulls; median imputation remains inside each fitted model pipeline.
    out = Path(output_dir) if output_dir else ROOT / "data" / "processed"
    out.mkdir(parents=True, exist_ok=True)
    report=inspection(data)
    report["dropped_exact_duplicates"] = int(pd.read_csv(path or ROOT / "data/raw/PhiUSIIL_Phishing_URL_Dataset.csv", low_memory=False).duplicated().sum())
    report["schema_decisions"]={"identifiers_excluded": IDENTIFIERS, "target_excluded_from_features": TARGET,
      "url_features": feature_columns("url",data), "webpage_features": feature_columns("webpage",data),
      "categorical_features": [], "reason":"Unique IDs, raw URL/domain/title text are excluded to prevent memorization. All retained predictors are numeric. Dataset-supplied URL and page indicators are used; no derived page properties are inferred from URL text."}
    data.to_csv(out/"phishing_clean.csv", index=False)
    (out/"feature_schema.json").write_text(json.dumps(report["schema_decisions"],indent=2),encoding="utf-8")
    (out/"dataset_inspection.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    return data

if __name__ == "__main__":
    frame=prepare(); print(json.dumps(inspection(frame),indent=2))
