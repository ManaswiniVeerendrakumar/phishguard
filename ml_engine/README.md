# ML engine

## Architecture

`preprocessing/clean_data.py` validates labels (`0 = phishing`, `1 = legitimate`), loads the supplied CSV, and removes exact duplicate rows. `prepare_features.py` writes the cleaned source data, dataset inspection JSON and explicit feature schema into `data/processed/`. The CSV has 235,795 rows and 56 columns. It has no missing values or exact duplicate rows. Target counts: 100,945 phishing and 134,850 legitimate.

The two pipelines live under `training/`: URL-only and webpage-enriched. Each compares Random Forest, XGBoost and Logistic Regression using the same domain-grouped train/test split, selects an algorithm using validation phishing PR-AUC, and reports held-out scores. Numeric imputation and Logistic Regression scaling are fitted inside sklearn pipelines. The stored Joblib artifacts include the fitted pipeline, ordered feature list, label convention, threshold, model version and training metadata.

## Feature groups and limitations

URL features use numeric PhiUSIIL columns that can be computed from a URL string: URL/domain length, IP usage, TLD length, subdomain count, obfuscation, character counts/ratios and HTTPS. `feature_extraction/url_features.py` makes no network calls. Several dataset fields (such as URL similarity/probability estimates) cannot be recreated faithfully from a bare URL and are excluded.

The webpage model adds the dataset's numeric page indicators: title/domain match scores, HTML size, redirects, forms, password/hidden fields, iframes, images, CSS/JS, references, and similar measures. Dataset-provided `Title` text and identifiers (`URL`, `Domain`, `FILENAME`) are not model predictors. `webpage_features.py` extracts the indicators it can observe from HTML explicitly passed by a caller. It does not retrieve pages. Unsupported dataset-only fields are left missing and imputed by the fitted pipeline; predictions return their names so this uncertainty is visible. A deployable live-page acquisition layer would need its own network isolation, DNS/IP checks, redirect validation and timeouts.

The split groups by domain to reduce domain memorization. This is stricter than random row splitting but does not establish temporal or cross-source generalization. No independent external dataset is present in this workspace. Consequently, the held-out domain test is the available generalization check, and no external-dataset claim is made. Robustness output records bounded feature-space perturbation sensitivity; it is not evidence of label-preserving adversarial resistance. The dataset may contain source-specific artifacts and reported results should be interpreted accordingly.

## Metrics and explainability

Evaluation JSON includes accuracy, class-specific precision/recall/F1, confusion matrix, ROC-AUC, phishing PR-AUC, false-positive and false-negative rates, classification report, validation algorithm comparison, grouped cross-validation, and validation-selected threshold plus test threshold analysis. PNG plots include confusion matrix, ROC, precision-recall, feature importance, and (when requested) SHAP explanations. SHAP contributions are calculated from the actual stored estimator and identify contributions toward legitimate (positive) or phishing (negative) probability. Confidence is the larger predicted class probability; it is not model accuracy.

## Setup and use (Windows PowerShell)

From the project root:

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m ml_engine.preprocessing.prepare_features
python -m ml_engine.training.train_url_model
python -m ml_engine.training.train_webpage_model
python -m ml_engine.training.compare_models
```

The scripts use the project's existing `data/raw/PhiUSIIL_Phishing_URL_Dataset.csv`. Model artifacts are written to `trained_models/url_model/model.joblib` and `trained_models/webpage_model/model.joblib`; reports and plots are written to `research/evaluation_reports/`.

URL-only prediction:

```powershell
python -c "from ml_engine.prediction.predictor import predict_url; print(predict_url('https://example.com/login'))"
```

Webpage-enriched prediction from caller-supplied HTML:

```powershell
python -c "from ml_engine.prediction.predictor import predict_webpage; html='<title>Example</title><input type=\"password\">'; print(predict_webpage('https://example.com/login', html=html))"
```

To test preprocessing, feature extraction and the prediction interfaces after training:

```powershell
python -m unittest tests.test_ml_engine -v
```

The saved webpage model requires its original feature schema. Missing live indicators are imputed, and named in the response. Set `explain=False` to skip on-demand SHAP calculation. Models are versioned by artifact metadata; retraining overwrites the current artifact and its evaluation report.
