# Explainable and Adaptive Phishing Detection Platform for SOC Operations

An academic SOC-support prototype that detects phishing URLs with machine learning, explains each prediction with SHAP, enriches it with PhishTank and URLhaus threat intelligence, fuses the evidence into a transparent Low / Medium / High / Critical risk rating, and gives analysts a dashboard, investigation workflow, feedback loop and a Chrome extension.

> Not a SIEM or an enterprise SOC replacement. Read [Limitations](#limitations) - especially the dataset-bias finding - before relying on any verdict.

## Features
* **Two detection modes** - URL-only (works from a bare URL and in the extension) and webpage-enriched (page indicators supplied by the user; the server never fetches pages).
* **Models** - Random Forest, XGBoost, Logistic Regression compared; best validated pipelines saved with preprocessing in `trained_models/`.
* **Explainability** - SHAP contributions (positive/negative), plain-English sentences and a chart per scan.
* **Threat intelligence** - separate PhishTank and URLhaus modules; `match` / `no match` / `unavailable` are distinct; every item shows provider, source and lookup time; keys come from the environment.
* **Risk engine** - documented points rubric, visible evidence per source, rules and caveats (`documentation/reports/risk_scoring.md`).
* **FastAPI + PostgreSQL** - auth (JWT, bcrypt), roles (viewer/analyst/admin), rate limits, SSRF-safe URL validation.
* **Web app** - animated landing page, a plain-English "How it works" guide (`/learn.html`), login, scan, SOC dashboard, investigations (notes, assignment, feedback, admin review/export), analytics. Midnight-blue / dark-red glass design with glitter particles, icons and motion (respects the OS reduced-motion setting). Dashboard figures are real data only.
* **Browser extension** - Manifest V3, least privilege, explicit page analysis, graceful offline handling.
* **Controlled feedback loop** - analyst feedback → admin approval → CSV export; **no automatic retraining**.

## Architecture
See `documentation/architecture/ARCHITECTURE.md` (diagrams in `documentation/diagrams/`).

```
Web UI / Chrome extension ──HTTPS+JWT──▶ FastAPI ─┬─▶ ml_engine (model + SHAP)
                                                  ├─▶ threat_intelligence (PhishTank, URLhaus)  [concurrent]
                                                  ├─▶ risk_engine (evidence fusion + rubric)
                                                  └─▶ PostgreSQL (scans, evidence, investigations, feedback)
```

## Folder structure
```
Phishing_SOC_Platform/ (this folder)
├── data/{raw,processed,external}        dataset, inspection JSON, trusted_domains.txt, feed snapshots
├── research/{dataset_analysis,experiments,evaluation_reports}
├── ml_engine/{preprocessing,feature_extraction,training,prediction,explainability}
├── threat_intelligence/                 phishtank.py urlhaus.py feed_manager.py reputation_checker.py base.py
├── risk_engine/                         risk_scoring.py evidence_fusion.py
├── backend/{api,services,security}      main.py config.py schemas.py
├── frontend/{css,js}                    index/login/scan/dashboard/investigations/analytics .html
├── browser_extension/                   manifest.json background.js content.js popup.* shared.js styles.css
├── database/                            connection.py models.py schema.sql init_db.py
├── tests/  trained_models/{url_model,webpage_model}/  documentation/
└── .env.example  requirements.txt  README.md
```

## Technology stack
Python · Pandas/NumPy · scikit-learn · XGBoost · SHAP · FastAPI · PostgreSQL + SQLAlchemy · HTTPX · Joblib · Plotly (vendored Plotly.js) · HTML/CSS/JavaScript · Chrome Manifest V3 · Pytest.

## Quick start

```bash
# 1. environment (Python 3.12-3.14)
python -m venv .venv
source .venv/bin/activate            # Windows PowerShell:  .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt      # scikit-learn is pinned to 1.10.0 to match the shipped model files

# 2. configuration
cp .env.example .env                 # Windows: copy .env.example .env   - then edit it (see below)

# 3. database (PostgreSQL) - see "Database setup"; or skip for a throw-away SQLite dev DB

# 4. run
uvicorn backend.main:app --reload    # open http://127.0.0.1:8000
```
Sign in with `ADMIN_EMAIL` / `ADMIN_PASSWORD` from `.env` (the admin is created on first start).

## Dataset setup
Download **PhiUSIIL Phishing URL Dataset** (https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) and place the CSV at `data/raw/PhiUSIIL_Phishing_URL_Dataset.csv` (already present if you received this folder as a zip). Convention: **label 1 = legitimate, 0 = phishing**. 235,795 rows, 56 columns, no missing values, no exact duplicates (`data/processed/dataset_inspection.json`).

## Environment configuration (`.env`)
| Variable | Purpose |
|---|---|
| `DATABASE_URL` | `postgresql://user:pass@host:5432/phishing_soc` (omit → SQLite dev file + warning) |
| `SECRET_KEY` | JWT signing key - `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | first administrator (≥ 10 chars) |
| `PHISHTANK_API_KEY`, `PHISHTANK_USER_AGENT` | optional; PhishTank Check-URL API |
| `URLHAUS_AUTH_KEY` | optional; abuse.ch Auth-Key for the URLhaus API |
| `CORS_ORIGINS`, `CORS_EXTENSION_ORIGINS` | allowed browser origins |
| `SCAN_RATE_LIMIT_PER_MINUTE`, `MAX_HTML_CHARS` | abuse limits |

Missing keys are not an error: the provider shows **unavailable** (never "safe"). `POST /api/threat/feeds/refresh` (admin) downloads public feed snapshots into `data/external/` for an API-independent fallback.

## Database setup (PostgreSQL)
```bash
sudo -u postgres psql -c "CREATE USER phishing_soc WITH PASSWORD 'CHANGE_ME'" -c "CREATE DATABASE phishing_soc OWNER phishing_soc"
# put the URL in .env, then EITHER let the app create tables on startup, OR:
psql "postgresql://phishing_soc:CHANGE_ME@localhost:5432/phishing_soc" -f database/schema.sql
python -m database.init_db                         # create tables via SQLAlchemy (idempotent)
python -m database.init_db --create-admin you@example.com   # prompts for a password
```
`schema.sql` is idempotent and was checked against the ORM models (identical tables/columns/types on PostgreSQL 16). Schema changes are not migrated automatically; add Alembic if you evolve the schema.

## Model training (already done; models are included)
```bash
python -m ml_engine.preprocessing.prepare_features
python -m ml_engine.training.train_url_model
python -m ml_engine.training.train_webpage_model
python -m ml_engine.training.compare_models
python -m research.experiments.serving_validity_check   # dataset-bias / serving-skew evidence
```
Artifacts: `trained_models/url_model/model.joblib`, `trained_models/webpage_model/model.joblib`; reports and plots in `research/evaluation_reports/`. Retraining overwrites them. If you retrain with a different scikit-learn version, update `requirements.txt` to match.

## Using the application
* **Home** (`/`) and **How it works** (`/learn.html`) are public; everything else needs sign-in.
* **Scan** (`/scan.html`): paste a full `http(s)://` URL. Webpage-enriched mode accepts pasted/uploaded HTML.
* **Dashboard**: KPIs, risk distribution, 14-day trend, recent High/Critical detections, active investigations.
* **Investigations** (analyst+): open from a scan, change status/priority/assignee, add notes (audit trail is automatic), submit feedback. Admins get a feedback review tab and CSV export.
* **Analytics**: verdicts by mode, score histogram, TI outcomes, top flagged hosts, offline model metrics.
* **API docs**: http://127.0.0.1:8000/docs. Main endpoints: `POST /api/scan/url`, `/api/scan/webpage`, `/api/predict`, `/api/threat/lookup`, `/api/risk/assess`, `/api/investigations…`, `/api/feedback…`, `/api/analytics/…`, `GET /api/health`.
* Create more users (admin): `POST /api/auth/users`.

## Browser extension
1. Start the backend. 2. Chrome → `chrome://extensions` → Developer mode → **Load unpacked** → select `browser_extension/`. 3. Open the popup, sign in (grants permission only for your backend address), switch **Monitor navigation** on.

Privacy/permissions: `storage`, `webNavigation` (top-level navigations; Chrome words this as "read your browsing history", but the extension keeps none), `notifications`, `activeTab` + `scripting` (only after you click *Analyse page content*). Host access is limited to the backend (default `127.0.0.1:8000`). Only scheme + host + path is sent (query strings stripped by default, credentials and fragments always); private/internal hosts are never sent; verdicts are cached in memory-only session storage under a hash; the last 20 *flagged* sites are kept locally and can be cleared. Page analysis measures indicators in your browser and sends numbers only, not HTML. The access token is stored in extension local storage until you sign out or it expires.

## Testing
```bash
python -m pytest -q                         # 129 tests: features, models, TI, risk, DB, API, extension
TEST_DATABASE_URL=postgresql://user:pass@localhost:5432/phishing_soc_test python -m pytest tests/test_api.py tests/test_database.py   # drops tables in that DB!
```
Tests use fake/mocked threat-intelligence transports - they never call PhishTank or URLhaus. The extension tests need Node.js for the JS checks (skipped otherwise).

## Verification status (what was and was not actually checked)
| Item | Status |
|---|---|
| Trained models load and predict; SHAP explanations | Verified (pytest) |
| API, RBAC, validation, SSRF guards, analytics, feedback export | Verified (pytest, SQLite and **PostgreSQL 16**) |
| `schema.sql` idempotent and identical to ORM | Verified on PostgreSQL 16 |
| Live server over HTTP (login, scan, static files) | Verified (uvicorn + curl) |
| PhishTank / URLhaus **live APIs and feed downloads** | **Not verified** - no keys and no outbound access in the build environment. Implemented against the public API docs and tested with mocked HTTP only. Check with your own keys: `POST /api/threat/lookup`. |
| Web pages in a real browser | Verified with headless Chromium: all pages load with no console/CSP errors; screenshots reviewed (desktop + mobile) |
| Chrome extension in a real browser | **Not verified** - JS syntax-checked with Node and helper logic unit-tested; the popup was never loaded in Chrome |
| Model retraining | Not re-run (models supplied); training scripts unchanged except as noted below |

## Limitations
* **Dataset bias (measured).** Every legitimate URL in PhiUSIIL is `https://www.<domain>` with no path. The URL-only model therefore rates many genuine URLs (`https://google.com`, `https://github.com/user`) as phishing. The risk engine caps ML-only evidence for such shapes at Medium, supports a trusted-host list, and shows a caveat - but the real fix is retraining with diverse legitimate URLs. Details: `documentation/reports/model_evaluation_summary.md`.
* Reported 99.7-99.99% scores are in-dataset; they do not predict live accuracy. Confidence ≠ accuracy.
* Webpage mode: nine dataset-specific page measurements cannot be computed from HTML and are imputed (listed in each result); link/keyword indicators are approximations of the dataset's definitions.
* Threat-intel "no match" is not safety. Feeds match exact URLs only.
* Risk weights/thresholds are expert-chosen, not fitted.
* Single-process in-memory rate limiting and TI cache; use shared stores for multi-worker deployments. No HTTPS termination, MFA, password reset or audit-log export.
* No schema-migration tool; `create_all` only creates missing tables.

## Future enhancements
Retrain on a broader URL corpus and add temporal evaluation · calibrate probabilities · Alembic migrations · Redis-backed limits · SSRF-hardened page fetcher for the webpage model · more TI sources (e.g. OpenPhish, VirusTotal) · scheduled feed refresh · analyst-feedback-assisted retraining pipeline with review gates · packaged/signed extension.

## Changes to the pre-existing ML engine
Behaviour-preserving: model/explainer caching in `predictor.py` / `shap_explainer.py`, readable feature labels and narrative sentences, no per-request plot files, and optional `url=` link/keyword indicators plus `sanitize_page_features` in `webpage_features.py`. Existing unit tests still pass.
