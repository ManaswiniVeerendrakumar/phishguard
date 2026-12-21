# Architecture and technical workflow

![Architecture](../diagrams/architecture.png)
![Workflow](../diagrams/scan_workflow.png)

## Components

| Layer | Path | Responsibility |
|---|---|---|
| ML engine | `ml_engine/` | Dataset cleaning, URL/page feature extraction, training/comparison, prediction, SHAP |
| Threat intelligence | `threat_intelligence/` | PhishTank + URLhaus clients, feed snapshots, concurrent checker with caching and a rate-limit circuit breaker |
| Risk engine | `risk_engine/` | Evidence fusion and the documented scoring rubric |
| Backend | `backend/` | FastAPI app, auth, thin routes, service modules with the business logic, URL validation |
| Database | `database/` | SQLAlchemy models, connection, PostgreSQL DDL, init CLI |
| Frontend | `frontend/` | Static HTML/CSS/JS served by the backend; Plotly.js vendored locally (no CDN) |
| Extension | `browser_extension/` | Manifest V3 client |

## Request lifecycle (`POST /api/scan/url`)

1. **Auth + rate limit** - JWT bearer token, role check (viewer or higher), per-user sliding window.
2. **Validation** (`backend/security/url_validation.py`) - http/https only, length, control characters, IDNA host, non-public hosts refused (including decimal/hex/octal IPv4 forms and IPv6 loopback/link-local/mapped addresses). The URL is analysed as a string; the backend never connects to it.
3. **Prediction** (`ml_engine/prediction/predictor.py`) - cached joblib artifact → probability → class using the stored decision threshold. SHAP contributions come from the stored estimator (explainer cached per model).
4. **Threat intelligence** runs concurrently with step 3. Each provider returns `match`, `no_match` or `unavailable`, with provider, source (`api` / `local_feed`) and timestamp.
5. **Risk assessment** (`risk_engine/`) - see `documentation/reports/risk_scoring.md`.
6. **Persistence** - one transaction writes scan, prediction, explanation, TI results and risk assessment.
7. **Response** - one structured `ScanResponse` with every evidence source kept separate.

## Detection modes

* **URL-only** - 18 features computable from a URL string. Used by the extension's navigation checks and the web scan page.
* **Webpage-enriched** - the URL features plus page indicators. Indicators arrive either as HTML (parsed server-side; the server never fetches the page) or as numbers measured in the browser (`content.js`, after an explicit click). Nine dataset-specific page measurements (title-match scores, self-redirects, …) cannot be recreated from raw HTML; the fitted pipeline imputes them and every response lists them.

## Security model

* Secrets only from the environment (`.env`). Missing keys produce an explicit "unavailable" state.
* bcrypt password hashes, HS256 JWTs, roles `viewer < analyst < admin`, login throttling (8 attempts / 5 min per IP+email).
* SQL injection: parameterised SQLAlchemy queries only; search terms are sanitised and bound.
* XSS: the frontend builds DOM nodes with `textContent` (URLs are attacker-controlled); the server sends a restrictive CSP (`script-src 'self'`).
* CORS: explicit origin allow-list, no credentialed mode.
* SSRF: no server-side fetching of user URLs. `resolve_public_addresses` / `assert_public_destination` implement resolve → vet every address → connect to the vetted IP → re-check on each redirect, for any future fetcher.
* Extension: least privilege, only scheme+host+path sent, internal hosts never sent, no history stored.

## Feedback loop (controlled)

`analyst feedback → pending → admin approve/reject → export approved CSV → manual retraining decision`. Nothing in the running system trains or updates a model.
