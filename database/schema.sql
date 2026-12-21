-- Reference PostgreSQL schema for the Phishing SOC Platform.
-- Equivalent to SQLAlchemy models in database/models.py (the app can also create tables itself via init_db).
-- Usage:  psql "$DATABASE_URL" -f database/schema.sql      (idempotent: uses IF NOT EXISTS)

CREATE TABLE IF NOT EXISTS users (
    id            SERIAL PRIMARY KEY,
    email         VARCHAR(254) NOT NULL UNIQUE,
    full_name     VARCHAR(120) NOT NULL DEFAULT '',
    password_hash VARCHAR(128) NOT NULL,
    role          VARCHAR(16)  NOT NULL DEFAULT 'viewer',
    is_active     BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT ck_users_role CHECK (role IN ('viewer','analyst','admin'))
);
CREATE INDEX IF NOT EXISTS ix_users_email ON users (email);

CREATE TABLE IF NOT EXISTS scans (
    id              SERIAL PRIMARY KEY,
    url             TEXT         NOT NULL,
    normalized_url  TEXT         NOT NULL,
    url_sha256      VARCHAR(64)  NOT NULL,
    host            VARCHAR(255) NOT NULL,
    mode            VARCHAR(24)  NOT NULL DEFAULT 'url_only',
    source          VARCHAR(16)  NOT NULL DEFAULT 'web',
    submitted_by_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT ck_scans_mode CHECK (mode IN ('url_only','webpage_enriched'))
);
CREATE INDEX IF NOT EXISTS ix_scans_url_sha256    ON scans (url_sha256);
CREATE INDEX IF NOT EXISTS ix_scans_host          ON scans (host);
CREATE INDEX IF NOT EXISTS ix_scans_created_at    ON scans (created_at);
CREATE INDEX IF NOT EXISTS ix_scans_host_created  ON scans (host, created_at);

CREATE TABLE IF NOT EXISTS predictions (
    id                     SERIAL PRIMARY KEY,
    scan_id                INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    predicted_class        INTEGER NOT NULL,            -- dataset convention: 1 = legitimate, 0 = phishing
    class_name             VARCHAR(16) NOT NULL,
    phishing_probability   DOUBLE PRECISION NOT NULL,
    legitimate_probability DOUBLE PRECISION NOT NULL,
    confidence             DOUBLE PRECISION NOT NULL,   -- max class probability; NOT model accuracy
    model_kind             VARCHAR(16) NOT NULL,
    model_name             VARCHAR(64) NOT NULL,
    model_version          VARCHAR(32) NOT NULL,
    threshold              DOUBLE PRECISION NOT NULL,
    missing_features       JSONB NOT NULL DEFAULT '[]'::jsonb,
    applicability          JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_pred_prob CHECK (phishing_probability BETWEEN 0 AND 1)
);
CREATE INDEX IF NOT EXISTS ix_predictions_class_name ON predictions (class_name);

CREATE TABLE IF NOT EXISTS explanations (
    id                   SERIAL PRIMARY KEY,
    scan_id              INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    explainer            VARCHAR(24) NOT NULL DEFAULT 'SHAP',
    explained_prediction VARCHAR(16) NOT NULL,
    features             JSONB NOT NULL DEFAULT '[]'::jsonb,
    human_readable       TEXT  NOT NULL DEFAULT '',
    narrative            JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS threat_intel_results (
    id         SERIAL PRIMARY KEY,
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    provider   VARCHAR(24) NOT NULL,                    -- phishtank | urlhaus
    status     VARCHAR(16) NOT NULL,                    -- match | no_match | unavailable
    source     VARCHAR(16) NOT NULL DEFAULT 'api',      -- api | local_feed | none
    reason     TEXT  NOT NULL DEFAULT '',
    detail     JSONB NOT NULL DEFAULT '{}'::jsonb,
    checked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_ti_status CHECK (status IN ('match','no_match','unavailable'))
);
CREATE INDEX IF NOT EXISTS ix_ti_scan     ON threat_intel_results (scan_id);
CREATE INDEX IF NOT EXISTS ix_ti_provider ON threat_intel_results (provider);
CREATE INDEX IF NOT EXISTS ix_ti_status   ON threat_intel_results (status);

CREATE TABLE IF NOT EXISTS risk_assessments (
    id              SERIAL PRIMARY KEY,
    scan_id         INTEGER NOT NULL UNIQUE REFERENCES scans(id) ON DELETE CASCADE,
    level           VARCHAR(10) NOT NULL,
    score           INTEGER NOT NULL,
    evidence        JSONB NOT NULL DEFAULT '[]'::jsonb,
    rules_applied   JSONB NOT NULL DEFAULT '[]'::jsonb,
    caveats         JSONB NOT NULL DEFAULT '[]'::jsonb,
    summary         TEXT  NOT NULL DEFAULT '',
    scoring_version VARCHAR(16) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_risk_level CHECK (level IN ('Low','Medium','High','Critical')),
    CONSTRAINT ck_risk_score CHECK (score BETWEEN 0 AND 100)
);
CREATE INDEX IF NOT EXISTS ix_risk_level ON risk_assessments (level);

CREATE TABLE IF NOT EXISTS investigations (
    id             SERIAL PRIMARY KEY,
    scan_id        INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    title          VARCHAR(200) NOT NULL,
    status         VARCHAR(16)  NOT NULL DEFAULT 'open',
    priority       VARCHAR(10)  NOT NULL DEFAULT 'medium',
    assigned_to_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_by_id  INTEGER REFERENCES users(id) ON DELETE SET NULL,
    resolution     TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at      TIMESTAMPTZ,
    CONSTRAINT ck_inv_status   CHECK (status IN ('open','in_progress','resolved','false_positive','closed')),
    CONSTRAINT ck_inv_priority CHECK (priority IN ('low','medium','high','critical'))
);
CREATE INDEX IF NOT EXISTS ix_inv_scan     ON investigations (scan_id);
CREATE INDEX IF NOT EXISTS ix_inv_status   ON investigations (status);
CREATE INDEX IF NOT EXISTS ix_inv_priority ON investigations (priority);
CREATE INDEX IF NOT EXISTS ix_inv_created  ON investigations (created_at);

CREATE TABLE IF NOT EXISTS investigation_notes (
    id               SERIAL PRIMARY KEY,
    investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    author_id        INTEGER REFERENCES users(id) ON DELETE SET NULL,
    body             TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_notes_investigation ON investigation_notes (investigation_id);

-- Analyst feedback: stored for controlled review; models are never retrained automatically.
CREATE TABLE IF NOT EXISTS feedback (
    id                 SERIAL PRIMARY KEY,
    scan_id            INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    investigation_id   INTEGER REFERENCES investigations(id) ON DELETE SET NULL,
    submitted_by_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
    prediction_correct BOOLEAN NOT NULL,
    true_label         VARCHAR(12) NOT NULL,
    comment            TEXT NOT NULL DEFAULT '',
    review_status      VARCHAR(10) NOT NULL DEFAULT 'pending',
    reviewed_by_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at        TIMESTAMPTZ,
    review_note        TEXT NOT NULL DEFAULT '',
    exported_at        TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_fb_label  CHECK (true_label IN ('phishing','legitimate','unsure')),
    CONSTRAINT ck_fb_review CHECK (review_status IN ('pending','approved','rejected'))
);
CREATE INDEX IF NOT EXISTS ix_fb_scan    ON feedback (scan_id);
CREATE INDEX IF NOT EXISTS ix_fb_review  ON feedback (review_status);
CREATE INDEX IF NOT EXISTS ix_fb_created ON feedback (created_at);
