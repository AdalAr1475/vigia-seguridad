"""GCS core schema (CLAUDE.md §4), immutable evidence and append-only audit log, restricted app role.

Revision ID: 0001
Revises:
Create Date: 2026-12-05

Notes
- `embeddings` is created in F2 together with the embedding model choice (its dimension comes from config).
- Status columns use CHECK constraints instead of PostgreSQL ENUM types (simpler to evolve, same guarantees).
- evidence.id is content-addressed and enforced by the database:
  id = sha256(kind || 0x1f || source || 0x1f || locator || 0x1f || content)  (same formula as vigia.gcs.evidence)
- evidence and audit_log reject UPDATE/DELETE/TRUNCATE by trigger, even for the table owner (INV-8 / immutability);
  the application role only has SELECT/INSERT on them.
"""

import os

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

APP_ROLE = "vigia_app"

SCHEMA = r"""
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ------------------------------------------------------------------ assets & components
CREATE TABLE assets (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text NOT NULL UNIQUE,
    kind         text NOT NULL CHECK (kind IN ('container', 'service', 'host', 'network_device')),
    criticality  double precision NOT NULL CHECK (criticality >= 0 AND criticality <= 1),
    exposure     smallint NOT NULL CHECK (exposure IN (0, 1)),
    network      text NOT NULL,
    metadata     jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE components (
    id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    purl     text NOT NULL UNIQUE,
    name     text NOT NULL,
    version  text
);

CREATE TABLE asset_components (
    asset_id      uuid NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    component_id  uuid NOT NULL REFERENCES components(id) ON DELETE CASCADE,
    PRIMARY KEY (asset_id, component_id)
);

-- ------------------------------------------------------------------ findings & vulnerabilities
CREATE TABLE findings (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id     uuid NOT NULL REFERENCES assets(id),
    source       text NOT NULL CHECK (source IN ('semgrep', 'codeql', 'grype', 'zap')),
    rule_id      text NOT NULL,
    location     jsonb NOT NULL,
    cwe          text CHECK (cwe ~ '^CWE-[0-9]{1,5}$'),
    status       text NOT NULL DEFAULT 'candidate'
                 CHECK (status IN ('candidate', 'adjudicated', 'reachable', 'confirmed', 'discarded', 'abstained')),
    r_level      double precision CHECK (r_level IN (0.5, 0.75, 1.0)),
    priority     double precision CHECK (priority >= 0 AND priority <= 1),
    verdict_json jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX findings_asset_status ON findings (asset_id, status);
CREATE INDEX findings_cwe ON findings (cwe);

CREATE TABLE vulnerabilities (
    id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    cve     text NOT NULL UNIQUE CHECK (cve ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    cvss    double precision CHECK (cvss >= 0 AND cvss <= 10),
    epss    double precision CHECK (epss >= 0 AND epss <= 1),
    status  text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'mitigated', 'remediated', 'not_applicable'))
);

CREATE TABLE finding_vulnerabilities (
    finding_id        uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    vulnerability_id  uuid NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    PRIMARY KEY (finding_id, vulnerability_id)
);

-- ------------------------------------------------------------------ knowledge catalogs
CREATE TABLE techniques (
    attack_id  text PRIMARY KEY CHECK (attack_id ~ '^T[0-9]{4}(\.[0-9]{3})?$'),
    name       text NOT NULL,
    tactic     text
);

CREATE TABLE cwe_technique_map (
    cwe        text NOT NULL CHECK (cwe ~ '^CWE-[0-9]{1,5}$'),
    attack_id  text NOT NULL REFERENCES techniques(attack_id),
    via_capec  text NOT NULL CHECK (via_capec ~ '^CAPEC-[0-9]{1,5}$'),
    PRIMARY KEY (cwe, attack_id, via_capec)
);
CREATE INDEX cwe_technique_map_attack ON cwe_technique_map (attack_id);

-- ------------------------------------------------------------------ evidence (immutable, content-addressed)
CREATE TABLE evidence (
    id          char(64) PRIMARY KEY,
    kind        text NOT NULL CHECK (kind IN ('code_line', 'log_line', 'tool_output', 'http_response',
                                              'injection_attempt', 'sensor_event')),
    content     text NOT NULL,
    source      text NOT NULL,
    locator     text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT evidence_id_is_content_hash CHECK (
        id = encode(sha256(convert_to(kind || chr(31) || source || chr(31) || locator || chr(31) || content, 'UTF8')),
                    'hex')
    )
);

-- ------------------------------------------------------------------ alerts & incidents
CREATE TABLE alerts (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    sensor           text NOT NULL CHECK (sensor IN ('suricata', 'falco', 'sigma', 'modsecurity')),
    rule_id          text NOT NULL,
    asset_id         uuid REFERENCES assets(id),
    attack_id        text REFERENCES techniques(attack_id),
    confidence       double precision NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    ts               timestamptz NOT NULL,
    raw_evidence_id  char(64) NOT NULL REFERENCES evidence(id),
    ingested_at      timestamptz NOT NULL DEFAULT clock_timestamp(),
    fields           jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX alerts_asset_ts ON alerts (asset_id, ts);
CREATE INDEX alerts_attack_ts ON alerts (attack_id, ts);

CREATE TABLE incidents (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id      uuid REFERENCES assets(id),
    status        text NOT NULL DEFAULT 'open'
                  CHECK (status IN ('open', 'investigating', 'contained', 'pending_human', 'closed')),
    priority      double precision CHECK (priority >= 0 AND priority <= 1),
    window_start  timestamptz NOT NULL,
    window_end    timestamptz NOT NULL,
    report_json   jsonb,
    CHECK (window_end >= window_start)
);

CREATE TABLE incident_alerts (
    incident_id  uuid NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    alert_id     uuid NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    PRIMARY KEY (incident_id, alert_id)
);

-- ------------------------------------------------------------------ claims, actions, approvals
CREATE TABLE claims (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_type     text NOT NULL CHECK (subject_type IN ('finding', 'incident', 'action')),
    subject_id       uuid NOT NULL,
    statement        text NOT NULL,
    entities         jsonb NOT NULL DEFAULT '[]'::jsonb,
    evidence_ids     text[] NOT NULL,
    verified         boolean NOT NULL DEFAULT false,
    rejected_reason  text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    -- INV-5: a verified claim cites at least one evidence object
    CHECK (NOT verified OR cardinality(evidence_ids) >= 1)
);

CREATE TABLE actions (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    playbook_id  text NOT NULL,
    level        text NOT NULL CHECK (level IN ('N0', 'N1', 'N2')),   -- N3 does not exist in the catalog (INV-6)
    params       jsonb NOT NULL,
    taint        jsonb NOT NULL DEFAULT '{}'::jsonb,
    confidence   double precision CHECK (confidence >= 0 AND confidence <= 1),
    status       text NOT NULL DEFAULT 'proposed'
                 CHECK (status IN ('proposed', 'auto_approved', 'pending_human', 'approved', 'rejected',
                                   'executed', 'rolled_back', 'failed')),
    ttl          interval,
    incident_id  uuid REFERENCES incidents(id),
    finding_id   uuid REFERENCES findings(id),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE approvals (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    action_id       uuid NOT NULL REFERENCES actions(id),
    analyst         text NOT NULL,
    decision        text NOT NULL CHECK (decision IN ('approve', 'edit', 'reject')),
    justification   text NOT NULL CHECK (length(justification) > 0),
    ts              timestamptz NOT NULL DEFAULT now(),
    review_seconds  double precision CHECK (review_seconds >= 0)
);

-- ------------------------------------------------------------------ audit log (append-only hash chain)
CREATE TABLE audit_log (
    seq        bigint PRIMARY KEY,
    prev_hash  char(64) NOT NULL,
    hash       char(64) NOT NULL UNIQUE,
    signature  text NOT NULL,
    record     jsonb NOT NULL,
    ts         timestamptz NOT NULL DEFAULT now(),
    CHECK (seq >= 0)
);

-- ------------------------------------------------------------------ immutability triggers
CREATE FUNCTION vigia_reject_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% on %.% is forbidden (append-only)', TG_OP, TG_TABLE_SCHEMA, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER evidence_immutable BEFORE UPDATE OR DELETE ON evidence
    FOR EACH ROW EXECUTE FUNCTION vigia_reject_mutation();
CREATE TRIGGER evidence_no_truncate BEFORE TRUNCATE ON evidence
    FOR EACH STATEMENT EXECUTE FUNCTION vigia_reject_mutation();
CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION vigia_reject_mutation();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION vigia_reject_mutation();
"""

TABLES_RW = [
    "assets",
    "components",
    "asset_components",
    "findings",
    "vulnerabilities",
    "finding_vulnerabilities",
    "techniques",
    "cwe_technique_map",
    "alerts",
    "incidents",
    "incident_alerts",
    "claims",
    "actions",
    "approvals",
]
TABLES_APPEND_ONLY = ["evidence", "audit_log"]


def upgrade() -> None:
    op.execute(SCHEMA)
    password = os.environ.get("VIGIA_APP_DB_PASSWORD")
    if not password:
        raise RuntimeError("VIGIA_APP_DB_PASSWORD must be set to create the application role")
    # The secret travels as a bound parameter (transaction-local setting) and is quoted server-side with %L,
    # so it is never interpolated into SQL text.
    op.get_bind().execute(sa.text("SELECT set_config('vigia.app_pw', :pw, true)"), {"pw": password})
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vigia_app') THEN
                EXECUTE format('CREATE ROLE vigia_app LOGIN PASSWORD %L', current_setting('vigia.app_pw'));
            ELSE
                EXECUTE format('ALTER ROLE vigia_app LOGIN PASSWORD %L', current_setting('vigia.app_pw'));
            END IF;
        END
        $$;
        """
    )
    op.get_bind().execute(sa.text("SELECT set_config('vigia.app_pw', '', true)"))
    op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {APP_ROLE}")
    op.execute(f"GRANT USAGE ON SCHEMA public TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {', '.join(TABLES_RW)} TO {APP_ROLE}")
    op.execute(f"GRANT DELETE ON asset_components, incident_alerts, finding_vulnerabilities TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT ON {', '.join(TABLES_APPEND_ONLY)} TO {APP_ROLE}")


def downgrade() -> None:
    op.execute(f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {APP_ROLE}")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {APP_ROLE}")
    for table in [
        "audit_log",
        "approvals",
        "actions",
        "claims",
        "incident_alerts",
        "incidents",
        "alerts",
        "evidence",
        "cwe_technique_map",
        "techniques",
        "finding_vulnerabilities",
        "vulnerabilities",
        "findings",
        "asset_components",
        "components",
        "assets",
    ]:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
    op.execute("DROP FUNCTION IF EXISTS vigia_reject_mutation()")
