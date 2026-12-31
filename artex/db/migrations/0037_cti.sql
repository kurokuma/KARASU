-- Threat-intelligence module. Everything lives in its own schema so the
-- upstream tables stay untouched and upstream releases can be merged.
CREATE SCHEMA IF NOT EXISTS cti;

CREATE TABLE IF NOT EXISTS cti.cases (
    id uuid PRIMARY KEY,
    parent uuid REFERENCES cti.cases,
    kind text NOT NULL,
    value text NOT NULL,
    status text NOT NULL,
    body jsonb NOT NULL,
    due_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cti_cases_value ON cti.cases(kind, value);
CREATE INDEX IF NOT EXISTS cti_cases_due ON cti.cases(due_at) WHERE due_at IS NOT NULL;

-- Conversations that may use the CTI tools, bound by the server to one case.
CREATE TABLE IF NOT EXISTS cti.conversations (
    conversation_id bigint PRIMARY KEY,
    case_id uuid NOT NULL REFERENCES cti.cases,
    phase text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS cti.evidence (
    sha text PRIMARY KEY CHECK (sha = encode(sha256(raw), 'hex')),
    raw bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS cti.runs (
    id uuid PRIMARY KEY,
    case_id uuid NOT NULL REFERENCES cti.cases,
    source text NOT NULL,
    query text NOT NULL,
    sha text NOT NULL REFERENCES cti.evidence,
    imported boolean NOT NULL,
    meta jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS cti_runs_case ON cti.runs(case_id, created_at);
-- The same original imported twice is one run. A later live lookup is history.
CREATE UNIQUE INDEX IF NOT EXISTS cti_runs_import ON cti.runs(case_id, source, sha) WHERE imported;

CREATE TABLE IF NOT EXISTS cti.observations (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_id uuid NOT NULL REFERENCES cti.runs,
    line int NOT NULL,
    body jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS cti_observations_run ON cti.observations(run_id, id);

-- Attribute values found in a run: the only values the agent may look up next.
CREATE TABLE IF NOT EXISTS cti.facts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_id uuid NOT NULL REFERENCES cti.runs,
    line int NOT NULL,
    kind text NOT NULL,
    value text NOT NULL,
    relation text NOT NULL,
    observed_at timestamptz,
    detail text NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS cti_facts_run ON cti.facts(run_id, id);
CREATE INDEX IF NOT EXISTS cti_facts_value ON cti.facts(kind, md5(value));

CREATE TABLE IF NOT EXISTS cti.findings (
    id uuid PRIMARY KEY,
    case_id uuid NOT NULL REFERENCES cti.cases,
    previous uuid UNIQUE REFERENCES cti.findings,
    body jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS cti_findings_case ON cti.findings(case_id, created_at);

CREATE TABLE IF NOT EXISTS cti.samples (
    id uuid PRIMARY KEY,
    case_id uuid NOT NULL REFERENCES cti.cases,
    sha text NOT NULL REFERENCES cti.evidence,
    name text NOT NULL,
    size bigint NOT NULL,
    status text NOT NULL,
    reason text NOT NULL DEFAULT '',
    ghidra_job text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (case_id, sha)
);

-- Human decisions about a relation between two cases. Nothing merges itself.
CREATE TABLE IF NOT EXISTS cti.reviews (
    id uuid PRIMARY KEY,
    case_id uuid NOT NULL REFERENCES cti.cases,
    other_id uuid NOT NULL REFERENCES cti.cases,
    decision text NOT NULL CHECK (decision IN ('link', 'unlink')),
    reviewer text NOT NULL,
    reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS cti_reviews_case ON cti.reviews(case_id, created_at);

CREATE TABLE IF NOT EXISTS cti.audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    case_id uuid NOT NULL REFERENCES cti.cases,
    action text NOT NULL,
    detail text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS cti_audit_case ON cti.audit(case_id, id);

CREATE OR REPLACE FUNCTION cti.immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'cti: % is append-only', TG_TABLE_NAME;
END;
$$;
CREATE OR REPLACE TRIGGER cti_lock BEFORE UPDATE OR DELETE ON cti.evidence FOR EACH ROW EXECUTE FUNCTION cti.immutable();
CREATE OR REPLACE TRIGGER cti_lock BEFORE UPDATE OR DELETE ON cti.runs FOR EACH ROW EXECUTE FUNCTION cti.immutable();
CREATE OR REPLACE TRIGGER cti_lock BEFORE UPDATE OR DELETE ON cti.observations FOR EACH ROW EXECUTE FUNCTION cti.immutable();
CREATE OR REPLACE TRIGGER cti_lock BEFORE UPDATE OR DELETE ON cti.facts FOR EACH ROW EXECUTE FUNCTION cti.immutable();
CREATE OR REPLACE TRIGGER cti_lock BEFORE UPDATE OR DELETE ON cti.findings FOR EACH ROW EXECUTE FUNCTION cti.immutable();
CREATE OR REPLACE TRIGGER cti_lock BEFORE UPDATE OR DELETE ON cti.reviews FOR EACH ROW EXECUTE FUNCTION cti.immutable();
CREATE OR REPLACE TRIGGER cti_lock BEFORE UPDATE OR DELETE ON cti.audit FOR EACH ROW EXECUTE FUNCTION cti.immutable();
