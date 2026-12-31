-- Candidates for the next investigation, chosen from the local feeds, and what
-- people decided about them. A run keeps what it knew at its time.
CREATE TABLE IF NOT EXISTS cti.hunts (
    id uuid PRIMARY KEY,
    trigger text NOT NULL CHECK (trigger IN ('daily', 'manual')),
    at timestamptz NOT NULL,
    body jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS cti_hunts_at ON cti.hunts(at);

CREATE TABLE IF NOT EXISTS cti.hunt_decisions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    hunt_id uuid NOT NULL REFERENCES cti.hunts,
    host text NOT NULL,
    decision text NOT NULL CHECK (decision IN ('adopt', 'skip', 'hold')),
    reviewer text NOT NULL,
    reason text NOT NULL DEFAULT '',
    case_id uuid REFERENCES cti.cases,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS cti_hunt_decisions_hunt ON cti.hunt_decisions(hunt_id, host);

-- Procedures drafted from finished cases. A change is a new version; only a
-- version that a person reviewed can be used by another case.
CREATE TABLE IF NOT EXISTS cti.playbooks (
    id uuid PRIMARY KEY,
    previous uuid UNIQUE REFERENCES cti.playbooks,
    case_id uuid NOT NULL REFERENCES cti.cases,
    kind text NOT NULL,
    status text NOT NULL CHECK (status IN ('draft', 'reviewed', 'retired')),
    title text NOT NULL,
    body text NOT NULL,
    author text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE OR REPLACE TRIGGER cti_lock BEFORE UPDATE OR DELETE ON cti.hunts FOR EACH ROW EXECUTE FUNCTION cti.immutable();
CREATE OR REPLACE TRIGGER cti_lock BEFORE UPDATE OR DELETE ON cti.hunt_decisions FOR EACH ROW EXECUTE FUNCTION cti.immutable();
CREATE OR REPLACE TRIGGER cti_lock BEFORE UPDATE OR DELETE ON cti.playbooks FOR EACH ROW EXECUTE FUNCTION cti.immutable();
