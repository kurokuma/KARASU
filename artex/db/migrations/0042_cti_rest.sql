-- Deletion of whole cases, approvals for observation requests, and the result
-- of trying YARA rules on clean files.

-- History stays append-only. Only a transaction that sets cti.purge may remove
-- the rows of a case, or detach records that outlive it.
CREATE OR REPLACE FUNCTION cti.immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('cti.purge', true) = 'on' THEN
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        END IF;
        IF TG_TABLE_NAME IN ('hunt_decisions', 'playbooks') THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'cti: % is append-only', TG_TABLE_NAME;
END;
$$;

-- A reviewed procedure is kept when the case it came from is deleted.
ALTER TABLE cti.playbooks ALTER COLUMN case_id DROP NOT NULL;

-- That something was deleted, without its content.
CREATE TABLE IF NOT EXISTS cti.deletions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    case_id uuid NOT NULL,
    trigger text NOT NULL CHECK (trigger IN ('manual', 'retention')),
    body jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE OR REPLACE TRIGGER cti_lock BEFORE UPDATE OR DELETE ON cti.deletions FOR EACH ROW EXECUTE FUNCTION cti.immutable();

ALTER TABLE cti.yara_rules ADD COLUMN IF NOT EXISTS clean jsonb;

-- What a person allowed to be observed. It can be revoked, never widened.
CREATE TABLE IF NOT EXISTS cti.approvals (
    id uuid PRIMARY KEY,
    body jsonb NOT NULL,
    revoked_at timestamptz,
    revoked_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Requests to the operator's own observation platform.
CREATE TABLE IF NOT EXISTS cti.observe_requests (
    id uuid PRIMARY KEY,
    case_id uuid NOT NULL REFERENCES cti.cases,
    approval_id uuid NOT NULL REFERENCES cti.approvals,
    asset text NOT NULL,
    ports text NOT NULL,
    requester text NOT NULL,
    status text NOT NULL CHECK (status IN ('sending', 'sent', 'failed')),
    detail text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS cti_observe_requests_case ON cti.observe_requests(case_id, created_at);
