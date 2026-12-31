-- YARA rules that the operator added for matching samples on this server.
CREATE TABLE IF NOT EXISTS cti.yara_rules (
    id uuid PRIMARY KEY,
    name text NOT NULL UNIQUE,
    body text NOT NULL,
    sha text NOT NULL,
    rules int NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);
