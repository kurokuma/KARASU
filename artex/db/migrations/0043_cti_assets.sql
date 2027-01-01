-- Hits of public feeds on registered assets that were already reported. Only a
-- hash is kept; the page always compares anew.
CREATE TABLE IF NOT EXISTS cti.asset_hits (
    key text PRIMARY KEY,
    first_at timestamptz NOT NULL DEFAULT now()
);
