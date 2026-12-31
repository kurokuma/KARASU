-- Requests sent to each intelligence source per UTC hour, day and month, so a
-- free allowance is kept across cases and restarts.
CREATE TABLE IF NOT EXISTS cti.usage (
    source text NOT NULL,
    period text NOT NULL,
    n int NOT NULL,
    PRIMARY KEY (source, period)
);
