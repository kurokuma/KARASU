-- Public threat feeds, kept on this server. Matching a case against them sends
-- nothing outside.
CREATE TABLE IF NOT EXISTS cti.feeds (
    key text PRIMARY KEY,
    due_at timestamptz NOT NULL DEFAULT now(),
    tried_at timestamptz,
    done_at timestamptz,
    status text NOT NULL DEFAULT '',
    note text NOT NULL DEFAULT ''
);

-- last_import older than the feed's done_at means that a list no longer has the
-- entry; it is kept, because "was listed until" is evidence too.
CREATE TABLE IF NOT EXISTS cti.feed_items (
    id text PRIMARY KEY,
    feed text NOT NULL REFERENCES cti.feeds,
    kind text NOT NULL,
    value text NOT NULL,
    host text NOT NULL DEFAULT '',
    net cidr,
    name text NOT NULL DEFAULT '',
    detail text NOT NULL DEFAULT '',
    seen_at timestamptz,
    first_import timestamptz NOT NULL,
    last_import timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS cti_feed_items_value ON cti.feed_items(kind, md5(value));
CREATE INDEX IF NOT EXISTS cti_feed_items_host ON cti.feed_items(md5(host)) WHERE host <> '';
CREATE INDEX IF NOT EXISTS cti_feed_items_net ON cti.feed_items USING gist (net inet_ops) WHERE net IS NOT NULL;
CREATE INDEX IF NOT EXISTS cti_feed_items_import ON cti.feed_items(feed, last_import);
CREATE INDEX IF NOT EXISTS cti_feed_items_first ON cti.feed_items(first_import);
