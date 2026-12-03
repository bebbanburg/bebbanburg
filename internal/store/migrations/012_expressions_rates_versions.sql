-- A rule expression in the Cloudflare Rules language; it must hold too.
ALTER TABLE policy_rules ADD COLUMN expr TEXT NOT NULL DEFAULT '';

-- Requests matching expr are counted per key over a sliding period. Over the
-- limit the action applies; with a timeout it keeps applying that long.
-- keys: ip, asn, country, host, path, ja4, h2, ua, header:Name, cookie:Name, query:name.
-- challenge only reaches clients without a clearance; log only records.
CREATE TABLE IF NOT EXISTS rate_rules (
    name            TEXT PRIMARY KEY,
    enabled         INTEGER NOT NULL DEFAULT 1,
    priority        INTEGER NOT NULL DEFAULT 100,
    expr            TEXT NOT NULL DEFAULT '',
    keys            TEXT NOT NULL DEFAULT 'ip',
    requests        INTEGER NOT NULL CHECK (requests > 0),
    period_seconds  INTEGER NOT NULL CHECK (period_seconds BETWEEN 1 AND 86400),
    action          TEXT NOT NULL CHECK (action IN ('ratelimit','deny','challenge','log')),
    timeout_seconds INTEGER NOT NULL DEFAULT 0 CHECK (timeout_seconds BETWEEN 0 AND 86400),
    note            TEXT NOT NULL DEFAULT ''
);

INSERT INTO rate_rules (name, enabled, expr, keys, requests, period_seconds, action, timeout_seconds, note) VALUES
 ('login-guess', 0, 'http.request.method eq "POST" and http.request.uri.path wildcard "*/login*"', 'ip', 10, 60, 'challenge', 600,
  'password guessing: more than 10 login posts a minute from one client'),
 ('api-per-key', 0, 'starts_with(http.request.uri.path, "/api/")', 'header:Authorization', 600, 60, 'ratelimit', 0,
  'API calls per credential, wherever they come from'),
 ('search-scrape', 0, 'http.request.uri.path eq "/search" and not bebbanburg.cleared', 'asn', 120, 60, 'challenge', 300,
  'one network pulling search results without passing the check')
 ON CONFLICT DO NOTHING;

-- Every configuration that loaded cleanly, gzipped JSON of the rule tables.
CREATE TABLE IF NOT EXISTS config_versions (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    created TEXT NOT NULL,
    hash    TEXT NOT NULL,
    source  TEXT NOT NULL DEFAULT 'change',
    summary TEXT NOT NULL DEFAULT '',
    data    BLOB NOT NULL
);

INSERT INTO settings (key, value, note) VALUES
 ('challenge_fail_bits', '1', 'extra proof-of-work bits per recent failed check from the same client'),
 ('challenge_reissue_per_bit', '3', 'unsolved check pages served to the same client per extra bit, 0 = off'),
 ('challenge_adapt_halflife_minutes', '10', 'failed checks and unsolved pages count half after this long'),
 ('challenge_surge_per_minute', '300', 'check pages a minute, site-wide, above which every check gets 1 extra bit (2 at four times as many), 0 = off'),
 ('config_versions_keep', '200', 'configuration versions kept for diff and rollback')
 ON CONFLICT DO NOTHING;

UPDATE settings SET note = 'cap on extra bits from score, failures, unsolved pages and surges, 0..4 (phones get half)'
 WHERE key = 'challenge_extra_bits_max';
