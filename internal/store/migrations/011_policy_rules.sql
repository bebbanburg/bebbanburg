-- Verification that any cloud customer passed: every Google Cloud VM has a
-- forward-confirmed PTR under googleusercontent.com, and Azure is AS8075.
UPDATE bots SET verify_dns = '.googlebot.com,.google.com'
 WHERE feed = 'manual' AND ext_id = 'googlebot' AND verify_dns = '.googlebot.com,.google.com,.googleusercontent.com';
UPDATE bot_verify SET asns = '14413', note = 'LinkedInBot (LinkedIn''s own network; AS8075 is all of Azure)'
 WHERE pattern = 'linkedin' AND asns = '14413,8075';
DELETE FROM bot_verify WHERE pattern = 'skype' AND asns = '8075';
UPDATE bot_verify SET dns = '.pinterest.com' WHERE pattern = 'pinterest' AND dns = 'pinterest.com';

INSERT INTO feeds (name, kind, format, url, enabled, refresh_hours, category, score, note, origin) VALUES
 ('ips-google-fetchers', 'bot_ip', 'auto', 'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json', 1, 24, '', 0,
  'Google-owned user-triggered fetchers: Translate''s site proxy, Read Aloud, Messages previews', 'seed')
 ON CONFLICT DO NOTHING;

-- Conditions in one row must all hold (empty = any); for "or", add rows.
-- The first admit, challenge or deny rule by priority wins; score rules add up.
CREATE TABLE IF NOT EXISTS policy_rules (
    name      TEXT PRIMARY KEY,
    enabled   INTEGER NOT NULL DEFAULT 1,
    priority  INTEGER NOT NULL DEFAULT 100,
    methods   TEXT NOT NULL DEFAULT '',  -- comma-separated, e.g. GET,HEAD
    path      TEXT NOT NULL DEFAULT '',  -- regex on the path
    query     TEXT NOT NULL DEFAULT '',  -- regex on the raw query
    ua        TEXT NOT NULL DEFAULT '',  -- regex on the User-Agent
    header    TEXT NOT NULL DEFAULT '',  -- "Name: regex", "Name" (present) or "!Name" (absent)
    asns      TEXT NOT NULL DEFAULT '',  -- comma-separated ASNs
    countries TEXT NOT NULL DEFAULT '',  -- comma-separated ISO codes
    ip_feed   TEXT NOT NULL DEFAULT '',  -- the client IP is in this feed's ranges
    action    TEXT NOT NULL CHECK (action IN ('admit','challenge','deny','score')),
    weight    INTEGER NOT NULL DEFAULT 0, -- for score
    note      TEXT NOT NULL DEFAULT ''
);

INSERT INTO policy_rules (name, enabled, priority, methods, path, query, ua, ip_feed, action, note) VALUES
 ('google-fetchers', 1, 50, 'GET,HEAD', '', '', '', 'ips-google-fetchers', 'admit',
  'Google Translate''s website proxy loops on the challenge otherwise. Anyone can route a page through Translate: disable to close that path'),
 ('git-smart-http', 0, 100, 'GET,POST', '/(info/refs|git-upload-pack|git-receive-pack)$', '', '^git/', '', 'admit',
  'git clone, fetch and push over HTTPS (forges)'),
 ('go-get', 0, 100, 'GET', '', '(^|&)go-get=1(&|$)', '', '', 'admit',
  'go get resolving a module path to its repository'),
 ('docker-registry', 0, 100, 'GET,HEAD', '^/v2/', '', '^(docker|containerd|podman|skopeo|buildkit|crane|go-containerregistry)', '', 'admit',
  'container image pulls from a registry')
 ON CONFLICT DO NOTHING;

INSERT INTO settings (key, value, note) VALUES
 ('imprint_url', '', 'linked from the challenge and block pages as "Imprint" (Impressum), "" = none'),
 ('privacy_url', '', 'linked from the challenge and block pages as "Privacy", "" = none'),
 ('nojs_challenge', '0', '1 = visitors without JavaScript pass by waiting (meta refresh), only with an exact known-browser fingerprint, score 0 and a clean IP. Impersonating HTTP clients (curl_cffi) can then pass too'),
 ('nojs_wait_seconds', '5', 'how long the no-JavaScript check makes the visitor wait'),
 ('nojs_clearance_minutes', '30', 'clearance lifetime after the no-JavaScript check')
 ON CONFLICT DO NOTHING;
