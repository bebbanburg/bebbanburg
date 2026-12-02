INSERT INTO settings (key, value, note) VALUES
 ('signals_reuse_window_seconds', '600', 'window for counting networks per set of challenge signals'),
 ('signals_reuse_max', '10', 'distinct IP prefixes sending identical challenge signals in the window before js-signals-reused (0 = off); identical phones share signals too, so raise it on busy sites');

INSERT INTO weights (code, weight, note, soft) VALUES
 ('js-probe-no-layout', 100, 'probe ran but every CSS size read 0: a DOM emulator such as jsdom, not a browser', 0),
 ('js-signals-reused', 60, 'identical challenge signals from many networks in a short window: one capture replayed through proxies', 1),
 ('verify-fetch-meta', 60, 'verify request lacks the Sec-Fetch-* and Origin values the page''s same-origin fetch() always sends', 0),
 ('verify-hdr-order', 40, 'verify request header order matches no recorded fetch() of the claimed engine', 0),
 ('ch-missing', 60, 'Chromium answered getHighEntropyValues but the verify request has none of the client hints the page asked for (Accept-CH)', 0),
 ('ch-mismatch', 100, 'client hint headers disagree with getHighEntropyValues: headers and JS come from different sources', 0),
 ('tls-version-mismatch', 40, 'TLS and HTTP/2 match recordings of the claimed browser, but only of versions more than a year from the claimed one: an old TLS stack under a new User-Agent', 1),
 ('h2-prio-mismatch', 40, 'HTTP/2 HEADERS priority of a navigation differs from every recorded browser of the claimed engine and version (libraries leave their own default)', 1),
 ('raw-target', 60, 'request target has raw bytes browsers always percent-encode (space, quote, angle brackets, control or non-ASCII bytes)', 0),
 ('tls-shared-x25519', 100, 'Chromium claimed, but the hybrid post-quantum key share and the X25519 share hold one key (Go crypto/tls, uTLS 1.7.0-1.7.2); BoringSSL generates two', 0),
 ('tls-ech-invalid', 100, 'Chromium claimed, but the GREASE ECH enc is not an X25519 public key (uTLS spec cloned from a captured hello); BoringSSL always sends a real one', 0),
 ('tls-split-x25519', 100, 'Firefox claimed, but the hybrid post-quantum key share and the X25519 share hold different keys (curl_cffi, rnet, tls-client); NSS reuses one', 0);

UPDATE weights SET note = 'challenge probe result missing or wrong: the page JS did not run (canned submission or regex solver)'
    WHERE code = 'js-probe';

ALTER TABLE known_fingerprints ADD COLUMN fetch_order TEXT NOT NULL DEFAULT '';
ALTER TABLE known_fingerprints ADD COLUMN headers_prio TEXT NOT NULL DEFAULT '';

