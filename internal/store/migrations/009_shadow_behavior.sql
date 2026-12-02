-- A shadow code is logged as "shadow:<code>" and never scored. New checks
-- ship in shadow and are promoted by setting shadow = 0 after a soak.
ALTER TABLE weights ADD COLUMN shadow INTEGER NOT NULL DEFAULT 0;

INSERT INTO weights (code, weight, note, soft, shadow) VALUES
 ('js-incomplete', 60, 'payload lacks keys the script always sends (hand-written submission)', 0, 0)
 ON CONFLICT DO NOTHING;

-- The Continue press (behavior.go). Counters on untrusted events apply to
-- every round and start in shadow.
INSERT INTO weights (code, weight, note, soft, shadow) VALUES
 ('bh-no-activation', 100, 'Continue round with no press on the button', 0, 0),
 ('bh-automated', 100, 'Continue press scored as automated (pointer path, warp, untrusted, replayed trace)', 0, 0),
 ('bh-suspicious', 20, 'Continue press scored suspicious', 0, 0),
 ('bh-agent', 30, 'Continue press matches a browser agent''s click or typing timings', 0, 1),
 ('bh-synthetic-clicks', 30, '3+ untrusted clicks on the page', 0, 1),
 ('bh-synthetic-keys', 30, '3+ untrusted keydowns on the page', 0, 1),
 ('bh-untrusted-input', 20, 'untrusted input events', 0, 1),
 ('bh-keyless-insert', 10, 'text inserted with no keydown', 0, 1),
 ('bh-phantom-shift', 10, 'capitals typed with shiftKey but no Shift keydown', 0, 1),
 ('js-timing-impossible', 40, 'page stage timings longer than the token has existed', 0, 1),
 ('js-timing-flat', 30, 'whole-millisecond stage timings under a sub-millisecond timer', 0, 1),
 ('js-timing-reused', 40, 'the same stage timing vector from another network', 0, 1)
 ON CONFLICT DO NOTHING;

-- Consistency checks from Cap (challenge/extra.go), all in shadow.
INSERT INTO weights (code, weight, note, soft, shadow) VALUES
 ('js-tz-override', 30, 'Date runs in another zone than a parsed document (DevTools timezone override)', 0, 1),
 ('js-libc-mismatch', 40, 'the C library behaves like another OS than the UA claims', 0, 1),
 ('js-editing-mismatch', 40, 'word-move caret step of another OS than the UA claims', 0, 1),
 ('js-activetext-os', 40, 'claims Windows but ActiveText renders like Linux or macOS', 0, 1),
 ('js-injected-globals', 30, 'a fresh frame carries globals an init script added', 0, 1),
 ('js-devtools-globals', 60, 'a script-made event is trusted, or a DevTools console variable is visible', 0, 1),
 ('js-stealth-descriptors', 30, 'screen, navigator, createElement or languages redefined, or a proxied toString', 0, 1),
 ('js-doc-intercepted', 40, 'the page was answered by an automation tool (Fetch.fulfillRequest)', 0, 1),
 ('js-juggler', 100, 'Playwright''s Firefox protocol package is registered', 0, 1),
 ('js-window-exceeds-screen', 40, 'window taller than its only screen', 0, 1),
 ('js-viewport-override', 40, 'viewport equals the screen inside a taller window (device metrics override)', 0, 1),
 ('js-voices-missing', 20, 'Google Chrome without its Google voices', 0, 1),
 ('js-shader-mismatch', 40, 'shaders compile for another graphics API than the renderer claims', 0, 1),
 ('js-cdp-name', 30, 'a DevTools client read a logged error''s name', 0, 1),
 ('js-stub-runtime', 60, 'chrome.runtime.sendMessage is a script stub', 0, 1),
 ('js-languages-inconsistent', 20, 'languages[0] differs from language', 0, 1),
 ('js-html-automation-attr', 40, 'an automation attribute on <html>', 0, 1),
 ('js-attachshadow-patched', 20, 'attachShadow is not native', 0, 1),
 ('js-devmem-on-gecko', 40, 'deviceMemory on a Gecko UA (Firefox has none)', 0, 1),
 ('js-geometry-quantized', 60, 'text laid out in whole pixels where engines use fractions', 0, 1),
 ('js-geometry-unmeasured', 60, 'every text width is zero', 0, 1),
 ('js-frame-mismatch', 40, 'a fresh frame reports other languages, cores or brands', 0, 1),
 ('js-agent-marks', 30, 'a browser agent''s overlay or marker in the page', 0, 1),
 ('js-agent-installed', 10, 'a browser agent extension is installed (not necessarily acting)', 0, 1)
 ON CONFLICT DO NOTHING;

-- Clearance binding to the TCP stack's OS family, and an Apple UA on another stack.
INSERT INTO settings (key, value, note) VALUES
 ('bind_tcp_os', '1', 'clearance fails on another TCP OS family than it was earned on (only when both are known)')
 ON CONFLICT DO NOTHING;
INSERT INTO weights (code, weight, note, soft, shadow) VALUES
 ('tcp-apple-mismatch', 30, 'Apple UA on a non-Apple TCP stack, outside carrier networks and iCloud Private Relay', 0, 1)
 ON CONFLICT DO NOTHING;

-- Web Bot Auth (RFC 9421 signatures from agents): flag only.
INSERT INTO settings (key, value, note) VALUES
 ('web_bot_auth', '1', 'verify Web Bot Auth signatures; fetches signer key directories over HTTPS from public addresses only')
 ON CONFLICT DO NOTHING;
INSERT INTO weights (code, weight, note, soft, shadow) VALUES
 ('wba-invalid', 30, 'a Web Bot Auth signature that fails: forged, expired, or a key not in its directory', 0, 1)
 ON CONFLICT DO NOTHING;

-- Probe additions: a token-seeded canvas on both threads, and CSSOM serialisation.
INSERT INTO weights (code, weight, note, soft, shadow) VALUES
 ('js-render-thread-mismatch', 40, 'the token-seeded canvas differs between page and worker', 0, 1),
 ('js-css-mismatch', 60, 'the token''s CSS declarations serialise unlike any CSS engine', 0, 1)
 ON CONFLICT DO NOTHING;

-- PBKDF2 proof of work (challenge/pow.go). Defaults average ~100 derivations
-- (~0.2M iterations): about 0.5 s in a page on a 2016 dual-core laptop, and
-- ~0.2 s of native CPU, about 7x the 16-bit hashcash.
INSERT INTO settings (key, value, note) VALUES
 ('pow_cost', '2000', 'PBKDF2 iterations per counter, 0 = hashcash only (0 or 100..100000)'),
 ('pow_range', '160', 'PBKDF2 counter range; each extra bit doubles it (1..100000)')
 ON CONFLICT DO NOTHING;
UPDATE settings SET note = 'hashcash leading zero bits, 0..20; a PBKDF2 token''s hashcash fallback is 4 bits harder' WHERE key = 'challenge_difficulty';
INSERT INTO weights (code, weight, note, soft, shadow) VALUES
 ('js-pow-fallback', 30, 'offered WebCrypto PBKDF2 but solved the hashcash', 1, 1)
 ON CONFLICT DO NOTHING;
