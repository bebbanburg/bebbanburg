INSERT INTO weights (code, weight, note, soft) VALUES
 ('js-brands-blank', 20, 'desktop Chromium with empty userAgentData brands (custom --user-agent, privacy builds)', 0)
 ON CONFLICT DO NOTHING;

UPDATE weights SET note = 'iOS or Android UA on an x86 CPU (sign of the FPU''s default NaN): emulator or desktop'
    WHERE code = 'js-mobile-x86';

-- JS proof of work on a slow phone: 20 bits is already tens of seconds.
UPDATE settings SET value = '20' WHERE key = 'challenge_difficulty' AND CAST(value AS INTEGER) > 20;
UPDATE settings SET value = '4' WHERE key = 'challenge_extra_bits_max' AND CAST(value AS INTEGER) > 4;
UPDATE settings SET note = 'PoW leading zero bits, 0..20' WHERE key = 'challenge_difficulty';
UPDATE settings SET note = 'cap on extra bits, 0..4 (phones get half)' WHERE key = 'challenge_extra_bits_max';
