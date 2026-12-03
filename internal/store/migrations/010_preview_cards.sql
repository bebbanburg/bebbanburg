-- Slackbot and the iMessage preview UA can't be verified, and scrapers send
-- them to get past the challenge (e.g. sharp-search's fallbacks). Claimed
-- preview bots now get a card with the page's title and Open Graph tags.
INSERT INTO settings (key, value, note) VALUES
 ('preview_cards', '1', 'claimed link-preview bots ("allow" bots that are not admitted) get a 200 page with only the requested page''s title and Open Graph tags, fetched from the backend; images pass through')
 ON CONFLICT DO NOTHING;

UPDATE settings SET value = '0' WHERE key = 'unverified_bot_rpm' AND value = '60';
UPDATE settings SET note = 'requests/minute shared by ALL unverifiable "allow" bots, admitted with full access (0 = never: they get preview cards; feed readers need an exempt path for the feed)'
 WHERE key = 'unverified_bot_rpm';
