package store

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"
)

// An install at schema 6 with data in feeds the audit removed: 007 must take the
// feeds and their records out, fold gluetun into one feed and add the canaries.
func TestCleanupMigrationUpgrade(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "t.db")
	st, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	db := st.DB
	for _, q := range []string{
		"DELETE FROM feeds WHERE name = 'gluetun-servers'",
		"DELETE FROM ua_canaries WHERE note = 'QQ Browser Android'",
		`INSERT INTO feeds (name, kind, format, url, enabled, refresh_hours, category, score, origin) VALUES
		 ('is-vpn', 'ip', 'auto', 'u1', 1, 24, 'vpn', 25, 'seed'),
		 ('gluetun-nordvpn', 'ip', 'auto', 'u2', 1, 168, 'vpn', 25, 'seed'),
		 ('osvpn-pia', 'ip', 'auto', 'u3', 1, 24, 'vpn', 25, 'seed'),
		 ('satori-ua', 'bots', 'satori-ua', 'u4', 1, 168, '', 0, 'seed'),
		 ('arcjet-dup-googlebot', 'bot_ip', 'auto', 'https://developers.google.com/static/crawling/ipranges/common-crawlers.json', 1, 24, '', 0, 'arcjet-bots'),
		 ('arcjet-own-list', 'bot_ip', 'auto', 'https://example.com/own.json', 1, 24, '', 0, 'arcjet-bots')`,
		"INSERT INTO ip_ranges (feed, lo, hi) VALUES ('is-vpn', x'00', x'01'), ('gluetun-nordvpn', x'00', x'01'), ('arcjet-dup-googlebot', x'00', x'01'), ('arcjet-own-list', x'00', x'01')",
		"INSERT INTO bots (id, feed, ext_id, name, categories, verify_feeds, verify_dns, url, enabled) VALUES (9001, 'satori-ua', 'iPhone', 'iPhone', 'iot-device', '', '', '', 1)",
		"INSERT INTO bot_patterns (bot_id, pattern, negate) VALUES (9001, '(?i)iPhone', 0)",
		"INSERT INTO bot_policy (category, action, note, code) VALUES ('iot-device', 'score', '', 'ua-iot-device') ON CONFLICT DO NOTHING",
		"INSERT INTO weights (code, weight) VALUES ('ua-iot-device', 10) ON CONFLICT DO NOTHING",
		"UPDATE feeds SET last_success = '2026-12-01T00:00:00Z', etag = 'intel:abc' WHERE kind = 'bots'",
		// Undo the schema changes made after 6, so the later migrations run as on a real install.
		"ALTER TABLE weights DROP COLUMN shadow",
		"ALTER TABLE policy_rules DROP COLUMN expr",
		"PRAGMA user_version = 6",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	st.Close()

	if st, err = Open(ctx, path); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	db = st.DB
	count := func(q string) int {
		var n int
		if err := db.QueryRow(q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	for q, want := range map[string]int{
		"SELECT COUNT(*) FROM feeds WHERE name IN ('is-vpn','satori-ua','arcjet-dup-googlebot') OR name LIKE 'gluetun-%' AND name <> 'gluetun-servers' OR name LIKE 'osvpn-%'": 0,
		"SELECT COUNT(*) FROM feeds WHERE name = 'gluetun-servers' AND format = 'json-tar'":                                                                                    1,
		"SELECT COUNT(*) FROM feeds WHERE name = 'arcjet-own-list'":                                                                                                            1,
		"SELECT COUNT(*) FROM ip_ranges WHERE feed IN ('is-vpn','gluetun-nordvpn','arcjet-dup-googlebot')":                                                                     0,
		"SELECT COUNT(*) FROM ip_ranges WHERE feed = 'arcjet-own-list'":                                                                                                        1,
		"SELECT COUNT(*) FROM bots WHERE feed = 'satori-ua'":                                                                                                                   0,
		"SELECT COUNT(*) FROM bot_patterns WHERE bot_id = 9001":                                                                                                                0,
		"SELECT COUNT(*) FROM bot_policy WHERE category = 'iot-device'":                                                                                                        0,
		"SELECT COUNT(*) FROM weights WHERE code = 'ua-iot-device'":                                                                                                            0,
		"SELECT COUNT(*) FROM feeds WHERE kind = 'bots' AND (last_success IS NOT NULL OR etag <> '')":                                                                          0,
		"SELECT COUNT(*) FROM ua_canaries WHERE ua LIKE '%MQQBrowser%'":                                                                                                        1,
	} {
		if got := count(q); got != want {
			t.Errorf("%s = %d, want %d", q, got, want)
		}
	}
}

// 010: an install that kept the old unverified_bot_rpm default moves to 0
// (preview cards); one that chose a value keeps it.
func TestPreviewCardsMigration(t *testing.T) {
	for _, tc := range []struct{ old, want string }{{"60", "0"}, {"120", "120"}} {
		ctx := context.Background()
		path := filepath.Join(t.TempDir(), "t.db")
		st, err := Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{
			"DELETE FROM settings WHERE key = 'preview_cards'",
			"UPDATE settings SET value = '" + tc.old + "' WHERE key = 'unverified_bot_rpm'",
			"ALTER TABLE policy_rules DROP COLUMN expr",
			"PRAGMA user_version = 9",
		} {
			if _, err := st.DB.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		st.Close()
		if st, err = Open(ctx, path); err != nil {
			t.Fatal(err)
		}
		s := st.Rules().Settings
		if got := strconv.Itoa(s.UnverifiedBotRPM); got != tc.want || !s.PreviewCards {
			t.Errorf("from %s: unverified_bot_rpm = %s, preview_cards = %v", tc.old, got, s.PreviewCards)
		}
		st.Close()
	}
}
