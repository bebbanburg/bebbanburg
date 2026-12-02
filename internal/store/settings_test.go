package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// PoW settings whose top escalation no browser could finish are refused,
// whichever setting moves last.
func TestPowSettingsSolvable(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, c := range []struct {
		key, value string
		ok         bool
	}{
		{"pow_range", "500", true},
		{"pow_range", "100000", false},
		{"pow_range", "160", true},
		{"pow_cost", "100000", false},
		{"challenge_extra_bits_max", "0", true},
		{"pow_cost", "100000", true},
		{"challenge_extra_bits_max", "4", false},
	} {
		err := st.SetSetting(ctx, c.key, c.value)
		if (err == nil) != c.ok || (err != nil && !strings.Contains(err.Error(), "too large")) {
			t.Fatalf("%s=%s: %v", c.key, c.value, err)
		}
	}
}
