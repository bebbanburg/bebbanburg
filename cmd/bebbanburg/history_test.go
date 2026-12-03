package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigCmd(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bebbanburg.json")
	cfg, _ := json.Marshal(map[string]any{"upstream": "http://127.0.0.1:1", "data_dir": filepath.Join(dir, "data"),
		"tls": map[string]any{"self_signed": true}})
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := configCmd(cfgPath, &out, args)
		return out.String(), err
	}
	if out, err := run("versions"); err != nil || !strings.Contains(out, "initial") {
		t.Fatalf("versions: %v %q", err, out)
	}

	c, _ := loadConfig(cfgPath)
	st, err := openStore(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(context.Background(), "mode", "enforce"); err != nil {
		t.Fatal(err)
	}
	st.Close()

	out, err := run("diff", "2")
	if err != nil || !strings.Contains(out, `"key": "mode"`) || !strings.Contains(out, `"enforce"`) {
		t.Fatalf("diff: %v %q", err, out)
	}
	if out, err := run("restore", "1"); err != nil || !strings.Contains(out, "restored #1 as #3") {
		t.Fatalf("restore: %v %q", err, out)
	}
	if out, _ := run("versions", "-n", "1"); !strings.Contains(out, "restore of #1: settings ~mode") {
		t.Fatalf("restore not recorded: %q", out)
	}
	for _, bad := range [][]string{{}, {"restore"}, {"restore", "x"}, {"rollback", "1"}} {
		if _, err := run(bad...); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := run("restore", "99"); err == nil || !strings.Contains(err.Error(), "no such configuration version") {
		t.Errorf("unknown version: %v", err)
	}
}
