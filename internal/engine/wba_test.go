package engine

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/store"
	"github.com/bebbanburg/fingerprint/listener"
)

// draft-meunier-web-bot-auth-architecture-05 A.2.2, signed with RFC 9421's
// Ed25519 test key.
const (
	wbaAgent = `agent2="https://signature-agent.test"`
	wbaInput = `sig2=("@authority" "signature-agent";key="agent2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="XeP72svPKNiGEg3aDE7WJuTpN69H08oMFqC8NLFy1MptpENAT3WZTYwK+MYdsFMlaqHCJGo9ZAhqer1NWY9Epg==";tag="web-bot-auth"`
	wbaSig   = `sig2=:DGiW2ErlQh0hc8wY2FQdbnFd6CEmonyY8nlvECIJFaUSYYNvNvSsGyP99BUGtq51gA4ouXlkUwjnta084bpjCg==:`
	wbaDir   = `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"}]}`
)

func TestSignedAgent(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rules := st.Rules()
	if !rules.Settings.WebBotAuth || !rules.Shadow["wba-invalid"] {
		t.Fatal("web_bot_auth must default on, wba-invalid in shadow")
	}
	run := func(host, sig string, dirErr error, on bool) []string {
		e := &Engine{}
		e.wba.Fetch = func(context.Context, string) ([]byte, time.Duration, error) { return []byte(wbaDir), time.Hour, dirErr }
		r := httptest.NewRequest("GET", "https://"+host+"/foo", nil)
		r.Header.Set("Signature-Agent", wbaAgent)
		r.Header.Set("Signature-Input", wbaInput)
		r.Header.Set("Signature", sig)
		s := rules.Settings
		s.WebBotAuth = on
		v := &evaluation{e: e, r: r, rules: rules, s: s, f: &facts{}}
		v.signedAgent(ctx)
		if v.d.Score != 0 {
			t.Fatalf("flag only, scored %d", v.d.Score)
		}
		return v.d.Reasons
	}
	forged := strings.Replace(wbaSig, "DGiW", "DGiX", 1)
	for name, c := range map[string]struct {
		got  []string
		want []string
	}{
		"verified":     {run("example.com", wbaSig, nil, true), []string{"wba:signature-agent.test"}},
		"forged":       {run("example.com", forged, nil, true), []string{"shadow:wba-invalid", "wba-fail:bad-signature"}},
		"other site":   {run("victim.example", wbaSig, nil, true), []string{"shadow:wba-invalid", "wba-fail:bad-signature"}},
		"no directory": {run("example.com", wbaSig, errors.New("down"), true), []string{"wba-unchecked:directory"}},
		"setting off":  {run("example.com", forged, nil, false), nil},
	} {
		if !slices.Equal(c.got, c.want) {
			t.Errorf("%s: %v, want %v", name, c.got, c.want)
		}
	}
}

// TLS ends in the fingerprint listener, so the request itself never says
// https; a signature over @scheme must still verify.
func TestSignedAgentScheme(t *testing.T) {
	seed, _ := base64.RawURLEncoding.DecodeString("n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU") // RFC 9421 B.1.4
	params := `("@scheme" "@authority" "signature-agent";key="agent2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;tag="web-bot-auth"`
	base := `"@scheme": https` + "\n" + `"@authority": example.com` + "\n" + `"signature-agent";key="agent2": "https://signature-agent.test"` + "\n" + `"@signature-params": ` + params
	sig := "sig2=:" + base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte(base))) + ":"
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rules := st.Rules()
	run := func(f *facts) []string {
		e := &Engine{}
		e.wba.Fetch = func(context.Context, string) ([]byte, time.Duration, error) { return []byte(wbaDir), time.Hour, nil }
		r := httptest.NewRequest("GET", "http://example.com/foo", nil)
		r.Header.Set("Signature-Agent", wbaAgent)
		r.Header.Set("Signature-Input", "sig2="+params)
		r.Header.Set("Signature", sig)
		v := &evaluation{e: e, r: r, rules: rules, s: rules.Settings, f: f}
		v.signedAgent(context.Background())
		return v.d.Reasons
	}
	if got := run(&facts{tls: &listener.TLSInfo{}}); !slices.Equal(got, []string{"wba:signature-agent.test"}) {
		t.Fatalf("over TLS: %v", got)
	}
	if got := run(&facts{}); !slices.Contains(got, "wba-fail:bad-signature") {
		t.Fatalf("plain http must not verify an https signature: %v", got)
	}
}
