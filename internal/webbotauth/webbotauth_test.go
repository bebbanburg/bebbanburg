package webbotauth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The Ed25519 key of RFC 9421 B.1.4 and the test vectors of
// draft-meunier-web-bot-auth-architecture-05 A.2, which sign it.
const (
	rfcX     = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"
	rfcD     = "n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU"
	rfcKeyID = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
	rfcDir   = `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"NFcWBst6DXG-N35nHdzMrioWntdzNZghQSkjHNMMSjw","x":"` + rfcX + `","use":"sig"}]}`
)

type vector struct {
	name, agent, input, sig string
}

var vectors = []vector{
	{"A.2.1 no agent", "",
		`sig1=("@authority");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="g0iqFa9e1ffijlyOScDkXpfSmTbYpRNSGPJrQ1It20ahwgzB3jOUcdgLgFxUg7RMtW4V8IILaKKtA+YuSyIgJQ==";tag="web-bot-auth"`,
		`sig1=:FFASViSdcgsyaqqYiCnkHreeZzbNKcTzDvZC5uVlP/dn9IbWj8j0o4wKFTH3rBnUiSUBduwm1Gp5VlIPCp01Ag==:`},
	{"A.2.2 agent dictionary", `agent2="https://signature-agent.test"`,
		`sig2=("@authority" "signature-agent";key="agent2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="XeP72svPKNiGEg3aDE7WJuTpN69H08oMFqC8NLFy1MptpENAT3WZTYwK+MYdsFMlaqHCJGo9ZAhqer1NWY9Epg==";tag="web-bot-auth"`,
		`sig2=:DGiW2ErlQh0hc8wY2FQdbnFd6CEmonyY8nlvECIJFaUSYYNvNvSsGyP99BUGtq51gA4ouXlkUwjnta084bpjCg==:`},
	{"A.2.3 legacy agent string", `"https://signature-agent.test"`,
		`sig2=("@authority" "signature-agent");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==";tag="web-bot-auth"`,
		`sig2=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==:`},
}

func request(v vector) *http.Request {
	r := httptest.NewRequest("POST", "https://example.com/foo?param=Value&Pet=dog", nil)
	r.Header.Set("Signature-Input", v.input)
	r.Header.Set("Signature", v.sig)
	if v.agent != "" {
		r.Header.Set("Signature-Agent", v.agent)
	}
	return r
}

func fixed(t int64) func() time.Time { return func() time.Time { return time.Unix(t, 0) } }

func rfcVerifier() (*Verifier, *[]string) {
	var asked []string
	return &Verifier{Now: fixed(1735689700), Fetch: func(_ context.Context, u string) ([]byte, time.Duration, error) {
		asked = append(asked, u)
		return []byte(rfcDir), time.Hour, nil
	}}, &asked
}

func TestThumbprint(t *testing.T) {
	if got := Thumbprint(rfcX); got != rfcKeyID {
		t.Fatalf("thumbprint %s", got)
	}
}

func TestDraftVectors(t *testing.T) {
	for _, v := range vectors[1:] {
		ver, asked := rfcVerifier()
		res := ver.Verify(context.Background(), request(v))
		if !res.Present || res.Err != "" || res.Agent != "signature-agent.test" {
			t.Errorf("%s: %+v", v.name, res)
		}
		if len(*asked) != 1 || (*asked)[0] != "https://signature-agent.test"+wellKnown {
			t.Errorf("%s: fetched %v", v.name, *asked)
		}
	}
	// A.2.1 is valid but names no directory, so nobody can be named.
	ver, _ := rfcVerifier()
	if res := ver.Verify(context.Background(), request(vectors[0])); res.Err != NoAgent {
		t.Errorf("A.2.1: %+v", res)
	}
}

// The base the vectors sign, built from the same request.
func TestSignatureBase(t *testing.T) {
	v := vectors[1]
	in, _ := parseDictionary(v.input)
	agents, _ := parseDictionary(v.agent)
	base, alt, dir, err := signatureBase(request(v), in[0], agents, v.agent)
	want := `"@authority": example.com
"signature-agent";key="agent2": "https://signature-agent.test"
"@signature-params": ("@authority" "signature-agent";key="agent2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="XeP72svPKNiGEg3aDE7WJuTpN69H08oMFqC8NLFy1MptpENAT3WZTYwK+MYdsFMlaqHCJGo9ZAhqer1NWY9Epg==";tag="web-bot-auth"`
	if err != nil || base != want || dir != "https://signature-agent.test" {
		t.Fatalf("%v %q\n%s", err, dir, base)
	}
	if alt != strings.Replace(want, `: "https://signature-agent.test"`, `: https://signature-agent.test`, 1) {
		t.Fatalf("bare form:\n%s", alt)
	}
}

func TestForgeries(t *testing.T) {
	v := vectors[1]
	cases := map[string]struct {
		edit func(r *http.Request, ver *Verifier)
		want string
	}{
		"other site": {func(r *http.Request, _ *Verifier) { r.Host = "victim.example" }, BadSignature},
		"swapped directory": {func(r *http.Request, _ *Verifier) {
			r.Header.Set("Signature-Agent", `agent2="https://evil.test"`)
		}, BadSignature},
		"flipped byte": {func(r *http.Request, _ *Verifier) {
			r.Header.Set("Signature", strings.Replace(v.sig, "DGiW", "DGiX", 1))
		}, BadSignature},
		"key not in directory": {func(r *http.Request, ver *Verifier) {
			ver.Fetch = func(context.Context, string) ([]byte, time.Duration, error) {
				return []byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}`), time.Hour, nil
			}
		}, UnknownKey},
		"expired":      {func(_ *http.Request, ver *Verifier) { ver.Now = fixed(4889289700) }, Expired},
		"not yet":      {func(_ *http.Request, ver *Verifier) { ver.Now = fixed(1735680000) }, Expired},
		"no signature": {func(r *http.Request, _ *Verifier) { r.Header.Del("Signature") }, Malformed},
		"agent unsigned": {func(r *http.Request, _ *Verifier) {
			r.Header.Set("Signature-Input", vectors[0].input)
			r.Header.Set("Signature", vectors[0].sig)
		}, NoAgent},
		"no @authority": {func(r *http.Request, _ *Verifier) {
			r.Header.Set("Signature-Input", strings.Replace(v.input, `"@authority" `, "", 1))
		}, Malformed},
		"rsa": {func(r *http.Request, _ *Verifier) {
			r.Header.Set("Signature-Input", strings.Replace(v.input, `alg="ed25519"`, `alg="rsa-pss-sha512"`, 1))
		}, Unsupported},
		"data directory": {func(r *http.Request, _ *Verifier) {
			r.Header.Set("Signature-Agent", `agent2="data:application/http-message-signatures-directory+json,{}"`)
		}, Unsupported},
		"directory down": {func(_ *http.Request, ver *Verifier) {
			ver.Fetch = func(context.Context, string) ([]byte, time.Duration, error) { return nil, 0, errors.New("down") }
		}, Directory},
	}
	for name, c := range cases {
		ver, _ := rfcVerifier()
		r := request(v)
		c.edit(r, ver)
		if res := ver.Verify(context.Background(), r); !res.Present || res.Err != c.want || res.Agent != "" {
			t.Errorf("%s: %+v, want %s", name, res, c.want)
		}
	}
}

// A data: directory proves nothing about who signed: refuse it even when the
// signature checks out against the key it carries.
func TestDataDirectoryRefused(t *testing.T) {
	seed, _ := base64.RawURLEncoding.DecodeString(rfcD)
	key := ed25519.NewKeyFromSeed(seed)
	agent := `a="data:application/http-message-signatures-directory+json,` + strings.ReplaceAll(rfcDir, `"`, `\"`) + `"`
	params := `("@authority" "signature-agent";key="a");created=1735689600;keyid="` + rfcKeyID + `";alg="ed25519";expires=1735693200;tag="web-bot-auth"`
	r := httptest.NewRequest("GET", "https://example.com/", nil)
	r.Header.Set("Signature-Agent", agent)
	member, _ := parseDictionary(agent)
	base := `"@authority": example.com` + "\n" + `"signature-agent";key="a": ` + member[0].raw + "\n" + `"@signature-params": ` + params
	r.Header.Set("Signature-Input", "s="+params)
	r.Header.Set("Signature", "s=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(base)))+":")
	ver, asked := rfcVerifier()
	if res := ver.Verify(context.Background(), r); res.Err != Unsupported || len(*asked) != 0 {
		t.Fatalf("%+v %v", res, *asked)
	}
}

func TestUnsignedRequests(t *testing.T) {
	ver, asked := rfcVerifier()
	for name, h := range map[string][2]string{
		"none":           {"", ""},
		"other tag":      {`s=("@authority");created=1;keyid="k";tag="something-else"`, `s=:AA==:`},
		"garbage":        {`(((`, `:::`},
		"bare signature": {`s=?1`, `s=:AA==:`},
	} {
		r := httptest.NewRequest("GET", "https://example.com/", nil)
		if h[0] != "" {
			r.Header.Set("Signature-Input", h[0])
			r.Header.Set("Signature", h[1])
		}
		if res := ver.Verify(context.Background(), r); res.Present {
			t.Errorf("%s: %+v", name, res)
		}
	}
	if len(*asked) != 0 {
		t.Fatal("fetched for an unsigned request")
	}
}

func TestDirectoryCacheAndBudget(t *testing.T) {
	var n atomic.Int32
	now := int64(1735689700)
	ver := &Verifier{Now: func() time.Time { return time.Unix(now, 0) }, Fetch: func(context.Context, string) ([]byte, time.Duration, error) {
		n.Add(1)
		return []byte(rfcDir), time.Hour, nil
	}}
	for range 5 {
		if res := ver.Verify(context.Background(), request(vectors[1])); res.Err != "" {
			t.Fatal(res)
		}
	}
	if n.Load() != 1 {
		t.Fatalf("%d fetches for one directory", n.Load())
	}
	now += 2 * 3600
	ver.Verify(context.Background(), request(vectors[1]))
	if n.Load() != 2 {
		t.Fatal("directory not refreshed after max-age")
	}

	// Each new directory costs a fetch; past the budget, they wait.
	busy := 0
	for i := range fetchesPerMin + 5 {
		r := request(vectors[1])
		r.Header.Set("Signature-Agent", `agent2="https://d`+string(rune('a'+i%26))+string(rune('a'+i/26))+`.test"`)
		if ver.Verify(context.Background(), r).Err == Busy {
			busy++
		}
	}
	if busy == 0 || n.Load() > fetchesPerMin+1 {
		t.Fatalf("budget not enforced: %d busy, %d fetches", busy, n.Load())
	}
}

func TestPublicOnly(t *testing.T) {
	for addr, ok := range map[string]bool{
		"93.184.215.14:443": true, "[2606:4700::1111]:443": true,
		"127.0.0.1:443": false, "10.1.2.3:443": false, "192.168.1.1:443": false, "169.254.169.254:80": false,
		"100.64.0.1:443": false, "[::1]:443": false, "[fd00::1]:443": false, "0.0.0.0:443": false, "[::ffff:127.0.0.1]:443": false,
		"[64:ff9b::a00:1]:443": false, "[64:ff9b:1::a00:1]:443": false, "[2002:a00:1::1]:443": false, "[2001:0:4136:e378:8000:63bf:3fff:fdd2]:443": false,
	} {
		if err := publicOnly("tcp", addr, nil); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
	// The real client refuses a loopback directory.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(rfcDir)) }))
	defer srv.Close()
	if _, _, err := publicFetch(context.Background(), srv.URL+wellKnown); err == nil || !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("loopback directory fetched: %v", err)
	}
}

func TestMaxAge(t *testing.T) {
	for cc, want := range map[string]time.Duration{"max-age=86400": 24 * time.Hour, "public, max-age=60": time.Minute, "": time.Hour, "no-store": time.Hour} {
		if got := maxAge(cc); got != want {
			t.Errorf("%q: %v", cc, got)
		}
	}
}

// An agent whose clock runs behind ours is not expired a moment early.
func TestExpirySkew(t *testing.T) {
	for at, want := range map[int64]string{4889289630: "", 4889289700: Expired} {
		ver, _ := rfcVerifier()
		ver.Now = fixed(at)
		if res := ver.Verify(context.Background(), request(vectors[1])); res.Err != want {
			t.Errorf("at %d: %+v, want %q", at, res, want)
		}
	}
}
