package challenge

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"time"
)

type nojsToken struct {
	Bind   string `json:"b"`
	Return string `json:"r"`
	Issued int64  `json:"i"` // unix ms
	Nonce  string `json:"n"`
}

// IssueNoJS signs a pass for a visitor without JavaScript: the server's only
// test is that the same connection identity waited out the meta refresh.
func (is *Issuer) IssueNoJS(bind, ret string) string {
	n := make([]byte, 12)
	_, _ = rand.Read(n)
	b, _ := json.Marshal(nojsToken{Bind: bind, Return: safeReturn(ret), Issued: time.Now().UnixMilli(), Nonce: base64.RawURLEncoding.EncodeToString(n)})
	return is.sign("nojs", base64.RawURLEncoding.EncodeToString(b))
}

// CheckNoJS accepts a pass once, from the binding it was issued to, no
// sooner than wait and no later than the token TTL.
func (is *Issuer) CheckNoJS(tok, bind string, wait time.Duration) (ret, why string) {
	payload, ok := is.open("nojs", tok)
	if !ok {
		return "", "nojs-bad-token"
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	var t nojsToken
	if err != nil || json.Unmarshal(raw, &t) != nil {
		return "", "nojs-bad-token"
	}
	age := time.Since(time.UnixMilli(t.Issued))
	switch {
	case t.Bind != bind:
		return "", "binding-mismatch"
	case age < wait:
		return "", "nojs-too-fast"
	case age > is.Config().TokenTTL:
		return "", "expired"
	}
	if is.markUsed("nojs:"+t.Nonce, time.UnixMilli(t.Issued).Add(is.Config().TokenTTL)) != usedNow {
		return "", "replayed"
	}
	return safeReturn(t.Return), ""
}
