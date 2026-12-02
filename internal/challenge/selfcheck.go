package challenge

import (
	_ "embed"
	"encoding/json"
	"errors"
)

// A real Chrome's signals, recorded by the engine's browser test with
// BEBBANBURG_RECORD_CLEAN set (time zone and webdriver flag cleaned).
//
//go:embed selfcheck.json
var cleanSignals []byte

// CleanSubmission answers tok as that recorded Chrome would: the proof of
// work, the probe program and the CSS block for this token, with plain key
// names. The self check sends it through everything a visitor's goes through.
func (is *Issuer) CleanSubmission(tok string) (plain []byte, ua string, err error) {
	var rec struct {
		S map[string]any `json:"s"`
	}
	if err := json.Unmarshal(cleanSignals, &rec); err != nil {
		return nil, "", err
	}
	nonce, ok := is.tokenNonce(tok)
	if !ok {
		return nil, "", errors.New("self check: the issuer cannot read its own token")
	}
	c, k, ok := Solve(tok)
	if !ok {
		return nil, "", errors.New("self check: the token's proof of work has no solution")
	}
	_, rec.S["css"] = is.cssProbe(nonce)
	b, _ := json.Marshal(rec.S)
	var sig Signals
	if err := json.Unmarshal(b, &sig); err != nil {
		return nil, "", err
	}
	plain, err = json.Marshal(map[string]any{"t": tok, "c": c, "k": k, "p": is.ProbeAnswer(tok, sig), "s": rec.S})
	return plain, sig.UA, err
}
