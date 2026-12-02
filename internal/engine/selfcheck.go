package engine

import (
	"errors"
	"fmt"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/challenge"
	"github.com/bebbanburg/ua"
)

// SelfCheck sends a recorded clean Chrome through today's script names, a
// fresh token, the proof of work and every verifier check, and says why it
// would not pass. A failure here means real visitors are failing too: a
// broken rotation, PoW settings without a solution, or a check promoted out
// of shadow that fires on real browsers.
func (e *Engine) SelfCheck() error {
	rules := e.Store.Rules()
	sc := e.scripts()
	if js, err := sc.Script(); err != nil || js == "" {
		return fmt.Errorf("today's script does not build: %v", err)
	}
	const bind = "self-check"
	tok, _ := e.Iss.Issue(bind, "/")
	plain, uaRaw, err := e.Iss.CleanSubmission(tok)
	if err != nil {
		return err
	}
	body, err := sc.Encode(plain)
	if err != nil {
		return fmt.Errorf("writing a submission for today's script: %w", err)
	}
	got, ok := sc.Decode(body)
	if !ok {
		return errors.New("today's script does not accept its own submission")
	}
	sub, err := challenge.ParseSubmission(got)
	if err != nil {
		return err
	}
	if len(sub.Missing) > 0 {
		return fmt.Errorf("signals lost between script and verifier: %v", sub.Missing)
	}
	// Verify no sooner than the recording says the page took, nor than a
	// person may: the check is not about speed.
	wait := float64(e.Iss.Config().MinSolveMillis)
	if tm := sub.Signals.Timing; len(tm) == 4 {
		wait = max(wait, tm[3])
	}
	time.Sleep(time.Duration(wait+50) * time.Millisecond)
	u := ua.Parse(uaRaw)
	view := challenge.UAView{Family: string(u.Family), EngineMajor: u.EngineMajor, Mobile: u.Mobile, OS: u.OS}
	res := e.Iss.Verify(sub, bind, uaRaw, view, rules.Judge)
	switch {
	case res.Fatal != "":
		return fmt.Errorf("verify refused a clean Chrome: %s", res.Fatal)
	case !res.OK:
		return fmt.Errorf("a clean Chrome scores %d, failing at %d: %v", res.Score, e.Iss.Config().SignalFailAt, res.Reasons)
	}
	return nil
}

func (a *alerter) selfCheck(e *Engine, now time.Time) {
	day := now.Unix() / 86400
	if a.checked && day == a.checkDay {
		return
	}
	a.checked, a.checkDay = true, day
	err := e.SelfCheck()
	if err == nil {
		e.Log.Info("self check passed")
		return
	}
	e.Log.Error("self check failed", "err", err)
	if s := e.Store.Rules().Settings; s.AlertWebhook != "" {
		a.send(s.AlertWebhook, "selfcheck", now, fmt.Sprintf("bebbanburg on %s: the self check failed, so real visitors may be failing the browser check: %v", s.SiteName, err))
	}
}
