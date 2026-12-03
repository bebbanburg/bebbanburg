package engine

import (
	"math"
	"time"

	"github.com/bebbanburg/bebbanburg/internal/store"
)

// issuePow decides the extra proof-of-work bits for a challenge page about
// to be served, and counts the page. The score sets a floor; recent failed
// checks, pages the client left unsolved, and a site-wide surge of pages add
// to it. Each bit doubles the work, under one cap (half on phones).
func (e *Engine) issuePow(s store.Settings, f *facts, score int, now time.Time) (int, []string) {
	key := clientKey(f.ip)
	extra := 0
	var why []string
	if s.ChallengeBitsPer > 0 {
		extra += score / s.ChallengeBitsPer
	}
	if s.ChallengeFailBits > 0 {
		if n := int(math.Round(e.fails.Get(key, s.ChallengeAdaptHalfLife, now))); n > 0 {
			extra += n * s.ChallengeFailBits
			why = append(why, "pow-failures")
		}
	}
	unsolved := e.issues.Add(key, 1, s.ChallengeAdaptHalfLife, now) - 1
	if s.ChallengeReissuePerBit > 0 {
		if n := int(math.Round(unsolved)) / s.ChallengeReissuePerBit; n > 0 {
			extra += n
			why = append(why, "pow-unsolved")
		}
	}
	if per := s.ChallengeSurgePerMin; per > 0 {
		switch rate := e.surge.Add("pages", time.Minute, now); {
		case rate > float64(4*per):
			extra += 2
			why = append(why, "pow-surge")
		case rate > float64(per):
			extra++
			why = append(why, "pow-surge")
		}
	}
	limit := s.ChallengeExtraBitsMax
	if f.ua.Mobile {
		limit /= 2
	}
	return min(extra, limit), why
}

func (e *Engine) powFailed(key string, s store.Settings) {
	e.fails.Add(key, 1, s.ChallengeAdaptHalfLife, time.Now())
}

func (e *Engine) powPassed(key string) {
	e.fails.Reset(key)
	e.issues.Reset(key)
}
