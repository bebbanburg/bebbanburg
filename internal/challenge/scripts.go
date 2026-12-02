package challenge

import (
	"crypto/hmac"
	"crypto/sha256"
	"strconv"
	"sync"
	"time"

	script "github.com/bebbanburg/challenge"
)

// Scripts serves the challenge script renamed for this install and day, and
// reads submissions from today's or yesterday's copy. A nil key keeps the plain
// names.
type Scripts struct {
	key []byte
	now func() time.Time

	mu        sync.Mutex
	day       int64
	cur, prev *script.Build
}

func NewScripts(key []byte) *Scripts { return &Scripts{key: key, now: time.Now} }

func (s *Scripts) builds() (cur, prev *script.Build, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	day := s.now().Unix() / 86400
	if s.cur != nil && (s.key == nil || day == s.day) {
		return s.cur, s.prev, nil
	}
	if s.key == nil {
		if s.cur, err = script.New(nil); err != nil {
			return nil, nil, err
		}
		return s.cur, nil, nil
	}
	if s.cur != nil && s.day == day-1 {
		prev = s.cur
	} else if prev, err = script.New(s.seed(day - 1)); err != nil {
		return nil, nil, err
	}
	if cur, err = script.New(s.seed(day)); err != nil {
		return nil, nil, err
	}
	s.day, s.cur, s.prev = day, cur, prev
	return cur, prev, nil
}

func (s *Scripts) seed(day int64) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte("challenge-script:" + strconv.FormatInt(day, 10)))
	return m.Sum(nil)
}

func (s *Scripts) Script() (string, error) {
	cur, _, err := s.builds()
	if err != nil {
		return "", err
	}
	return cur.JS, nil
}

// Encode writes a plain submission the way today's script would send it.
func (s *Scripts) Encode(plain []byte) ([]byte, error) {
	cur, _, err := s.builds()
	if err != nil {
		return nil, err
	}
	return cur.Encode(plain)
}

// Decode returns the submission with plain key names; ok is false when no live
// copy of the script sent it.
func (s *Scripts) Decode(body []byte) (plain []byte, ok bool) {
	cur, prev, err := s.builds()
	if err != nil {
		return nil, false
	}
	for _, b := range []*script.Build{cur, prev} {
		if b != nil && b.Accepts(body) {
			out, err := b.Decode(body)
			return out, err == nil
		}
	}
	return nil, false
}
