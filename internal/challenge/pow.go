package challenge

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/bits"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// PBKDF2 proof of work, after ALTCHA v2's deterministic mode. The server
// derives the key for a secret counter and sends its first half; the browser
// derives keys for counters 0, 1, 2... through WebCrypto (native, so no JIT
// or VM penalty) until one starts with that half, and returns the whole key.
// Go checks the key with one HMAC and never derives at verify time.
//
// Issuing costs one derivation, so a goroutine keeps a pool and inline
// derivations are capped; past that a token carries only the hashcash puzzle,
// and a flood cannot turn the challenge into server CPU.

type puzzle struct {
	nonce []byte // 16 bytes, the token nonce and the PBKDF2 salt
	cost  int    // iterations per counter
	n     int    // the configured range, to tell stale pool entries apart
	max   uint32 // the counter is somewhere in [0, max]
	key   []byte
}

func derive(salt []byte, counter uint32, cost int) []byte {
	var pw [4]byte
	binary.BigEndian.PutUint32(pw[:], counter)
	k, _ := pbkdf2.Key(sha256.New, string(pw[:]), salt, cost, 32)
	return k
}

func randN(n int) int {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return int(binary.LittleEndian.Uint64(b[:]) % uint64(n))
}

// The counter lies in [lo, lo+n] with lo in [0, n/4], so no counter is a
// guaranteed early hit; the browser only learns the outer bound.
func newPuzzle(cost, n int) puzzle {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	lo := randN(n/4 + 1)
	c := uint32(lo + randN(n+1))
	return puzzle{nonce: nonce, cost: cost, n: n, max: uint32(n + n/4), key: derive(nonce, c, cost)}
}

const poolSize = 256

// The hashcash a PBKDF2 token also offers is this many bits harder than the
// configured difficulty: about the same native work as the PBKDF2 puzzle.
const fallbackExtraBits = 4

// Past this the hashcash takes a JavaScript page minutes.
const maxHashcashBits = 24

func (is *Issuer) fill() {
	for {
		cfg := is.Config()
		if cfg.PowCost <= 0 || cfg.PowRange <= 0 || !cfg.PowPool {
			time.Sleep(time.Second)
			continue
		}
		is.pool <- newPuzzle(cfg.PowCost, cfg.PowRange)
	}
}

// puzzleFor returns a PBKDF2 puzzle at the base range times 2^extra, or false
// when the PoW is off or every derivation slot is busy.
func (is *Issuer) puzzleFor(cfg Config, extra int) (puzzle, bool) {
	if cfg.PowCost <= 0 || cfg.PowRange <= 0 {
		return puzzle{}, false
	}
	n := cfg.PowRange << extra
	if cfg.PowPool && extra == 0 {
		is.poolOnce.Do(func() {
			is.pool = make(chan puzzle, poolSize)
			go is.fill()
		})
		for {
			select {
			case p := <-is.pool:
				if p.cost == cfg.PowCost && p.n == n {
					return p, true
				}
				continue // settings changed since it was made
			default:
			}
			break
		}
	}
	select {
	case is.slots <- struct{}{}:
		defer func() { <-is.slots }()
		return newPuzzle(cfg.PowCost, n), true
	default:
		return puzzle{}, false
	}
}

func derivationSlots() int { return max(1, runtime.GOMAXPROCS(0)/2) }

// powCheck says whether the submission solves the token's puzzle, and whether
// it took the hashcash fallback although the token offered PBKDF2.
func (is *Issuer) powCheck(t token, sub Submission) (ok, fallback bool) {
	if t.Pfx == "" {
		return powOK(t.Nonce, sub.Counter, t.Diff), false
	}
	if sub.Key == "" {
		return powOK(t.Nonce, sub.Counter, t.Diff), true
	}
	if c, err := strconv.ParseUint(sub.Counter, 10, 32); err != nil || c > uint64(t.Max) {
		return false, false
	}
	k, err := base64.RawURLEncoding.DecodeString(sub.Key)
	if err != nil || len(k) != 32 {
		return false, false
	}
	pfx, err := base64.RawURLEncoding.DecodeString(t.Pfx)
	if err != nil || len(pfx) != 16 {
		return false, false
	}
	return subtle.ConstantTimeCompare(k[:16], pfx) == 1 &&
		hmac.Equal([]byte(is.mac("pow", string(k))), []byte(t.Check)), false
}

// A browser derives at most eight PBKDF2 keys at once at ~20M iterations/s a
// core, and its JavaScript SHA-256 runs well under 50M hashes/s. The bounds
// are about three times that: faster means the work ran elsewhere (a GPU, a
// native solver's cores) or the reported solve time was made up.
const (
	maxPBKDF2Rate   = 5e8 // iterations per second
	maxHashcashRate = 5e7 // hashes per second
)

// powTooFast checks the work the counter proves against the time it had: the
// server's clock since issue, and the page's own solve time where its clock
// is fine enough to trust.
func powTooFast(t token, sub Submission, fallback bool, elapsedMs int64) bool {
	c, err := strconv.ParseUint(sub.Counter, 10, 32)
	if err != nil {
		return false
	}
	work, rate := float64(c), maxHashcashRate
	if t.Pfx != "" && !fallback {
		// The batch of eight that found the key ran at once.
		work, rate = float64(max(c, 8)-8)*float64(t.Cost), maxPBKDF2Rate
	}
	if work <= 0 {
		return false
	}
	ms := float64(elapsedMs)
	if s := sub.Signals; len(s.Timing) == 4 && s.TimerStep > 0 && s.TimerStep < .5 {
		ms = min(ms, s.Timing[1])
	}
	return ms <= 0 || work/ms*1000 > rate
}

func powOK(nonce, counter string, diff int) bool {
	if counter == "" || len(counter) > 20 {
		return false
	}
	if _, err := strconv.ParseUint(counter, 10, 64); err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(nonce + ":" + counter))
	return LeadingZeroBits(sum[:]) >= diff
}

func LeadingZeroBits(b []byte) int {
	n := 0
	for _, x := range b {
		if x == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(x)
	}
	return n
}

// Solve does what the page does: the PBKDF2 puzzle when the token has one,
// else the hashcash. For tests and the self check; it reads only the token.
func Solve(tok string) (counter, key string, ok bool) {
	i := strings.LastIndexByte(tok, '.')
	if i < 0 {
		return "", "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(tok[:i])
	if err != nil {
		return "", "", false
	}
	var t token
	if json.Unmarshal(raw, &t) != nil {
		return "", "", false
	}
	if t.Pfx != "" {
		salt, err1 := base64.RawURLEncoding.DecodeString(t.Nonce)
		pfx, err2 := base64.RawURLEncoding.DecodeString(t.Pfx)
		if err1 != nil || err2 != nil {
			return "", "", false
		}
		for c := uint32(0); c <= t.Max; c++ {
			if k := derive(salt, c, t.Cost); subtle.ConstantTimeCompare(k[:16], pfx) == 1 {
				return strconv.FormatUint(uint64(c), 10), base64.RawURLEncoding.EncodeToString(k), true
			}
		}
		return "", "", false
	}
	return SolveHashcash(t.Nonce, t.Diff), "", true
}

func SolveHashcash(nonce string, diff int) string {
	for c := 0; ; c++ {
		s := strconv.Itoa(c)
		if sum := sha256.Sum256([]byte(nonce + ":" + s)); LeadingZeroBits(sum[:]) >= diff {
			return s
		}
	}
}
