package challenge

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const CookieName = "__ab_clr"

func (is *Issuer) Clearance(fpBind, osClass string, ip netip.Addr) (string, time.Duration) {
	return is.ClearanceFor(fpBind, osClass, ip, 0)
}

// A ttl of 0 or above the configured lifetime means the configured lifetime.
// osClass is the TCP stack's OS family ("" when the SYN was not seen).
func (is *Issuer) ClearanceFor(fpBind, osClass string, ip netip.Addr, ttl time.Duration) (string, time.Duration) {
	if full := is.Config().ClearanceTTL; ttl <= 0 || ttl > full {
		ttl = full
	}
	now := time.Now()
	var p4, p6 string
	if fam, h := is.prefixHash(ip); fam == 4 {
		p4 = h
	} else if fam == 6 {
		p6 = h
	}
	nb := make([]byte, 8)
	_, _ = rand.Read(nb)
	if !is.Config().BindOS {
		osClass = ""
	}
	return is.clearance(hex.EncodeToString(nb), now.Unix(), now.Add(ttl).Unix(), fpBind, p4, p6, osClass), ttl
}

// Happy Eyeballs switches address family early. After this window an empty slot
// fails, so one solve can't be spread over a proxy pool.
const SlotFillWindow = 10 * time.Minute

func (is *Issuer) clearance(id string, iat, exp int64, fp, p4, p6, os string) string {
	return is.sign("clr", fmt.Sprintf("v3~%s~%d~%d~%s~%s~%s~%s", id, iat, exp, fp, p4, p6, os))
}

func (is *Issuer) FPBinding(ja4, h2, ua string) string {
	sum := sha256.Sum256([]byte("fp\x00" + ja4 + "\x00" + h2 + "\x00" + ua))
	return hex.EncodeToString(sum[:16])
}

func (is *Issuer) prefixHash(ip netip.Addr) (int, string) {
	cfg := is.Config()
	ip = ip.Unmap()
	fam, bits := 4, cfg.BindV4Bits
	if ip.Is6() {
		fam, bits = 6, cfg.BindV6Bits
	}
	if bits <= 0 || !ip.IsValid() {
		return 0, ""
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return 0, ""
	}
	sum := sha256.Sum256([]byte("ip\x00" + p.String()))
	return fam, hex.EncodeToString(sum[:12])
}

// A dual-stack client that switches address family fills the cookie's empty
// slot once, returned as refresh, instead of being challenged again.
//
// A cookie earned on one TCP stack fails on another (a solve in a real
// browser handed to a script farm), but only when both stacks are known: a
// missed SYN never costs a person a challenge.
func (is *Issuer) CheckClearance(v, fpBind, osClass string, ip netip.Addr) (ok bool, refresh, id string) {
	payload, ok := is.open("clr", v)
	if !ok {
		return false, "", ""
	}
	parts := strings.Split(payload, "~")
	switch {
	case len(parts) == 7 && parts[0] == "v2":
		parts = append(parts, "")
	case len(parts) != 8 || parts[0] != "v3":
		return false, "", ""
	}
	if os := parts[7]; os != "" && osClass != "" && os != osClass && is.Config().BindOS {
		return false, "", ""
	}
	id = parts[1]
	iat, err1 := strconv.ParseInt(parts[2], 10, 64)
	exp, err2 := strconv.ParseInt(parts[3], 10, 64)
	now := time.Now().Unix()
	if err1 != nil || err2 != nil || now > exp {
		return false, "", ""
	}
	if subtle.ConstantTimeCompare([]byte(parts[4]), []byte(fpBind)) != 1 {
		return false, "", ""
	}
	p4, p6 := parts[5], parts[6]
	fam, h := is.prefixHash(ip)
	slot := &p4
	if fam == 6 {
		slot = &p6
	}
	switch {
	case fam == 0:
		return true, "", id
	case *slot == "":
		if now-iat > int64(SlotFillWindow/time.Second) {
			return false, "", ""
		}
		*slot = h
		return true, is.clearance(id, iat, exp, parts[4], p4, p6, parts[7]), id
	default:
		return subtle.ConstantTimeCompare([]byte(*slot), []byte(h)) == 1, "", id
	}
}
