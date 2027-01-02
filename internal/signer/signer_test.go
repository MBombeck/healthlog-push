package signer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/MBombeck/healthlog-push/internal/wire"
)

func testKey(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestParseKeyFromP8(t *testing.T) {
	k := testKey(t)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	p8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	got, err := ParseKey(p8)
	if err != nil || !got.Equal(k) {
		t.Fatal(err)
	}
	if _, err := ParseKey([]byte("not a key")); err == nil {
		t.Fatal("garbage accepted")
	}
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ = x509.MarshalPKCS8PrivateKey(k384)
	if _, err := ParseKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil {
		t.Fatal("P-384 accepted")
	}
}

func TestJWTShape(t *testing.T) {
	k := testKey(t)
	now := time.Unix(1795000000, 0)
	j, err := MakeJWT(k, "ABC123DEFG", "TEAM123456", now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(j, ".")
	h, _ := wire.DecodeB64(parts[0], 0)
	c, _ := wire.DecodeB64(parts[1], 0)
	var hm, cm map[string]any
	_ = json.Unmarshal(h, &hm)
	_ = json.Unmarshal(c, &cm)
	if hm["alg"] != "ES256" || hm["kid"] != "ABC123DEFG" || cm["iss"] != "TEAM123456" || cm["iat"] != float64(now.Unix()) || len(cm) != 2 {
		t.Fatalf("jwt: %v %v", hm, cm)
	}
	if !verifyJWT(&k.PublicKey, j) || verifyJWT(&testKey(t).PublicKey, j) {
		t.Fatal("verification")
	}
}

// TestRenewalTiming: a token every 30 minutes. How often Apple sees a new one is not decided here.
func TestRenewalTiming(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	s := &Signer{Key: testKey(t), KeyID: "K", TeamID: "T", Dir: dir, Now: func() time.Time { return now }}
	step := func() bool {
		w, err := s.Step()
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	if !step() {
		t.Fatal("no first token")
	}
	now = now.Add(29 * time.Minute)
	if step() {
		t.Fatal("renewed after 29 minutes")
	}
	now = now.Add(time.Minute)
	if !step() {
		t.Fatal("no renewal after 30 minutes")
	}
	if !Fresh(dir, time.Hour, now) || Fresh(dir, time.Hour, now.Add(2*time.Hour)) {
		t.Fatal("freshness check")
	}
	// A restarted signer reads the existing token and does not renew early.
	s2 := &Signer{Key: s.Key, KeyID: "K", TeamID: "T", Dir: dir, Now: func() time.Time { return now.Add(time.Minute) }}
	if w, _ := s2.Step(); w {
		t.Fatal("restart renewed a fresh token")
	}
	fi, _ := os.Stat(filepath.Join(dir, TokenFile))
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("token mode %v", fi.Mode().Perm())
	}
}

// TestTokenFromTheFutureIsReplaced: a token written while the clock was ahead is refused by Apple and never
// gets due by its age. Once the clock is right, the running signer and one that starts then both write a new
// one at the next step.
func TestTokenFromTheFutureIsReplaced(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for _, restart := range []bool{false, true} {
		clk := now.Add(98 * 24 * time.Hour)
		s := &Signer{Key: testKey(t), KeyID: "K", TeamID: "T", Dir: t.TempDir(), Now: func() time.Time { return clk }}
		if w, err := s.Step(); !w || err != nil {
			t.Fatal("no first token", err)
		}
		clk = now
		if restart {
			s = &Signer{Key: s.Key, KeyID: "K", TeamID: "T", Dir: s.Dir, Now: s.Now}
		}
		if w, err := s.Step(); !w || err != nil {
			t.Fatalf("restart %v: a token 98 days ahead was kept (%v)", restart, err)
		}
		clk = now.Add(PollInterval)
		if w, _ := s.Step(); w {
			t.Fatalf("restart %v: renewed again right after", restart)
		}
	}
}

// verifyJWT checks an ES256 token against a public key.
func verifyJWT(pub *ecdsa.PublicKey, jwt string) bool {
	i := strings.LastIndexByte(jwt, '.')
	if i < 0 {
		return false
	}
	sig, err := wire.DecodeB64(jwt[i+1:], 64)
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(jwt[:i]))
	return ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// wallStep returns the reading of a clock that was set by d at t: the wall clock moves, the monotonic one,
// which a time.Time from time.Now carries along, does not. The time package offers no way to build one.
func wallStep(t *testing.T, at time.Time, d time.Duration) time.Time {
	u := at.Add(d)
	(*struct {
		wall uint64
		ext  int64
		loc  *time.Location
	})(unsafe.Pointer(&u)).ext -= int64(d)
	if u.Sub(at) != 0 || u.Round(0).Sub(at.Round(0)) != d {
		t.Fatalf("time.Time is laid out differently: %v, %v", u.Sub(at), u.Round(0).Sub(at.Round(0)))
	}
	return u
}

// TestTokenAgeFollowsTheWallClock: when a clock that was behind is set right, or a suspended host wakes up, the
// token has aged although the process saw no time pass. Relay and Apple go by its date, so the signer has to
// as well: it renews at the next step and not up to 30 minutes later.
func TestTokenAgeFollowsTheWallClock(t *testing.T) {
	for _, d := range []time.Duration{2 * time.Hour, -2 * time.Hour} {
		clk := time.Now()
		s := &Signer{Key: testKey(t), KeyID: "K", TeamID: "T", Dir: t.TempDir(), Now: func() time.Time { return clk }}
		if w, err := s.Step(); !w || err != nil {
			t.Fatal("no first token", err)
		}
		clk = wallStep(t, clk, d)
		if w, err := s.Step(); !w || err != nil {
			t.Fatalf("clock set by %v: the token was kept (%v)", d, err)
		}
		if w, _ := s.Step(); w {
			t.Fatalf("clock set by %v: renewed twice", d)
		}
	}
}

// TestTokenOfAnotherKeyIsReplaced: after a key change the token of the old key may still lie in the volume. A
// signer that starts with the new key replaces it at once instead of keeping it until it is due.
func TestTokenOfAnotherKeyIsReplaced(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	old := &Signer{Key: testKey(t), KeyID: "OLD", TeamID: "T", Dir: t.TempDir(), Now: clock}
	if w, err := old.Step(); !w || err != nil {
		t.Fatal("no first token", err)
	}
	now = now.Add(time.Minute)
	s := &Signer{Key: testKey(t), KeyID: "NEW", TeamID: "T", Dir: old.Dir, Now: clock}
	if w, err := s.Step(); !w || err != nil {
		t.Fatalf("the token of the old key was kept (%v)", err)
	}
	if w, _ := s.Step(); w {
		t.Fatal("renewed twice")
	}
}
