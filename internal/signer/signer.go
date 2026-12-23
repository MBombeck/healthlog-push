// Package signer is the process without network access that holds the APNs signing key. Its only output is
// a short-lived provider JWT written to a shared tmpfs; its only input is the presence of an empty refresh
// marker file. It parses no data from the relay.
package signer

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/MBombeck/healthlog-push/internal/wire"
)

// Timing (spec/protocol.md, "Provider token"). How often Apple may see a new token is not the signer's
// business: the relay takes one from the file when its connection to Apple is due for it (internal/apns/link.go).
const (
	RenewEvery    = 30 * time.Minute // a fresh JWT every 30 minutes
	PollInterval  = 10 * time.Second
	TokenFile     = "token"
	RefreshMarker = "refresh"
)

// LoadKey reads a PKCS#8 PEM P-256 key (the .p8 file from the Apple developer portal).
func LoadKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path) //nolint:gosec // operator-provided path
	if err != nil {
		return nil, err
	}
	return ParseKey(b)
}

// ParseKey parses a PKCS#8 PEM P-256 key.
func ParseKey(b []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("apns key: no PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("apns key: not PKCS#8")
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve.Params().Name != "P-256" {
		return nil, errors.New("apns key: not a P-256 key")
	}
	return ek, nil
}

// MakeJWT builds an ES256 provider token.
func MakeJWT(key *ecdsa.PrivateKey, keyID, teamID string, iat time.Time) (string, error) {
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": keyID})
	c, _ := json.Marshal(map[string]any{"iss": teamID, "iat": iat.Unix()})
	in := wire.EncodeB64(h) + "." + wire.EncodeB64(c)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + wire.EncodeB64(sig), nil
}

// Signer writes JWTs.
type Signer struct {
	Key        *ecdsa.PrivateKey
	KeyID      string
	TeamID     string
	Dir        string
	RefreshDir string
	Now        func() time.Time
	last       time.Time
}

// Step writes a new token when none exists, when the current one is due or dated in the future, or when a
// refresh was requested since the last one. It returns whether it wrote.
func (s *Signer) Step() (bool, error) {
	// Only the wall clock counts here: it dates the token, and it is what Apple and the relay measure its age
	// with. Round drops the monotonic reading, which would hide a clock that was set forward or back and the
	// time a suspended host slept through.
	now := s.Now().Round(0)
	if s.last.IsZero() {
		if b, err := os.ReadFile(filepath.Join(s.Dir, TokenFile)); err == nil {
			if iat, err := wire.JWTIssuedAt(string(b)); err == nil {
				s.last = time.Unix(iat, 0)
			}
		}
	}
	refresh := false
	if s.RefreshDir != "" {
		// The signer cannot delete the marker (read-only mount); a request counts when the marker was
		// touched after the last token was written, and not in the future.
		if fi, err := os.Stat(filepath.Join(s.RefreshDir, RefreshMarker)); err == nil {
			refresh = fi.ModTime().After(s.last) && !fi.ModTime().After(now)
		}
	}
	// Dated in the future: the clock was ahead and is right again. Apple refuses such a token.
	ahead := s.last.After(now)
	if !s.last.IsZero() && now.Sub(s.last) < RenewEvery && !refresh && !ahead {
		return false, nil
	}
	tok, err := MakeJWT(s.Key, s.KeyID, s.TeamID, now)
	if err != nil {
		return false, err
	}
	if err := writeAtomic(s.Dir, TokenFile, []byte(tok)); err != nil {
		return false, err
	}
	s.last = now
	return true, nil
}

func writeAtomic(dir, name string, b []byte) error {
	tmp, err := os.CreateTemp(dir, "."+name+"-*")
	if err != nil {
		return err
	}
	tn := tmp.Name()
	defer func() { _ = os.Remove(tn) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tn, filepath.Join(dir, name))
}

// Fresh reports whether the token in dir is younger than maxAge; used by the signer health check.
func Fresh(dir string, maxAge time.Duration, now time.Time) bool {
	b, err := os.ReadFile(filepath.Join(dir, TokenFile)) //nolint:gosec // fixed name
	if err != nil {
		return false
	}
	iat, err := wire.JWTIssuedAt(string(b))
	return err == nil && now.Sub(time.Unix(iat, 0)) < maxAge
}
