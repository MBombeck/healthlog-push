package apns

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/MBombeck/healthlog-push/internal/wire"
)

// tokenReread is how old the copy of the signer's file may get.
const tokenReread = 10 * time.Second

// FileTokens reads the JWT the signer writes to a shared tmpfs. It never sees the signing key. It only knows
// what is in the file; which token goes to Apple is decided per connection (link.go), so reading it here, as
// the health check does, changes nothing.
type FileTokens struct {
	Dir    string
	Now    func() time.Time // the clock; nil means time.Now
	mu     sync.Mutex
	latest providerToken
	readAt time.Time
}

// Token returns the signer's latest JWT if it is young enough to be used.
func (f *FileTokens) Token() (string, int64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := clock(f.Now)
	if now.Sub(f.readAt) > tokenReread || f.latest.jwt == "" {
		if b, err := os.ReadFile(filepath.Join(f.Dir, "token")); err == nil {
			s := strings.TrimSpace(string(b))
			if iat, err := wire.JWTIssuedAt(s); err == nil {
				f.latest = providerToken{s, iat}
			}
		}
		f.readAt = now
	}
	if !f.latest.usable(now) {
		return "", 0, false
	}
	return f.latest.jwt, f.latest.iat, true
}
