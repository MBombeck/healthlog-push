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

// FileTokens reads the JWT the signer writes to a shared tmpfs and asks for a refresh by creating an empty
// marker file in a second directory. It never sees the signing key. It only knows what is in the file; which
// token goes to Apple is decided per connection (link.go), so reading it here, as the health check does,
// changes nothing.
type FileTokens struct {
	Dir        string
	RefreshDir string
	Now        func() time.Time // the clock; nil means time.Now
	mu         sync.Mutex
	latest     providerToken
	readAt     time.Time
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

// RequestRefresh creates the refresh marker; the signer answers it with a new token at its next poll.
func (f *FileTokens) RequestRefresh() {
	if f.RefreshDir == "" {
		return
	}
	name := filepath.Join(f.RefreshDir, "refresh")
	fh, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY, 0o640) //nolint:gosec // fixed name
	if err == nil {
		_ = fh.Close()
		now := clock(f.Now)
		_ = os.Chtimes(name, now, now)
	}
	f.mu.Lock()
	f.readAt = time.Time{}
	f.mu.Unlock()
}
