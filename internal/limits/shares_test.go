package limits

import (
	"math/rand/v2"
	"net/netip"
	"sync"
	"testing"
)

func TestShares(t *testing.T) {
	origin := func(a string) (narrow, wide netip.Prefix) { return Prefixes(netip.MustParseAddr(a)) }
	s := &Shares{Total: 100, PerPrefix: 20, PerWide: 40}
	for _, c := range []struct {
		addr string
		k    int64
		want Taken
	}{
		{"192.0.2.1", 20, Granted}, {"192.0.2.1", 1, ShareFull}, {"::ffff:192.0.2.1", 1, ShareFull}, {"192.0.2.1", 0, Granted},
		{"2001:db8:1:1::1", 15, Granted}, {"2001:db8:1:1::2", 6, ShareFull}, {"2001:db8:1:1::2", 5, Granted},
		{"2001:db8:1:2::1", 20, Granted}, {"2001:db8:1:3::1", 1, ShareFull}, {"2001:db8:2:1::1", 20, Granted},
		{"192.0.2.2", 20, Granted},
		// The total is used up: that is said also to an origin over its share, because it holds up everybody.
		{"192.0.2.3", 1, NoneLeft}, {"192.0.2.1", 1, NoneLeft}, {"192.0.2.3", 0, Granted},
	} {
		n, w := origin(c.addr)
		if got := s.Take(n, w, c.k); got != c.want {
			t.Errorf("%s takes %d: %d, want %d", c.addr, c.k, got, c.want)
		}
	}
	n, w := origin("192.0.2.1")
	s.Give(n, w, 20)
	if got := s.Take(n, w, 20); got != Granted {
		t.Errorf("after giving back: %d", got)
	}
	// An address that cannot be read is one origin, not a way around the shares.
	if n, w := Prefixes(netip.Addr{}); s.Take(n, w, 21) == Granted || n != w {
		t.Error("an unknown address has no share")
	}
}

// TestSharesLeaveNothingBehind: whatever comes and goes at the same time, the total never exceeds its limit and
// no origin is remembered once it holds nothing.
func TestSharesLeaveNothingBehind(t *testing.T) {
	s := &Shares{Total: 500, PerPrefix: 60, PerWide: 100}
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(1, uint64(g)))
			for range 2000 {
				n, w := Prefixes(netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, 0, byte(r.IntN(4)), 0, byte(r.IntN(4)), 15: 1}))
				k := int64(r.IntN(40))
				if s.Take(n, w, k) != Granted {
					continue
				}
				s.mu.Lock()
				used := s.used
				s.mu.Unlock()
				if used > s.Total {
					t.Errorf("%d taken of %d", used, s.Total)
				}
				s.Give(n, w, k)
			}
		})
	}
	wg.Wait()
	if s.used != 0 || len(s.per) != 0 {
		t.Errorf("%d still taken by %d prefixes", s.used, len(s.per))
	}
}
