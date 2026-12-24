package limits

import (
	"net/netip"
	"sync"
)

// Shares divides what the relay has at any moment, connections or bytes, between everybody who asks for it:
// a total, and a share of it for each origin, the IPv4 address or IPv6 /64 and the IPv6 /48 of Prefixes. One
// origin then cannot take the total from everybody else. An origin is kept only while it holds something.
type Shares struct {
	Total, PerPrefix, PerWide int64
	mu                        sync.Mutex
	used                      int64
	per                       map[netip.Prefix]int64
}

// Taken is the outcome of Shares.Take.
type Taken int

// What Take answers. When neither the total nor the share has room it is NoneLeft: everybody is affected.
const (
	Granted   Taken = iota
	NoneLeft        // the total is used up
	ShareFull       // this origin holds its share; others are served
)

// Take takes k for the origin narrow and wide, unless that would exceed the total or a share. What is
// granted goes back with Give.
func (s *Shares) Take(narrow, wide netip.Prefix, k int64) Taken {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.used+k > s.Total:
		return NoneLeft
	case s.per[narrow]+k > s.PerPrefix, wide != narrow && s.per[wide]+k > s.PerWide:
		return ShareFull
	}
	s.addLocked(narrow, wide, k)
	return Granted
}

// Give returns k that Take granted to the same origin.
func (s *Shares) Give(narrow, wide netip.Prefix, k int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addLocked(narrow, wide, -k)
}

func (s *Shares) addLocked(narrow, wide netip.Prefix, k int64) {
	if s.per == nil {
		s.per = map[netip.Prefix]int64{}
	}
	s.used += k
	s.per[narrow] += k
	if wide != narrow {
		s.per[wide] += k
	}
	for _, p := range [...]netip.Prefix{narrow, wide} {
		if s.per[p] == 0 {
			delete(s.per, p)
		}
	}
}
