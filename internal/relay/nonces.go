package relay

import (
	"cmp"
	"slices"
	"time"

	"github.com/MBombeck/healthlog-push/internal/wire"
)

// Nonce bounds (spec/protocol.md): nonces remembered per instance and over all instances.
const (
	noncePerInst  = 2000
	nonceTotalMax = 200000
)

// heldNonce is one accepted nonce in Relay.nonces, which is kept in the order of expiry.
type heldNonce struct {
	s     *instState
	nonce string
	exp   int64 // unix seconds; forgotten once the clock has passed it
}

// rememberNonceLocked records a nonce the instance has not used and reports whether the store had room. Its
// place is the end of the queue, unless the clock was set back since an earlier request: that one's nonce
// stays for as long as its timestamp can become valid again, and nothing may wait behind it.
func (r *Relay) rememberNonceLocked(s *instState, nonce string, now time.Time) bool {
	if len(s.nonces) >= noncePerInst || len(r.nonces) >= nonceTotalMax {
		return false
	}
	s.nonces[nonce] = struct{}{}
	// Twice the skew: a timestamp may lie one skew ahead of the clock and stays valid for one skew after it.
	h := heldNonce{s, nonce, now.Unix() + 2*wire.ClockSkew}
	at, _ := slices.BinarySearchFunc(r.nonces, h.exp+1, func(o heldNonce, exp int64) int { return cmp.Compare(o.exp, exp) })
	r.nonces = slices.Insert(r.nonces, at, h)
	return true
}

// expireNoncesLocked forgets every nonce, of every instance, whose time is over. Every signed request and the
// minute tick call it, so both bounds count only nonces that are still live. It looks only at the ones it
// removes and at the first one it keeps.
func (r *Relay) expireNoncesLocked(now time.Time) {
	n := 0
	for n < len(r.nonces) && r.nonces[n].exp < now.Unix() {
		delete(r.nonces[n].s.nonces, r.nonces[n].nonce)
		n++
	}
	clear(r.nonces[:n]) // the array lives on until it is full; it must not keep dropped instances alive
	r.nonces = r.nonces[n:]
}
