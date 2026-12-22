package relay

import (
	"net/http"
	"strconv"
	"testing"
	"time"
)

// heldNonces counts the nonces the relay remembers over all instances.
func (h *harness) heldNonces() int {
	h.r.mu.Lock()
	defer h.r.mu.Unlock()
	n := 0
	for _, s := range h.r.instances {
		n += len(s.nonces)
	}
	return n
}

// fillNonces admits n requests for every instance, as auth does after the signature check, and returns the
// first refusal.
func (h *harness) fillNonces(insts []*instance, n int) *errBody {
	h.r.mu.Lock()
	defer h.r.mu.Unlock()
	now := h.clk.Now()
	for _, i := range insts {
		for k := range n {
			if _, e := h.r.admitRequestLocked(h.r.instances[i.id], strconv.Itoa(k), now); e != nil {
				return e
			}
		}
	}
	return nil
}

// TestNoncesExpireForEveryInstance: 600 seconds after a request its nonce is gone, also for an instance that
// has fallen silent and never sent many: the minute tick clears it without any request, and so does the
// request of another instance.
func TestNoncesExpireForEveryInstance(t *testing.T) {
	h := newHarness(t)
	silent, other := h.register(), h.register()
	status := func(i *instance) {
		t.Helper()
		if rp := i.do(http.MethodGet, "/v1/status", nil); rp.Status != http.StatusOK {
			t.Fatalf("status: %d %s", rp.Status, rp.Raw)
		}
	}
	for range 200 {
		status(silent)
	}
	h.clk.Add(600 * time.Second)
	h.r.Tick()
	if n := h.heldNonces(); n != 200 {
		t.Fatalf("%d nonces held after 600 s, want all 200: a timestamp may be 300 s ahead and stays valid as long", n)
	}
	h.clk.Add(time.Second)
	h.r.Tick()
	if n := h.heldNonces(); n != 0 {
		t.Fatalf("%d nonces held after 601 s and a tick, want none", n)
	}
	for range 50 {
		status(silent)
	}
	h.clk.Add(601 * time.Second)
	status(other)
	if n := h.heldNonces(); n != 1 {
		t.Fatalf("%d nonces held after another instance's request, want its own one", n)
	}
}

// TestNonceCapCountsLiveNoncesOnly: many instances that each stay far below their own limit fill the
// relay-wide store. While those nonces are live, everybody is refused; once their time is over, every
// instance is served again, with or without a tick in between. Before, the store stayed full for good and
// every instance was locked out until a restart.
func TestNonceCapCountsLiveNoncesOnly(t *testing.T) {
	h := newHarness(t)
	before := live(t, h)
	bystander := h.register()
	var insts []*instance
	for range nonceTotalMax / 800 {
		insts = append(insts, h.register())
	}
	for _, tick := range []bool{false, true} {
		h.clk.Add(time.Hour)
		if e := h.fillNonces(insts, 800); e != nil {
			t.Fatalf("tick %v: refused while filling the store: %+v", tick, e)
		}
		if rp := bystander.do(http.MethodGet, "/v1/status", nil); rp.Status != http.StatusServiceUnavailable || rp.str("error") != "overloaded" {
			t.Fatalf("tick %v: %d %s with %d live nonces, want overloaded", tick, rp.Status, rp.Raw, h.heldNonces())
		}
		h.clk.Add(601 * time.Second)
		if tick {
			h.r.Tick()
		}
		if rp := bystander.do(http.MethodGet, "/v1/status", nil); rp.Status != http.StatusOK {
			t.Fatalf("tick %v: still refused after the nonces ran out: %d %s", tick, rp.Status, rp.Raw)
		}
	}
	grew(t, before, live(t, h), "hlp_nonce_store_refused_total", 2)
}
