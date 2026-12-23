package relay

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/MBombeck/healthlog-push/internal/wire"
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
			if _, e := h.r.admitRequestLocked(h.r.instances[i.id], now.Unix(), strconv.Itoa(k), false, now); e != nil {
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
	queue := h.r.nonces
	h.r.Tick()
	if n := h.heldNonces(); n != 0 {
		t.Fatalf("%d nonces held after 601 s and a tick, want none", n)
	}
	if queue[0] != (heldNonce{}) {
		t.Fatal("a forgotten nonce still points at its instance")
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

// TestNonceFromAWrongClockBlocksNobody: while the relay's clock is ahead, a server follows it (it is told the
// relay's time) and gets a request admitted. Once the clock is right, that one nonce stays, because its
// timestamp gets valid again, but the nonces of everybody else run out as always and nobody is locked out.
func TestNonceFromAWrongClockBlocksNobody(t *testing.T) {
	h := newHarness(t)
	ahead, other := h.register(), h.register()
	h.clk.Add(12 * time.Hour)
	ts, nonce := h.clk.Now().Unix(), randNonce()
	if rp := ahead.doRaw(http.MethodGet, "/v1/status", nil, ts, nonce, nil); rp.Status != http.StatusOK {
		t.Fatalf("with the clock ahead: %d %s", rp.Status, rp.Raw)
	}
	h.clk.Add(-12 * time.Hour)
	for range 3 {
		if e := h.fillNonces([]*instance{other}, noncePerInst); e != nil {
			t.Fatalf("locked out after the clock was set right: %+v", e)
		}
		h.clk.Add(601 * time.Second)
		h.r.Tick()
		if n := h.heldNonces(); n != 1 {
			t.Fatalf("%d nonces held after 601 s, want only the one from the wrong clock", n)
		}
	}
	h.clk.Add(12*time.Hour - 3*601*time.Second)
	if rp := ahead.doRaw(http.MethodGet, "/v1/status", nil, ts, nonce, nil); rp.str("error") != "replayed" {
		t.Fatalf("the same request once its time has come: %d %s", rp.Status, rp.Raw)
	}
}

// slowBody is a request body that lets something happen before its first byte arrives.
type slowBody struct {
	io.Reader
	before func()
}

func (s *slowBody) Read(p []byte) (int, error) {
	if s.before != nil {
		s.before()
		s.before = nil
	}
	return s.Reader.Read(p)
}

// TestReplayWithASlowBody: a request signed with a clock 300 s ahead is repeated in the last second of its
// time window, and its body takes three seconds. Meanwhile the request of another instance has expired the
// nonce. The window is over as well by then, so the repetition is refused.
func TestReplayWithASlowBody(t *testing.T) {
	h := newHarness(t)
	i, other := h.register(), h.register()
	body := []byte(`{"items":[]}`)
	ts, nonce := h.clk.Now().Unix()+wire.ClockSkew, randNonce()
	if rp := i.doRaw(http.MethodPost, "/v1/push", body, ts, nonce, nil); rp.str("error") != "invalid_item" {
		t.Fatalf("the first time: %d %s", rp.Status, rp.Raw)
	}
	h.clk.Add(599 * time.Second)
	req := httptest.NewRequest(http.MethodPost, "/v1/push", &slowBody{bytes.NewReader(body), func() {
		h.clk.Add(3 * time.Second)
		if rp := other.do(http.MethodGet, "/v1/status", nil); rp.Status != http.StatusOK {
			t.Errorf("the other instance: %d %s", rp.Status, rp.Raw)
		}
	}})
	req.ContentLength = int64(len(body))
	req.Header.Set("HL-Instance", i.id)
	req.Header.Set("HL-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("HL-Nonce", nonce)
	req.Header.Set("HL-Signature", wire.EncodeB64(ed25519.Sign(i.key, []byte(wire.RequestText(host, i.id, http.MethodPost, "/v1/push", ts, nonce, body)))))
	rec := httptest.NewRecorder()
	h.r.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !bytes.Contains(rec.Body.Bytes(), []byte("stale_timestamp")) {
		t.Fatalf("the replay: %d %s", rec.Code, rec.Body)
	}
}

// TestStartWithTheClockAhead: a relay that starts before its host's time is set refuses requests from before
// its start, and that start lies in the future once the clock is right. It serves everybody at once all the
// same, and still refuses what is older than the moment the clock was found right.
func TestStartWithTheClockAhead(t *testing.T) {
	h := newHarness(t)
	i := h.register()
	h.clk.Add(-2 * time.Hour)
	for range 3 {
		if rp := i.do(http.MethodGet, "/v1/status", nil); rp.Status != http.StatusOK {
			t.Fatalf("after the clock was set right: %d %s", rp.Status, rp.Raw)
		}
		h.clk.Add(time.Minute)
	}
	if rp := i.doRaw(http.MethodGet, "/v1/status", nil, h.clk.Now().Unix()-181, randNonce(), nil); rp.str("error") != "stale_timestamp" {
		t.Fatalf("a request from before that: %d %s", rp.Status, rp.Raw)
	}
}

// TestReplayAfterAJumpAhead: while the clock is ahead for a moment, the nonces from before run out. When it is
// right again their timestamps are valid once more, so the relay takes nothing signed before that moment, and
// everything signed after it.
func TestReplayAfterAJumpAhead(t *testing.T) {
	h := newHarness(t)
	i := h.register()
	ts, nonce := h.clk.Now().Unix(), randNonce()
	if rp := i.doRaw(http.MethodGet, "/v1/status", nil, ts, nonce, nil); rp.Status != http.StatusOK {
		t.Fatalf("%d %s", rp.Status, rp.Raw)
	}
	h.clk.Add(12 * time.Hour)
	h.r.Tick()
	h.clk.Add(-12*time.Hour + time.Minute)
	if rp := i.doRaw(http.MethodGet, "/v1/status", nil, ts, nonce, nil); rp.str("error") != "stale_timestamp" {
		t.Fatalf("the replay: %d %s", rp.Status, rp.Raw)
	}
	if rp := i.do(http.MethodGet, "/v1/status", nil); rp.Status != http.StatusOK {
		t.Fatalf("a new request: %d %s", rp.Status, rp.Raw)
	}
}
