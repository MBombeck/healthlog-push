package relay

// The budget for request bodies in flight and the share of one origin of it. The requests here go to the
// handler directly, so that each can come from an address of its own; the server of the harness is reached
// from the loopback address, which is one more origin.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync"
	"testing"

	"github.com/MBombeck/healthlog-push/internal/limits"
	"github.com/MBombeck/healthlog-push/internal/wire"
)

// heldBody delivers its content only once open is closed, and says when somebody waits for it.
type heldBody struct {
	io.Reader
	waiting func()
	open    <-chan struct{}
}

func (b heldBody) Read(p []byte) (int, error) {
	b.waiting()
	<-b.open
	return b.Reader.Read(p)
}

// flight is a set of requests that are all under way at the same time.
type flight struct {
	h     *harness
	open  chan struct{}
	state chan bool // one per request: true once its body is being read, false when it was answered before
	done  sync.WaitGroup
}

func (h *harness) flight() *flight {
	return &flight{h: h, open: make(chan struct{}), state: make(chan bool, 1024)}
}

// send starts req from addr with body as its content, waits until the relay either waits for that content or
// has answered without it, and reports which, with the answer to come.
func (f *flight) send(addr string, req *http.Request, body []byte, length int64) (held bool, answer *httptest.ResponseRecorder) {
	rec := httptest.NewRecorder()
	var first sync.Once
	req.RemoteAddr = addr
	req.ContentLength = length
	req.Body = io.NopCloser(heldBody{Reader: bytes.NewReader(body), open: f.open, waiting: func() { first.Do(func() { f.state <- true }) }})
	f.done.Add(1)
	go func() {
		defer f.done.Done()
		f.h.r.Handler().ServeHTTP(rec, req)
		first.Do(func() { f.state <- false })
	}()
	return <-f.state, rec
}

// land lets every body arrive and waits for the answers.
func (f *flight) land() { close(f.open); f.done.Wait() }

// pending is a request of a known instance whose body is still to come. It is not signed: the relay reads the
// body before it looks at the signature.
func (i *instance) pending(path string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path, http.NoBody)
	req.Header.Set("HL-Instance", i.id)
	req.Header.Set("HL-Timestamp", strconv.FormatInt(i.h.clk.Now().Unix(), 10))
	req.Header.Set("HL-Nonce", randNonce())
	return req
}

// TestBusyOriginsLeaveOthersServed: however many requests two origins have under way, a server and a device
// elsewhere are served.
func TestBusyOriginsLeaveOthersServed(t *testing.T) {
	for name, from := range map[string][2]string{
		"two IPv4 addresses":     {"198.51.100.7:40000", "203.0.113.9:40000"},
		"two /64 of one /48":     {"[2001:db8:1:1::1]:40000", "[2001:db8:1:2::1]:40000"},
		"two /64 of two /48":     {"[2001:db8:1:1::1]:40000", "[2001:db8:2:1::1]:40000"},
		"two hosts of one /64":   {"[2001:db8:1:1::1]:40000", "[2001:db8:1:1::2]:40000"},
		"an IPv4-mapped address": {"[::ffff:198.51.100.7]:40000", "203.0.113.9:40000"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			busy, server, d := h.register(), h.register(), newDevice(3)
			server.activate(d)
			f := h.flight()
			for n := range maxBufferedBodies / maxPushBody {
				f.send(from[n%2], busy.pending("/v1/push"), nil, maxPushBody)
			}
			rp, res := server.push(alertItem("through", d))
			if rp.Status != http.StatusOK || len(res) != 1 || res[0].Result != "accepted" {
				t.Errorf("a signed push from a third origin: %d %s", rp.Status, rp.Raw)
			}
			if rp := h.unbindSelf(d, d.key, server.id); rp.Status != http.StatusNoContent {
				t.Errorf("an opt-out from a third origin: %d %s", rp.Status, rp.Raw)
			}
			f.land()
		})
	}
}

// TestBufferedBodyBudget: once the bytes reserved for bodies in flight reach the cap, further bodies are refused
// with 503 instead of being buffered, whoever asks. A full budget and an origin over its share are counted
// apart, and everything reserved is free again at the end.
func TestBufferedBodyBudget(t *testing.T) {
	h := newHarness(t)
	busy, i := h.register(), h.register()
	receipt := func() response {
		return i.do(http.MethodPost, "/v1/receipts", wire.ReceiptsBody{Accepted: 1, Confirmed: 1})
	}
	counted := func(share, budget int) {
		t.Helper()
		for name, want := range map[string]int{"hlp_body_share_refused_total": share, "hlp_body_budget_refused_total": budget} {
			if got := live(t, h)[name]; got != float64(want) {
				t.Errorf("%s = %v, want %d", name, got, want)
			}
		}
	}
	const origins, each = maxBufferedBodies / maxBodiesPerAddr, maxBodiesPerAddr / maxPushBody
	f := h.flight()
	for n := range origins {
		for range each {
			if held, rec := f.send(fmt.Sprintf("198.51.100.%d:40000", n), busy.pending("/v1/push"), nil, maxPushBody); !held {
				t.Fatalf("origin %d refused inside its share: %s", n, rec.Body)
			}
		}
		if n == 0 {
			if held, _ := f.send("198.51.100.0:40001", busy.pending("/v1/push"), nil, maxPushBody); held {
				t.Fatal("more than the share of one address")
			}
			counted(1, 0)
		}
	}
	if rp := receipt(); rp.Status != http.StatusServiceUnavailable || rp.str("error") != "overloaded" {
		t.Fatalf("over the body budget: %d %s", rp.Status, rp.Raw)
	}
	counted(1, 1)
	// A request without a body needs none of the budget.
	if rp := i.do(http.MethodGet, "/v1/status", nil); rp.Status != http.StatusOK {
		t.Errorf("a request without a body while the budget is full: %d %s", rp.Status, rp.Raw)
	}
	f.land()
	if rp := receipt(); rp.Status != http.StatusNoContent {
		t.Fatalf("after release: %d", rp.Status)
	}
	h.srv.Close() // waits for the handlers
	for n := range origins {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(n)}), 32)
		if got := h.r.bodies.Take(p, p, maxBodiesPerAddr); got != limits.Granted {
			t.Fatalf("something is still reserved: origin %d gets %d for its whole share", n, got)
		}
	}
}

// TestLengthCheckedPerEndpoint: a body longer than its endpoint takes is refused before anything is reserved for
// it or read, so only an endpoint for long bodies can hold a long reservation. A GET that leaves its length open
// counts with the most it may send.
func TestLengthCheckedPerEndpoint(t *testing.T) {
	h := newHarness(t)
	i := h.register()
	f := h.flight()
	const addr = "198.51.100.7:40000"
	var total int64
	reserves := func(what string, n int64) {
		t.Helper()
		total += n
		p := netip.MustParsePrefix("198.51.100.7/32")
		free := maxBodiesPerAddr - total
		if over, rest := h.r.bodies.Take(p, p, free+1), h.r.bodies.Take(p, p, free); over != limits.ShareFull || rest != limits.Granted {
			t.Fatalf("%s does not reserve %d bytes", what, n)
		}
		h.r.bodies.Give(p, p, free)
	}
	for path, limit := range map[string]int64{
		"/v1/push": 128 << 10, "/v1/wallet/apple/sign": 16 << 10, "/v1/wallet/apple/notify": 16 << 10,
		"/v1/receipts": 4 << 10, "/v1/bindings": 4 << 10, "/v1/bindings/challenge": 4 << 10, "/v1/instances": 4 << 10,
	} {
		held, rec := f.send(addr, i.pending(path), nil, limit+1)
		if held || rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s with %d bytes: held %v, %d %s", path, limit+1, held, rec.Code, rec.Body)
		}
		if held, rec := f.send(addr, i.pending(path), nil, limit); !held {
			t.Errorf("%s with %d bytes: %d %s", path, limit, rec.Code, rec.Body)
		}
		reserves(path, limit)
	}
	open := i.pending("/v1/status")
	open.Method = http.MethodGet
	if held, rec := f.send(addr, open, nil, -1); !held {
		t.Errorf("a GET of open length: %d %s", rec.Code, rec.Body)
	}
	reserves("a GET of open length", maxOtherBody)
	f.land()
}

// fullBatch is a signed push request of the most items a batch may have, filled up to the largest body.
func (i *instance) fullBatch(t *testing.T) (*http.Request, []byte) {
	t.Helper()
	items := make([]wire.PushItem, wire.MaxPushItems)
	for n := range items {
		d := newDevice(byte(n))
		d.token = bytes.Repeat(d.token, wire.TokenHexMax/2/len(d.token))
		items[n] = alertItem(fmt.Sprintf("full-%d", n), d)
	}
	b, _ := json.Marshal(wire.PushBody{Items: items})
	if len(b) < 90<<10 || len(b) > maxPushBody {
		t.Fatalf("a full batch has %d bytes; the test no longer shows what it should", len(b))
	}
	b = append(bytes.Repeat([]byte(" "), maxPushBody-len(b)), b...)
	return i.signed(http.MethodPost, "/v1/push", b), b
}

func mustAnswer(t *testing.T, what string, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var e errBody
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	if rec.Code != status || e.Error != code || (code == "overloaded" && e.RetryAfter < 1) {
		t.Errorf("%s: %d %s", what, rec.Code, rec.Body)
	}
}

// TestSharedOriginIsServed: servers behind one address, or in one /48, each send the largest batch at the same
// moment, as many as the address may hold connections, and all are served. One more is told to come back and is
// served when it does.
func TestSharedOriginIsServed(t *testing.T) {
	for name, c := range map[string]struct {
		servers int
		addr    func(n int) string
		other   string
	}{
		"one IPv4 address": {8, func(int) string { return "198.51.100.7:40000" }, "198.51.100.8:40000"},
		"one /64":          {8, func(n int) string { return fmt.Sprintf("[2001:db8:1:1::%x]:40000", n+1) }, "[2001:db8:1:2::1]:40000"},
		"one /48":          {16, func(n int) string { return fmt.Sprintf("[2001:db8:7:%x::1]:40000", n+1) }, "[2001:db8:8:1::1]:40000"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			f := h.flight()
			answers := make([]*httptest.ResponseRecorder, c.servers)
			for n := range answers {
				var held bool
				req, body := h.register().fullBatch(t)
				if held, answers[n] = f.send(c.addr(n), req, body, int64(len(body))); !held {
					t.Fatalf("server %d of %d refused: %s", n+1, c.servers, answers[n].Body)
				}
			}
			late := h.register()
			req, body := late.fullBatch(t)
			_, rec := f.send(c.addr(c.servers), req, body, int64(len(body)))
			req, body = h.register().fullBatch(t)
			held, elsewhere := f.send(c.other, req, body, int64(len(body)))
			if !held {
				t.Errorf("a server of another origin waits for this one: %s", elsewhere.Body)
			}
			f.land()
			for n, a := range answers {
				mustAnswer(t, fmt.Sprintf("server %d", n+1), a, http.StatusOK, "")
			}
			mustAnswer(t, "one more", rec, http.StatusServiceUnavailable, "overloaded")
			mustAnswer(t, "another origin", elsewhere, http.StatusOK, "")

			f = h.flight()
			req, body = late.fullBatch(t)
			_, rec = f.send(c.addr(c.servers), req, body, int64(len(body)))
			f.land()
			mustAnswer(t, "one more, later", rec, http.StatusOK, "")
		})
	}
}

// TestManySmallPushesFromOneAddress: an address can fill every stream of every connection it may have with
// pushes of the usual size, one or a few items.
func TestManySmallPushesFromOneAddress(t *testing.T) {
	h := newHarness(t)
	i := h.register()
	f := h.flight()
	const streams = 8 * 16
	answers := make([]*httptest.ResponseRecorder, streams)
	for n := range answers {
		b, _ := json.Marshal(wire.PushBody{Items: []wire.PushItem{alertItem("a", newDevice(1)), silentItem("s", newDevice(2)), alertItem("b", newDevice(3))}})
		_, answers[n] = f.send("198.51.100.7:40000", i.signed(http.MethodPost, "/v1/push", b), b, int64(len(b)))
	}
	f.land()
	for n, a := range answers {
		mustAnswer(t, fmt.Sprintf("push %d", n), a, http.StatusOK, "")
	}
}
