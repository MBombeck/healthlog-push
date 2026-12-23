package relay

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MBombeck/healthlog-push/internal/wire"
)

// stopLines returns the log lines about stops written so far, with their level.
func (h *harness) stopLines() []string {
	var out []string
	for _, line := range strings.Split(h.logs.String(), "\n") {
		var l struct {
			Action, Reason, Level string
			Value                 int64
		}
		if json.Unmarshal([]byte(line), &l) != nil {
			continue
		}
		switch l.Action {
		case "relay.push_stopped":
			out = append(out, strings.TrimSpace("stopped "+l.Reason+" "+l.Level))
		case "relay.push_resumed":
			out = append(out, "resumed "+l.Reason+" "+(time.Duration(l.Value)*time.Second).String())
		}
	}
	return out
}

// stopped returns the reasons whose hlp_push_stopped is 1.
func (h *harness) stopped(t *testing.T) []string {
	t.Helper()
	var out []string
	for s, v := range live(t, h) {
		if r, ok := strings.CutPrefix(s, `hlp_push_stopped{reason="`); ok && v == 1 {
			out = append(out, strings.TrimSuffix(r, `"}`))
		}
	}
	slices.Sort(out)
	return out
}

// checksToken makes the harness relay know whether the signer has a token, as the service does.
func checksToken(t *testing.T) (h *harness) {
	h = newHarness(t, func(c *Config) {
		c.ProviderTokenOK = func() bool { _, _, ok := h.tokens.Token(); return ok }
	})
	return h
}

// TestEveryStopIsVisible: whatever keeps the relay from sending anybody's pushes shows at once, with the first
// push that meets it: in hlp_push_stopped under its reason, in a log line, in `admin stats` and in the state an
// instance reads. Its end shows with the next minute tick, in a line that says how long it took.
func TestEveryStopIsVisible(t *testing.T) {
	refuseAll := func(h *harness, status int, reason string) { h.apns.refuse(status, reason, everyPush) }
	takeAll := func(h *harness) { h.apns.refuse(0, "", func(string, string) bool { return false }) }
	for _, c := range []struct {
		reason string
		alert  string // the level of the line about the start
		state  string // of GET /v1/status
		start  func(h *harness, i *instance, d *device)
		end    func(h *harness, i *instance, d *device)
	}{
		{"maintenance", "", "maintenance",
			func(h *harness, _ *instance, _ *device) { _ = h.r.SetPause("all", "all", 9*time.Minute) },
			func(*harness, *instance, *device) {}},
		{"key_rejected", "", "misconfigured",
			func(h *harness, i *instance, d *device) {
				refuseAll(h, http.StatusForbidden, "InvalidProviderToken")
				h.r.mu.Lock()
				h.r.provider["production"] = providerFault{badIat: 1}
				h.r.mu.Unlock()
			},
			func(h *harness, _ *instance, _ *device) {
				takeAll(h)
				h.tokens.renew(t, h.clk.Now())
				_ = h.r.BreakerCommand("reset-apns")
			}},
		{"breaker_open", "", "degraded",
			func(h *harness, _ *instance, _ *device) { _ = h.r.BreakerCommand("open") },
			func(h *harness, _ *instance, _ *device) { _ = h.r.BreakerCommand("close") }},
		{"no_provider_token", "alert", "degraded",
			func(h *harness, _ *instance, _ *device) { h.tokens.mu.Lock(); h.tokens.jwt = ""; h.tokens.mu.Unlock() },
			func(h *harness, _ *instance, _ *device) { h.tokens.renew(t, h.clk.Now()) }},
		{"provider_token_refused", "alert", "degraded",
			func(h *harness, _ *instance, _ *device) { refuseAll(h, http.StatusForbidden, "ExpiredProviderToken") },
			func(h *harness, i *instance, d *device) {
				takeAll(h)
				h.tokens.renew(t, h.clk.Now())
				if res := i.push1(alertItem("again", d)); res.Result != "accepted" {
					t.Fatalf("%+v", res)
				}
			}},
	} {
		t.Run(c.reason, func(t *testing.T) {
			h := checksToken(t)
			i, d := h.register(), newDevice(0xb1)
			i.activate(d)
			h.r.Tick()
			if got := h.stopped(t); got != nil || h.stopLines() != nil {
				t.Fatalf("a relay that works: %v %v", got, h.stopLines())
			}
			c.start(h, i, d)
			for range 2 { // one start, however many pushes meet it
				i.push(alertItem("p", d))
			}
			want := []string{c.reason}
			if got := h.stopped(t); !slices.Equal(got, want) {
				t.Errorf("hlp_push_stopped is 1 for %v, want %v", got, want)
			}
			if got := h.r.Stats().Stopped; !slices.Equal(got, want) {
				t.Errorf("admin stats: stopped %v, want %v", got, want)
			}
			if rp := i.do(http.MethodGet, "/v1/status", nil); rp.str("state") != c.state {
				t.Errorf("GET /v1/status: %s, want state %s", rp.Raw, c.state)
			}
			lines := []string{strings.TrimSpace("stopped " + c.reason + " " + c.alert)}
			if got := h.stopLines(); !slices.Equal(got, lines) {
				t.Errorf("log %v, want %v", got, lines)
			}
			h.clk.Add(10 * time.Minute)
			c.end(h, i, d)
			h.r.Tick()
			if got := h.stopped(t); got != nil {
				t.Errorf("hlp_push_stopped is still 1 for %v", got)
			}
			if got := h.r.Stats().Stopped; len(got) != 0 {
				t.Errorf("admin stats: still stopped %v", got)
			}
			if rp := i.do(http.MethodGet, "/v1/status", nil); rp.str("state") != "ok" {
				t.Errorf("GET /v1/status after the end: %s", rp.Raw)
			}
			lines = append(lines, "resumed "+c.reason+" 10m0s")
			if got := h.stopLines(); !slices.Equal(got, lines) {
				t.Errorf("log %v, want %v", got, lines)
			}
		})
	}
}

// TestOnlyWhatStopsEverybodyIsAStop: a pause of the probation tier, of one class or of two, and silent pushes held
// after Apple throttled, leave somebody's pushes going, so they are no stop and the state stays ok. Pausing the
// last class as well stops everything, just like one pause of all.
func TestOnlyWhatStopsEverybodyIsAStop(t *testing.T) {
	h := newHarness(t)
	i := h.register()
	check := func(when, state string, want ...string) {
		t.Helper()
		h.r.Tick()
		if got := h.stopped(t); !slices.Equal(got, want) {
			t.Errorf("%s: stopped %v, want %v", when, got, want)
		}
		if rp := i.do(http.MethodGet, "/v1/status", nil); rp.str("state") != state {
			t.Errorf("%s: %s, want state %s", when, rp.Raw, state)
		}
	}
	h.r.mu.Lock()
	h.r.silentOffUntil = h.clk.Now().Add(time.Hour)
	h.r.mu.Unlock()
	for _, p := range [][2]string{{"all", "probation"}, {"alert", "all"}, {"silent", "all"}, {"liveactivity", "probation"}} {
		if err := h.r.SetPause(p[0], p[1], time.Hour); err != nil {
			t.Fatal(err)
		}
		check("after the pause "+p[0]+" "+p[1], "ok")
	}
	if err := h.r.SetPause("liveactivity", "all", time.Minute); err != nil {
		t.Fatal(err)
	}
	check("every class paused", "maintenance", "maintenance")
	h.clk.Add(time.Minute)
	check("one class running again", "ok")
}

// TestStopOnASandboxOnlyRelay: where sandbox is all a relay serves, what Apple says there about the provider token
// decides whether it is stopped, and the gauges show that token.
func TestStopOnASandboxOnlyRelay(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Environments = map[string]bool{"sandbox": true} })
	i, d := h.register(), newDevice(0xb4)
	bb := d.bindBody(i.id, h.clk.Now().Unix())
	bb.Env = "sandbox"
	if rp := i.do(http.MethodPost, "/v1/bindings", bb); rp.Status != http.StatusCreated {
		t.Fatalf("bind: %d %s", rp.Status, rp.Raw)
	}
	it := alertItem("a", d)
	it.Env = "sandbox"
	h.apns.refuse(http.StatusForbidden, "ExpiredProviderToken", everyPush)
	i.push1(it)
	if got := h.stopped(t); !slices.Equal(got, []string{"provider_token_refused"}) {
		t.Errorf("stopped %v", got)
	}
	h.r.earlyGauges(h.clk.Now())
	if first := live(t, h)["hlp_provider_token_first_use_timestamp_seconds"]; first != float64(h.clk.Now().Unix()) {
		t.Errorf("first use %v, want %v", first, h.clk.Now().Unix())
	}
}

// fillStore fills the relay-wide nonce store with live nonces of one instance.
func (h *harness) fillStore(i *instance) {
	h.r.mu.Lock()
	defer h.r.mu.Unlock()
	s := h.r.instances[i.id]
	for len(h.r.nonces) < nonceTotalMax {
		h.r.nonces = append(h.r.nonces, heldNonce{s, "x", h.clk.Now().Unix() + 2*wire.ClockSkew})
	}
}

// TestFullNonceStoreIsAStop: the store full for all instances turns every signed request away. It comes and
// goes with every nonce that runs out, so it counts as over only after a minute without a refusal. One
// instance that has used up its own share is not a stop.
func TestFullNonceStoreIsAStop(t *testing.T) {
	h := newHarness(t)
	greedy, bystander := h.register(), h.register()
	if e := h.fillNonces([]*instance{greedy}, noncePerInst+1); e == nil || h.stopped(t) != nil {
		t.Fatalf("one instance over its own share: %+v, stopped %v", e, h.stopped(t))
	}
	h.fillStore(greedy)
	if rp := bystander.do(http.MethodGet, "/v1/status", nil); rp.str("error") != "overloaded" {
		t.Fatalf("%d %s", rp.Status, rp.Raw)
	}
	if got := h.stopped(t); !slices.Equal(got, []string{"nonce_store_full"}) {
		t.Fatalf("stopped %v", got)
	}
	h.r.Tick()
	if got := h.stopped(t); !slices.Equal(got, []string{"nonce_store_full"}) {
		t.Fatalf("over although a request was refused in the last minute: %v", got)
	}
	h.clk.Add(601 * time.Second)
	h.r.Tick()
	if got := h.stopped(t); got != nil {
		t.Fatalf("still stopped: %v", got)
	}
	if got, want := h.stopLines(), []string{"stopped nonce_store_full alert", "resumed nonce_store_full 10m1s"}; !slices.Equal(got, want) {
		t.Fatalf("log %v, want %v", got, want)
	}
}

// TestStopWithoutTraffic: a stop shows with the minute tick when no push comes by, and one that comes and goes
// writes no more than a start and an end a minute.
func TestStopWithoutTraffic(t *testing.T) {
	h := checksToken(t)
	i, d := h.register(), newDevice(0xb2)
	i.activate(d)
	lose := func() { h.tokens.mu.Lock(); h.tokens.jwt = ""; h.tokens.mu.Unlock() }
	lose()
	h.r.Tick()
	if got := h.stopped(t); !slices.Equal(got, []string{"no_provider_token"}) {
		t.Fatalf("stopped %v", got)
	}
	h.apns.refuse(http.StatusInternalServerError, "InternalServerError", everyPush) // passing trouble of Apple's is no stop
	for range 5 {
		h.tokens.renew(t, h.clk.Now())
		i.push1(alertItem("again", d))
		lose()
		i.push1(alertItem("none", d))
	}
	h.tokens.renew(t, h.clk.Now())
	h.clk.Add(time.Minute)
	h.r.Tick()
	if got, want := h.stopLines(), []string{"stopped no_provider_token alert", "resumed no_provider_token 1m0s"}; !slices.Equal(got, want) {
		t.Fatalf("log %v, want %v", got, want)
	}
}

// TestTokenAndNonceGauges: the age of the signer's token warns before it is too old to send with, its first use
// says when Apple last saw a change, and the nonce store shows how full it is before it refuses anybody.
func TestTokenAndNonceGauges(t *testing.T) {
	h := newHarness(t)
	i, d := h.register(), newDevice(0xb3)
	const age, use, fill = "hlp_provider_token_age_seconds", "hlp_provider_token_first_use_timestamp_seconds", "hlp_nonce_store_fill_ratio"
	want := func(when string, values map[string]float64) {
		t.Helper()
		h.clk.Add(heldRefresh)
		rec := httptest.NewRecorder()
		h.r.MetricsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", http.NoBody))
		for s, v := range values {
			_, line, _ := strings.Cut(rec.Body.String(), "\n"+s+" ")
			line, _, _ = strings.Cut(line, "\n")
			if got, err := strconv.ParseFloat(line, 64); err != nil || got != v {
				t.Errorf("%s: %s is %q, want %v", when, s, line, v)
			}
		}
	}
	want("before the first push", map[string]float64{age: 300, use: 0, fill: 0})
	first := float64(h.clk.Now().Unix())
	i.activate(d)
	h.clk.Add(10 * time.Minute)
	h.tokens.renew(t, h.clk.Now())
	i.push1(alertItem("a", d))
	want("a new token in the file, the old one in use", map[string]float64{age: 300, use: first})
	h.r.mu.Lock()
	h.r.nonces = make([]heldNonce, nonceTotalMax/4)
	h.r.mu.Unlock()
	want("a quarter of the nonces", map[string]float64{fill: 0.25})
	h.r.mu.Lock()
	h.r.nonces = nil
	h.r.mu.Unlock()
	h.tokens.renew(t, h.clk.Now().Add(time.Hour))
	want("a token from a clock that is ahead", map[string]float64{age: 0})
	h.tokens.mu.Lock()
	h.tokens.jwt, h.tokens.iat = "", 0
	h.tokens.mu.Unlock()
	want("no token", map[string]float64{age: -1})
}
