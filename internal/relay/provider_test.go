package relay

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/MBombeck/healthlog-push/internal/wire"
)

// providerFaults are Apple's 403 reasons that blame the provider token or its key.
var providerFaults = []string{"InvalidProviderToken", "MissingProviderToken", "BadEnvironmentKeyIdInToken", "BadEnvironmentKeyInToken", "UnrelatedKeyIdInToken"}

// refuse makes Apple refuse the pushes which picks with status and reason and accept the others.
func (f *fakeAPNs) refuse(status int, reason string, which func(token, jwt string) bool) {
	f.setAnswer(func(token string, push apnsReq) (int, string) {
		if which(token, strings.TrimPrefix(push.Header.Get("authorization"), "bearer ")) {
			return status, reason
		}
		return http.StatusOK, ""
	})
}

func everyPush(string, string) bool { return true }

// TestRefusedTokenUpdateStopsNobody: Apple refuses a renewed provider token as too early. The push that
// carried it is to be sent again within a minute, and every other push, of whichever instance, goes on with
// the token Apple took before. It used to stop every push of every instance for 20 minutes, longer than an
// alert lives.
func TestRefusedTokenUpdateStopsNobody(t *testing.T) {
	h := newHarness(t)
	a, b := h.register(), h.register()
	da, db := newDevice(0xa1), newDevice(0xa2)
	a.activate(da)
	b.activate(db)
	old, _, _ := h.tokens.Token()
	h.clk.Add(31 * time.Minute)
	h.tokens.renew(t, h.clk.Now())
	h.apns.refuse(http.StatusTooManyRequests, "TooManyProviderTokenUpdates", func(_, jwt string) bool { return jwt != old })
	res := a.push1(alertItem("first", da))
	if res.Status != http.StatusServiceUnavailable || res.Error != "apns_unavailable" || res.RetryAfter < 1 || res.RetryAfter > 60 {
		t.Fatalf("the refused push: %+v, want apns_unavailable with a retry within a minute", res)
	}
	if res := b.push1(alertItem("other", db)); res.Result != "accepted" {
		t.Fatalf("a push of another instance right after: %+v", res)
	}
	if res := a.push1(alertItem("first", da)); res.Result != "accepted" || res.Duplicate {
		t.Fatalf("the same push again: %+v", res)
	}
}

// TestTransientAnswersKeepRetriesShort: whatever passing trouble Apple reports, the next request is admitted
// and the retry hint stays far below the 15 minutes a HealthLog server gives an alert or a Live Activity
// push. Only Apple's throttling of one device waits longer, and only for that device.
func TestTransientAnswersKeepRetriesShort(t *testing.T) {
	h := newHarness(t)
	i := h.register()
	d := newDevice(0xa3)
	i.activate(d)
	for n, c := range []struct {
		status int
		reason string
	}{{429, "TooManyProviderTokenUpdates"}, {403, "ExpiredProviderToken"}, {500, "InternalServerError"}, {503, "ServiceUnavailable"}, {503, "Shutdown"}} {
		h.apns.refuse(c.status, c.reason, everyPush)
		for k := range 3 {
			rp, res := i.push(alertItem("t"+string(rune('a'+n))+string(rune('0'+k)), d))
			if rp.Status != http.StatusOK {
				t.Fatalf("%s: request %d refused as a whole: %d %s", c.reason, k, rp.Status, rp.Raw)
			}
			if res[0].Error != "apns_unavailable" || res[0].RetryAfter < 1 || res[0].RetryAfter > 60 {
				t.Errorf("%s: %+v, want a retry within a minute", c.reason, res[0])
			}
		}
	}
}

// TestKeyFaultsAreTheRelays: a 403 about the provider token or its key hits every push alike, so the item is
// not blamed: it is answered as the relay's misconfiguration, a retry is sent again, and when the renewed
// token is refused as well the relay stops and says so.
func TestKeyFaultsAreTheRelays(t *testing.T) {
	for _, reason := range providerFaults {
		t.Run(reason, func(t *testing.T) {
			h := newHarness(t)
			i := h.register()
			d := newDevice(0xa4)
			i.activate(d)
			h.apns.refuse(http.StatusForbidden, reason, everyPush)
			for range 2 {
				if res := i.push1(alertItem("k1", d)); res.Status != http.StatusServiceUnavailable || res.Error != "relay_misconfigured" || res.Duplicate {
					t.Fatalf("%+v", res)
				}
			}
			if hz, _ := h.r.Health(); hz.Status != "ok" {
				t.Fatalf("stopped after a single token: %+v", hz)
			}
			h.clk.Add(31 * time.Minute)
			h.tokens.renew(t, h.clk.Now())
			i.push1(alertItem("k2", d))
			if hz, _ := h.r.Health(); hz.Status != "down" {
				t.Fatalf("two tokens refused, health %+v", hz)
			}
			if rp, _ := i.push(alertItem("k3", d)); rp.Status != http.StatusServiceUnavailable || rp.str("error") != "relay_misconfigured" {
				t.Fatalf("still sending: %d %s", rp.Status, rp.Raw)
			}
		})
	}
}

// TestKeyFaultOfOneEnvironmentSparesTheOther: a relay that serves both environments with a key made for
// production gets every sandbox push refused. That must not stop production for everybody: only sandbox
// items are refused from then on, until the operator has fixed the key and resets the stop.
func TestKeyFaultOfOneEnvironmentSparesTheOther(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Environments = map[string]bool{"production": true, "sandbox": true} })
	i, dev := h.register(), h.register()
	d, sd := newDevice(0xa5), newDevice(0xa6)
	i.activate(d)
	bb := sd.bindBody(dev.id, h.clk.Now().Unix())
	bb.Env = "sandbox"
	if rp := dev.do(http.MethodPost, "/v1/bindings", bb); rp.Status != http.StatusCreated {
		t.Fatalf("sandbox bind: %d %s", rp.Status, rp.Raw)
	}
	sandboxItem := func(ref string) wire.PushItem {
		it := alertItem(ref, sd)
		it.Env = "sandbox"
		return it
	}
	h.apns.refuse(http.StatusForbidden, "BadEnvironmentKeyIdInToken", func(token, _ string) bool { return token == sd.hex() })
	for n := range 3 {
		if res := dev.push1(sandboxItem("s" + string(rune('0'+n)))); res.Error != "relay_misconfigured" {
			t.Fatalf("sandbox push %d: %+v", n, res)
		}
		h.clk.Add(31 * time.Minute)
		h.tokens.renew(t, h.clk.Now())
	}
	if res := i.push1(alertItem("p", d)); res.Result != "accepted" {
		t.Fatalf("a sandbox key fault stopped production: %+v", res)
	}
	if hz, ok := h.r.Health(); !ok {
		t.Fatalf("health: %+v", hz)
	}
	sends := len(h.apns.requests())
	if res := dev.push1(sandboxItem("late")); res.Error != "relay_misconfigured" || len(h.apns.requests()) != sends {
		t.Fatalf("sandbox still sending: %+v", res)
	}
	if !strings.Contains(h.logs.String(), `"stopped_sandbox"`) {
		t.Error("the alarm does not say that only sandbox stopped")
	}
	other := newDevice(0xa6) // the same token with another key: a conflict, which takes a push to resolve
	bb = other.bindBody(i.id, h.clk.Now().Unix())
	bb.Env = "sandbox"
	if rp := i.do(http.MethodPost, "/v1/bindings", bb); rp.str("reason") != "challenge_unsent" || len(h.apns.requests()) != sends {
		t.Fatalf("a challenge while stopped: %d %s", rp.Status, rp.Raw)
	}
	h.apns.refuse(0, "", func(string, string) bool { return false })
	if err := h.r.BreakerCommand("reset-apns"); err != nil {
		t.Fatal(err)
	}
	if res := dev.push1(sandboxItem("fixed")); res.Result != "accepted" {
		t.Fatalf("after the reset: %+v", res)
	}
	bb = other.bindBody(i.id, h.clk.Now().Unix())
	bb.Env = "sandbox"
	if rp := i.do(http.MethodPost, "/v1/bindings", bb); rp.str("reason") != "challenge_sent" {
		t.Fatalf("the challenge after the reset: %d %s", rp.Status, rp.Raw)
	}
}

// TestKeyFaultStopsASandboxOnlyRelay: where sandbox is all a relay serves, a key fault there is a total
// outage and shows as one.
func TestKeyFaultStopsASandboxOnlyRelay(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Environments = map[string]bool{"sandbox": true} })
	i, d := h.register(), newDevice(0xa7)
	bb := d.bindBody(i.id, h.clk.Now().Unix())
	bb.Env = "sandbox"
	if rp := i.do(http.MethodPost, "/v1/bindings", bb); rp.Status != http.StatusCreated {
		t.Fatalf("bind: %d %s", rp.Status, rp.Raw)
	}
	it := alertItem("a", d)
	it.Env = "sandbox"
	h.apns.refuse(http.StatusForbidden, "BadEnvironmentKeyIdInToken", everyPush)
	for range 2 {
		i.push1(it)
		h.clk.Add(31 * time.Minute)
		h.tokens.renew(t, h.clk.Now())
	}
	if hz, ok := h.r.Health(); ok || hz.Status != "down" {
		t.Fatalf("health: %+v", hz)
	}
	if rp, _ := i.push(it); rp.Status != http.StatusServiceUnavailable || rp.str("error") != "relay_misconfigured" {
		t.Fatalf("the request: %d %s", rp.Status, rp.Raw)
	}
	if !strings.Contains(h.logs.String(), `"stopped"`) {
		t.Error("the alarm does not say that the relay stopped")
	}
}

// TestWrongClockIsNoKeyFault: tokens signed while the clock was ahead are refused, two in a row, and the relay
// stops. Once the clock is right those tokens lie in the future: the stop ends by itself with the next tick.
// A stop over a token of the past stays.
func TestWrongClockIsNoKeyFault(t *testing.T) {
	h := newHarness(t)
	i := h.register()
	d := newDevice(0xa8)
	i.activate(d)
	stop := func() {
		t.Helper()
		h.apns.refuse(http.StatusForbidden, "InvalidProviderToken", everyPush)
		for range 2 {
			h.clk.Add(31 * time.Minute)
			h.tokens.renew(t, h.clk.Now())
			i.push1(alertItem("p", d))
		}
		h.r.Tick()
		if hz, _ := h.r.Health(); hz.Status != "down" {
			t.Fatalf("two tokens refused, health %+v", hz)
		}
		h.apns.refuse(0, "", func(string, string) bool { return false })
	}
	h.clk.Add(3 * time.Hour)
	stop()
	h.clk.Add(-3 * time.Hour)
	h.tokens.renew(t, h.clk.Now())
	h.r.Tick()
	if hz, _ := h.r.Health(); hz.Status != "ok" || live(t, h)["hlp_apns_misconfigured"] != 0 {
		t.Fatalf("with the clock right again: %+v", hz)
	}
	if res := i.push1(alertItem("q", d)); res.Result != "accepted" {
		t.Fatalf("%+v", res)
	}
	stop()
	h.clk.Add(time.Hour)
	h.r.Tick()
	if hz, _ := h.r.Health(); hz.Status != "down" {
		t.Fatalf("a stop over a real fault ended by itself: %+v", hz)
	}
}
