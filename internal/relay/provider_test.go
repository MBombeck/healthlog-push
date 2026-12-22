package relay

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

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
