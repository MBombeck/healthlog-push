package relay

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/MBombeck/healthlog-push/internal/wire"
)

// TestRefusalCodesAreDeclared: every error the code refuses a whole request with is a value of
// hlp_refusals_total that exists from the start, and there is no other. The three that tell an instance it is
// blocked share one value.
func TestRefusalCodesAreDeclared(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	literal := regexp.MustCompile(`errBody\{Error: "([a-z_]+)"|\{"error":"([a-z_]+)"\}`)
	written := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range literal.FindAllStringSubmatch(string(src), -1) {
			written[refusalLabel(m[1]+m[2])] = true
		}
	}
	if len(written) < 30 {
		t.Fatalf("found only %d error codes; the matcher is broken", len(written))
	}
	series := live(t, newHarness(t))
	for code := range written {
		if _, ok := series[`hlp_refusals_total{code="`+code+`"}`]; !ok {
			t.Errorf("a request can be refused with %s, which has no series on a fresh relay", code)
		}
	}
	var spec string
	for _, f := range []string{"../../spec/protocol.md", "../../spec/wallet.md"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		spec += string(raw)
	}
	for _, code := range refusalCodes {
		if !written[code] {
			t.Errorf("no request is ever refused with %s", code)
		}
		if code != refusalBlocked && !strings.Contains(spec, "`"+code+"`") {
			t.Errorf("the specification does not name the error %s", code)
		}
	}
	for _, code := range []string{"instance_suspended", "instance_revoked", "wallet_blocked"} {
		if slices.Contains(refusalCodes, code) {
			t.Errorf("%s has a series of its own: it would show when a blocked instance comes back", code)
		}
	}
}

// TestRefusalsAreCountedByCode: a refused request raises exactly the counter of its error, whoever refuses it
// and wherever: before the handler, at the signature, in the handler. An answer is no refusal.
func TestRefusalsAreCountedByCode(t *testing.T) {
	h := newHarness(t)
	i, blocked := h.register(), h.register()
	if err := h.r.Suspend(blocked.id, "spam"); err != nil {
		t.Fatal(err)
	}
	get := func(path string) response {
		req, _ := http.NewRequest(http.MethodGet, h.srv.URL+path, http.NoBody)
		req.Header.Set("HL-Nonce", randNonce())
		return h.send(req, req.Header.Get("HL-Nonce"))
	}
	for _, c := range []struct {
		code string // empty for an answer
		do   func() response
	}{
		{"", func() response { return i.do(http.MethodGet, "/v1/status", nil) }},
		{"", func() response { return get("/healthz") }},
		{"not_found", func() response { return get("/v1/nothing") }},
		{"unknown_instance", func() response { return get("/v1/status") }},
		{"stale_timestamp", func() response {
			return i.doRaw(http.MethodGet, "/v1/status", nil, h.clk.Now().Unix()-1000, randNonce(), nil)
		}},
		{"bad_signature", func() response {
			return i.doRaw(http.MethodGet, "/v1/status", nil, h.clk.Now().Unix(), randNonce(), func(s string) string { return s + "x" })
		}},
		{"blocked", func() response { return blocked.do(http.MethodGet, "/v1/status", nil) }},
		{"invalid_item", func() response { return i.do(http.MethodPost, "/v1/push", []byte(`{}`)) }},
	} {
		before := live(t, h)
		rp := c.do()
		if (rp.str("error") != "") != (c.code != "") {
			t.Fatalf("%s: %d %s", c.code, rp.Status, rp.Raw)
		}
		after := live(t, h)
		for _, code := range refusalCodes {
			want := 0.0
			if code == c.code {
				want = 1
			}
			s := `hlp_refusals_total{code="` + code + `"}`
			if d := after[s] - before[s]; d != want {
				t.Errorf("after %q: %s rose by %g, want %g", c.code, s, d, want)
			}
		}
	}
}

// TestOversizedAnswerIsCounted: an answer over the size limit becomes 500 internal, the one refusal that does not
// go through fail, and is counted like the others.
func TestOversizedAnswerIsCounted(t *testing.T) {
	h := newHarness(t)
	before := live(t, h)
	rec := httptest.NewRecorder()
	h.r.reply(rec, httptest.NewRequest(http.MethodGet, "/v1/status", http.NoBody), http.StatusOK, strings.Repeat("x", maxResponseBytes))
	if rec.Code != http.StatusInternalServerError || rec.Body.String() != `{"error":"internal"}` {
		t.Fatalf("%d with %d bytes", rec.Code, rec.Body.Len())
	}
	grew(t, before, live(t, h), `hlp_refusals_total{code="internal"}`, 1)
}

// TestWholeRefusalsCountTheirItems: when the relay turns a push request away as a whole, each of its items
// counts in hlp_push_total under the reason, so the share of pushes that get through is not better than it is.
// The items have not been validated then: a class the relay does not know must not become a label.
func TestWholeRefusalsCountTheirItems(t *testing.T) {
	for _, c := range []struct {
		reason string
		stop   func(h *harness)
	}{
		{"maintenance", func(h *harness) { _ = h.r.SetPause("all", "all", time.Minute) }},
		{"maintenance", func(h *harness) { _ = h.r.SetPause("all", "probation", time.Minute) }},
		{"relay_misconfigured", func(h *harness) { _ = h.r.BreakerCommand("open") }},
		{"relay_misconfigured", func(h *harness) {
			h.r.mu.Lock()
			h.r.provider["production"] = providerFault{badIat: 1, stopped: true}
			h.r.mu.Unlock()
		}},
	} {
		h := newHarness(t)
		i, d := h.register(), newDevice(0xd8)
		i.activate(d)
		c.stop(h)
		before := live(t, h)
		odd := alertItem("c", d)
		odd.Class = wire.Class("somebody")
		if rp, _ := i.push(alertItem("a", d), silentItem("b", d), odd); rp.Status != http.StatusServiceUnavailable || rp.str("error") != c.reason {
			t.Fatalf("%d %s", rp.Status, rp.Raw)
		}
		after := live(t, h)
		for _, class := range []string{"alert", "silent", "unknown"} {
			s := `hlp_push_total{class="` + class + `",result="` + c.reason + `"}`
			if d := after[s] - before[s]; d != 1 {
				t.Errorf("%s rose by %g, want 1", s, d)
			}
		}
		for s := range after {
			if strings.Contains(s, "somebody") {
				t.Errorf("a class from a request became a label: %s", s)
			}
		}
	}
}
