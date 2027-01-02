package relay

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/MBombeck/healthlog-push/internal/store"
)

// TestAdminChangesNothingTheStoreRefused: a command that could not be stored reports the error and is not in
// force either. Otherwise it would hold until the next restart and then be gone.
func TestAdminChangesNothingTheStoreRefused(t *testing.T) {
	h := newHarness(t)
	i, suspended := h.register(), h.register()
	for _, err := range []error{h.r.Suspend(suspended.id, "spam"), h.r.SetPause("silent", "all", time.Hour), h.r.SetNotice("planned_work", "info", 0)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	state := func() string {
		h.r.mu.Lock()
		defer h.r.mu.Unlock()
		b, _ := json.Marshal([]any{h.r.control, h.r.instances[i.id].rec, h.r.instances[suspended.id].rec})
		return string(b)
	}
	before := state()
	if err := h.st.Close(); err != nil {
		t.Fatal(err)
	}
	for name, cmd := range map[string]func() error{
		"suspend":      func() error { return h.r.Suspend(i.id, "spam") },
		"unsuspend":    func() error { return h.r.Unsuspend(suspended.id) },
		"revoke":       func() error { return h.r.Revoke(i.id, "abuse") },
		"limits":       func() error { return h.r.SetDeviceLimit(i.id, 7) },
		"wallet block": func() error { return h.r.SetWalletBlock(i.id, true) },
		"pause":        func() error { return h.r.SetPause("all", "all", time.Hour) },
		"resume":       h.r.Resume,
		"registration": func() error { return h.r.SetRegistration(RegClosed) },
		"notice":       func() error { return h.r.SetNotice("other_work", "info", 0) },
		"notice clear": func() error { return h.r.SetNotice("", "", 0) },
		"recovery":     func() error { _, err := h.r.SetRecovery(store.Day(h.clk.Now())+3, nil); return err },
		"invite": func() error {
			code, err := h.r.NewInvite()
			if code != "" {
				t.Error("a code that is not stored was given out")
			}
			return err
		},
	} {
		if cmd() == nil {
			t.Errorf("%s: no error", name)
		}
		if after := state(); after != before {
			t.Fatalf("%s is in force although it was not stored:\n%s\n%s", name, before, after)
		}
	}
}
