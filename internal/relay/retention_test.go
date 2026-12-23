package relay

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MBombeck/healthlog-push/internal/store"
)

const oneDay = 24 * time.Hour

// dailyAfter moves the clock by n days and runs the daily work as on a relay that ran on each of them.
func (h *harness) dailyAfter(n int) {
	h.clk.Add(time.Duration(n) * oneDay)
	yesterday := store.Day(h.clk.Now()) - 1
	h.r.mu.Lock()
	h.r.control.DailyDay, h.r.control.RetentionDay = yesterday, yesterday
	h.r.mu.Unlock()
	h.r.Daily()
}

// kept is a relay with one of everything the daily run deletes in the end.
type kept struct {
	h                     *harness
	active, waiting       *device // an active and a provisional binding
	gone, blocked         *device // one that opted out, one under an operator block
	home, silent, revoked *instance
}

func newKept(t *testing.T) *kept {
	h := newHarness(t)
	k := &kept{h: h, active: newDevice(0xb1), waiting: newDevice(0xb2), gone: newDevice(0xb3), blocked: newDevice(0xb4)}
	k.home, k.silent, k.revoked = h.register(), h.register(), h.register()
	k.home.activate(k.active)
	k.home.activate(k.gone)
	if rp := h.unbindSelf(k.gone, k.gone.key, k.home.id); rp.Status != http.StatusNoContent {
		t.Fatalf("opt-out: %d", rp.Status)
	}
	if err := h.r.BlockToken(k.blocked.hex(), "", false); err != nil {
		t.Fatal(err)
	}
	if err := h.r.Revoke(k.revoked.id, "abuse"); err != nil {
		t.Fatal(err)
	}
	h.r.Daily()
	h.clk.Add(oneDay)
	h.r.Daily()
	if rp := k.home.bind(k.waiting); rp.Status != http.StatusCreated {
		t.Fatalf("bind: %d", rp.Status)
	}
	return k
}

// check fails when anything is missing, from the relay or from the export.
func (k *kept) check(t *testing.T, when string) {
	t.Helper()
	if k.h.state(k.active) == "" || k.h.state(k.waiting) == "" {
		t.Errorf("%s: a binding is gone", when)
	}
	for _, i := range []*instance{k.home, k.silent, k.revoked} {
		if _, err := k.h.r.Instance(i.id); err != nil {
			t.Errorf("%s: an instance is gone", when)
		}
	}
	if bs, err := k.h.st.Bindings(); err != nil || len(bs) != 2 {
		t.Errorf("%s: %d bindings in the store, want 2 (%v)", when, len(bs), err)
	}
	raw, err := os.ReadFile(filepath.Join(k.h.dir, "registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ex store.Export
	if err := json.Unmarshal(raw, &ex); err != nil {
		t.Fatal(err)
	}
	if len(ex.Instances) != 3 || len(ex.BlockedPairs) != 1 || len(ex.BlockedTokens) != 1 || len(ex.OptOutPins) != 1 {
		t.Errorf("%s: the export lost something: %d instances, %d pairs, %d tokens, %d pins", when,
			len(ex.Instances), len(ex.BlockedPairs), len(ex.BlockedTokens), len(ex.OptOutPins))
	}
}

func (k *kept) jumps() int { return strings.Count(k.h.logs.String(), "relay.clock_jumped") }

// TestClockJumpDeletesNothing: a host that starts before its time is set, or a wrong time server, moves the
// clock by days or by a year. The daily run, at the jump, at every restart while the clock is wrong and once
// it is right again, deletes no binding, no instance and no block, writes no export without them, and logs
// each jump. Requests are left out: a server follows the relay's clock by up to a day and is served then.
func TestClockJumpDeletesNothing(t *testing.T) {
	for _, days := range []int{3, 35, 98, 400, -400} {
		k := newKept(t)
		jump := time.Duration(days) * oneDay
		if n := k.jumps(); n != 0 {
			t.Fatalf("%d jumps logged on a running relay", n)
		}
		k.h.clk.Add(jump)
		k.h.r.Tick() // finds the day changed and runs the daily work
		k.check(t, "at the jump")
		for range 5 {
			restarted, err := New(k.h.r.cfg, k.h.st, k.h.r.sender)
			if err != nil {
				t.Fatal(err)
			}
			restarted.Daily()
			restarted.Close()
		}
		k.h.r.Daily()
		k.check(t, "after restarts with the wrong clock")
		if n := k.jumps(); n != 1 {
			t.Errorf("%+d days: %d jumps logged, want 1", days, n)
		}
		k.h.clk.Add(-jump)
		k.h.r.Tick()
		k.check(t, "with the clock right again")
		if n := k.jumps(); n != 2 {
			t.Errorf("%+d days: %d jumps logged after the way back, want 2", days, n)
		}
		// From here the retention is what it always was: the provisional binding goes after two full days.
		for range 2 {
			k.h.clk.Add(oneDay)
			k.h.r.Daily()
		}
		k.check(t, "two days later")
		k.h.clk.Add(oneDay)
		k.h.r.Daily()
		if k.h.state(k.waiting) != "" || k.h.state(k.active) == "" {
			t.Errorf("%+d days: retention did not go on: provisional %q, active %q", days, k.h.state(k.waiting), k.h.state(k.active))
		}
	}
}

// TestRetentionCountsTheDaysTheRelayRan: a relay that was off for longer than the retention does not start
// by deleting what was fine when it stopped. The days it missed count twice as fast as they come, so the
// retention is back on the calendar as many days later as it had missed.
func TestRetentionCountsTheDaysTheRelayRan(t *testing.T) {
	k := newKept(t)
	k.h.clk.Add(20 * oneDay)
	k.h.r.Daily()
	k.check(t, "after 20 days off")
	behind := func() int {
		k.h.r.mu.Lock()
		defer k.h.r.mu.Unlock()
		return store.Day(k.h.clk.Now()) - k.h.r.control.RetentionDay
	}
	if n := behind(); n != 20 {
		t.Fatalf("retention %d days behind after 20 days off", n)
	}
	for range 20 {
		k.h.clk.Add(oneDay)
		k.h.r.Daily()
	}
	if n := behind(); n != 0 {
		t.Fatalf("retention still %d days behind after 20 daily runs", n)
	}
	if n := k.jumps(); n != 1 {
		t.Fatalf("%d jumps logged, want 1", n)
	}
	if k.h.state(k.waiting) != "" {
		t.Fatal("provisional binding kept for 40 days")
	}
}

// TestClockSetBackOverMidnight: the daily run comes seconds after midnight, and a time server then sets the
// clock back by a few seconds. That is a day less without anything being wrong: no alarm, and the retention
// goes on the next day.
func TestClockSetBackOverMidnight(t *testing.T) {
	k := newKept(t)
	day := func() int { k.h.r.mu.Lock(); defer k.h.r.mu.Unlock(); return k.h.r.control.RetentionDay }
	for _, step := range []int{-1, 1, 1} {
		k.h.clk.Add(time.Duration(step) * oneDay)
		k.h.r.Daily()
		k.check(t, "after a step")
	}
	if n := k.jumps(); n != 0 {
		t.Errorf("%d jumps logged, want none", n)
	}
	if want := store.Day(k.h.clk.Now()); day() != want {
		t.Errorf("retention at day %d, want %d", day(), want)
	}
}

// TestPromotionAroundAJump: the promotion rules count days as well, so they rest in the run that finds the
// clock somewhere else, and in its repetitions by restarts. After an outage they go on the next day and do
// not wait until the retention has caught up.
func TestPromotionAroundAJump(t *testing.T) {
	tier := func(h *harness, i *instance) string {
		info, err := h.r.Instance(i.id)
		if err != nil {
			t.Fatal(err)
		}
		return info.Tier
	}
	h := newHarness(t)
	i := h.register()
	i.activate(newDevice(0xb6))
	h.r.Daily()
	h.clk.Add(20 * oneDay)
	for range 3 {
		h.r.Daily()
		if tier(h, i) != store.TierProbation {
			t.Fatal("promoted by a clock that had just jumped")
		}
	}
	h.clk.Add(oneDay)
	h.r.Daily()
	if tier(h, i) != store.TierStandard {
		t.Fatal("not promoted on the second day after an outage")
	}
}

// TestSummaryLineEveryTick: the ticker comes a little early or late, and a line has to follow every tick all the
// same, or it says "minute" and covers two.
func TestSummaryLineEveryTick(t *testing.T) {
	h := newHarness(t)
	for range fewInstances {
		h.register()
	}
	before := strings.Count(h.logs.String(), `"relay.summary"`)
	for n := range 10 {
		h.clk.Add(time.Minute + []time.Duration{-100, 100}[n%2]*time.Millisecond)
		h.r.Tick()
	}
	if got := strings.Count(h.logs.String(), `"relay.summary"`) - before; got != 10 {
		t.Fatalf("%d lines in 10 ticks:\n%s", got, h.logs)
	}
}

// TestUnsuspendedStartsProbationAnew: an instance that was suspended serves its seven days again, however long
// ago it registered.
func TestUnsuspendedStartsProbationAnew(t *testing.T) {
	h := newHarness(t)
	i := h.register()
	i.activate(newDevice(0xb5))
	tier := func() string {
		in, err := h.r.Instance(i.id)
		if err != nil {
			t.Fatal(err)
		}
		return in.Tier
	}
	h.dailyAfter(8)
	if tier() != store.TierStandard {
		t.Fatalf("tier %s after 8 days", tier())
	}
	if err := h.r.Suspend(i.id, "spam"); err != nil {
		t.Fatal(err)
	}
	if err := h.r.Unsuspend(i.id); err != nil {
		t.Fatal(err)
	}
	for _, days := range []int{0, 1, 5} {
		h.dailyAfter(days)
		if tier() != store.TierProbation {
			t.Fatalf("promoted within a week of the suspension (%d more days)", days)
		}
	}
	h.dailyAfter(1)
	if tier() != store.TierStandard {
		t.Fatal("not promoted after a week")
	}
}
