package apns

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/MBombeck/healthlog-push/internal/wire"
)

func dueContentState() *wire.ContentState {
	status, format := "due", "AUTO"
	var target int64 = 1795000600
	f := false
	return &wire.ContentState{Status: &status, CountdownTarget: &target, Confirmed: &f, PendingConfirm: &f,
		IsOverdue: &f, TimeFormatRaw: &format}
}

// startAttrs returns the attributes object of a start payload built with ref.
func startAttrs(t testing.TB, ref string) map[string]any {
	t.Helper()
	var p struct {
		APS struct {
			Attributes map[string]any `json:"attributes"`
		} `json:"aps"`
	}
	b := LiveActivityStartPayload(time.Unix(1795000000, 0), ref, dueContentState())
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("payload %q: %v", b, err)
	}
	return p.APS.Attributes
}

// TestStartAttributesCarryTheStartID: a start's attributes are the version and the item's ref as `s`, and
// nothing else.
func TestStartAttributesCarryTheStartID(t *testing.T) {
	id := "las-" + strings.Repeat("A", 22)
	if a := startAttrs(t, id); len(a) != 2 || a["v"] != float64(1) || a["s"] != id {
		t.Errorf("attributes for %q: %v", id, a)
	}
	b := LiveActivityStartPayload(time.Unix(1795000000, 0), "s2", dueContentState())
	if !strings.Contains(string(b), `"attributes-type":"HealthLogDoseAttributes","attributes":{"v":1,"s":"s2"},"alert"`) {
		t.Errorf("start payload: %s", b)
	}
}
