package relay

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MBombeck/healthlog-push/internal/store"
	"github.com/MBombeck/healthlog-push/internal/wire"
)

// TestBindingProofOfPossession: a binding needs the device key; an instance that only
// knows the token cannot take it over; an old statement cannot be replayed; the device can move.
func TestBindingProofOfPossession(t *testing.T) {
	h := newHarness(t)
	a, b := h.register(), h.register()
	d := newDevice(2)
	a.activate(d)

	// B signs with its own key for the same token: a conflict, never a takeover.
	thief := newDevice(2)
	rp := b.bind(thief)
	if rp.Status != 409 || rp.str("error") != "binding_conflict" || rp.str("reason") != "challenge_sent" {
		t.Fatalf("conflict: %d %s", rp.Status, rp.Raw)
	}
	if h.bindingOwner(d) != a.id {
		t.Fatal("binding moved without proof")
	}
	// B replays A's statement: the instance id is signed, so it fails.
	stmt := d.bindBody(a.id, h.clk.Now().Unix())
	if rp := b.do(http.MethodPost, "/v1/bindings", stmt); rp.Status != 403 {
		t.Fatalf("replayed statement: %d %s", rp.Status, rp.Raw)
	}
	// Unsigned or wrongly signed statement.
	bad := d.bindBody(b.id, h.clk.Now().Unix())
	bad.Signature = wire.EncodeB64(make([]byte, 64))
	if rp := b.do(http.MethodPost, "/v1/bindings", bad); rp.Status != 403 {
		t.Fatalf("bad signature: %d", rp.Status)
	}
	// The device moves to B with a higher seq; A now gets binding_unknown.
	if rp := b.bind(d); rp.Status != 201 {
		t.Fatalf("move: %d %s", rp.Status, rp.Raw)
	}
	if res := a.push1(alertItem("after-move", d)); res.Status != 404 || res.Error != "binding_unknown" {
		t.Fatalf("old instance after move: %+v", res)
	}
	// An older statement (lower seq) is refused.
	d.seq -= 5
	if rp := a.bind(d); rp.Status != 403 {
		t.Fatalf("lower seq: %d", rp.Status)
	}
}

// TestUniformAnswers: an unknown token and a token bound elsewhere look the same.
func TestUniformAnswers(t *testing.T) {
	h := newHarness(t)
	a, b := h.register(), h.register()
	d := newDevice(3)
	a.activate(d)
	r1 := b.push1(alertItem("x", d))
	r2 := b.push1(alertItem("y", newDevice(4)))
	if r1.Status != 404 || r2.Status != 404 || r1.Error != r2.Error || r1.Error != "binding_unknown" {
		t.Fatalf("not uniform: %+v %+v", r1, r2)
	}
	// Deleting a binding the instance does not hold answers the same as deleting one it does.
	if rp := b.do(http.MethodDelete, "/v1/bindings", map[string]string{"token": d.hex()}); rp.Status != 204 {
		t.Fatal(rp.Status)
	}
	if h.bindingOwner(d) != a.id {
		t.Fatal("foreign delete removed the binding")
	}
}

// TestChallengeFlow: the conflicting key wins only by answering the challenge push.
func TestChallengeFlow(t *testing.T) {
	h := newHarness(t)
	a, b := h.register(), h.register()
	d := newDevice(5)
	a.activate(d)
	restored := newDevice(5) // same token, new key (restored app) registering with B
	if rp := b.bind(restored); rp.Status != 409 {
		t.Fatalf("conflict: %d", rp.Status)
	}
	time.Sleep(200 * time.Millisecond)
	var ch string
	for _, r := range h.apns.requests() {
		if strings.Contains(r.Body, `"c":"`) {
			if r.Header.Get("apns-push-type") != "background" {
				t.Errorf("challenge push type %s", r.Header.Get("apns-push-type"))
			}
			var p struct {
				C string `json:"c"`
			}
			_ = json.Unmarshal([]byte(r.Body), &p)
			ch = p.C
		}
	}
	if ch == "" {
		t.Fatal("no challenge push sent")
	}
	if rp := d.answer(h, ch); rp.Status != 403 {
		t.Fatalf("answer with the old key: %d", rp.Status)
	}
	if rp := restored.answer(h, ch); rp.Status != 200 {
		t.Fatalf("answer: %d %s", rp.Status, rp.Raw)
	}
	if h.bindingOwner(d) != b.id {
		t.Fatal("binding did not move after a valid answer")
	}
	if rp := restored.answer(h, ch); rp.Status != 403 {
		t.Fatal("challenge usable twice")
	}
	// One challenge per token, instance and day: a wakes the device once (b's challenge does not count
	// against a), the second attempt the same day is refused.
	if rp := a.bind(newDevice(5)); rp.Status != 409 || rp.str("reason") != "challenge_sent" {
		t.Fatalf("first challenge of another instance: %d %s", rp.Status, rp.Raw)
	}
	if rp := a.bind(newDevice(5)); rp.Status != 409 || rp.str("reason") != "challenge_quota" {
		t.Fatalf("second challenge same day: %d %s", rp.Status, rp.Raw)
	}
}

func TestConflictFallbackAfterSevenQuietDays(t *testing.T) {
	h := newHarness(t)
	a := h.register()
	d := newDevice(6)
	a.activate(d)
	h.clk.Add(8 * 24 * time.Hour)
	// The holding instance may replace its own silent binding with a new key (restored app).
	restored := newDevice(6)
	if rp := a.bind(restored); rp.Status != 200 {
		t.Fatalf("holder after 8 quiet days: %d %s", rp.Status, rp.Raw)
	}
	if rp := h.selfRead(restored); rp.Status != 200 {
		t.Fatal("the new key does not hold the binding")
	}
}

// TestFormerInstanceCannotTakeOverASilentBinding: a device moved from A to B; B stays silent for eight days.
// A knows the token and signs with a key of its own: that is a conflict that needs the device's challenge
// answer, never a direct takeover.
func TestFormerInstanceCannotTakeOverASilentBinding(t *testing.T) {
	h := newHarness(t)
	a, b := h.register(), h.register()
	d := newDevice(7)
	a.activate(d)
	if rp := b.bind(d); rp.Status != 201 {
		t.Fatalf("move: %d", rp.Status)
	}
	b.push1(alertItem("b1", d))
	h.clk.Add(8 * 24 * time.Hour)
	if rp := a.bind(newDevice(7)); rp.Status != 409 {
		t.Fatalf("former instance after 8 quiet days: %d %s", rp.Status, rp.Raw)
	}
	if h.bindingOwner(d) != b.id {
		t.Fatal("binding taken over")
	}
}

// TestDirectOptOut: only the device key can opt out, it works without
// the instance, and the pair stays blocked.
func TestDirectOptOut(t *testing.T) {
	h := newHarness(t)
	a, b := h.register(), h.register()
	d := newDevice(7)
	a.activate(d)
	if rp := h.unbindSelf(d, a.key, a.id); rp.Status != 404 {
		t.Fatalf("opt-out with the instance key: %d", rp.Status)
	}
	if rp := h.unbindSelf(d, d.key, b.id); rp.Status != 404 {
		t.Fatalf("opt-out naming another instance: %d", rp.Status)
	}
	if rp := h.unbindSelf(d, d.key, a.id); rp.Status != 204 {
		t.Fatalf("opt-out: %d %s", rp.Status, rp.Raw)
	}
	if h.state(d) != "" {
		t.Fatal("binding still present")
	}
	if rp := a.do(http.MethodPost, "/v1/bindings", d.heldBody(a.id, h.clk.Now().Unix())); rp.Status != 403 || rp.str("error") != "binding_refused" {
		t.Fatalf("blocked pair rebind: %d %s", rp.Status, rp.Raw)
	}
	if rp := b.bind(d); rp.Status != 201 {
		t.Fatalf("another instance after opt-out: %d", rp.Status)
	}
	if sr := h.selfRead(newDevice(99)); sr.Status != 404 {
		t.Fatalf("self read of an unknown token: %d", sr.Status)
	}
}

// TestOptOutReturnNeedsTheDevice: after a direct opt-out only a statement by the same binding key with a
// higher seq than the binding that left binds the pair again. The statement the instance still holds,
// another key, and a block restored without its key all stay refused.
func TestOptOutReturnNeedsTheDevice(t *testing.T) {
	h := newHarness(t)
	a := h.register()
	d := newDevice(8)
	a.activate(d)
	h.clk.Add(time.Second)
	if rp := h.unbindSelf(d, d.key, a.id); rp.Status != 204 {
		t.Fatalf("opt-out: %d %s", rp.Status, rp.Raw)
	}
	if rp := a.do(http.MethodPost, "/v1/bindings", d.heldBody(a.id, h.clk.Now().Unix())); rp.Status != 403 || rp.str("error") != "binding_refused" {
		t.Fatalf("statement of the binding that left: %d %s", rp.Status, rp.Raw)
	}
	other := newDevice(8)
	other.seq = d.seq + 5
	h.clk.Add(time.Second)
	if rp := a.bind(other); rp.Status != 403 {
		t.Fatalf("another key returned the pair: %d %s", rp.Status, rp.Raw)
	}
	if rp := a.bind(d); rp.Status != 201 || rp.str("state") != "provisional" {
		t.Fatalf("device return: %d %s", rp.Status, rp.Raw)
	}
	if h.bindingOwner(d) != a.id {
		t.Fatal("binding not restored")
	}
	// Leaving again blocks again, and the return statement does not work twice.
	again := d.heldBody(a.id, h.clk.Now().Unix())
	h.clk.Add(time.Second)
	if rp := h.unbindSelf(d, d.key, a.id); rp.Status != 204 {
		t.Fatalf("second opt-out: %d", rp.Status)
	}
	if rp := a.do(http.MethodPost, "/v1/bindings", again); rp.Status != 403 {
		t.Fatalf("return statement after the second opt-out: %d", rp.Status)
	}
}

func TestSandboxRefusedWhenNotServed(t *testing.T) {
	h := newHarness(t)
	i := h.register()
	d := newDevice(23)
	bb := d.bindBody(i.id, h.clk.Now().Unix())
	bb.Env = "sandbox"
	if rp := i.do(http.MethodPost, "/v1/bindings", bb); rp.Status != 422 || rp.str("error") != "env_unsupported" {
		t.Fatalf("sandbox: %d %s", rp.Status, rp.Raw)
	}
}

// TestBindAfterInstanceDeletion: a binding request that authenticated just before its instance was
// deleted leaves no orphan binding.
func TestBindAfterInstanceDeletion(t *testing.T) {
	h := newHarness(t)
	i := h.register()
	d := newDevice(0x33)
	h.r.mu.Lock()
	s := h.r.instances[i.id]
	h.r.dropInstanceLocked(i.id)
	b, err := wire.ParseBind(mustJSON(d.bindBody(i.id, h.clk.Now().Unix())), host, i.id, h.clk.Now().Unix())
	if err != nil {
		h.r.mu.Unlock()
		t.Fatal(err)
	}
	status, _, e := h.r.bindLocked(s, b, h.clk.Now())
	h.r.mu.Unlock()
	if e == nil || status != http.StatusUnauthorized || h.state(d) != "" {
		t.Fatalf("orphan binding: %d %+v %q", status, e, h.state(d))
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// TestOptOutHoldsAgainstANewInstance: after the device opted out of A, the operator of A registers a second
// instance and binds the token with a key it made up. The token stays pinned to the device's key, so that
// is a conflict which only the device can resolve; the device itself may still move to another instance.
func TestOptOutHoldsAgainstANewInstance(t *testing.T) {
	h := newHarness(t)
	a := h.register()
	d := newDevice(0x71)
	a.activate(d)
	if rp := h.unbindSelf(d, d.key, a.id); rp.Status != 204 {
		t.Fatal(rp.Status)
	}
	second := h.register()
	if rp := second.bind(newDevice(0x71)); rp.Status != 409 || rp.str("error") != "binding_conflict" {
		t.Fatalf("self-made key on a new instance: %d %s", rp.Status, rp.Raw)
	}
	if h.bindingOwner(d) != "" {
		t.Fatal("token bound by the operator's second instance")
	}
	if rp := h.register().bind(d); rp.Status != 201 {
		t.Fatalf("the device's own key on another instance: %d", rp.Status)
	}
}

// TestWithheldStatementCannotLiftOptOut: the device signed a newer binding statement for A, A kept it back,
// the device opted out. Presenting the kept statement afterwards must not lift the opt-out.
func TestWithheldStatementCannotLiftOptOut(t *testing.T) {
	h := newHarness(t)
	a := h.register()
	d := newDevice(0x72)
	a.activate(d)
	h.clk.Add(time.Minute)
	withheld := d.bindBody(a.id, h.clk.Now().Unix())
	h.clk.Add(time.Minute)
	if rp := h.unbindSelf(d, d.key, a.id); rp.Status != 204 {
		t.Fatal(rp.Status)
	}
	h.clk.Add(time.Minute)
	if rp := a.do(http.MethodPost, "/v1/bindings", withheld); rp.Status != 403 {
		t.Fatalf("withheld statement lifted the opt-out: %d %s", rp.Status, rp.Raw)
	}
}

// TestRebindStartsTheSoftInvalidCountOver: a device that renews a binding Apple called invalid gets its next push
// at once. If Apple accepts it, the binding is active. If Apple refuses it, that counts as the first such answer:
// no more pushes that day, and only a refusal on a later day deletes the binding.
func TestRebindStartsTheSoftInvalidCountOver(t *testing.T) {
	h := newHarness(t)
	i := h.register()
	good, bad := newDevice(0x91), newDevice(0x93)
	i.activate(good)
	i.activate(bad)
	refuse := func(string, apnsReq) (int, string) { return 400, "BadDeviceToken" }
	h.apns.setAnswer(refuse)
	for n, d := range []*device{good, bad} {
		if res := i.push1(alertItem("first"+strconv.Itoa(n), d)); res.Result != "soft_invalid" {
			t.Fatalf("first: %+v", res)
		}
	}
	h.clk.Add(time.Second)
	for _, d := range []*device{good, bad} {
		if rp := i.bind(d); rp.Status != http.StatusOK {
			t.Fatalf("rebind: %d %s", rp.Status, rp.Raw)
		}
	}
	h.apns.setAnswer(func(string, apnsReq) (int, string) { return 200, "" })
	if res := i.push1(alertItem("ok", good)); res.Result != "accepted" || h.state(good) != store.StateActive {
		t.Errorf("accepted after the rebind: %+v, binding %q", res, h.state(good))
	}
	h.apns.setAnswer(refuse)
	if res := i.push1(alertItem("a2", bad)); res.Result != "soft_invalid" || h.state(bad) != store.StateSoftInvalid {
		t.Errorf("refused after the rebind: %+v, binding %q", res, h.state(bad))
	}
	if res := i.push1(alertItem("a3", bad)); res.Error != "binding_quota" {
		t.Errorf("another push on the day of the refusal: %+v", res)
	}
	h.clk.Add(24 * time.Hour)
	if res := i.push1(alertItem("a4", bad)); res.Result != "soft_invalid" || h.state(bad) != "" {
		t.Errorf("refused on a later day: %+v, binding %q", res, h.state(bad))
	}
}

// TestOptOutStatementWorksOnce: whoever read an opt-out on its way cannot end the binding the device made
// afterwards with the same statement.
func TestOptOutStatementWorksOnce(t *testing.T) {
	h := newHarness(t)
	i := h.register()
	d := newDevice(0x92)
	i.activate(d)
	iat := h.clk.Now().Unix()
	tag := wire.TokenTag(d.token)
	b, _ := json.Marshal(map[string]any{"token": d.hex(), "bindingKey": wire.EncodeB64(ed25519.PublicKey(d.key[32:])),
		"statement": map[string]any{"instanceId": i.id, "tokenTag": hex.EncodeToString(tag), "iat": iat},
		"signature": wire.EncodeB64(ed25519.Sign(d.key, []byte(wire.UnbindText(host, i.id, tag, iat))))})
	leave := func() int {
		req, _ := http.NewRequest(http.MethodDelete, h.srv.URL+"/v1/bindings/self", bytes.NewReader(b))
		return h.send(req, "").Status
	}
	if got := leave(); got != http.StatusNoContent {
		t.Fatalf("opt-out: %d", got)
	}
	h.clk.Add(time.Minute)
	if rp := i.bind(d); rp.Status != http.StatusCreated {
		t.Fatalf("return: %d %s", rp.Status, rp.Raw)
	}
	if got := leave(); got != http.StatusNotFound {
		t.Errorf("the used opt-out is answered with %d", got)
	}
	if h.state(d) == "" {
		t.Error("the used opt-out ended the new binding")
	}
	if rp := h.unbindSelf(d, d.key, i.id); rp.Status != http.StatusNoContent {
		t.Errorf("a new opt-out: %d", rp.Status)
	}
}
