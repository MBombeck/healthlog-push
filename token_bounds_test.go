package healthlogpush_test

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/MBombeck/healthlog-push/internal/wire"
)

// TestTokenBoundsMatchTheSpec: every document that states how long a token may be states what the parsers
// take: 64 to 512 hex characters for device and activity tokens, 64 to 200 for pass push tokens. A client built
// from the OpenAPI file used to refuse the 256 character push-to-start tokens the relay accepts.
func TestTokenBoundsMatchTheSpec(t *testing.T) {
	device := fmt.Sprintf("%d to %d characters", wire.TokenHexMin, wire.TokenHexMax)
	pass := fmt.Sprintf("%d to %d characters", wire.TokenHexMin, wire.PassTokenHexMax)
	devicePattern := fmt.Sprintf("'^([0-9A-Fa-f]{2}){%d,%d}$'", wire.TokenHexMin/2, wire.TokenHexMax/2)
	passPattern := fmt.Sprintf(`"^[0-9a-fA-F]{%d,%d}$"`, wire.TokenHexMin, wire.PassTokenHexMax)
	// What a document may say about a length in characters, and what it has to contain.
	docs := map[string][]string{
		"spec/protocol.md":    {"hex, " + device},
		"spec/statements.md":  {device},
		"spec/wallet.md":      {"<hex, " + pass + ", even length>"},
		"spec/relay-api.yaml": {device, devicePattern, passPattern},
		"docs/api.md":         {device, pass},
	}
	stated := regexp.MustCompile(`\b64 to \d+ characters|\b32 to \d+ bytes`)
	for name, want := range docs {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(string(raw), w) {
				t.Errorf("%s does not state %q", name, w)
			}
		}
		found := stated.FindAllString(string(raw), -1)
		if len(found) == 0 {
			t.Errorf("%s: no length found; the matcher is broken", name)
		}
		for _, f := range found {
			if !slices.ContainsFunc(want, func(w string) bool { return strings.Contains(w, f) }) {
				t.Errorf("%s states %q, the relay takes %q", name, f, want)
			}
		}
	}
}

// TestPassTokensFitTheirFrames: a full notify request of the longest pass tokens fits the body limit and the
// frame of the wallet socket. Raising the token length alone would make such a request fail as a whole.
func TestPassTokensFitTheirFrames(t *testing.T) {
	body := wire.WalletNotifyBody{}
	for n := range wire.WalletNotifyMax {
		body.Items = append(body.Items, wire.WalletNotifyItem{Ref: fmt.Sprintf("%064d", n), Token: strings.Repeat("a", wire.PassTokenHexMax)})
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	_, toks, err := wire.ParseWalletNotify(b)
	if err != nil {
		t.Fatalf("a full request of the longest tokens: %v", err)
	}
	if len(b) > wire.WalletBodyMax {
		t.Errorf("the body has %d bytes, the limit is %d", len(b), wire.WalletBodyMax)
	}
	f, err := json.Marshal(wire.WalletRequest{Op: wire.WalletOpNotify, Tokens: toks})
	if err != nil {
		t.Fatal(err)
	}
	if len(f) > wire.WalletFrameMax {
		t.Errorf("the frame has %d bytes, the limit is %d", len(f), wire.WalletFrameMax)
	}
	for _, n := range []int{wire.TokenHexMin - 2, wire.PassTokenHexMax - 1, wire.PassTokenHexMax + 2} {
		if _, _, err := wire.ParseWalletNotify([]byte(`{"items":[{"ref":"a","token":"` + strings.Repeat("a", n) + `"}]}`)); err == nil {
			t.Errorf("a pass token of %d characters was accepted", n)
		}
	}
}
