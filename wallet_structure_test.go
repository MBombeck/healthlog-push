package healthlogpush_test

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestRSAOnlyInWalletAndCLI: the Wallet pass key is RSA; RSA code lives in internal/wallet (with its test
// PKI) and in the CLI (key generation for the CSR), nowhere in the relay.
func TestRSAOnlyInWalletAndCLI(t *testing.T) {
	seen := 0
	for _, f := range goFiles(t) {
		if slices.Contains(imports(f), "crypto/rsa") {
			seen++
			if !strings.HasPrefix(f.path, "internal/wallet/") && !strings.HasPrefix(f.path, "cmd/") {
				t.Errorf("%s imports crypto/rsa", f.path)
			}
		}
	}
	if seen < 2 {
		t.Fatalf("crypto/rsa found in %d files; matcher broken", seen)
	}
}

// TestWalletPassKeyReadOnlyByTheWalletProcess: the pass key and certificate files are named only in the
// wallet command; the relay command never opens them.
func TestWalletPassKeyReadOnlyByTheWalletProcess(t *testing.T) {
	n := 0
	for _, f := range goFiles(t) {
		if strings.Contains(f.src, "HLP_WALLET_KEY_FILE") || strings.Contains(f.src, "secrets/wallet") {
			n++
			if f.path != "cmd/healthlog-push/wallet.go" {
				t.Errorf("%s names the pass key", f.path)
			}
		}
	}
	if n != 1 {
		t.Fatalf("the pass key is named in %d files, want 1", n)
	}
}

// TestComposeKeepsTheProcessesApart: each service of the compose file has its own user and only its own secrets,
// the two that hold a key have no network, and all of them take the shared hardening. Wallet is off by default
// (a profile); the relay mounts its socket volume.
func TestComposeKeepsTheProcessesApart(t *testing.T) {
	b, err := os.ReadFile("deploy/compose/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	services := splitServices(t, string(b))
	secrets := regexp.MustCompile(`target: /run/secrets/([a-z]+)\n +read_only: true`)
	for name, want := range map[string][]string{
		"signer": {"network_mode: none", `user: "65533:65530"`},
		"wallet": {"network_mode: none", `user: "65534:65530"`, `profiles: ["wallet"]`, "target: /run/wallet", `"healthcheck", "--wallet"`},
		"relay":  {`user: "65532:65530"`, "HLP_WALLET_DIR: ${HLP_WALLET_DIR:-}", "target: /run/wallet", "target: /run/jwt\n        read_only: true"},
	} {
		s := services[name]
		for _, w := range append(want, "<<: *hardening", "no-new-privileges:true") {
			if !strings.Contains(s, w) {
				t.Errorf("service %s lacks %q", name, w)
			}
		}
		if m := secrets.FindAllStringSubmatch(s, -1); len(m) != 1 || m[0][1] != name || strings.Count(s, "/secrets/") < 2 {
			t.Errorf("service %s mounts the secrets %v, want only its own, read-only", name, m)
		}
		for other := range services {
			if other != name && strings.Contains(s, "secrets/"+other) {
				t.Errorf("service %s names the secrets of %s", name, other)
			}
		}
	}
	if len(services) != 3 || !strings.Contains(string(b), "read_only: true\n  cap_drop:\n    - ALL") {
		t.Errorf("%d services, or the shared hardening block changed", len(services))
	}
}

// TestReleaseIsSignedLast: the deployment role starts what is signed, so the release workflow signs an image, and
// moves the tag latest to it, only after the scan and the comparison of its binaries.
func TestReleaseIsSignedLast(t *testing.T) {
	b, err := os.ReadFile(".github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	signs := 0
	for _, job := range regexp.MustCompile(`(?m)^ {2}[a-z-]+:$`).Split(string(b), -1) {
		if strings.Contains(job, "cosign sign --yes") || strings.Contains(job, ":latest") {
			signs++
			if !strings.Contains(job, "needs: [image, scan, same-binary]") {
				t.Error("an image is signed or tagged latest without waiting for the scan and the comparison")
			}
		}
	}
	if signs != 1 {
		t.Errorf("%d jobs sign or tag latest, want 1", signs)
	}
}

// splitServices cuts the services section of the compose file into one text per service.
func splitServices(t *testing.T, doc string) map[string]string {
	t.Helper()
	start := strings.Index(doc, "\nservices:\n")
	end := strings.Index(doc, "\nvolumes:\n")
	if start < 0 || end < start {
		t.Fatal("compose file has no services or volumes section")
	}
	out := map[string]string{}
	name := ""
	head := regexp.MustCompile(`^ {2}([a-z-]+):$`)
	for _, line := range strings.Split(doc[start:end], "\n") {
		if m := head.FindStringSubmatch(line); m != nil {
			name = m[1]
			continue
		}
		if name != "" {
			out[name] += line + "\n"
		}
	}
	return out
}

// TestTunnelTargetIsAConstant: Apple's push host appears as a dial target only in the tunnel and in the
// APNs endpoint constants, so no configuration can make the tunnel reach anything else.
func TestTunnelTargetIsAConstant(t *testing.T) {
	n := 0
	for _, f := range goFiles(t) {
		if strings.Contains(f.src, "api.push.apple.com") {
			n++
			if f.path != "internal/relay/apnstunnel.go" && f.path != "internal/apns/apns.go" {
				t.Errorf("%s names Apple's push host", f.path)
			}
		}
	}
	if n != 2 {
		t.Fatalf("Apple's push host appears in %d files, want 2", n)
	}
	src, err := os.ReadFile("internal/relay/apnstunnel.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `const APNsHostPort = "api.push.apple.com:443"`) || !strings.Contains(string(src), `dial(dctx, "tcp", APNsHostPort)`) {
		t.Fatal("the tunnel does not dial the constant")
	}
}
