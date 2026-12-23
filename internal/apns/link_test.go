package apns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	randv2 "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MBombeck/healthlog-push/internal/signer"
	"github.com/MBombeck/healthlog-push/internal/wire"
)

// simClock is the clock the signer, the token reader, the client and Apple share in a simulation.
type simClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *simClock) now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *simClock) advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// appleConn is what Apple remembers about one connection: the tokens it has seen and when the last new one
// came.
type appleConn struct {
	seen    map[string]bool
	lastNew time.Time
}

// apple is a push host that enforces Apple's two rules for provider tokens ("Establishing a token-based
// connection to APNs"): none older than an hour, and on one connection no second new one within 20 minutes.
type apple struct {
	srv   *httptest.Server
	clk   *simClock
	mu    sync.Mutex
	conns map[string]*appleConn
	// first is when each token was first seen on any connection, closest the shortest time between two of
	// those: Apple's text speaks of one connection, so this is stricter than its rule.
	first   map[string]time.Time
	last    time.Time
	closest time.Duration
	// answer, when set, replaces the answer to a request that broke neither rule.
	answer func(token string) (int, string)
	tokens []string // the tokens in the order Apple first saw them
	broken []string // every rule broken
	oldest time.Duration
	pushes int
}

func newApple(t *testing.T, clk *simClock) *apple {
	a := &apple{clk: clk, conns: map[string]*appleConn{}, first: map[string]time.Time{}, closest: time.Hour}
	a.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, reason := a.receive(r.RemoteAddr, strings.TrimPrefix(r.Header.Get("authorization"), "bearer "))
		w.WriteHeader(status)
		if reason != "" {
			_, _ = io.WriteString(w, `{"reason":"`+reason+`"}`)
		}
	}))
	a.srv.EnableHTTP2 = true
	a.srv.StartTLS()
	t.Cleanup(a.srv.Close)
	return a
}

func (a *apple) receive(conn, token string) (int, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.clk.now()
	a.pushes++
	iat, err := wire.JWTIssuedAt(token)
	if err != nil {
		return http.StatusForbidden, "InvalidProviderToken"
	}
	age := now.Sub(time.Unix(iat, 0))
	a.oldest = max(a.oldest, age)
	if age > time.Hour {
		a.broken = append(a.broken, now.Format(time.DateTime)+": a token "+age.String()+" old")
		return http.StatusForbidden, "ExpiredProviderToken"
	}
	c := a.conns[conn]
	if c == nil {
		c = &appleConn{seen: map[string]bool{}}
		a.conns[conn] = c
	}
	if !c.seen[token] {
		if gap := now.Sub(c.lastNew); !c.lastNew.IsZero() && gap < 20*time.Minute {
			a.broken = append(a.broken, now.Format(time.DateTime)+": a new token "+gap.String()+" after the last one")
			return http.StatusTooManyRequests, "TooManyProviderTokenUpdates"
		}
		c.seen[token], c.lastNew = true, now
	}
	if _, known := a.first[token]; !known {
		if len(a.tokens) > 0 {
			a.closest = min(a.closest, now.Sub(a.last))
		}
		a.first[token], a.last = now, now
		a.tokens = append(a.tokens, token)
	}
	if a.answer != nil {
		return a.answer(token)
	}
	return http.StatusOK, ""
}

// check fails the test when Apple saw a rule broken and returns how many connections it saw.
func (a *apple) check(t *testing.T) int {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, b := range a.broken {
		t.Errorf("Apple: %s", b)
	}
	return len(a.conns)
}

func testRoots(srvs ...*httptest.Server) *tls.Config {
	pool := x509.NewCertPool()
	for _, s := range srvs {
		pool.AddCert(s.Certificate())
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

// sim is a relay's sending side with its signer, against Apple's production and sandbox hosts.
type sim struct {
	t             *testing.T
	clk           *simClock
	prod, sandbox *apple
	signer        *signer.Signer
	client        *Client
	noSigner      bool // the signer does not run
}

func newSim(t *testing.T) *sim {
	clk := &simClock{t: time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC)}
	s := &sim{t: t, clk: clk, prod: newApple(t, clk), sandbox: newApple(t, clk)}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.signer = &signer.Signer{Key: key, KeyID: "KEYID12345", TeamID: "TEAMID1234", Dir: t.TempDir(), RefreshDir: t.TempDir(), Now: clk.now}
	s.start()
	s.wait(0)
	return s
}

// start is a relay start: nothing the process before it knew is left, its connections least of all.
func (s *sim) start() {
	if s.client != nil {
		for _, l := range []*link{&s.client.production, &s.client.sandbox} {
			if l.conn != nil && l.conn.http != nil {
				_ = l.conn.http.Close()
			}
		}
	}
	s.client = &Client{Transport: NewTransport(testRoots(s.prod.srv, s.sandbox.srv)), BaseURL: s.prod.srv.URL, SandboxURL: s.sandbox.srv.URL,
		Topic: "t", Now: s.clk.now, Tokens: &FileTokens{Dir: s.signer.Dir, RefreshDir: s.signer.RefreshDir, Now: s.clk.now}}
}

// wait lets d pass, with the signer polling every ten seconds as in service.
func (s *sim) wait(d time.Duration) {
	s.t.Helper()
	for {
		if !s.noSigner {
			if _, err := s.signer.Step(); err != nil {
				s.t.Fatal(err)
			}
		}
		if d <= 0 {
			return
		}
		step := min(d, signer.PollInterval)
		s.clk.advance(step)
		d -= step
	}
}

func (s *sim) push(sandbox bool) Result {
	return answeredSend(s.client, &Push{Token: []byte{1}, Payload: []byte("{}"), Expiration: s.clk.now(), Sandbox: sandbox})
}

// answeredSend sends until the server answers: a connection the server has just closed can fail the request
// that finds out.
func answeredSend(c *Client, p *Push) Result {
	for tries := 0; ; tries++ {
		if r := c.Send(context.Background(), p); r.Outcome != Unavailable || tries == 50 {
			return r
		}
		time.Sleep(time.Millisecond)
	}
}

// accepted sends one push that Apple must take.
func (s *sim) accepted(sandbox bool) {
	s.t.Helper()
	if r := s.push(sandbox); r.Outcome != Accepted {
		s.t.Errorf("%s: %s %s", s.clk.now().Format(time.DateTime), r.Outcome, r.Reason)
	}
}

// between is a random duration from a to b.
func between(rnd *randv2.Rand, a, b time.Duration) time.Duration {
	return a + time.Duration(rnd.Int64N(int64(b-a)))
}

// TestNoTokenChangeWithinTwentyMinutes runs the signer's schedule against thin and odd traffic for days at
// a time and lets Apple judge: every push accepted, no new token within 20 minutes of the last one on a
// connection, none older than an hour. Before the first use of a token counted, the relay sent a new token
// as soon as the signer had written it, minutes after a quiet spell had delayed the first use of the last
// one, and Apple refused it.
func TestNoTokenChangeWithinTwentyMinutes(t *testing.T) {
	const hours = 48
	cases := []struct {
		name  string
		conns int // connections Apple may see; 0 where the case itself breaks them
		// fresh marks the cases in which a new token has to follow the last one sooner, and may only do so on
		// a connection of its own: the relay knows nothing from before its start, or the last token was
		// already old when it was first used.
		fresh bool
		run   func(s *sim, rnd *randv2.Rand)
	}{
		{"two pushes an hour, one before and one after a renewal", 1, false, func(s *sim, _ *randv2.Rand) {
			// Seen in service: the first use of a token 29.5 minutes after it was written, the next token 30
			// seconds later, the next push four minutes after that, and the same again an hour later.
			s.wait(29*time.Minute + 30*time.Second)
			for range hours {
				s.accepted(false)
				s.wait(4*time.Minute + 30*time.Second)
				s.accepted(false)
				s.wait(55*time.Minute + 30*time.Second)
			}
		}},
		{"a push every few minutes", 1, false, func(s *sim, rnd *randv2.Rand) {
			for range hours * 12 {
				s.wait(between(rnd, time.Minute, 9*time.Minute))
				s.accepted(false)
			}
		}},
		{"a push every few hours", 1, false, func(s *sim, rnd *randv2.Rand) {
			for range hours {
				s.wait(between(rnd, 20*time.Minute, 5*time.Hour))
				s.accepted(false)
			}
		}},
		{"one push right before and one right after every renewal", 1, false, func(s *sim, rnd *randv2.Rand) {
			for range hours * 2 {
				s.wait(between(rnd, 28*time.Minute, 30*time.Minute))
				s.accepted(false)
				s.wait(between(rnd, 10*time.Second, 2*time.Minute))
				s.accepted(false)
			}
		}},
		{"bursts of parallel pushes", 1, false, func(s *sim, rnd *randv2.Rand) {
			for range hours {
				s.wait(between(rnd, time.Minute, 50*time.Minute))
				var wg sync.WaitGroup
				for range 20 {
					wg.Go(func() { s.accepted(false) })
				}
				wg.Wait()
			}
		}},
		{"production and sandbox", 2, false, func(s *sim, rnd *randv2.Rand) {
			for range hours * 4 {
				s.wait(between(rnd, time.Minute, 40*time.Minute))
				s.accepted(rnd.IntN(3) == 0)
			}
		}},
		{"connections that break", 0, false, func(s *sim, rnd *randv2.Rand) {
			for n := range hours * 6 {
				s.wait(between(rnd, time.Minute, 15*time.Minute))
				if n%3 == 0 {
					s.prod.srv.CloseClientConnections()
				}
				s.accepted(false)
			}
		}},
		{"relay restarts", 0, true, func(s *sim, rnd *randv2.Rand) {
			for n := range hours * 6 {
				s.wait(between(rnd, time.Minute, 15*time.Minute))
				if n%4 == 0 {
					s.start()
				}
				s.accepted(false)
			}
		}},
		{"deploys: relay and signer start over with an empty token directory", 0, true, func(s *sim, rnd *randv2.Rand) {
			for n := range hours * 6 {
				s.wait(between(rnd, time.Minute, 15*time.Minute))
				if n%10 == 9 {
					if err := os.Remove(filepath.Join(s.signer.Dir, signer.TokenFile)); err != nil {
						s.t.Fatal(err)
					}
					s.signer = &signer.Signer{Key: s.signer.Key, KeyID: "KEYID12345", TeamID: "TEAMID1234", Dir: s.signer.Dir, RefreshDir: s.signer.RefreshDir, Now: s.clk.now}
					s.start()
					s.wait(10 * time.Second)
				}
				s.accepted(false)
			}
		}},
		{"a signer that stalls for up to 24 minutes past its renewal", 0, true, func(s *sim, rnd *randv2.Rand) {
			for range hours {
				s.wait(time.Duration(rnd.IntN(30)) * time.Minute)
				s.noSigner = true
				s.wait(24 * time.Minute)
				s.accepted(false)
				s.noSigner = false
				for range 6 {
					s.wait(between(rnd, 10*time.Second, 10*time.Minute))
					s.accepted(false)
				}
			}
		}},
	}
	for n, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newSim(t)
			c.run(s, randv2.New(randv2.NewPCG(uint64(n), 2026)))
			conns := s.prod.check(t) + s.sandbox.check(t)
			if c.conns != 0 && conns != c.conns {
				t.Errorf("Apple saw %d connections, want %d: a token change must not cost one", conns, c.conns)
			}
			if closest := min(s.prod.closest, s.sandbox.closest); !c.fresh && closest < 20*time.Minute {
				t.Errorf("two new tokens within %v, counted over all connections", closest)
			}
			if len(s.prod.tokens) < hours/2 {
				t.Errorf("only %d tokens in %d hours or more: the run proves little", len(s.prod.tokens), hours)
			}
			t.Logf("%d pushes, %d tokens at least %v apart, %d connections, oldest token %v", s.prod.pushes, len(s.prod.tokens),
				s.prod.closest.Round(time.Second), conns, s.prod.oldest.Round(time.Second))
		})
	}
}

// TestSignerScheduleFitsTheHold: a token is at most one renewal period old when it is first used, so it
// always outlives the time it has to stay. If the signer's period grew, the hold would run into the age limit
// and every such change would cost a connection.
func TestSignerScheduleFitsTheHold(t *testing.T) {
	if oldest := signer.RenewEvery + signer.PollInterval + tokenReread + tokenHold; oldest >= maxTokenAge {
		t.Fatalf("a token could be %v old before it may be replaced, but is used only up to %v", oldest, maxTokenAge)
	}
	if tokenHold <= 20*time.Minute || maxTokenAge >= time.Hour {
		t.Fatalf("hold %v and age limit %v do not keep Apple's 20 and 60 minutes", tokenHold, maxTokenAge)
	}
}

// refusing makes Apple refuse one provider token with reason until the returned func is called.
func (a *apple) refusing(status int, reason string, which func(token string) bool) (stop func()) {
	set := func(f func(string) (int, string)) { a.mu.Lock(); a.answer = f; a.mu.Unlock() }
	set(func(token string) (int, string) {
		if which(token) {
			return status, reason
		}
		return http.StatusOK, ""
	})
	return func() { set(nil) }
}

// TestRefusedTokenUpdateFallsBack: when Apple refuses a new token all the same, only the push that carried it
// fails. The next one goes with the token Apple took before, on the same connection, and the new token is
// tried again once its time has come.
func TestRefusedTokenUpdateFallsBack(t *testing.T) {
	s := newSim(t)
	s.accepted(false)
	first := s.prod.tokens[0]
	s.wait(40 * time.Minute)
	stop := s.prod.refusing(http.StatusTooManyRequests, "TooManyProviderTokenUpdates", func(tok string) bool { return tok != first })
	if r := s.push(false); r.Outcome != ProviderTooMany {
		t.Fatalf("the new token: %+v", r)
	}
	for range 5 {
		s.accepted(false) // at once, with the token Apple knows
		s.wait(150 * time.Second)
	}
	stop()
	s.wait(5 * time.Minute) // the first token is 57 minutes old: past use
	s.accepted(false)
	if n := s.prod.check(t); n != 2 {
		t.Errorf("Apple saw %d connections, want 2: the first token had to go before its second hold was over", n)
	}
}

// TestRefusedTokenUpdateWithoutAnEarlierToken: right after a start there is no token to fall back to. The
// relay keeps sending, so it is back with the first push Apple takes, whenever that is.
func TestRefusedTokenUpdateWithoutAnEarlierToken(t *testing.T) {
	s := newSim(t)
	stop := s.prod.refusing(http.StatusTooManyRequests, "TooManyProviderTokenUpdates", func(string) bool { return true })
	for range 3 {
		if r := s.push(false); r.Outcome != ProviderTooMany {
			t.Fatalf("%+v", r)
		}
		s.wait(30 * time.Second)
	}
	stop()
	s.accepted(false)
	if n := s.prod.check(t); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

// TestRejectedTokenIsReplacedAtOnce: a token Apple calls expired or invalid gains nothing from its hold. As
// soon as the signer has a newer one it goes out, on a connection of its own because the old one may not
// take it yet.
func TestRejectedTokenIsReplacedAtOnce(t *testing.T) {
	for _, reason := range []string{"ExpiredProviderToken", "InvalidProviderToken"} {
		s := newSim(t)
		s.wait(29 * time.Minute)
		s.accepted(false)
		first := s.prod.tokens[0]
		s.prod.refusing(http.StatusForbidden, reason, func(tok string) bool { return tok == first })
		s.wait(2 * time.Minute) // the signer has written the next one
		if r := s.push(false); r.Reason != reason {
			t.Fatalf("%s: %+v", reason, r)
		}
		s.accepted(false)
		if n := s.prod.check(t); n != 2 {
			t.Errorf("%s: %d connections, want 2", reason, n)
		}
	}
}

// TestExpiredTokenAsksForAFreshOne: when Apple calls the newest token expired, the signer is asked for
// another, but not before the present one has had its time: that is the same rule, so a wrong clock cannot
// make the two of them send Apple a new token with every push.
func TestExpiredTokenAsksForAFreshOne(t *testing.T) {
	s := newSim(t)
	marker := filepath.Join(s.signer.RefreshDir, signer.RefreshMarker)
	asked := func() bool { _, err := os.Stat(marker); return err == nil }
	stop := s.prod.refusing(http.StatusForbidden, "ExpiredProviderToken", func(string) bool { return true })
	for range 20 {
		s.push(false)
		if asked() {
			t.Fatal("asked for a new token within 20 minutes of the last one's first use")
		}
		s.wait(time.Minute)
	}
	s.wait(time.Minute)
	s.push(false)
	if !asked() {
		t.Fatal("no refresh asked for after 21 minutes of refusals")
	}
	if n := len(s.prod.tokens); n != 1 {
		t.Fatalf("Apple saw %d tokens in 21 minutes", n)
	}
	stop()
	s.wait(signer.PollInterval) // the signer answers at its next poll
	s.accepted(false)
	if n := len(s.prod.tokens); n != 2 || s.prod.check(t) != 1 {
		t.Fatalf("%d tokens on %d connections after the refresh, want the second on the first", n, len(s.prod.conns))
	}
}

// TestUnrelatedKeyOpensAConnection: after a key change a live connection refuses the new key's token with
// UnrelatedKeyIdInToken, and Apple's documentation asks for a new connection.
func TestUnrelatedKeyOpensAConnection(t *testing.T) {
	s := newSim(t)
	s.accepted(false)
	first := s.prod.tokens[0]
	s.wait(31 * time.Minute)
	stop := s.prod.refusing(http.StatusForbidden, "UnrelatedKeyIdInToken", func(tok string) bool { return tok != first })
	if r := s.push(false); r.Outcome != ProviderInvalid {
		t.Fatalf("%+v", r)
	}
	stop()
	s.accepted(false)
	if n := s.prod.check(t); n != 2 {
		t.Fatalf("%d connections, want a second one for the new key", n)
	}
	// A connection that never took a token is not the reason, so a wrong key does not make the relay dial
	// Apple anew with every push.
	s.wait(31 * time.Minute)
	s.start()
	s.prod.refusing(http.StatusForbidden, "UnrelatedKeyIdInToken", func(string) bool { return true })
	for range 5 {
		s.push(false)
	}
	if n := s.prod.check(t); n != 3 {
		t.Fatalf("%d connections after five more refusals, want 3", n)
	}
}

// TestRefusedTokenUpdateWithAWornOutToken: Apple refuses a new token when the one before is too old to go back
// to. The connection is given up then, so the new token goes out on another one with the very next push.
func TestRefusedTokenUpdateWithAWornOutToken(t *testing.T) {
	s := newSim(t)
	s.accepted(false)
	s.wait(70 * time.Minute)
	stop := s.prod.refusing(http.StatusTooManyRequests, "TooManyProviderTokenUpdates", func(string) bool { return true })
	if r := s.push(false); r.Outcome != ProviderTooMany {
		t.Fatalf("the new token: %+v", r)
	}
	stop()
	s.accepted(false)
	if n := s.prod.check(t); n != 2 {
		t.Errorf("Apple saw %d connections, want 2", n)
	}
}

// TestLateAnswerSparesTheNewToken: Apple's refusal of a token arrives when the next one is already in use. It
// says nothing about that one, which stays, on its connection.
func TestLateAnswerSparesTheNewToken(t *testing.T) {
	now := time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC)
	first := providerToken{"first", now.Unix()}
	later := now.Add(tokenHold)
	second, third := providerToken{"second", later.Unix()}, providerToken{"third", later.Unix() + 60}
	var l link
	c, _, _ := l.join(first, now)
	if cn, tok, opens := l.join(second, later); cn != c || tok != second || opens {
		t.Fatalf("the second token did not follow on the same connection: %v %v", tok, opens)
	}
	if l.answered(c, first, &Result{Outcome: ProviderExpired}, later) {
		t.Error("a new token asked for because of the old one")
	}
	if cn, tok, _ := l.join(third, later.Add(time.Minute)); cn != c || tok != second {
		t.Fatalf("the second token was given up for the first one's refusal: %v", tok)
	}
}
