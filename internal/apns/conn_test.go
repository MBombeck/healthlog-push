package apns

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// connServer is an HTTP/2 server that counts its connections.
type connServer struct {
	*httptest.Server
	mu    sync.Mutex
	conns map[string]bool
}

func newConnServer(t *testing.T, streams int, handle http.HandlerFunc) *connServer {
	s := &connServer{conns: map[string]bool{}}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.conns[r.RemoteAddr] = true
		s.mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body)
		if handle != nil {
			handle(w, r)
		}
	}))
	s.EnableHTTP2 = true
	s.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: streams}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func (s *connServer) count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.conns) }

func (s *connServer) client() *Client {
	return &Client{Transport: NewTransport(testRoots(s.Server)), BaseURL: s.URL, Topic: "t", Tokens: fixedTokens{}}
}

func somePush() *Push { return &Push{Token: []byte{1}, Payload: []byte("{}"), Expiration: time.Now()} }

// waitClosed waits until the client has noticed that its production connection is closed.
func waitClosed(t *testing.T, c *Client) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); c.production.conn.http.Err() == nil; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the client did not notice the closed connection")
		}
	}
}

// TestOnConnTellsNewFromReused: the first request opens a connection, the next ones reuse it, and once it
// is closed the next one opens a new one. OnConn sees exactly that, once per request. A client without the
// hook sends all the same.
func TestOnConnTellsNewFromReused(t *testing.T) {
	srv := newConnServer(t, 0, nil)
	c := srv.client()
	var seen []bool
	send := func() {
		t.Helper()
		if r := c.Send(context.Background(), somePush()); r.Outcome != Accepted {
			t.Fatalf("send: %+v", r)
		}
	}
	send()
	c.OnConn = func(reused bool) { seen = append(seen, reused) }
	srv.CloseClientConnections()
	waitClosed(t, c)
	send()
	send()
	send()
	srv.CloseClientConnections()
	waitClosed(t, c)
	send()
	if want := []bool{false, true, true, false}; !slices.Equal(seen, want) {
		t.Fatalf("OnConn saw %v, want %v", seen, want)
	}
}

// TestOneConnectionPerHost: Apple counts token changes per connection and the relay keeps its account per
// connection, so it uses one at a time: with many pushes at once on a cold client, with more of them than the
// connection has streams (Apple allows one until it has seen a valid token), and again each time it broke.
// No push is lost on the way.
func TestOneConnectionPerHost(t *testing.T) {
	for _, streams := range []int{1, 3, 1000} {
		srv := newConnServer(t, streams, func(http.ResponseWriter, *http.Request) { time.Sleep(2 * time.Millisecond) })
		c := srv.client()
		for round := 1; round <= 3; round++ {
			start := time.Now()
			var wg sync.WaitGroup
			for range 100 {
				wg.Go(func() {
					if r := c.Send(context.Background(), somePush()); r.Outcome != Accepted {
						t.Errorf("%d streams, round %d: %+v", streams, round, r)
					}
				})
			}
			wg.Wait()
			if n := srv.count(); n != round {
				t.Errorf("%d streams: %d connections after round %d, want one per round", streams, n, round)
			}
			if d := time.Since(start); d > RequestTimeout {
				t.Errorf("%d streams, round %d took %v", streams, round, d)
			}
			srv.CloseClientConnections()
			waitClosed(t, c)
		}
	}
}

// TestClosingConnectionLosesNoPush: Apple announces that it closes a connection (GOAWAY) while a push on it
// is still unanswered. The next push goes out on a new connection at once, and the one under way is answered.
func TestClosingConnectionLosesNoPush(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	var n atomic.Int32
	srv := newConnServer(t, 0, func(w http.ResponseWriter, _ *http.Request) {
		switch n.Add(1) {
		case 2:
			close(started)
			<-finish
		case 3:
			w.Header().Set("Connection", "close") // the server's way to say GOAWAY
		}
	})
	c := srv.client()
	send := func() Outcome { return c.Send(context.Background(), somePush()).Outcome }
	if o := send(); o != Accepted {
		t.Fatal(o)
	}
	slow := make(chan Outcome, 1)
	go func() { slow <- send() }()
	<-started
	for k := range 20 {
		if o := send(); o != Accepted {
			t.Fatalf("push %d around the GOAWAY: %s", k, o)
		}
	}
	close(finish)
	if o := <-slow; o != Accepted {
		t.Fatalf("the push under way: %s", o)
	}
	if got := srv.count(); got != 2 {
		t.Fatalf("%d connections, want 2", got)
	}
}

// TestFailedOpeningReleasesEveryPush: while Apple does not answer at all, every push that waits for the
// connection fails together with the one that opens it, so a run of them costs one timeout and not one each.
// An unreachable Apple fails at once, and the next push tries again.
func TestFailedOpeningReleasesEveryPush(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var dials atomic.Int32
	hangUp := make(chan struct{})
	defer close(hangUp)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			go func() { <-hangUp; _ = conn.Close() }() // accepted, never answered
		}
	}()
	c := &Client{Transport: NewTransport(nil), BaseURL: "https://" + ln.Addr().String(), Topic: "t", Tokens: fixedTokens{}}
	start := time.Now()
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if r := c.Send(context.Background(), somePush()); r.Outcome != Unavailable {
				t.Errorf("%+v", r)
			}
		})
	}
	wg.Wait()
	if d := time.Since(start); d < RequestTimeout-time.Second || d > RequestTimeout+time.Second {
		t.Errorf("50 pushes took %v to fail, want one timeout of %v", d, RequestTimeout)
	}
	if n := dials.Load(); n != 1 {
		t.Errorf("%d dials for pushes that came together, want 1", n)
	}
	c.BaseURL = "https://127.0.0.1:1" // nothing listens there
	start = time.Now()
	for range 5 {
		if r := c.Send(context.Background(), somePush()); r.Outcome != Unavailable {
			t.Fatalf("%+v", r)
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("five refused dials took %v", d)
	}
}

// TestPushIsNeverSentTwice: Apple has received a push and the connection dies before the answer. Whether it
// was delivered is unknown, so the push fails and is not sent again: the device would show it twice.
func TestPushIsNeverSentTwice(t *testing.T) {
	var n atomic.Int32
	var srv *connServer
	srv = newConnServer(t, 0, func(_ http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 2 {
			go srv.CloseClientConnections()
			<-r.Context().Done()
		}
	})
	c := srv.client()
	if r := c.Send(context.Background(), somePush()); r.Outcome != Accepted {
		t.Fatalf("the first push: %+v", r)
	}
	if r := c.Send(context.Background(), somePush()); r.Outcome != Unavailable || n.Load() != 2 {
		t.Fatalf("the unanswered push: %+v, Apple saw %d requests, want 2", r, n.Load())
	}
}

// TestReplacedConnectionIsClosed: a connection that takes no more requests is closed once those on it are
// over, whether it was taken out of use in service or while it was being opened. Otherwise each one replaced
// would stay open and be pinged for good.
func TestReplacedConnectionIsClosed(t *testing.T) {
	t.Parallel()
	for _, opening := range []bool{false, true} {
		t.Run(map[bool]string{false: "in service", true: "while it opens"}[opening], func(t *testing.T) {
			t.Parallel()
			arrived, answer := make(chan struct{}), make(chan struct{})
			srv := newConnServer(t, 0, func(http.ResponseWriter, *http.Request) { close(arrived); <-answer })
			c := srv.client()
			sent := make(chan Result, 1)
			go func() { sent <- c.Send(context.Background(), somePush()) }()
			<-arrived
			c.production.mu.Lock()
			cn := c.production.conn
			c.production.mu.Unlock()
			if opening {
				c.production.drop(cn)
			}
			close(answer)
			if r := <-sent; r.Outcome != Accepted {
				t.Fatalf("%+v", r)
			}
			if !opening {
				c.production.drop(cn)
			}
			if cn.http.Err() != nil {
				t.Fatal("closed at once: a request on it would be lost")
			}
			for deadline := time.Now().Add(3 * RequestTimeout); cn.http.Err() == nil; time.Sleep(50 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("still open")
				}
			}
		})
	}
}
