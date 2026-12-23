package apns

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// stallProxy forwards TCP between the client and a server. While frozen it drops everything the server
// sends, so the connection stays open but HTTP/2 goes silent, including PING acknowledgements.
type stallProxy struct {
	ln             net.Listener
	frozen         atomic.Bool
	opened, closed atomic.Int32
}

func newStallProxy(t *testing.T, target string) *stallProxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &stallProxy{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.opened.Add(1)
			s, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			go func() { // server to client, dropped while frozen
				buf := make([]byte, 32<<10)
				for {
					n, err := s.Read(buf)
					if n > 0 && !p.frozen.Load() {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
			go func() { // client to server; ends when the client closes the connection
				_, _ = io.Copy(s, c)
				p.closed.Add(1)
				_ = s.Close()
				_ = c.Close()
			}()
		}
	}()
	return p
}

func pingTestClient(t *testing.T) (*Client, *stallProxy) {
	srv := newConnServer(t, 0, nil)
	p := newStallProxy(t, srv.Listener.Addr().String())
	c := srv.client()
	c.Transport, c.BaseURL = newTransport(testRoots(srv.Server), 100*time.Millisecond, 100*time.Millisecond), "https://"+p.ln.Addr().String()
	return c, p
}

func pushThrough(t *testing.T, c *Client) {
	t.Helper()
	if r := c.Send(context.Background(), somePush()); r.Outcome != Accepted {
		t.Fatalf("send: %+v", r)
	}
}

// TestUnansweredPingDropsConnection: an idle connection whose PING goes unanswered is closed by the client,
// and the next request opens a new one instead of waiting on the dead one.
func TestUnansweredPingDropsConnection(t *testing.T) {
	c, p := pingTestClient(t)
	pushThrough(t, c)
	p.frozen.Store(true)
	deadline := time.Now().Add(3 * time.Second)
	for p.closed.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the client kept a connection whose PING was not answered")
		}
		time.Sleep(10 * time.Millisecond)
	}
	p.frozen.Store(false)
	pushThrough(t, c)
	if n := p.opened.Load(); n != 2 {
		t.Fatalf("%d connections opened, want 2", n)
	}
}

// TestAnsweredPingKeepsConnection: a healthy idle connection answers its PINGs and is reused.
func TestAnsweredPingKeepsConnection(t *testing.T) {
	c, p := pingTestClient(t)
	pushThrough(t, c)
	time.Sleep(600 * time.Millisecond) // several ping intervals
	pushThrough(t, c)
	if o, cl := p.opened.Load(), p.closed.Load(); o != 1 || cl != 0 {
		t.Fatalf("opened %d, closed %d; want the one connection kept", o, cl)
	}
}

func TestPingSettings(t *testing.T) {
	h2 := NewTransport(nil).HTTP2
	if h2.SendPingTimeout != PingAfterIdle || h2.PingTimeout != PingTimeout {
		t.Fatalf("ping after %v, timeout %v", h2.SendPingTimeout, h2.PingTimeout)
	}
	if PingAfterIdle < time.Minute || PingAfterIdle > 5*time.Minute {
		t.Fatalf("PingAfterIdle %v outside 1 to 5 minutes", PingAfterIdle)
	}
}
