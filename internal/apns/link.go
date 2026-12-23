package apns

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

// Provider token timing (spec/protocol.md, "Provider token"). Apple takes a token for an hour and refuses a
// new one used "more than once every 20 minutes on the same connection" (TooManyProviderTokenUpdates). Both
// are counted here and nowhere else.
const (
	// tokenHold is how long a token stays in use on a connection after its first use there: Apple's 20
	// minutes and one more for the time between handing a token out and Apple seeing it.
	tokenHold = 21 * time.Minute
	// maxTokenAge is the age beyond which a token is not used, five minutes before Apple refuses it.
	maxTokenAge = 55 * time.Minute
)

// clock reads now, or the wall clock when it is nil.
func clock(now func() time.Time) time.Time {
	if now == nil {
		return time.Now()
	}
	return now()
}

// providerToken is one provider JWT with its iat.
type providerToken struct {
	jwt string
	iat int64
}

func (t providerToken) usable(now time.Time) bool {
	return t.jwt != "" && now.Unix()-t.iat <= int64(maxTokenAge/time.Second)
}

// link keeps the one connection the relay uses to an Apple host.
type link struct {
	mu   sync.Mutex
	conn *conn // the last one opened; nil before the first push
}

// conn is one connection to Apple with the provider token Apple knows on it. The signer writes a new token on
// its own schedule, whether or not a push goes out; what Apple sees is decided here. A token stays until
// tokenHold after its first use on the connection, however new the one in the signer's file is, and moves on
// to the next connection when this one breaks before that. When a token has to go sooner, because it got too
// old or Apple rejected it, the connection goes with it and the next token starts on a new one.
type conn struct {
	up   chan struct{}    // closed once Apple has answered on the connection, or opening it failed
	http *http.ClientConn // set before up is closed; nil when opening failed
	out  bool             // takes no more requests

	cur   providerToken
	since time.Time     // first use of cur on this connection
	spent bool          // Apple called cur expired or invalid
	stuck bool          // Apple's last word about cur was a refusal, and there was no earlier token to go back to
	good  providerToken // the token Apple last accepted on this connection
}

// join returns the connection for one request and the token it goes with; newest is the signer's latest one.
// opens is true for the request that has to open the connection, which send does.
func (l *link) join(newest providerToken, now time.Time) (c *conn, t providerToken, opens bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t = newest
	if c = l.conn; c != nil {
		if c.takes(newest, now) {
			return c, c.cur, false
		}
		c.drop()
		if c.holds(now) {
			t = c.cur
		}
	}
	l.conn = &conn{up: make(chan struct{}), cur: t, since: now}
	return l.conn, t, true
}

// holds reports whether the present token has to stay and can.
func (c *conn) holds(now time.Time) bool {
	return now.Sub(c.since) < tokenHold && !c.spent && c.cur.usable(now)
}

// takes settles which token the next request goes with and reports whether it can go on this connection.
func (c *conn) takes(newest providerToken, now time.Time) bool {
	switch {
	case c.out, c.http != nil && c.http.Err() != nil: // Err: closed, by Apple or for an unanswered PING
		return false
	case newest == c.cur, c.holds(now):
		return true
	case now.Sub(c.since) >= tokenHold:
		c.cur, c.since, c.spent, c.stuck = newest, now, false, false
		return true
	}
	return false
}

// drop takes the connection out of use and closes it once the requests on it are over; none takes longer
// than RequestTimeout. The caller holds the link's lock.
func (c *conn) drop() {
	if h := c.http; h != nil && !c.out {
		time.AfterFunc(2*RequestTimeout, func() { _ = h.Close() })
	}
	c.out = true
}

// errNotOpened is the result of a request that waited for another one to open the connection in vain.
var errNotOpened = errors.New("apns: no connection to Apple")

// send sends req on c. The request that opens the connection is alone on it until Apple has answered,
// because Apple allows a single stream before it has seen a valid token; the others wait for that, or fail
// with it. onConn, when set, is told once per request that got a connection whether it is a used one.
func (l *link) send(c *conn, opens bool, req *http.Request, tr *http.Transport, onConn func(reused bool)) (*http.Response, error) {
	ctx := req.Context()
	if !opens {
		select {
		case <-c.up:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if c.http == nil {
			return nil, errNotOpened
		}
		if onConn != nil {
			onConn(true)
		}
		return c.http.RoundTrip(req)
	}
	defer close(c.up)
	h, err := tr.NewClientConn(ctx, req.URL.Scheme, net.JoinHostPort(req.URL.Hostname(), req.URL.Port()))
	if err != nil {
		l.drop(c)
		return nil, err
	}
	if onConn != nil {
		onConn(false)
	}
	resp, err := h.RoundTrip(req)
	if err != nil {
		l.drop(c)
		_ = h.Close() // nobody else is on it
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	c.http = h
	if c.out { // taken out of use while it opened: there was nothing to close yet
		c.out = false
		c.drop()
	}
	return resp, nil
}

// answered applies what Apple's answer to a request on c with token t says about the token. It reports
// whether the signer should be asked for a new one ahead of its schedule: for an expired token, but only once
// it has had its time. A newer one would go out at once, on a new connection, and if the clock is wrong Apple
// calls that one expired as well: asking right away would mean a new token and a new connection with every push.
func (l *link) answered(c *conn, t providerToken, res *Result, now time.Time) (refresh bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if c != l.conn || t != c.cur { // a late answer about a token that has been replaced since
		return false
	}
	switch res.Outcome {
	case Accepted, Unregistered, SoftInvalid, DeviceThrottled:
		c.good, c.stuck = t, false
	case ProviderTooMany:
		// Apple refused the change, not the token before it: go on with that one for another tokenHold.
		// When that one is too old by then, join opens a new connection for the new token.
		if c.good != t && c.good.jwt != "" {
			c.cur, c.since = c.good, now
		} else {
			c.stuck = true
		}
	case ProviderExpired, ProviderInvalid:
		c.spent, c.stuck = true, true
		refresh = res.Outcome == ProviderExpired && now.Sub(c.since) >= tokenHold
		// "To use this token, open a new connection." Only where this one took another key's token before.
		if res.Reason == reasonUnrelatedKey && c.good.jwt != "" {
			c.drop()
		}
	}
	return refresh
}

// TokenUse is what the client knows about the provider token of one Apple host.
type TokenUse struct {
	Issued    int64     // iat of the signer's latest token; 0 when it has none that may be used
	FirstUsed time.Time // first use of the token in use on the present connection; zero before the first push
	// Refused says that Apple has refused the token and the next push can only go with the same one again, so
	// that no push gets through until Apple takes it or the signer writes another.
	Refused bool
}

// TokenUse reports on the production host, or the sandbox host.
func (c *Client) TokenUse(sandbox bool) TokenUse {
	jwt, iat, _ := c.Tokens.Token()
	l := &c.production
	if sandbox {
		l = &c.sandbox
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	u := TokenUse{Issued: iat}
	if cn := l.conn; cn != nil {
		u.FirstUsed = cn.since
		u.Refused = cn.stuck && !cn.out && (cn.cur == providerToken{jwt, iat} || cn.holds(clock(c.Now)))
	}
	return u
}

// drop takes c out of use.
func (l *link) drop(c *conn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	c.drop()
}

// roundTrip sends p on l's connection with the token due there. A connection Apple is closing refuses a
// request before anything of it is sent; that request, and no other, goes to the next connection.
func (c *Client) roundTrip(ctx context.Context, l *link, base string, p *Push, newest providerToken) (cn *conn, t providerToken, resp *http.Response, err error) {
	for range 2 {
		req, sent, rerr := newRequest(ctx, base, p)
		if rerr != nil {
			return cn, t, nil, rerr
		}
		var opens bool
		cn, t, opens = l.join(newest, clock(c.Now))
		c.setHeaders(req.Header, p, t.jwt)
		resp, err = l.send(cn, opens, req, c.Transport, c.OnConn)
		if err == nil || opens || sent.Load() || errors.Is(err, errNotOpened) || ctx.Err() != nil {
			break
		}
		l.drop(cn)
	}
	return cn, t, resp, err
}
