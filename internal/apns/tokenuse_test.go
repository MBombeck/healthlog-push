package apns

import (
	"net/http"
	"testing"
	"time"
)

// TestTokenUse: what the client says about the provider token follows what Apple sees: when the signer issued
// the latest one, since when the one in use is in use, whichever the signer has written meanwhile, and whether
// the next push can only repeat a token Apple has just refused.
func TestTokenUse(t *testing.T) {
	s := newSim(t)
	want := func(when string, issued, firstUsed time.Time, refused bool) {
		t.Helper()
		if u := s.client.TokenUse(false); u.Issued != issued.Unix() || !u.FirstUsed.Equal(firstUsed) || u.Refused != refused {
			t.Errorf("%s: issued %v first used %v refused %v, want %v %v %v", when, time.Unix(u.Issued, 0).UTC(), u.FirstUsed, u.Refused,
				issued, firstUsed, refused)
		}
	}
	issued := s.clk.now()
	want("before the first push", issued, time.Time{}, false)
	s.wait(20 * time.Minute)
	used := s.clk.now()
	s.accepted(false)
	s.wait(11 * time.Minute)
	renewed := issued.Add(30 * time.Minute)
	s.accepted(false)
	want("a newer token waits for its time", renewed, used, false)
	s.wait(10 * time.Minute)
	s.accepted(false)
	want("the newer token in use", renewed, s.clk.now(), false)
	if u := s.client.TokenUse(true); !u.FirstUsed.IsZero() || u.Issued != renewed.Unix() {
		t.Errorf("sandbox, never used: %+v", u)
	}
	s.noSigner = true
	s.wait(time.Hour)
	if u := s.client.TokenUse(false); u.Issued != 0 || u.Refused {
		t.Errorf("without a usable token: %+v", u)
	}
}

// TestTokenRefusedOnlyWhileItIsAllThereIs: a refused token holds up everybody only when the next push has to go
// with it again. With an earlier token to go back to, a newer one in the file or a new connection due, it does
// not, and Apple taking the token ends it.
func TestTokenRefusedOnlyWhileItIsAllThereIs(t *testing.T) {
	refused := func(s *sim, want bool, when string) {
		t.Helper()
		if u := s.client.TokenUse(false); u.Refused != want {
			t.Errorf("%s: refused %v, want %v", when, u.Refused, want)
		}
	}
	every := func(string) bool { return true }

	s := newSim(t) // right after a start there is no earlier token
	stop := s.prod.refusing(http.StatusTooManyRequests, "TooManyProviderTokenUpdates", every)
	s.push(false)
	refused(s, true, "an update refused right after a start")
	stop()
	s.accepted(false)
	refused(s, false, "once Apple takes it")
	first := s.prod.tokens[0]
	s.wait(31 * time.Minute)
	stop = s.prod.refusing(http.StatusTooManyRequests, "TooManyProviderTokenUpdates", func(tok string) bool { return tok != first })
	s.push(false)
	refused(s, false, "an update refused with an earlier token to go on with")
	stop()

	s = newSim(t)
	s.wait(15 * time.Minute)
	stop = s.prod.refusing(http.StatusTooManyRequests, "TooManyProviderTokenUpdates", every)
	s.push(false)
	s.wait(16 * time.Minute)
	refused(s, true, "a refused token that has to stay although there is a newer one")
	s.wait(6 * time.Minute)
	refused(s, false, "the newer one is due")
	stop()
	stop = s.prod.refusing(http.StatusInternalServerError, "InternalServerError", every)
	s.push(false)
	refused(s, false, "the newer one, about which Apple has not said anything yet")
	stop()

	for _, reason := range []string{"ExpiredProviderToken", "InvalidProviderToken"} {
		s = newSim(t)
		s.prod.refusing(http.StatusForbidden, reason, every)
		s.push(false)
		refused(s, true, reason)
		s.wait(30*time.Minute + 10*time.Second)
		refused(s, false, reason+", but the signer has written another")
	}

	s = newSim(t)
	s.accepted(false)
	s.wait(31 * time.Minute)
	first = s.prod.tokens[0]
	s.prod.refusing(http.StatusForbidden, "UnrelatedKeyIdInToken", func(tok string) bool { return tok != first })
	s.push(false)
	refused(s, false, "a token that wants a connection of its own")
}
