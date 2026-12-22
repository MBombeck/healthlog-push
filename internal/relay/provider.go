package relay

import (
	"github.com/MBombeck/healthlog-push/internal/apns"
	"github.com/MBombeck/healthlog-push/internal/logx"
)

// providerFault is what the relay knows about Apple refusing its key in one APNs environment. A key can be
// limited to production or to sandbox, so what Apple says about it in one is no word about the other.
type providerFault struct {
	badIat  int64 // iat of the first provider token Apple called invalid
	stopped bool  // a newer one was refused too: nothing is sent there until an operator resets
}

// mainEnv is the environment the relay is there for: production, or sandbox where it serves nothing else.
func (r *Relay) mainEnv() string {
	if r.cfg.Environments["production"] {
		return "production"
	}
	return "sandbox"
}

// misconfiguredLocked reports whether the relay as a whole has stopped sending because of its key.
func (r *Relay) misconfiguredLocked() bool { return r.provider[r.mainEnv()].stopped }

// providerAnswerLocked applies what Apple's answer says about the relay's key in env. The first refusal only
// records the token's iat; the refusal of a newer token proves that the key or team is wrong, and sending
// stops there. A newer token that Apple accepts clears an earlier refusal, so only a refusal of the very next
// token after a refusal stops anything.
func (r *Relay) providerAnswerLocked(env string, res apns.Result) {
	f := r.provider[env]
	switch {
	case res.Outcome == apns.Accepted && res.TokenIat > f.badIat:
		f.badIat = 0
	case res.Outcome == apns.ProviderInvalid && f.badIat == 0:
		f.badIat = res.TokenIat
	case res.Outcome == apns.ProviderInvalid && res.TokenIat > f.badIat && !f.stopped:
		f.stopped = true
		state := "stopped"
		if env != r.mainEnv() {
			state = "stopped_" + env
		}
		r.Metrics.Set("hlp_apns_misconfigured", 1)
		logx.Alert("apns.provider_token_rejected", logx.Str(logx.KState, state))
	default:
		return
	}
	r.provider[env] = f
}
