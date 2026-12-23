package relay

import (
	"time"

	"github.com/MBombeck/healthlog-push/internal/apns"
	"github.com/MBombeck/healthlog-push/internal/logx"
	"github.com/MBombeck/healthlog-push/internal/wire"
)

// stop is one reason for which the relay does not send the pushes of any instance.
type stop struct {
	reason string // the label of hlp_push_stopped
	state  string // what GET /v1/status says meanwhile; empty where the stop refuses that request as well
	alert  bool   // its start calls for action, and no other alert line says so
	active func(r *Relay, now time.Time) bool
}

// stops are the states in which the relay sends nothing for anybody; the first one that holds decides the state
// an instance reads. Refusals that come and go with the load, or that follow from a wrong clock, are not states:
// the body budget, the full send queue and stale timestamps have counters of their own (docs/operations.md,
// "Alerts worth acting on").
var stops = []stop{
	{"key_rejected", "misconfigured", false, func(r *Relay, _ time.Time) bool { return r.misconfiguredLocked() }},
	{"maintenance", "maintenance", false, (*Relay).pausedForAll},
	{"breaker_open", "degraded", false, func(r *Relay, now time.Time) bool { return r.breaker.State(now) == BreakerOpen }},
	{"no_provider_token", "degraded", true, func(r *Relay, _ time.Time) bool { return r.noProviderToken() }},
	{"provider_token_refused", "degraded", true, func(r *Relay, _ time.Time) bool { return r.tokenRefusedLocked() }},
	{"nonce_store_full", "", true, func(r *Relay, _ time.Time) bool { return r.nonceStoreFull }},
}

// stopState is what the relay has said about its stops, and the facts behind them that nothing else keeps.
type stopState struct {
	stoppedSince   map[string]time.Time             // by reason
	nonceStoreFull bool                             // a request was refused for the relay-wide nonce store since the last tick
	tokenUse       func(sandbox bool) apns.TokenUse // nil unless the sender is the APNs client
}

func (r *Relay) noProviderToken() bool {
	return r.cfg.ProviderTokenOK != nil && !r.cfg.ProviderTokenOK()
}

// tokenRefusedLocked reports whether Apple refuses the only provider token there is to send with, without the
// key being to blame yet.
func (r *Relay) tokenRefusedLocked() bool {
	return !r.misconfiguredLocked() && r.mainTokenUse().Refused
}

// mainTokenUse is what the APNs client knows about its provider token in the environment the relay is there for.
func (r *Relay) mainTokenUse() apns.TokenUse {
	if r.tokenUse == nil {
		return apns.TokenUse{}
	}
	return r.tokenUse(r.mainEnv() == "sandbox")
}

// pausedForAll reports whether every class is paused for every tier, by one pause or by one for each class.
func (r *Relay) pausedForAll(now time.Time) bool {
	for _, c := range usageClasses {
		if p, _ := r.paused(wire.Class(c), "all", now); !p {
			return false
		}
	}
	return true
}

// stopsLocked lists the reasons that hold now.
func (r *Relay) stopsLocked(now time.Time) []string {
	out := []string{}
	for _, s := range stops {
		if s.active(r, now) {
			out = append(out, s.reason)
		}
	}
	return out
}

// noteStopsLocked keeps hlp_push_stopped and the log in step with the stops. A start shows with the refused
// request or the answer from Apple that meets it, and at the latest with the minute tick. An end shows only with the
// tick, so that a state that comes and goes writes two lines a minute and not two per push.
func (r *Relay) noteStopsLocked(now time.Time, tick bool) {
	for _, s := range stops {
		since, noted := r.stoppedSince[s.reason]
		switch active := s.active(r, now); {
		case active && !noted:
			r.stoppedSince[s.reason] = now
			r.Metrics.Set("hlp_push_stopped", 1, "reason", s.reason)
			if s.alert {
				logx.Alert("relay.push_stopped", logx.Str(logx.KReason, s.reason))
			} else {
				logx.Event("relay.push_stopped", logx.Str(logx.KReason, s.reason))
			}
		case !active && noted && tick:
			delete(r.stoppedSince, s.reason)
			r.Metrics.Set("hlp_push_stopped", 0, "reason", s.reason)
			logx.Event("relay.push_resumed", logx.Str(logx.KReason, s.reason), logx.Int(logx.KValue, max(0, int64(now.Sub(since).Seconds()))))
		}
	}
	if tick {
		r.nonceStoreFull = false
	}
}

func (r *Relay) describeStops() {
	r.stoppedSince = map[string]time.Time{}
	r.Metrics.Help("hlp_push_stopped", "1 while the relay sends nothing for any instance, by reason.")
	for _, s := range stops {
		r.Metrics.Set("hlp_push_stopped", 0, "reason", s.reason)
	}
	r.Metrics.Help("hlp_provider_token_age_seconds", "Age of the signer's latest provider token; -1 while there is none to send with.")
	r.Metrics.Help("hlp_provider_token_first_use_timestamp_seconds", "Unix time of the first use of the provider token in use on the present connection to Apple; 0 before the first push.")
	r.Metrics.Help("hlp_nonce_store_fill_ratio", "Nonces remembered over all instances, as a share of the most the relay holds.")
	r.earlyGauges(r.started)
}

// earlyGauges sets the gauges that move before a stop does. The scrape shows them from the copy taken every
// heldRefresh, for which they are computed.
func (r *Relay) earlyGauges(now time.Time) {
	r.mu.Lock()
	fill := float64(len(r.nonces)) / nonceTotalMax
	r.mu.Unlock()
	r.Metrics.Set("hlp_nonce_store_fill_ratio", fill)
	age, first := int64(-1), int64(0)
	u := r.mainTokenUse()
	if u.Issued != 0 {
		age = max(0, now.Unix()-u.Issued)
	}
	if !u.FirstUsed.IsZero() {
		first = u.FirstUsed.Unix()
	}
	r.Metrics.Set("hlp_provider_token_age_seconds", float64(age))
	r.Metrics.Set("hlp_provider_token_first_use_timestamp_seconds", float64(first))
}
