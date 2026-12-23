package relay

import (
	"time"

	"github.com/MBombeck/healthlog-push/internal/apns"
	"github.com/MBombeck/healthlog-push/internal/logx"
)

// stop is one reason for which the relay refuses or holds the pushes of every instance.
type stop struct {
	reason string // the label of hlp_push_stopped
	alert  bool   // its start calls for action, and no other alert line says so
	active func(r *Relay, now time.Time) bool
}

// stops are all of them. The last two concern a part of the pushes only: a class, or the probation tier.
var stops = []stop{
	{"maintenance", false, func(r *Relay, now time.Time) bool { p, _ := r.paused("all", "all", now); return p }},
	{"key_rejected", false, func(r *Relay, _ time.Time) bool { return r.misconfiguredLocked() }},
	{"breaker_open", false, func(r *Relay, now time.Time) bool { return r.breaker.State(now) == BreakerOpen }},
	{"no_provider_token", true, func(r *Relay, _ time.Time) bool { return r.noProviderToken() }},
	{"provider_token_refused", true, func(r *Relay, _ time.Time) bool { return r.tokenRefusedLocked() }},
	{"nonce_store_full", true, func(r *Relay, _ time.Time) bool { return r.nonceStoreFull }},
	{"maintenance_part", false, (*Relay).pausedInPart},
	{"silent_throttled", false, func(r *Relay, now time.Time) bool { return now.Before(r.silentOffUntil) }},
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
	return !r.misconfiguredLocked() && r.tokenUse != nil && r.tokenUse(r.mainEnv() == "sandbox").Refused
}

// pausedInPart reports a pause of the operator that is not one of every class for every tier.
func (r *Relay) pausedInPart(now time.Time) bool {
	for _, p := range r.control.Pauses {
		if now.Unix() < p.Until && (p.Class != "all" || p.Tier != "all") {
			return true
		}
	}
	return false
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

// noteStopsLocked keeps hlp_push_stopped and the log in step with the stops. A start shows at once, with the
// refusal or the answer from Apple that met it, and at the latest with the minute tick. An end shows only with the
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
	r.Metrics.Help("hlp_push_stopped", "1 while the relay refuses or holds the pushes of every instance, by reason.")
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
	if r.tokenUse != nil {
		u := r.tokenUse(r.mainEnv() == "sandbox")
		if u.Issued != 0 {
			age = max(0, now.Unix()-u.Issued)
		}
		if !u.FirstUsed.IsZero() {
			first = u.FirstUsed.Unix()
		}
	}
	r.Metrics.Set("hlp_provider_token_age_seconds", float64(age))
	r.Metrics.Set("hlp_provider_token_first_use_timestamp_seconds", float64(first))
}
