package relay

import (
	"time"

	"github.com/MBombeck/healthlog-push/internal/store"
	"github.com/MBombeck/healthlog-push/internal/wire"
)

// refusalCodes are the values of hlp_refusals_total: the errors a request is refused with as a whole, those of
// the items of a push request aside.
var refusalCodes = []string{"bad_signature", "binding_conflict", "binding_quota", "binding_refused", "binding_unknown", refusalBlocked,
	"challenge_refused", "device_quota", "env_unsupported", "global", "instance_rate", "internal", "invalid_item", "invite_required",
	"key_in_use", "length_required", "maintenance", "min_server_version", "nonce_required", "not_found", "overloaded",
	"registration_paused", "relay_misconfigured", "replayed", "stale_timestamp", "storage_unavailable", "too_large",
	"too_many_items", "unknown_instance", "wallet_manifest_invalid", "wallet_quota", "wallet_rate", "wallet_unavailable"}

// refusalBlocked stands for every error that tells an instance the operator has blocked it. There are few such
// instances, and a value of its own would show when a suspended one comes back.
const refusalBlocked = "blocked"

func refusalLabel(code string) string {
	switch code {
	case "instance_suspended", "instance_revoked", "wallet_blocked":
		return refusalBlocked
	}
	return code
}

// Day counter of the push requests refused as a whole, for GET /stats.
const (
	countRequests = "request"
	countRefused  = "refused"
)

// pushRefusedLocked counts a push request turned away as a whole because the relay is not sending for anybody of
// that tier: a pause, a rejected key, an open breaker, or the nonce store full for all. Only authenticated requests
// get here, and none that is refused for what its own instance did, so nobody can raise the public figure.
func (r *Relay) pushRefusedLocked(now time.Time) {
	r.countGlobalLocked(store.Day(now), countRequests, countRefused)
}

// batchRefusedLocked counts a batch refused at the request gate and, in hlp_push_total, each of its items: none of
// them goes to Apple. They have not been validated, so a class of the instance's own invention is counted as
// unknown. A request refused before that, when its body has not been parsed, has no items to count.
func (r *Relay) batchRefusedLocked(pb *wire.PushBody, code string, now time.Time) {
	r.pushRefusedLocked(now)
	for i := range pb.Items {
		r.Metrics.Inc("hlp_push_total", "class", classLabel(pb.Items[i].Class), "result", code)
	}
}
