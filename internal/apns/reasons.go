package apns

import (
	"maps"
	"slices"
)

// reasonUnrelatedKey is Apple's refusal of a token whose key differs in kind or environment from the one the
// connection was used with before.
const reasonUnrelatedKey = "UnrelatedKeyIdInToken"

// knownReasons is the closed set of Apple reasons the relay reports or logs; anything else becomes "other".
var knownReasons = map[string]bool{
	"BadCollapseId": true, "BadDeviceToken": true, "BadExpirationDate": true, "BadMessageId": true,
	"BadPriority": true, "BadTopic": true, "DeviceTokenNotForTopic": true, "DuplicateHeaders": true,
	"IdleTimeout": true, "InvalidPushType": true, "MissingDeviceToken": true, "MissingTopic": true,
	"PayloadEmpty": true, "TopicDisallowed": true, "BadCertificate": true, "BadCertificateEnvironment": true,
	"ExpiredProviderToken": true, "Forbidden": true, "InvalidProviderToken": true, "MissingProviderToken": true,
	reasonUnrelatedKey: true, "BadEnvironmentKeyIdInToken": true, "BadEnvironmentKeyInToken": true, "BadPath": true, "MethodNotAllowed": true,
	"ExpiredToken": true, "Unregistered": true, "PayloadTooLarge": true, "TooManyProviderTokenUpdates": true,
	"TooManyRequests": true, "InternalServerError": true, "ServiceUnavailable": true, "Shutdown": true,
}

// providerReasons are the 403 reasons that say the provider token or its key is wrong. They hit every push of
// the environment alike, so they are the relay's fault and never the item's. Apple documents
// BadEnvironmentKeyIdInToken; the spelling without Id is reported for the same refusal.
var providerReasons = map[string]bool{
	"InvalidProviderToken": true, "MissingProviderToken": true, reasonUnrelatedKey: true,
	"BadEnvironmentKeyIdInToken": true, "BadEnvironmentKeyInToken": true,
}

// ReasonLabel returns reason when it is one of Apple's known reasons and "other" for anything else, the
// empty reason included, so a metric label stays inside a closed set whatever Apple sends.
func ReasonLabel(reason string) string {
	if knownReasons[reason] {
		return reason
	}
	return "other"
}

// ReasonLabels returns every value ReasonLabel can return, sorted.
func ReasonLabels() []string {
	return append(slices.Sorted(maps.Keys(knownReasons)), "other")
}

// Outcomes returns every Outcome, the closed set of the result label of hlp_challenges_total.
func Outcomes() []Outcome {
	return []Outcome{Accepted, Unregistered, SoftInvalid, DeviceThrottled, ProviderExpired, ProviderInvalid,
		ProviderTooMany, Rejected, Unavailable, NoProviderToken}
}
