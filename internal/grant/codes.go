package grant

import (
	"github.com/elloloop/identity/internal/refusal"
)

// The words the standards have for a refusal: RFC 6749 and, by their own lines, those that add to it.
const (
	wireRequest     = "invalid_request"
	wireClient      = "invalid_client"
	wireGrant       = "invalid_grant"
	wireScope       = "invalid_scope"
	wireNotAllowed  = "unauthorized_client"
	wireDenied      = "access_denied"
	wireGrantType   = "unsupported_grant_type"
	wireUnavailable = "temporarily_unavailable"
	wireTarget      = "invalid_target"          // RFC 8707
	wireWaits       = "authorization_pending"   // RFC 8628
	wireTooSoon     = "slow_down"               // RFC 8628
	wireOver        = "expired_token"           // RFC 8628
	wireRedirect    = "invalid_redirect_uri"    // RFC 7591
	wireMetadata    = "invalid_client_metadata" // RFC 7591
)

// wireCodes is the word for each reason that an answer to a program can have.
var wireCodes = map[refusal.Reason]string{
	refusal.ProgramAskInvalid:    wireRequest,
	refusal.ProgramAnswerInvalid: wireRequest,

	refusal.ProgramProofWrong:  wireClient,
	refusal.ServiceSecretWrong: wireClient,

	refusal.ProgramCodeDead:      wireGrant,
	refusal.ProgramCodeReused:    wireGrant,
	refusal.ProgramTradeInvalid:  wireGrant,
	refusal.ProgramRenewalDead:   wireGrant,
	refusal.ProgramRenewalReused: wireGrant,
	refusal.ProgramNotLet:        wireGrant,
	refusal.ProgramNeedsProof:    wireGrant,
	refusal.ProgramNeedsAdmin:    wireGrant,
	refusal.ProgramGrantsTooMany: wireGrant,

	refusal.ProgramServiceInvalid: wireTarget,
	refusal.ProgramScopeUnknown:   wireScope,
	refusal.ProgramGrantTypeOff:   wireGrantType,

	refusal.ProgramsOff:            wireNotAllowed,
	refusal.ProgramUnknown:         wireNotAllowed,
	refusal.ProgramAddressInvalid:  wireNotAllowed,
	refusal.ProgramDocumentInvalid: wireNotAllowed,

	refusal.ProgramSilent:               wireUnavailable,
	refusal.ProgramsWaiting:             wireUnavailable,
	refusal.ProgramsAskTooOften:         wireUnavailable,
	refusal.ProgramRequestChanged:       wireUnavailable,
	refusal.ProgramRegistrationsTooMany: wireUnavailable,

	refusal.ProgramCodeWaits:       wireWaits,
	refusal.ProgramCodeTooSoon:     wireTooSoon,
	refusal.ProgramCodeOver:        wireOver,
	refusal.ProgramCodeDenied:      wireDenied,
	refusal.ProgramRegistrationOff: wireDenied,

	refusal.ProgramRedirectInvalid:     wireRedirect,
	refusal.ProgramAnswerNotHere:       wireRedirect,
	refusal.ProgramRegistrationInvalid: wireMetadata,
}

// WireCode is what the standards call a refusal: the error of an answer to a program, and of an address it is sent back
// to. Empty is one that a program has no word for, which is this service's own fault.
//
// A reason that would tell a program more than the standard's word goes to the log and not to the program.
func WireCode(reason refusal.Reason) string { return wireCodes[reason] }
