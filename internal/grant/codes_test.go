package grant

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
)

func TestWireCode(t *testing.T) {
	t.Parallel()
	// Each word of the standards that an answer may have, with every reason it stands for.
	wire := map[string][]refusal.Reason{
		"invalid_request":        {refusal.ProgramAskInvalid, refusal.ProgramAnswerInvalid},
		"invalid_client":         {refusal.ProgramProofWrong, refusal.ServiceSecretWrong},
		"invalid_target":         {refusal.ProgramServiceInvalid},
		"invalid_scope":          {refusal.ProgramScopeUnknown},
		"unsupported_grant_type": {refusal.ProgramGrantTypeOff},
		"invalid_grant": {
			refusal.ProgramCodeDead, refusal.ProgramCodeReused, refusal.ProgramTradeInvalid, refusal.ProgramRenewalDead,
			refusal.ProgramRenewalReused, refusal.ProgramNotLet, refusal.ProgramNeedsProof, refusal.ProgramNeedsAdmin,
			refusal.ProgramGrantsTooMany,
		},
		"unauthorized_client": {
			refusal.ProgramsOff, refusal.ProgramUnknown, refusal.ProgramAddressInvalid, refusal.ProgramDocumentInvalid,
		},
		"temporarily_unavailable": {
			refusal.ProgramSilent, refusal.ProgramsWaiting, refusal.ProgramsAskTooOften, refusal.ProgramRequestChanged,
			refusal.ProgramRegistrationsTooMany,
		},
		"authorization_pending":   {refusal.ProgramCodeWaits},
		"slow_down":               {refusal.ProgramCodeTooSoon},
		"expired_token":           {refusal.ProgramCodeOver},
		"access_denied":           {refusal.ProgramCodeDenied, refusal.ProgramRegistrationOff},
		"invalid_redirect_uri":    {refusal.ProgramRedirectInvalid, refusal.ProgramAnswerNotHere},
		"invalid_client_metadata": {refusal.ProgramRegistrationInvalid},
	}
	words := map[refusal.Reason]string{}
	for word, reasons := range wire {
		for _, reason := range reasons {
			require.Empty(t, words[reason], "%s has one word", reason)
			words[reason] = word
			assert.Equal(t, word, WireCode(reason), "%s", reason)
		}
	}
	assert.Len(t, wireCodes, len(words), "and no other reason has one")

	for _, entry := range refusal.Catalog() {
		if words[entry.Reason] == "" {
			assert.Empty(t, WireCode(entry.Reason), "%s is never said to a program", entry.Reason)
		}
	}
	assert.Empty(t, WireCode(""))
	assert.Empty(t, WireCode("made_up"))
}
