package app

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
)

// edgeUnlimited are the calls that no limit by network holds, and why each needs none.
var edgeUnlimited = map[string]string{
	"Logout":              "it ends one session once, and nobody is to be kept from leaving",
	"CheckAppPassword":    "one mail service asks for everybody, with a credential of its own",
	"GetCurrentUser":      "it reads what is the caller's own, and a whole office opens its apps from one network",
	"ListMyApps":          "it reads what is the caller's own, and a whole office opens its apps from one network",
	"ListMyTenants":       "it reads what is the caller's own, and a whole office opens its apps from one network",
	"GetQrLoginSession":   "whoever signed in reads one request, by an id nobody can guess",
	"ApproveQrLogin":      "the first wrong number ends the request, so there is nothing to try",
	"RefreshToken":        "nobody can guess what it takes, and a whole office renews its sessions from one network",
	"GetLook":             "everybody gets the same answer, and a whole office opens the sign-in page from one network",
	"AnswerProgram":       "it answers a request that this account has read, once",
	"ListMyPrograms":      "it reads what is the caller's own, and a whole office opens its apps from one network",
	"ListProgramServices": "every account of a project gets the same answer",
	"EndMyPrograms":       "it ends what is the caller's own, and nobody is to be kept from taking a yes back",
	"CheckAppAccess":      "one app asks for everybody who comes to it, with a credential of its own",
}

// edgeOperatorsOwn are the tags of the limits that a project's settings do not reach.
var edgeOperatorsOwn = []string{
	"account_classification", "delivery_report", "directory_lookup", "directory_phone_match", "first_admin_bootstrap", "managed_child_authorization",
	"non_human_identity_assertion", "non_human_identity_control", "oidc_provider", "oidc_provider_token",
	"program_introspect", "program_page", "program_register", "program_token", "qr_poll", "saml_metadata", "scim",
	"tenant_domain", "tenant_operator",
}

// edgeEverythingOn is a server that offers all there is, with a number for every limit by network.
func edgeEverythingOn(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{
		RateLimitWindowSeconds: 60, ManagedAccountsEnabled: true, NonHumanIdentitiesEnabled: true,
		OIDCProviderEnabled: true, SAMLIDPEnabled: true,
	}
	values, numbers := reflect.ValueOf(cfg).Elem(), 0
	for i := range values.NumField() {
		if strings.HasSuffix(values.Type().Field(i).Name, "PerIP") {
			values.Field(i).SetInt(5)
			numbers++
		}
	}
	require.Positive(t, numbers)
	return cfg
}

func TestEveryOpenCallIsLimited(t *testing.T) {
	t.Parallel()
	limits := buildRateLimits(edgeEverythingOn(t))

	for call, rule := range identity.Asks {
		limit, matched := middleware.MatchPathLimit(limits, "/"+identityv1connect.IdentityServiceName+"/"+call)
		if why, ok := edgeUnlimited[call]; ok {
			assert.False(t, matched, "%s has a limit, and is listed as one that needs none: %s", call, why)
			continue
		}
		if rule.Ask != identity.AskNothing && rule.Ask != identity.AskSession {
			continue
		}
		if !assert.True(t, matched, "%s can be called without end from one network", call) {
			continue
		}
		assert.Empty(t, limit.Header, "the limit of %s counts only the calls that send a header", call)
		fixed, ok := limit.Limiter.(*middleware.FixedWindowLimiter)
		require.True(t, ok, call)
		assert.Positive(t, fixed.Limit(), "the limit of %s has no number in the configuration", call)
	}
	for call := range edgeUnlimited {
		assert.Contains(t, identity.Asks, call)
	}

	for _, limit := range limits {
		assert.NotEqual(t, limit.Surface != "", slices.Contains(edgeOperatorsOwn, limit.Tag),
			"%s is either a surface that a project may hold to less, or the operator's own", limit.Tag)
	}
}
