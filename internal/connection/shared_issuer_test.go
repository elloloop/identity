package connection

import (
	"maps"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// TestSharedIssuerOtherOrganisationAndDraftAreRefused proves that nobody comes in as somebody of a company through an
// issuer that many organisations share, nor through a connection nobody has tried.
func TestSharedIssuerOtherOrganisationAndDraftAreRefused(t *testing.T) {
	t.Parallel()
	const (
		google    = "https://accounts.google.com"
		microsoft = "https://login.microsoftonline.com/"
		directory = "11111111-2222-3333-4444-555555555555"
		other     = "99999999-2222-3333-4444-555555555555"
	)
	hd, tid := map[string]string{"hd": "acme.example"}, map[string]string{"tid": directory}
	saves := func(issuer string, must map[string]string) error {
		_, err := checkSaving(Saving{
			TenantID: "acme", Name: "Acme sign-in", Protocol: ProtocolOIDC, Secret: "a-secret",
			Settings: Settings{OIDC: &OIDCSettings{Issuer: issuer, ClientID: "acme-client", MustMatch: maps.Clone(must)}},
		})
		return err
	}
	for _, tc := range []struct {
		name   string
		issuer string
		right  map[string]string
		wrong  map[string]string
	}{
		{"Google", google, hd, tid},
		{"Google in capitals", "https://ACCOUNTS.Google.com", hd, tid},
		{"Google with a last slash", google + "/", hd, tid},
		{"common", microsoft + "common/v2.0", tid, hd},
		{"organizations", microsoft + "organizations/v2.0", tid, hd},
		{"consumers", microsoft + "consumers/v2.0", tid, hd},
		{"common in capitals", "https://LOGIN.MicrosoftOnline.com/Common/v2.0", tid, hd},
		{"common with a last slash", microsoft + "common/v2.0/", tid, hd},
	} {
		t.Run("saved: "+tc.name, func(t *testing.T) {
			t.Parallel()
			provingRefused(t, saves(tc.issuer, nil), connect.CodeInvalidArgument, refusal.ConnectionIssuerShared)
			provingRefused(t, saves(tc.issuer, tc.wrong), connect.CodeInvalidArgument, refusal.ConnectionIssuerShared)
			require.NoError(t, saves(tc.issuer, tc.right))
		})
	}

	tied := OIDCSettings{Issuer: google, ClientID: "acme-client", MustMatch: hd}
	for _, tc := range []struct {
		name string
		hd   any // nil for an answer without it
		fine bool
	}{
		{"the company's own", "acme.example", true},
		{"another organisation", "beta.example", false},
		{"no organisation", nil, false},
		{"a list with the company's in it", []any{"acme.example"}, false},
		{"in capitals", "ACME.EXAMPLE", false},
	} {
		t.Run("answered: "+tc.name, func(t *testing.T) {
			t.Parallel()
			claims := provingClaims(google)
			if tc.hd != nil {
				claims["hd"] = tc.hd
			}
			p, err := readClaims(tied, claims)
			if tc.fine {
				require.NoError(t, err)
				assert.Equal(t, "alice@acme.example", p.Address)
				return
			}
			provingRefused(t, err, connect.CodePermissionDenied, refusal.ConnectionOtherOrganisation)
			assert.Zero(t, p)
		})
	}

	t.Run("an answer must name the organisation's own issuer", func(t *testing.T) {
		t.Parallel()
		of := func(id string) string {
			return issuerToRead(OIDCSettings{Issuer: microsoft + "common/v2.0", MustMatch: map[string]string{"tid": id}})
		}
		assert.Equal(t, microsoft+directory+"/v2.0", of(directory))
		assert.NotEqual(t, of(directory), of(other))
	})

	draft := identity.SignInConnection{ID: "draft-1", TenantID: "acme", State: StateDraft, TrierUserID: "carol"}
	place := func(userID, role string) *identity.TenantMembership {
		return &identity.TenantMembership{TenantID: "acme", UserID: userID, Role: role, Status: identity.PlaceActive}
	}
	for _, tc := range []struct {
		name  string
		place *identity.TenantMembership
		use   string
	}{
		{"for a sign-in", nil, identity.ProofSignIn},
		{"for a sign-in, by an owner", place("bob", identity.RoleOwner), identity.ProofSignIn},
		{"for one call, by an owner", place("bob", identity.RoleOwner), identity.ProofOneCall},
		{"by an admin", place("dave", identity.RoleAdmin), identity.ProofSession},
		{"by a stranger", nil, identity.ProofSession},
	} {
		t.Run("a draft: "+tc.name, func(t *testing.T) {
			t.Parallel()
			provingRefused(t, mayTry(draft, tc.place, tc.use), connect.CodeFailedPrecondition, refusal.ConnectionOnlyTried)
		})
	}

	t.Run("a draft speaks for no domain", func(t *testing.T) {
		t.Parallel()
		forOne := draft
		forOne.ID, forOne.DomainID = "draft-2", "domain-1"
		rows := []identity.SignInConnection{draft, forOne}
		assert.Nil(t, pick(rows, "domain-1"))
		assert.Nil(t, pick(rows, "domain-2"))
	})
}
