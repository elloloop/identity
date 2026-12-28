package jwt

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubject(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		claims Claims
		want   string
	}{
		"a human":                               {Claims{Kind: "human"}, SubjectHuman},
		"a human without a name":                {Claims{Kind: "human", Anonymous: true}, SubjectAnonymous},
		"a human a guardian manages":            {Claims{Kind: "human", Child: true}, SubjectChild},
		"a human that is both":                  {Claims{Kind: "human", Anonymous: true, Child: true}, ""},
		"no kind":                               {Claims{}, SubjectHuman},
		"no kind, without a name":               {Claims{Anonymous: true}, SubjectAnonymous},
		"no kind, a guardian manages it":        {Claims{Child: true}, SubjectChild},
		"no kind, both":                         {Claims{Anonymous: true, Child: true}, ""},
		"a non-human identity":                  {Claims{Kind: "non_human"}, SubjectNonHuman},
		"a non-human identity without a name":   {Claims{Kind: "non_human", Anonymous: true}, ""},
		"a non-human identity with a guardian":  {Claims{Kind: "non_human", Child: true}, ""},
		"a non-human identity that is all":      {Claims{Kind: "non_human", Anonymous: true, Child: true}, ""},
		"a kind nobody knows":                   {Claims{Kind: "robot"}, ""},
		"a kind in other letters is not a kind": {Claims{Kind: "Human"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			subject, ok := c.claims.Subject()
			assert.Equal(t, c.want, subject)
			assert.Equal(t, c.want != "", ok)
		})
	}
}

func TestServesOwn(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		claims Claims
		want   bool
	}{
		"opens the account":               {Claims{Opens: OpensAccount}, true},
		"opens the account, for a tenant": {Claims{Opens: OpensAccount, Tenant: "acme", TenantRole: "member"}, true},
		"a non-human identity's own":      {Claims{Opens: OpensAccount, Kind: "non_human"}, true},
		"opens only tenants":              {Claims{Opens: OpensTenants, Tenant: "acme", TenantRole: "member"}, false},
		"says nothing":                    {Claims{}, false},
		"another word":                    {Claims{Opens: "everything"}, false},
		"past a tenant's rule":            {Claims{Opens: OpensAccount, BreakGlass: true}, false},
		"a ticket":                        {Claims{Purpose: PurposePickTenant}, false},
		"a ticket that says it opens it":  {Claims{Purpose: "dob_completion", Opens: OpensAccount}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, c.claims.ServesOwn())
		})
	}
}

func TestVerifyRequestToken(t *testing.T) {
	t.Parallel()
	s, other := newMemSigner(t, "server-key"), newMemSigner(t, "another-key")
	const audience = "https://identity.example.com"
	named := func(c Claims) Claims {
		c.Sub, c.Audience = "user-1", []string{audience}
		return c
	}

	for name, claims := range map[string]Claims{
		"for a tenant":      named(Claims{Opens: OpensAccount, Tenant: "acme", TenantRole: "member"}),
		"for the own space": named(Claims{Opens: OpensAccount, Tenant: "default"}),
		"to pick a tenant":  named(Claims{Purpose: PurposePickTenant, Tenant: "default"}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := VerifyRequestToken(signedToken(t, s, claims, time.Minute), s, audience, true)
			require.NoError(t, err)
			assert.Equal(t, claims.Purpose, got.Purpose)
			assert.Equal(t, claims.Tenant, got.Tenant, "the tenant is told and not compared")
			assert.Equal(t, claims.TenantRole, got.TenantRole)
		})
	}

	for purpose := range purposesInSource(t) {
		if purpose == PurposePickTenant {
			continue
		}
		t.Run("a ticket for "+purpose, func(t *testing.T) {
			t.Parallel()
			_, err := VerifyRequestToken(signedToken(t, s, named(Claims{Purpose: purpose}), time.Minute), s, audience, true)
			require.ErrorIs(t, err, ErrTokenPurpose)
		})
	}

	t.Run("one that ran out", func(t *testing.T) {
		t.Parallel()
		_, err := VerifyRequestToken(signedToken(t, s, named(Claims{Opens: OpensAccount}), -time.Second), s, audience, true)
		require.ErrorIs(t, err, ErrTokenExpired)
	})
	t.Run("signed with another key", func(t *testing.T) {
		t.Parallel()
		_, err := VerifyRequestToken(signedToken(t, other, named(Claims{Opens: OpensAccount}), time.Minute), s, audience, true)
		require.Error(t, err)
	})
	t.Run("for another audience", func(t *testing.T) {
		t.Parallel()
		_, err := VerifyRequestToken(signedToken(t, s, named(Claims{Opens: OpensAccount}), time.Minute), s, "https://other.example.com", false)
		require.ErrorIs(t, err, ErrTokenAudience)
	})
	t.Run("without an audience", func(t *testing.T) {
		t.Parallel()
		token := signedToken(t, s, Claims{Sub: "user-1", Opens: OpensAccount}, time.Minute)
		_, err := VerifyRequestToken(token, s, audience, true)
		require.ErrorIs(t, err, ErrTokenAudience)
		_, err = VerifyRequestToken(token, s, audience, false)
		require.NoError(t, err)
	})
}
