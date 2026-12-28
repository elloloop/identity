package connection

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// provingSide is a company in one project that connected a provider of its own.
type provingSide struct {
	*provingProvider
	identity.Controller
	conn identity.SignInConnection
}

func (b *provingBench) connects(ctx context.Context, t *testing.T, domain string, aliases ...string) provingSide {
	t.Helper()
	side := provingSide{provingProvider: newProvingProvider(t, b.clock), Controller: b.company(ctx, t, domain, aliases...)}
	side.conn = b.connection(ctx, t, side.TenantID, side.settings())
	return side
}

// provingBack is what a browser brings back in the address a provider sent it to.
func provingBack(t *testing.T, address string) identity.Redirect {
	t.Helper()
	at, err := url.Parse(address)
	require.NoError(t, err)
	return identity.Redirect{Code: at.Query().Get("code"), State: at.Query().Get("state")}
}

func TestAnAnswerCountsOnce(t *testing.T) {
	t.Parallel()
	b, here := newProvingBench(t)
	there := provingTaken(storetest.Project(t, b.db))
	acme, beta := b.connects(here, t, "acme.example", "acme.test"), b.connects(here, t, "beta.example")
	acmeThere, betaThere := b.connects(there, t, "acme.example"), b.connects(there, t, "beta.example")
	redeemed := func() (n int32) {
		for _, side := range []provingSide{acme, beta, acmeThere, betaThere} {
			n += side.asked.Load()
		}
		return n
	}
	// page is somebody who begins at a company and signs in at its provider's page. change is made to their attempt.
	page := func(ctx context.Context, t *testing.T, at provingSide, address string, change func(*identity.ProofAttempt)) (identity.ProofAttempt, string) {
		t.Helper()
		asked, err := b.Ask(ctx, b.attempt(ctx, identity.ProofSignIn, ""), provingStart(at.conn.ID))
		require.NoError(t, err)
		change(&asked.Attempt)
		b.attempts.keep(asked.Attempt)
		return asked.Attempt, at.signIn(t, asked.RedirectURL, address)
	}
	asIs := func(*identity.ProofAttempt) {}

	mine, right := page(here, t, acme, "alice@acme.example", asIs)
	mineThere, _ := page(there, t, acmeThere, "alice@acme.example", asIs)
	_, another := page(here, t, acme, "alice@acme.example", asIs)
	_, finished := page(here, t, acme, "alice@acme.example", func(a *identity.ProofAttempt) { a.ProvedAtMs = provingNow })
	_, late := page(here, t, acme, "alice@acme.example", func(a *identity.ProofAttempt) { a.ExpiresAtMs = provingNow })
	_, ofBeta := page(here, t, beta, "alice@acme.example", asIs)

	var shows []string
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		address string
		mine    identity.ProofAttempt
	}{
		{"a state of no attempt", here, returnAddress(provingOrigin, acme.TenantID) + "?code=a-code&state=a-state", mine},
		{"of an attempt that proved", here, finished, mine},
		{"of an attempt that ended", here, late, mine},
		{"of another company, at this one's address", here, strings.Replace(ofBeta, beta.TenantID, acme.TenantID, 1), mine},
		{"of this company, at another's address", here, strings.Replace(another, acme.TenantID, beta.TenantID, 1), mine},
		{"of another project", there, right, mineThere},
		{"of another project, at this one's address", there, strings.Replace(right, acme.TenantID, acmeThere.TenantID, 1), mineThere},
	} {
		w := b.opens(tc.ctx, httptest.NewRequest(http.MethodGet, tc.address, nil))
		assert.Equal(t, http.StatusBadRequest, w.Code, tc.name)
		assert.Empty(t, w.Header().Get("Location"), tc.name)
		shows = append(shows, w.Body.String())

		back := provingBack(t, tc.address)
		_, err := b.Check(tc.ctx, tc.mine, identity.Answer{Redirect: &back})
		require.Error(t, err, tc.name)
		provingRefused(t, err, connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked)
	}
	for _, shown := range shows {
		assert.Equal(t, shows[0], shown, "it is one page, which says nothing of the cause")
	}

	// The state of another attempt under way is handed to the app, which holds another proof.
	theirs := b.comesBack(here, t, another)
	_, err := b.Check(here, mine, theirs)
	provingRefused(t, err, connect.CodeUnauthenticated, refusal.ConnectionAnswerUnasked)
	assert.Zero(t, redeemed(), "none of them reached a provider")

	answer := b.comesBack(here, t, right)
	proven, err := b.Check(here, mine, answer)
	require.NoError(t, err)
	assert.Equal(t, acme.conn.ID, proven.Source)
	_, err = b.Check(here, mine, answer)
	provingRefused(t, err, connect.CodeUnauthenticated, refusal.ConnectionAnswerInvalid)

	attempt, address := page(here, t, acme, "alice@beta.example", asIs)
	_, err = b.Check(here, attempt, b.comesBack(here, t, address))
	provingRefused(t, err, connect.CodePermissionDenied, refusal.ConnectionOtherDomain)

	attempt, address = page(here, t, acme, "alice@acme.test", asIs)
	proven, err = b.Check(here, attempt, b.comesBack(here, t, address))
	require.NoError(t, err)
	require.Len(t, proven.Names, 2)
	assert.Equal(t, identity.Name{
		Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.test", Domain: "acme.test",
	}, proven.Names[1])

	// The alias is Acme's in the one project alone.
	attempt, address = page(there, t, acmeThere, "alice@acme.test", asIs)
	_, err = b.Check(there, attempt, b.comesBack(there, t, address))
	provingRefused(t, err, connect.CodePermissionDenied, refusal.ConnectionOtherDomain)
	assert.Zero(t, beta.asked.Load()+betaThere.asked.Load())
}
