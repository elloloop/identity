package apps

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	tokensSignedOut = ownersOrigin + SignedOutPath
	tokensBye       = "https://wiki.example.com/bye"
)

// tokensInside is somebody inside an app of the project's own, with an id token the app got for it.
type tokensInside struct {
	session identity.AppSession
	hint    string
}

// hinted has somebody open an app, which gets an id token for it now.
func (b *ownersBench) hinted(t *testing.T, app Registered, p ownersHuman) tokensInside {
	t.Helper()
	c := b.codeFor(t, app, p)
	return tokensInside{session: c.session, hint: b.redeems(t, c).IDToken}
}

// hint signs an id token that says something else than the one an app got.
func (b *ownersBench) hint(t *testing.T, claims map[string]any) string {
	t.Helper()
	token, err := b.signer.SignClaims(b.ctx, claims)
	require.NoError(t, err)
	return token
}

func TestSignOut(t *testing.T) {
	t.Parallel()

	t.Run("a new hint signs out at once", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t)
		in := b.hinted(t, app, b.person(t, "alice@example.com"))
		b.clock.Add(signOutAtOnce * 1000)
		answer, err := b.SignOut(b.ctx, SignOut{IDTokenHint: in.hint, ClientID: app.Client.ID, ReturnTo: tokensBye, State: "a state"})
		require.NoError(t, err)
		assert.Equal(t, SignOutAnswer{Redirect: tokensBye + "?state=a+state"}, answer)
		b.putOut(t, EndedSession, ownersEnds, in.session)

		answer, err = b.SignOut(b.ctx, SignOut{IDTokenHint: in.hint, ReturnTo: tokensBye})
		require.NoError(t, err)
		assert.Equal(t, SignOutAnswer{Redirect: tokensBye}, answer, "a session that is over has nothing left to end")
	})

	t.Run("an old one is asked about, and ends nothing", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t)
		in := b.hinted(t, app, b.person(t, "alice@example.com"))
		b.clock.Add((signOutAtOnce + 1) * 1000)
		answer, err := b.SignOut(b.ctx, SignOut{IDTokenHint: in.hint, ReturnTo: tokensBye, State: "a state"})
		require.NoError(t, err)
		assert.Empty(t, answer.Redirect)
		require.NotNil(t, answer.Ask)
		assert.Equal(t, app.Client.ID, answer.Ask.ClientID)
		b.stillInside(t, in.session)
	})

	t.Run("no hint signs nobody out", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t)
		in := b.hinted(t, app, b.person(t, "alice@example.com"))
		for name, c := range map[string]struct {
			sent SignOut
			next string
		}{
			"nothing at all":                   {SignOut{}, tokensSignedOut},
			"an app and an address of it":      {SignOut{ClientID: app.Client.ID, ReturnTo: tokensBye}, tokensBye},
			"an address and no app":            {SignOut{ReturnTo: tokensBye}, tokensSignedOut},
			"an app and an address of another": {SignOut{ClientID: app.Client.ID, ReturnTo: "https://elsewhere.example.com"}, tokensSignedOut},
		} {
			answer, err := b.SignOut(b.ctx, c.sent)
			require.NoError(t, err, name)
			assert.Equal(t, SignOutAnswer{Redirect: c.next}, answer, name)
		}
		b.stillInside(t, in.session)
	})

	t.Run("a company's app gets a browser back only where somebody was inside it", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		alice, acme := b.person(t, "alice@example.com"), b.company(t, "acme")
		b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
		app, _ := b.ofCompany(t, acme)
		in := b.hinted(t, app, alice)
		for _, c := range []struct {
			name string
			sent SignOut
			next string
		}{
			{"with no hint", SignOut{ClientID: app.Client.ID, ReturnTo: tokensBye}, tokensSignedOut},
			{"with somebody inside", SignOut{IDTokenHint: in.hint, ReturnTo: tokensBye}, tokensBye},
			{"with nobody inside any more", SignOut{IDTokenHint: in.hint, ReturnTo: tokensBye}, tokensSignedOut},
		} {
			answer, err := b.SignOut(b.ctx, c.sent)
			require.NoError(t, err, c.name)
			assert.Equal(t, SignOutAnswer{Redirect: c.next}, answer, c.name)
		}
	})

	t.Run("what is no hint of this app here is refused", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t)
		other, _ := b.own(t, ownersNamed("Notes"))
		c := b.codeFor(t, app, b.person(t, "alice@example.com"))
		issued := b.redeems(t, c)
		now := b.now() / 1000
		says := func(name string, value any) map[string]any {
			claims := map[string]any{
				"iss": ownersOrigin + IssuerPath, "aud": app.Client.ID, "sub": c.session.UserID, "sid": c.session.ID,
				"iat": now, "exp": now + 300, "purpose": idTokenPurpose,
			}
			claims[name] = value
			return claims
		}
		for name, sent := range map[string]SignOut{
			"of another app":         {IDTokenHint: issued.IDToken, ClientID: other.Client.ID},
			"of another project":     {IDTokenHint: b.hint(t, says("iss", "https://sign-in.acme.example/oidc"))},
			"signed for another use": {IDTokenHint: b.hint(t, says("purpose", "access"))},
			"with no session":        {IDTokenHint: b.hint(t, says("sid", ""))},
			"cut short":              {IDTokenHint: issued.IDToken[:len(issued.IDToken)-4]},
			"an access token":        {IDTokenHint: issued.AccessToken},
		} {
			sent.ReturnTo = tokensBye
			answer, err := b.SignOut(b.ctx, sent)
			refused := ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
			assert.NotContains(t, refused.Say, sent.IDTokenHint, name)
			assert.Empty(t, answer, name)
		}
		b.stillInside(t, c.session)
	})

	t.Run("a hint of somebody else's session signs nobody out", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t)
		alice, bob := b.person(t, "alice@example.com"), b.person(t, "bob@example.com")
		in := b.inside(t, app, alice)
		now := b.now() / 1000
		answer, err := b.SignOut(b.ctx, SignOut{ReturnTo: tokensBye, IDTokenHint: b.hint(t, map[string]any{
			"iss": ownersOrigin + IssuerPath, "aud": app.Client.ID, "sub": bob.id, "sid": in.ID, "iat": now, "exp": now + 300,
			"purpose": idTokenPurpose,
		})})
		require.NoError(t, err)
		assert.Equal(t, SignOutAnswer{Redirect: tokensBye}, answer)
		b.stillInside(t, in)
	})

	t.Run("what is too long is refused before anything is read", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t)
		in := b.hinted(t, app, b.person(t, "alice@example.com"))
		for reason, sent := range map[refusal.Reason]SignOut{
			refusal.AppStateInvalid:   {IDTokenHint: in.hint, ReturnTo: tokensBye, State: strings.Repeat("s", maxStateBytes+1)},
			refusal.AppRequestUnknown: {IDTokenHint: in.hint, ReturnTo: tokensBye + "?" + strings.Repeat("a", maxURIBytes)},
		} {
			_, err := b.SignOut(b.ctx, sent)
			refused := ownersRefused(t, err, connect.CodeInvalidArgument, reason)
			assert.Less(t, len(refused.Say), 100, "%s: what was sent is not repeated", reason)
		}
		b.stillInside(t, in.session)
		answer, err := b.SignOut(b.ctx, SignOut{IDTokenHint: in.hint, ReturnTo: tokensBye, State: strings.Repeat("s", maxStateBytes)})
		require.NoError(t, err)
		assert.Equal(t, tokensBye+"?state="+strings.Repeat("s", maxStateBytes), answer.Redirect)
	})

	t.Run("a project whose provider is off, or that has no origin, answers none", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		b.settings.provider.On = false
		_, err := b.SignOut(b.ctx, SignOut{})
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
		b.settings.provider.On = true
		b.d.Origins = tokensOrigin{}
		_, err = b.SignOut(b.ctx, SignOut{})
		require.ErrorIs(t, err, errNoOrigin)
	})

	t.Run("an end that fails sends nobody away as if signed out", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t)
		in := b.hinted(t, app, b.person(t, "alice@example.com"))
		b.d.Ending = tokensEnding{}
		answer, err := b.SignOut(b.ctx, SignOut{IDTokenHint: in.hint, ReturnTo: tokensBye})
		require.ErrorIs(t, err, errTokens)
		assert.Empty(t, answer)
	})
}

func TestAskFirst(t *testing.T) {
	t.Parallel()
	b := newTokensBench(t)
	app, _ := b.own(t)
	alice := b.person(t, "alice@example.com")
	session := b.inside(t, app, alice)
	ask, err := b.askFirst(b.ctx, session, &app, SignOut{ReturnTo: tokensBye, State: "a state", IDTokenHint: "a hint"})
	require.NoError(t, err)
	assert.Equal(t, SignOutAsk{
		Ticket: ask.Ticket, Browser: ask.Browser, ClientID: app.Client.ID, ClientName: "Wiki", ReturnTo: tokensBye, State: "a state",
	}, *ask)
	require.NotEmpty(t, ask.Browser)

	acme := b.company(t, "acme")
	b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
	theirs, _ := b.ofCompany(t, acme)
	of, err := b.askFirst(b.ctx, b.inside(t, theirs, alice), &theirs, SignOut{})
	require.NoError(t, err)
	assert.Empty(t, of.ClientName, "anybody may read the page, and a company typed the name")

	const endpoint = ownersOrigin + EndSessionPath
	userID, sessionID, err := jwt.VerifyOIDCLogoutTicket(ask.Ticket, b.signer, endpoint, app.Client.ID, digest(ask.Browser))
	require.NoError(t, err)
	assert.Equal(t, alice.id, userID)
	assert.Equal(t, session.ID, sessionID)
	for name, browser := range map[string]string{"another browser": digest("another"), "none": "", "the secret itself": ask.Browser} {
		_, _, err = jwt.VerifyOIDCLogoutTicket(ask.Ticket, b.signer, endpoint, app.Client.ID, browser)
		require.Error(t, err, name)
	}

	for _, part := range strings.Split(ask.Ticket, ".")[:2] {
		says, err := base64.RawURLEncoding.DecodeString(part)
		require.NoError(t, err)
		assert.NotContains(t, string(says), ask.Browser, "the page shows the ticket, which holds only a digest of the secret")
	}
	again, err := b.askFirst(b.ctx, session, &app, SignOut{})
	require.NoError(t, err)
	assert.NotEqual(t, ask.Browser, again.Browser)

	b.signs(tokensFails)
	_, err = b.askFirst(b.ctx, session, &app, SignOut{})
	require.ErrorIs(t, err, errTokens)
}

func TestConfirmSignOut(t *testing.T) {
	t.Parallel()

	// asked is somebody inside an app who is asked whether to sign out, and the form of a yes.
	asked := func(t *testing.T, b *ownersBench) (identity.AppSession, SignOutConfirmed) {
		t.Helper()
		app, _ := b.own(t)
		session := b.inside(t, app, b.person(t, "alice@example.com"))
		ask, err := b.askFirst(b.ctx, session, &app, SignOut{})
		require.NoError(t, err)
		return session, SignOutConfirmed{
			Ticket: ask.Ticket, Browser: ask.Browser, ClientID: app.Client.ID, ReturnTo: tokensBye, State: "a state",
		}
	}

	t.Run("right, and once more", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		session, yes := asked(t, b)
		next, err := b.ConfirmSignOut(b.ctx, yes)
		require.NoError(t, err)
		assert.Equal(t, tokensBye+"?state=a+state", next)
		b.putOut(t, EndedSession, ownersEnds, session)

		ended := b.opening(t, session)
		next, err = b.ConfirmSignOut(b.ctx, yes)
		require.NoError(t, err)
		assert.Equal(t, tokensBye+"?state=a+state", next)
		assert.Equal(t, ended, b.opening(t, session))
	})

	t.Run("wrong, it signs nobody out", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		session, yes := asked(t, b)
		other, _ := b.own(t, ownersNamed("Notes"))
		for name, change := range map[string]func(*SignOutConfirmed){
			"another browser":             func(c *SignOutConfirmed) { c.Browser = "another" },
			"no cookie":                   func(c *SignOutConfirmed) { c.Browser = "" },
			"a ticket for another app":    func(c *SignOutConfirmed) { c.ClientID = other.Client.ID },
			"no app":                      func(c *SignOutConfirmed) { c.ClientID = "" },
			"no ticket":                   func(c *SignOutConfirmed) { c.Ticket = "" },
			"an address that is too long": func(c *SignOutConfirmed) { c.ReturnTo = strings.Repeat("a", maxURIBytes+1) },
		} {
			sent := yes
			change(&sent)
			next, err := b.ConfirmSignOut(b.ctx, sent)
			ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
			assert.Empty(t, next, name)
		}
		long := yes
		long.State = strings.Repeat("s", maxStateBytes+1)
		next, err := b.ConfirmSignOut(b.ctx, long)
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppStateInvalid)
		assert.Empty(t, next)
		b.stillInside(t, session)
	})

	t.Run("a page of five minutes ago is too old", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		// Whoever reads the ticket looks at the clock on the wall, so the page is the one that is moved.
		b.clock.Store(identity.NowMs() - signOutAskedMs - 1000)
		session, yes := asked(t, b)
		_, err := b.ConfirmSignOut(b.ctx, yes)
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
		b.stillInside(t, session)
	})

	t.Run("a ticket of another project's page is none here", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		session, yes := asked(t, b)
		now := time.UnixMilli(b.now())
		var err error
		yes.Ticket, err = b.signer.SignOIDCLogoutTicket(b.ctx, jwt.OIDCLogoutTicket{
			Endpoint: "https://sign-in.acme.example" + EndSessionPath, ClientID: yes.ClientID, UserID: session.UserID,
			SessionID: session.ID, Browser: digest(yes.Browser), IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
		})
		require.NoError(t, err)
		_, err = b.ConfirmSignOut(b.ctx, yes)
		ownersRefused(t, err, connect.CodeInvalidArgument, refusal.AppRequestUnknown)
		b.stillInside(t, session)
	})

	t.Run("a project whose provider is off takes none", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		session, yes := asked(t, b)
		b.settings.provider.On = false
		_, err := b.ConfirmSignOut(b.ctx, yes)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
		b.stillInside(t, session)
	})
}

func TestLeaves(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	acme, beta, alice := b.company(t, "acme"), b.company(t, "beta"), b.person(t, "alice@example.com")
	b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
	b.joins(t, alice, beta, identity.RoleMember, "alice@beta.example")
	theirs, _ := b.ofCompany(t, acme)
	another, _ := b.ofCompany(t, beta)
	ours, _ := b.own(t)
	acmes, betas, project := b.inside(t, theirs, alice), b.inside(t, another, alice), b.inside(t, ours, alice)

	require.NoError(t, b.leaves(b.ctx, acmes, &theirs))
	b.putOut(t, EndedSignedOut, ownersEnds, acmes)
	b.stillInside(t, betas, project)
	_, err := b.d.Visitors.Visitor(b.ctx, alice.sid, "", "")
	require.NoError(t, err, "a company signs nobody out of the rest of their login")

	require.NoError(t, b.leaves(b.ctx, project, &ours))
	b.putOut(t, EndedSession, ownersEnds, betas, project)
	_, err = b.d.Visitors.Visitor(b.ctx, alice.sid, "", "")
	ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
}

func TestReturnTo(t *testing.T) {
	t.Parallel()
	b := newOwnersBench(t)
	const withQueryOfItsOwn = "https://wiki.example.com/bye?from=wiki&state=old"
	app, _ := b.own(t, func(r *Registration) {
		r.PostLogoutRedirectURIs = append(r.PostLogoutRedirectURIs, withQueryOfItsOwn)
	})
	off, _ := b.own(t, ownersNamed("Notes"), ownersOff)
	for name, c := range map[string]struct{ clientID, address, state, next string }{
		"registered":                     {app.Client.ID, tokensBye, "", tokensBye},
		"registered, with a state":       {app.Client.ID, tokensBye, "a&b=c", tokensBye + "?state=a%26b%3Dc"},
		"with a query of its own":        {app.Client.ID, withQueryOfItsOwn, "", withQueryOfItsOwn},
		"with both":                      {app.Client.ID, withQueryOfItsOwn, "new", "https://wiki.example.com/bye?from=wiki&state=new"},
		"not registered":                 {app.Client.ID, "https://elsewhere.example.com/", "a state", tokensSignedOut},
		"registered but for one letter":  {app.Client.ID, tokensBye + "/", "a state", tokensSignedOut},
		"an address for coming in alone": {app.Client.ID, app.Client.RedirectURIs[0], "", tokensSignedOut},
		"no address":                     {app.Client.ID, "", "a state", tokensSignedOut},
		"the app is off":                 {off.Client.ID, tokensBye, "", tokensSignedOut},
		"no app named":                   {"", tokensBye, "", tokensSignedOut},
		"no id of an app":                {"the wiki", tokensBye, "", tokensSignedOut},
		"an app there is none of":        {clientPrefix + strings.Repeat("a", clientRandomLen), tokensBye, "", tokensSignedOut},
	} {
		next, err := b.returnTo(b.ctx, c.clientID, c.address, c.state, false)
		require.NoError(t, err, name)
		assert.Equal(t, c.next, next, name)
	}
	theirs, _ := b.ofCompany(t, b.company(t, "acme"))
	for wasIn, goes := range map[bool]string{true: tokensBye, false: tokensSignedOut} {
		next, err := b.returnTo(b.ctx, theirs.Client.ID, tokensBye, "", wasIn)
		require.NoError(t, err)
		assert.Equal(t, goes, next, "a company's app, where somebody was inside: %t", wasIn)
	}
}

// tokensEnding fails to end a session.
type tokensEnding struct{ identity.Ending }

func (tokensEnding) Session(context.Context, string, identity.End) error { return errTokens }
