package apps

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

func TestRedeem(t *testing.T) {
	t.Parallel()

	t.Run("an app that is told gets tokens, and none to renew with", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t)
		c := b.codeFor(t, app, b.person(t, "alice@example.com"))

		issued := b.redeems(t, c)
		assert.Empty(t, issued.RenewalToken)
		assert.Equal(t, int64(defaultAccessSeconds), issued.ExpiresIn)
		assert.Equal(t, strings.Join(app.Client.Scopes, " "), issued.Scope)
		claims := b.checksOut(t, app, issued, tokensNonce)
		assert.Equal(t, c.session.UserID, claims.Subject)
		assert.Equal(t, c.session.ID, claims.SessionID)
		assert.Equal(t, c.session.UserID, b.profile(t, issued.AccessToken)["sub"])

		row := b.asked(t, c)
		assert.Equal(t, b.now(), row.CodeUsedAtMs)
		assert.Equal(t, digest(issued.AccessToken), row.AccessTokenHash, "the token itself is kept nowhere")
		assert.Equal(t, b.now()+defaultAccessSeconds*1000, row.AccessExpiresAtMs)
		b.stillInside(t, c.session)

		logged := b.logs.FilterMessage("app tokens issued").All()
		require.Len(t, logged, 1)
		assert.Equal(t, map[string]any{
			refusal.ProjectID("").Key: b.project(), refusal.UserID("").Key: c.session.UserID, "client_id": app.Client.ID,
		}, logged[0].ContextMap())
	})

	t.Run("an app that renews gets its first renewal token", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, ownersUntold)
		c := b.codeFor(t, app, b.person(t, "alice@example.com"))

		issued := b.redeems(t, c)
		assert.Equal(t, int64(renewingAccessSeconds), issued.ExpiresIn)
		id, ours := readRenewal(issued.RenewalToken)
		assert.True(t, ours)
		assert.Equal(t, c.session.ID, id)
		assert.Equal(t, &store.AppRenewal{
			SHA256: renewalDigest(issued.RenewalToken), ProjectID: b.project(), AppSessionID: c.session.ID, MadeAtMs: b.now(),
			AccessSHA256: renewalDigest(issued.AccessToken), AccessExpiresAtMs: b.now() + renewingAccessSeconds*1000,
			IssuedFor: []byte{},
		}, b.renewal(t, c.session, issued.RenewalToken))
		assert.Empty(t, b.asked(t, c).AccessTokenHash, "its access token stands in one place alone")
		assert.Equal(t, c.session.UserID, b.profile(t, issued.AccessToken)["sub"])
	})

	t.Run("a public app trades one with its verifier alone", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, secret, err := b.CreateClient(b.ctx, "", store.ClientPublic, ownersWiki())
		require.NoError(t, err)
		require.Empty(t, secret)
		c := b.codeFor(t, app.Registered, b.person(t, "alice@example.com"))
		b.checksOut(t, app.Registered, b.redeems(t, c), tokensNonce)
	})

	t.Run("one that is sent wrongly is refused, and stays good for the app it belongs to", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, func(r *Registration) { r.RedirectURIs = append(r.RedirectURIs, "https://wiki.example.com/other") })
		other, _ := b.own(t, ownersNamed("Notes"))
		c := b.codeFor(t, app, b.person(t, "alice@example.com"))
		back := c.request.RedirectURI
		for name, sent := range map[string]struct {
			app                     Registered
			code, address, verifier string
		}{
			"by another app":            {other, c.code, back, tokensVerifier},
			"with another address":      {app, c.code, "https://wiki.example.com/other", tokensVerifier},
			"with no address":           {app, c.code, "", tokensVerifier},
			"with a wrong verifier":     {app, c.code, back, strings.Repeat("v", minVerifier)},
			"with the challenge itself": {app, c.code, back, tokensChallenge},
			"with no verifier":          {app, c.code, back, ""},
			"cut short":                 {app, c.code[:len(c.code)-1], back, tokensVerifier},
			"with other letters":        {app, codePrefix + strings.Repeat("A", renewalSecretLen), back, tokensVerifier},
			"empty":                     {app, "", back, tokensVerifier},
		} {
			_, err := b.Redeem(b.ctx, &sent.app, sent.code, sent.address, sent.verifier)
			refused := ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
			assert.Equal(t, notValid("code").Say, refused.Say, "%s: it does not say what was wrong", name)
		}
		b.stillInside(t, c.session)
		b.redeems(t, c)
	})

	t.Run("a gate trades one for the tool it stands before", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, func(r *Registration) { r.Kind = KindGate })
		c := b.codeFor(t, app, b.person(t, "alice@example.com"))
		b.checksOut(t, app, b.redeems(t, c), tokensNonce)
	})

	t.Run("a verifier where there was no challenge is wrong", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, func(r *Registration) { r.RequirePKCE = false })
		c := b.codeFor(t, app, b.person(t, "alice@example.com"), func(row *store.OIDCRequest) { row.Challenge = "" })
		_, err := b.trade(c)
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		_, err = b.Redeem(b.ctx, &app, c.code, c.request.RedirectURI, "")
		require.NoError(t, err)
	})

	for name, spoiled := range map[string]func(t *testing.T, b *ownersBench) tokensCode{
		"its minute is over": func(t *testing.T, b *ownersBench) tokensCode {
			t.Helper()
			c := tokensPlain(t, b)
			b.clock.Add(ownersMinute)
			return c
		},
		"the person was removed from the company": func(t *testing.T, b *ownersBench) tokensCode {
			t.Helper()
			acme, alice := b.company(t, "acme"), b.person(t, "alice@example.com")
			place := b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
			app, _ := b.ofCompany(t, acme)
			c := b.codeFor(t, app, alice)
			b.loses(t, place)
			return c
		},
		"the account may not be signed in to any more": func(t *testing.T, b *ownersBench) tokensCode {
			t.Helper()
			c := tokensPlain(t, b)
			changed, err := store.NewUsers(b.db).SetStatus(b.ctx, c.session.UserID, identity.StatusActive, identity.StatusDeactivated, b.now())
			require.NoError(t, err)
			require.True(t, changed)
			return c
		},
		"the app was changed": func(t *testing.T, b *ownersBench) tokensCode {
			t.Helper()
			c := tokensPlain(t, b)
			changed, err := b.UpdateClient(b.ctx, "", c.app.Client.ID, c.app.Client.Revision, ownersWiki(ownersNamed("Handbook")))
			require.NoError(t, err)
			c.app = changed.Registered
			return c
		},
		"the app was switched off": func(t *testing.T, b *ownersBench) tokensCode {
			t.Helper()
			c := tokensPlain(t, b)
			c.app.Client.Disabled = true
			return c
		},
		"the app speaks SAML now": func(t *testing.T, b *ownersBench) tokensCode {
			t.Helper()
			c := tokensPlain(t, b)
			c.app.App.Kind = KindSAML
			return c
		},
		"the app session ended": func(t *testing.T, b *ownersBench) tokensCode {
			t.Helper()
			c := tokensPlain(t, b)
			_, err := b.End(b.ctx, identity.Which{ProjectID: b.project(), SID: c.session.SID}, EndedSignedOut)
			require.NoError(t, err)
			return c
		},
		"it was taken back": func(t *testing.T, b *ownersBench) tokensCode {
			t.Helper()
			c := tokensPlain(t, b)
			require.NoError(t, b.d.Requests.Revoke(b.ctx, c.request.ID, b.now()))
			return c
		},
		"nobody said yes to the request": func(t *testing.T, b *ownersBench) tokensCode {
			t.Helper()
			app, _ := b.own(t)
			return b.codeFor(t, app, b.person(t, "alice@example.com"), func(row *store.OIDCRequest) { row.Status = store.RequestDenied })
		},
	} {
		t.Run("it gets nothing where "+name, func(t *testing.T) {
			t.Parallel()
			b := newTokensBench(t)
			c := spoiled(t, b)
			issued, err := b.trade(c)
			ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
			assert.Empty(t, issued)
			assert.Zero(t, b.asked(t, c).CodeUsedAtMs)
		})
	}

	t.Run("a new secret takes no code back", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		c := tokensPlain(t, b)
		rotated, _, err := b.RotateSecret(b.ctx, "", c.app.Client.ID, c.app.Client.Revision)
		require.NoError(t, err)
		c.app = rotated.Registered
		b.redeems(t, c)
	})

	t.Run("a project whose provider is off trades none", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		c := tokensPlain(t, b)
		b.settings.provider.On = false
		_, err := b.trade(c)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
		b.settings.provider.On = true
		b.redeems(t, c)
	})

	t.Run("a key that fails spends no code", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, ownersUntold)
		c := b.codeFor(t, app, b.person(t, "alice@example.com"))
		b.signs(tokensFails)
		issued, err := b.trade(c)
		require.ErrorIs(t, err, errTokens)
		assert.Empty(t, issued)
		assert.Zero(t, b.asked(t, c).CodeUsedAtMs)
		assert.Zero(t, b.renewals(t, c.session))
		b.signs(nil)
		b.redeems(t, c)
	})

	for name, change := range map[string]func(*Registration){"is told": func(*Registration) {}, "renews": ownersUntold} {
		t.Run("somebody who leaves while the key signs gets an app that "+name+" nothing", func(t *testing.T) {
			t.Parallel()
			b := newTokensBench(t)
			app, _ := b.own(t, change)
			c := b.codeFor(t, app, b.person(t, "alice@example.com"))
			b.signs(func() error {
				_, err := b.End(b.ctx, identity.Which{ProjectID: b.project(), SID: c.session.SID}, EndedSignedOut)
				return err
			})
			_, err := b.trade(c)
			ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
			row := b.asked(t, c)
			assert.Zero(t, row.CodeUsedAtMs)
			assert.Empty(t, row.AccessTokenHash)
			assert.Equal(t, EndedSignedOut, b.opening(t, c.session).EndedWhy, "it is no code that came twice")
		})
	}
}

// tokensPlain is a code of an app of the project's own that is as good as one can be.
func tokensPlain(t *testing.T, b *ownersBench) tokensCode {
	t.Helper()
	app, _ := b.own(t)
	return b.codeFor(t, app, b.person(t, "alice@example.com"))
}

func TestDrawn(t *testing.T) {
	t.Parallel()
	random := strings.Repeat("A", renewalSecretLen)
	for name, c := range map[string]struct {
		token string
		ours  bool
	}{
		"as it is drawn":     {accessPrefix + random, true},
		"another prefix":     {codePrefix + random, false},
		"no prefix":          {random, false},
		"one letter less":    {accessPrefix + random[1:], false},
		"one letter more":    {accessPrefix + random + "A", false},
		"the prefix alone":   {accessPrefix, false},
		"nothing":            {"", false},
		"a very long string": {accessPrefix + strings.Repeat("A", 1<<20), false},
	} {
		assert.Equal(t, c.ours, drawn(c.token, accessPrefix), name)
	}
}

func TestRedeemTwoAtOnce(t *testing.T) {
	t.Parallel()
	b := newTokensBench(t)
	app, _ := b.own(t, ownersUntold)
	c := b.codeFor(t, app, b.person(t, "alice@example.com"))
	// Both have read a code that nobody used, and have their tokens signed, before either writes.
	var signing sync.WaitGroup
	signing.Add(2)
	b.signs(func() error {
		signing.Done()
		signing.Wait()
		return nil
	})
	issued := make([]Issued, 2)
	errs := ownersAtOnce(
		func() (err error) { issued[0], err = b.trade(c); return err },
		func() (err error) { issued[1], err = b.trade(c); return err },
	)
	b.signs(nil)

	won, lost := 0, 1
	if errs[0] != nil {
		won, lost = 1, 0
	}
	require.NoError(t, errs[won])
	ownersRefused(t, errs[lost], connect.CodeUnauthenticated, refusal.AppSessionEnded)
	assert.Empty(t, issued[lost])
	b.readsNothing(t, issued[won].AccessToken)
	_, err := b.RenewTokens(b.ctx, &app, issued[won].RenewalToken, "")
	ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
	assert.Equal(t, EndedRenewalReused, b.opening(t, c.session).EndedWhy)
}

func TestCodeCameTwice(t *testing.T) {
	t.Parallel()

	t.Run("what it gave stops, and the app is told", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t)
		other, _ := b.own(t, ownersNamed("Notes"))
		alice := b.person(t, "alice@example.com")
		c, beside := b.codeFor(t, app, alice), b.inside(t, other, alice)
		issued := b.redeems(t, c)
		b.clock.Add(ownersMinute)

		_, err := b.Redeem(b.ctx, &other, c.code, c.request.RedirectURI, "")
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		b.readsNothing(t, issued.AccessToken)
		b.putOut(t, EndedRenewalReused, ownersEnds, c.session)
		b.stillInside(t, beside)
		assert.Equal(t, b.now(), b.asked(t, c).RevokedAtMs)
		select {
		case <-b.Due():
		default:
			assert.Fail(t, "the loop that tells apps was not woken")
		}

		closed := b.audited(t, "app_closed")
		require.Len(t, closed, 1)
		assert.Equal(t, app.Client.ID, closed[0].Target)
		assert.Equal(t, alice.id, closed[0].Actor)
		var says map[string]any
		require.NoError(t, json.Unmarshal(closed[0].Details, &says))
		assert.Equal(t, map[string]any{"app_session_id": c.session.ID, "why": EndedRenewalReused, "code_reused": true}, says)
		logged := b.logs.FilterMessage("app code reused").All()
		require.Len(t, logged, 1)
		assert.Equal(t, app.Client.ID, logged[0].ContextMap()["client_id"])
		assert.Equal(t, c.request.ID, logged[0].ContextMap()["request_id"])

		ended := b.opening(t, c.session)
		b.clock.Add(ownersMinute)
		_, err = b.trade(c)
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		assert.Equal(t, ended, b.opening(t, c.session), "a third time changes nothing")
		assert.Len(t, b.audited(t, "app_closed"), 1)
		assert.Equal(t, 1, b.logs.FilterMessage("app code reused").Len())
	})

	t.Run("an app that renews can renew no more", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, ownersUntold)
		c := b.codeFor(t, app, b.person(t, "alice@example.com"))
		issued := b.redeems(t, c)
		_, err := b.trade(c)
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		b.readsNothing(t, issued.AccessToken)
		_, err = b.RenewTokens(b.ctx, &app, issued.RenewalToken, "")
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
	})

	t.Run("a session that is over already ended for what it ended for", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		c := tokensPlain(t, b)
		b.redeems(t, c)
		_, err := b.End(b.ctx, identity.Which{ProjectID: b.project(), SID: c.session.SID}, EndedSignedOut)
		require.NoError(t, err)
		_, err = b.trade(c)
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		assert.Equal(t, EndedSignedOut, b.opening(t, c.session).EndedWhy)
		assert.NotZero(t, b.asked(t, c).RevokedAtMs)
		assert.Zero(t, b.logs.FilterMessage("app code reused").Len())
	})

	t.Run("where one part of it cannot be written, none is, and it is no refusal", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b := newTokensBench(t, cut.Into)
		c := tokensPlain(t, b)
		issued := b.redeems(t, c)
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "audit_events") {
				return storetest.Lost
			}
			return storetest.Answered
		})
		_, err := b.trade(c)
		require.Error(t, err)
		var refused *identity.Refusal
		assert.False(t, errors.As(err, &refused), "the app may ask again")
		cut.When(nil)
		b.stillInside(t, c.session)
		b.profile(t, issued.AccessToken)
		_, err = b.trade(c)
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		b.putOut(t, EndedRenewalReused, ownersEnds, c.session)
	})
}

func TestRenewTokens(t *testing.T) {
	t.Parallel()

	t.Run("new ones, and the access token before gets nothing", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, ownersUntold)
		c := b.codeFor(t, app, b.person(t, "alice@example.com"))
		first := b.redeems(t, c)
		before := b.checksOut(t, app, first, tokensNonce)
		b.clock.Add(ownersMinute)

		next, err := b.RenewTokens(b.ctx, &app, first.RenewalToken, "")
		require.NoError(t, err)
		assert.NotEqual(t, first.AccessToken, next.AccessToken)
		assert.NotEqual(t, first.RenewalToken, next.RenewalToken)
		assert.Equal(t, first.Scope, next.Scope)
		assert.Equal(t, int64(renewingAccessSeconds), next.ExpiresIn)
		b.readsNothing(t, first.AccessToken)
		assert.Equal(t, c.session.UserID, b.profile(t, next.AccessToken)["sub"])

		now := b.checksOut(t, app, next, "")
		assert.NotContains(t, now.Claims, "nonce")
		assert.Equal(t, before.SessionID, now.SessionID)
		assert.Equal(t, before.AuthTime, now.AuthTime, "nobody proved anything again")
		assert.Equal(t, before.IssuedAt+60, now.IssuedAt)

		_, err = b.RenewTokens(b.ctx, &app, next.RenewalToken, "")
		require.NoError(t, err)
	})

	t.Run("a name that changed is told", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, ownersUntold)
		alice := b.person(t, "alice@example.com")
		first := b.redeems(t, b.codeFor(t, app, alice))
		assert.Equal(t, "alice", b.checksOut(t, app, first, tokensNonce).Name)
		b.renamed(t, alice, "Alice Example")
		next, err := b.RenewTokens(b.ctx, &app, first.RenewalToken, "")
		require.NoError(t, err)
		assert.Equal(t, "Alice Example", b.checksOut(t, app, next, "").Name)
	})

	t.Run("somebody who left the company a second ago renews nothing", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		acme, alice := b.company(t, "acme"), b.person(t, "alice@example.com")
		place := b.joins(t, alice, acme, identity.RoleMember, "alice@acme.example")
		app, _ := b.ofCompany(t, acme, ownersUntold)
		c := b.codeFor(t, app, alice)
		first := b.redeems(t, c)
		b.loses(t, place)
		b.clock.Add(1000)
		issued, err := b.RenewTokens(b.ctx, &app, first.RenewalToken, "")
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
		assert.Empty(t, issued)
		b.readsNothing(t, first.AccessToken)
	})

	t.Run("the scopes stay as they were given", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, ownersUntold)
		c := b.codeFor(t, app, b.person(t, "alice@example.com"), func(row *store.OIDCRequest) {
			row.Scopes = []string{ScopeOpenID, ScopeProfile}
		})
		issued := b.redeems(t, c)
		for _, wider := range []string{"openid email", "email", "openid profile admin"} {
			_, err := b.RenewTokens(b.ctx, &app, issued.RenewalToken, wider)
			var refused *ProtocolError
			require.ErrorAs(t, err, &refused, wider)
			assert.Equal(t, invalidScope, refused.Code)
			assert.NotContains(t, refused.Description, "admin", "what was sent is not repeated")
		}
		for _, same := range []string{"openid profile", "profile openid", "openid", "openid profile " + passedOverScope, ""} {
			next, err := b.RenewTokens(b.ctx, &app, issued.RenewalToken, same)
			require.NoError(t, err, same)
			assert.Equal(t, "openid profile", next.Scope, "it says what the tokens are for")
			assert.NotContains(t, b.profile(t, next.AccessToken), "email")
			issued = next
		}
	})

	t.Run("what is no renewal token of this app that renews is refused, and changes nothing", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		alice := b.person(t, "alice@example.com")
		renewing, _ := b.own(t, ownersUntold)
		another, _ := b.own(t, ownersUntold, ownersNamed("Notes"))
		told, _ := b.own(t, ownersNamed("Board"))
		mine, theirs := b.codeFor(t, renewing, alice), b.codeFor(t, told, alice)
		issued := b.redeems(t, mine)
		b.redeems(t, theirs)
		off := renewing
		off.Client.Disabled = true
		for name, sent := range map[string]struct {
			app   Registered
			token string
		}{
			"by another app":                   {another, issued.RenewalToken},
			"an app that is told":              {told, newRenewal(theirs.session.ID)},
			"an app that is off":               {off, issued.RenewalToken},
			"an access token":                  {renewing, issued.AccessToken},
			"nothing":                          {renewing, ""},
			"of a session there never was one": {renewing, newRenewal(identity.NewID())},
		} {
			_, err := b.RenewTokens(b.ctx, &sent.app, sent.token, "")
			refused := ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
			assert.Equal(t, renewalRefused(refusal.AppSessionEnded).Say, refused.Say, name)
		}
		b.stillInside(t, mine.session, theirs.session)
		_, err := b.RenewTokens(b.ctx, &renewing, issued.RenewalToken, "")
		require.NoError(t, err)
	})

	t.Run("a session whose request was taken back renews nothing", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, ownersUntold)
		c := b.codeFor(t, app, b.person(t, "alice@example.com"))
		issued := b.redeems(t, c)
		require.NoError(t, b.d.Requests.Revoke(b.ctx, c.request.ID, b.now()))
		_, err := b.RenewTokens(b.ctx, &app, issued.RenewalToken, "")
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
	})

	t.Run("two tabs that renew with one token at the same moment both go on", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, ownersUntold)
		first := b.redeems(t, b.codeFor(t, app, b.person(t, "alice@example.com")))
		var tabs [2]Issued
		for i := range tabs {
			var err error
			tabs[i], err = b.RenewTokens(b.ctx, &app, first.RenewalToken, "")
			require.NoError(t, err)
		}
		b.readsNothing(t, first.AccessToken)
		for _, tab := range tabs {
			b.profile(t, tab.AccessToken)
			next, err := b.RenewTokens(b.ctx, &app, tab.RenewalToken, "")
			require.NoError(t, err)
			b.readsNothing(t, tab.AccessToken)
			b.profile(t, next.AccessToken)
		}
	})

	t.Run("one that came again ends the session, and the newest is worth nothing then", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, ownersUntold)
		c := b.codeFor(t, app, b.person(t, "alice@example.com"))
		first := b.redeems(t, c)
		next, err := b.RenewTokens(b.ctx, &app, first.RenewalToken, "")
		require.NoError(t, err)
		next, err = b.RenewTokens(b.ctx, &app, next.RenewalToken, "")
		require.NoError(t, err)
		b.clock.Add(ownersReplay + 1)
		_, err = b.RenewTokens(b.ctx, &app, first.RenewalToken, "")
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppRenewalReused)
		b.readsNothing(t, next.AccessToken)
		_, err = b.RenewTokens(b.ctx, &app, next.RenewalToken, "")
		ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)
	})

	t.Run("a key that fails uses up no token, and stops none", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, ownersUntold)
		c := b.codeFor(t, app, b.person(t, "alice@example.com"))
		first := b.redeems(t, c)
		b.signs(tokensFails)
		issued, err := b.RenewTokens(b.ctx, &app, first.RenewalToken, "")
		require.ErrorIs(t, err, errTokens)
		assert.Empty(t, issued)
		b.signs(nil)
		b.profile(t, first.AccessToken)
		assert.Zero(t, b.renewal(t, c.session, first.RenewalToken).UsedAtMs)
		assert.Equal(t, 1, b.renewals(t, c.session))
	})

	t.Run("a project whose provider is off renews none", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, ownersUntold)
		issued := b.redeems(t, b.codeFor(t, app, b.person(t, "alice@example.com")))
		b.settings.provider.On = false
		_, err := b.RenewTokens(b.ctx, &app, issued.RenewalToken, "")
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
	})
}

func TestIssue(t *testing.T) {
	t.Parallel()
	b := newTokensBench(t)
	app, _ := b.own(t, ownersUntold)
	c := b.codeFor(t, app, b.person(t, "alice@example.com"))
	what, err := b.prepare(b.ctx, &app, b.settings.provider, &c.request)
	require.NoError(t, err)
	require.NotNil(t, what)
	what.First = true

	issued, err := b.issue(b.ctx, *what)
	require.NoError(t, err)
	assert.Equal(t, what.Access, issued.AccessToken)
	assert.Empty(t, issued.RenewalToken, "whoever writes the first one gives it")
	b.checksOut(t, app, issued, tokensNonce)
	assert.Zero(t, b.asked(t, c).CodeUsedAtMs, "it writes nothing")

	for left, seconds := range map[int64]int64{1000: 1, 1999: 1, 2000: 2} {
		nearly := *what
		nearly.EndsAt = b.now() + left
		issued, err := b.issue(b.ctx, nearly)
		require.NoError(t, err)
		assert.Equal(t, seconds, issued.ExpiresIn, "with %d milliseconds left", left)
	}
	over := *what
	over.EndsAt = b.now() + 999
	_, err = b.issue(b.ctx, over)
	ownersRefused(t, err, connect.CodeUnauthenticated, refusal.AppSessionEnded)

	b.signs(tokensFails)
	issued, err = b.issue(b.ctx, *what)
	require.ErrorIs(t, err, errTokens)
	assert.Empty(t, issued)
	b.signs(nil)
	b.d.Origins = tokensOrigin{}
	_, err = b.issue(b.ctx, *what)
	require.ErrorIs(t, err, errNoOrigin, "no token is made in the name of nobody")
}

func TestAccessEnds(t *testing.T) {
	t.Parallel()
	const now = ownersNow
	for name, c := range map[string]struct {
		setting, ceiling, sessionEnds, ends int64
		untold                              bool
	}{
		"the setting of the app":              {setting: 600, ceiling: 3600, sessionEnds: now + ownersHour, ends: now + 600_000},
		"the ceiling of the project":          {setting: 3600, ceiling: 900, sessionEnds: now + ownersHour, ends: now + 900_000},
		"an app that renews has five minutes": {setting: 3600, ceiling: 3600, sessionEnds: now + ownersHour, untold: true, ends: now + 300_000},
		"or less where it is set to less":     {setting: 60, ceiling: 3600, sessionEnds: now + ownersHour, untold: true, ends: now + 60_000},
		"ten seconds of the session left":     {setting: 600, ceiling: 3600, sessionEnds: now + 10_000, ends: now + 10_000},
	} {
		app := &Registered{Client: store.OIDCClient{AccessTokenSeconds: c.setting}, App: identity.App{Kind: KindOIDC, SignOutURL: ownersEnds}}
		if c.untold {
			app.App.SignOutURL = ""
		}
		ends := accessEnds(app, Provider{MaxAccessTokenSeconds: c.ceiling}, identity.AppSession{ExpiresAtMs: c.sessionEnds}, now)
		assert.Equal(t, c.ends, ends, name)
	}
}

func TestVerified(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		challenge, verifier string
		right               bool
	}{
		"the pair of the standard":          {tokensChallenge, tokensVerifier, true},
		"another verifier":                  {tokensChallenge, strings.Repeat("v", minVerifier), false},
		"the challenge sent as it is":       {tokensChallenge, tokensChallenge, false},
		"another challenge":                 {strings.Repeat("c", minVerifier), tokensVerifier, false},
		"neither":                           {"", "", true},
		"a verifier without a challenge":    {"", tokensVerifier, false},
		"a challenge without a verifier":    {tokensChallenge, "", false},
		"too short":                         {tokensChallengeOf(strings.Repeat("v", minVerifier-1)), strings.Repeat("v", minVerifier-1), false},
		"as short as may be":                {tokensChallengeOf(strings.Repeat("v", minVerifier)), strings.Repeat("v", minVerifier), true},
		"as long as may be":                 {tokensChallengeOf(strings.Repeat("v", maxVerifier)), strings.Repeat("v", maxVerifier), true},
		"too long":                          {tokensChallengeOf(strings.Repeat("v", maxVerifier+1)), strings.Repeat("v", maxVerifier+1), false},
		"every kind of character":           {tokensChallengeOf(ofVerifiers), ofVerifiers, true},
		"a character that is none of these": {tokensChallengeOf(tokensVerifier + "+"), tokensVerifier + "+", false},
	} {
		assert.Equal(t, c.right, verified(c.challenge, c.verifier), name)
	}
}

// tokensChallengeOf is what an app sends ahead of a verifier.
func tokensChallengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestUserInfo(t *testing.T) {
	t.Parallel()

	t.Run("it says what the scopes let the app read, and is no use of the visit", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t)
		alice := b.person(t, "alice@example.com")
		uses := &tokensUses{}
		b.d.Sessions = uses
		says := b.profile(t, b.reads(t, app, b.inside(t, app, alice)))
		assert.Equal(t, map[string]any{
			"sub": alice.id, "app_role": "Viewer", "name": "alice", "updated_at": b.now() / 1000,
			"email": "alice@example.com", "email_verified": true, "groups": []string{}, "role": identity.RoleMember,
		}, says)
		assert.Zero(t, uses.n.Load())
	})

	for name, spoiled := range map[string]func(t *testing.T, b *ownersBench, app Registered, session identity.AppSession){
		"the person left a moment ago": func(t *testing.T, b *ownersBench, _ Registered, session identity.AppSession) {
			t.Helper()
			require.NoError(t, b.d.Ending.Session(b.ctx, session.SID, identity.End{Why: EndedSignedOut, By: session.UserID}))
		},
		"the app was changed": func(t *testing.T, b *ownersBench, app Registered, _ identity.AppSession) {
			t.Helper()
			_, err := b.UpdateClient(b.ctx, "", app.Client.ID, app.Client.Revision, ownersWiki(ownersNamed("Handbook")))
			require.NoError(t, err)
		},
		"the app is off": func(t *testing.T, b *ownersBench, app Registered, _ identity.AppSession) {
			t.Helper()
			_, err := b.db.Exec(b.ctx, `UPDATE oidc_clients SET disabled = TRUE WHERE project_id = $1 AND id = $2`, b.project(), app.Client.ID)
			require.NoError(t, err)
		},
		"its time is over": func(t *testing.T, b *ownersBench, _ Registered, _ identity.AppSession) {
			t.Helper()
			b.clock.Add(ownersHour)
		},
		"the account may not be signed in to": func(t *testing.T, b *ownersBench, _ Registered, session identity.AppSession) {
			t.Helper()
			changed, err := store.NewUsers(b.db).SetStatus(b.ctx, session.UserID, identity.StatusActive, identity.StatusDeactivated, b.now())
			require.NoError(t, err)
			require.True(t, changed)
		},
		"the request was taken back": func(t *testing.T, b *ownersBench, _ Registered, session identity.AppSession) {
			t.Helper()
			row, err := b.d.Requests.OfAppSession(b.ctx, session.ID)
			require.NoError(t, err)
			require.NotNil(t, row)
			require.NoError(t, b.d.Requests.Revoke(b.ctx, row.ID, b.now()))
		},
	} {
		t.Run("a token opens nothing where "+name, func(t *testing.T) {
			t.Parallel()
			b := newTokensBench(t)
			app, _ := b.own(t)
			session := b.inside(t, app, b.person(t, "alice@example.com"))
			token := b.reads(t, app, session)
			b.profile(t, token)
			spoiled(t, b, app, session)
			b.readsNothing(t, token)
		})
		t.Run("one of an app that renews opens nothing where "+name, func(t *testing.T) {
			t.Parallel()
			b := newTokensBench(t)
			app, _ := b.own(t, ownersUntold)
			session := b.inside(t, app, b.person(t, "alice@example.com"))
			token, _ := b.renewsBy(t, app, session)
			b.profile(t, token)
			spoiled(t, b, app, session)
			b.readsNothing(t, token)
		})
	}

	t.Run("one of an app that renews ends at its own time, and not with the session", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t, ownersUntold)
		c := b.codeFor(t, app, b.person(t, "alice@example.com"))
		token := b.redeems(t, c).AccessToken
		b.clock.Add(renewingAccessSeconds*1000 - 1)
		b.profile(t, token)
		b.clock.Add(1)
		b.readsNothing(t, token)
		b.stillInside(t, c.session)
	})

	t.Run("what is not one of ours is refused alike", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		for _, token := range []string{
			"", "one of somebody else", accessPrefix + strings.Repeat("A", renewalSecretLen),
			codePrefix + strings.Repeat("A", renewalSecretLen), newRenewal(identity.NewID()),
		} {
			b.readsNothing(t, token)
		}
	})

	t.Run("a read that fails is an error, and no answer with less in it", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		b := newTokensBench(t, cut.Into)
		app, _ := b.own(t)
		alice := b.person(t, "alice@example.com")
		b.group(t, "", "Writers", alice)
		token := b.reads(t, app, b.inside(t, app, alice))
		whole := b.profile(t, token)
		for _, table := range []string{"oidc_authorizations", "oidc_clients", "app_sessions", "groups"} {
			cut.When(func(sql string) storetest.Fate {
				if strings.Contains(sql, "FROM "+table) {
					return storetest.Lost
				}
				return storetest.Answered
			})
			tokensFault(t, b, token, table)
			cut.When(nil)
		}
		renewing, _ := b.own(t, ownersUntold, ownersNamed("Notes"))
		renewed, _ := b.renewsBy(t, renewing, b.inside(t, renewing, alice))
		cut.When(func(sql string) storetest.Fate {
			if strings.Contains(sql, "FROM app_renewals") {
				return storetest.Lost
			}
			return storetest.Answered
		})
		tokensFault(t, b, renewed, "app_renewals")
		cut.When(nil)
		b.profile(t, renewed)
		b.people.fault = errTokens
		tokensFault(t, b, token, "accounts")
		b.people.fault = nil
		b.settings.fault = errTokens
		tokensFault(t, b, token, "settings")
		b.settings.fault = nil
		assert.Equal(t, whole, b.profile(t, token))
	})

	t.Run("a project whose provider is off answers nobody", func(t *testing.T) {
		t.Parallel()
		b := newTokensBench(t)
		app, _ := b.own(t)
		token := b.reads(t, app, b.inside(t, app, b.person(t, "alice@example.com")))
		b.settings.provider.On = false
		_, err := b.UserInfo(b.ctx, token)
		ownersRefused(t, err, connect.CodeFailedPrecondition, refusal.AppProviderOff)
	})
}

// tokensFault wants an error that is no refusal, as an app that is refused forgets a token which is good.
func tokensFault(t *testing.T, b *ownersBench, token, what string) {
	t.Helper()
	says, err := b.UserInfo(b.ctx, token)
	require.Error(t, err, what)
	var refused *identity.Refusal
	assert.False(t, errors.As(err, &refused), what)
	assert.Nil(t, says, what)
}

// tokensUses counts how often a session was used.
type tokensUses struct {
	identity.Sessions
	n atomic.Int32
}

func (u *tokensUses) Used(context.Context, string, string) error {
	u.n.Add(1)
	return nil
}
