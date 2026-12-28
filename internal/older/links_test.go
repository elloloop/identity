package older

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// ownLeft begins the way to a provider as an older app does, and returns what comes back from there. The account there
// is 1234.
func ownLeft(ctx context.Context, t *testing.T, w *ownWorld) Back {
	t.Helper()
	left, err := w.s.BeginProvider(ctx, "google", ownBack)
	require.NoError(t, err)
	return Back{Provider: "google", RedirectURI: ownBack, ProofID: left.ProofID, State: left.State, Code: "1234"}
}

func TestLink(t *testing.T) {
	t.Parallel()
	const before = "email " + ownAlice + " main"

	t.Run("added", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))
		link, err := w.s.Link(alice, ownLeft(alice, t, w))
		require.NoError(t, err)
		assert.Equal(t, "google", link.Source)
		assert.Equal(t, "1234", link.Value)
		assert.Equal(t, "alice@mail.example", link.Address)
		assert.Equal(t, ownNow, link.AddedAtMs)
		assert.Equal(t, []string{before, "google 1234"}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	t.Run("on the caller's account already", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice), ownAccountAt("google", "1234")))
		b := ownLeft(alice, t, w)
		_, err := w.s.Link(alice, b)
		signinRefused(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld, sayHeld)
		assert.False(t, w.used(alice, t, b.ProofID))
	})

	t.Run("on another account", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))
		w.person(ctx, t, ownAccountAt("google", "1234"))
		_, err := w.s.Link(alice, ownLeft(alice, t, w))
		signinRefused(t, err, connect.CodeAlreadyExists, refusal.IdentifierHeld, sayHeld)
		assert.Equal(t, []string{before}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})

	// Whoever holds what another way to the provider brought back can add nothing with it, to no account.
	for name, begins := range map[string]func(ctx, alice context.Context, t *testing.T, w *ownWorld) context.Context{
		"somebody else's": func(ctx, _ context.Context, t *testing.T, w *ownWorld) context.Context {
			t.Helper()
			return w.session(ctx, w.person(ctx, t, ownEmail("bob@acme.example")))
		},
		"begun signed out": func(ctx, _ context.Context, _ *testing.T, _ *ownWorld) context.Context { return ctx },
		"begun in another session of the account": func(ctx, alice context.Context, _ *testing.T, w *ownWorld) context.Context {
			return w.session(ctx, identity.CallerOf(alice).UserID)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))
			other := begins(ctx, alice, t, w)
			b := ownLeft(other, t, w)
			_, err := w.s.Link(alice, b)
			signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofOfAnotherSession, sayBeginAgain)
			assert.Equal(t, []string{before}, w.has(alice, t, identity.CallerOf(alice).UserID))
			assert.False(t, w.used(alice, t, b.ProofID))
			if identity.CallerOf(other).UserID == "" {
				return
			}
			_, err = w.s.Link(other, b)
			require.NoError(t, err, "it is still good for the session that began it")
		})
	}

	for name, tt := range map[string]struct {
		change func(b *Back)
		code   connect.Code
		reason refusal.Reason
		say    string
	}{
		"the state differs": {
			change: func(b *Back) { b.State = "another state" },
			code:   connect.CodeUnauthenticated, reason: refusal.ProofAnswerWrong, say: saySignIn,
		},
		"another provider than the one it was begun at": {
			change: func(b *Back) { b.Provider = "github" },
			code:   connect.CodeUnauthenticated, reason: refusal.OAuthProviderMismatch, say: saySignIn,
		},
		"a proof that is none": {
			change: func(b *Back) { b.ProofID = "no proof" },
			code:   connect.CodeUnauthenticated, reason: refusal.OAuthStateInvalid, say: saySignIn,
		},
		"no proof": {
			change: func(b *Back) { b.ProofID = "" },
			code:   connect.CodeUnauthenticated, reason: refusal.OAuthStateInvalid, say: saySignIn,
		},
		"no provider": {
			change: func(b *Back) { b.Provider = "" },
			code:   connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid, say: "provider is required",
		},
		"no code": {
			change: func(b *Back) { b.Code = "" },
			code:   connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid, say: "code is required",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))
			b := ownLeft(alice, t, w)
			tt.change(&b)
			_, err := w.s.Link(alice, b)
			signinRefused(t, err, tt.code, tt.reason, tt.say)
			assert.Equal(t, []string{before}, w.has(alice, t, identity.CallerOf(alice).UserID))
		})
	}

	t.Run("an account without a name", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		visitor := ownNameless(w.session(ctx, w.person(ctx, t)))
		_, err := w.s.Link(visitor, ownLeft(visitor, t, w))
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.ProofAnonymousFirst, sayAnonymous)
		assert.Empty(t, w.has(visitor, t, identity.CallerOf(visitor).UserID))
	})

	t.Run("a session in a recovery hold is refused by the gate", func(t *testing.T) {
		t.Parallel()
		assert.False(t, identity.Asks["LinkIdentity"].Held)
	})

	t.Run("an account a company made", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.addFails = signinNo(connect.CodePermissionDenied, refusal.AccountOfCompany)
		alice := w.session(ctx, w.humanOf(ctx, t, identity.User{ManagedByTenantID: "acme"}, ownEmail(ownAlice)))
		_, err := w.s.Link(alice, ownLeft(alice, t, w))
		signinRefused(t, err, connect.CodePermissionDenied, refusal.AccountOfCompany, sayManaged)
	})

	t.Run("the same twice at once", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		alice := w.session(ctx, w.person(ctx, t, ownEmail(ownAlice)))
		b := ownLeft(alice, t, w)
		link := func() error {
			_, err := w.s.Link(alice, b)
			return err
		}
		var no *identity.Refusal
		require.ErrorAs(t, ownOneOf(t, ownAtOnce(link, link)), &no)
		assert.Equal(t, connect.CodeUnauthenticated, no.Code)
		assert.Equal(t, saySignIn, no.Say)
		assert.Equal(t, []string{before, "google 1234"}, w.has(alice, t, identity.CallerOf(alice).UserID))
	})
}

func TestLinks(t *testing.T) {
	t.Parallel()
	later := func(name *identity.Identifier) { name.AddedAtMs += ownDay }
	company := ownName(identity.Identifier{
		Kind: identity.KindCompany, Source: "connection", Value: "1234", Address: ownAlice,
	}, nil)

	for name, tt := range map[string]struct {
		names []identity.Identifier
		want  []string
	}{
		"none, as an address is not one": {names: []identity.Identifier{ownEmail(ownAlice)}},
		"two in order": {
			names: []identity.Identifier{ownEmail(ownAlice), ownAccountAt("google", "1234", later), ownAccountAt("github", "5678")},
			want:  []string{"github", "google"},
		},
		"one that is suspended": {
			names: []identity.Identifier{ownAccountAt("google", "1234", ownState(identity.IdentifierSuspended))},
			want:  []string{"google"},
		},
		"one that is only offered is not one": {
			names: []identity.Identifier{ownAccountAt("google", "1234", ownState(identity.IdentifierOffered))},
		},
		"a company's sign-in is not one": {names: []identity.Identifier{ownEmail(ownAlice), company}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			links, err := w.s.Links(w.session(ctx, w.person(ctx, t, tt.names...)))
			require.NoError(t, err)
			var got []string
			for _, link := range links {
				got = append(got, link.Source)
			}
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("the names cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.down = errSigninDown
		_, err := w.s.Links(w.session(ctx, "alice"))
		require.ErrorIs(t, err, errSigninDown)
	})
}

func TestUnlink(t *testing.T) {
	t.Parallel()

	for name, provider := range map[string]string{"one of two": "google", "in capitals": " Google "} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			w.opened["by google"], w.opened["by github"] = "google", "github"
			alice := w.session(ctx, w.person(ctx, t,
				ownEmail(ownAlice), ownAccountAt("google", "1234", ownID("google")), ownAccountAt("github", "1234", ownID("github"))))
			require.NoError(t, w.s.Unlink(alice, provider, "1234"))
			assert.Equal(t, []string{"email " + ownAlice + " main", "github 1234"}, w.has(alice, t, identity.CallerOf(alice).UserID))
			assert.Equal(t, []string{"by google"}, w.ended)
		})
	}

	for name, tt := range map[string]struct {
		names           []identity.Identifier
		provider, there string
		code            connect.Code
		reason          refusal.Reason
		say             string
	}{
		"not linked": {
			names: []identity.Identifier{ownEmail(ownAlice)}, provider: "google", there: "1234",
			code: connect.CodeNotFound, reason: refusal.IdentifierUnknown, say: sayNotFound,
		},
		"another account's": {
			names: []identity.Identifier{ownEmail(ownAlice)}, provider: "google", there: "bob",
			code: connect.CodeNotFound, reason: refusal.IdentifierUnknown, say: sayNotFound,
		},
		"the last way in": {
			names: []identity.Identifier{ownAccountAt("google", "1234")}, provider: "google", there: "1234",
			code: connect.CodeFailedPrecondition, reason: refusal.IdentifierLastWay, say: sayLast,
		},
		"a place hangs on it": {
			names:    []identity.Identifier{ownEmail(ownAlice), ownAccountAt("google", "1234", ownID("placed"))},
			provider: "google", there: "1234",
			code: connect.CodeFailedPrecondition, reason: refusal.IdentifierHoldsPlace, say: sayHoldsPlace,
		},
		"no provider": {
			names: []identity.Identifier{ownEmail(ownAlice)}, provider: " ", there: "1234",
			code: connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid, say: "provider is required",
		},
		"no account there": {
			names: []identity.Identifier{ownEmail(ownAlice)}, provider: "google",
			code: connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid, say: "provider_user_id is required",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newOwnWorld(t)
			w.places["placed"] = true
			bob := w.person(ctx, t, ownAccountAt("google", "bob"), ownEmail("bob@acme.example"))
			alice := w.session(ctx, w.person(ctx, t, tt.names...))
			signinRefused(t, w.s.Unlink(alice, tt.provider, tt.there), tt.code, tt.reason, tt.say)
			assert.Len(t, w.has(alice, t, identity.CallerOf(alice).UserID), len(tt.names))
			assert.Len(t, w.has(ctx, t, bob), 2)
		})
	}

	t.Run("the names cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newOwnWorld(t)
		w.down = errSigninDown
		require.ErrorIs(t, w.s.Unlink(w.session(ctx, "alice"), "google", "1234"), errSigninDown)
	})
}
