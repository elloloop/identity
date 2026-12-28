package older

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const providerReturn = "https://app.example.com/back"

// providerIn returns the context of a call from a session of Alice.
func providerIn(ctx context.Context, sid string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{UserID: "alice", SID: sid, ProjectID: identity.ProjectOf(ctx).ID})
}

// providerLeft begins a sign-in at a provider as an older app does, and returns what the app sends when it is back.
func providerLeft(ctx context.Context, t *testing.T, w *signinWorld) Back {
	t.Helper()
	leaving, err := w.s.BeginProvider(ctx, "google", providerReturn)
	require.NoError(t, err)
	return Back{Provider: "google", RedirectURI: providerReturn, ProofID: leaving.ProofID, State: leaving.State, Code: "provider-code"}
}

func TestBeginProvider(t *testing.T) {
	t.Parallel()

	for _, provider := range []string{"google", "microsoft", "apple", "github", " Google "} {
		t.Run(provider, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			leaving, err := w.s.BeginProvider(w.ctx, provider, " "+providerReturn+" ")
			require.NoError(t, err)
			assert.Equal(t, []identity.Start{{
				Use: identity.ProofSignIn, Way: identity.WayProvider,
				Provider: strings.ToLower(strings.TrimSpace(provider)), RedirectURI: providerReturn,
			}}, w.asked)
			assert.Equal(t, Leaving{
				URL: w.page, State: "state-1", ProofID: leaving.ProofID, ExpiresIn: int64(signinLasts.Seconds()),
			}, leaving)
			a := w.proof(t, leaving.ProofID)
			assert.Equal(t, identity.WayProvider, a.Way)
			assert.Empty(t, a.SID, "nobody is signed in")
		})
	}
	t.Run("somebody is signed in", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		a := w.proof(t, providerLeft(providerIn(w.ctx, "sid-now"), t, w).ProofID)
		assert.Equal(t, "sid-now", a.SID, "a link asks which session went there")
		assert.Equal(t, identity.ProofSignIn, a.Use)
		assert.Empty(t, a.UserID)
	})
	for _, tc := range []struct {
		name string
		no   *identity.Refusal
		code connect.Code
		say  string
	}{
		{"providers are off", signinNo(connect.CodeFailedPrecondition, refusal.ProofWayNotAllowed), connect.CodeUnavailable, "oauth login is not configured"},
		{"unknown, or one the project has not", signinNo(connect.CodeFailedPrecondition, refusal.ProviderNotOffered), connect.CodeInvalidArgument, sayProvider},
		{"the address to come back to is not on the list", signinNo(connect.CodeInvalidArgument, refusal.ReturnNotAllowed), connect.CodeInvalidArgument, "a sentence of the newer calls"},
		{"the provider does not answer", signinNo(connect.CodeUnavailable, refusal.ProviderUnreachable), connect.CodeUnavailable, "a sentence of the newer calls"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			w.refuses = func(identity.Start) error { return tc.no }
			leaving, err := w.s.BeginProvider(w.ctx, "google", providerReturn)
			signinRefused(t, err, tc.code, tc.no.Reason, tc.say)
			assert.Zero(t, leaving)
		})
	}
	t.Run("empty fields", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		_, err := w.s.BeginProvider(w.ctx, " ", providerReturn)
		signinRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "provider is required")
		_, err = w.s.BeginProvider(w.ctx, "google", " ")
		signinRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "redirect uri is required")
		assert.Empty(t, w.asked)
	})
	t.Run("a page without a state is a fault", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.page = "https://provider.example.com/authorize"
		_, err := w.s.BeginProvider(w.ctx, "google", providerReturn)
		signinFault(t, err)
	})
}

func TestStateOf(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, address, want string }{
		{"one", "https://provider.example.com/authorize?state=secret-state&scope=openid", "secret-state"},
		{"escaped", "https://provider.example.com/authorize?state=secret%2Bstate%3D", "secret+state="},
		{"none", "https://provider.example.com/authorize?scope=openid", ""},
		{"empty", "https://provider.example.com/authorize?state=", ""},
		{"two", "https://provider.example.com/authorize?state=secret-state&state=secret-other", ""},
		{"not an address", "https://provider.example.com/\x7f?state=secret-state", ""},
		{"a query that does not parse", "https://provider.example.com/authorize?state=secret-state%zz", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := stateOf(tc.address)
			assert.Equal(t, tc.want, got)
			if tc.want != "" {
				require.NoError(t, err)
				return
			}
			signinFault(t, err)
			assert.NotContains(t, err.Error(), "secret", "whoever reads the log cannot finish the sign-in")
		})
	}
}

func TestProvider(t *testing.T) {
	t.Parallel()

	t.Run("an account that is there", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		back := providerLeft(w.ctx, t, w)
		back.AppleUserJSON = `{"name":{"firstName":"Alice"}}`
		got, err := w.s.Provider(w.ctx, back)
		require.NoError(t, err)
		signinSession(t, got, "alice")
		assert.Equal(t, []Finish{{ProofID: back.ProofID, Answer: identity.Answer{Redirect: &identity.Redirect{
			Code: "provider-code", State: "state-1", AppleUserJSON: back.AppleUserJSON,
		}}}}, w.finished)
	})
	t.Run("a new one", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		back := providerLeft(w.ctx, t, w)
		w.finishes = func(f Finish) (Finished, error) {
			if f.MakeAccount {
				return signinOpens("new"), nil
			}
			return Finished{Unheld: &Unheld{ProofID: f.ProofID}}, nil
		}
		got, err := w.s.Provider(w.ctx, back)
		require.NoError(t, err)
		signinSession(t, got, "new")
	})
	t.Run("the account the provider's address gets back", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		back := providerLeft(w.ctx, t, w)
		w.finishes = func(f Finish) (Finished, error) {
			if f.PickUserID != "" {
				return signinOpens(f.PickUserID), nil
			}
			return Finished{Pick: &Pick{ProofID: f.ProofID, Own: "bob"}}, nil
		}
		got, err := w.s.Provider(w.ctx, back)
		require.NoError(t, err)
		signinSession(t, got, "bob")
	})
	t.Run("a second step has no field here", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		back := providerLeft(w.ctx, t, w)
		w.finishes = func(f Finish) (Finished, error) {
			return Finished{Next: &Next{ProofID: f.ProofID, AnyOf: identity.Step{secondAuthenticator}}}, nil
		}
		got, err := w.s.Provider(w.ctx, back)
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantLoginPolicy, sayOtherWay)
		assert.Zero(t, got)
	})
	for _, tc := range []struct {
		name string
		// change changes the world or what the app sends.
		change func(t *testing.T, w *signinWorld, back *Back)
		reason refusal.Reason
	}{
		{"the state of another sign-in", func(t *testing.T, w *signinWorld, back *Back) {
			t.Helper()
			back.State = "state-of-another"
			w.fails(signinNo(connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid))
		}, refusal.ProviderAnswerInvalid},
		{"no state token", func(_ *testing.T, _ *signinWorld, back *Back) { back.ProofID = "" }, refusal.OAuthStateInvalid},
		{"used", func(t *testing.T, w *signinWorld, back *Back) {
			t.Helper()
			w.uses(t, back.ProofID)
		}, refusal.OAuthStateInvalid},
		{"over", func(_ *testing.T, w *signinWorld, _ *Back) { w.later(signinLasts) }, refusal.OAuthStateInvalid},
		{"the provider refuses the code", func(_ *testing.T, w *signinWorld, _ *Back) {
			w.fails(signinNo(connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid))
		}, refusal.ProviderAnswerInvalid},
		{"the provider names an address without saying it is proved", func(_ *testing.T, w *signinWorld, _ *Back) {
			w.fails(signinNo(connect.CodeUnauthenticated, refusal.ProofOpensNothing))
		}, refusal.ProofOpensNothing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			back := providerLeft(w.ctx, t, w)
			tc.change(t, w, &back)
			got, err := w.s.Provider(w.ctx, back)
			signinRefused(t, err, connect.CodeUnauthenticated, tc.reason, saySignIn)
			assert.Zero(t, got)
		})
	}
	t.Run("empty fields", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		for say, change := range map[string]func(back *Back){
			"provider is required":     func(back *Back) { back.Provider = " " },
			"code is required":         func(back *Back) { back.Code = "" },
			"redirect uri is required": func(back *Back) { back.RedirectURI = "" },
		} {
			back := Back{Provider: "google", RedirectURI: providerReturn, ProofID: "proof", State: "state-1", Code: "provider-code"}
			change(&back)
			_, err := w.s.Provider(w.ctx, back)
			signinRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid, say)
		}
		assert.Empty(t, w.finished)
	})
}

func TestBack(t *testing.T) {
	t.Parallel()
	hers := &Adopted{Use: identity.ProofOneCall, UserID: "alice", SID: "sid-now"}

	t.Run("right", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		back := providerLeft(w.ctx, t, w)
		back.Provider = " Google "
		f, err := w.s.back(w.ctx, back, nil)
		require.NoError(t, err)
		assert.Equal(t, signinOpens("alice"), f)
	})
	t.Run("a sign-in does not ask which session went there", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		back := providerLeft(providerIn(w.ctx, "sid-now"), t, w)
		f, err := w.s.back(w.ctx, back, nil)
		require.NoError(t, err)
		assert.Equal(t, signinOpens("alice"), f)
	})
	t.Run("the caller's call takes it over", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		back := providerLeft(providerIn(w.ctx, "sid-now"), t, w)
		_, err := w.s.back(w.ctx, back, hers)
		require.NoError(t, err)
		a := w.proof(t, back.ProofID)
		assert.Equal(t, *hers, Adopted{Use: a.Use, UserID: a.UserID, SID: a.SID})
	})
	for name, sid := range map[string]string{"begun signed out": "", "begun in another session": "sid-other"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			back := providerLeft(providerIn(w.ctx, sid), t, w)
			before := w.proof(t, back.ProofID)
			_, err := w.s.back(w.ctx, back, hers)
			signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofOfAnotherSession, sayBeginAgain)
			assert.Empty(t, w.finished, "nothing is asked of the provider")
			assert.Equal(t, before, w.proof(t, back.ProofID))
		})
	}
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, w *signinWorld, back *Back)
		reason refusal.Reason
	}{
		{"another provider", func(_ *testing.T, _ *signinWorld, back *Back) { back.Provider = "github" }, refusal.OAuthProviderMismatch},
		{"over", func(_ *testing.T, w *signinWorld, _ *Back) { w.later(signinLasts) }, refusal.OAuthStateInvalid},
		{"the newer call began it", func(t *testing.T, w *signinWorld, back *Back) {
			t.Helper()
			asked, err := w.StartProof(w.ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayProvider, Provider: "google"})
			require.NoError(t, err)
			back.ProofID = asked.Attempt.ID
		}, refusal.OAuthStateInvalid},
		{"it is a proof of another way", func(t *testing.T, w *signinWorld, back *Back) {
			t.Helper()
			back.ProofID = w.codeSent(t, signinAddress)
		}, refusal.OAuthStateInvalid},
		{"another account took it over", func(t *testing.T, w *signinWorld, back *Back) {
			t.Helper()
			ok, err := w.s.Proofs.Adopt(w.ctx, back.ProofID, Adopted{Use: identity.ProofOneCall, UserID: "bob", SID: hers.SID}, w.nowMs.Load())
			require.NoError(t, err)
			require.True(t, ok)
		}, refusal.OAuthStateInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			back := providerLeft(providerIn(w.ctx, hers.SID), t, w)
			tc.change(t, w, &back)
			_, err := w.s.back(w.ctx, back, hers)
			signinRefused(t, err, connect.CodeUnauthenticated, tc.reason, saySignIn)
			assert.Empty(t, w.finished)
		})
	}
	t.Run("another state is compared where the proof is finished", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		back := providerLeft(w.ctx, t, w)
		back.State = "state-of-another"
		differs := signinNo(connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid)
		w.fails(differs)
		_, err := w.s.back(w.ctx, back, nil)
		assert.Same(t, differs, err)
		require.Len(t, w.finished, 1)
		assert.Equal(t, "state-of-another", w.finished[0].Answer.Redirect.State)
	})
	t.Run("two accounts bring it at once, and the one that went there finishes", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		back := providerLeft(providerIn(w.ctx, hers.SID), t, w)
		var both sync.WaitGroup
		start, errs := make(chan struct{}), make([]error, 2)
		for i, by := range []*Adopted{hers, {Use: identity.ProofOneCall, UserID: "bob", SID: "sid-of-bob"}} {
			both.Go(func() {
				<-start
				_, errs[i] = w.s.back(w.ctx, back, by)
			})
		}
		close(start)
		both.Wait()
		require.NoError(t, errs[0])
		signinRefused(t, errs[1], connect.CodeUnauthenticated, refusal.ProofOfAnotherSession, sayBeginAgain)
		assert.Len(t, w.finished, 1)
	})
}

func TestNative(t *testing.T) {
	t.Parallel()
	const token, nonce = "header.payload.signature", "nonce-of-the-app"
	digest := sha256.Sum256([]byte(nonce))

	for name, sent := range map[string]string{
		"a nonce": nonce, "its digest in hex": hex.EncodeToString(digest[:]),
		"its digest in base64url": base64.RawURLEncoding.EncodeToString(digest[:]), "no nonce": "",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			got, err := w.s.Native(w.ctx, " Google ", token, sent)
			require.NoError(t, err)
			signinSession(t, got, "alice")
			assert.Equal(t, []identity.Start{{
				Use: identity.ProofSignIn, Way: identity.WayProvider, Provider: "google", OwnNonce: &sent,
			}}, w.asked, "whoever checks the token compares it, in each form")
			require.Len(t, w.finished, 1)
			assert.Equal(t, identity.Answer{IDToken: token}, w.finished[0].Answer)
		})
	}
	for _, tc := range []struct {
		name string
		no   *identity.Refusal
		code connect.Code
		say  string
	}{
		{"another nonce, another app, or over", signinNo(connect.CodeUnauthenticated, refusal.ProviderAnswerInvalid), connect.CodeUnauthenticated, saySignIn},
		{"the same token twice", signinNo(connect.CodeUnauthenticated, refusal.NativeTokenUsed), connect.CodeUnauthenticated, saySignIn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			w.fails(tc.no)
			_, err := w.s.Native(w.ctx, "google", token, nonce)
			signinRefused(t, err, tc.code, tc.no.Reason, tc.say)
		})
	}
	for _, tc := range []struct {
		name   string
		reason refusal.Reason
		code   connect.Code
		say    string
	}{
		{"providers are off", refusal.ProofWayNotAllowed, connect.CodeFailedPrecondition, "native oauth login is not enabled"},
		{"the project has not set up this one", refusal.ProviderNotOffered, connect.CodeInvalidArgument, sayProvider},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newSigninWorld(t)
			w.refuses = func(identity.Start) error { return signinNo(connect.CodeFailedPrecondition, tc.reason) }
			_, err := w.s.Native(w.ctx, "google", token, nonce)
			signinRefused(t, err, tc.code, tc.reason, tc.say)
			assert.Empty(t, w.finished)
		})
	}

	t.Run("a provider without a kit", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		for _, provider := range []string{"github", ""} {
			_, err := w.s.Native(w.ctx, provider, token, nonce)
			signinRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "this provider gives an app no token to sign in with")
		}
		_, err := w.s.Native(w.ctx, "google", " ", nonce)
		signinRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "id_token is required")
		assert.Empty(t, w.asked)
	})
}

// providerHosted is the hosted page of a provider: one code, made for one verifier or for none.
type providerHosted struct {
	Hosted
	code, verifier, proofID string
}

func (h providerHosted) Redeem(_ context.Context, code, verifier string) (string, identity.Redirect, error) {
	if code != h.code || verifier != h.verifier {
		return "", identity.Redirect{}, signinNo(connect.CodeUnauthenticated, refusal.OAuthCodeInvalid)
	}
	return h.proofID, identity.Redirect{Code: "provider-code", State: "state-1"}, nil
}

func TestRedeem(t *testing.T) {
	t.Parallel()
	const code = "hosted-code"
	verifier := strings.Repeat("v", 43)
	world := func(t *testing.T, verifier string) *signinWorld {
		t.Helper()
		w := newSigninWorld(t)
		w.s.Hosted = providerHosted{code: code, verifier: verifier, proofID: "proof"}
		return w
	}
	// once lets the proof behind the code finish one time.
	once := func(w *signinWorld) {
		spent := false
		w.finishes = func(Finish) (Finished, error) { // one at a time, as FinishProof holds the lock
			if spent {
				return Finished{}, signinNo(connect.CodeUnauthenticated, refusal.ProofUsed)
			}
			spent = true
			return signinOpens("alice"), nil
		}
	}

	for name, verifier := range map[string]string{"right": verifier, "without a verifier": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := world(t, verifier)
			got, err := w.s.Redeem(w.ctx, code, verifier)
			require.NoError(t, err)
			signinSession(t, got, "alice")
			assert.Equal(t, []Finish{{ProofID: "proof", Answer: identity.Answer{
				Redirect: &identity.Redirect{Code: "provider-code", State: "state-1"},
			}, Once: true}}, w.finished)
		})
	}
	t.Run("twice", func(t *testing.T) {
		t.Parallel()
		w := world(t, verifier)
		once(w)
		_, err := w.s.Redeem(w.ctx, code, verifier)
		require.NoError(t, err)
		_, err = w.s.Redeem(w.ctx, code, verifier)
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofUsed, sayHosted)
	})
	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		w := world(t, verifier)
		once(w)
		var both sync.WaitGroup
		start, got, errs := make(chan struct{}), make([]Signed, 2), make([]error, 2)
		for i := range 2 {
			both.Go(func() {
				<-start
				got[i], errs[i] = w.s.Redeem(w.ctx, code, verifier)
			})
		}
		close(start)
		both.Wait()
		if errs[0] != nil {
			got[0], got[1], errs[0], errs[1] = got[1], got[0], errs[1], errs[0]
		}
		require.NoError(t, errs[0])
		signinSession(t, got[0], "alice")
		signinRefused(t, errs[1], connect.CodeUnauthenticated, refusal.ProofUsed, sayHosted)
	})
	t.Run("a wrong verifier, then the right one", func(t *testing.T) {
		t.Parallel()
		w := world(t, verifier)
		_, err := w.s.Redeem(w.ctx, code, strings.Repeat("w", 43))
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.OAuthCodeInvalid, sayHosted)
		assert.Empty(t, w.finished, "it uses nothing up")
		_, err = w.s.Redeem(w.ctx, code, verifier)
		require.NoError(t, err)
	})
	for _, tc := range []struct{ name, made, code, verifier string }{
		{"no verifier for a code that has one", verifier, code, ""},
		{"a verifier for a code that has none", "", code, verifier},
		{"over, or never made", verifier, "another-code", verifier},
		{"empty", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := world(t, tc.made)
			_, err := w.s.Redeem(w.ctx, tc.code, tc.verifier)
			signinRefused(t, err, connect.CodeUnauthenticated, refusal.OAuthCodeInvalid, sayHosted)
			assert.Empty(t, w.finished)
		})
	}
	for _, short := range []string{"v", strings.Repeat("v", 42), strings.Repeat("v", 129), strings.Repeat("v", 42) + "%"} {
		t.Run("a verifier that is none: "+short, func(t *testing.T) {
			t.Parallel()
			w := world(t, verifier)
			_, err := w.s.Redeem(w.ctx, code, short)
			assert.True(t, refusedFor(err, refusal.ProofRequestInvalid))
			assert.Empty(t, w.finished)
		})
	}
	t.Run("a second step has no field here", func(t *testing.T) {
		t.Parallel()
		w := world(t, verifier)
		w.finishes = func(f Finish) (Finished, error) {
			return Finished{Next: &Next{ProofID: f.ProofID, AnyOf: identity.Step{secondAuthenticator}}}, nil
		}
		_, err := w.s.Redeem(w.ctx, code, verifier)
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantLoginPolicy, sayOtherWay)
	})
}
