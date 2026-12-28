package proof

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	keptNow   = int64(1_800_000_000_000)
	keptUntil = keptNow + 900_000
)

var (
	keptAddress = identity.Name{
		Kind: identity.KindEmail, Value: "alice@acme.example", Address: "alice@acme.example", Domain: "acme.example",
	}
	keptGoogle = identity.Name{Kind: identity.KindProvider, Value: "1001", Source: "google", Address: "alice@acme.example"}
	// keptHidden is how a project that keeps no address has keptAddress.
	keptHidden = identity.Name{Kind: identity.KindEmail, Value: "9f2c", Domain: "acme.example", KeyVersion: 2}
)

// keptBegun is a sign-in by one way that waits for its answer.
func keptBegun(way string, change ...func(*identity.ProofAttempt)) identity.ProofAttempt {
	a := identity.ProofAttempt{
		ID: "attempt-1", ProjectID: "project-1", Use: identity.ProofSignIn, Way: way, SecretSHA256: []byte("digest"),
		Challenge: json.RawMessage(`{"asked": {"nonce": "n-1"}}`), CreatedAtMs: keptNow - 1000, ExpiresAtMs: keptNow + 1000,
		Language: "en",
	}
	for _, c := range change {
		c(&a)
	}
	return a
}

func TestReadKept(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		challenge string
		want      kept
	}{
		"empty": {`{}`, kept{}},
		"asked": {
			`{"asked": {"nonce":"n-1"}, "invitation_id": "invitation-1"}`,
			kept{InvitationID: "invitation-1", Asked: json.RawMessage(`{"nonce":"n-1"}`)},
		},
		"asked, and back through this server's own page": {
			`{"asked": {"nonce":"n-1"}, "hosted": {"answer":"sealed"}}`,
			kept{Asked: json.RawMessage(`{"nonce":"n-1"}`), Hosted: json.RawMessage(`{"answer":"sealed"}`)},
		},
		"proven": {
			`{"proven": {"credential_id": "key-1", "profile": {"Name": "Alice"}, "provider_runs_account": true},
			  "answer_sha256": "ZGlnZXN0", "serves_call": true}`,
			kept{
				Proven: &keptProof{
					CredentialID: "key-1", Profile: &identity.Profile{Name: "Alice"}, ProviderRunsAccount: true,
				},
				AnswerSHA256: []byte("digest"), ServesCall: true,
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := read(identity.ProofAttempt{Challenge: json.RawMessage(tt.challenge)})
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}

	for name, challenge := range map[string]string{
		"an unknown field":            `{"asked": {"nonce":"n-1"}, "later": "a-value"}`,
		"an unknown field within one": `{"proven": {"later": "a-value"}}`,
		"another shape":               `{"proven": "a-value"}`,
		"no JSON":                     `a-value`,
		"nothing at all":              ``,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := read(identity.ProofAttempt{Challenge: json.RawMessage(challenge)})
			require.Error(t, err)
			assert.Zero(t, got)
			assert.NotContains(t, err.Error(), "a-value")
			var no *identity.Refusal
			assert.NotErrorAs(t, err, &no, "nobody typed this")
		})
	}
}

func TestProvenOf(t *testing.T) {
	t.Parallel()
	inSession := func(a *identity.ProofAttempt) { a.Use, a.UserID, a.SID = identity.ProofSession, "bob", "session-1" }

	for name, tt := range map[string]struct {
		a     identity.ProofAttempt
		p     identity.Proven
		names []identity.Name
		want  identity.Proven
	}{
		"password": {
			a:    keptBegun(identity.WayPassword),
			p:    identity.Proven{Way: identity.WayPassword, UserID: "alice", CredentialID: "password-1"},
			want: identity.Proven{Way: identity.WayPassword, UserID: "alice", CredentialID: "password-1"},
		},
		"passkey": {
			a:    keptBegun(identity.WayPasskey),
			p:    identity.Proven{Way: identity.WayPasskey, UserID: "alice", CredentialID: "key-1", TwoSteps: true},
			want: identity.Proven{Way: identity.WayPasskey, UserID: "alice", CredentialID: "key-1", TwoSteps: true},
		},
		"authenticator": {
			a:    keptBegun(identity.WayAuthenticator),
			p:    identity.Proven{Way: identity.WayAuthenticator, UserID: "alice", CodeStep: 60_000_000},
			want: identity.Proven{Way: identity.WayAuthenticator, UserID: "alice", CodeStep: 60_000_000},
		},
		"email code": {
			a:     keptBegun(identity.WayEmailCode),
			p:     identity.Proven{Way: identity.WayEmailCode, Names: []identity.Name{keptAddress}},
			names: []identity.Name{keptAddress},
			want:  identity.Proven{Way: identity.WayEmailCode, Names: []identity.Name{keptAddress}},
		},
		"email code for a session says nothing of the session's account": {
			a:     keptBegun(identity.WayEmailCode, inSession),
			p:     identity.Proven{Way: identity.WayEmailCode, Names: []identity.Name{keptAddress}},
			names: []identity.Name{keptAddress},
			want:  identity.Proven{Way: identity.WayEmailCode, Names: []identity.Name{keptAddress}},
		},
		"provider with two names": {
			a: keptBegun(identity.WayProvider, func(a *identity.ProofAttempt) { a.Kind, a.Source = identity.KindProvider, "google" }),
			p: identity.Proven{
				Way: identity.WayProvider, Source: "google", Names: []identity.Name{keptGoogle, keptAddress},
				Profile: identity.Profile{Name: "Alice", GivenName: "Alice"}, ProviderRunsAccount: true,
			},
			names: []identity.Name{{Kind: identity.KindProvider, Value: "1001", Source: "google"}, keptHidden},
			want: identity.Proven{
				Way: identity.WayProvider, Source: "google",
				Names:   []identity.Name{{Kind: identity.KindProvider, Value: "1001", Source: "google"}, keptHidden},
				Profile: identity.Profile{Name: "Alice", GivenName: "Alice"}, ProviderRunsAccount: true,
			},
		},
	} {
		t.Run(name+", as it was written", func(t *testing.T) {
			t.Parallel()
			tt.p.Spend = func(context.Context) error { return nil }
			k, err := read(tt.a)
			require.NoError(t, err)
			written, err := write(tt.a, k, tt.p, tt.names, keptNow, keptUntil)
			require.NoError(t, err)
			k, err = read(written)
			require.NoError(t, err)

			got := provenOf(written, k)
			assert.Nil(t, got.Spend, "it was spent when it was proved")
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("an attempt with nothing kept beside it", func(t *testing.T) {
		t.Parallel()
		got := provenOf(keptBegun(identity.WayPassword, func(a *identity.ProofAttempt) { a.UserID = "alice" }), kept{})
		assert.Equal(t, identity.Proven{Way: identity.WayPassword, UserID: "alice"}, got)
	})
}

func TestWriteProven(t *testing.T) {
	t.Parallel()

	t.Run("the names are there in the form the project keeps and in no other", func(t *testing.T) {
		t.Parallel()
		a := keptBegun(identity.WayEmailCode, func(a *identity.ProofAttempt) {
			a.Kind, a.Value = keptHidden.Kind, keptHidden.Value
		})
		p := identity.Proven{Way: identity.WayEmailCode, Names: []identity.Name{keptAddress}}
		got, err := write(a, kept{}, p, []identity.Name{keptHidden}, keptNow, keptUntil)
		require.NoError(t, err)
		whole, err := json.Marshal(got)
		require.NoError(t, err)
		assert.NotContains(t, string(whole), "alice")
		k, err := read(got)
		require.NoError(t, err)
		assert.Equal(t, []identity.Name{keptHidden}, k.Proven.Names)
	})

	t.Run("nothing is left of the challenge, and the rest stays", func(t *testing.T) {
		t.Parallel()
		k := kept{
			InvitationID: "invitation-1", Asked: json.RawMessage(`{"nonce":"n-1"}`), AnswerSHA256: []byte("answer"), ServesCall: true,
		}
		got, err := write(keptBegun(identity.WayEmailCode), k, identity.Proven{}, nil, keptNow, keptUntil)
		require.NoError(t, err)
		assert.Nil(t, got.SecretSHA256)
		assert.JSONEq(t, `{"invitation_id": "invitation-1", "proven": {}, "answer_sha256": "YW5zd2Vy", "serves_call": true}`,
			string(got.Challenge))
	})

	t.Run("what this server's own page kept is still there", func(t *testing.T) {
		t.Parallel()
		k := kept{Asked: json.RawMessage(`{"nonce":"n-1"}`), Hosted: json.RawMessage(`{"answer":"sealed","until":1}`)}
		got, err := write(keptBegun(identity.WayProvider), k, identity.Proven{}, nil, keptNow, keptUntil)
		require.NoError(t, err)
		assert.JSONEq(t, `{"hosted": {"answer": "sealed", "until": 1}, "proven": {}}`, string(got.Challenge))
	})

	t.Run("a password leaves no digest", func(t *testing.T) {
		t.Parallel()
		a := keptBegun(identity.WayPassword)
		k := kept{AnswerSHA256: digestOf(a.ID, identity.Answer{Password: "a long enough sentence"})}
		p := identity.Proven{Way: identity.WayPassword, UserID: "alice", CredentialID: "password-1"}
		got, err := write(a, k, p, nil, keptNow, keptUntil)
		require.NoError(t, err)
		assert.JSONEq(t, `{"proven": {"credential_id": "password-1"}}`, string(got.Challenge))
	})

	t.Run("a name and a picture are kept only where there are any", func(t *testing.T) {
		t.Parallel()
		p := identity.Proven{Way: identity.WayProvider, Profile: identity.Profile{PictureURL: "https://pictures.example/alice.png"}}
		got, err := write(keptBegun(identity.WayProvider), kept{}, p, nil, keptNow, keptUntil)
		require.NoError(t, err)
		k, err := read(got)
		require.NoError(t, err)
		assert.Equal(t, &p.Profile, k.Proven.Profile)
	})

	t.Run("the attempt given is not changed", func(t *testing.T) {
		t.Parallel()
		a, k := keptBegun(identity.WayProvider), kept{Asked: json.RawMessage(`{"nonce":"n-1"}`)}
		p := identity.Proven{Way: identity.WayProvider, Names: []identity.Name{keptGoogle}, UserID: "alice", TwoSteps: true}
		got, err := write(a, k, p, []identity.Name{keptGoogle}, keptNow, keptUntil)
		require.NoError(t, err)
		assert.NotEqual(t, a, got)
		assert.Equal(t, keptBegun(identity.WayProvider), a)
		assert.Equal(t, kept{Asked: json.RawMessage(`{"nonce":"n-1"}`)}, k)
	})

	atProvider := func(a *identity.ProofAttempt) { a.Kind, a.Source = identity.KindProvider, "google" }
	typed := func(a *identity.ProofAttempt) { a.Kind, a.Value = identity.KindEmail, "bob@beta.example" }
	for name, tt := range map[string]struct {
		way    string
		change func(*identity.ProofAttempt)
		p      identity.Proven
		names  []identity.Name
		want   func(*identity.ProofAttempt)
	}{
		"when it was proved and how long it holds": {way: identity.WayEmailCode, change: typed, want: typed},
		"two steps, and the step of a code": {
			way: identity.WayAuthenticator, p: identity.Proven{TwoSteps: true, CodeStep: 60_000_000},
			want: func(a *identity.ProofAttempt) { a.TwoSteps, a.CodeStep = true, 60_000_000 },
		},
		"whose it is": {
			way: identity.WayPasskey, p: identity.Proven{UserID: "alice"},
			want: func(a *identity.ProofAttempt) { a.UserID = "alice" },
		},
		"whose session it is for stays": {
			way:    identity.WayEmailCode,
			change: func(a *identity.ProofAttempt) { typed(a); a.UserID = "bob" },
			want:   func(a *identity.ProofAttempt) { typed(a); a.UserID = "bob" },
		},
		"a provider's answer gives the name": {
			way: identity.WayProvider, change: atProvider, names: []identity.Name{keptGoogle, keptHidden},
			want: func(a *identity.ProofAttempt) { a.Kind, a.Value, a.Source = keptGoogle.Kind, "1001", "google" },
		},
		"a name it was begun with stays": {
			way: identity.WayEmailCode, change: typed, names: []identity.Name{keptAddress}, want: typed,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := keptBegun(tt.way)
			if tt.change != nil {
				tt.change(&a)
			}
			got, err := write(a, kept{}, tt.p, tt.names, keptNow, keptUntil)
			require.NoError(t, err)

			want := keptBegun(tt.way, tt.want)
			want.SecretSHA256, want.ProvedAtMs, want.ExpiresAtMs = nil, keptNow, keptUntil
			want.Challenge = got.Challenge
			assert.Equal(t, want, got)
		})
	}
}

func TestDigestOf(t *testing.T) {
	t.Parallel()
	back := func(code, state string) identity.Answer {
		return identity.Answer{Redirect: &identity.Redirect{Code: code, State: state}}
	}

	t.Run("the same answer has the same digest", func(t *testing.T) {
		t.Parallel()
		for _, answer := range []identity.Answer{{Code: "482913"}, {LinkSecret: "secret"}, back("code", "state")} {
			again := answer
			if answer.Redirect != nil {
				redirect := *answer.Redirect
				again.Redirect = &redirect
			}
			digest := digestOf("attempt-1", answer)
			assert.Len(t, digest, sha256.Size)
			assert.Equal(t, digest, digestOf("attempt-1", again))
		}
	})

	t.Run("any two others differ", func(t *testing.T) {
		t.Parallel()
		seen := map[string]string{}
		for name, tt := range map[string]struct {
			attemptID string
			answer    identity.Answer
		}{
			"a code":                                 {"attempt-1", identity.Answer{Code: "482913"}},
			"another code":                           {"attempt-1", identity.Answer{Code: "482914"}},
			"the code for another attempt":           {"attempt-2", identity.Answer{Code: "482913"}},
			"the same letters as a passkey":          {"attempt-1", identity.Answer{PasskeyJSON: "482913"}},
			"the same letters as an ID token":        {"attempt-1", identity.Answer{IDToken: "482913"}},
			"the same letters as a link":             {"attempt-1", identity.Answer{LinkSecret: "482913"}},
			"the same letters as a provider's code":  {"attempt-1", back("482913", "")},
			"the same letters as a provider's state": {"attempt-1", back("", "482913")},
			"the same letters as a company's answer": {"attempt-1", identity.Answer{Redirect: &identity.Redirect{SAMLResponse: "482913"}}},
			"what Apple says beside its code": {
				"attempt-1", identity.Answer{Redirect: &identity.Redirect{Code: "482913", AppleUserJSON: "{}"}},
			},
			"two fields that run together": {"attempt-1", back("ab", "c")},
			"and end elsewhere":            {"attempt-1", back("a", "bc")},
			"an id that runs into a code":  {"attempt-14", identity.Answer{Code: "82913"}},
			"a field that writes a length": {"attempt-1", back("1:a", "b")},
			"and the fields it could mean": {"attempt-1", back("1", "a1:b")},
		} {
			digest := string(digestOf(tt.attemptID, tt.answer))
			assert.Len(t, digest, sha256.Size, name)
			assert.NotContains(t, seen, digest, "%s and %s", name, seen[digest])
			seen[digest] = name
		}
	})

	for name, answer := range map[string]identity.Answer{
		"a password":                      {Password: "a long enough sentence"},
		"a password with something of it": {Password: "a long enough sentence", Code: "482913"},
		"no answer":                       {},
		"an empty answer of a provider":   back("", ""),
	} {
		t.Run(name+" has none", func(t *testing.T) {
			t.Parallel()
			assert.Nil(t, digestOf("attempt-1", answer))
		})
	}
}

func TestBySecretGivesWhatWasAsked(t *testing.T) {
	t.Parallel()
	digest := []byte("the state's digest")
	begun := func(a *identity.ProofAttempt) {
		a.Way, a.Kind, a.Value, a.Source = identity.WayProvider, identity.KindProvider, "", "google"
		a.SecretSHA256, a.Challenge = digest, json.RawMessage(`{"asked": {"nonce": "n-1"}, "invitation_id": "invitation-1"}`)
	}

	t.Run("one that waits", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := guessService(t)
		want := guessAdd(ctx, t, s, begun)
		got, err := s.BySecret(ctx, identity.WayProvider, digest)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.JSONEq(t, `{"nonce": "n-1"}`, string(got.Challenge))
		got.Challenge = want.Challenge
		assert.Equal(t, want, *got)
	})

	t.Run("one whose answer this server's own page keeps", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := guessService(t)
		a := guessAdd(ctx, t, s, begun)
		took, err := s.Attempts.KeepArrival(ctx, a.ProjectID, a.ID, json.RawMessage(`{"answer": "sealed"}`), guessNow)
		require.NoError(t, err)
		require.True(t, took)
		got, err := s.BySecret(ctx, identity.WayProvider, digest)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.JSONEq(t, `{"nonce": "n-1"}`, string(got.Challenge))
	})

	t.Run("one that nothing was asked of", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := guessService(t)
		guessAdd(ctx, t, s, begun, func(a *identity.ProofAttempt) { a.Challenge = json.RawMessage(`{}`) })
		got, err := s.BySecret(ctx, identity.WayProvider, digest)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Empty(t, got.Challenge)
	})

	for name, tt := range map[string]struct {
		change func(*identity.ProofAttempt)
		way    string
		digest string
	}{
		"another secret":     {digest: "another digest"},
		"another way":        {way: identity.WayCompany},
		"one that ran out":   {change: func(a *identity.ProofAttempt) { a.ExpiresAtMs = guessNow }},
		"one that is proved": {change: func(a *identity.ProofAttempt) { a.ProvedAtMs = guessNow - 1 }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, _, ctx := guessService(t)
			change := []func(*identity.ProofAttempt){begun}
			if tt.change != nil {
				change = append(change, tt.change)
			}
			guessAdd(ctx, t, s, change...)
			way, secret := identity.WayProvider, digest
			if tt.way != "" {
				way = tt.way
			}
			if tt.digest != "" {
				secret = []byte(tt.digest)
			}
			got, err := s.BySecret(ctx, way, secret)
			require.NoError(t, err)
			assert.Nil(t, got)
		})
	}

	t.Run("one of another project", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := guessService(t)
		guessAdd(ctx, t, s, begun)
		got, err := s.BySecret(storetest.Project(t, s.DB), identity.WayProvider, digest)
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("what is kept cannot be read", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := guessService(t)
		guessAdd(ctx, t, s, begun, func(a *identity.ProofAttempt) { a.Challenge = json.RawMessage(`{"later": 1}`) })
		got, err := s.BySecret(ctx, identity.WayProvider, digest)
		require.Error(t, err)
		assert.Nil(t, got)
	})

	t.Run("the read fails", func(t *testing.T) {
		t.Parallel()
		cut := &storetest.Cut{}
		s, _, ctx := guessService(t, cut.Into)
		guessAdd(ctx, t, s, begun)
		guessCut(cut, "secret_sha256 = $2")
		got, err := s.BySecret(ctx, identity.WayProvider, digest)
		require.Error(t, err)
		assert.Nil(t, got)
	})
}
