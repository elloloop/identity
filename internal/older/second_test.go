package older

import (
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// secondWays are the options of a step, as a proof lists them.
var (
	secondAuthenticator = identity.Option{Need: identity.Need{Way: identity.WayAuthenticator}}
	secondRecovery      = identity.Option{Need: identity.Need{Way: identity.WayRecoveryCode}}
	secondPasskey       = identity.Option{Need: identity.Need{Way: identity.WayPasskey}}
	secondCompany       = identity.Option{Need: identity.Need{Way: identity.WayCompany, Source: "connection"}}
	secondMail          = identity.Option{Need: identity.Need{Way: identity.WayEmailCode}}
	secondText          = identity.Option{Need: identity.Need{Way: identity.WayPhoneCode}}
	secondPhoneToAdd    = identity.Option{Need: identity.Need{Way: identity.WayPhoneCode, Add: true}}
)

// secondNumber is the number of the account of a secondWorld.
const secondNumber = "+15550101"

// secondWorld is a world whose account has an address and a number, both proved, and whose first step was a password.
func secondWorld(t *testing.T) (w *signinWorld, password string) {
	t.Helper()
	w = newSigninWorld(t)
	w.own = []identity.Identifier{
		{ID: "main", Kind: identity.KindEmail, Value: signinAddress, State: identity.IdentifierActive, ProvedAtMs: 1000},
		{ID: "phone", Kind: identity.KindPhone, Value: secondNumber, State: identity.IdentifierActive, ProvedAtMs: 1000},
	}
	asked, err := w.StartProof(w.ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayPassword, Address: signinAddress})
	require.NoError(t, err)
	a := asked.Attempt
	a.UserID, a.ProvedAtMs = "alice", w.nowMs.Load()
	proved, err := w.s.Attempts.Prove(w.ctx, a, w.nowMs.Load())
	require.NoError(t, err)
	require.True(t, proved)
	w.asked = nil
	return w, a.ID
}

// secondOnlyTyped leaves the address of a secondWorld on the account as one that somebody typed and nobody proved.
func secondOnlyTyped(w *signinWorld) {
	w.own[0].State, w.own[0].ProvedAtMs = identity.IdentifierUnproved, 0
}

func TestSigned(t *testing.T) {
	t.Parallel()
	const call = "VerifyEmailLoginCode"
	unheld := Finished{Unheld: &Unheld{ProofID: "proof"}}

	t.Run("a session", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		got, err := w.s.signed(w.ctx, call, signinOpens("alice"), nil)
		require.NoError(t, err)
		signinSession(t, got, "alice")
		assert.Empty(t, w.finished)
	})
	t.Run("a refusal", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		got, err := w.s.signed(w.ctx, call, Finished{}, signinNo(connect.CodeUnauthenticated, refusal.ProofAnswerWrong))
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong, sayCode)
		assert.Zero(t, got)
	})
	t.Run("a second step", func(t *testing.T) {
		t.Parallel()
		w, password := secondWorld(t)
		got, err := w.s.signed(w.ctx, call, Finished{Next: &Next{ProofID: password, AnyOf: identity.Step{secondAuthenticator}}}, nil)
		require.NoError(t, err)
		assert.Nil(t, got.SignedIn)
		assert.Equal(t, password, w.proof(t, got.ChallengeID).AfterAttemptID)
	})
	for _, without := range []string{"OAuthLogin", "NativeOAuthLogin", "RedeemOAuthCode", "CompletePasskeyLogin", "VerifyTotp"} {
		t.Run("a second step that has no field in "+without, func(t *testing.T) {
			t.Parallel()
			w, password := secondWorld(t)
			_, err := w.s.signed(w.ctx, without, Finished{Next: &Next{ProofID: password, AnyOf: identity.Step{secondAuthenticator}}}, nil)
			signinRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantLoginPolicy, sayOtherWay)
			assert.Empty(t, w.asked)
		})
	}
	t.Run("nobody holds it, and an account is made", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.finishes = func(Finish) (Finished, error) { return signinOpens("new"), nil }
		got, err := w.s.signed(w.ctx, call, unheld, nil)
		require.NoError(t, err)
		signinSession(t, got, "new")
		assert.Equal(t, []Finish{{ProofID: "proof", MakeAccount: true}}, w.finished)
	})
	t.Run("the project makes none", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.fails(signinNo(connect.CodePermissionDenied, refusal.ProofNoAccountsMade))
		_, err := w.s.signed(w.ctx, call, unheld, nil)
		signinRefused(t, err, connect.CodePermissionDenied, refusal.ProofNoAccountsMade, sayAccess)
	})
	t.Run("an account that waits for a date of birth is made", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.fails(signinNo(connect.CodeFailedPrecondition, refusal.DOBRequired))
		_, err := w.s.signed(w.ctx, call, unheld, nil)
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.DOBRequired, sayBirthday)
	})
	t.Run("held from before its company came", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		_, err := w.s.signed(w.ctx, call, Finished{Unheld: &Unheld{ProofID: "proof", HeldFromBefore: true}}, nil)
		signinRefused(t, err, connect.CodePermissionDenied, refusal.AccountNotActive, sayNotActive)
		assert.Empty(t, w.finished, "nobody makes an account, or takes one over, without a word")
	})
	t.Run("two accounts, one of them their own", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		got, err := w.s.signed(w.ctx, call, Finished{Pick: &Pick{ProofID: "proof", Own: "alice"}}, nil)
		require.NoError(t, err)
		signinSession(t, got, "alice")
		assert.Equal(t, []Finish{{ProofID: "proof", PickUserID: "alice"}}, w.finished)
	})
	t.Run("two accounts of companies", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		_, err := w.s.signed(w.ctx, call, Finished{Pick: &Pick{ProofID: "proof"}}, nil)
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.ProofAccountNotListed, sayOtherWay)
		assert.Empty(t, w.finished)
	})
	t.Run("what was typed goes along to the step after a choice", func(t *testing.T) {
		t.Parallel()
		w, password := secondWorld(t)
		w.finishes = func(Finish) (Finished, error) {
			return Finished{Next: &Next{ProofID: password, AnyOf: identity.Step{secondMail}}}, nil
		}
		_, err := w.s.signed(w.ctx, "PasswordLogin",
			Finished{Pick: &Pick{ProofID: password, Own: "alice"}, Typed: signinAddress}, nil)
		require.NoError(t, err)
		require.Len(t, w.asked, 1)
		assert.Equal(t, signinAddress, w.asked[0].Address)
	})
	t.Run("nothing at all is a fault", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		_, err := w.s.signed(w.ctx, call, Finished{}, nil)
		signinFault(t, err)
	})
	t.Run("a proof that never opens anything ends", func(t *testing.T) {
		t.Parallel()
		w := newSigninWorld(t)
		w.finishes = func(Finish) (Finished, error) { return unheld, nil }
		_, err := w.s.signed(w.ctx, call, unheld, nil)
		signinFault(t, err)
		assert.Len(t, w.finished, 2)
	})
}

func TestSecond(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		step  identity.Step
		typed string
		want  identity.Start
	}{
		{"an authenticator", identity.Step{secondAuthenticator}, signinAddress, identity.Start{Way: identity.WayAuthenticator}},
		{
			"an authenticator or a passkey",
			identity.Step{secondPasskey, secondAuthenticator},
			signinAddress,
			identity.Start{Way: identity.WayAuthenticator},
		},
		{
			"an authenticator after a username",
			identity.Step{secondMail, secondAuthenticator},
			"alice",
			identity.Start{Way: identity.WayAuthenticator},
		},
		{
			"the address that was typed",
			identity.Step{secondMail, secondCompany},
			signinAddress,
			identity.Start{Way: identity.WayEmailCode, Address: signinAddress},
		},
		{
			"the number that was typed",
			identity.Step{secondMail, secondText},
			secondNumber,
			identity.Start{Way: identity.WayPhoneCode, Address: secondNumber},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, password := secondWorld(t)
			got, err := w.s.second(w.ctx, "PasswordLogin", Next{ProofID: password, AnyOf: tc.step}, tc.typed)
			require.NoError(t, err)
			tc.want.Use, tc.want.AfterProofID = identity.ProofSignIn, password
			assert.Equal(t, []identity.Start{tc.want}, w.asked)
			a, err := w.s.Proofs.Open(w.ctx, got.ChallengeID, w.nowMs.Load())
			require.NoError(t, err)
			require.NotNil(t, a, "it is noted as begun by an older call")
			assert.Equal(t, password, a.AfterAttemptID)

			lines := w.lines.FilterMessage("older_second_step").All()
			require.Len(t, lines, 1)
			assert.Equal(t, map[string]any{"call": "PasswordLogin", "way": tc.want.Way}, lines[0].ContextMap())
		})
	}
	for _, tc := range []struct {
		name   string
		step   identity.Step
		typed  string
		reason refusal.Reason
		say    string
	}{
		{"only a passkey", identity.Step{secondPasskey}, signinAddress, refusal.TenantLoginPolicy, sayOtherWay},
		{"only the company's sign-in", identity.Step{secondCompany}, signinAddress, refusal.TenantLoginPolicy, sayOtherWay},
		{"a phone to add", identity.Step{secondPhoneToAdd}, signinAddress, refusal.TenantPhoneRequired, sayPhoneFirst},
		{"a mailed code after a username", identity.Step{secondMail}, "alice", refusal.TenantLoginPolicy, sayOtherWay},
		{"a mailed code after nothing that was typed", identity.Step{secondMail}, "", refusal.TenantLoginPolicy, sayOtherWay},
		{"a texted code after an address", identity.Step{secondText}, signinAddress, refusal.TenantLoginPolicy, sayOtherWay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, password := secondWorld(t)
			_, err := w.s.second(w.ctx, "PasswordLogin", Next{ProofID: password, AnyOf: tc.step}, tc.typed)
			signinRefused(t, err, connect.CodeFailedPrecondition, tc.reason, tc.say)
			assert.Empty(t, w.asked)
		})
	}
	t.Run("a texted code after a username", func(t *testing.T) {
		t.Parallel()
		w, password := secondWorld(t)
		w.refuses = func(identity.Start) error {
			return signinNo(connect.CodeInvalidArgument, refusal.IdentifierInvalid)
		}
		_, err := w.s.second(w.ctx, "PasswordLogin", Next{ProofID: password, AnyOf: identity.Step{secondText}}, "alice")
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantLoginPolicy, sayOtherWay)
	})

	tooSoon := func(identity.Start) error {
		return signinNo(connect.CodeResourceExhausted, refusal.ProofAskedTooSoon)
	}
	mailNext := func(password string) Next { return Next{ProofID: password, AnyOf: identity.Step{secondMail}} }

	t.Run("a code went to the address a moment ago", func(t *testing.T) {
		t.Parallel()
		w, password := secondWorld(t)
		sent := w.codeSent(t, signinAddress)
		w.refuses = tooSoon
		got, err := w.s.second(w.ctx, "PasswordLogin", mailNext(password), signinAddress)
		require.NoError(t, err)
		assert.Equal(t, sent, got.ChallengeID)
		a := w.proof(t, sent)
		assert.Equal(t, password, a.AfterAttemptID)
		assert.Equal(t, "alice", a.UserID)
	})
	t.Run("a code went to the address a moment ago, in a project that keeps digests", func(t *testing.T) {
		t.Parallel()
		w, password := secondWorld(t)
		w.digests = true
		w.own[0].Value = w.forms(signinAddress)[1]
		sent := w.codeSent(t, signinAddress)
		w.refuses = tooSoon
		got, err := w.s.second(w.ctx, "PasswordLogin", mailNext(password), signinAddress)
		require.NoError(t, err)
		assert.Equal(t, sent, got.ChallengeID)
		assert.Equal(t, password, w.proof(t, sent).AfterAttemptID)
	})
	t.Run("the mail of the sign-up went out a moment ago, to an address nobody proved yet", func(t *testing.T) {
		t.Parallel()
		w, password := secondWorld(t)
		secondOnlyTyped(w)
		asked, err := w.s.begin(w.ctx, callOfSignUp, identity.Start{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: signinAddress,
		})
		require.NoError(t, err)
		w.refuses = tooSoon
		got, err := w.s.second(w.ctx, "PasswordLogin", mailNext(password), signinAddress)
		require.NoError(t, err)
		assert.Equal(t, asked.Attempt.ID, got.ChallengeID)
		assert.Equal(t, password, w.proof(t, asked.Attempt.ID).AfterAttemptID)
	})
	t.Run("whoever has the mailbox asked for a code a moment ago, and the account's holder only typed the address", func(t *testing.T) {
		t.Parallel()
		w, password := secondWorld(t)
		secondOnlyTyped(w)
		sent := w.codeSent(t, signinAddress)
		before := w.proof(t, sent)
		w.refuses = tooSoon
		_, err := w.s.second(w.ctx, "PasswordLogin", mailNext(password), signinAddress)
		signinRefused(t, err, connect.CodeResourceExhausted, refusal.ProofAskedTooSoon, "a sentence of the newer calls")
		assert.Equal(t, before, w.proof(t, sent), "the code is still theirs")
	})
	for _, tc := range []struct {
		name string
		// before leaves the world without a code that can follow the password.
		before func(t *testing.T, w *signinWorld)
	}{
		{"the newer call sent it", func(t *testing.T, w *signinWorld) {
			t.Helper()
			_, err := w.StartProof(w.ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: signinAddress})
			require.NoError(t, err)
		}},
		{"it follows another step already", func(t *testing.T, w *signinWorld) {
			t.Helper()
			_, err := w.s.begin(w.ctx, "PasswordLogin", identity.Start{
				Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: signinAddress, AfterProofID: "another",
			})
			require.NoError(t, err)
		}},
		{"it is another account's", func(t *testing.T, w *signinWorld) {
			t.Helper()
			ok, err := w.s.Proofs.Adopt(w.ctx, w.codeSent(t, signinAddress),
				Adopted{Use: identity.ProofSignIn, UserID: "bob"}, w.nowMs.Load())
			require.NoError(t, err)
			require.True(t, ok)
		}},
		{"the address left the account", func(t *testing.T, w *signinWorld) {
			t.Helper()
			w.codeSent(t, signinAddress)
			w.own = nil
		}},
	} {
		t.Run("a code went out a moment ago, but "+tc.name, func(t *testing.T) {
			t.Parallel()
			w, password := secondWorld(t)
			tc.before(t, w)
			w.refuses = tooSoon
			_, err := w.s.second(w.ctx, "PasswordLogin", mailNext(password), signinAddress)
			signinRefused(t, err, connect.CodeResourceExhausted, refusal.ProofAskedTooSoon, "a sentence of the newer calls")
		})
	}
	t.Run("the names are down", func(t *testing.T) {
		t.Parallel()
		w, password := secondWorld(t)
		w.refuses, w.namesErr = tooSoon, errSigninDown
		_, err := w.s.second(w.ctx, "PasswordLogin", mailNext(password), signinAddress)
		signinFault(t, err)
		require.ErrorIs(t, err, errSigninDown)
	})

	t.Run("a fault stays one", func(t *testing.T) {
		t.Parallel()
		w, password := secondWorld(t)
		w.refuses = func(identity.Start) error { return errSigninDown }
		_, err := w.s.second(w.ctx, "PasswordLogin", mailNext(password), signinAddress)
		signinFault(t, err)
		assert.Zero(t, w.lines.Len())
	})
}

func TestTyped(t *testing.T) {
	t.Parallel()
	toAdd := identity.Option{Need: identity.Need{Way: identity.WayAuthenticator, Add: true}}
	all := identity.Step{secondCompany, secondText, secondMail, secondPasskey, secondRecovery, secondAuthenticator}
	for _, tc := range []struct {
		name  string
		step  identity.Step
		typed string
		want  string
	}{
		{"an authenticator", identity.Step{secondAuthenticator}, "alice", identity.WayAuthenticator},
		{"a recovery code", identity.Step{secondRecovery}, "alice", identity.WayRecoveryCode},
		{"a mailed code", identity.Step{secondMail}, signinAddress, identity.WayEmailCode},
		{"a texted code", identity.Step{secondText}, secondNumber, identity.WayPhoneCode},
		{"all together", all, signinAddress, identity.WayAuthenticator},
		{"a mailed code or a texted one, after an address", identity.Step{secondText, secondMail}, signinAddress, identity.WayEmailCode},
		{"a mailed code or a texted one, after a number", identity.Step{secondText, secondMail}, secondNumber, identity.WayPhoneCode},
		{"a mailed code to no address", identity.Step{secondMail}, "", ""},
		{"a texted code to no number", identity.Step{secondText}, "", ""},
		{"a texted code to an address", identity.Step{secondText}, signinAddress, ""},
		{"a mailed code to a username", identity.Step{secondMail}, "alice", ""},
		{"a phone to add", identity.Step{secondPhoneToAdd}, secondNumber, ""},
		{"a phone to add or one that is there", identity.Step{secondPhoneToAdd, secondText}, secondNumber, identity.WayPhoneCode},
		{"an authenticator to add", identity.Step{toAdd}, "alice", ""},
		{"a passkey", identity.Step{secondPasskey}, signinAddress, ""},
		{"nothing", nil, signinAddress, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := typed(tc.step, tc.typed)
			assert.Equal(t, tc.want != "", ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

// secondBegun is a world in which an older sign-in waits for a code of this way.
func secondBegun(t *testing.T, opt identity.Option) (w *signinWorld, challenge string) {
	t.Helper()
	w, password := secondWorld(t)
	got, err := w.s.second(w.ctx, "PasswordLogin", Next{ProofID: password, AnyOf: identity.Step{opt}}, signinAddress)
	require.NoError(t, err)
	w.asked = nil
	return w, got.ChallengeID
}

func TestSecondStep(t *testing.T) {
	t.Parallel()
	wrong := signinNo(connect.CodeUnauthenticated, refusal.ProofAnswerWrong)

	t.Run("right", func(t *testing.T) {
		t.Parallel()
		w, challenge := secondBegun(t, secondAuthenticator)
		got, err := w.s.SecondStep(w.ctx, challenge, "482 913")
		require.NoError(t, err)
		signinSession(t, got, "alice")
		assert.Equal(t, []Finish{{ProofID: challenge, Answer: identity.Answer{Code: "482 913"}}}, w.finished)
		assert.Empty(t, w.asked)
	})
	t.Run("wrong, then right", func(t *testing.T) {
		t.Parallel()
		w, challenge := secondBegun(t, secondAuthenticator)
		w.finishes = func(f Finish) (Finished, error) {
			if f.Answer.Code != signinCode {
				return Finished{}, wrong
			}
			return signinOpens("alice"), nil
		}
		_, err := w.s.SecondStep(w.ctx, challenge, "000000")
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofAnswerWrong, sayChallenge)
		got, err := w.s.SecondStep(w.ctx, challenge, signinCode)
		require.NoError(t, err)
		signinSession(t, got, "alice")
	})
	t.Run("a mailed code", func(t *testing.T) {
		t.Parallel()
		w, challenge := secondBegun(t, secondMail)
		got, err := w.s.SecondStep(w.ctx, challenge, "ABCD-EFGH")
		require.NoError(t, err)
		signinSession(t, got, "alice")
		assert.Equal(t, []Finish{{ProofID: challenge, Answer: identity.Answer{Code: "ABCD-EFGH"}}}, w.finished,
			"only an authenticator's step takes a recovery code")
	})
	t.Run("a recovery code", func(t *testing.T) {
		t.Parallel()
		w, challenge := secondBegun(t, secondAuthenticator)
		got, err := w.s.SecondStep(w.ctx, challenge, "ABCD-EFGH")
		require.NoError(t, err)
		signinSession(t, got, "alice")
		require.Len(t, w.finished, 1)
		assert.NotEqual(t, challenge, w.finished[0].ProofID, "it is a step of its own")
	})
	t.Run("a recovery code that was used before", func(t *testing.T) {
		t.Parallel()
		w, challenge := secondBegun(t, secondAuthenticator)
		w.fails(signinNo(connect.CodeUnauthenticated, refusal.CodeWrong))
		_, err := w.s.SecondStep(w.ctx, challenge, "ABCD-EFGH")
		signinRefused(t, err, connect.CodeUnauthenticated, refusal.CodeWrong, sayChallenge)
	})
	t.Run("a third step is refused", func(t *testing.T) {
		t.Parallel()
		w, challenge := secondBegun(t, secondAuthenticator)
		w.finishes = func(f Finish) (Finished, error) {
			return Finished{Next: &Next{ProofID: f.ProofID, AnyOf: identity.Step{secondMail}}}, nil
		}
		_, err := w.s.SecondStep(w.ctx, challenge, signinCode)
		signinRefused(t, err, connect.CodeFailedPrecondition, refusal.TenantLoginPolicy, sayOtherWay)
	})
	for _, tc := range []struct {
		name string
		// id returns the challenge that is answered.
		id func(t *testing.T, w *signinWorld, challenge string) string
	}{
		{"wrong until it takes no more", func(t *testing.T, w *signinWorld, challenge string) string {
			t.Helper()
			for range 3 {
				_, err := w.s.Attempts.Wrong(w.ctx, identity.ProjectOf(w.ctx).ID, challenge, 3, w.nowMs.Load())
				require.NoError(t, err)
			}
			return challenge
		}},
		{"over", func(_ *testing.T, w *signinWorld, challenge string) string {
			w.later(signinLasts)
			return challenge
		}},
		{"used", func(t *testing.T, w *signinWorld, challenge string) string {
			t.Helper()
			w.uses(t, challenge)
			return challenge
		}},
		{"an id of nothing", func(*testing.T, *signinWorld, string) string { return identity.NewID() }},
		{"a proof of the newer call", func(t *testing.T, w *signinWorld, _ string) string {
			t.Helper()
			asked, err := w.StartProof(w.ctx, identity.Start{Use: identity.ProofSignIn, Way: identity.WayAuthenticator, AfterProofID: "password"})
			require.NoError(t, err)
			return asked.Attempt.ID
		}},
		{"a code to sign in with, which is no second step", func(t *testing.T, w *signinWorld, _ string) string {
			t.Helper()
			return w.codeSent(t, signinAddress)
		}},
		{"the challenge of a passkey", func(t *testing.T, w *signinWorld, _ string) string {
			t.Helper()
			_, id, err := w.s.BeginPasskey(w.ctx, "")
			require.NoError(t, err)
			return id
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, challenge := secondBegun(t, secondAuthenticator)
			_, err := w.s.SecondStep(w.ctx, tc.id(t, w, challenge), signinCode)
			signinRefused(t, err, connect.CodeUnauthenticated, refusal.ProofNotFound, sayChallenge)
			assert.Empty(t, w.finished)
		})
	}
	t.Run("empty fields", func(t *testing.T) {
		t.Parallel()
		w, challenge := secondBegun(t, secondAuthenticator)
		for _, sent := range [][2]string{{"", signinCode}, {challenge, ""}, {"", ""}} {
			_, err := w.s.SecondStep(w.ctx, sent[0], sent[1])
			signinRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid, "login_challenge_id and code are required")
		}
		assert.Empty(t, w.finished)
	})
}

func TestByRecoveryCode(t *testing.T) {
	t.Parallel()
	const code = "ABCD-EFGH"
	wrong := signinNo(connect.CodeUnauthenticated, refusal.CodeWrong)

	t.Run("right", func(t *testing.T) {
		t.Parallel()
		w, challenge := secondBegun(t, secondAuthenticator)
		a := w.proof(t, challenge)
		f, err := w.s.byRecoveryCode(w.ctx, a, code)
		require.NoError(t, err)
		assert.Equal(t, signinOpens("alice"), f)
		assert.Equal(t, []identity.Start{{
			Use: identity.ProofSignIn, Way: identity.WayRecoveryCode, AfterProofID: a.AfterAttemptID,
		}}, w.asked, "it follows the same first step")
		assert.Zero(t, w.proof(t, challenge).WrongAnswers)
	})
	t.Run("a wrong one counts against the authenticator's proof, and the last one ends it", func(t *testing.T) {
		t.Parallel()
		w, challenge := secondBegun(t, secondAuthenticator)
		a := w.proof(t, challenge)
		w.fails(wrong)
		for tried := int32(1); tried <= 3; tried++ {
			_, err := w.s.byRecoveryCode(w.ctx, a, code)
			assert.Same(t, wrong, err)
			assert.Equal(t, tried, w.proof(t, challenge).WrongAnswers)
		}
		open, err := w.s.Proofs.Open(w.ctx, challenge, w.nowMs.Load())
		require.NoError(t, err)
		assert.Nil(t, open)
	})
	for _, other := range []error{signinNo(connect.CodeFailedPrecondition, refusal.ProofPasswordToChange), errSigninDown} {
		t.Run("what is no wrong answer counts nothing: "+other.Error(), func(t *testing.T) {
			t.Parallel()
			w, challenge := secondBegun(t, secondAuthenticator)
			w.fails(other)
			_, err := w.s.byRecoveryCode(w.ctx, w.proof(t, challenge), code)
			assert.Same(t, other, err)
			assert.Zero(t, w.proof(t, challenge).WrongAnswers)
		})
	}
	t.Run("two at once with one code open one session", func(t *testing.T) {
		t.Parallel()
		w, challenge := secondBegun(t, secondAuthenticator)
		a, spent := w.proof(t, challenge), false
		w.finishes = func(Finish) (Finished, error) { // one at a time, as FinishProof holds the lock
			if spent {
				return Finished{}, wrong
			}
			spent = true
			return signinOpens("alice"), nil
		}
		var both sync.WaitGroup
		start, opened, errs := make(chan struct{}), make([]Finished, 2), make([]error, 2)
		for i := range 2 {
			both.Go(func() {
				<-start
				opened[i], errs[i] = w.s.byRecoveryCode(w.ctx, a, code)
			})
		}
		close(start)
		both.Wait()
		sessions := 0
		for i := range 2 {
			if opened[i].SignedIn != nil {
				sessions++
				continue
			}
			assert.Same(t, wrong, errs[i])
		}
		assert.Equal(t, 1, sessions)
		assert.Equal(t, int32(1), w.proof(t, challenge).WrongAnswers)
	})
	t.Run("the limit cannot be read", func(t *testing.T) {
		t.Parallel()
		w, challenge := secondBegun(t, secondAuthenticator)
		w.fails(wrong)
		w.todayErr = errSigninDown
		_, err := w.s.byRecoveryCode(w.ctx, w.proof(t, challenge), code)
		signinFault(t, err)
		require.ErrorIs(t, err, errSigninDown)
	})
	t.Run("the step is not begun", func(t *testing.T) {
		t.Parallel()
		w, challenge := secondBegun(t, secondAuthenticator)
		no := signinNo(connect.CodeFailedPrecondition, refusal.WayNotSetUp)
		w.refuses = func(identity.Start) error { return no }
		_, err := w.s.byRecoveryCode(w.ctx, w.proof(t, challenge), code)
		assert.Same(t, no, err)
		assert.Empty(t, w.finished)
	})
}

func TestSixDigits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, code string
		want       bool
	}{
		{"plain", "482913", true},
		{"with a space", "482 913", true},
		{"with a dash", "482-913", true},
		{"five", "48291", false},
		{"seven", "4829134", false},
		{"letters", "48291a", false},
		{"digits of another script", "٤٨٢٩١٣", false},
		{"a recovery code", "ABCD-EFGH", false},
		{"empty", "", false},
		{"only spaces", "      ", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, sixDigits(tc.code))
		})
	}
}
