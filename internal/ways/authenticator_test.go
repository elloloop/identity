package ways

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	otp "github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/secretcrypto"
	"github.com/elloloop/identity/pkg/totp"
)

const (
	authenticatorOfAlice = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	authenticatorOfBob   = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
)

// authenticatorNow is 17 seconds into its half minute.
var authenticatorNow = time.Date(2026, time.March, 4, 10, 20, 47, 0, time.UTC)

var authenticatorStep = authenticatorNow.Unix() / 30

// authenticatorKey is a function, so that no test can change it for another.
func authenticatorKey() []byte { return []byte("0123456789abcdef0123456789abcdef") }

// authenticatorBook has the authenticators of accounts whose setup was finished, and those that were taken.
type authenticatorBook struct {
	Credentials
	records map[string]*identity.TotpCredRecord
	fault   error
	first   bool
	used    *[]authenticatorUse
}

type authenticatorUse struct {
	userID, id  string
	stepStartMs int64
}

func (b authenticatorBook) Authenticator(_ context.Context, userID string) (*identity.TotpCredRecord, error) {
	return b.records[userID], b.fault
}

func (b authenticatorBook) AuthenticatorUsed(_ context.Context, userID, id string, stepStartMs int64) (bool, error) {
	if b.used != nil {
		*b.used = append(*b.used, authenticatorUse{userID: userID, id: id, stepStartMs: stepStartMs})
	}
	return b.first, b.fault
}

func authenticatorService(credentials Credentials) *Service {
	s := New(Deps{Credentials: credentials, SecretKey: authenticatorKey(), Pepper: recoveryPepper()})
	s.now = authenticatorNow.UnixMilli
	return s
}

// authenticatorRecord is what an account that finished setting up the authenticator with a secret has.
func authenticatorRecord(t *testing.T, userID, secret string) *identity.TotpCredRecord {
	t.Helper()
	encrypted, err := secretcrypto.Encrypt(secret, authenticatorKey())
	require.NoError(t, err)
	return &identity.TotpCredRecord{NodeID: "authenticator-of-" + userID, UserID: userID, SecretEncrypted: encrypted, Verified: true}
}

// authenticatorCode is what the authenticator of a secret shows during a step.
func authenticatorCode(t *testing.T, secret string, step int64) string {
	t.Helper()
	code, err := otp.GenerateCode(secret, totp.StepStart(step))
	require.NoError(t, err)
	return code
}

// authenticatorAttempt is the attempt of a further step of an account.
func authenticatorAttempt(t *testing.T, way, userID string) identity.ProofAttempt {
	t.Helper()
	raw, err := keep(secondStep{UserID: userID})
	require.NoError(t, err)
	return identity.ProofAttempt{ID: "proof-2", Way: way, UserID: userID, Challenge: raw}
}

// authenticatorRefusal checks the code and the reason of a refusal.
func authenticatorRefusal(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	_ = refusedWith(t, err, code, reason)
}

// refusedWith is authenticatorRefusal for a test that looks at the rest of the refusal too.
func refusedWith(t *testing.T, err error, code connect.Code, reason refusal.Reason) *identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	require.Equal(t, code, refused.Code)
	require.Equal(t, reason, refused.Reason)
	return refused
}

// authenticatorFault checks that an error is one of the server's own, and refuses nobody.
func authenticatorFault(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var refused *identity.Refusal
	require.NotErrorAs(t, err, &refused)
}

func TestAuthenticatorAsk(t *testing.T) {
	t.Parallel()
	// An authenticator whose setup was never finished is not among those Credentials knows.
	s := authenticatorService(authenticatorBook{records: map[string]*identity.TotpCredRecord{
		"alice": authenticatorRecord(t, "alice", authenticatorOfAlice),
	}})
	attempt := identity.ProofAttempt{ID: "proof-2", Way: identity.WayAuthenticator}

	t.Run("has one", func(t *testing.T) {
		t.Parallel()
		asked, err := authenticator{s}.Ask(t.Context(), attempt, identity.Start{UserID: "alice"})
		require.NoError(t, err)
		step, err := kept[secondStep](asked.Attempt)
		require.NoError(t, err)
		assert.Equal(t, secondStep{UserID: "alice"}, step)
		asked.Attempt.Challenge = nil
		assert.Equal(t, identity.Asked{Attempt: attempt}, asked)
	})
	t.Run("none, or one whose setup was never finished", func(t *testing.T) {
		t.Parallel()
		_, err := authenticator{s}.Ask(t.Context(), attempt, identity.Start{UserID: "bob"})
		authenticatorRefusal(t, err, connect.CodeFailedPrecondition, refusal.WayNotSetUp)
	})
	t.Run("no earlier step", func(t *testing.T) {
		t.Parallel()
		_, err := authenticator{s}.Ask(t.Context(), attempt, identity.Start{})
		authenticatorRefusal(t, err, connect.CodeFailedPrecondition, refusal.SecondStepAlone)
	})
	t.Run("it cannot be read", func(t *testing.T) {
		t.Parallel()
		broken := errors.New("the database is gone")
		_, err := authenticator{authenticatorService(authenticatorBook{fault: broken})}.
			Ask(t.Context(), attempt, identity.Start{UserID: "alice"})
		authenticatorFault(t, err)
		assert.ErrorIs(t, err, broken)
	})
}

func TestAuthenticatorCheck(t *testing.T) {
	t.Parallel()
	s := authenticatorService(authenticatorBook{records: map[string]*identity.TotpCredRecord{
		"alice": authenticatorRecord(t, "alice", authenticatorOfAlice),
		"bob":   authenticatorRecord(t, "bob", authenticatorOfBob),
	}})
	code := func(step int64) string { return authenticatorCode(t, authenticatorOfAlice, step) }
	now := code(authenticatorStep)
	cases := []struct {
		name   string
		userID string
		typed  string
		step   int64
		ok     bool
	}{
		{name: "right", userID: "alice", typed: now, step: authenticatorStep, ok: true},
		{name: "the one before", userID: "alice", typed: code(authenticatorStep - 1), step: authenticatorStep - 1, ok: true},
		{name: "the one after", userID: "alice", typed: code(authenticatorStep + 1), step: authenticatorStep + 1, ok: true},
		{name: "two before", userID: "alice", typed: code(authenticatorStep - 2)},
		{name: "two after", userID: "alice", typed: code(authenticatorStep + 2)},
		{name: "wrong", userID: "alice", typed: code(authenticatorStep - 1000)},
		{name: "with a space", userID: "alice", typed: now[:3] + " " + now[3:], step: authenticatorStep, ok: true},
		{name: "another account's", userID: "bob", typed: now},
		{name: "removed meanwhile", userID: "carol", typed: now},
		{name: "empty", userID: "alice"},
		{name: "five digits", userID: "alice", typed: now[:5]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			proven, err := authenticator{s}.Check(t.Context(), authenticatorAttempt(t, identity.WayAuthenticator, tc.userID), identity.Answer{Code: tc.typed})
			if !tc.ok {
				authenticatorRefusal(t, err, connect.CodeUnauthenticated, refusal.CodeWrong)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, identity.WayAuthenticator, proven.Way)
			assert.Equal(t, tc.userID, proven.UserID)
			assert.Equal(t, tc.step, proven.CodeStep)
			assert.Empty(t, proven.Names)
			assert.False(t, proven.TwoSteps, "it is one step, and the one before it is the other")
		})
	}

	t.Run("an attempt of no account", func(t *testing.T) {
		t.Parallel()
		_, err := authenticator{s}.Check(t.Context(), identity.ProofAttempt{ID: "proof-2"}, identity.Answer{Code: now})
		authenticatorFault(t, err)
	})
	t.Run("it cannot be read", func(t *testing.T) {
		t.Parallel()
		broken := errors.New("the database is gone")
		failing := authenticatorService(authenticatorBook{fault: broken})
		_, err := authenticator{failing}.Check(t.Context(), authenticatorAttempt(t, identity.WayAuthenticator, "alice"), identity.Answer{Code: now})
		authenticatorFault(t, err)
		assert.ErrorIs(t, err, broken)
	})
}

func TestAuthenticatorCheckSaysTheStep(t *testing.T) {
	t.Parallel()
	s := authenticatorService(authenticatorBook{records: map[string]*identity.TotpCredRecord{
		"alice": authenticatorRecord(t, "alice", authenticatorOfAlice),
	}})
	attempt := authenticatorAttempt(t, identity.WayAuthenticator, "alice")
	code := authenticatorCode(t, authenticatorOfAlice, authenticatorStep)
	next := authenticatorCode(t, authenticatorOfAlice, authenticatorStep+1)
	step := func(typed string) int64 {
		proven, err := authenticator{s}.Check(t.Context(), attempt, identity.Answer{Code: typed})
		require.NoError(t, err)
		return proven.CodeStep
	}

	assert.Equal(t, authenticatorStep, step(code))
	s.now = authenticatorNow.Add(30 * time.Second).UnixMilli
	assert.Equal(t, authenticatorStep, step(code), "the same code half a minute later")
	assert.Equal(t, authenticatorStep+1, step(next), "the next code")
}

func TestAuthenticatorCheckOfASecretThatCannotBeRead(t *testing.T) {
	t.Parallel()
	record := authenticatorRecord(t, "alice", authenticatorOfAlice)
	s := authenticatorService(authenticatorBook{records: map[string]*identity.TotpCredRecord{"alice": record}})
	s.SecretKey = []byte("another key of thirty-two bytes!")

	_, err := authenticator{s}.Check(t.Context(), authenticatorAttempt(t, identity.WayAuthenticator, "alice"),
		identity.Answer{Code: authenticatorCode(t, authenticatorOfAlice, authenticatorStep)})
	authenticatorFault(t, err)
	assert.Contains(t, err.Error(), record.NodeID)
	assert.NotContains(t, err.Error(), authenticatorOfAlice)
	assert.NotContains(t, err.Error(), record.SecretEncrypted)
}

func TestAuthenticatorSpend(t *testing.T) {
	t.Parallel()
	spend := func(t *testing.T, book authenticatorBook) error {
		t.Helper()
		record := authenticatorRecord(t, "alice", authenticatorOfAlice)
		reading := authenticatorBook{records: map[string]*identity.TotpCredRecord{"alice": record}}
		s := authenticatorService(reading)
		proven, err := authenticator{s}.Check(t.Context(), authenticatorAttempt(t, identity.WayAuthenticator, "alice"),
			identity.Answer{Code: authenticatorCode(t, authenticatorOfAlice, authenticatorStep-1)})
		require.NoError(t, err)
		s.Credentials = book
		return proven.Spend(t.Context())
	}

	t.Run("the first of its half minute", func(t *testing.T) {
		t.Parallel()
		var used []authenticatorUse
		require.NoError(t, spend(t, authenticatorBook{first: true, used: &used}))
		assert.Equal(t, []authenticatorUse{{
			userID: "alice", id: "authenticator-of-alice", stepStartMs: (authenticatorStep - 1) * 30_000,
		}}, used, "by when the code's own half minute began, and not by the time now")
	})
	t.Run("somebody was first", func(t *testing.T) {
		t.Parallel()
		authenticatorRefusal(t, spend(t, authenticatorBook{}), connect.CodeUnauthenticated, refusal.CodeWrong)
	})
	t.Run("a fault is no refusal", func(t *testing.T) {
		t.Parallel()
		broken := errors.New("the database is gone")
		err := spend(t, authenticatorBook{fault: broken})
		authenticatorFault(t, err)
		assert.ErrorIs(t, err, broken)
	})
}

func TestAfter(t *testing.T) {
	t.Parallel()
	broken := errors.New("the database is gone")
	s := authenticatorService(nil)
	attempt := identity.ProofAttempt{ID: "proof-2", Way: identity.WayRecoveryCode}
	has := func(there bool, err error) func(context.Context, string) (bool, error) {
		return func(_ context.Context, userID string) (bool, error) {
			assert.Equal(t, "alice", userID)
			return there, err
		}
	}

	t.Run("no earlier step", func(t *testing.T) {
		t.Parallel()
		_, err := s.after(t.Context(), attempt, identity.Start{}, func(context.Context, string) (bool, error) {
			t.Error("nothing is looked up for nobody")
			return false, nil
		})
		authenticatorRefusal(t, err, connect.CodeFailedPrecondition, refusal.SecondStepAlone)
	})
	t.Run("set up", func(t *testing.T) {
		t.Parallel()
		asked, err := s.after(t.Context(), attempt, identity.Start{UserID: "alice"}, has(true, nil))
		require.NoError(t, err)
		userID, err := accountOf(asked.Attempt)
		require.NoError(t, err)
		assert.Equal(t, "alice", userID)
	})
	t.Run("not set up", func(t *testing.T) {
		t.Parallel()
		_, err := s.after(t.Context(), attempt, identity.Start{UserID: "alice"}, has(false, nil))
		authenticatorRefusal(t, err, connect.CodeFailedPrecondition, refusal.WayNotSetUp)
	})
	t.Run("the read fails", func(t *testing.T) {
		t.Parallel()
		_, err := s.after(t.Context(), attempt, identity.Start{UserID: "alice"}, has(false, broken))
		authenticatorFault(t, err)
		assert.ErrorIs(t, err, broken)
	})
}
