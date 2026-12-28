package proof

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

const (
	olderApprover = "approver-1"
	olderBinding  = "12:payment.send3:abc"
)

var olderPayment = Action{Name: "payment.send", ResourceID: "abc"}

// olderApproves is ctx for a call of a grown person who has a passkey that may approve things.
func olderApproves(ctx context.Context) context.Context {
	return olderAs(ctx, olderApprover, "session-1", identity.ClaimPerson)
}

// olderAsked begins an approval of olderPayment, and returns its id.
func olderAsked(ctx context.Context, t *testing.T, s *Service) string {
	t.Helper()
	_, id, err := s.BeginReauthentication(ctx, olderPayment)
	require.NoError(t, err)
	return id
}

// olderNotApproved checks that an approval was refused with the words that every one is refused with.
func olderNotApproved(t *testing.T, err error) {
	t.Helper()
	no := olderRefused(t, err, connect.CodeUnauthenticated, refusal.ReauthenticationFailed)
	assert.Equal(t, notApproved(refused(refusal.PasskeyWrong)), &no, "nobody learns what was wrong")
}

// olderNoKeys cannot make a challenge.
type olderNoKeys struct{ olderKeys }

func (olderNoKeys) BeginBound(context.Context, string, string) (optionsJSON, challengeID string, err error) {
	return "", "", errOlderDown
}

func TestBeginReauthentication(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		action Action
		to     string
	}{
		"an action of another service": {action: olderPayment, to: olderBinding},
		"what a guardian does here":    {action: Action{Name: "guardian.approve", ResourceID: "child"}, to: "16:guardian.approve5:child"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			options, id, err := s.BeginReauthentication(olderApproves(ctx), c.action)
			require.NoError(t, err)
			assert.JSONEq(t, `{"challenge":"`+id+`"}`, options)
			assert.Equal(t, olderApprover, w.begun[id].userID)
			assert.Equal(t, c.to, w.begun[id].to)
			assert.Empty(t, w.lines(), "nothing is approved yet")
		})
	}

	kind := func(kind string) func(ctx context.Context) context.Context {
		return func(ctx context.Context) context.Context { return olderAs(ctx, olderApprover, "session-1", kind) }
	}
	for name, c := range map[string]struct {
		caller func(ctx context.Context) context.Context
		held   bool
		action Action
		code   connect.Code
		reason refusal.Reason
	}{
		"a session that got its account back": {
			caller: olderApproves, held: true, action: olderPayment,
			code: connect.CodeFailedPrecondition, reason: refusal.ProofSessionHeld,
		},
		"a child": {
			caller: kind(identity.ClaimChild), action: olderPayment,
			code: connect.CodePermissionDenied, reason: refusal.ReauthenticationNotForCaller,
		},
		"an account without a name": {
			caller: kind(identity.ClaimAnonymous), action: olderPayment,
			code: connect.CodePermissionDenied, reason: refusal.ReauthenticationNotForCaller,
		},
		"a non-human identity": {
			caller: kind(identity.ClaimNonHuman), action: olderPayment,
			code: connect.CodePermissionDenied, reason: refusal.ReauthenticationNotForCaller,
		},
		"nobody signed in": {
			caller: func(ctx context.Context) context.Context { return olderFrom(ctx, "network") }, action: olderPayment,
			code: connect.CodePermissionDenied, reason: refusal.ReauthenticationNotForCaller,
		},
		"no key that may": {
			caller: func(ctx context.Context) context.Context {
				return olderAs(ctx, "somebody", "session-1", identity.ClaimPerson)
			},
			action: olderPayment, code: connect.CodeFailedPrecondition, reason: refusal.ReauthenticationKeyMissing,
		},
		"a malformed action": {
			caller: olderApproves, action: Action{Name: "Send Payment"},
			code: connect.CodeInvalidArgument, reason: refusal.ProofRequestInvalid,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			w.held = c.held
			_, _, err := s.BeginReauthentication(c.caller(ctx), c.action)
			olderRefused(t, err, c.code, c.reason)
			assert.Empty(t, w.begun)
		})
	}

	t.Run("the keys are down", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		s.Keys = olderNoKeys{olderKeys{w: w}}
		_, _, err := s.BeginReauthentication(olderApproves(ctx), olderPayment)
		require.ErrorIs(t, err, errOlderDown)
		var no *identity.Refusal
		assert.NotErrorAs(t, err, &no, "a fault does not say that the person has no passkey")
	})
}

func TestVerifyReauthentication(t *testing.T) {
	t.Parallel()

	t.Run("good, and only once", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		ctx = olderApproves(ctx)
		id := olderAsked(ctx, t, s)
		userID, err := s.VerifyReauthentication(ctx, id, "right", olderPayment)
		require.NoError(t, err)
		assert.Equal(t, olderApprover, userID)

		lines := w.lines()
		require.Len(t, lines, 1)
		assert.Equal(t, "passkey_used", lines[0].EventType)
		assert.Equal(t, olderApprover, lines[0].Target)
		assert.True(t, lines[0].Success)
		assert.JSONEq(t, `{"action":"payment.send"}`, string(lines[0].Details))
		logged := w.logs.FilterMessage("action_approved").All()
		require.Len(t, logged, 1)
		assert.Equal(t, map[string]any{"user_id": olderApprover, "action": "payment.send"}, logged[0].ContextMap())

		_, err = s.VerifyReauthentication(ctx, id, "right", olderPayment)
		olderNotApproved(t, err)
		assert.Empty(t, w.lines())
	})

	t.Run("two at once", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		ctx = olderApproves(ctx)
		id := olderAsked(ctx, t, s)
		errs := olderTwice(func(int) error {
			_, err := s.VerifyReauthentication(ctx, id, "right", olderPayment)
			return err
		})
		require.NoError(t, errs[0])
		olderNotApproved(t, errs[1])
		assert.Len(t, w.lines(), 1)
	})

	for name, c := range map[string]struct {
		change func(id, credential *string, a *Action)
		person string
		lateMs int64
	}{
		"another action":           {change: func(_, _ *string, a *Action) { a.Name = "payment.refund" }},
		"another resource":         {change: func(_, _ *string, a *Action) { a.ResourceID = "abd" }},
		"no resource":              {change: func(_, _ *string, a *Action) { a.ResourceID = "" }},
		"an id nobody was given":   {change: func(id, _ *string, _ *Action) { *id = identity.NewID() }},
		"a passkey that is wrong":  {change: func(_, credential *string, _ *Action) { *credential = "wrong" }},
		"another person":           {person: "approver-2"},
		"an answer after its time": {lateMs: 300_000},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, w, ctx := olderService(t)
			id, credential, action := olderAsked(olderApproves(ctx), t, s), "right", olderPayment
			if c.change != nil {
				c.change(&id, &credential, &action)
			}
			caller := olderApproves(ctx)
			if c.person != "" {
				caller = olderAs(ctx, c.person, "session-2", identity.ClaimPerson)
			}
			w.nowMs.Add(c.lateMs)
			userID, err := s.VerifyReauthentication(caller, id, credential, action)
			olderNotApproved(t, err)
			assert.Empty(t, userID)
			assert.Empty(t, w.lines())
			assert.Zero(t, w.logs.FilterMessage("action_approved").Len())
		})
	}

	t.Run("the hold began since", func(t *testing.T) {
		t.Parallel()
		s, w, ctx := olderService(t)
		ctx = olderApproves(ctx)
		id := olderAsked(ctx, t, s)
		w.held = true
		_, err := s.VerifyReauthentication(ctx, id, "right", olderPayment)
		olderRefused(t, err, connect.CodeFailedPrecondition, refusal.ProofSessionHeld)
		assert.Empty(t, w.lines())
	})

	t.Run("a child", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := olderService(t)
		id := olderAsked(olderApproves(ctx), t, s)
		_, err := s.VerifyReauthentication(olderAs(ctx, olderApprover, "session-1", identity.ClaimChild), id, "right", olderPayment)
		olderRefused(t, err, connect.CodePermissionDenied, refusal.ReauthenticationNotForCaller)
	})

	t.Run("the keys are down", func(t *testing.T) {
		t.Parallel()
		s, _, ctx := olderService(t)
		ctx = olderApproves(ctx)
		id := olderAsked(ctx, t, s)
		_, err := s.VerifyReauthentication(ctx, id, "down", olderPayment)
		require.ErrorIs(t, err, errOlderDown)
		var no *identity.Refusal
		require.NotErrorAs(t, err, &no, "a fault is nobody's wrong answer")
		_, err = s.VerifyReauthentication(ctx, id, "right", olderPayment)
		require.NoError(t, err)
	})
}

func TestApprove(t *testing.T) {
	t.Parallel()
	s, w, ctx := olderService(t)
	ctx = olderApproves(ctx)
	release := Action{Name: "guardian.release", ResourceID: "child"}
	_, id, err := s.BeginReauthentication(ctx, release)
	require.NoError(t, err)

	_, err = s.VerifyReauthentication(ctx, id, "right", release)
	olderRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
	olderNotApproved(t, s.Approve(ctx, id, "right", release.Name, "another-child"))
	assert.Empty(t, w.lines())

	require.NoError(t, s.Approve(ctx, id, "right", release.Name, release.ResourceID), "no other call used it up")
	lines := w.lines()
	require.Len(t, lines, 1)
	assert.JSONEq(t, `{"action":"guardian.release"}`, string(lines[0].Details))
	olderNotApproved(t, s.Approve(ctx, id, "right", release.Name, release.ResourceID))
}

func TestBindingOf(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		action Action
		want   string
	}{
		"good":                {action: olderPayment, want: olderBinding},
		"without a resource":  {action: Action{Name: "account.delete"}, want: "14:account.delete0:"},
		"digits and lines":    {action: Action{Name: "pay_2"}, want: "5:pay_20:"},
		"the longest name":    {action: Action{Name: strings.Repeat("a", 96)}, want: "96:" + strings.Repeat("a", 96) + "0:"},
		"the longest id":      {action: Action{Name: "pay", ResourceID: strings.Repeat("ü", 128)}, want: "3:pay256:" + strings.Repeat("ü", 128)},
		"an id of many words": {action: Action{Name: "pay", ResourceID: "invoice 7: Acme"}, want: "3:pay15:invoice 7: Acme"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := bindingOf(c.action)
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}

	for name, a := range map[string]Action{
		"capitals":                     {Name: "Payment.send"},
		"empty":                        {ResourceID: "abc"},
		"too long":                     {Name: strings.Repeat("a", 97)},
		"a digit first":                {Name: "2pay"},
		"a space":                      {Name: "payment send"},
		"a line break after the name":  {Name: "payment.send\n"},
		"a name of our own":            {Name: "identity.passkey.verify_eligibility"},
		"a resource with a line break": {Name: "payment.send", ResourceID: "abc\ndef"},
		"a resource with a return":     {Name: "payment.send", ResourceID: "abc\r"},
		"a resource with a zero":       {Name: "payment.send", ResourceID: "abc\x00"},
		"a resource that is too long":  {Name: "payment.send", ResourceID: strings.Repeat("a", 257)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := bindingOf(a)
			olderRefused(t, err, connect.CodeInvalidArgument, refusal.ProofRequestInvalid)
		})
	}

	t.Run("two that run together", func(t *testing.T) {
		t.Parallel()
		seen := map[string]Action{}
		for _, a := range []Action{
			{Name: "pay", ResourceID: "2:ab"},
			{Name: "pay2", ResourceID: ":ab"},
			{Name: "pay2", ResourceID: "ab"},
			{Name: "pay", ResourceID: "2ab"},
			{Name: "pay2ab"},
			{Name: "pay"},
		} {
			binding, err := bindingOf(a)
			require.NoError(t, err)
			assert.NotContains(t, seen, binding)
			seen[binding] = a
		}
	})
}
