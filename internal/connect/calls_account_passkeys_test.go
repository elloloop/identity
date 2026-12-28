package connect

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/account"
	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// passkeyCalls is the calls about an account on the real tables, with devices whose answers are believed.
type passkeyCalls struct {
	accountCalls
	db       *store.DB
	passkeys *store.Passkeys
	tickets  passkeyCallsTickets
}

func newPasskeyCalls(t *testing.T) (passkeyCalls, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	ctx = identity.WithProject(ctx, identity.Project{
		ID:   identity.ProjectOf(ctx).ID,
		Ways: identity.ProjectWays{OwnAddresses: "any", Times: identity.Times{RecentSeconds: 900}},
	})
	devices := &passkeyCallsDevices{asked: map[string]string{}}
	c := passkeyCalls{db: db, passkeys: store.NewPasskeys(db), tickets: passkeyCallsTickets{of: map[string]string{}}}
	c.accounts = account.New(account.Deps{
		DB:          db,
		Users:       store.NewUsers(db),
		Identifiers: store.NewIdentifiers(db),
		Marks:       store.NewCredentialsUnderTenant(db),
		Passkeys:    c.passkeys,
		Visitors:    store.NewVisitors(db),
		Proved:      store.NewSessionProofs(db),
		Events:      authenticatorCallsEvents{},
		Teller:      authenticatorCallsTeller{},
		Proofs:      authenticatorCallsProofs{},
		PublicMail:  authenticatorCallsPublicMail{},
		Sessions:    passkeyCallsSessions{},
		Ending:      passkeyCallsEnding{},
		Ceremonies:  devices,
		Tickets:     c.tickets,
		Family:      passkeyCallsFamily{},
		Log:         zap.NewNop(),
	})
	devices.accounts = c.accounts
	return c, ctx
}

// person adds an account that is known by one name, and returns its id and the name's.
func (c passkeyCalls) person(ctx context.Context, t *testing.T, name identity.Identifier) (userID, identifierID string) {
	t.Helper()
	u := identity.User{
		ID: identity.NewID(), Role: identity.RoleMember, Status: identity.StatusActive, Kind: identity.UserKindHuman,
		CreatedAt: time.UnixMilli(1), UpdatedAt: time.UnixMilli(1),
	}
	require.NoError(t, store.NewUsers(c.db).Insert(ctx, u))
	name.ID, name.ProjectID, name.UserID, name.IsMain = identity.NewID(), identity.ProjectOf(ctx).ID, u.ID, true
	name.Use, name.State, name.AddedAtMs, name.ProvedAtMs = identity.ForSignIn, identity.IdentifierActive, 1, 1
	added, err := store.NewIdentifiers(c.db).Insert(ctx, name)
	require.NoError(t, err)
	require.True(t, added)
	return u.ID, name.ID
}

// caller adds somebody with an address of example.com, who signed in just now with a code that was sent there. It
// returns a context for their calls.
func (c passkeyCalls) caller(ctx context.Context, t *testing.T, name string) context.Context {
	t.Helper()
	address := name + "@example.com"
	userID, addressID := c.person(ctx, t, identity.Identifier{
		Kind: identity.KindEmail, Value: address, Address: address, Domain: "example.com",
	})
	project, sid, now := identity.ProjectOf(ctx).ID, identity.NewID(), identity.NowMs()
	require.NoError(t, store.NewSessions(c.db).Insert(ctx, store.SessionRow{
		ID: identity.NewID(), ProjectID: project, SID: sid, UserID: userID, CreatedAtMs: now,
	}))
	require.NoError(t, store.NewSessionProofs(c.db).Insert(ctx, []identity.SessionProof{{
		ProjectID: project, SID: sid, AttemptID: identity.NewID(), IdentifierID: addressID, Way: identity.WayEmailCode, ProvedAtMs: now,
	}}))
	return identity.WithCaller(ctx, identity.Caller{UserID: userID, SID: sid})
}

// child adds an account that has a username and nothing that opens it.
func (c passkeyCalls) child(ctx context.Context, t *testing.T) string {
	t.Helper()
	userID, _ := c.person(ctx, t, identity.Identifier{Kind: identity.KindUsername, Value: "alice"})
	return userID
}

// gives adds a passkey that signs in and approves nothing.
func (c passkeyCalls) gives(ctx context.Context, t *testing.T, userID, credentialID string, atMs int64) {
	t.Helper()
	added, err := c.passkeys.Insert(ctx, store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, CredentialID: credentialID, UserID: userID,
		PublicKey: "a key", DeviceName: "the device of " + credentialID, CreatedAtMs: atMs, LastUsedAtMs: atMs,
	})
	require.NoError(t, err)
	require.True(t, added)
}

func (c passkeyCalls) passkey(ctx context.Context, t *testing.T, credentialID string) *store.Passkey {
	t.Helper()
	p, err := c.passkeys.ByCredential(ctx, credentialID)
	require.NoError(t, err)
	return p
}

// passkeyCallsDevices answers with the id of a credential. asked is which account each challenge is for.
type passkeyCallsDevices struct {
	accounts *account.Service
	asked    map[string]string
}

func (d *passkeyCallsDevices) begin(userID, options string) (optionsJSON, challengeID string, err error) {
	challengeID = identity.NewID()
	d.asked[challengeID] = userID
	return options, challengeID, nil
}

func (d *passkeyCallsDevices) check(challengeID, credentialID, userID string, right bool, spend func(ctx context.Context) error) (identity.Proven, error) {
	if !right || d.asked[challengeID] != userID {
		return identity.Proven{}, identity.Refuse(connect.CodeUnauthenticated, refusal.PasskeyWrong, "The passkey did not answer what was asked.")
	}
	return identity.Proven{Way: identity.WayPasskey, UserID: userID, CredentialID: credentialID, Spend: spend}, nil
}

func (d *passkeyCallsDevices) BeginAdd(_ context.Context, userID, label, _ string) (optionsJSON, challengeID string, err error) {
	return d.begin(userID, "a new passkey of "+label)
}

func (d *passkeyCallsDevices) CheckAdd(_ context.Context, challengeID, credentialJSON, userID, device string, approves bool) (identity.Proven, error) {
	return d.check(challengeID, credentialJSON, userID, credentialJSON != "wrong", func(ctx context.Context) error {
		_, err := d.accounts.AddPasskey(ctx, identity.PasskeyCredRecord{
			NodeID: identity.NewID(), CredentialID: credentialJSON, UserID: userID, PublicKey: "a key",
			ReauthenticationEligible: approves, DeviceName: device, CreatedAt: 1, LastUsedAt: 1,
		})
		return err
	})
}

func (d *passkeyCallsDevices) BeginNamed(_ context.Context, userID, credentialID string) (optionsJSON, challengeID string, err error) {
	return d.begin(userID, "the passkey "+credentialID)
}

func (d *passkeyCallsDevices) CheckNamed(_ context.Context, challengeID, credentialJSON, userID, credentialID string) (identity.Proven, error) {
	return d.check(challengeID, credentialID, userID, credentialJSON == credentialID, func(context.Context) error { return nil })
}

// passkeyCallsFamily has taken no ticket back.
type passkeyCallsFamily struct{ account.Family }

func (passkeyCallsFamily) Enrols(context.Context, string, json.RawMessage) (bool, error) {
	return true, nil
}

// passkeyCallsTickets is whom each ticket for a first passkey stands for.
type passkeyCallsTickets struct {
	account.Tickets
	of map[string]string
}

func (k passkeyCallsTickets) Read(_ context.Context, purpose, ticket string) (userID string, carried json.RawMessage, ok bool, err error) {
	userID, ok = k.of[ticket]
	return userID, nil, ok && purpose == "passkey_enrolment", nil
}

type passkeyCallsSessions struct{ identity.Sessions }

func (passkeyCallsSessions) Open(_ context.Context, n identity.NewSession) (identity.SignedIn, error) {
	return identity.SignedIn{UserID: n.UserID, SID: "a session", AccessToken: "access", RefreshToken: "refresh", ExpiresIn: 900}, nil
}

type passkeyCallsEnding struct{ account.Ending }

func (passkeyCallsEnding) Unproved(context.Context, string, []string, identity.End) (int, error) {
	return 0, nil
}

func (c passkeyCalls) begin(ctx context.Context, ticket string) (*connect.Response[identitypb.BeginPasskeyRegistrationResponse], error) {
	return c.BeginPasskeyRegistration(ctx, connect.NewRequest(&identitypb.BeginPasskeyRegistrationRequest{
		DeviceName: "Alice's phone", EnrolmentToken: ticket,
	}))
}

func TestBeginPasskeyRegistrationCall(t *testing.T) {
	t.Parallel()
	c, ctx := newPasskeyCalls(t)
	c.tickets.of["a ticket"] = c.child(ctx, t)

	for _, test := range []struct {
		name    string
		call    context.Context
		ticket  string
		options string
	}{
		{name: "for a caller", call: c.caller(ctx, t, "alice"), options: "a new passkey of alice@example.com"},
		{name: "with a ticket and no session", call: ctx, ticket: "a ticket", options: "a new passkey of alice"},
	} {
		begun, err := c.begin(test.call, test.ticket)
		require.NoError(t, err, test.name)
		assert.Equal(t, test.options, begun.Msg.GetOptionsJson(), test.name)
		assert.NotEmpty(t, begun.Msg.GetChallengeId(), test.name)
		assert.Equal(t, "no-store", begun.Header().Get("Cache-Control"), test.name)
	}

	begun, err := c.begin(ctx, "another ticket")
	authenticatorCallsRefused(t, err, connect.CodeUnauthenticated, refusal.PasskeyTicketInvalid)
	assert.Nil(t, begun)
}

func TestCompletePasskeyRegistrationCall(t *testing.T) {
	t.Parallel()

	// complete answers for the account of the call or of the ticket.
	complete := func(ctx context.Context, t *testing.T, c passkeyCalls, ticket, answer string) (*connect.Response[identitypb.CompletePasskeyRegistrationResponse], error) {
		t.Helper()
		begun, err := c.begin(ctx, ticket)
		require.NoError(t, err)
		return c.CompletePasskeyRegistration(ctx, connect.NewRequest(&identitypb.CompletePasskeyRegistrationRequest{
			ChallengeId: begun.Msg.GetChallengeId(), CredentialJson: answer, DeviceName: "Alice's phone", EnrolmentToken: ticket,
		}))
	}

	t.Run("for a caller, without tokens", func(t *testing.T) {
		t.Parallel()
		c, ctx := newPasskeyCalls(t)
		added, err := complete(c.caller(ctx, t, "alice"), t, c, "", "phone")
		require.NoError(t, err)
		assert.Equal(t, "phone", added.Msg.GetCredential().GetCredentialId())
		assert.Equal(t, "Alice's phone", added.Msg.GetCredential().GetDeviceName())
		assert.True(t, added.Msg.GetCredential().GetReauthenticationEligible())
		assert.Empty(t, added.Msg.GetAccessToken())
		assert.Empty(t, added.Msg.GetRefreshToken())
		assert.Zero(t, added.Msg.GetExpiresIn())
		assert.NotNil(t, c.passkey(ctx, t, "phone"))
	})

	t.Run("with a ticket, with tokens that nothing may keep", func(t *testing.T) {
		t.Parallel()
		c, ctx := newPasskeyCalls(t)
		c.tickets.of["a ticket"] = c.child(ctx, t)
		added, err := complete(ctx, t, c, "a ticket", "phone")
		require.NoError(t, err)
		assert.False(t, added.Msg.GetCredential().GetReauthenticationEligible())
		assert.Equal(t, "access", added.Msg.GetAccessToken())
		assert.Equal(t, "refresh", added.Msg.GetRefreshToken())
		assert.EqualValues(t, 900, added.Msg.GetExpiresIn())
		assert.Equal(t, "no-store", added.Header().Get("Cache-Control"))
	})

	t.Run("an answer that is wrong", func(t *testing.T) {
		t.Parallel()
		c, ctx := newPasskeyCalls(t)
		added, err := complete(c.caller(ctx, t, "alice"), t, c, "", "wrong")
		authenticatorCallsRefused(t, err, connect.CodeUnauthenticated, refusal.PasskeyWrong)
		assert.Nil(t, added)
		assert.Nil(t, c.passkey(ctx, t, "wrong"))
	})
}

func (c passkeyCalls) beginApproving(call context.Context, credentialID string) (*connect.Response[identitypb.BeginPasskeyEligibilityVerificationResponse], error) {
	return c.BeginPasskeyEligibilityVerification(call, connect.NewRequest(&identitypb.BeginPasskeyEligibilityVerificationRequest{CredentialId: credentialID}))
}

func TestBeginPasskeyEligibilityVerificationCall(t *testing.T) {
	t.Parallel()
	c, ctx := newPasskeyCalls(t)
	alice, bob := c.caller(ctx, t, "alice"), c.caller(ctx, t, "bob")
	c.gives(ctx, t, identity.CallerOf(alice).UserID, "phone", 1)

	begun, err := c.beginApproving(alice, "phone")
	require.NoError(t, err)
	assert.Equal(t, "the passkey phone", begun.Msg.GetOptionsJson())
	assert.NotEmpty(t, begun.Msg.GetChallengeId())

	begun, err = c.beginApproving(bob, "phone")
	authenticatorCallsRefused(t, err, connect.CodePermissionDenied, refusal.PasskeyUnknown)
	assert.Nil(t, begun)
}

func TestCompletePasskeyEligibilityVerificationCall(t *testing.T) {
	t.Parallel()
	c, ctx := newPasskeyCalls(t)
	call := c.caller(ctx, t, "alice")
	c.gives(ctx, t, identity.CallerOf(call).UserID, "phone", 1)
	begun, err := c.beginApproving(call, "phone")
	require.NoError(t, err)
	complete := func(answer string) (*connect.Response[identitypb.CompletePasskeyEligibilityVerificationResponse], error) {
		return c.CompletePasskeyEligibilityVerification(call, connect.NewRequest(&identitypb.CompletePasskeyEligibilityVerificationRequest{
			CredentialId: "phone", ChallengeId: begun.Msg.GetChallengeId(), CredentialJson: answer,
		}))
	}

	approves, err := complete("laptop")
	authenticatorCallsRefused(t, err, connect.CodeUnauthenticated, refusal.PasskeyWrong)
	assert.Nil(t, approves)
	assert.False(t, c.passkey(ctx, t, "phone").Eligible)

	approves, err = complete("phone")
	require.NoError(t, err)
	assert.Equal(t, "phone", approves.Msg.GetCredential().GetCredentialId())
	assert.True(t, approves.Msg.GetCredential().GetReauthenticationEligible())
	assert.True(t, c.passkey(ctx, t, "phone").Eligible)
}

func TestListPasskeysCall(t *testing.T) {
	t.Parallel()
	c, ctx := newPasskeyCalls(t)
	alice, bob := c.caller(ctx, t, "alice"), c.caller(ctx, t, "bob")
	userID, project := identity.CallerOf(alice).UserID, identity.ProjectOf(ctx).ID
	acme := identity.Tenant{ID: identity.NewID(), ProjectID: project, Name: "Acme", Status: "claimed", CreatedAtMs: 1, UpdatedAtMs: 1}
	require.NoError(t, store.NewTenants(c.db).Add(ctx, acme))
	c.gives(ctx, t, userID, "phone", 1000)
	c.gives(ctx, t, userID, "laptop", 2000)
	require.NoError(t, store.NewCredentialsUnderTenant(c.db).Set(ctx, identity.CredentialUnderTenant{
		ProjectID: project, UserID: userID, Kind: door.HeldPasskey, CredentialID: "phone", TenantID: acme.ID, AddedAtMs: 1000,
	}))
	list := func(call context.Context) []*identitypb.PasskeyCredentialInfo {
		answer, err := c.ListPasskeys(call, connect.NewRequest(&identitypb.ListPasskeysRequest{}))
		require.NoError(t, err)
		return answer.Msg.GetCredentials()
	}

	have := list(alice)
	require.Len(t, have, 2)
	assert.Equal(t, "laptop", have[0].GetCredentialId())
	assert.Equal(t, "the device of laptop", have[0].GetDeviceName())
	assert.EqualValues(t, 2000, have[0].GetCreatedAt().AsTime().UnixMilli())
	assert.EqualValues(t, 2000, have[0].GetLastUsedAt().AsTime().UnixMilli())
	assert.Empty(t, have[0].GetUnderTenantId())
	assert.Equal(t, "phone", have[1].GetCredentialId())
	assert.Equal(t, acme.ID, have[1].GetUnderTenantId())

	assert.Empty(t, list(bob))
}

func TestDeletePasskeyCall(t *testing.T) {
	t.Parallel()
	c, ctx := newPasskeyCalls(t)
	alice, bob := c.caller(ctx, t, "alice"), c.caller(ctx, t, "bob")
	child := c.child(ctx, t)
	c.gives(ctx, t, identity.CallerOf(alice).UserID, "phone", 1)
	c.gives(ctx, t, child, "tablet", 1)
	remove := func(call context.Context, credentialID string) error {
		answer, err := c.DeletePasskey(call, connect.NewRequest(&identitypb.DeletePasskeyRequest{CredentialId: credentialID}))
		assert.Equal(t, err == nil, answer != nil)
		return err
	}

	authenticatorCallsRefused(t, remove(bob, "phone"), connect.CodeNotFound, refusal.PasskeyUnknown)
	assert.NotNil(t, c.passkey(ctx, t, "phone"))
	require.NoError(t, remove(alice, "phone"))
	assert.Nil(t, c.passkey(ctx, t, "phone"))

	itself := identity.WithCaller(ctx, identity.Caller{UserID: child, SID: "a session"})
	authenticatorCallsRefused(t, remove(itself, "tablet"), connect.CodeFailedPrecondition, refusal.IdentifierLastWay)
	assert.NotNil(t, c.passkey(ctx, t, "tablet"))
}
