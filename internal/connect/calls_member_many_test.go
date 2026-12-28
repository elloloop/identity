package connect

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/refusal"
)

// manyRows is the gate as a call for many people asks it: it refuses the rows for the addresses it names.
type manyRows struct {
	refused map[string]error
	asked   []string
}

func (g *manyRows) Again(ctx context.Context, call string, msg proto.Message) (context.Context, error) {
	row, is := msg.(*identitypb.CreateTenantInvitationRequest)
	if !is {
		return ctx, errors.New("no row")
	}
	g.asked = append(g.asked, call+" "+row.GetTenantId()+" "+row.GetEmail())
	return ctx, g.refused[row.GetEmail()]
}

func (g *manyRows) Answer(_ context.Context, err error) error {
	var refused *identity.Refusal
	if errors.As(err, &refused) {
		return connect.NewError(refused.Code, errors.New(refused.Say))
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("try again"))
}

// manyMembers invites whoever it is asked to, but for the addresses it refuses. Each row takes it as long as takes.
type manyMembers struct {
	members
	refused map[string]error
	takes   time.Duration
	sent    []member.ToInvite
}

func (m *manyMembers) SendInvitation(_ context.Context, p member.ToInvite) (member.Invited, error) {
	time.Sleep(m.takes)
	if err := m.refused[p.Email]; err != nil {
		return member.Invited{}, err
	}
	m.sent = append(m.sent, p)
	return member.Invited{Token: "token-of-" + p.Email}, nil
}

func manyCalls(s *manyMembers, g *manyRows) memberCalls {
	return memberCalls{members: s, words: memberCallsLooks{}, rows: g}
}

func manyRow(email, id string) *identitypb.CreateTenantInvitationRequest {
	return &identitypb.CreateTenantInvitationRequest{Email: email, ClientRequestId: id}
}

func manyInvite(
	ctx context.Context, c memberCalls, rows ...*identitypb.CreateTenantInvitationRequest,
) ([]*identitypb.TenantInvitationResult, error) {
	res, err := c.CreateTenantInvitations(ctx, connect.NewRequest(
		&identitypb.CreateTenantInvitationsRequest{TenantId: "acme", Invitations: rows}))
	if err != nil {
		return nil, err
	}
	return res.Msg.GetResults(), nil
}

func manyRowsOf(n int) []*identitypb.CreateTenantInvitationRequest {
	rows := make([]*identitypb.CreateTenantInvitationRequest, n)
	for i := range rows {
		rows[i] = manyRow(fmt.Sprintf("p%d@acme.example", i), fmt.Sprintf("r%d", i))
	}
	return rows
}

func TestCreateTenantInvitationsTakesFromOneToAHundredRows(t *testing.T) {
	for _, n := range []int{0, 101} {
		s, g := &manyMembers{}, &manyRows{}
		_, err := manyInvite(t.Context(), manyCalls(s, g), manyRowsOf(n)...)
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused, "%d rows", n)
		assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
		assert.Empty(t, g.asked)
		assert.Empty(t, s.sent)
	}
	s := &manyMembers{}
	results, err := manyInvite(t.Context(), manyCalls(s, &manyRows{}), manyRowsOf(100)...)
	require.NoError(t, err)
	assert.Len(t, results, 100)
	assert.Len(t, s.sent, 100)
}

// The gate is asked about every row, and a row that is refused stops no other.
func TestCreateTenantInvitationsAsksTheGateAboutEveryRow(t *testing.T) {
	s := &manyMembers{refused: map[string]error{
		"taken@acme.example": identity.Refuse(connect.CodeInvalidArgument, refusal.InvitationRoleInvalid, "no such role"),
		"down@acme.example":  errors.New("the store is down"),
	}}
	g := &manyRows{refused: map[string]error{
		"barred@acme.example": identity.Refuse(connect.CodePermissionDenied, refusal.GrantAboveCaller, "not yours to give"),
	}}
	rows := []*identitypb.CreateTenantInvitationRequest{
		manyRow("ann@acme.example", "1"), manyRow("barred@acme.example", "2"), manyRow("taken@acme.example", "3"),
		manyRow("down@acme.example", "4"), manyRow("bob@acme.example", "5"),
	}
	results, err := manyInvite(t.Context(), manyCalls(s, g), rows...)
	require.NoError(t, err)
	require.Len(t, results, 5)

	const call = "CreateTenantInvitation acme "
	assert.Equal(t, []string{
		call + "ann@acme.example", call + "barred@acme.example", call + "taken@acme.example",
		call + "down@acme.example", call + "bob@acme.example",
	}, g.asked)
	require.Len(t, s.sent, 2, "a row the gate refuses is never invited")
	assert.Equal(t, "acme", s.sent[0].TenantID)

	assert.Equal(t, "token-of-ann@acme.example", results[0].GetMade().GetRawToken())
	assert.Empty(t, results[0].GetCode())
	assert.Equal(t, "permission_denied", results[1].GetCode())
	assert.Equal(t, string(refusal.GrantAboveCaller), results[1].GetReason())
	assert.Equal(t, "role", results[1].GetField())
	assert.Equal(t, "not yours to give", results[1].GetMessage())
	assert.Nil(t, results[1].GetMade())
	assert.Equal(t, "role", results[2].GetField())
	assert.Equal(t, "unavailable", results[3].GetCode())
	assert.Empty(t, results[3].GetReason())
	assert.NotContains(t, results[3].GetMessage(), "store")
	assert.NotNil(t, results[4].GetMade())

	assert.Empty(t, rows[0].GetTenantId(), "the request is left as it came")
}

func TestCreateTenantInvitationsRefusesRowsThatCannotBeDone(t *testing.T) {
	elsewhere := manyRow("cy@acme.example", "2")
	elsewhere.TenantId = "another"
	named := manyRow("dee@acme.example", "3")
	named.TenantId = "acme"
	rows := []*identitypb.CreateTenantInvitationRequest{
		manyRow("ann@acme.example", "1"),
		elsewhere,
		named,
		manyRow("eve@acme.example", ""),
		manyRow("fay@acme.example", "1"),
		manyRow("Ann@ACME.example", "6"),
		{AccountUsername: "gil", AccountDomain: "acme.example", ClientRequestId: "7"},
		{AccountUsername: " gil ", AccountDomain: "acme.example", ClientRequestId: "8"},
		{ManagedChildUserId: "kid", ClientRequestId: "9"},
		{ManagedChildUserId: "kid", ClientRequestId: "10"},
	}
	s, g := &manyMembers{}, &manyRows{}
	results, err := manyInvite(t.Context(), manyCalls(s, g), rows...)
	require.NoError(t, err)

	type said struct{ code, reason, field string }
	got := make([]said, len(results))
	for i, r := range results {
		got[i] = said{r.GetCode(), r.GetReason(), r.GetField()}
	}
	invalid := func(field string) said {
		return said{"invalid_argument", string(refusal.TenantRequestInvalid), field}
	}
	assert.Equal(t, []said{
		{},
		invalid("tenant_id"),
		{},
		{"invalid_argument", string(refusal.RequestIDInvalid), "client_request_id"},
		{"already_exists", string(refusal.RequestIDReused), "client_request_id"},
		invalid("email"),
		{},
		invalid("account_username"),
		{},
		invalid("managed_child_user_id"),
	}, got)
	assert.Len(t, s.sent, 4)
	assert.Len(t, g.asked, 4, "a row that cannot be done is not asked about")
}

// A row that was not made leaves its person free for a later one.
func TestCreateTenantInvitationsLetsALaterRowDoWhatAnEarlierOneDidNot(t *testing.T) {
	g := &manyRows{refused: map[string]error{
		"Ann@acme.example": identity.Refuse(connect.CodePermissionDenied, refusal.GrantAboveCaller, "no"),
	}}
	results, err := manyInvite(t.Context(), manyCalls(&manyMembers{}, g),
		manyRow("Ann@acme.example", "1"), manyRow("ann@acme.example", "2"))
	require.NoError(t, err)
	assert.NotNil(t, results[1].GetMade())
}

func TestCreateTenantInvitationsBeginsNoRowLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &manyMembers{takes: 5 * time.Second}
		results, err := manyInvite(t.Context(), manyCalls(s, &manyRows{}), manyRowsOf(4)...)
		require.NoError(t, err)
		require.Len(t, results, 4)
		assert.NotNil(t, results[0].GetMade())
		assert.NotNil(t, results[1].GetMade(), "the second row began after 5 seconds")
		for _, late := range results[2:] {
			assert.Equal(t, "deadline_exceeded", late.GetCode())
			assert.Nil(t, late.GetMade())
		}
		assert.Len(t, s.sent, 2)
	})
}

func TestCreateTenantInvitationsStopsWhenNobodyWaits(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s := &manyMembers{}
	_, err := manyInvite(ctx, manyCalls(s, &manyRows{}), manyRowsOf(2)...)
	require.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, s.sent)
}

func TestWrongFieldOfARow(t *testing.T) {
	invited := manyRow("ann@acme.example", "1")
	account := &identitypb.CreateTenantInvitationRequest{
		AccountUsername: "ann", AccountDomain: "acme.example", DisplayName: "Ann",
	}
	child := &identitypb.CreateTenantInvitationRequest{ManagedChildUserId: "kid"}
	unverified := &identitypb.ManagedAccountRefusedDetails{
		Reason: identitypb.ManagedAccountRefusal_MANAGED_ACCOUNT_REFUSAL_DOMAIN_UNVERIFIED,
	}
	for name, tc := range map[string]struct {
		row    *identitypb.CreateTenantInvitationRequest
		reason refusal.Reason
		say    string
		detail proto.Message
		field  string
	}{
		"a role above the caller": {row: invited, reason: refusal.GrantAboveCaller, field: "role"},
		"a role there is not":     {row: invited, reason: refusal.InvitationRoleInvalid, field: "role"},
		"no guests":               {row: invited, reason: refusal.GuestsNotTaken, field: "role"},
		"a note":                  {row: invited, reason: refusal.InvitationNoteInvalid, field: "note"},
		"an end":                  {row: invited, reason: refusal.InvitationEndInvalid, field: "ends_at"},
		"an address":              {row: invited, reason: refusal.InvitationAddressInvalid, field: "email"},
		"too soon, by mail":       {row: invited, reason: refusal.InvitationTooSoon, field: "email"},
		"too soon, an account":    {row: account, reason: refusal.InvitationTooSoon, field: "account_username"},
		"an address kept, child":  {row: child, reason: refusal.AddressKept, field: "managed_child_user_id"},
		"no account to be made":   {row: account, reason: refusal.MadeAccountInvalid, field: "account_username"},
		"a domain not proved": {
			row: account, reason: refusal.MadeAccountRefused, detail: unverified, field: "account_domain",
		},
		"an account refused":      {row: account, reason: refusal.MadeAccountRefused, field: "account_username"},
		"an unknown child":        {row: child, reason: refusal.NamedChildUnknown, field: "managed_child_user_id"},
		"an invitation not found": {row: invited, reason: refusal.InvitationNotFound, field: ""},
		"a field named first":     {row: invited, say: "language: not one we write", field: "language"},
		"no field named":          {row: invited, say: "too many invitations today", field: ""},
	} {
		got := wrongField(tc.row, &identity.Refusal{Reason: tc.reason, Say: tc.say, Detail: tc.detail})
		assert.Equal(t, tc.field, got, name)
	}
}

func TestWrongNameFieldOfARow(t *testing.T) {
	whole := func(change func(*identitypb.CreateTenantInvitationRequest)) *identitypb.CreateTenantInvitationRequest {
		row := &identitypb.CreateTenantInvitationRequest{
			AccountUsername: "ann", AccountDomain: "acme.example", DisplayName: "Ann",
		}
		change(row)
		return row
	}
	for field, row := range map[string]*identitypb.CreateTenantInvitationRequest{
		"managed_child_user_id": whole(func(r *identitypb.CreateTenantInvitationRequest) { r.ManagedChildUserId = "kid" }),
		"account_username":      whole(func(r *identitypb.CreateTenantInvitationRequest) { r.AccountUsername = "" }),
		"display_name":          whole(func(r *identitypb.CreateTenantInvitationRequest) { r.DisplayName = "" }),
		"account_domain":        whole(func(r *identitypb.CreateTenantInvitationRequest) { r.AccountDomain = " " }),
	} {
		assert.Equal(t, field, wrongNameField(row), field)
	}
	assert.Equal(t, "account_username", wrongNameField(whole(func(*identitypb.CreateTenantInvitationRequest) {})))
}
