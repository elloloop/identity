package connect

import (
	"context"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// lookupCallsService returns the context of a call that comes with a machine's credential.
func lookupCallsService(ctx context.Context) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Credential: "billing", ProjectID: identity.ProjectOf(ctx).ID})
}

func TestLookupUsersCall(t *testing.T) {
	t.Parallel()
	c, ctx := newProfileCalls(t)
	acme := c.acme(ctx, t)
	work := profileCallsEmail("alice@acme.example")
	alice := c.person(ctx, t, identity.User{
		Name: "Alice Smith", AvatarURL: "https://example.com/alice.png", Market: "US",
	}, profileCallsEmail("alice@example.com"), work)
	c.place(ctx, t, acme, alice, work.ID, "member")
	bob := c.person(ctx, t, identity.User{Name: "Bob"}, profileCallsEmail("bob@example.com"))

	service := lookupCallsService(ctx)
	lookup := func(tenantID string, emails ...string) (*connect.Response[identitypb.LookupUsersResponse], error) {
		return c.LookupUsers(service, connect.NewRequest(&identitypb.LookupUsersRequest{Emails: emails, TenantId: tenantID}))
	}
	// aliceAt is all that is said of Alice where she was asked for by one of her addresses.
	aliceAt := func(address string, asked ...string) *identitypb.DirectoryUser {
		return &identitypb.DirectoryUser{
			Id: alice, Email: address, Name: "Alice Smith", AvatarUrl: "https://example.com/alice.png", EmailVerified: true,
			RequestedEmails: asked,
		}
	}
	bobAt := &identitypb.DirectoryUser{
		Id: bob, Email: "bob@example.com", Name: "Bob", EmailVerified: true, RequestedEmails: []string{"bob@example.com"},
	}

	for _, test := range []struct {
		name     string
		tenantID string
		emails   []string
		want     []*identitypb.DirectoryUser
	}{
		{
			"in a company, by the address she belongs to it by", acme,
			[]string{"Alice@Acme.example", " alice@acme.example "},
			[]*identitypb.DirectoryUser{aliceAt("alice@acme.example", "Alice@Acme.example", "alice@acme.example")},
		},
		{"in a company, by her own address", acme, []string{"alice@example.com"}, nil},
		{"in a company, by the address of somebody else", acme, []string{"bob@example.com"}, nil},
		{
			"in none, by an address that is not the main one", "",
			[]string{"alice@acme.example"},
			[]*identitypb.DirectoryUser{aliceAt("alice@acme.example", "alice@acme.example")},
		},
		{
			"in none, two people in the order asked", "",
			[]string{"bob@example.com", "alice@example.com"},
			[]*identitypb.DirectoryUser{bobAt, aliceAt("alice@example.com", "alice@example.com")},
		},
		{"an address nobody has", "", []string{"carol@example.com"}, nil},
	} {
		answer, err := lookup(test.tenantID, test.emails...)
		require.NoError(t, err, test.name)
		want := &identitypb.LookupUsersResponse{Users: test.want}
		assert.True(t, proto.Equal(want, answer.Msg), "%s: %v", test.name, answer.Msg)
	}

	many := make([]string, 101)
	for n := range many {
		many[n] = "person" + strconv.Itoa(n) + "@example.com"
	}
	answer, err := lookup("", many...)
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AccountLookupInvalid)
	assert.Nil(t, answer)
}

func TestClassifyAccountsCall(t *testing.T) {
	t.Parallel()
	c, ctx := newProfileCalls(t)
	now := identity.NowMs()
	adult := c.person(ctx, t, identity.User{DateOfBirthMs: new(now - 40*profileCallsYear)})
	teen := c.person(ctx, t, identity.User{DateOfBirthMs: new(now - 15*profileCallsYear)})
	unknown := c.person(ctx, t, identity.User{})

	service := lookupCallsService(ctx)
	classify := func(ids ...string) (*connect.Response[identitypb.ClassifyAccountsResponse], error) {
		return c.ClassifyAccounts(service, connect.NewRequest(&identitypb.ClassifyAccountsRequest{UserIds: ids}))
	}
	is := map[string]identitypb.AccountClassification{
		adult:   identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_ACTIVE_KNOWN_ADULT,
		teen:    identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_ACTIVE_KNOWN_MINOR,
		unknown: identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_DENIED,
		"gone":  identitypb.AccountClassification_ACCOUNT_CLASSIFICATION_DENIED,
	}

	for _, ids := range [][]string{{adult}, {adult, teen}, {teen, adult}, {unknown, "gone"}} {
		answer, err := classify(ids...)
		require.NoError(t, err)
		want := &identitypb.ClassifyAccountsResponse{}
		for _, id := range ids {
			want.Accounts = append(want.Accounts, &identitypb.ClassifiedAccount{UserId: id, Classification: is[id]})
		}
		assert.True(t, proto.Equal(want, answer.Msg), "%v", answer.Msg)
	}

	answer, err := classify(adult, teen, unknown)
	authenticatorCallsRefused(t, err, connect.CodeInvalidArgument, refusal.AccountClassificationInvalid)
	assert.Nil(t, answer)
}
