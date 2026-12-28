package member

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// phonesNumber is the number of Alice in these tests.
const phonesNumber = "+15550100"

// newPhonesBench is a bench where Alice is in a company and made her number findable, and a call of a service that
// reads the company's directory.
func newPhonesBench(t *testing.T) (b *madeBench, ctx context.Context, acme identity.Tenant, alice string) {
	t.Helper()
	b, ctx = newMadeBench(t)
	acme = b.company(ctx, t, "Acme", "acme.example")
	alice = b.phonesHuman(ctx, t, acme.ID, "Alice", phonesNumber)
	return b, phonesAs(ctx, "directory_server"), acme, alice
}

// phonesAs is ctx for a call that a credential makes.
func phonesAs(ctx context.Context, credential string) context.Context {
	return identity.WithCaller(ctx, identity.Caller{Credential: credential, ProjectID: identity.ProjectOf(ctx).ID})
}

// phonesHuman adds a member of a company with a number that colleagues may find them by.
func (b *madeBench) phonesHuman(ctx context.Context, t *testing.T, tenantID, name, number string) string {
	t.Helper()
	userID := b.person(ctx, t, name, strings.ToLower(name)+"@acme.example")
	b.gives(ctx, t, userID, identity.KindPhone, number, func(i *identity.Identifier) { i.Findable = true })
	b.joins(ctx, t, tenantID, userID, identity.RoleMember)
	return userID
}

// phonesDigests is what a service sends for some numbers.
func phonesDigests(numbers ...string) [][]byte {
	digests := make([][]byte, len(numbers))
	for i, number := range numbers {
		digest := sha256.Sum256([]byte(number))
		digests[i] = digest[:]
	}
	return digests
}

func TestMatchPhones(t *testing.T) {
	t.Parallel()

	t.Run("two of the three asked about", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, alice := newPhonesBench(t)
		bob := b.phonesHuman(ctx, t, acme.ID, "bob", "+15550101")

		got, err := b.s.MatchPhones(ctx, acme.ID, phonesDigests("+15550101", phonesNumber, "+15550199"))

		require.NoError(t, err)
		assert.ElementsMatch(t, []string{alice, bob}, got)
		lines := b.linesOf(phoneMatch)
		require.Len(t, lines, 1)
		assert.True(t, lines[0].Success)
		assert.Equal(t, acme.ID, lines[0].TenantID)
		assert.JSONEq(t, `{"requested":3,"matched":2}`, string(lines[0].Details))
		assert.NotContains(t, fmt.Sprintf("%+v %s", lines[0], lines[0].Details), "15550", "nobody reads there which numbers")
	})

	t.Run("the same number twice is asked about once", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, alice := newPhonesBench(t)

		got, err := b.s.MatchPhones(ctx, acme.ID, phonesDigests(phonesNumber, phonesNumber))

		require.NoError(t, err)
		assert.Equal(t, []string{alice}, got)
		assert.JSONEq(t, `{"requested":1,"matched":1}`, string(b.linesOf(phoneMatch)[0].Details))
	})

	for name, before := range map[string]func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, alice string){
		"their place is paused": func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, alice string) {
			t.Helper()
			b.joiningPaused(ctx, t, acme.ID, alice, pausedTakenBack)
		},
		"they are suspended there": func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, alice string) {
			t.Helper()
			b.placed(ctx, t, acme.ID, alice, identity.PlaceSuspended)
		},
		"their place reached its end": func(ctx context.Context, t *testing.T, b *madeBench, acme identity.Tenant, alice string) {
			t.Helper()
			b.write(ctx, t, `UPDATE tenant_memberships SET ends_at_ms = $2 WHERE project_id = $1 AND tenant_id = $3 AND user_id = $4`,
				madeNow, acme.ID, alice)
		},
		"their account is suspended": func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, alice string) {
			t.Helper()
			done, err := b.users.SetStatus(ctx, alice, identity.StatusActive, identity.StatusDeactivated, b.now())
			require.NoError(t, err)
			require.True(t, done)
		},
		"they did not make it findable": func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, alice string) {
			t.Helper()
			b.write(ctx, t, `UPDATE identifiers SET findable = false WHERE project_id = $1 AND user_id = $2 AND kind = 'phone'`, alice)
		},
		"they never proved it": func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, alice string) {
			t.Helper()
			b.write(ctx, t, `UPDATE identifiers SET proved_at_ms = 0 WHERE project_id = $1 AND user_id = $2 AND kind = 'phone'`, alice)
		},
		"it was taken back": func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, alice string) {
			t.Helper()
			b.write(ctx, t, `UPDATE identifiers SET state = 'taken_back' WHERE project_id = $1 AND user_id = $2 AND kind = 'phone'`, alice)
		},
		"they are in another company": func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, alice string) {
			t.Helper()
			beta := b.company(ctx, t, "Beta")
			b.write(ctx, t, `UPDATE tenant_memberships SET tenant_id = $2 WHERE project_id = $1 AND user_id = $3`, beta.ID, alice)
		},
		// A phone attached to an account by a code is no number the person gave, so it is no identifier of theirs.
		"nobody has it": func(ctx context.Context, t *testing.T, b *madeBench, _ identity.Tenant, alice string) {
			t.Helper()
			b.write(ctx, t, `DELETE FROM identifiers WHERE project_id = $1 AND user_id = $2 AND kind = 'phone'`, alice)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, acme, alice := newPhonesBench(t)
			before(ctx, t, b, acme, alice)

			got, err := b.s.MatchPhones(ctx, acme.ID, phonesDigests(phonesNumber))

			require.NoError(t, err)
			assert.Empty(t, got)
			assert.JSONEq(t, `{"requested":1,"matched":0}`, string(b.linesOf(phoneMatch)[0].Details))
		})
	}
}

func TestMatchPhonesIsRefused(t *testing.T) {
	t.Parallel()

	t.Run("a company of another project, and one that is none", func(t *testing.T) {
		t.Parallel()
		b, ctx, _, _ := newPhonesBench(t)
		elsewhere := storetest.Project(t, b.db)
		theirs := b.company(elsewhere, t, "Beta")
		b.phonesHuman(elsewhere, t, theirs.ID, "carol", phonesNumber)

		for _, tenantID := range []string{theirs.ID, "nobody"} {
			got, err := b.s.MatchPhones(ctx, tenantID, phonesDigests(phonesNumber))
			madeRefusedFor(t, err, connect.CodePermissionDenied, refusal.PhoneTenantUnread)
			assert.Empty(t, got)
		}

		lines := b.linesOf(phoneMatch)
		require.Len(t, lines, 2)
		assert.False(t, lines[0].Success)
		assert.Empty(t, lines[0].TenantID, "a company that is not there has no list")
		assert.Equal(t, theirs.ID, lines[0].Target)
		assert.JSONEq(t, `{"requested":1,"matched":0,"reason":"tenant"}`, string(lines[0].Details))
	})

	for name, tenantID := range map[string]string{
		"no id":             "",
		"an id with a line": "acme\nbeta",
		"an id too long":    strings.Repeat("a", 65),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx, _, _ := newPhonesBench(t)
			_, err := b.s.MatchPhones(ctx, tenantID, phonesDigests(phonesNumber))
			madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.PhoneDigestsInvalid)
			assert.Empty(t, b.linesOf(phoneMatch))
		})
	}

	t.Run("no numbers", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newPhonesBench(t)
		_, err := b.s.MatchPhones(ctx, acme.ID, nil)
		madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.PhoneDigestsInvalid)
	})

	t.Run("too often about one company", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, alice := newPhonesBench(t)
		beta := b.company(ctx, t, "Beta")
		b.namesMost = 2
		for range 2 {
			_, err := b.s.MatchPhones(ctx, acme.ID, phonesDigests(phonesNumber))
			require.NoError(t, err)
		}

		_, err := b.s.MatchPhones(ctx, acme.ID, phonesDigests(phonesNumber))

		madeRefusedFor(t, err, connect.CodeResourceExhausted, refusal.RateLimited)
		_, err = b.s.MatchPhones(ctx, beta.ID, phonesDigests(phonesNumber))
		require.NoError(t, err, "another company has its own budget")
		got, err := b.s.MatchPhones(phonesAs(ctx, "another_server"), acme.ID, phonesDigests(phonesNumber))
		require.NoError(t, err, "and so has another service")
		assert.Equal(t, []string{alice}, got)
	})

	t.Run("it cannot be written down", func(t *testing.T) {
		t.Parallel()
		b, ctx, acme, _ := newPhonesBench(t)
		away := errors.New("away")
		b.refuses["audit"] = away
		got, err := b.s.MatchPhones(ctx, acme.ID, phonesDigests(phonesNumber))
		require.ErrorIs(t, err, away)
		assert.Empty(t, got)
	})
}

func TestDigestsWanted(t *testing.T) {
	t.Parallel()
	numbers := make([]string, phonesAtOnce+1)
	for i := range numbers {
		numbers[i] = fmt.Sprintf("+1555%07d", i)
	}
	many := phonesDigests(numbers...)
	one, two := many[0], many[1]
	for name, tt := range map[string]struct {
		digests [][]byte
		want    [][]byte
	}{
		"one":                      {[][]byte{one}, [][]byte{one}},
		"doubles, the order stays": {[][]byte{two, one, two, one}, [][]byte{two, one}},
		"as many as may be":        {many[:phonesAtOnce], many[:phonesAtOnce]},
		"one too many":             {many, nil},
		"too many, but doubles":    {slices.Repeat([][]byte{one}, phonesAtOnce+1), nil},
		"none":                     {nil, nil},
		"too short":                {[][]byte{one, two[:31]}, nil},
		"too long":                 {[][]byte{append(bytes.Clone(one), 0)}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := digestsWanted(tt.digests)
			assert.Equal(t, tt.want, got)
			if tt.want == nil {
				madeRefusedFor(t, err, connect.CodeInvalidArgument, refusal.PhoneDigestsInvalid)
				return
			}
			require.NoError(t, err)
		})
	}
}
