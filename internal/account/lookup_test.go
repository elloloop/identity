package account

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// lookupAnswer is what a lookup says of one address, but for the name and the picture.
type lookupAnswer struct {
	userID, address string
	proved          bool
	asked           []string
}

func lookupAnswers(found []Found) []lookupAnswer {
	answers := make([]lookupAnswer, 0, len(found))
	for _, one := range found {
		answers = append(answers, lookupAnswer{one.User.ID, one.Address, one.Proved, one.Asked})
	}
	return answers
}

// lookupBy is a lookup by a service that shows its key.
func (w *profileWorld) lookupBy(ctx context.Context, t *testing.T, tenantID string, emails ...string) []lookupAnswer {
	t.Helper()
	found, err := w.s.LookupUsers(profileCredential(ctx, "a directory reader"), emails, tenantID)
	require.NoError(t, err)
	return lookupAnswers(found)
}

func TestLookupUsers(t *testing.T) {
	t.Parallel()

	t.Run("each address by itself, in the order asked", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice", AvatarURL: "https://example.com/alice.png"},
			profileEmail("alice@example.com"))
		w.gives(ctx, t, alice, profileEmail("alice@acme.example"))
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileEmail("bob@example.com"))

		found, err := w.s.LookupUsers(profileCredential(ctx, "a directory reader"),
			[]string{"bob@example.com", "alice@acme.example", "nobody@example.com", "alice@example.com"}, "")
		require.NoError(t, err)
		assert.Equal(t, []lookupAnswer{
			{bob, "bob@example.com", true, []string{"bob@example.com"}},
			{alice, "alice@acme.example", true, []string{"alice@acme.example"}},
			{alice, "alice@example.com", true, []string{"alice@example.com"}},
		}, lookupAnswers(found))
		assert.Equal(t, "Alice", found[1].User.Name)
		assert.Equal(t, "https://example.com/alice.png", found[1].User.AvatarURL)

		lines := w.lines(ctx, t, auditLookup)
		require.Len(t, lines, 1)
		assert.Equal(t, "credential:a directory reader", lines[0].Actor)
		assert.Empty(t, lines[0].Target)
		assert.JSONEq(t, `{"requested":4,"matched":3}`, string(lines[0].Details))
	})

	t.Run("two spellings of one address are one answer with both", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileEmail("bob@example.com"))
		assert.Equal(t, []lookupAnswer{
			{alice, "alice@example.com", true, []string{"Alice@example.com", "alice+news@example.com"}},
			{bob, "bob@example.com", true, []string{"bob@example.com"}},
		}, w.lookupBy(ctx, t, "", "Alice@example.com", "bob@example.com", " alice+news@example.com ", "Alice@example.com"))
		assert.JSONEq(t, `{"requested":2,"matched":2}`, string(w.lines(ctx, t, auditLookup)[0].Details))
	})

	t.Run("nobody", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		w.person(ctx, t, identity.User{Name: "Alice"}, profileUsername("alice"))
		assert.Empty(t, w.lookupBy(ctx, t, "", "alice@example.com"))
		assert.Empty(t, w.lookupBy(ctx, t, "", "alice"), "a username is no address")
	})

	for _, tc := range []struct {
		name string
		u    identity.User
	}{
		{"is out of use", identity.User{Status: identity.StatusDeactivated}},
		{"waits to be set up", identity.User{Status: identity.StatusInvited}},
		{"waits for a parent", identity.User{Status: identity.StatusPendingParentalConsent}},
		{"waits for its deletion", profileWaiting(profileStart + profileDay)},
		{"is a non-human identity", identity.User{Kind: identity.UserKindNonHuman, OwnerUserID: "its owner"}},
	} {
		t.Run("an account that "+tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			w.person(ctx, t, tc.u, profileEmail("alice@example.com"))
			assert.Empty(t, w.lookupBy(ctx, t, "", "alice@example.com"))
			assert.JSONEq(t, `{"requested":1,"matched":0}`, string(w.lines(ctx, t, auditLookup)[0].Details))
		})
	}

	for _, tc := range []struct {
		name        string
		change      func(*identity.Identifier)
		provedFirst bool
		found       bool
	}{
		{"an address nobody proved, where nobody signs in before that", profileUnproved, true, false},
		{"an address nobody proved, where that does not matter", profileUnproved, false, true},
		{"an address that is switched off", profileState(identity.IdentifierSuspended), false, false},
		{"an address that is only offered", profileState(identity.IdentifierOffered), false, false},
		{"an address that only gets the account back", profileRecovery, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newProfileWorld(t)
			w.access.provedFirst = tc.provedFirst
			alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileUsername("alice"))
			w.gives(ctx, t, alice, profileEmail("alice@example.com", tc.change))
			answers := w.lookupBy(ctx, t, "", "alice@example.com")
			if !tc.found {
				assert.Empty(t, answers)
				return
			}
			assert.Equal(t, []lookupAnswer{{alice, "alice@example.com", false, []string{"alice@example.com"}}}, answers)
		})
	}

	t.Run("addresses a company gave count while it has their domain", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		acme := w.company(ctx, t, "Acme", "acme.example")
		beta := w.company(ctx, t, "Beta", "beta.example")
		given := func(by string) func(*identity.Identifier) {
			return func(row *identity.Identifier) { row.ProvedAtMs, row.OfferedByTenantID = 0, by }
		}
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example", given(acme)))
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileEmail("bob@acme.example", given(acme)))
		eve := w.person(ctx, t, identity.User{Name: "Eve"}, profileEmail("eve@beta.example", given(acme)))
		look := func(stands bool) {
			t.Helper()
			assert.Equal(t, []lookupAnswer{
				{alice, "alice@acme.example", stands, []string{"alice@acme.example"}},
				{bob, "bob@acme.example", stands, []string{"bob@acme.example"}},
				{eve, "eve@beta.example", false, []string{"eve@beta.example"}},
			}, w.lookupBy(ctx, t, "", "alice@acme.example", "bob@acme.example", "eve@beta.example"))
		}
		look(true)
		w.rules.set("acme.example", nil)
		look(false)
		w.rules.set("acme.example", &identity.Controller{TenantID: beta, Domain: "acme.example"})
		look(false)
	})

	t.Run("an address kept as a digest, under either key", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		project := profileProject(ctx)
		project.Ways.AddressesKept = keptDigestOfWork
		ctx = identity.WithProject(ctx, project)
		w.digests.keys, w.digests.newest = []string{"second-key", "first-key"}, 2
		kept := func(key string, version int32) func(*identity.Identifier) {
			return func(name *identity.Identifier) {
				name.Value, name.Address, name.ValueKeyVersion = key+":"+name.Address, "", version
			}
		}
		alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@acme.example", kept("first-key", 1)))
		bob := w.person(ctx, t, identity.User{Name: "Bob"}, profileEmail("bob@acme.example", kept("second-key", 2)))
		assert.Equal(t, []lookupAnswer{
			{alice, "alice@acme.example", true, []string{"alice@acme.example"}},
			{bob, "bob@acme.example", true, []string{"bob@acme.example"}},
		}, w.lookupBy(ctx, t, "", "alice@acme.example", "bob@acme.example"))
	})

	t.Run("a request that asks for too much is refused, and no line is written", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		_, err := w.s.LookupUsers(ctx, nil, "")
		requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.AccountLookupInvalid)
		assert.Empty(t, w.lines(ctx, t, auditLookup))
	})
}

func TestLookupUsersOfCompany(t *testing.T) {
	t.Parallel()
	w, ctx := newProfileWorld(t)
	acme, beta := w.company(ctx, t, "Acme", "acme.example"), w.company(ctx, t, "Beta", "beta.example")
	alice := w.person(ctx, t, identity.User{Name: "Alice"}, profileEmail("alice@example.com"))
	w.place(ctx, t, acme, alice, w.gives(ctx, t, alice, profileEmail("alice@acme.example")), roleMember)
	bob := w.person(ctx, t, identity.User{Name: "Bob"})
	w.place(ctx, t, beta, bob, w.gives(ctx, t, bob, profileEmail("bob@beta.example")), roleMember)
	left := w.person(ctx, t, identity.User{Name: "Eve"})
	w.place(ctx, t, acme, left, w.gives(ctx, t, left, profileEmail("eve@acme.example")), roleMember)
	require.NoError(t, w.s.d.Members.End(ctx, acme, left))

	assert.Equal(t, []lookupAnswer{{alice, "alice@acme.example", true, []string{"alice@acme.example"}}},
		w.lookupBy(ctx, t, acme, "alice@acme.example"))
	for name, address := range map[string]string{
		"by an own address of somebody of the company": "alice@example.com",
		"somebody who left":                            "eve@acme.example",
		"somebody of another company":                  "bob@beta.example",
	} {
		assert.Empty(t, w.lookupBy(ctx, t, acme, address), name)
	}
	assert.Empty(t, w.lookupBy(ctx, t, "no company", "alice@acme.example"))
}

func TestLookedFor(t *testing.T) {
	t.Parallel()
	w, ctx := newProfileWorld(t)
	w.company(ctx, t, "Acme", "acme.example", "acme-mail.example")

	type looked struct {
		value string
		typed []string
	}
	for _, tc := range []struct {
		name   string
		emails []string
		want   []looked
	}{
		{"one", []string{"alice@example.com"}, []looked{{"alice@example.com", []string{"alice@example.com"}}}},
		{
			"the same in capitals, with a tag and with spaces around it",
			[]string{"ALICE@example.com", "alice+news@example.com", "  alice@example.com", "alice@example.com"},
			[]looked{{"alice@example.com", []string{"ALICE@example.com", "alice+news@example.com", "alice@example.com"}}},
		},
		{
			"an alias of a company's domain",
			[]string{"bob@example.com", "alice@acme-mail.example", "alice@acme.example"},
			[]looked{
				{"bob@example.com", []string{"bob@example.com"}},
				{"alice@acme.example", []string{"alice@acme-mail.example", "alice@acme.example"}},
			},
		},
		{
			"what is no address names nobody",
			[]string{"alice", "@example.com", "bob@example.com", "alice@"},
			[]looked{{"bob@example.com", []string{"bob@example.com"}}},
		},
		{"320 bytes", []string{lookupLong(320)}, []looked{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			names, err := w.s.lookedFor(ctx, tc.emails)
			require.NoError(t, err)
			got := make([]looked, 0, len(names))
			for _, name := range names {
				got = append(got, looked{name.name.Value, name.typed})
			}
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("a hundred", func(t *testing.T) {
		t.Parallel()
		names, err := w.s.lookedFor(ctx, lookupMany(100))
		require.NoError(t, err)
		assert.Len(t, names, 100)
	})

	for name, emails := range map[string][]string{
		"none":                  nil,
		"101":                   lookupMany(101),
		"321 bytes":             {lookupLong(321)},
		"an empty one":          {"alice@example.com", ""},
		"one of spaces only":    {"alice@example.com", "  "},
		"101 of one and same":   strings.Split(strings.Repeat("alice@example.com ", 100)+"alice@example.com", " "),
		"a long one at the end": {"alice@example.com", lookupLong(321)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := w.s.lookedFor(ctx, emails)
			requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.AccountLookupInvalid)
			assert.NotContains(t, err.Error(), "alice")
		})
	}
}

// lookupMany makes n addresses, no two the same.
func lookupMany(n int) []string {
	emails := make([]string, n)
	for i := range emails {
		emails[i] = fmt.Sprintf("person-%d@example.com", i)
	}
	return emails
}

// lookupLong makes a text of n bytes that looks like an address.
func lookupLong(n int) string {
	const domain = "@example.com"
	return strings.Repeat("a", n-len(domain)) + domain
}

func TestClassifyAccounts(t *testing.T) {
	t.Parallel()
	classify := func(ctx context.Context, t *testing.T, w *profileWorld, ids ...string) []Classified {
		t.Helper()
		classified, err := w.s.ClassifyAccounts(profileCredential(ctx, "a product"), ids)
		require.NoError(t, err)
		return classified
	}

	t.Run("an adult and a child, in the order asked", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		adult := w.person(ctx, t, identity.User{Name: "Alice", DateOfBirthMs: profileBorn(30)})
		child := w.person(ctx, t, identity.User{Name: "Eve", DateOfBirthMs: profileBorn(9)})
		assert.Equal(t, []Classified{{adult, ClassActiveKnownAdult}, {child, ClassActiveKnownMinor}}, classify(ctx, t, w, adult, child))
		assert.Equal(t, []Classified{{child, ClassActiveKnownMinor}, {adult, ClassActiveKnownAdult}}, classify(ctx, t, w, child, adult))

		lines := w.lines(ctx, t, auditClassified)
		require.Len(t, lines, 2)
		assert.Equal(t, "credential:a product", lines[0].Actor)
		assert.Empty(t, lines[0].Target, "the line names no account")
		assert.JSONEq(t, `{"requested":2}`, string(lines[0].Details))
	})

	t.Run("one that is not there is denied like one that is out of use", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		off := w.person(ctx, t, identity.User{Name: "Bob", Status: identity.StatusDeactivated, DateOfBirthMs: profileBorn(30)})
		assert.Equal(t, []Classified{{"nobody", ClassDenied}, {off, ClassDenied}}, classify(ctx, t, w, "nobody", off))
	})

	t.Run("a birthday since the last call", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		bob := w.person(ctx, t, identity.User{Name: "Bob", DateOfBirthMs: profileBorn(17)})
		assert.Equal(t, []Classified{{bob, ClassActiveKnownMinor}}, classify(ctx, t, w, bob))
		w.passes(profileYear)
		assert.Equal(t, []Classified{{bob, ClassActiveKnownAdult}}, classify(ctx, t, w, bob))
		_, err := w.db.Exec(ctx, `UPDATE users SET date_of_birth_ms = $3 WHERE project_id = $1 AND id = $2`,
			identity.ProjectOf(ctx).ID, bob, *profileBorn(9))
		require.NoError(t, err)
		assert.Equal(t, []Classified{{bob, ClassActiveKnownMinor}}, classify(ctx, t, w, bob), "a date that was put right counts at once")
	})

	t.Run("three are refused, and no line is written", func(t *testing.T) {
		t.Parallel()
		w, ctx := newProfileWorld(t)
		_, err := w.s.ClassifyAccounts(ctx, []string{"1", "2", "3"})
		requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.AccountClassificationInvalid)
		assert.Empty(t, w.lines(ctx, t, auditClassified))
	})
}

func TestClassifiable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		ids  []string
		ok   bool
	}{
		{"one", []string{"a"}, true},
		{"two", []string{"a", "b"}, true},
		{"128 bytes", []string{strings.Repeat("a", 128)}, true},
		{"none", nil, false},
		{"three", []string{"a", "b", "c"}, false},
		{"the same twice", []string{"a", "a"}, false},
		{"an empty one", []string{"a", ""}, false},
		{"129 bytes", []string{strings.Repeat("a", 129)}, false},
		{"an address", []string{"alice@example.com"}, false},
		{"a line break inside", []string{"a\nb"}, false},
		{"a line break at the end", []string{"a\n"}, false},
		{"a space at the end", []string{"a "}, false},
		{"a space before it", []string{" a"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := classifiable(tc.ids)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			requireProfileRefusal(t, err, connect.CodeInvalidArgument, refusal.AccountClassificationInvalid)
			assert.NotContains(t, err.Error(), "alice")
		})
	}
}

func TestClassOf(t *testing.T) {
	t.Parallel()
	person := func(band string, change ...func(*identity.User)) *identity.User {
		u := &identity.User{ID: "a", Kind: identity.UserKindHuman, Status: identity.StatusActive, AgeBand: band}
		for _, c := range change {
			c(u)
		}
		return u
	}
	status := func(status string) func(*identity.User) { return func(u *identity.User) { u.Status = status } }
	for _, tc := range []struct {
		name string
		u    *identity.User
		want string
	}{
		{"an adult", person("ADULT"), ClassActiveKnownAdult},
		{"a teenager", person("TEEN"), ClassActiveKnownMinor},
		{"a child", person("CHILD"), ClassActiveKnownMinor},
		{"no birthday, or a project that draws no lines", person(""), ClassDenied},
		{"a band nobody knows", person("ELDER"), ClassDenied},
		{"out of use", person("ADULT", status(identity.StatusDeactivated)), ClassDenied},
		{"waits for a parent", person("CHILD", status(identity.StatusPendingParentalConsent)), ClassDenied},
		{"waits for its deletion", person("ADULT", status(identity.StatusPendingDeletion)), ClassDenied},
		{"waits to be set up", person("ADULT", status(identity.StatusInvited)), ClassDenied},
		{"a status nobody knows", person("ADULT", status("")), ClassDenied},
		{"a non-human identity", person("ADULT", func(u *identity.User) { u.Kind = identity.UserKindNonHuman }), ClassDenied},
		{"a guest without a name", person("ADULT", func(u *identity.User) { u.IsAnonymous = true }), ClassDenied},
		{"nobody", nil, ClassDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, classOf(tc.u))
		})
	}
}
