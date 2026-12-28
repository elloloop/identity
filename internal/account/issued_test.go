package account

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// issuedDomain is the domain the projects of the tests issue addresses on.
const issuedDomain = "id.example.com"

// issueTo issues an account its address in a transaction of its own, as whoever changes a name of it does.
func (w *usersWorld) issueTo(ctx context.Context, userID, domain string, again bool) error {
	return w.db.InTx(ctx, func(ctx context.Context) error {
		locked, err := w.Lock(ctx, userID)
		if err != nil {
			return err
		}
		if len(locked) == 0 {
			return errors.New("the account is gone")
		}
		return w.issue(ctx, &locked[0], domain, again)
	})
}

// issued is issueTo, and returns the address the account has then.
func (w *usersWorld) issued(ctx context.Context, t *testing.T, userID, domain string, again bool) string {
	t.Helper()
	require.NoError(t, w.issueTo(ctx, userID, domain, again))
	return w.account(ctx, t, userID).AccountAddress
}

func TestIssue(t *testing.T) {
	t.Parallel()

	unproved := usersEmail("carol@mail.example")
	unproved.State, unproved.ProvedAtMs = identity.IdentifierUnproved, 0
	for name, test := range map[string]struct {
		user   identity.User
		names  []identity.Identifier
		domain string
		want   string // ID stands for the account's own id
	}{
		"a username": {names: []identity.Identifier{usersUsername("alice")}, domain: issuedDomain, want: "alice@id.example.com"},
		"an address": {
			names: []identity.Identifier{usersEmail("bob@mail.example")}, domain: issuedDomain,
			want: "bob-at-mail.example@id.example.com",
		},
		"an address nobody proved":     {names: []identity.Identifier{unproved}, domain: issuedDomain},
		"a phone alone":                {names: []identity.Identifier{usersPhone("+15550101")}, domain: issuedDomain, want: "user-ID@id.example.com"},
		"without a name":               {user: identity.User{IsAnonymous: true}, domain: issuedDomain},
		"a project that issues none":   {names: []identity.Identifier{usersUsername("alice")}},
		"one it has already stays":     {user: identity.User{AccountAddress: "ada@id.example.com"}, names: []identity.Identifier{usersUsername("alice")}, domain: issuedDomain, want: "ada@id.example.com"},
		"the project's domain changed": {user: identity.User{AccountAddress: "alice@old.example.com"}, names: []identity.Identifier{usersUsername("alice")}, domain: issuedDomain, want: "alice@id.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newUsersWorld(t)
			id := w.add(ctx, t, test.user, test.names...)
			assert.Equal(t, strings.ReplaceAll(test.want, "ID", id), w.issued(ctx, t, id, test.domain, false))
		})
	}

	t.Run("a second account of the same form gets the next number", func(t *testing.T) {
		t.Parallel()
		w, ctx := newUsersWorld(t)
		first := w.add(ctx, t, identity.User{}, usersUsername("alice@acme.example"))
		second := w.add(ctx, t, identity.User{}, usersUsername("alice@beta.example"))
		assert.Equal(t, "alice@id.example.com", w.issued(ctx, t, first, issuedDomain, false))
		assert.Equal(t, "alice-2@id.example.com", w.issued(ctx, t, second, issuedDomain, false))
	})

	t.Run("where every number is taken it is made of the id", func(t *testing.T) {
		t.Parallel()
		w, ctx := newUsersWorld(t)
		for n := 1; n <= issuedMost; n++ {
			address := "alice@id.example.com"
			if n > 1 {
				address = "alice-" + strconv.Itoa(n) + "@id.example.com"
			}
			w.add(ctx, t, identity.User{AccountAddress: address})
		}
		id := w.add(ctx, t, identity.User{}, usersUsername("alice"))
		assert.Equal(t, "user-"+id+"@id.example.com", w.issued(ctx, t, id, issuedDomain, false))
	})

	t.Run("where that one is taken too it is a fault", func(t *testing.T) {
		t.Parallel()
		w, ctx := newUsersWorld(t)
		id := w.add(ctx, t, identity.User{}, usersPhone("+15550101"))
		w.add(ctx, t, identity.User{AccountAddress: "user-" + id + "@id.example.com"})
		err := w.issueTo(ctx, id, issuedDomain, false)
		require.Error(t, err)
		var refused *identity.Refusal
		require.NotErrorAs(t, err, &refused)
	})

	t.Run("two at once get two addresses", func(t *testing.T) {
		t.Parallel()
		w, ctx := newUsersWorld(t)
		for n := range 10 {
			name := "alice" + strconv.Itoa(n)
			first := w.add(ctx, t, identity.User{}, usersUsername(name+"@acme.example"))
			second := w.add(ctx, t, identity.User{}, usersUsername(name+"@beta.example"))
			for _, err := range usersAtOnce(
				func() error { return w.issueTo(ctx, first, issuedDomain, false) },
				func() error { return w.issueTo(ctx, second, issuedDomain, false) },
			) {
				require.NoError(t, err)
			}
			assert.ElementsMatch(t, []string{name + "@id.example.com", name + "-2@id.example.com"},
				[]string{w.account(ctx, t, first).AccountAddress, w.account(ctx, t, second).AccountAddress})
		}
	})

	t.Run("a rename makes a new one, and an equal one is kept", func(t *testing.T) {
		t.Parallel()
		w, ctx := newUsersWorld(t)
		id := w.add(ctx, t, identity.User{}, usersUsername("alice"))
		require.Equal(t, "alice@id.example.com", w.issued(ctx, t, id, issuedDomain, false))
		before := w.account(ctx, t, id)
		assert.Equal(t, "alice@id.example.com", w.issued(ctx, t, id, issuedDomain, true), "nothing it is made of changed")
		assert.Equal(t, before, w.account(ctx, t, id))

		renamed, err := w.d.Identifiers.Rename(ctx, w.names(ctx, t, id)[0].ID, identity.Name{Kind: identity.KindUsername, Value: "alicia"})
		require.NoError(t, err)
		require.True(t, renamed)
		assert.Equal(t, "alice@id.example.com", w.issued(ctx, t, id, issuedDomain, false), "nobody said that a name changed")
		assert.Equal(t, "alicia@id.example.com", w.issued(ctx, t, id, issuedDomain, true))
	})

	t.Run("the account in hand has it too", func(t *testing.T) {
		t.Parallel()
		w, ctx := newUsersWorld(t)
		u := w.account(ctx, t, w.add(ctx, t, identity.User{}, usersUsername("alice")))
		require.NoError(t, w.db.InTx(ctx, func(ctx context.Context) error { return w.issue(ctx, &u, issuedDomain, false) }))
		assert.Equal(t, "alice@id.example.com", u.AccountAddress)
	})
}

func TestIssuedForms(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", issuedLongest)
	for name, test := range map[string]struct {
		user identity.User
		want []string // those before the one made of the id
	}{
		"a username":            {identity.User{Username: "alice"}, []string{"alice", "alice-2", "alice-3"}},
		"a company's username":  {identity.User{Username: "alice@acme.example"}, []string{"alice", "alice-2", "alice-3"}},
		"an address":            {identity.User{Email: "bob@mail.example", EmailVerified: true}, []string{"bob-at-mail.example", "bob-at-mail.example-2", "bob-at-mail.example-3"}},
		"at 64 bytes":           {identity.User{Username: long}, []string{long, long[:62] + "-2", long[:62] + "-3"}},
		"a role":                {identity.User{Username: "postmaster"}, nil},
		"a role at a company":   {identity.User{Username: "postmaster@acme.example"}, nil},
		"a username with -at-":  {identity.User{Username: "bob-at-mail.example"}, nil},
		"one that ends in dash": {identity.User{Username: "alice-"}, nil},
		"a phone alone":         {identity.User{PhoneNumber: "+15550101"}, nil},
		"no name at all":        {identity.User{}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test.user.ID = "7f"
			var want []string
			for _, local := range append(test.want, "user-7f") {
				want = append(want, local+"@"+issuedDomain)
			}
			forms := issuedForms(test.user, issuedDomain, 3)
			assert.Equal(t, want, forms)
			for _, form := range forms {
				local, _, _ := strings.Cut(form, "@")
				assert.LessOrEqual(t, len(local), issuedLongest)
				assert.Equal(t, 1, strings.Count(form, "@"))
			}
		})
	}

	forms := issuedForms(identity.User{ID: "7f", Username: long}, issuedDomain, issuedMost)
	assert.Len(t, forms, issuedMost+1)
	assert.Equal(t, long[:61]+"-20@"+issuedDomain, forms[issuedMost-1], "a longer number takes more of the name")
}

func TestIssuedLocal(t *testing.T) {
	t.Parallel()
	username := func(name string) identity.User { return identity.User{Username: name} }
	address := func(address string) identity.User { return identity.User{Email: address, EmailVerified: true} }
	a := func(n int) string { return strings.Repeat("a", n) }

	for name, test := range map[string]struct {
		user identity.User
		want string
	}{
		"a plain username":           {username("alice_b-1"), "alice_b-1"},
		"a company's username":       {username("alice@acme.example"), "alice"},
		"an address":                 {address("bob@mail.example"), "bob-at-mail.example"},
		"an address with a plus":     {address("bob+news@mail.example"), "bob-news-at-mail.example"},
		"a username before the rest": {identity.User{Username: "alice", Email: "bob@mail.example", EmailVerified: true}, "alice"},
		"great letters":              {username("Alice"), "alice"},
		"letters outside ASCII":      {address("jürgen@mail.example"), "j--rgen-at-mail.example"},
		"dots at the ends":           {username("..alice.."), "alice"},
		"dots in a row":              {username("alice...b"), "alice.b"},
		"dashes at the ends":         {username("--alice--"), "alice"},
		"nothing but dots":           {username("..."), ""},
		"64 bytes":                   {username(a(64)), a(64)},
		"64 bytes between dashes":    {username("-" + a(64) + "-"), a(64)},
		"an address nobody proved":   {identity.User{Email: "bob@mail.example"}, ""},
		"only a phone":               {identity.User{PhoneNumber: "+15550101", PhoneVerified: true}, ""},
		"nothing":                    {identity.User{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, issuedLocal(test.user))
		})
	}

	for _, n := range []int{65, 300} {
		assert.Regexp(t, `^a{55}-[0-9a-f]{8}$`, issuedLocal(username(a(n))), "%d bytes", n)
	}
	assert.NotEqual(t, issuedLocal(username(a(65))), issuedLocal(username(a(300))), "alike in what is kept of them")
}

func FuzzIssuedLocal(f *testing.F) {
	for _, name := range []string{"", "alice", "alice@acme.example", "Bob+news@mail.example", "..a..", "jürgen", strings.Repeat("a.", 200)} {
		f.Add(name, true)
		f.Add(name, false)
	}
	allowed := regexp.MustCompile(`^[a-z0-9._-]*$`)
	f.Fuzz(func(t *testing.T, name string, isUsername bool) {
		u := identity.User{Email: name, EmailVerified: true}
		if isUsername {
			u = identity.User{Username: name}
		}
		local := issuedLocal(u)
		assert.LessOrEqual(t, len(local), issuedLongest)
		assert.Regexp(t, allowed, local)
		assert.NotContains(t, local, "..")
		assert.Equal(t, strings.Trim(local, ".-"), local)
		assert.Equal(t, local, issuedLocal(u))
	})
}
