package directory

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/scim"
)

// saidRefused asserts that err is a refusal with a code and a reason, and returns its sentence.
func saidRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) string {
	t.Helper()
	var r *identity.Refusal
	require.ErrorAs(t, err, &r)
	assert.Equal(t, code, r.Code)
	assert.Equal(t, reason, r.Reason)
	return r.Say
}

func TestSaidWhole(t *testing.T) {
	t.Parallel()
	whole := scim.User{
		ExternalID: "0001", UserName: "alice", Email: "alice@acme.example", EmailSaid: true,
		GivenName: "Alice", FamilyName: "Adams", Active: true, ActiveSaid: true,
	}
	every := said{
		externalID: new("0001"), userName: new("alice"), email: new("alice@acme.example"),
		given: new("Alice"), family: new("Adams"), active: new(true),
	}
	for _, c := range []struct {
		name   string
		change func(u *scim.User)
		want   func(m *said)
	}{
		{"everything", func(*scim.User) {}, func(*said) {}},
		{"no external id", func(u *scim.User) { u.ExternalID = "" }, func(m *said) { m.externalID = nil }},
		{"no name", func(u *scim.User) { u.GivenName, u.FamilyName = "", " " }, func(m *said) { m.given, m.family = nil, nil }},
		{"no active", func(u *scim.User) { u.Active, u.ActiveSaid = false, false }, func(m *said) { m.active = nil }},
		{"active false", func(u *scim.User) { u.Active = false }, func(m *said) { m.active = new(false) }},
		{
			"an email that is also the user name", func(u *scim.User) { u.UserName = "alice@acme.example" },
			func(m *said) { m.userName = new("alice@acme.example") },
		},
		{
			"no email, which the provider filled in from the user name",
			func(u *scim.User) { u.UserName, u.EmailSaid = "alice@acme.example", false },
			func(m *said) { m.userName, m.email = new("alice@acme.example"), nil },
		},
		{"spaces around", func(u *scim.User) {
			u.ExternalID, u.UserName, u.Email = " 0001", "alice ", "\talice@acme.example\n"
			u.GivenName, u.FamilyName = " Alice ", " Adams "
		}, func(*said) {}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			u, want := whole, every
			c.change(&u)
			c.want(&want)
			assert.Equal(t, want, saidWhole(u))
		})
	}
}

func TestSaidPatch(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		patch scim.UserPatch
		want  said
	}{
		{"nothing at all", scim.UserPatch{}, said{}},
		{"only active", scim.UserPatch{Active: new(false)}, said{active: new(false)}},
		{"only an external id", scim.UserPatch{ExternalID: new(" 0001 ")}, said{externalID: new("0001")}},
		{"only a user name", scim.UserPatch{UserName: new(" alice ")}, said{userName: new("alice")}},
		{"only an address", scim.UserPatch{Email: new(" alice@acme.example ")}, said{email: new("alice@acme.example")}},
		{"only a given name", scim.UserPatch{GivenName: new(" Alice ")}, said{given: new("Alice")}},
		{"only a family name", scim.UserPatch{FamilyName: new(" Adams ")}, said{family: new("Adams")}},
		{"an external id taken off", scim.UserPatch{ExternalID: new("")}, said{externalID: new("")}},
		{"a name taken off", scim.UserPatch{GivenName: new(""), FamilyName: new(" ")}, said{given: new(""), family: new("")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, saidPatch(c.patch))
		})
	}
}

func TestWordNow(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "before", wordNow(nil, "before"), "what was not said stays")
	assert.Equal(t, "said", wordNow(new("said"), "before"))
	assert.Empty(t, wordNow(new(""), "before"), "what was said to be nothing is nothing")
}

func TestAddressSaid(t *testing.T) {
	t.Parallel()
	named := identity.DirectoryHuman{ID: "1", UserName: "Alice@acme.example", Address: "alice@acme.example"}
	numbered := identity.DirectoryHuman{ID: "1", UserName: "0001", Address: "alice@acme.example"}
	moving := identity.DirectoryHuman{
		ID: "1", UserName: "alicia@acme.example", Address: "alice@acme.example",
		AskedAddress: "alicia@acme.example", Waiting: waitsForAddress,
	}
	digests := identity.DirectoryHuman{ID: "1", UserName: "1:alice", Address: "1:alice"}
	for _, c := range []struct {
		name string
		row  identity.DirectoryHuman
		m    said
		want string
	}{
		{
			"both",
			identity.DirectoryHuman{},
			said{userName: new("0001"), email: new("alice@acme.example")},
			"alice@acme.example",
		},
		{"both, of somebody known", named, said{userName: new("0001"), email: new("alicia@acme.example")}, "alicia@acme.example"},
		{"only the user name of a new person", identity.DirectoryHuman{}, said{userName: new("alice@acme.example")}, "alice@acme.example"},
		{"a changed user name that was the address", named, said{userName: new("alicia@acme.example")}, "alicia@acme.example"},
		{"a changed user name that was not the address", numbered, said{userName: new("0002")}, ""},
		{"a user name that was no address becomes one", numbered, said{userName: new("alicia@acme.example")}, ""},
		{"neither", named, said{given: new("Alice")}, ""},
		{"an address taken off says none", named, said{email: new("")}, ""},
		{"the user name from before, while a move waits", moving, said{userName: new("alice@acme.example")}, "alice@acme.example"},
		{"with digests, a user name that was the address", digests, said{userName: new("alicia@acme.example")}, "alicia@acme.example"},
		{
			"with digests, a user name that was not the address",
			identity.DirectoryHuman{ID: "1", UserName: "0001", Address: "1:alice"},
			said{userName: new("0002")},
			"",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, addressSaid(c.row, c.m))
		})
	}
}

func TestNameSaid(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", identity.MostHumanName-2)
	for _, c := range []struct {
		name, given, family string
		want                identity.Profile
		refused             bool
	}{
		{name: "both halves", given: "Alice", family: "Adams", want: identity.Profile{Name: "Alice Adams", GivenName: "Alice", FamilyName: "Adams"}},
		{name: "only a given name", given: "Alice", want: identity.Profile{Name: "Alice", GivenName: "Alice"}},
		{name: "only a family name", family: "Adams", want: identity.Profile{Name: "Adams", FamilyName: "Adams"}},
		{name: "none"},
		{
			name: "spaces around and between", given: " Alice  Ann ", family: " Adams ",
			want: identity.Profile{Name: "Alice Ann Adams", GivenName: "Alice Ann", FamilyName: "Adams"},
		},
		{name: "a line end", given: "Alice\nAdams", refused: true},
		{name: "a control character", family: "Adams\x00", refused: true},
		{name: "a mark that turns the direction of writing", given: "Alice", family: "\u202eAdams", refused: true},
		{
			name: "exactly as long as it may be", given: long, family: "b",
			want: identity.Profile{Name: long + " b", GivenName: long, FamilyName: "b"},
		},
		{name: "one longer than it may be", given: long, family: "bc", refused: true},
		{
			name: "letters of another script are counted as characters", given: strings.Repeat("अ", identity.MostHumanName),
			want: identity.Profile{Name: strings.Repeat("अ", identity.MostHumanName), GivenName: strings.Repeat("अ", identity.MostHumanName)},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := nameSaid(c.given, c.family)
			if c.refused {
				saidRefused(t, err, connect.CodeInvalidArgument, refusal.DirectoryNameUnusable)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestKnown(t *testing.T) {
	t.Parallel()
	alice := &identity.DirectoryHuman{ID: "alice", ExternalID: "0001", Address: "alice@acme.example"}
	bob := &identity.DirectoryHuman{ID: "bob", Address: "bob@acme.example"}
	for _, c := range []struct {
		name                  string
		byExternal, byAddress *identity.DirectoryHuman
		externalID            *string
		want                  *identity.DirectoryHuman
		refused               bool
	}{
		{name: "nobody", externalID: new("0001")},
		{name: "by the external id, with another address", byExternal: alice, externalID: new("0001"), want: alice},
		{name: "by the address of one without an external id", byAddress: bob, externalID: new("0002"), want: bob},
		{name: "by both", byExternal: alice, byAddress: new(*alice), externalID: new("0001"), want: alice},
		{name: "sent again without an external id", byAddress: alice, want: alice},
		{name: "sent again with an external id that is empty", byAddress: alice, externalID: new(""), want: alice},
		{name: "two people with one address", byAddress: alice, externalID: new("0002"), refused: true},
		{name: "the external id of one and the address of another", byExternal: alice, byAddress: bob, externalID: new("0001"), refused: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := known(c.byExternal, c.byAddress, said{externalID: c.externalID})
			if c.refused {
				say := saidRefused(t, err, connect.CodeAlreadyExists, refusal.DirectoryHumanTwice)
				assert.Equal(t, "Somebody in your directory already has this address.", say)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestToDo(t *testing.T) {
	t.Parallel()
	const has, gets = "alice@acme.example", "alicia@acme.example"
	in := identity.DirectoryHuman{ID: "1", UserID: "account", Address: has, Active: true}
	off := identity.DirectoryHuman{ID: "1", UserID: "account", Address: has}
	offWaits := identity.DirectoryHuman{ID: "1", UserID: "account", Address: has, Waiting: waitsForOff, AskedAtMs: 1}
	offMoves := identity.DirectoryHuman{ID: "1", UserID: "account", Address: has, Waiting: waitsForAddress, AskedAddress: gets, AskedAtMs: 1}
	moveWaits := identity.DirectoryHuman{
		ID: "1", UserID: "account", Address: has, Active: true, Waiting: waitsForAddress, AskedAddress: gets, AskedAtMs: 1,
	}
	joiner := identity.DirectoryHuman{ID: "1", Address: has, Active: true, Waiting: waitsForHolder}
	yet := identity.DirectoryHuman{ID: "1", Address: has}

	for _, c := range []struct {
		name       string
		row        identity.DirectoryHuman
		active     *bool
		placed     bool
		newAddress string
		want       todo
	}{
		{"active, said again", in, new(true), true, has, todo{}},
		{"nothing said", in, nil, true, "", todo{}},
		{"off", in, new(false), true, "", todo{off: true}},
		{"off, said again", off, new(false), true, "", todo{}},
		{"off beside a move that waits, said again", offMoves, new(false), true, "", todo{}},
		{"nothing said of whether they are in, of one who is off", off, nil, true, "", todo{}},
		{"on again", off, new(true), true, "", todo{on: true}},
		{"off that waits, then on", offWaits, new(true), true, "", todo{on: true}},
		{"off that waits, said again", offWaits, new(false), true, "", todo{}},
		{"a joiner who waits, sent again", joiner, new(true), false, has, todo{join: true}},
		{"a joiner who waits, mentioned without a word of whether they are in", joiner, nil, false, "", todo{join: true}},
		{"a joiner who waits, at another address", joiner, nil, false, gets, todo{join: true}},
		{"a joiner who waits, switched off", joiner, new(false), false, "", todo{off: true}},
		{"somebody sent before their first day", yet, nil, false, "", todo{}},
		{"the first day of somebody sent before", yet, new(true), false, "", todo{join: true}},
		{"somebody an admin took out, sent as active again", in, new(true), false, has, todo{}},
		{"somebody an admin took out, sent as off", in, new(false), false, "", todo{off: true}},
		{"somebody an admin took out, sent as off and then on", off, new(true), false, "", todo{join: true}},
		{"somebody an admin took out has nothing to move", in, nil, false, gets, todo{}},
		{"a new address", in, nil, true, gets, todo{move: true}},
		{"a new address and off in one message", in, new(false), true, gets, todo{move: true, off: true}},
		{"a new address and on in one message", off, new(true), true, gets, todo{on: true, move: true}},
		{"a move that waits, said again", moveWaits, nil, true, gets, todo{}},
		{"a move that waits, taken back by the address they have", moveWaits, nil, true, has, todo{move: true}},
		{"a move that waits, and a third address", moveWaits, nil, true, "ali@acme.example", todo{move: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, toDo(c.row, said{active: c.active}, c.placed, c.newAddress))
		})
	}
}
