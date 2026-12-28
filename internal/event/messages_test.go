package event

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store/storetest"
)

// errNewsFail is what a test makes a fake fail with.
var errNewsFail = errors.New("it does not go")

// newsTypesOf returns the types of events that a kind's With names among its words.
func newsTypesOf(with string) []string {
	var types []string
	for _, word := range strings.FieldsFunc(with, func(r rune) bool { return r == ' ' || r == ',' }) {
		if known(word) {
			types = append(types, word)
		}
	}
	return types
}

func TestServiceTell(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	storetest.Accounts(ctx, t, db, 3)
	alice, bob, carol := storetest.AccountID(ctx, 1), storetest.AccountID(ctx, 2), storetest.AccountID(ctx, 3)
	newsMain(ctx, t, db, 1, "alice@home.example")
	newsPlace(ctx, t, db, alice, "acme", "alice@acme.example")
	newsPlace(ctx, t, db, bob, "acme", "bob@acme.example")
	robot := newsRobot(ctx, t, db, "Build robot", alice)
	newsPlace(ctx, t, db, robot, "acme", "")
	acme := newsCompany(ctx, "acme")
	project := identity.ProjectOf(ctx).ID

	// told runs tell as a caller, in a transaction, and returns what people were told.
	told := func(t *testing.T, c identity.Caller, e identity.Event) []newsTold {
		t.Helper()
		s, teller := newsService(t, db)
		require.NoError(t, db.InTx(identity.WithCaller(ctx, c), func(ctx context.Context) error { return s.tell(ctx, e) }))
		for _, one := range teller.told {
			assert.True(t, one.Inside, "%s belongs to the transaction of the change", one.Kind)
			assert.Equal(t, []string{project, "an-event"}, []string{one.About.ProjectID, one.About.EventID})
		}
		return teller.told
	}

	for _, eventType := range slices.Sorted(maps.Keys(tells)) {
		t.Run(eventType, func(t *testing.T) {
			got := told(t, identity.Caller{UserID: alice}, identity.Event{
				ID: "an-event", Type: eventType, ProjectID: project, TenantID: acme, UserID: bob, MergedIntoUserID: carol,
				Address: "bob@acme.example", Count: 3,
			})
			want := []string{tells[eventType].kind}
			if too, ok := tellsToo[eventType]; ok {
				want = append(want, too.kind)
			}
			var kinds []string
			for _, one := range got {
				kinds = append(kinds, one.Kind)
				kind := identity.Kinds[one.Kind]
				for _, field := range kind.Required {
					if field == "tenant" || one.Kind == "accounts_merged" && field == "account" {
						continue // The message itself fills these.
					}
					assert.NotEmpty(t, one.About.Fields[field], "%s needs %s", one.Kind, field)
				}
				assert.Equal(t, acme, one.About.TenantID)
				switch {
				case one.Domain != "":
					assert.Equal(t, "domain.verified", eventType)
					assert.Equal(t, "bob@acme.example", one.Domain)
				case eventType == "user.merged":
					assert.Equal(t, carol, one.About.UserID, "the account that stays is told")
				default:
					assert.Equal(t, bob, one.About.UserID)
				}
				if kind.GoesTo == identity.ToThat && one.Domain == "" {
					assert.Equal(t, "bob@acme.example", one.About.Typed)
				} else {
					assert.Empty(t, one.About.Typed)
				}
			}
			assert.Equal(t, want, kinds)
		})
	}

	for eventType, what := range map[string]string{"non_human.key_revoked": "key_revoked", "non_human.key_stopped": "key_stopped"} {
		t.Run("how many keys is no name of one: "+eventType, func(t *testing.T) {
			got := told(t, identity.Caller{UserID: alice}, identity.Event{
				ID: "an-event", Type: eventType, ProjectID: project, TenantID: acme, UserID: bob, NonHumanID: robot, Count: 3,
			})
			require.Len(t, got, 1)
			assert.Equal(t, map[string]string{"what": what}, got[0].About.Fields)
		})
	}

	t.Run("an event that goes with no message", func(t *testing.T) {
		assert.Empty(t, told(t, identity.Caller{UserID: alice}, identity.Event{Type: "member.joined", TenantID: acme, UserID: bob}))
	})

	who := []struct {
		name   string
		caller identity.Caller
		want   string
	}{
		{"by the address of that company, not the main one", identity.Caller{UserID: alice}, "alice@acme.example"},
		{"a non-human identity by its name", identity.Caller{UserID: robot}, "Build robot"},
		{"the product's staff by no name", identity.Caller{UserID: carol, Staff: true}, "@staff"},
	}
	for _, c := range who {
		t.Run("who changed it: "+c.name, func(t *testing.T) {
			got := told(t, c.caller, identity.Event{ID: "an-event", Type: "rule.changed", ProjectID: project, TenantID: acme})
			require.Len(t, got, 1)
			assert.Equal(t, map[string]string{"who": c.want}, got[0].About.Fields)
		})
	}

	removed := identity.Event{ID: "an-event", Type: "member.removed", ProjectID: project, TenantID: acme, UserID: bob}
	t.Run("whoever leaves is told, and so are the admins", func(t *testing.T) {
		got := told(t, identity.Caller{UserID: bob}, removed)
		require.Len(t, got, 2)
		assert.Equal(t, "place_ended", got[0].Kind)
		assert.Equal(t, bob, got[0].About.UserID)
		assert.Empty(t, got[0].About.Fields)
		assert.Equal(t, memberLeft, got[1].Kind)
		assert.Equal(t, acme, got[1].About.TenantID)
		assert.Equal(t, map[string]string{"who": "bob@acme.example"}, got[1].About.Fields)
	})
	t.Run("whoever is taken out is told, and no admin", func(t *testing.T) {
		for _, by := range []identity.Caller{{UserID: alice}, {}} {
			got := told(t, by, removed)
			require.Len(t, got, 1)
			assert.Equal(t, "place_ended", got[0].Kind)
		}
	})

	t.Run("a merge that does not say which account stays", func(t *testing.T) {
		s, teller := newsService(t, db)
		require.Error(t, s.tell(ctx, identity.Event{ID: "an-event", Type: "user.merged", ProjectID: project, UserID: bob}))
		assert.Empty(t, teller.told)
	})

	t.Run("a message that cannot be written fails the change", func(t *testing.T) {
		s, teller := newsService(t, db)
		teller.fail = errNewsFail
		for _, eventType := range []string{"member.paused", "domain.verified"} {
			e := identity.Event{ID: "an-event", Type: eventType, ProjectID: project, TenantID: acme, UserID: bob, Address: "acme.example"}
			require.ErrorIs(t, s.tell(ctx, e), errNewsFail)
		}
	})
}

func TestAsksWho(t *testing.T) {
	t.Parallel()
	assert.True(t, asksWho(tells["rule.changed"]))
	assert.True(t, asksWho(leaves))
	assert.False(t, asksWho(tells["address.offered"]))
	assert.False(t, asksWho(news{fields: map[string]string{"what": "'who"}}), "a word that stays as it is")
	assert.False(t, asksWho(tells["member.paused"]))
}

func TestFilled(t *testing.T) {
	t.Parallel()
	e := identity.Event{
		ID: "1", Type: "address.offered", ProjectID: "p", TenantID: "acme", UserID: "bob", Address: "bob@acme.example", Count: 12,
	}
	about := func(fields map[string]string) identity.Told {
		return identity.Told{ProjectID: "p", EventID: "1", UserID: "bob", TenantID: "acme", Fields: fields}
	}
	typed := about(map[string]string{})
	typed.Typed = "bob@acme.example"
	noAddress, none := e, e
	noAddress.Address, none.Count = "", 0

	cases := []struct {
		name string
		row  news
		e    identity.Event
		who  string
		want identity.Told
	}{
		{"nothing to fill", news{}, e, "alice", about(map[string]string{})},
		{"its address", news{fields: map[string]string{"address": "address"}}, e, "", about(map[string]string{"address": "bob@acme.example"})},
		{"a count", news{fields: map[string]string{"count": "count"}}, e, "", about(map[string]string{"count": "12"})},
		{"a count of none", news{fields: map[string]string{"count": "count"}}, none, "", about(map[string]string{"count": "0"})},
		{"who did it", news{fields: map[string]string{"who": "who"}}, e, "alice@acme.example", about(map[string]string{"who": "alice@acme.example"})},
		{"a word that stays", news{fields: map[string]string{"what": "'key_stopped"}}, e, "", about(map[string]string{"what": "key_stopped"})},
		{"an address that is not there", news{fields: map[string]string{"address": "address"}}, noAddress, "", about(map[string]string{})},
		{"nobody known who did it", news{fields: map[string]string{"who": "who"}}, e, "", about(map[string]string{})},
		{"to the address itself", news{typed: true}, e, "", typed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, filled(c.row, c.e, c.who))
		})
	}
}

// toldByItsWriter are the events whose message is sent by whoever writes them. A message of a kind that nobody sends
// fails a test of package message.
var toldByItsWriter = []string{
	"program.connected", "program.ended", "program.asked", "program.decided", "guardian.added", "guardian.removed", "member.ends_soon",
}

// TestTellsMatchKinds holds the table to identity.Kinds, so an event that somebody is to be told of never goes untold,
// and none is told of twice.
func TestTellsMatchKinds(t *testing.T) {
	t.Parallel()
	for name, kind := range identity.Kinds {
		for _, eventType := range newsTypesOf(kind.With) {
			if slices.Contains(toldByItsWriter, eventType) {
				assert.NotContains(t, tells, eventType, "%s would go out twice", name)
				continue
			}
			if name == memberLeft {
				assert.Equal(t, "member.removed", eventType, "tell adds %s to this event alone", memberLeft)
				continue
			}
			assert.Contains(t, []string{tells[eventType].kind, tellsToo[eventType].kind}, name, "%s goes with %s", name, eventType)
		}
	}

	type held struct {
		eventType string
		row       news
	}
	rows := []held{{"member.removed", leaves}}
	for _, table := range []map[string]news{tells, tellsToo} {
		for eventType, row := range table {
			rows = append(rows, held{eventType, row})
		}
	}
	for eventType := range tellsToo {
		assert.Contains(t, tells, eventType, "the second message of an event that has no first is never sent")
	}
	for _, one := range rows {
		eventType, row := one.eventType, one.row
		kind, ok := identity.Kinds[row.kind]
		if !assert.True(t, ok, "%s goes with the unknown kind %q", eventType, row.kind) {
			continue
		}
		assert.Contains(t, newsTypesOf(kind.With), eventType, "%s does not say that it goes with this event", row.kind)
		needs := []string{}
		for _, field := range kind.Required {
			if field != "tenant" && (row.kind != "accounts_merged" || field != "account") {
				needs = append(needs, field)
			}
		}
		// Who did it and how many there were are told also where a kind can do without them.
		for field := range row.fields {
			assert.Contains(t, append([]string{"count", "who"}, needs...), field, "%s has no use for it", row.kind)
		}
		for _, field := range needs {
			assert.Contains(t, row.fields, field, "%s needs it", row.kind)
		}
		assert.Equal(t, kind.GoesTo == identity.ToThat, row.typed || row.domain, "%s goes to an address and to nobody's account", row.kind)
	}
}

func TestWhoDid(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name            string
		caller          identity.Caller
		address, called string
		want            string
	}{
		{"a member", identity.Caller{UserID: "alice"}, "alice@acme.example", "", "alice@acme.example"},
		{"a non-human identity", identity.Caller{UserID: "robot"}, "", "Build robot", "Build robot"},
		{"one with an address too", identity.Caller{UserID: "robot"}, "robot@acme.example", "Build robot", "robot@acme.example"},
		{"the product's staff", identity.Caller{UserID: "carol", Staff: true}, "", "", "@staff"},
		{"the staff, who is a member as well", identity.Caller{UserID: "carol", Staff: true}, "carol@acme.example", "Carol", "@staff"},
		{"the host's operator", identity.Caller{Operator: true, Credential: "server"}, "", "", "@staff"},
		{"a member of a project that keeps no address", identity.Caller{UserID: "alice"}, "", "", ""},
		{"nobody", identity.Caller{}, "", "", ""},
		{"a non-human identity that calls itself the staff", identity.Caller{UserID: "robot"}, "", "@staff", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, whoDid(c.caller, c.address, c.called))
		})
	}
}

// The events that no message goes with are those another part tells of itself, and those only a listener needs.
func TestEventsWithoutAMessage(t *testing.T) {
	t.Parallel()
	var without []string
	for _, eventType := range identity.EventTypes {
		if _, ok := tells[eventType]; !ok {
			without = append(without, eventType)
		}
	}
	assert.ElementsMatch(t, append([]string{
		"member.joined", "member.suspended", "address.given", "domain.removed", "break_glass.named", "address.unreachable",
		"invitation.reported", "invitations.held", "sender.not_ready", "domain.mailboxes_changed",
	}, toldByItsWriter...), without)
}
