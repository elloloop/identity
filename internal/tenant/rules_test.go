package tenant

import (
	"context"
	"encoding/json"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// closes ends an account, so that nobody can sign in to it.
func (b *ruleBench) closes(ctx context.Context, t *testing.T, who ruleHuman) {
	t.Helper()
	b.does(ctx, t, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, who.ID, identity.StatusDeactivated)
}

func TestServiceRuleOf(t *testing.T) {
	t.Parallel()
	b, ctx := newRuleBench(t)
	_, acme, alice := b.acme(ctx, t)
	bob := b.belongs(ctx, t, acme, "bob", identity.RoleOwner)
	b.belongs(ctx, t, acme, "carol", identity.RoleAdmin)
	b.closes(ctx, t, b.belongs(ctx, t, acme, "dave", identity.RoleOwner))
	project := identity.ProjectOf(ctx)

	t.Run("the project's, with the active owners", func(t *testing.T) {
		want, err := door.Default(project.Ways, acme)
		require.NoError(t, err)
		want.ProjectID, want.BreakGlassUserIDs, want.Programs = project.ID, ruleIDs(alice, bob), ruleRaw(`{}`)
		got, err := b.Of(ctx, acme)
		require.NoError(t, err)
		assert.Equal(t, want, got)
		assert.Zero(t, got.Version)
	})

	twoSteps := ruleProject(ctx, func(ways *identity.ProjectWays) {
		ways.DefaultRule = ruleRaw(`{"members":{"two_steps":true},"guests_allowed":false}`)
	})
	t.Run("the project's changes with the setting", func(t *testing.T) {
		got, err := b.Of(twoSteps, acme)
		require.NoError(t, err)
		assert.JSONEq(t, `{"two_steps":true}`, string(got.Members))
		assert.False(t, got.GuestsAllowed)
	})

	t.Run("the project's word on programs stays the project's", func(t *testing.T) {
		listed := ruleProject(ctx, func(ways *identity.ProjectWays) { ways.DefaultRule = ruleRaw(`{"programs":{"allowed":"listed"}}`) })
		got, err := b.Of(listed, acme)
		require.NoError(t, err)
		assert.JSONEq(t, `{}`, string(got.Programs), "saved as it was read, it would be the company's own")
		says, err := door.Programs(got, identity.ProjectOf(listed).Ways)
		require.NoError(t, err)
		assert.Equal(t, identity.ProgramsListed, says.Allowed, "and it holds all the same")
	})

	t.Run("a company nobody has heard of", func(t *testing.T) {
		got, err := b.Of(ctx, "nowhere")
		require.NoError(t, err)
		assert.Equal(t, "nowhere", got.TenantID)
		assert.Empty(t, got.BreakGlassUserIDs)
	})

	t.Run("a setting that cannot be read", func(t *testing.T) {
		_, err := b.Of(ruleProject(ctx, func(ways *identity.ProjectWays) {
			ways.DefaultRule = ruleRaw(`{"visitors":{}}`)
		}), acme)
		assert.ErrorContains(t, err, "ways.default_rule")
	})

	t.Run("its own, whatever the project says", func(t *testing.T) {
		b.keeps(ctx, t, acme, rulePast(bob), ruleMembers(`{"own_way_too":true}`))
		got, err := b.Of(twoSteps, acme)
		require.NoError(t, err)
		assert.Equal(t, int64(1), got.Version)
		assert.JSONEq(t, `{"own_way_too":true}`, string(got.Members))
		assert.True(t, got.GuestsAllowed)
		assert.Equal(t, ruleIDs(bob), got.BreakGlassUserIDs, "the list as it was saved, and not every owner")
	})
}

func TestServiceHold(t *testing.T) {
	t.Parallel()
	hold := func(b *ruleBench, tenantID string, rule *identity.TenantRule) func(context.Context) error {
		return func(ctx context.Context) error {
			return b.db.InTx(ctx, func(ctx context.Context) (err error) {
				*rule, err = b.Hold(ctx, tenantID)
				return err
			})
		}
	}

	t.Run("the rule of a company that has one", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		acme := b.company(ctx, t, "acme")
		b.keeps(ctx, t, acme)
		want, err := b.Of(ctx, acme)
		require.NoError(t, err)
		var got identity.TenantRule
		require.NoError(t, hold(b, acme, &got)(ctx))
		assert.Equal(t, want, got)
	})

	t.Run("a company without a rule is held all the same, and the rule read is the one saved meanwhile", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t, ruleConns)
		acme := b.company(ctx, t, "acme")
		var first, second identity.TenantRule
		require.NoError(t, b.meanwhile(ctx, t, func(ctx context.Context) error {
			var err error
			if first, err = b.Hold(ctx, acme); err != nil {
				return err
			}
			b.keeps(ctx, t, acme)
			return nil
		}, hold(b, acme, &second)))
		assert.Zero(t, first.Version)
		assert.Equal(t, int64(1), second.Version)
	})

	t.Run("a company nobody has heard of", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		var none identity.TenantRule
		ruleRefused(t, hold(b, "nowhere", &none)(ctx), connect.CodeNotFound, refusal.TenantUnknown, "no company")
	})

	t.Run("outside a transaction", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		_, err := b.Hold(ctx, b.company(ctx, t, "acme"))
		assert.ErrorContains(t, err, "locking a company")
	})
}

func TestServiceController(t *testing.T) {
	t.Parallel()
	b, ctx := newRuleBench(t)
	acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
	main := b.verified(ctx, t, acme, "acme.example")
	alias := b.verified(ctx, t, acme, "acme-old.example", func(d *identity.Domain) {
		d.AliasOfDomainID, d.VerifiedAtMs = main.ID, ruleNow-2*ruleDay
	})
	b.verified(ctx, t, acme, "acme-soon.example", func(d *identity.Domain) { d.Status, d.VerifiedAtMs = domainPending, 0 })
	boxes := b.verified(ctx, t, acme, "acme-boxes.example", func(d *identity.Domain) {
		d.AliasOfDomainID, d.MailboxesHere, d.MailboxesSaidBy = main.ID, true, identity.MailboxesByTenant
	})
	suspended := b.verified(ctx, t, beta, "beta.example")
	moved, err := b.d.Tenants.Move(ctx, beta, stateClaimed, stateSuspended, ruleNow)
	require.NoError(t, err)
	require.NotNil(t, moved)
	b.keeps(ctx, t, acme)
	ofAcme, err := b.Of(ctx, acme)
	require.NoError(t, err)
	ofBeta, err := b.Of(ctx, beta)
	require.NoError(t, err)

	atAcme := identity.Controller{TenantID: acme, DomainID: main.ID, Domain: "acme.example", VerifiedAtMs: main.VerifiedAtMs, Rule: ofAcme}
	byAlias := atAcme
	byAlias.VerifiedAtMs = alias.VerifiedAtMs
	byBoxes := atAcme
	byBoxes.VerifiedAtMs, byBoxes.MailboxesHere, byBoxes.Rule = boxes.VerifiedAtMs, true, door.RuleForAddress(ofAcme, true)
	for name, test := range map[string]struct {
		domain string
		want   *identity.Controller
	}{
		"a main domain": {"acme.example", &atAcme},
		"an alias is the main one, from when it was verified itself": {"acme-old.example", &byAlias},
		"an alias whose mailboxes open with this login":              {"acme-boxes.example", &byBoxes},
		"in capitals":                {"ACME.Example", &atAcme},
		"one that waits for a proof": {"acme-soon.example", nil},
		"nobody's":                   {"example.com", nil},
		"none":                       {"", nil},
		"a company that is suspended controls its own still": {"beta.example", &identity.Controller{
			TenantID: beta, DomainID: suspended.ID, Domain: "beta.example", VerifiedAtMs: suspended.VerifiedAtMs, Rule: ofBeta,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := b.Controller(ctx, test.domain)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

// rulesListed is what the line about those who may come in past a rule says.
func rulesListed(t *testing.T, takenOff, named []string) string {
	t.Helper()
	details := map[string][]string{}
	if len(takenOff) > 0 {
		details["taken_off"] = takenOff
	}
	if len(named) > 0 {
		details["named"] = named
	}
	text, err := json.Marshal(details)
	require.NoError(t, err)
	return string(text)
}

func TestServiceLeaves(t *testing.T) {
	t.Parallel()
	admin, owner := ruleRole(identity.RoleAdmin), ruleRole(identity.RoleOwner)
	for name, test := range map[string]struct {
		// Alice, bob and carol own the company, dave is a member of it, and it is alice who leaves.
		listed          []string
		places          map[string]func(*identity.TenantMembership)
		closed          string
		want            []string
		takenOff, named []string
	}{
		"one of two": {
			listed: []string{"alice", "bob"}, places: map[string]func(*identity.TenantMembership){"alice": admin},
			want: []string{"bob"}, takenOff: []string{"alice"},
		},
		"the last one, and every active owner is named": {
			listed: []string{"alice"}, places: map[string]func(*identity.TenantMembership){"alice": admin},
			want: []string{"bob", "carol"}, takenOff: []string{"alice"}, named: []string{"bob", "carol"},
		},
		"somebody who was not on it": {
			listed: []string{"bob"}, places: map[string]func(*identity.TenantMembership){"alice": admin},
			want: []string{"bob"},
		},
		"another who can sign in no more goes too": {
			listed: []string{"alice", "bob", "carol"}, places: map[string]func(*identity.TenantMembership){"alice": admin},
			closed: "bob", want: []string{"carol"}, takenOff: []string{"alice", "bob"},
		},
		"nobody on it is left, and there is a new owner": {
			listed: []string{"alice"},
			places: map[string]func(*identity.TenantMembership){
				"alice": admin, "bob": admin, "carol": ruleStands(identity.PlaceSuspended), "dave": owner,
			},
			want: []string{"dave"}, takenOff: []string{"alice"}, named: []string{"dave"},
		},
		"no owner is left at all": {
			listed: []string{"alice"},
			places: map[string]func(*identity.TenantMembership){"alice": admin, "bob": admin, "carol": admin},
			want:   []string{}, takenOff: []string{"alice"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newRuleBench(t)
			acme := b.company(ctx, t, "acme", "acme.example")
			people := map[string]ruleHuman{"dave": b.belongs(ctx, t, acme, "dave", identity.RoleMember)}
			for _, name := range []string{"alice", "bob", "carol"} {
				people[name] = b.belongs(ctx, t, acme, name, identity.RoleOwner)
			}
			ids := func(names []string) []string {
				ids := make([]string, len(names))
				for i, name := range names {
					ids[i] = people[name].ID
				}
				return ids
			}
			b.keeps(ctx, t, acme, func(rule *identity.TenantRule) { rule.BreakGlassUserIDs = ids(test.listed) })
			for name, change := range test.places {
				b.changes(ctx, t, acme, people[name], change)
			}
			if test.closed != "" {
				b.closes(ctx, t, people[test.closed])
			}

			require.NoError(t, b.db.InTx(ruleStaff(ctx), func(ctx context.Context) error {
				if _, err := b.Hold(ctx, acme); err != nil {
					return err
				}
				return b.Leaves(ctx, acme, people["alice"].ID)
			}))

			rule, err := b.Of(ctx, acme)
			require.NoError(t, err)
			assert.ElementsMatch(t, ids(test.want), rule.BreakGlassUserIDs)
			assert.Equal(t, int64(1), rule.Version, "whoever has the rule open can still save it")
			if len(test.takenOff) == 0 {
				b.quiet(t)
				return
			}
			told, wrote := b.events.taken()
			var want []identity.Event
			for _, userID := range ids(test.named) {
				want = append(want, identity.Event{Type: "break_glass.named", TenantID: acme, UserID: userID})
			}
			assert.Equal(t, want, told)
			require.Len(t, wrote, 1)
			assert.JSONEq(t, rulesListed(t, ids(test.takenOff), ids(test.named)), wrote[0].Details)
			assert.Equal(t, ruleWrote{"break_glass", acme, "staff", people["alice"].ID, wrote[0].Details}, wrote[0])
		})
	}

	t.Run("a company without a rule of its own", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		_, acme, alice := b.acme(ctx, t)
		b.belongs(ctx, t, acme, "bob", identity.RoleOwner)
		b.changes(ctx, t, acme, alice, admin)
		before := b.everything(ctx, t)
		require.NoError(t, b.Leaves(ctx, acme, alice.ID))
		assert.Equal(t, before, b.everything(ctx, t))
		b.quiet(t)
	})

	t.Run("nobody is told, and the list stays", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		_, acme, alice := b.acme(ctx, t)
		b.belongs(ctx, t, acme, "bob", identity.RoleOwner)
		b.keeps(ctx, t, acme, rulePast(alice))
		b.changes(ctx, t, acme, alice, admin)
		before := b.everything(ctx, t)
		for _, at := range []string{"break_glass.named", "break_glass"} {
			b.faults.at = at
			err := b.db.InTx(ctx, func(ctx context.Context) error { return b.Leaves(ctx, acme, alice.ID) })
			require.ErrorIs(t, err, errRuleFault, at)
			assert.Equal(t, before, b.everything(ctx, t), at)
		}
		b.quiet(t)
	})
}

func TestServicePeopleElsewhere(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		domains []string
		people  []string
		want    bool
	}{
		"everybody on its domains":           {[]string{"acme.example"}, []string{"alice@acme.example", "bob@acme.example"}, false},
		"one on a personal address":          {[]string{"acme.example"}, []string{"alice@acme.example", "bob@example.com"}, true},
		"one on another name of its domain":  {[]string{"acme.example"}, []string{"alice@acme.example", "bob@acme-old.example"}, false},
		"nobody":                             {[]string{"acme.example"}, nil, false},
		"somebody, and the company has none": {nil, []string{"alice@acme.example"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newRuleBench(t)
			acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
			for _, domain := range test.domains {
				main := b.verified(ctx, t, acme, domain)
				b.verified(ctx, t, acme, "acme-old.example", func(d *identity.Domain) { d.AliasOfDomainID = main.ID })
			}
			for i, address := range test.people {
				b.joins(ctx, t, acme, b.human(ctx, t, "person"+string(rune('a'+i)), address), identity.RoleMember)
			}
			b.joins(ctx, t, beta, b.human(ctx, t, "erin", "erin@example.com"), identity.RoleMember)
			got, err := b.PeopleElsewhere(ctx, acme)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestServiceGetRule(t *testing.T) {
	t.Parallel()
	b, ctx := newRuleBench(t)
	byAlice, acme, _ := b.acme(ctx, t)
	beta := b.company(ctx, t, "beta")
	ways := []string{
		identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
		identity.WayCompany, identity.WayAuthenticator,
	}

	t.Run("the project's", func(t *testing.T) {
		want, err := b.Of(ctx, acme)
		require.NoError(t, err)
		got, err := b.GetRule(byAlice, acme)
		require.NoError(t, err)
		assert.Equal(t, Shown{Rule: want, Ways: ways, Providers: []string{"google"}, AdminsMayChange: ruleFields()}, got)
		assert.Zero(t, got.Rule.Version)
	})

	t.Run("its own, whose admins may change a part and a field", func(t *testing.T) {
		b.keeps(ctx, t, acme, func(rule *identity.TenantRule) {
			rule.AdminsMayChange = []string{"non_human", "guests_allowed"}
		})
		want, err := b.Of(ctx, acme)
		require.NoError(t, err)
		got, err := b.GetRule(ruleStaff(ctx), acme)
		require.NoError(t, err)
		assert.Equal(t, Shown{Rule: want, Ways: ways, Providers: []string{"google"}, AdminsMayChange: []string{
			"guests_allowed", "non_human.max_key_age_seconds", "non_human.may_add", "non_human.networks", "non_human.owner_within_seconds",
		}}, got)
		assert.Equal(t, int64(1), got.Rule.Version)
	})

	t.Run("admins may change nothing", func(t *testing.T) {
		b.keeps(ctx, t, beta, func(rule *identity.TenantRule) { rule.AdminsMayChange = []string{} })
		got, err := b.GetRule(ctx, beta)
		require.NoError(t, err)
		assert.NotNil(t, got.AdminsMayChange, "an empty list and not none")
		assert.Empty(t, got.AdminsMayChange)
	})
}

func TestServiceShutOut(t *testing.T) {
	t.Parallel()
	type signIns struct{ acme, plant identity.SignInConnection }
	for name, test := range map[string]struct {
		members string
		has     []string
		left    func(on signIns) []identity.SignInConnection
		want    int
	}{
		"the only one of a rule that takes nothing else, and an owner who may come in past it": {
			members: `{"ways":["company"]}`, left: func(signIns) []identity.SignInConnection { return nil }, want: 3,
		},
		"one of two, and those of the other are out": {
			members: `{"ways":["company"]}`,
			left:    func(on signIns) []identity.SignInConnection { return []identity.SignInConnection{on.acme} }, want: 1,
		},
		"both stay": {
			members: `{"ways":["company"]}`,
			left:    func(on signIns) []identity.SignInConnection { return []identity.SignInConnection{on.acme, on.plant} },
		},
		"none is left, and everybody has a passkey": {
			members: `{"ways":["company","passkey"]}`, has: []string{door.HeldPasskey},
			left: func(signIns) []identity.SignInConnection { return nil },
		},
		"none is left, and the rule takes any way": {
			members: `{}`, left: func(signIns) []identity.SignInConnection { return nil },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newRuleBench(t)
			acme := b.company(ctx, t, "acme")
			first, second := b.verified(ctx, t, acme, "acme.example"), b.verified(ctx, t, acme, "plant.example")
			on := signIns{b.signsIn(ctx, t, acme, signInOn, first.ID), b.signsIn(ctx, t, acme, signInOn, second.ID)}
			alice := b.belongs(ctx, t, acme, "alice", identity.RoleOwner, test.has...)
			b.belongs(ctx, t, acme, "bob", identity.RoleGuest, test.has...)
			b.joins(ctx, t, acme, b.human(ctx, t, "carol", "carol@plant.example", test.has...), identity.RoleMember)
			b.keeps(ctx, t, acme, rulePast(alice), ruleMembers(test.members), func(rule *identity.TenantRule) {
				rule.Guests = ruleRaw(test.members)
			})

			before := b.everything(ctx, t)
			got, err := b.ShutOut(ctx, acme, test.left(on))
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
			assert.Equal(t, before, b.everything(ctx, t), "it only counts")
		})
	}
}
