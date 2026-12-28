package tenant

import (
	"context"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// rulePlain is a rule in the one form that two which ask the same are both written in, whatever the table made of it.
func rulePlain(t *testing.T, rule identity.TenantRule) identity.TenantRule {
	t.Helper()
	doors, err := ReadDoors(rule)
	require.NoError(t, err)
	rule, doors = tidied(rule, doors)
	rule, err = WithDoors(rule, doors)
	require.NoError(t, err)
	return rule
}

// rulePassword asks for passwords of a length, which shuts nobody out and ends nothing.
func rulePassword(length int32) func(*Saving) {
	return ruleSet(func(rule *identity.TenantRule) { rule.PasswordMinLength = length })
}

// decides decides a saving in a transaction of its own.
func (b *ruleBench) decides(ctx context.Context, saving Saving) (change, error) {
	var c change
	err := b.db.InTx(ctx, func(ctx context.Context) (err error) {
		c, err = b.decide(ctx, saving)
		return err
	})
	return c, err
}

// applies decides a saving and applies it.
func (b *ruleBench) applies(ctx context.Context, t *testing.T, saving Saving) (identity.TenantRule, ShutOut) {
	t.Helper()
	var rule identity.TenantRule
	var out ShutOut
	require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
		c, err := b.decide(ctx, saving)
		if err != nil {
			return err
		}
		rule, out, err = b.apply(ctx, c)
		return err
	}))
	return rule, out
}

// stands returns every place in the project with what it is now, in words.
func (b *ruleBench) stands(ctx context.Context, t *testing.T) []string {
	t.Helper()
	return b.reads(ctx, t, `
		SELECT u.name || ' at ' || c.name || ': ' || rtrim(m.status || ' ' || m.paused_reason) AS stands
		FROM tenant_memberships AS m
		JOIN users AS u ON u.project_id = m.project_id AND u.id = m.user_id
		JOIN tenants AS c ON c.project_id = m.project_id AND c.id = m.tenant_id
		WHERE m.project_id = $1 ORDER BY stands`)
}

func TestServiceSetRule(t *testing.T) {
	t.Parallel()
	twoSteps := ruleSet(ruleMembers(`{"two_steps":true}`))
	at := func(version int64) func(*Saving) { return func(s *Saving) { s.ExpectedVersion = version } }
	unless := func(s *Saving) { s.UnlessShutOut = true }
	// Acme is alice, who has two steps, and bob, who has a code alone.
	pair := func(ctx context.Context, t *testing.T, b *ruleBench) (byAlice context.Context, acme string) {
		t.Helper()
		byAlice, acme, alice := b.acme(ctx, t, door.HeldPasskey)
		b.proves(ctx, t, alice, identity.WayPasskey)
		b.belongs(ctx, t, acme, "bob", identity.RoleMember)
		return byAlice, acme
	}

	t.Run("tried, and then saved with the same numbers", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme := pair(ctx, t, b)
		tried, err := b.SetRule(byAlice, b.wants(ctx, t, acme, twoSteps, ruleTry))
		require.NoError(t, err)
		assert.False(t, tried.Saved)
		assert.Equal(t, ShutOut{Members: 1}, tried.ShutOut)
		assert.Zero(t, tried.Rule.Version)
		assert.Empty(t, b.reads(ctx, t, `SELECT tenant_id FROM tenant_rules WHERE project_id = $1`))
		told, wrote := b.events.taken()
		assert.Empty(t, told)
		require.Len(t, wrote, 1)
		assert.Equal(t, "rule_tried", wrote[0].What)

		saved, err := b.SetRule(byAlice, b.wants(ctx, t, acme, twoSteps))
		require.NoError(t, err)
		assert.True(t, saved.Saved)
		assert.Equal(t, tried.ShutOut, saved.ShutOut)
		assert.Equal(t, int64(1), saved.Rule.Version)
		assert.JSONEq(t, string(tried.Rule.Members), string(saved.Rule.Members))
		holds, err := b.Of(ctx, acme)
		require.NoError(t, err)
		assert.Equal(t, rulePlain(t, holds), rulePlain(t, saved.Rule))
	})

	t.Run("unless somebody is shut out, and nobody is", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme := pair(ctx, t, b)
		got, err := b.SetRule(byAlice, b.wants(ctx, t, acme, rulePassword(12), unless))
		require.NoError(t, err)
		assert.True(t, got.Saved)
		assert.Zero(t, got.ShutOut)
		assert.Equal(t, int64(1), got.Rule.Version)
	})

	t.Run("unless somebody is shut out, and one is", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme := pair(ctx, t, b)
		got, err := b.SetRule(byAlice, b.wants(ctx, t, acme, twoSteps, unless))
		require.NoError(t, err)
		assert.False(t, got.Saved)
		assert.Equal(t, ShutOut{Members: 1}, got.ShutOut)
		assert.Empty(t, b.reads(ctx, t, `SELECT tenant_id FROM tenant_rules WHERE project_id = $1`))
		_, wrote := b.events.taken()
		require.Len(t, wrote, 1)
		assert.Equal(t, "rule_tried", wrote[0].What, "an answer with numbers is a try, whatever was asked for")
	})

	t.Run("the rule that holds already, whatever version was read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme := pair(ctx, t, b)
		_, err := b.SetRule(byAlice, b.wants(ctx, t, acme, twoSteps))
		require.NoError(t, err)
		b.events.taken()
		b.teller.taken()
		b.apps.taken()
		before := b.everything(ctx, t)
		for _, change := range [][]func(*Saving){{at(0)}, {at(1)}, {at(7)}, {at(7), unless}, {at(7), ruleTry}} {
			got, err := b.SetRule(byAlice, b.wants(ctx, t, acme, change...))
			require.NoError(t, err)
			assert.True(t, got.Saved)
			assert.Equal(t, int64(1), got.Rule.Version)
			assert.Equal(t, ShutOut{Members: 1}, got.ShutOut)
		}
		assert.Equal(t, before, b.everything(ctx, t))
		b.quiet(t)
	})

	t.Run("an old version of another rule", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme := pair(ctx, t, b)
		b.keeps(ctx, t, acme)
		before := b.everything(ctx, t)
		_, err := b.SetRule(byAlice, b.wants(ctx, t, acme, rulePassword(12), at(0)))
		ruleRefused(t, err, connect.CodeAborted, refusal.RuleStale, "read it again")
		assert.Equal(t, before, b.everything(ctx, t))
		b.quiet(t)
	})

	t.Run("a try too many has no numbers", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme := pair(ctx, t, b)
		once := ruleProject(byAlice, func(ways *identity.ProjectWays) { ways.RuleTriesADay = 1 })
		_, err := b.SetRule(once, b.wants(ctx, t, acme, twoSteps, ruleTry))
		require.NoError(t, err)
		before := b.everything(ctx, t)
		for name, how := range map[string]func(*Saving){"a try": ruleTry, "a save that would shut somebody out": unless} {
			got, err := b.SetRule(once, b.wants(ctx, t, acme, twoSteps, how))
			ruleRefused(t, err, connect.CodeResourceExhausted, refusal.RuleTriedTooOften, "as many rules")
			assert.Zero(t, got, name)
		}
		assert.Equal(t, before, b.everything(ctx, t))
	})

	t.Run("a try that cannot be written down has no numbers either", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme := pair(ctx, t, b)
		b.faults.at = "rule_tried"
		got, err := b.SetRule(byAlice, b.wants(ctx, t, acme, twoSteps, ruleTry))
		require.ErrorIs(t, err, errRuleFault)
		assert.Zero(t, got)
	})

	t.Run("a refused rule is no try", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme := pair(ctx, t, b)
		before := b.everything(ctx, t)
		for _, how := range [][]func(*Saving){{rulePassword(3)}, {rulePassword(3), ruleTry}} {
			got, err := b.SetRule(byAlice, b.wants(ctx, t, acme, how...))
			ruleSaid(t, err, "password_min_length")
			assert.Zero(t, got)
		}
		assert.Equal(t, before, b.everything(ctx, t))
		b.quiet(t)
	})
}

func TestServiceSetRuleTwice(t *testing.T) {
	t.Parallel()

	t.Run("two at once at one version", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t, ruleConns)
		byAlice, acme, _ := b.acme(ctx, t)
		lengths := []int32{12, 14}
		save := func(length int32) func() error {
			saving := b.wants(ctx, t, acme, rulePassword(length))
			return func() error {
				_, err := b.SetRule(byAlice, saving)
				return err
			}
		}
		errs := ruleAtOnce(save(lengths[0]), save(lengths[1]))
		won := slices.IndexFunc(errs, func(err error) bool { return err == nil })
		require.GreaterOrEqual(t, won, 0, "%v", errs)
		ruleRefused(t, errs[1-won], connect.CodeAborted, refusal.RuleStale, "read it again")
		rule, err := b.Of(ctx, acme)
		require.NoError(t, err)
		assert.Equal(t, int64(1), rule.Version)
		assert.Equal(t, lengths[won], rule.PasswordMinLength)
	})

	// An invitation is accepted under the rule before, and the rule gives guests another number of days meanwhile. The
	// place ends by one of the two rules: whichever comes last has seen the other.
	accept := func(b *ruleBench, tenantID string, who ruleHuman) func(context.Context) error {
		return func(ctx context.Context) error {
			return b.db.InTx(ctx, func(ctx context.Context) error {
				rule, err := b.Hold(ctx, tenantID)
				if err != nil {
					return err
				}
				return b.joinsNow(ctx, tenantID, who, identity.RoleGuest, func(row *identity.TenantMembership) {
					row.EndCountsFromMs = ruleNow
					row.EndsAtMs = ruleNow + int64(rule.GuestsEndAfterDays)*ruleDay
				})
			})
		}
	}
	for name, acceptedFirst := range map[string]bool{
		"an invitation is accepted, and a save waits for it": true, "a save, and an invitation waits for it": false,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newRuleBench(t, ruleConns)
			byAlice, acme, alice := b.acme(ctx, t)
			b.keeps(ctx, t, acme, rulePast(alice), func(rule *identity.TenantRule) { rule.GuestsEndAfterDays = 10 })
			erin := b.human(ctx, t, "erin", "erin@example.com")
			saving := b.wants(ctx, t, acme, ruleSet(func(rule *identity.TenantRule) { rule.GuestsEndAfterDays = 30 }))
			save := func(ctx context.Context) error {
				_, err := b.SetRule(identity.WithCaller(ctx, identity.CallerOf(byAlice)), saving)
				return err
			}
			first, second := accept(b, acme, erin), save
			if !acceptedFirst {
				first, second = second, first
			}
			require.NoError(t, b.meanwhile(ctx, t, first, second))
			assert.Equal(t, ruleNow+30*ruleDay, b.place(ctx, t, acme, erin).EndsAtMs)
		})
	}
}

func TestServiceDecide(t *testing.T) {
	t.Parallel()

	t.Run("the refusals, one after the other, and nothing written by any", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		bob := b.belongs(ctx, t, acme, "bob", identity.RoleOwner, door.HeldPasskey)
		carol := b.belongs(ctx, t, acme, "carol", identity.RoleAdmin, door.HeldPasskey)
		b.keeps(ctx, t, acme, rulePast(alice), func(rule *identity.TenantRule) {
			rule.AdminsMayChange = keeping(ruleFields(), func(name string) bool { return name != "password_min_length" })
		})
		b.signsIn(ctx, t, acme, "draft", "")
		// This saving is wrong in every way there is. One thing after the other is put right, and the next is what is said.
		saving := b.wants(ctx, t, acme, rulePassword(12), func(s *Saving) {
			s.ExpectedVersion = 9
			s.Rule.Members = ruleRaw(`{"ways":["company"],"providers":["google"]}`)
			s.Rule.Guests = ruleRaw(`{"providers":["elsewhere"]}`)
			s.SetAdminsMayChange, s.AdminsMayChange = true, []string{"members.mood"}
			s.SetBreakGlass, s.BreakGlass = true, ruleIDs(carol)
		})
		for _, step := range []struct {
			code   connect.Code
			reason refusal.Reason
			says   string
			mend   func()
		}{
			{connect.CodeAborted, refusal.RuleStale, "read it again", func() { saving.ExpectedVersion = 1 }},
			{
				connect.CodePermissionDenied, refusal.RuleFieldFixed, "may change password_min_length",
				func() { saving.Rule.PasswordMinLength = 0 },
			},
			{
				connect.CodeInvalidArgument, refusal.RuleInvalid, "members.providers must be empty",
				func() { saving.Rule.Members = ruleRaw(`{"ways":["company"]}`) },
			},
			{
				connect.CodeInvalidArgument, refusal.RuleInvalid, "guests.providers has a provider",
				func() { saving.Rule.Guests = ruleRaw(`{}`) },
			},
			{
				connect.CodeInvalidArgument, refusal.RuleInvalid, "admins_may_change must name fields",
				func() { saving.SetAdminsMayChange = false },
			},
			{ // The sign-in that is a draft signs nobody in.
				connect.CodeFailedPrecondition, refusal.RuleNeedsConnection, "turn on a sign-in",
				func() { b.signsIn(ctx, t, acme, signInOn, "") },
			},
			{
				connect.CodeFailedPrecondition, refusal.RuleBreakGlassNotOwner, "must name active owners",
				func() { saving.BreakGlass = ruleIDs(alice) },
			},
			{
				connect.CodeFailedPrecondition, refusal.RuleNeedsBreakGlass, "two steps of their own",
				func() { saving.BreakGlass = ruleIDs(alice, bob) },
			},
			{
				connect.CodeFailedPrecondition, refusal.RuleCallerShutOut, "prove what this rule asks for",
				func() { b.proves(ctx, t, alice, identity.WayCompany) },
			},
		} {
			before := b.everything(ctx, t)
			_, err := b.decides(byAlice, saving)
			ruleRefused(t, err, step.code, step.reason, step.says)
			assert.Equal(t, before, b.everything(ctx, t), step.says)
			step.mend()
		}

		before := b.everything(ctx, t)
		c, err := b.decides(byAlice, saving)
		require.NoError(t, err)
		assert.Equal(t, []string{"members.ways"}, c.fields)
		assert.Equal(t, []string{"break_glass_user_ids"}, c.lists)
		assert.False(t, c.same)
		assert.Equal(t, before, b.everything(ctx, t))
		b.quiet(t)
	})

	t.Run("the same for a try and for a save", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t, door.HeldPasskey)
		b.proves(ctx, t, alice, identity.WayPasskey)
		beta := b.company(ctx, t, "beta")
		bob := b.belongs(ctx, t, acme, "bob", identity.RoleMember)
		b.joins(ctx, t, beta, bob, identity.RoleGuest)
		b.keeps(ctx, t, acme, rulePast(alice), func(rule *identity.TenantRule) { rule.AttachedPhonesAllowed = true })
		b.attaches(ctx, t, acme, bob, identity.KindPhone, "+15550100")
		saving := b.wants(ctx, t, acme, ruleSet(ruleMembers(`{"two_steps":true}`), func(rule *identity.TenantRule) {
			rule.AttachedPhonesAllowed, rule.GuestsElsewhere = false, identity.GuestsElsewhereNowhere
		}))
		save, err := b.decides(byAlice, saving)
		require.NoError(t, err)
		saving.TryOnly = true
		try, err := b.decides(byAlice, saving)
		require.NoError(t, err)
		assert.Equal(t, save, try)
		assert.Equal(t, ShutOut{Members: 1, Used: 1, Attached: 1}, try.shutOut)
		assert.Equal(t, ruleIDs(bob), try.newly)
		require.Len(t, try.pause, 1)
		assert.Equal(t, beta, try.pause[0].TenantID)
		assert.Empty(t, try.restore)
	})

	t.Run("by staff", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		_, acme, alice := b.acme(ctx, t)
		b.belongs(ctx, t, acme, "bob", identity.RoleMember, door.HeldPasskey)
		b.keeps(ctx, t, acme, rulePast(alice), func(rule *identity.TenantRule) { rule.AdminsMayChange = []string{} })
		c, err := b.decides(ruleStaff(ctx), b.wants(ctx, t, acme, rulePassword(12)))
		require.NoError(t, err, "what the company's admins may not change")
		assert.Equal(t, []string{"password_min_length"}, c.fields)

		silent := identity.WithCaller(ctx, identity.Caller{UserID: "staff", Staff: true})
		_, err = b.decides(silent, b.wants(ctx, t, acme, rulePassword(12)))
		ruleRefused(t, err, connect.CodeInvalidArgument, refusal.TenantReasonInvalid, "reason is required")

		_, err = b.decides(ruleStaff(ctx), b.wants(ctx, t, acme, ruleSet(ruleMembers(`{"ways":["passkey"]}`))))
		ruleRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleNoOwnerLeft, "no owner")
	})

	t.Run("by an owner who came in past the rule", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		group := ruleGroup(ctx, "sales", acme)
		added, err := b.d.Groups.Add(ctx, group)
		require.NoError(t, err)
		require.True(t, added)
		sales := func(asks string) func(*identity.TenantRule) {
			return func(rule *identity.TenantRule) {
				rule.Groups = ruleRaw(`[{"group_id":"` + group.ID + `","rule":` + asks + `}]`)
			}
		}
		b.keeps(ctx, t, acme, rulePast(alice), ruleMembers(`{"ways":["passkey"]}`), sales(`{"ways":["passkey"]}`))
		caller := identity.CallerOf(byAlice)
		caller.Claims.BreakGlass = true
		past := identity.WithCaller(ctx, caller)
		repaired := ruleSet(ruleMembers(`{"ways":["email_code","passkey"]}`), sales(`{"ways":["email_code","passkey"]}`))
		before := b.everything(ctx, t)
		for field, also := range map[string]func(*Saving){
			"guests_allowed": ruleSet(func(rule *identity.TenantRule) { rule.GuestsAllowed = !rule.GuestsAllowed }),
			"members.takes_other_tenants_steps": ruleSet(
				ruleMembers(`{"ways":["email_code","passkey"],"takes_other_tenants_steps":true}`)),
			"ours":                  ruleSet(func(rule *identity.TenantRule) { rule.Ours = ruleRaw(`{"ways":["email_code"]}`) }),
			"groups":                ruleSet(func(rule *identity.TenantRule) { rule.Groups = nil }),
			"break_glass_user_ids":  func(s *Saving) { s.SetBreakGlass, s.BreakGlass = true, nil },
			"admins_may_change":     func(s *Saving) { s.SetAdminsMayChange, s.AdminsMayChange = true, []string{"guests_allowed"} },
			"app_passwords_allowed": ruleSet(func(rule *identity.TenantRule) { rule.AppPasswordsAllowed = !rule.AppPasswordsAllowed }),
		} {
			for _, only := range []func(*Saving){ruleTry, func(*Saving) {}} {
				_, err := b.SetRule(past, b.wants(ctx, t, acme, repaired, also, only))
				ruleRefused(t, err, connect.CodePermissionDenied, refusal.CallerByGlass, field+" is not that")
			}
		}
		assert.Equal(t, before, b.everything(ctx, t), "a refusal is no try")
		b.quiet(t)

		saved, err := b.SetRule(past, b.wants(ctx, t, acme, repaired))
		require.NoError(t, err)
		assert.True(t, saved.Saved)
		assert.Equal(t, int64(2), saved.Rule.Version)
		_, wrote := b.events.taken()
		require.NotEmpty(t, wrote)
		assert.Contains(t, wrote[0].Details, `"fields":["groups.ways","members.ways"]`)
	})

	t.Run("somebody who has no place there", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		_, acme, _ := b.acme(ctx, t)
		erin := b.human(ctx, t, "erin", "erin@example.com")
		_, err := b.decides(ruleBy(ctx, erin), b.wants(ctx, t, acme, rulePassword(12)))
		assert.ErrorContains(t, err, "has no place in the company")
	})

	t.Run("a company nobody has heard of", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, _, _ := b.acme(ctx, t)
		_, err := b.decides(byAlice, b.wants(ctx, t, "nowhere", rulePassword(12)))
		ruleRefused(t, err, connect.CodeNotFound, refusal.TenantUnknown, "no company")
	})

	t.Run("numbers and words that no door has", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, _ := b.acme(ctx, t)
		for sent, says := range map[string]string{
			`{"idle_seconds":-600}`:        "members.idle_seconds",
			`{"again_after_seconds":-600}`: "members.again_after_seconds",
			`{"address":"later"}`:          "members.address",
		} {
			_, err := b.decides(byAlice, b.wants(ctx, t, acme, ruleSet(ruleMembers(sent))))
			ruleSaid(t, err, says)
		}
	})

	t.Run("groups, for those who may use programs", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, _ := b.acme(ctx, t)
		has := func(name, tenantID string) string {
			group := ruleGroup(ctx, name, tenantID)
			added, err := b.d.Groups.Add(ctx, group)
			require.NoError(t, err)
			require.True(t, added)
			return group.ID
		}
		sales, legal, theirs, everybody := has("sales", acme), has("legal", acme), has("theirs", b.company(ctx, t, "beta")), has("everybody", "")
		of := func(groupIDs ...string) Saving {
			rule, err := b.Of(ctx, acme)
			require.NoError(t, err)
			doors, err := ReadDoors(rule)
			require.NoError(t, err)
			doors.Programs = &identity.ProgramRule{Allowed: identity.ProgramsAny, GroupIDs: groupIDs}
			return b.wants(ctx, t, acme, ruleSet(func(next *identity.TenantRule) {
				*next, err = WithDoors(*next, doors)
				require.NoError(t, err)
			}))
		}
		for name, groupIDs := range map[string][]string{
			"one there is not": {sales, "later"}, "another company's": {sales, theirs}, "the project's": {everybody},
		} {
			_, err := b.decides(byAlice, of(groupIDs...))
			require.Error(t, err, name)
			ruleSaid(t, err, "programs.group_ids must name groups of the company")
		}
		rule, _ := b.applies(byAlice, t, of(sales, legal))
		doors, err := ReadDoors(rule)
		require.NoError(t, err)
		assert.Equal(t, []string{legal, sales}, doors.Programs.GroupIDs)

		gone, err := b.d.Groups.Delete(ctx, legal)
		require.NoError(t, err)
		require.True(t, gone)
		c, err := b.decides(byAlice, of(legal))
		require.NoError(t, err, "one that is deleted by now may stay, or an empty list would let in everybody")
		assert.Equal(t, []string{"programs.group_ids"}, c.fields)
	})

	t.Run("what the project allows no more, and nobody touches", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		b.keeps(ctx, t, acme, rulePast(alice), ruleMembers(`{"ways":["email_code","phone_code"],"providers":[]}`))
		b.projects.change = func(ways *identity.ProjectWays) { ways.Allowed = ruleWays(ruleWithout(identity.WayPhoneCode)).Allowed }
		c, err := b.decides(byAlice, b.wants(ctx, t, acme, rulePassword(12)))
		require.NoError(t, err)
		assert.Equal(t, []string{"password_min_length"}, c.fields)
		_, err = b.decides(byAlice, b.wants(ctx, t, acme, ruleSet(ruleMembers(`{"ways":["email_code","phone_code","password"]}`))))
		ruleSaid(t, err, "members.ways has a way that this product does not allow")
	})

	t.Run("by the settings the project has once they are held", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, _ := b.acme(ctx, t)
		b.projects.change = func(ways *identity.ProjectWays) { ways.Allowed = []string{identity.WayEmailCode} }
		_, err := b.decides(byAlice, b.wants(ctx, t, acme, ruleSet(ruleMembers(`{"ways":["email_code","passkey"]}`))))
		ruleSaid(t, err, "members.ways has a way that this product does not allow")
	})
}

func TestServiceLockAll(t *testing.T) {
	t.Parallel()
	elsewhere := func(word string, tenantIDs ...string) identity.TenantRule {
		return ruleOf(func(rule *identity.TenantRule) { rule.GuestsElsewhere, rule.GuestsElsewhereTenantIDs = word, tenantIDs })
	}
	nowhere := elsewhere(identity.GuestsElsewhereNowhere)
	// free is the companies and people that nobody holds.
	free := func(ctx context.Context, t *testing.T, b *ruleBench) []string {
		t.Helper()
		return slices.Concat(
			b.reads(ctx, t, `SELECT name FROM tenants WHERE project_id = $1 ORDER BY name FOR UPDATE SKIP LOCKED`),
			b.reads(ctx, t, `SELECT name FROM users WHERE project_id = $1 ORDER BY name FOR UPDATE SKIP LOCKED`),
		)
	}
	// held locks what a rule of a company changes, and returns the places elsewhere and who is free meanwhile.
	held := func(ctx context.Context, t *testing.T, b *ruleBench, tenantID string, rule identity.TenantRule) (places []store.PlaceElsewhere, others []string) {
		t.Helper()
		require.NoError(t, b.db.InTx(ctx, func(inside context.Context) (err error) {
			places, err = b.lockAll(inside, tenantID, rule)
			others = free(ctx, t, b)
			return err
		}))
		return places, others
	}

	t.Run("nobody uses its addresses elsewhere", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t, ruleConns)
		_, acme, _ := b.acme(ctx, t)
		b.company(ctx, t, "beta")
		places, others := held(ctx, t, b, acme, nowhere)
		assert.Empty(t, places)
		assert.Equal(t, []string{"beta", "alice"}, others)
	})

	t.Run("two companies, and one place paused by its rule", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t, ruleConns)
		_, acme, _ := b.acme(ctx, t)
		beta, gamma := b.company(ctx, t, "beta"), b.company(ctx, t, "gamma")
		b.company(ctx, t, "delta")
		bob, carol := b.human(ctx, t, "bob", "bob@acme.example"), b.human(ctx, t, "carol", "carol@acme.example")
		b.joins(ctx, t, beta, bob, identity.RoleGuest)
		b.joins(ctx, t, gamma, carol, identity.RoleGuest, func(row *identity.TenantMembership) {
			row.Status, row.PausedReason = identity.PlacePaused, identity.PausedNotTaken
		})
		for name, test := range map[string]struct {
			rule   identity.TenantRule
			others []string
		}{
			"a rule that pauses the one": {nowhere, []string{"delta", "gamma", "alice", "carol"}},
			"a rule that brings back the other": {
				elsewhere(identity.GuestsElsewhereAnywhere), []string{"beta", "delta", "alice", "bob"},
			},
			"a rule that does both": {elsewhere(identity.GuestsElsewhereNamed, gamma), []string{"delta", "alice"}},
			"a rule that leaves both as they are": {
				elsewhere(identity.GuestsElsewhereNamed, beta), []string{"beta", "delta", "gamma", "alice", "bob", "carol"},
			},
		} {
			places, others := held(ctx, t, b, acme, test.rule)
			require.Len(t, places, 2, name)
			assert.Equal(t, []string{beta, gamma}, []string{places[0].TenantID, places[1].TenantID}, name)
			assert.Equal(t, test.others, others, name)
		}
	})

	t.Run("a saving that is about something else holds nobody who uses its addresses elsewhere", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t, ruleConns)
		byAlice, acme, _ := b.acme(ctx, t)
		b.joins(ctx, t, b.company(ctx, t, "beta"), b.human(ctx, t, "bob", "bob@acme.example"), identity.RoleGuest)
		saving := b.wants(ctx, t, acme, rulePassword(12))
		require.NoError(t, b.db.InTx(byAlice, func(inside context.Context) error {
			c, err := b.decide(inside, saving)
			assert.Equal(t, 1, c.shutOut.Used)
			assert.Equal(t, []string{"beta", "alice", "bob"}, free(ctx, t, b))
			return err
		}))
	})

	for name, known := range map[string]bool{
		"somebody new begins to between the two reads": false, "somebody it holds begins to at another company": true,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newRuleBench(t, ruleConns)
			_, acme, _ := b.acme(ctx, t)
			beta, gamma := b.company(ctx, t, "beta"), b.company(ctx, t, "gamma")
			bob := b.human(ctx, t, "bob", "bob@acme.example")
			if known {
				b.joins(ctx, t, gamma, bob, identity.RoleGuest)
			}
			b.people.meanwhile = func() error { return b.joinsNow(ctx, beta, bob, identity.RoleGuest) }
			lock := func(ctx context.Context) error { _, err := b.lockAll(ctx, acme, nowhere); return err }
			ruleRefused(t, b.db.InTx(ctx, lock), connect.CodeAborted, refusal.TenantChangedMeanwhile, "try again")
			assert.NoError(t, b.db.InTx(ctx, lock), "sent again")
		})
	}

	t.Run("somebody new begins to between the two reads, and the rule lets them", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t, ruleConns)
		_, acme, _ := b.acme(ctx, t)
		beta, bob := b.company(ctx, t, "beta"), b.human(ctx, t, "bob", "bob@acme.example")
		b.people.meanwhile = func() error { return b.joinsNow(ctx, beta, bob, identity.RoleGuest) }
		places, others := held(ctx, t, b, acme, elsewhere(identity.GuestsElsewhereAnywhere))
		assert.Len(t, places, 1)
		assert.Equal(t, []string{"beta", "alice", "bob"}, others)
	})

	t.Run("two companies at once, each with somebody at the other", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t, ruleConns)
		acme, beta := b.company(ctx, t, "acme", "acme.example"), b.company(ctx, t, "beta", "beta.example")
		b.joins(ctx, t, beta, b.human(ctx, t, "bob", "bob@acme.example"), identity.RoleGuest)
		b.joins(ctx, t, acme, b.human(ctx, t, "carol", "carol@beta.example"), identity.RoleGuest)
		lock := func(tenantID string) func() error {
			return func() error {
				return b.db.InTx(ctx, func(ctx context.Context) error { _, err := b.lockAll(ctx, tenantID, nowhere); return err })
			}
		}
		for range 10 {
			assert.Equal(t, []error{nil, nil}, ruleAtOnce(lock(acme), lock(beta)))
		}
	})
}

func TestNextRule(t *testing.T) {
	t.Parallel()
	was := ruleOf(func(rule *identity.TenantRule) {
		rule.ProjectID, rule.Version, rule.UpdatedBy, rule.UpdatedAtMs = "project", 3, "alice", 5000
		rule.BreakGlassUserIDs, rule.AdminsMayChange = []string{"alice"}, []string{"members"}
	})
	sent := identity.TenantRule{
		ProjectID: "another", TenantID: "beta", Version: 9, UpdatedBy: "mallory", UpdatedAtMs: 9000,
		Members: ruleRaw(`{"two_steps":true}`), PasswordMinLength: 12,
		BreakGlassUserIDs: []string{"mallory"}, AdminsMayChange: []string{"guests"},
	}
	for name, test := range map[string]struct {
		saving          Saving
		past, mayChange []string
	}{
		"neither list, and those inside the rule are not read": {
			saving: Saving{BreakGlass: []string{"bob"}, AdminsMayChange: []string{"ours"}},
			past:   []string{"alice"}, mayChange: []string{"members"},
		},
		"who may come in past it": {
			saving: Saving{SetBreakGlass: true, BreakGlass: []string{"bob"}}, past: []string{"bob"}, mayChange: []string{"members"},
		},
		"what admins may change": {
			saving: Saving{SetAdminsMayChange: true, AdminsMayChange: []string{"ours"}},
			past:   []string{"alice"}, mayChange: []string{"ours"},
		},
		"both, and both empty": {saving: Saving{SetBreakGlass: true, SetAdminsMayChange: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test.saving.Rule = sent
			want := identity.TenantRule{
				ProjectID: "project", TenantID: "acme", Version: 3, UpdatedBy: "alice", UpdatedAtMs: 5000,
				Members: ruleRaw(`{"two_steps":true}`), PasswordMinLength: 12,
				BreakGlassUserIDs: test.past, AdminsMayChange: test.mayChange,
			}
			assert.Equal(t, want, nextRule(was, test.saving))
		})
	}
}

func TestServiceMustPass(t *testing.T) {
	t.Parallel()
	const first = "prove what this rule asks for first"
	add := func(way string) identity.Need { return identity.Need{Way: way, Add: true} }
	for name, test := range map[string]struct {
		address     string
		has, proves []string
		network     string
		holds       string
		next        string
		says        string
		missing     func(alice ruleHuman) identity.Missing
	}{
		"they pass": {proves: []string{identity.WayEmailCode}, next: `{"again_after_seconds":300}`},
		"one of two steps, and they have a passkey": {
			has: []string{door.HeldPasskey}, proves: []string{identity.WayEmailCode}, next: `{"two_steps":true}`, says: first,
			missing: func(ruleHuman) identity.Missing { return identity.Missing{{{Way: identity.WayPasskey}}} },
		},
		"one of two steps, and they have none that would be the other": {
			proves: []string{identity.WayEmailCode}, next: `{"two_steps":true}`, says: first,
			missing: func(ruleHuman) identity.Missing {
				return identity.Missing{{add(identity.WayPasskey), add(identity.WayAuthenticator)}}
			},
		},
		"an owner who came in past the rule, by a way the new one takes": {
			proves: []string{identity.WayEmailCode}, holds: `{"ways":["company"]}`, next: `{"ways":["email_code"]}`,
		},
		"an owner who came in past the rule, by a way the new one does not take": {
			has: []string{door.HeldPasskey}, proves: []string{identity.WayPasskey},
			holds: `{"ways":["company"]}`, next: `{"ways":["email_code"]}`, says: first,
			missing: func(alice ruleHuman) identity.Missing {
				return identity.Missing{{{Way: identity.WayEmailCode, IdentifierID: alice.Address.ID}}}
			},
		},
		"its network": {
			proves: []string{identity.WayEmailCode}, network: "203.0.113.7", next: `{"networks":["203.0.113.0/24"]}`,
		},
		"another network": {
			proves: []string{identity.WayEmailCode}, network: "198.51.100.7", next: `{"networks":["203.0.113.0/24"]}`,
			says: "you are not on a network this rule takes",
		},
		"a personal address where one of the company's is asked for": {
			address: "alice@example.com", proves: []string{identity.WayEmailCode}, next: `{"address":"on_our_domains"}`,
			says: "does not take the address you belong to the company by",
		},
		"nothing they have is taken": {
			proves: []string{identity.WayEmailCode}, next: `{"ways":["phone_code"]}`, says: "you could not come in under this rule",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newRuleBench(t)
			acme := b.company(ctx, t, "acme", "acme.example")
			if test.address == "" {
				test.address = "alice@acme.example"
			}
			alice := b.human(ctx, t, "alice", test.address, test.has...)
			b.joins(ctx, t, acme, alice, identity.RoleOwner)
			b.proves(ctx, t, alice, test.proves...)
			if test.holds != "" {
				b.keeps(ctx, t, acme, rulePast(alice), ruleMembers(test.holds))
			}
			next, err := b.Of(ctx, acme)
			require.NoError(t, err)
			next.Members = ruleRaw(test.next)
			caller := identity.CallerOf(ruleBy(ctx, alice))
			caller.Network = test.network

			err = b.mustPass(identity.WithCaller(ctx, caller), next, nil)
			if test.says == "" {
				require.NoError(t, err)
				return
			}
			ruleRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleCallerShutOut, test.says)
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused)
			if test.missing == nil {
				assert.Empty(t, refused.Missing, "nothing they could prove would help")
				return
			}
			assert.Equal(t, test.missing(alice), refused.Missing)
		})
	}
}

func TestServiceApply(t *testing.T) {
	t.Parallel()

	t.Run("the version goes up by one, and the change is told and written down once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		b.keeps(ctx, t, acme, rulePast(alice))
		rule, out := b.applies(byAlice, t, b.wants(ctx, t, acme, rulePassword(12)))
		assert.Zero(t, out)
		assert.Equal(t, int64(2), rule.Version)
		assert.Equal(t, alice.ID, rule.UpdatedBy)
		assert.Equal(t, ruleNow, rule.UpdatedAtMs)
		holds, err := b.Of(ctx, acme)
		require.NoError(t, err)
		assert.Equal(t, rulePlain(t, rule), rulePlain(t, holds))
		told, wrote := b.events.taken()
		assert.Equal(t, []identity.Event{{Type: "rule.changed", TenantID: acme, UserID: alice.ID}}, told)
		require.Len(t, wrote, 1)
		assert.Equal(t, ruleWrote{"rule_changed", acme, alice.ID, acme, wrote[0].Details}, wrote[0])
		assert.Empty(t, b.teller.taken())
		assert.Empty(t, b.apps.taken(), "a password's length lets nobody in or out")
	})

	t.Run("phones are taken no more", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		beta := b.company(ctx, t, "beta")
		bob := b.belongs(ctx, t, acme, "bob", identity.RoleMember)
		b.keeps(ctx, t, acme, rulePast(alice), func(rule *identity.TenantRule) {
			rule.AttachedPhonesAllowed, rule.AttachedAddressesAllowed = true, true
		})
		b.attaches(ctx, t, acme, bob, identity.KindPhone, "+15550100")
		b.attaches(ctx, t, acme, alice, identity.KindPhone, "+15550101")
		b.attaches(ctx, t, acme, bob, identity.KindEmail, "bob@example.com")
		b.attaches(ctx, t, beta, bob, identity.KindPhone, "+15550100")
		_, out := b.applies(byAlice, t, b.wants(ctx, t, acme, ruleSet(func(rule *identity.TenantRule) { rule.AttachedPhonesAllowed = false })))
		assert.Equal(t, ShutOut{Attached: 2}, out)
		assert.Equal(t, []string{"bob@example.com"}, b.attached(ctx, t, acme))
		assert.Equal(t, []string{"+15550100"}, b.attached(ctx, t, beta), "another company's stay")
	})

	t.Run("app passwords are taken no more", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		b.keeps(ctx, t, acme, rulePast(alice), func(rule *identity.TenantRule) { rule.AppPasswordsAllowed = true })
		b.hasAppPassword(ctx, t, alice.Address, "at work")
		b.hasAppPassword(ctx, t, b.address(ctx, t, alice, "alice@example.com"), "at home")
		b.applies(byAlice, t, b.wants(ctx, t, acme, ruleSet(func(rule *identity.TenantRule) { rule.AppPasswordsAllowed = false })))
		assert.Equal(t, []string{"at home"}, b.appPasswords(ctx, t))
	})

	t.Run("guests have another number of days", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		b.keeps(ctx, t, acme, rulePast(alice), func(rule *identity.TenantRule) { rule.GuestsEndAfterDays = 10 })
		erin, fay := b.human(ctx, t, "erin", "erin@example.com"), b.human(ctx, t, "fay", "fay@example.com")
		b.joins(ctx, t, acme, erin, identity.RoleGuest, func(row *identity.TenantMembership) {
			row.EndCountsFromMs, row.EndsAtMs = ruleNow-5*ruleDay, ruleNow+5*ruleDay
		})
		b.joins(ctx, t, acme, fay, identity.RoleGuest, func(row *identity.TenantMembership) { row.EndsAtMs = ruleNow + 7*ruleDay })
		b.applies(byAlice, t, b.wants(ctx, t, acme, ruleSet(func(rule *identity.TenantRule) { rule.GuestsEndAfterDays = 30 })))
		assert.Equal(t, ruleNow+25*ruleDay, b.place(ctx, t, acme, erin).EndsAtMs)
		assert.Equal(t, ruleNow+7*ruleDay, b.place(ctx, t, acme, fay).EndsAtMs, "an end somebody set by hand stays")
	})

	t.Run("an owner is named to come in past the rule", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		bob := b.belongs(ctx, t, acme, "bob", identity.RoleOwner)
		b.keeps(ctx, t, acme, rulePast(alice))
		rule, _ := b.applies(byAlice, t, b.wants(ctx, t, acme, func(s *Saving) { s.SetBreakGlass, s.BreakGlass = true, ruleIDs(bob, alice) }))
		assert.Equal(t, ruleIDs(alice, bob), rule.BreakGlassUserIDs)
		told, _ := b.events.taken()
		assert.Equal(t, []identity.Event{
			{Type: "rule.changed", TenantID: acme, UserID: alice.ID}, {Type: "break_glass.named", TenantID: acme, UserID: bob.ID},
		}, told)
		assert.Empty(t, b.apps.taken())
	})

	t.Run("a door changes, and whoever it shuts out hears it once", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t, door.HeldPasskey)
		b.proves(ctx, t, alice, identity.WayPasskey)
		bob, carol := b.belongs(ctx, t, acme, "bob", identity.RoleMember), b.belongs(ctx, t, acme, "carol", identity.RoleAdmin)
		b.joins(ctx, t, acme, b.human(ctx, t, "dave", ""), identity.RoleMember)
		_, out := b.applies(byAlice, t, b.wants(ctx, t, acme, ruleSet(ruleMembers(`{"two_steps":true}`))))
		assert.Equal(t, ShutOut{Members: 3}, out)
		letters := b.teller.taken()
		require.Len(t, letters, 2, "dave had no way in before either")
		about := identity.Told{ProjectID: identity.ProjectOf(ctx).ID, EventID: letters[0].About.EventID, TenantID: acme}
		assert.NotEmpty(t, about.EventID)
		for i, who := range []ruleHuman{bob, carol} {
			about.UserID = who.ID
			assert.Equal(t, ruleLetter{"door_closed", about}, letters[i])
		}
		assert.Equal(t, []ruleEnded{{identity.Which{ProjectID: identity.ProjectOf(ctx).ID, TenantID: acme}, "rule_changed"}}, b.apps.taken())
	})

	t.Run("by staff, and the company is told that too", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		_, acme, _ := b.acme(ctx, t)
		b.applies(ruleStaff(ctx), t, b.wants(ctx, t, acme, rulePassword(12)))
		told, wrote := b.events.taken()
		assert.Equal(t, []identity.Event{{Type: "rule.changed", TenantID: acme, UserID: "staff"}}, told)
		require.Len(t, wrote, 2)
		assert.Equal(t, "rule_changed", wrote[0].What)
		assert.JSONEq(t, `{"what":"rule_changed","reason":"they called us"}`, wrote[1].Details)
		assert.Equal(t, ruleWrote{"staff_change", acme, "staff", acme, wrote[1].Details}, wrote[1])
	})

	t.Run("a rule that is another one by then", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		byAlice, acme, alice := b.acme(ctx, t)
		b.keeps(ctx, t, acme, rulePast(alice))
		c, err := b.decides(byAlice, b.wants(ctx, t, acme, rulePassword(12)))
		require.NoError(t, err)
		b.applies(byAlice, t, b.wants(ctx, t, acme, rulePassword(14)))
		err = b.db.InTx(byAlice, func(ctx context.Context) error { _, _, err := b.apply(ctx, c); return err })
		ruleRefused(t, err, connect.CodeAborted, refusal.RuleStale, "read it again")
	})

	t.Run("one part of it fails, and everything is as it was", func(t *testing.T) {
		t.Parallel()
		b, ctx := newRuleBench(t)
		_, acme, alice := b.acme(ctx, t, door.HeldPasskey)
		beta, gamma := b.company(ctx, t, "beta"), b.company(ctx, t, "gamma")
		bob := b.belongs(ctx, t, acme, "bob", identity.RoleOwner)
		b.keeps(ctx, t, acme, rulePast(alice), func(rule *identity.TenantRule) {
			rule.AttachedPhonesAllowed, rule.AppPasswordsAllowed, rule.GuestsEndAfterDays = true, true, 10
			rule.GuestsElsewhere, rule.GuestsElsewhereTenantIDs = identity.GuestsElsewhereNamed, []string{beta}
		})
		b.attaches(ctx, t, acme, bob, identity.KindPhone, "+15550100")
		b.hasAppPassword(ctx, t, bob.Address, "at work")
		b.joins(ctx, t, acme, b.human(ctx, t, "erin", "erin@example.com"), identity.RoleGuest, func(row *identity.TenantMembership) {
			row.EndCountsFromMs, row.EndsAtMs = ruleNow, ruleNow+10*ruleDay
		})
		b.joins(ctx, t, beta, b.human(ctx, t, "carol", "carol@acme.example"), identity.RoleGuest)
		b.joins(ctx, t, gamma, b.human(ctx, t, "dave", "dave@acme.example"), identity.RoleGuest, func(row *identity.TenantMembership) {
			row.Status, row.PausedReason = identity.PlacePaused, identity.PausedNotTaken
		})
		saving := b.wants(ctx, t, acme, ruleSet(ruleMembers(`{"two_steps":true}`), func(rule *identity.TenantRule) {
			rule.AttachedPhonesAllowed, rule.AppPasswordsAllowed, rule.GuestsEndAfterDays = false, false, 30
			rule.GuestsElsewhereTenantIDs = []string{gamma}
		}), func(s *Saving) { s.SetBreakGlass, s.BreakGlass = true, ruleIDs(alice, bob) })

		before := b.everything(ctx, t)
		for _, at := range []string{
			"drop", "end_passwords", "guests_end", "end_apps", "pause", "restore", "rule.shuts_out", "rule.changed",
			"break_glass.named", "door_closed", "rule_changed", "staff_change",
		} {
			b.faults.at = at
			got, err := b.SetRule(ruleStaff(ctx), saving)
			require.ErrorIs(t, err, errRuleFault, at)
			assert.Zero(t, got, at)
			assert.Equal(t, before, b.everything(ctx, t), at)
		}
		b.quiet(t)

		b.faults.at = ""
		got, err := b.SetRule(ruleStaff(ctx), saving)
		require.NoError(t, err)
		assert.Equal(t, ShutOut{Members: 1, Used: 2, Attached: 1}, got.ShutOut)
		assert.Equal(t, []string{
			"alice at acme: active", "bob at acme: active", "carol at beta: paused address_not_taken", "dave at gamma: active",
			"erin at acme: active",
		}, b.stands(ctx, t))
		assert.Empty(t, b.attached(ctx, t, acme))
		assert.Empty(t, b.appPasswords(ctx, t))
	})
}

func TestRuleLine(t *testing.T) {
	t.Parallel()
	c := change{
		was:    ruleOf(),
		next:   ruleOf(func(rule *identity.TenantRule) { rule.PasswordMinLength = 14 }),
		fields: []string{"password_min_length"}, lists: []string{"admins_may_change"},
		shutOut: ShutOut{Members: 1, Guests: 2, Others: 3, Tenants: 4, Used: 5, Attached: 6, NonHumans: 7},
	}
	const counts = `"fields":["password_min_length","admins_may_change"],"members_without_a_way":1,"guests_without_a_way":2,
		"others_without_a_way":3,"other_tenants":4,"addresses_used_elsewhere":5,"attached_removed":6,"non_human_without_a_way":7`
	for name, test := range map[string]struct {
		caller  identity.Caller
		what    string
		version int64
		want    string
	}{
		"a try, which has no version": {identity.Caller{UserID: "alice"}, ruleTried, 0, `{` + counts + `}`},
		"a save by staff": {identity.Caller{Staff: true, Reason: "they called us"}, ruleChanged, 3, `{"version":3,` + counts + `,
			"changes":[{"field":"password_min_length","was":0,"now":14}],"reason":"they called us"}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ruleLine(test.caller, test.what, c, test.version)
			require.NoError(t, err)
			assert.JSONEq(t, test.want, string(got.Details), "a try changed nothing, so it has no values")
			assert.Equal(t, identity.AuditEvent{EventType: test.what, TenantID: "acme", Target: "acme", Success: true, Details: got.Details}, got)
		})
	}
}

func TestServiceMoveElsewhere(t *testing.T) {
	t.Parallel()
	b, ctx := newRuleBench(t)
	_, acme, _ := b.acme(ctx, t)
	beta, gamma, delta := b.company(ctx, t, "beta"), b.company(ctx, t, "gamma"), b.company(ctx, t, "delta")
	for name, tenantID := range map[string]string{"bob": beta, "carol": beta, "dave": gamma, "erin": delta, "fay": gamma, "greta": gamma} {
		role := identity.RoleGuest
		if name == "erin" {
			role = identity.RoleOwner
		}
		b.joins(ctx, t, tenantID, b.human(ctx, t, name, name+"@acme.example"), role, func(row *identity.TenantMembership) {
			switch name {
			case "fay":
				row.Status, row.PausedReason = identity.PlacePaused, identity.PausedTakenBack
			case "greta":
				row.Status = identity.PlaceSuspended
			}
		})
	}
	before := b.stands(ctx, t)
	move := func(t *testing.T, elsewhere string, tenantIDs ...string) []identity.Event {
		t.Helper()
		c := change{next: ruleOf(func(rule *identity.TenantRule) {
			rule.TenantID, rule.GuestsElsewhere, rule.GuestsElsewhereTenantIDs = acme, elsewhere, tenantIDs
		})}
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
			places, err := b.lockAll(ctx, acme, c.next)
			if err != nil {
				return err
			}
			c.pause, c.restore = moves(places, c.next)
			return b.moveElsewhere(ctx, c)
		}))
		told, wrote := b.events.taken()
		assert.Empty(t, wrote)
		return told
	}
	nowhere := []string{
		"alice at acme: active", "bob at beta: paused address_not_taken", "carol at beta: paused address_not_taken",
		"dave at gamma: paused address_not_taken", "erin at delta: active", "fay at gamma: paused address_taken_back",
		"greta at gamma: suspended",
	}

	// Each company is told how many of its places are paused, and not whose nor by which company. Delta, whose last owner
	// stays, is told nothing.
	assert.Equal(t, []identity.Event{
		{Type: "rule.shuts_out", TenantID: beta, Count: 2}, {Type: "rule.shuts_out", TenantID: gamma, Count: 1},
	}, move(t, identity.GuestsElsewhereNowhere))
	assert.Equal(t, nowhere, b.stands(ctx, t))

	assert.Empty(t, move(t, identity.GuestsElsewhereNowhere), "what is paused already is not paused again")
	assert.Equal(t, nowhere, b.stands(ctx, t))

	assert.Empty(t, move(t, identity.GuestsElsewhereNamed, gamma, delta))
	assert.Contains(t, b.stands(ctx, t), "dave at gamma: active")
	assert.Contains(t, b.stands(ctx, t), "bob at beta: paused address_not_taken")

	assert.Empty(t, move(t, identity.GuestsElsewhereAnywhere))
	assert.Equal(t, before, b.stands(ctx, t), "those that were paused for the rule are back, and no others")
}

func TestServiceNoteTry(t *testing.T) {
	t.Parallel()
	b, ctx := newRuleBench(t, ruleConns)
	ctx = ruleProject(ruleStaff(ctx), func(ways *identity.ProjectWays) { ways.RuleTriesADay = 3 })
	acme, beta := b.company(ctx, t, "acme"), b.company(ctx, t, "beta")
	try := func(tenantID string) func() error {
		c := change{next: ruleOf(func(rule *identity.TenantRule) { rule.TenantID = tenantID }), fields: []string{"guests_allowed"}}
		return func() error { return b.noteTry(ctx, tenantID, c) }
	}
	lines := func(tenantID string) []string {
		return b.reads(ctx, t, `SELECT id FROM audit_events WHERE project_id = $1 AND tenant_id = $2 AND event_type = 'rule_tried'`, tenantID)
	}

	require.NoError(t, try(acme)())
	require.NoError(t, try(acme)())
	assert.Zero(t, b.logs.Len())
	assert.Len(t, lines(acme), 2)

	errs := ruleAtOnce(try(acme), try(acme))
	won := slices.IndexFunc(errs, func(err error) bool { return err == nil })
	require.GreaterOrEqual(t, won, 0, "%v", errs)
	ruleRefused(t, errs[1-won], connect.CodeResourceExhausted, refusal.RuleTriedTooOften, "as many rules as it can today")
	assert.Len(t, lines(acme), 3, "one that is refused is not written down")
	require.Equal(t, 1, b.logs.Len())
	warned := b.logs.All()[0]
	assert.Equal(t, "rule tries reached the day's limit", warned.Message)
	assert.Equal(t, map[string]any{"project_id": identity.ProjectOf(ctx).ID, "tenant_id": acme, "count": int64(3)}, warned.ContextMap())

	require.NoError(t, try(beta)(), "another company has its own number")

	b.clock.Add(ruleDay)
	ruleRefused(t, try(acme)(), connect.CodeResourceExhausted, refusal.RuleTriedTooOften, "today")
	b.clock.Add(1)
	require.NoError(t, try(acme)())
	assert.Len(t, lines(acme), 4)
}
