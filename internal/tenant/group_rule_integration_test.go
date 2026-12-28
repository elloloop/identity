package tenant

import (
	"context"
	"encoding/json"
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

// newGroupRuleCompany is a company whose rules a test saves: its app sessions are ended by the bench, which keeps why.
func newGroupRuleCompany(t *testing.T) (b *groupsCompany, byAlice context.Context, tenantID string, alice ruleHuman) {
	t.Helper()
	b, byAlice, tenantID, alice = newGroupsCompany(t)
	b.d.Apps = b.apps
	return b, byAlice, tenantID, alice
}

// groupRuleFor is the part for groups with one door for each of them: an id, what its door asks, and so on.
func groupRuleFor(t *testing.T, pairs ...string) string {
	t.Helper()
	require.Zero(t, len(pairs)%2, "each group has a door")
	rules := []door.GroupRule{}
	for pair := range slices.Chunk(pairs, 2) {
		rules = append(rules, door.GroupRule{GroupID: pair[0], Rule: ruleRaw(pair[1])})
	}
	text, err := json.Marshal(rules)
	require.NoError(t, err)
	return string(text)
}

// groupRuleLines are the lines of saved rules among those that were written.
func groupRuleLines(wrote []ruleWrote) []string {
	var details []string
	for _, line := range wrote {
		if line.What == ruleChanged {
			details = append(details, line.Details)
		}
	}
	return details
}

// groupRuleOf returns the part for groups of the rule a company has now, and its version.
func (b *groupsCompany) groupRuleOf(ctx context.Context, t *testing.T, tenantID string) (groups string, version int64) {
	t.Helper()
	rule, err := b.Of(ctx, tenantID)
	require.NoError(t, err)
	return string(rule.Groups), rule.Version
}

// asked is what the company's door asks of somebody in the session they have, as it is at their next call.
func (b *groupsCompany) asked(ctx context.Context, t *testing.T, tenantID string, who ruleHuman) identity.Missing {
	t.Helper()
	v, err := b.d.Visitors.OfSession(ctx, who.SID, tenantID)
	require.NoError(t, err)
	require.NotNil(t, v)
	return door.New().Company(*v)
}

// removes deletes a group as a company's directory does: the accounts are held by then, the rule gives way first, and
// the group goes in the same transaction.
func (b *groupsCompany) removes(ctx context.Context, tenantID, groupID string) error {
	return b.db.InTx(ctx, func(ctx context.Context) error {
		if err := b.GroupGone(ctx, tenantID, groupID); err != nil {
			return err
		}
		_, err := b.db.Exec(ctx, `DELETE FROM groups WHERE project_id = $1 AND tenant_id = $2 AND id = $3`,
			identity.ProjectOf(ctx).ID, tenantID, groupID)
		return err
	})
}

// TestARuleForAGroupIsTriedAndThenSaved holds that a try counts each person by the rule that would hold for them, that
// a save counts the same people, and what it writes down and tells.
func TestARuleForAGroupIsTriedAndThenSaved(t *testing.T) {
	t.Parallel()
	b, byAlice, acme, alice := newGroupRuleCompany(t)
	bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember)
	carol := b.belongs(byAlice, t, acme, "carol", identity.RoleMember)
	erin := b.belongs(byAlice, t, acme, "erin", identity.RoleGuest)
	dave := b.belongs(byAlice, t, acme, "dave", identity.RoleMember, door.HeldPassword, door.HeldAuthenticator)
	fay := b.belongs(byAlice, t, acme, "fay", identity.RoleMember)
	nurses := b.group(byAlice, t, acme, "Nurses", bob, carol, erin, dave)
	doctors := b.group(byAlice, t, acme, "Doctors", carol)

	const twoSteps = `{"two_steps":true}`
	strict := ruleSet(groupRuleKept(groupRuleFor(t, doctors, `{}`, nurses, twoSteps)))
	tried, err := b.SetRule(byAlice, b.wants(byAlice, t, acme, strict, ruleTry))
	require.NoError(t, err)
	assert.False(t, tried.Saved)
	assert.Equal(t, ShutOut{Members: 1, Guests: 1}, tried.ShutOut, "bob and erin; carol is a doctor first, dave has two steps, fay is a member")
	_, version := b.groupRuleOf(byAlice, t, acme)
	assert.Zero(t, version, "a try saves nothing")
	b.events.taken()

	held, err := b.SetRule(byAlice, b.wants(byAlice, t, acme, strict, func(saving *Saving) { saving.UnlessShutOut = true }))
	require.NoError(t, err)
	assert.False(t, held.Saved, "somebody in a group is somebody")
	b.events.taken()

	saved, err := b.SetRule(byAlice, b.wants(byAlice, t, acme, strict))
	require.NoError(t, err)
	assert.True(t, saved.Saved)
	assert.Equal(t, tried.ShutOut, saved.ShutOut)
	groups, version := b.groupRuleOf(byAlice, t, acme)
	assert.Equal(t, int64(1), version)
	doors, err := ReadDoors(ruleOf(groupRuleKept(groups)))
	require.NoError(t, err)
	assert.Equal(t, []string{doctors, nurses}, ruledGroups(doors.Groups), "in the order they were sent")

	told, wrote := b.events.taken()
	require.Len(t, told, 1)
	assert.Equal(t, identity.Event{Type: "rule.changed", TenantID: acme, UserID: alice.ID}, told[0])
	lines := groupRuleLines(wrote)
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"groups":[{"group_id":"`+doctors+`","what":"added"},{"group_id":"`+nurses+`","what":"added"}]`)
	assert.Equal(t, []ruleEnded{{identity.Which{ProjectID: identity.ProjectOf(byAlice).ID, TenantID: acme}, ruleChanged}}, b.apps.taken())
	var shutOut []string
	for _, letter := range b.teller.taken() {
		assert.Equal(t, "door_closed", letter.Kind)
		shutOut = append(shutOut, letter.About.UserID)
	}
	assert.ElementsMatch(t, ruleIDs(bob, erin), shutOut)

	// The order alone is another rule, and a line of its own.
	other := ruleSet(groupRuleKept(groupRuleFor(t, nurses, twoSteps, doctors, `{}`)))
	saved, err = b.SetRule(byAlice, b.wants(byAlice, t, acme, other))
	require.NoError(t, err)
	assert.Equal(t, 2, saved.ShutOut.Members, "carol is a nurse first now")
	_, wrote = b.events.taken()
	lines = groupRuleLines(wrote)
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0], `"fields":["groups"],"groups":[{"group_id":"`+nurses+`","what":"moved"},{"group_id":"`+doctors+`","what":"moved"}]`)
	letters := b.teller.taken()
	require.Len(t, letters, 1)
	assert.Equal(t, carol.ID, letters[0].About.UserID)

	again, err := b.SetRule(byAlice, b.wants(byAlice, t, acme, other))
	require.NoError(t, err)
	assert.True(t, again.Saved)
	assert.Equal(t, int64(2), again.Rule.Version, "the same rule again is the one there is")
	assert.NotContains(t, shutOut, fay.ID)
}

// TestARuleNamesGroupsOfTheCompanyAlone holds that no rule is for a group that is not there, another company's or the
// project's, and that the refusal says which place in the list is wrong.
func TestARuleNamesGroupsOfTheCompanyAlone(t *testing.T) {
	t.Parallel()
	b, byAlice, acme, _ := newGroupRuleCompany(t)
	beta := b.company(byAlice, t, "beta")
	nurses := b.group(byAlice, t, acme, "Nurses")
	for name, groupID := range map[string]string{
		"none there is":     identity.NewID(),
		"another company's": b.group(byAlice, t, beta, "Theirs"),
		"the project's":     b.group(byAlice, t, "", "Everybody"),
		"no id":             "no id",
	} {
		for _, only := range []func(*Saving){ruleTry, func(*Saving) {}} {
			_, err := b.SetRule(byAlice, b.wants(byAlice, t, acme, only,
				ruleSet(groupRuleKept(groupRuleFor(t, nurses, `{}`, groupID, `{}`)))))
			require.Error(t, err, name)
			ruleSaid(t, err, "groups[1].group_id must name a group of the company")
		}
	}
	b.quiet(t)

	_, err := b.SetRule(byAlice, b.wants(byAlice, t, acme, ruleSet(groupRuleKept(groupRuleFor(t, nurses, `{}`)))))
	require.NoError(t, err)
}

// TestTheWriterOfARuleIsInAGroup holds that whoever saves a rule is asked what the one for their group asks, also when
// today's rule names no group.
func TestTheWriterOfARuleIsInAGroup(t *testing.T) {
	t.Parallel()
	const byPasskey = `{"ways":["passkey"]}`

	t.Run("the rule for their group would shut them out", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupRuleCompany(t)
		nurses := b.group(byAlice, t, acme, "Nurses", alice)
		_, err := b.SetRule(byAlice, b.wants(byAlice, t, acme, ruleSet(groupRuleKept(groupRuleFor(t, nurses, byPasskey)))))
		ruleRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleCallerShutOut, "")
		b.quiet(t)
	})

	t.Run("it lets them in where the one for members does not", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupRuleCompany(t)
		nurses := b.group(byAlice, t, acme, "Nurses", alice)
		_, err := b.SetRule(byAlice, b.wants(byAlice, t, acme, ruleSet(ruleMembers(byPasskey), groupRuleKept(groupRuleFor(t, nurses, `{}`)))))
		require.NoError(t, err)

		_, err = b.SetRule(byAlice, b.wants(byAlice, t, acme, ruleSet(groupRuleKept(`[]`))))
		ruleRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleCallerShutOut, "")
	})
}

// TestWhoeverMovesComesUnderAnotherRule holds that what a session has proved is judged by the rule for the groups
// somebody is in at that moment: one who comes into a strict group is asked at their next call, and one who leaves it
// goes on without being asked again.
func TestWhoeverMovesComesUnderAnotherRule(t *testing.T) {
	t.Parallel()
	b, byAlice, acme, _ := newGroupsCompany(t)
	bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember, door.HeldPasskey)
	erin := b.belongs(byAlice, t, acme, "erin", identity.RoleGuest, door.HeldPasskey)
	nurses, doctors := b.group(byAlice, t, acme, "Nurses"), b.group(byAlice, t, acme, "Doctors", bob)
	b.keeps(byAlice, t, acme, groupRuleKept(groupRuleFor(t, nurses, `{"ways":["passkey"]}`, doctors, `{}`)))
	byPasskey := identity.Missing{{{Way: identity.WayPasskey}}}

	for _, who := range []ruleHuman{bob, erin} {
		b.proves(byAlice, t, who, identity.WayEmailCode)
		assert.Empty(t, b.asked(byAlice, t, acme, who))
		_, err := b.ChangeTenantGroupMembers(byAlice, acme, nurses, []string{who.ID}, nil)
		require.NoError(t, err)
		assert.Equal(t, byPasskey, b.asked(byAlice, t, acme, who), "a guest too")
		assert.Equal(t, []string{who.ID}, b.opens.asked, "what the rule before opened is asked about again")
		b.opens.asked = nil

		_, err = b.ChangeTenantGroupMembers(byAlice, acme, nurses, nil, []string{who.ID})
		require.NoError(t, err)
		assert.Empty(t, b.asked(byAlice, t, acme, who), "the weaker one holds, and what they proved is enough for it")
		assert.Equal(t, []string{who.ID}, b.opens.asked)
		b.opens.asked = nil
	}
}

// TestARuleForAGroupWhileTheGroupIsRemoved lets a save and a removal of the group meet, whichever is first. No rule is
// ever left for a group that is not there.
func TestARuleForAGroupWhileTheGroupIsRemoved(t *testing.T) {
	t.Parallel()
	names := func(ctx context.Context, t *testing.T, b *groupsCompany, acme, groupID string) func(context.Context) error {
		t.Helper()
		saving := b.wants(ctx, t, acme, ruleSet(groupRuleKept(groupRuleFor(t, groupID, `{"idle_seconds":600}`))))
		return func(ctx context.Context) error {
			_, err := b.SetRule(ctx, saving)
			return err
		}
	}
	groupsLeft := func(ctx context.Context, t *testing.T, b *groupsCompany) []string {
		t.Helper()
		return b.reads(ctx, t, `SELECT id FROM groups WHERE project_id = $1`)
	}

	t.Run("the rule is first, and an admin removes the group", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupRuleCompany(t)
		nurses := b.group(byAlice, t, acme, "Nurses")
		err := b.meanwhile(byAlice, t, names(byAlice, t, b, acme, nurses), func(ctx context.Context) error {
			return b.RemoveTenantGroup(ctx, acme, nurses)
		})
		groupsRefused(t, err, connect.CodeFailedPrecondition, refusal.GroupInRule)
		assert.Equal(t, []string{nurses}, groupsLeft(byAlice, t, b))
	})

	t.Run("the rule is first, and the directory removes the group", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupRuleCompany(t)
		nurses := b.group(byAlice, t, acme, "Nurses")
		require.NoError(t, b.meanwhile(byAlice, t, names(byAlice, t, b, acme, nurses), func(ctx context.Context) error {
			return b.removes(ctx, acme, nurses)
		}))
		groups, version := b.groupRuleOf(byAlice, t, acme)
		assert.JSONEq(t, `[]`, groups, "it reads the rule once it holds the company")
		assert.Equal(t, int64(2), version)
		assert.Empty(t, groupsLeft(byAlice, t, b))
	})

	for name, removes := range map[string]func(b *groupsCompany, tenantID, groupID string) func(context.Context) error{
		"an admin": func(b *groupsCompany, tenantID, groupID string) func(context.Context) error {
			return func(ctx context.Context) error { return b.RemoveTenantGroup(ctx, tenantID, groupID) }
		},
		"the directory": func(b *groupsCompany, tenantID, groupID string) func(context.Context) error {
			return func(ctx context.Context) error { return b.removes(ctx, tenantID, groupID) }
		},
	} {
		t.Run("the group is removed first, by "+name, func(t *testing.T) {
			t.Parallel()
			b, byAlice, acme, _ := newGroupRuleCompany(t)
			nurses := b.group(byAlice, t, acme, "Nurses")
			err := b.meanwhile(byAlice, t, removes(b, acme, nurses), names(byAlice, t, b, acme, nurses))
			require.Error(t, err)
			ruleSaid(t, err, "groups[0].group_id must name a group of the company")
			_, version := b.groupRuleOf(byAlice, t, acme)
			assert.Zero(t, version)
			assert.Empty(t, groupsLeft(byAlice, t, b))
		})
	}
}

// TestServiceGroupGone holds what a company's directory leaves of the rule when it deletes a group.
func TestServiceGroupGone(t *testing.T) {
	t.Parallel()
	const strict, weak = `{"two_steps":true}`, `{"idle_seconds":600}`

	t.Run("the rule for the group goes, and the rest stays", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupRuleCompany(t)
		bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember)
		carol := b.belongs(byAlice, t, acme, "carol", identity.RoleMember)
		erin := b.belongs(byAlice, t, acme, "erin", identity.RoleGuest)
		nurses, doctors := b.group(byAlice, t, acme, "Nurses", bob, erin), b.group(byAlice, t, acme, "Doctors", carol)
		b.keeps(byAlice, t, acme, rulePast(alice), ruleMembers(strict), groupRuleKept(groupRuleFor(t, nurses, weak, doctors, weak)))
		was, err := b.Of(byAlice, acme)
		require.NoError(t, err)

		byDirectory := identity.WithCaller(byAlice, identity.Caller{Credential: "directory"})
		require.NoError(t, b.db.InTx(byDirectory, func(ctx context.Context) error { return b.GroupGone(ctx, acme, nurses) }))

		rule, err := b.Of(byAlice, acme)
		require.NoError(t, err)
		assert.JSONEq(t, groupRuleFor(t, doctors, weak), string(rule.Groups))
		assert.Equal(t, int64(2), rule.Version, "whoever has the one before open reads it again")
		assert.Equal(t, ruleNow, rule.UpdatedAtMs)
		rule.Groups, rule.Version, rule.UpdatedAtMs, rule.UpdatedBy = was.Groups, was.Version, was.UpdatedAtMs, was.UpdatedBy
		assert.Equal(t, was, rule, "nothing else changes")

		told, wrote := b.events.taken()
		assert.Equal(t, []identity.Event{{Type: "rule.changed", TenantID: acme}}, told)
		require.Len(t, wrote, 1)
		assert.Equal(t, ruleChanged, wrote[0].What)
		assert.Equal(t, acme, wrote[0].TenantID)
		var said struct {
			Version int64
			Fields  []string
			Groups  json.RawMessage
			Changes []identity.AuditChange
			Members int `json:"members_without_a_way"`
		}
		require.NoError(t, json.Unmarshal([]byte(wrote[0].Details), &said))
		assert.Equal(t, int64(2), said.Version)
		assert.Equal(t, []string{"groups"}, said.Fields)
		assert.JSONEq(t, `[{"group_id":"`+nurses+`","what":"removed"}]`, string(said.Groups))
		assert.Contains(t, said.Changes, identity.AuditChange{Field: "groups[" + nurses + "].rule.idle_seconds", Was: ruleRaw(`600`)}, "the one place that still has it")
		assert.Equal(t, 2, said.Members, "alice was out before, and bob is now")
		assert.Equal(t, []ruleEnded{{identity.Which{ProjectID: identity.ProjectOf(byAlice).ID, TenantID: acme}, ruleChanged}}, b.apps.taken())
		letters := b.teller.taken()
		require.Len(t, letters, 1, "erin comes in by the rule for guests")
		assert.Equal(t, "door_closed", letters[0].Kind)
		assert.Equal(t, bob.ID, letters[0].About.UserID)

		require.NoError(t, b.db.InTx(byDirectory, func(ctx context.Context) error { return b.GroupGone(ctx, acme, nurses) }), "the same again")
		b.quiet(t)
	})

	t.Run("nothing names the group", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupRuleCompany(t)
		nurses, doctors := b.group(byAlice, t, acme, "Nurses"), b.group(byAlice, t, acme, "Doctors")
		before := b.everything(byAlice, t)
		require.NoError(t, b.db.InTx(byAlice, func(ctx context.Context) error { return b.GroupGone(ctx, acme, nurses) }), "it has no rule of its own")
		assert.Equal(t, before, b.everything(byAlice, t))

		b.keeps(byAlice, t, acme, groupRuleKept(groupRuleFor(t, doctors, weak)))
		before = b.everything(byAlice, t)
		require.NoError(t, b.db.InTx(byAlice, func(ctx context.Context) error { return b.GroupGone(ctx, acme, nurses) }))
		assert.Equal(t, before, b.everything(byAlice, t))
		b.quiet(t)
	})

	t.Run("a step fails, and everything is as it was", func(t *testing.T) {
		t.Parallel()
		for _, step := range []string{"end_apps", "rule.changed", ruleChanged, "door_closed"} {
			b, byAlice, acme, alice := newGroupRuleCompany(t)
			bob := b.belongs(byAlice, t, acme, "bob", identity.RoleMember)
			nurses := b.group(byAlice, t, acme, "Nurses", bob)
			b.keeps(byAlice, t, acme, rulePast(alice), ruleMembers(strict), groupRuleKept(groupRuleFor(t, nurses, weak)))
			before := b.everything(byAlice, t)
			b.faults.at = step
			err := b.db.InTx(byAlice, func(ctx context.Context) error { return b.GroupGone(ctx, acme, nurses) })
			require.ErrorIs(t, err, errRuleFault, step)
			assert.Equal(t, before, b.everything(byAlice, t), step)
			b.quiet(t)
		}
	})

	t.Run("where it cannot be", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, _ := newGroupRuleCompany(t)
		require.Error(t, b.GroupGone(byAlice, acme, "nurses"), "outside the transaction that deletes the group")
		err := b.db.InTx(byAlice, func(ctx context.Context) error { return b.GroupGone(ctx, "nowhere", "nurses") })
		ruleRefused(t, err, connect.CodeNotFound, refusal.TenantUnknown, "")
	})
}

// TestWhoeverFillsAGroupWithARuleOfItsOwn holds that nobody without the security duty puts themselves, or takes
// anybody, under a weaker rule by moving them. A strict rule that they cannot save, they cannot walk around either.
func TestWhoeverFillsAGroupWithARuleOfItsOwn(t *testing.T) {
	t.Parallel()
	b, byAlice, acme, _ := newGroupsCompany(t)
	frank := b.human(byAlice, t, "frank", "frank@acme.example")
	b.joins(byAlice, t, acme, frank, identity.RoleAdmin, func(row *identity.TenantMembership) { row.Duties = []string{identity.DutyPeople} })
	b.proves(byAlice, t, frank, identity.WayEmailCode)
	leads := b.adds(byAlice, t, store.Group{TenantID: acme, Name: "Leads"})
	nurses := b.group(byAlice, t, acme, "Nurses", frank)
	b.keeps(byAlice, t, acme, ruleMembers(`{"ways":["passkey"]}`),
		groupRuleKept(groupRuleFor(t, leads, `{}`, nurses, `{"ways":["passkey"]}`)))
	byFrank := ruleBy(byAlice, frank)
	require.NotEmpty(t, b.asked(byAlice, t, acme, frank))

	_, err := b.ChangeTenantGroupMembers(byFrank, acme, leads, []string{frank.ID}, nil)
	groupsRefused(t, err, connect.CodePermissionDenied, refusal.CallerTenantDuty)
	_, err = b.ChangeTenantGroupMembers(byFrank, acme, nurses, nil, []string{frank.ID})
	groupsRefused(t, err, connect.CodePermissionDenied, refusal.CallerTenantDuty)
	assert.NotEmpty(t, b.asked(byAlice, t, acme, frank))
	b.silent(t)
}

// TestAnAdminGivesNoGroupWhatIsFixed holds that a field the staff keep to themselves for members is not got round with a
// group that everybody is put into.
func TestAnAdminGivesNoGroupWhatIsFixed(t *testing.T) {
	t.Parallel()
	b, byAlice, acme, _ := newGroupRuleCompany(t)
	nurses, doctors := b.group(byAlice, t, acme, "Nurses"), b.group(byAlice, t, acme, "Doctors")
	b.keeps(byAlice, t, acme, ruleMembers(`{"again_after_seconds":3600}`), func(rule *identity.TenantRule) {
		rule.AdminsMayChange = groupRuleFixed("members.again_after_seconds")
	})
	const same, less = `{"again_after_seconds":3600,"idle_seconds":600}`, `{"again_after_seconds":7200}`

	for _, only := range []func(*Saving){ruleTry, func(*Saving) {}} {
		_, err := b.SetRule(byAlice, b.wants(byAlice, t, acme, only,
			ruleSet(groupRuleKept(groupRuleFor(t, doctors, same, nurses, less)))))
		ruleRefused(t, err, connect.CodePermissionDenied, refusal.RuleFieldFixed, "groups[1].rule.again_after_seconds")
	}
	b.quiet(t)

	saved, err := b.SetRule(byAlice, b.wants(byAlice, t, acme, ruleSet(groupRuleKept(groupRuleFor(t, nurses, same)))))
	require.NoError(t, err)
	assert.True(t, saved.Saved, "what is not fixed for members, they set for a group")

	byStaff := ruleStaff(byAlice)
	saved, err = b.SetRule(byStaff, b.wants(byStaff, t, acme, ruleSet(groupRuleKept(groupRuleFor(t, nurses, less)))))
	require.NoError(t, err)
	assert.True(t, saved.Saved, "the staff fixed it, and change it")

	saved, err = b.SetRule(byAlice, b.wants(byAlice, t, acme, ruleSet(groupRuleKept(groupRuleFor(t, doctors, same, nurses, less)))))
	require.NoError(t, err)
	assert.True(t, saved.Saved, "what the staff gave a group stays, and is not asked about again")
}

// TestAMoveLeavesSomebodyWhoComesIn holds that people are moved into or out of a group with a rule of its own only where
// whoever does it, and an owner, still come in. A rule that would shut them out is not saved, and a move is no way round
// that.
func TestAMoveLeavesSomebodyWhoComesIn(t *testing.T) {
	t.Parallel()
	const byPasskey = `{"ways":["passkey"]}`
	admin := func(t *testing.T, b *groupsCompany, byAlice context.Context, tenantID string) context.Context {
		t.Helper()
		frank := b.belongs(byAlice, t, tenantID, "frank", identity.RoleAdmin, door.HeldPasskey)
		b.proves(byAlice, t, frank, identity.WayPasskey)
		return ruleBy(byAlice, frank)
	}

	t.Run("they put themselves into it", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		bob := b.belongs(byAlice, t, acme, "bob", identity.RoleOwner, door.HeldPasskey)
		nurses := b.group(byAlice, t, acme, "Nurses")
		b.keeps(byAlice, t, acme, groupRuleKept(groupRuleFor(t, nurses, byPasskey)))

		_, err := b.ChangeTenantGroupMembers(byAlice, acme, nurses, []string{bob.ID, alice.ID}, nil)
		ruleRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleCallerShutOut, "")
		assert.Empty(t, b.in(byAlice, t, nurses), "nobody moves, also not whoever could")
		b.silent(t)

		_, err = b.ChangeTenantGroupMembers(byAlice, acme, nurses, []string{bob.ID}, nil)
		require.NoError(t, err)
	})

	t.Run("they take themselves out of the group that lets them in", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		b.belongs(byAlice, t, acme, "bob", identity.RoleOwner, door.HeldPasskey)
		leads := b.group(byAlice, t, acme, "Leads", alice)
		b.keeps(byAlice, t, acme, ruleMembers(byPasskey), groupRuleKept(groupRuleFor(t, leads, `{}`)))

		_, err := b.ChangeTenantGroupMembers(byAlice, acme, leads, nil, []string{alice.ID})
		ruleRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleCallerShutOut, "")
		assert.Equal(t, []string{alice.ID}, b.in(byAlice, t, leads))
		b.silent(t)
	})

	t.Run("the only owner is put into it", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		byFrank := admin(t, b, byAlice, acme)
		nurses := b.group(byAlice, t, acme, "Nurses")
		b.keeps(byAlice, t, acme, groupRuleKept(groupRuleFor(t, nurses, byPasskey)))

		_, err := b.ChangeTenantGroupMembers(byFrank, acme, nurses, []string{alice.ID}, nil)
		ruleRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleNoOwnerLeft, "")
		assert.Empty(t, b.in(byAlice, t, nurses))
		b.silent(t)

		b.belongs(byAlice, t, acme, "bob", identity.RoleOwner, door.HeldPasskey)
		_, err = b.ChangeTenantGroupMembers(byFrank, acme, nurses, []string{alice.ID}, nil)
		require.NoError(t, err, "one owner comes in, which is enough")
	})

	t.Run("the only owner is taken out of it", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		byFrank := admin(t, b, byAlice, acme)
		leads := b.group(byAlice, t, acme, "Leads", alice)
		b.keeps(byAlice, t, acme, ruleMembers(byPasskey), groupRuleKept(groupRuleFor(t, leads, `{}`)))

		_, err := b.ChangeTenantGroupMembers(byFrank, acme, leads, nil, []string{alice.ID})
		ruleRefused(t, err, connect.CodeFailedPrecondition, refusal.RuleNoOwnerLeft, "")
		assert.Equal(t, []string{alice.ID}, b.in(byAlice, t, leads))
		b.silent(t)
	})

	t.Run("nobody moves", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		nurses := b.group(byAlice, t, acme, "Nurses", alice)
		b.keeps(byAlice, t, acme, groupRuleKept(groupRuleFor(t, nurses, byPasskey)))
		_, err := b.ChangeTenantGroupMembers(byAlice, acme, nurses, []string{alice.ID}, nil)
		require.NoError(t, err, "it is as it was, and this call did not make it so")
		b.silent(t)
	})

	t.Run("the directory removes the group", func(t *testing.T) {
		t.Parallel()
		b, byAlice, acme, alice := newGroupsCompany(t)
		leads := b.group(byAlice, t, acme, "Leads", alice)
		b.keeps(byAlice, t, acme, ruleMembers(byPasskey), groupRuleKept(groupRuleFor(t, leads, `{}`)))
		require.NoError(t, b.removes(byAlice, acme, leads), "a directory that is refused sends the same for ever")
		assert.NotEmpty(t, b.asked(byAlice, t, acme, alice))
	})
}
