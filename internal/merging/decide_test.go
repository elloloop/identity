package merging

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestFacts(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
	project := identity.ProjectOf(ctx)

	empty, err := b.facts(ctx, b.account(ctx, t, ada), b.account(ctx, t, alan))
	require.NoError(t, err)
	assert.Equal(t, facts{
		survivor: b.account(ctx, t, ada), other: b.account(ctx, t, alan), ways: project.Ways, nowMs: b.clock.Load(),
	}, empty, "two accounts with nothing beside them")

	acme, beta := b.company(ctx, t, "acme", "acme.example"), b.company(ctx, t, "beta", "beta.example")
	hers := b.knows(ctx, t, ada, mergeEmail("ada@acme.example"), mergeMain)
	his := []identity.Identifier{
		b.knows(ctx, t, alan, mergeEmail("alan@beta.example")), b.knows(ctx, t, alan, mergeEmail("typed@example.com"), mergeUnproved),
	}
	b.managed[ada], b.managed[alan] = true, true
	b.exec(ctx, t, `INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms) VALUES ($1, $2, $3, 1)`,
		project.ID, alan, ada)
	for _, who := range []string{ada, alan} {
		mergeInDirectory(ctx, t, b, acme, who)
	}
	full, err := b.facts(ctx, b.account(ctx, t, ada), b.account(ctx, t, alan))
	require.NoError(t, err)
	assert.Equal(t, []identity.Identifier{hers}, full.survivorNames)
	assert.ElementsMatch(t, his, full.otherNames)
	full.survivorNames, full.otherNames = nil, nil
	assert.Equal(t, facts{
		survivor: b.account(ctx, t, ada), other: b.account(ctx, t, alan), survivorHeldBy: acme, otherHeldBy: beta,
		survivorChild: true, otherChild: true, guarded: true, twoInDirectory: true, ways: project.Ways, nowMs: b.clock.Load(),
	}, full, "two accounts with everything")

	for _, part := range []string{"Reach.Would", "Children.Managed"} {
		b.fails(part)
		_, err := b.facts(ctx, b.account(ctx, t, ada), b.account(ctx, t, alan))
		require.ErrorIs(t, err, errMergeBroken, part)
		assert.NotContains(t, err.Error(), alan, part)
	}
}

func TestFactsSeeWhatWasAddedBeforeTheLock(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t, mergePool)
	ada, alan := b.person(ctx, t, "ada"), b.person(ctx, t, "alan")
	b.knows(ctx, t, alan, mergeEmail("alan@example.com"))
	var seen facts
	require.NoError(t, b.meanwhile(ctx, t, func(ctx context.Context) error {
		if _, err := b.d.Users.Lock(ctx, alan); err != nil {
			return err
		}
		b.knows(ctx, t, alan, mergeEmail("late@example.com"))
		return nil
	}, func(ctx context.Context) error {
		return b.db.InTx(ctx, func(ctx context.Context) error {
			survivor, other, err := b.lock(ctx, ada, alan)
			if err != nil {
				return err
			}
			seen, err = b.facts(ctx, survivor, other)
			return err
		})
	}))
	assert.Len(t, seen.otherNames, 2)
}

// mergeInDirectory has the directory of a company know an account.
func mergeInDirectory(ctx context.Context, t *testing.T, b *mergeBench, tenantID, userID string) {
	t.Helper()
	added, err := b.d.Directory.Add(ctx, identity.DirectoryHuman{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, ExternalID: "of " + userID, UserID: userID,
		UserName: "of " + userID, Active: true, UpdatedAtMs: b.clock.Load(),
	})
	require.NoError(t, err)
	require.True(t, added)
}

// mergeNow is the time in the tests of what is decided, and mergeOverAt when a hold began that is over at that moment.
const (
	mergeNow    = 100 * mergeDay
	mergeOverAt = mergeNow - 7*mergeDay
)

// mergeOf is two active people with an address each, in a project that lets an account have two addresses, one number
// and one account at a provider.
func mergeOf(change ...func(*facts)) facts {
	who := func(id string) identity.User {
		return identity.User{ID: id, Kind: identity.UserKindHuman, Role: identity.RoleMember, Status: identity.StatusActive}
	}
	f := facts{
		survivor: who("ada"), other: who("alan"), nowMs: mergeNow,
		survivorNames: []identity.Identifier{mergeKept(identity.KindEmail)}, otherNames: []identity.Identifier{mergeKept(identity.KindEmail)},
		ways: identity.ProjectWays{
			MaxEmails: 2, MaxPhones: 1, MaxProviders: 1, MergeAccounts: true, Times: identity.Times{RecoveryHoldDays: 7},
		},
	}
	for _, by := range change {
		by(&f)
	}
	return f
}

func mergeKept(kind string) identity.Identifier {
	return identity.Identifier{Kind: kind, State: identity.IdentifierActive, Use: identity.ForSignIn}
}

func TestMayMerge(t *testing.T) {
	t.Parallel()
	survivor := func(change func(*identity.User)) func(*facts) { return func(f *facts) { change(&f.survivor) } }
	other := func(change func(*identity.User)) func(*facts) { return func(f *facts) { change(&f.other) } }
	both := func(name string, reason refusal.Reason, say string, change func(*identity.User)) []mergeAgainst {
		return []mergeAgainst{{name + ", the one that stays", survivor(change), reason, say}, {name + ", the other", other(change), reason, say}}
	}
	held := func(startedAtMs int64) identity.Identifier {
		return identity.Identifier{Kind: identity.KindUsername, HoldStartedAtMs: startedAtMs}
	}
	// In the order the reasons are given in.
	var against []mergeAgainst
	add := func(rows ...mergeAgainst) { against = append(against, rows...) }
	add(both("a non-human identity", refusal.MergeNonHuman, "A non-human identity is not merged with another account.",
		func(u *identity.User) { u.Kind = identity.UserKindNonHuman })...)
	add(both("no name", refusal.MergeAnonymous, "An account with no name is upgraded, not merged.",
		func(u *identity.User) { u.IsAnonymous = true })...)
	notActive := "One of the two accounts is not active."
	for _, status := range []string{
		identity.StatusInvited, identity.StatusDeactivated, "suspended", identity.StatusPendingParentalConsent, identity.StatusPendingDeletion,
	} {
		add(both(status, refusal.MergeNotActive, notActive, func(u *identity.User) { u.Status = status })...)
	}
	add(both("merged before", refusal.MergeNotActive, notActive, func(u *identity.User) { u.MergedIntoUserID = "carl" })...)
	add(both("made by a company", refusal.MergeTenantsOwn, "An account a tenant made stays that tenant's.",
		func(u *identity.User) { u.ManagedByTenantID = "acme" })...)
	heldSays := "One tenant's ways are the only ones of this account. It lets the account go first."
	add(mergeAgainst{"held, the one that stays", func(f *facts) { f.survivorHeldBy = "acme" }, refusal.MergeHeldByTenant, heldSays},
		mergeAgainst{"held, the other", func(f *facts) { f.otherHeldBy = "acme" }, refusal.MergeHeldByTenant, heldSays})
	add(both("kept by another system", refusal.MergeKeptElsewhere, "Another system keeps one of the two accounts and goes on changing it.",
		func(u *identity.User) { u.ExternalID = "7" })...)
	child := "A guardian manages one of the two accounts."
	add(mergeAgainst{"a child, the one that stays", func(f *facts) { f.survivorChild = true }, refusal.MergeChild, child},
		mergeAgainst{"a child, the other", func(f *facts) { f.otherChild = true }, refusal.MergeChild, child},
		mergeAgainst{
			"one the guardian of the other", func(f *facts) { f.guarded = true }, refusal.MergeGuardianAndChild,
			"One of the two is a guardian of the other, so they are two people.",
		},
		mergeAgainst{
			"a password an admin gave the other", other(func(u *identity.User) { u.PasswordChangeRequired = true }),
			refusal.MergePasswordToChange, "The other account has to choose a new password first.",
		},
		mergeAgainst{
			"a hold on the one that stays", func(f *facts) { f.survivorNames = append(f.survivorNames, held(mergeOverAt+1)) },
			refusal.MergeInRecoveryHold, "One of the two accounts was recovered lately. Try again when its hold is over.",
		},
		mergeAgainst{
			"a hold on the other", func(f *facts) { f.otherNames = append(f.otherNames, held(mergeOverAt+1)) },
			refusal.MergeInRecoveryHold, "One of the two accounts was recovered lately. Try again when its hold is over.",
		},
		mergeAgainst{
			"two people to a directory", func(f *facts) { f.twoInDirectory = true }, refusal.MergeTwoInDirectory,
			"A tenant's directory knows these as two people. Its admin puts that right first.",
		})
	for _, over := range []struct{ kind, what string }{
		{identity.KindEmail, "an email address"}, {identity.KindPhone, "a phone number"}, {identity.KindProvider, "a sign-in account"},
	} {
		more := func(names *[]identity.Identifier) { *names = append(*names, mergeKept(over.kind)) }
		add(mergeAgainst{"too many of " + over.what, func(f *facts) {
			more(&f.survivorNames)
			more(&f.otherNames)
		}, refusal.MergeTooManyNames, "Remove " + over.what + " first."})
	}

	for i, one := range against {
		refused := mergeRefusal(t, mayMerge(mergeOf(one.change)), connect.CodeFailedPrecondition, one.reason)
		assert.Equal(t, one.say, refused.Say, one.name)
		for _, later := range against[i+1:] {
			err := mayMerge(mergeOf(one.change, later.change))
			assert.Equal(t, string(one.reason), mergeReason(err), "%s and %s", one.name, later.name)
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, one.say, refused.Say, "%s and %s", one.name, later.name)
		}
	}
	for name, change := range map[string]func(*facts){
		"nothing against it":         func(*facts) {},
		"a password to change on it": survivor(func(u *identity.User) { u.PasswordChangeRequired = true }),
		"one of each, at every limit": func(f *facts) {
			f.survivorNames = append(f.survivorNames, mergeKept(identity.KindPhone))
			f.otherNames = append(f.otherNames, mergeKept(identity.KindProvider))
		},
		"a hold that ends now": func(f *facts) { f.otherNames = append(f.otherNames, held(mergeOverAt)) },
		"a hold in a project that holds none": func(f *facts) {
			f.ways.Times.RecoveryHoldDays = 0
			f.otherNames = append(f.otherNames, held(mergeNow))
		},
		"an admin of the project":       other(func(u *identity.User) { u.Role = identity.RoleAdmin }),
		"locked for wrong passwords":    other(func(u *identity.User) { u.LockedUntil = mergeNow + mergeDay }),
		"a date of birth of a child":    other(func(u *identity.User) { born := mergeNow; u.DateOfBirthMs = &born }),
		"a status from before statuses": other(func(u *identity.User) { u.Status = "" }),
	} {
		assert.NoError(t, mayMerge(mergeOf(change)), name)
	}
}

// mergeAgainst is one thing that stands against a merge.
type mergeAgainst struct {
	name   string
	change func(*facts)
	reason refusal.Reason
	say    string
}

func TestMayMergeSaysWhenTheHoldEnds(t *testing.T) {
	t.Parallel()
	began := func(names *[]identity.Identifier, atMs int64) {
		*names = append(*names, identity.Identifier{Kind: identity.KindUsername, HoldStartedAtMs: atMs})
	}
	refused := mergeRefusal(t, mayMerge(mergeOf(func(f *facts) {
		began(&f.survivorNames, mergeNow-2*mergeDay)
		began(&f.otherNames, mergeNow-mergeDay)
	})), connect.CodeFailedPrecondition, refusal.MergeInRecoveryHold)
	details, ok := refused.Detail.(*identitypb.RecoveryHoldDetails)
	require.True(t, ok)
	assert.Equal(t, mergeNow+6*mergeDay, details.GetHoldUntil(), "the later of the two")
}

func TestNotActive(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		user identity.User
		want bool
	}{
		"active":            {identity.User{Status: identity.StatusActive}, false},
		"to be deleted":     {identity.User{Status: identity.StatusPendingDeletion}, true},
		"suspended":         {identity.User{Status: "suspended"}, true},
		"merged, as it is":  {identity.User{Status: identity.StatusDeactivated, MergedIntoUserID: "ada"}, true},
		"merged and active": {identity.User{Status: identity.StatusActive, MergedIntoUserID: "ada"}, true},
	} {
		assert.Equal(t, c.want, notActive(c.user), name)
	}
}

func TestTooMany(t *testing.T) {
	t.Parallel()
	of := func(kinds ...string) []identity.Identifier {
		var names []identity.Identifier
		for _, kind := range kinds {
			names = append(names, mergeKept(kind))
		}
		return names
	}
	const email, phone, provider = identity.KindEmail, identity.KindPhone, identity.KindProvider
	recovery := mergeKept(email)
	recovery.Use = identity.ForRecovery
	for name, c := range map[string]struct {
		mine, theirs []identity.Identifier
		want         string
	}{
		"nothing":                           {nil, nil, ""},
		"addresses at the limit":            {of(email), of(email), ""},
		"addresses one over":                {of(email, email), of(email), email},
		"addresses, all the other's":        {nil, of(email, email, email), email},
		"numbers at the limit":              {nil, of(phone), ""},
		"numbers one over":                  {of(phone), of(phone), phone},
		"providers at the limit":            {of(provider), nil, ""},
		"providers one over":                {of(provider), of(provider), provider},
		"two kinds over give the first":     {of(phone, email, email), of(phone, email), email},
		"over already, the other has none":  {of(email, email, email), of(phone), ""},
		"companies and usernames":           {of(identity.KindCompany, identity.KindUsername), of(identity.KindCompany, identity.KindUsername), ""},
		"an address only to get back in by": {of(email, email), []identity.Identifier{recovery}, email},
	} {
		assert.Equal(t, c.want, tooMany(mergeOf(func(f *facts) { f.survivorNames, f.otherNames = c.mine, c.theirs })), name)
	}
}

func TestHoldUntil(t *testing.T) {
	t.Parallel()
	began := func(at ...int64) []identity.Identifier {
		names := []identity.Identifier{{}}
		for _, ms := range at {
			names = append(names, identity.Identifier{HoldStartedAtMs: ms})
		}
		return names
	}
	for name, c := range map[string]struct {
		names []identity.Identifier
		days  int
		want  int64
	}{
		"no names":                   {nil, 7, 0},
		"none":                       {began(), 7, 0},
		"one":                        {began(mergeNow), 7, mergeNow + 7*mergeDay},
		"two give the later":         {began(mergeNow, mergeNow-mergeDay), 7, mergeNow + 7*mergeDay},
		"a project that holds none":  {began(mergeNow), 0, 0},
		"one that is over by itself": {began(mergeOverAt - 1), 7, mergeNow - 1},
	} {
		assert.Equal(t, c.want, holdUntil(c.names, c.days), name)
	}
}

func TestHeldOrManaged(t *testing.T) {
	t.Parallel()
	b, ctx := newMergeBench(t)
	acme, beta := b.company(ctx, t, "acme", "acme.example"), b.company(ctx, t, "beta", "beta.example")
	b.knows(ctx, t, b.person(ctx, t, "at acme"), mergeEmail("ada@acme.example"))
	both := b.person(ctx, t, "at both")
	b.knows(ctx, t, both, mergeEmail("bob@acme.example"))
	b.knows(ctx, t, both, mergeEmail("bob@beta.example"))
	own := b.person(ctx, t, "with a password")
	b.knows(ctx, t, own, mergeEmail("carl@acme.example"))
	b.passwordIs(ctx, t, own)
	b.managed[own] = true
	assert.NotEqual(t, acme, beta)
	for name, c := range map[string]struct {
		heldBy  string
		managed bool
	}{
		"at acme": {heldBy: acme}, "at both": {}, "with a password": {managed: true},
	} {
		heldBy, managed, err := b.heldOrManaged(ctx, identity.ProjectOf(ctx).ID+"-"+name)
		require.NoError(t, err, name)
		assert.Equal(t, c.heldBy, heldBy, name)
		assert.Equal(t, c.managed, managed, name)
	}
	_, _, err := b.heldOrManaged(ctx, "nobody")
	require.Error(t, err)
	assert.False(t, errors.As(err, new(*identity.Refusal)), "an account that is not there is a fault")
}
