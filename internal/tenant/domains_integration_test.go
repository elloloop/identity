package tenant

import (
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

func TestADomainIsAddedAndProved(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")

	added, err := b.AddDomain(ctx, acme, "acme.example", "")
	require.NoError(t, err)
	assert.Equal(t, "acme.example", added.RecordName)
	other, err := b.AddDomain(ctx, beta, "acme.example", "")
	require.NoError(t, err, "a domain is nobody's until somebody proves it")
	assert.NotEqual(t, added.RecordValue, other.RecordValue, "a record says which company it is for")
	require.NotContains(t, added.RecordValue, acme)

	t.Run("without its record it is not verified", func(t *testing.T) {
		b.records.publish(added.RecordName, other.RecordValue, "v=spf1 -all")
		_, err := b.CheckDomain(ctx, added.Domain.ID)
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
		listed, err := b.ListDomains(ctx, acme)
		require.NoError(t, err)
		require.Len(t, listed, 1)
		assert.Equal(t, domainFailed, listed[0].Status)
	})
	t.Run("with it, it is", func(t *testing.T) {
		b.events.taken()
		b.records.publish(added.RecordName, "v=spf1 -all", added.RecordValue)
		verified, err := b.CheckDomain(ctx, added.Domain.ID)
		require.NoError(t, err)
		assert.Equal(t, domainVerified, verified.Status)
		assert.Equal(t, domainsNow, verified.VerifiedAtMs)
		assert.Equal(t, []string{
			domainsTold("domain.verified", verified),
			domainsWrote(verified, `{"action":"verified","domain":"acme.example"}`),
		}, b.events.taken(), "one event that names nobody, and one line")

		b.records.questions()
		again, err := b.CheckDomain(ctx, added.Domain.ID)
		require.NoError(t, err)
		assert.Equal(t, verified, again)
		assert.Zero(t, b.records.questions())
		assert.Empty(t, b.events.taken())
	})
	t.Run("what no company can add", func(t *testing.T) {
		for name, test := range map[string]struct {
			domain string
			code   connect.Code
			reason refusal.Reason
		}{
			"a public mail provider's": {"mail.example", connect.CodeInvalidArgument, refusal.DomainPublicMail},
			"no domain":                {"acme", connect.CodeInvalidArgument, refusal.DomainInvalid},
			"one that is there":        {"ACME.example", connect.CodeAlreadyExists, refusal.DomainAlreadyAdded},
		} {
			t.Run(name, func(t *testing.T) {
				_, err := b.AddDomain(ctx, acme, test.domain, "")
				domainsRefused(t, err, test.code, test.reason)
			})
		}
	})
	t.Run("a name server that does not answer says nothing", func(t *testing.T) {
		silent, err := b.AddDomain(ctx, acme, "silent.example", "")
		require.NoError(t, err)
		b.records.fails(silent.RecordName, errDomainsFault)
		_, err = b.CheckDomain(ctx, silent.Domain.ID)
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
		assert.Equal(t, silent.Domain, b.row(ctx, t, silent.Domain.ID))
	})
	t.Run("a record from before records named the company", func(t *testing.T) {
		before := func(row *identity.Domain) { row.LegacyTxtChallenge = true }
		old := b.has(ctx, t, acme, "old.example", domainPending, before)
		b.records.publish(old.Domain, recordBefore(old.ProjectID, old.Domain))
		verified, err := b.CheckDomain(ctx, old.ID)
		require.NoError(t, err)
		assert.Equal(t, domainVerified, verified.Status)

		late, err := b.AddDomain(ctx, acme, "late.example", "")
		require.NoError(t, err)
		b.records.publish(late.RecordName, recordBefore(late.Domain.ProjectID, late.Domain.Domain))
		_, err = b.CheckDomain(ctx, late.Domain.ID)
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
	})
	t.Run("only so many attempts a day, and those that were refused are among them", func(t *testing.T) {
		b.limits.AttemptsMost = 3
		gamma := b.company(ctx, t, "Gamma")
		first, err := b.AddDomain(ctx, gamma, "gamma.example", "")
		require.NoError(t, err)
		_, err = b.AddDomain(ctx, gamma, "gamma.example", "")
		domainsRefused(t, err, connect.CodeAlreadyExists, refusal.DomainAlreadyAdded)
		_, err = b.CheckDomain(ctx, first.Domain.ID)
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainRecordNotPublished)

		b.publishes(first.Domain)
		_, err = b.CheckDomain(ctx, first.Domain.ID)
		domainsRefused(t, err, connect.CodeResourceExhausted, refusal.DomainTooManyAttempts)
		_, err = b.AddDomain(ctx, gamma, "another.example", "")
		domainsRefused(t, err, connect.CodeResourceExhausted, refusal.DomainTooManyAttempts)

		b.now = func() int64 { return domainsNow + b.limits.AttemptsWindowMs + 1 }
		verified, err := b.CheckDomain(ctx, first.Domain.ID)
		require.NoError(t, err)
		assert.Equal(t, domainVerified, verified.Status)
	})
}

func TestADomainWithManyPeopleWaits(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme := b.company(ctx, t, "Acme")
	people := map[string]string{}
	for _, name := range []string{"bob", "carol", "dave"} {
		people[name], _ = b.person(ctx, t, name, name+"@acme.example")
	}
	added, err := b.AddDomain(ctx, acme, "acme.example", "")
	require.NoError(t, err)
	b.publishes(added.Domain)
	b.events.taken()

	for range 2 {
		_, err := b.CheckDomain(ctx, added.Domain.ID)
		refused := domainsRefused(t, err, connect.CodeFailedPrecondition, refusal.DomainWaitsForStaff)
		details, ok := refused.Detail.(*identitypb.DomainNeedsStaffDetails)
		require.True(t, ok)
		assert.Equal(t, int32(3), details.GetAddressesInUse())
		for name := range people {
			assert.NotContains(t, refused.Say, name)
		}
		assert.Equal(t, domainWaiting, b.row(ctx, t, added.Domain.ID).Status)
	}
	assert.Equal(t, []string{
		domainsWrote(added.Domain, `{"action":"waiting","domain":"acme.example","addresses_in_use":3}`),
	}, b.events.taken(), "it waits once")

	b.records.questions()
	verified, err := b.CheckDomain(domainsStaff(ctx), added.Domain.ID)
	require.NoError(t, err)
	assert.Equal(t, domainVerified, verified.Status)
	assert.Equal(t, byStaff, verified.VerificationMethod)
	assert.Zero(t, b.records.questions())
	assert.Equal(t, []string{
		domainsTold("domain.verified", verified), // This has everybody told who has an address on the domain.
		domainsWrote(verified, `{"action":"verified","domain":"acme.example","addresses_in_use":3,"reason":"they called us"}`),
		domainsStaffDid(verified),
	}, b.events.taken())
	for name, userID := range people {
		assert.Equal(t, []string{name + "@acme.example"}, b.names(ctx, t, userID), "the address stays whose it was")
		assert.Empty(t, b.placeOf(ctx, t, acme, userID), "and nobody is made a member by it")
	}

	t.Run("where only staff verify domains", func(t *testing.T) {
		only := domainsWays(ctx, func(ways *identity.ProjectWays) { ways.DomainsVerifiedBy = staffVerify })
		_, err := b.AddDomain(only, acme, "school.example", "")
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainWaitsForStaff)
		row := b.has(only, t, acme, "college.example", domainPending)
		b.publishes(row)
		_, err = b.CheckDomain(only, row.ID)
		domainsRefused(t, err, connect.CodePermissionDenied, refusal.DomainWaitsForStaff)
		assert.Zero(t, b.records.questions())

		made, err := b.AddDomain(domainsStaff(only), acme, "school.example", "")
		require.NoError(t, err)
		assert.Equal(t, domainVerified, made.Domain.Status)
		assert.Empty(t, made.RecordValue, "there is nothing to publish")
		assert.Zero(t, b.records.questions())
	})
}

func TestADomainMovesToWhoProvesItNow(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t, domainsConns)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")

	t.Run("once the other proves it no more", func(t *testing.T) {
		theirs := b.has(ctx, t, beta, "beta.example", domainVerified)
		alias := b.has(ctx, t, beta, "beta-old.example", domainVerified, domainsAliasOf(theirs))
		b.connections.signsIn(theirs)
		b.publishes(theirs)
		bob, bobs := b.person(ctx, t, "bob", "bob@beta.example")
		b.place(ctx, t, beta, bobs, identity.RoleAdmin, identity.PlaceActive)
		carol := b.account(ctx, t, "carol")
		carols := b.address(ctx, t, carol, "carol@beta-old.example", domainsKept("carol@beta.example"))
		b.place(ctx, t, beta, carols, identity.RoleMember, identity.PlaceActive)

		_, err := b.AddDomain(ctx, acme, "beta.example", "")
		refused := domainsRefused(t, err, connect.CodeAlreadyExists, refusal.DomainElsewhere)
		assert.Equal(t, "this domain is in use elsewhere", refused.Say)
		assert.Nil(t, refused.Detail)

		b.records.withdraw(theirs.Domain)
		b.records.fails(theirs.Domain, errDomainsFault)
		_, err = b.AddDomain(ctx, acme, "beta.example", "")
		domainsRefused(t, err, connect.CodeAlreadyExists, refusal.DomainElsewhere)
		assert.Equal(t, theirs, b.row(ctx, t, theirs.ID))
		assert.Empty(t, b.events.taken())

		b.records.fails(theirs.Domain, nil)
		ours, err := b.AddDomain(ctx, acme, "beta.example", "")
		require.NoError(t, err)
		assert.Equal(t, theirs, b.row(ctx, t, theirs.ID), "adding it alone takes nothing")
		b.publishes(ours.Domain)
		b.events.taken()
		verified, err := b.CheckDomain(ctx, ours.Domain.ID)
		require.NoError(t, err)
		assert.Equal(t, acme, verified.TenantID)
		assert.Equal(t, domainVerified, verified.Status)

		listed, err := b.ListDomains(ctx, beta)
		require.NoError(t, err)
		require.Len(t, listed, 2)
		for _, row := range listed {
			assert.Empty(t, row.AliasOfDomainID)
		}
		assert.Equal(t, domainFailed, b.row(ctx, t, theirs.ID).Status)
		assert.Equal(t, domainVerified, b.row(ctx, t, alias.ID).Status)
		assert.Empty(t, b.connections.signIns())
		assert.Equal(t, "admin active "+bobs.ID, b.placeOf(ctx, t, beta, bob))
		assert.Equal(t, "member active "+carols.ID, b.placeOf(ctx, t, beta, carol))
		assert.Equal(t, []string{"bob@beta.example"}, b.names(ctx, t, bob))
		assert.Equal(t, []string{"carol@beta-old.example"}, b.names(ctx, t, carol))

		said := b.events.taken()
		assert.Contains(t, said, domainsTold("domain.removed", theirs))
		assert.Contains(t, said, domainsWrote(theirs, `{"action":"taken_over","domain":"beta.example"}`))
		assert.Contains(t, said, domainsWrote(alias, `{"action":"alias_ended","domain":"beta-old.example","alias_of":"beta.example"}`))
		for _, line := range said {
			assert.False(t, strings.Contains(line, beta) && strings.Contains(line, acme), "neither hears of the other")
		}
	})
	t.Run("not from a company that staff vouched for", func(t *testing.T) {
		theirs := b.has(ctx, t, beta, "vouched.example", domainVerified, domainsMethod(byStaff))
		_, err := b.AddDomain(ctx, acme, "vouched.example", "")
		domainsRefused(t, err, connect.CodeAlreadyExists, refusal.DomainElsewhere)
		ours := b.has(ctx, t, acme, "vouched.example", domainPending)
		b.publishes(ours)
		_, err = b.CheckDomain(ctx, ours.ID)
		domainsRefused(t, err, connect.CodeAlreadyExists, refusal.DomainElsewhere)
		assert.Equal(t, theirs, b.row(ctx, t, theirs.ID))
	})
	t.Run("both prove it at the same moment", func(t *testing.T) {
		for i := range 20 {
			name := "round-" + strconv.Itoa(i) + ".example"
			ours, theirs := b.has(ctx, t, acme, name, domainPending), b.has(ctx, t, beta, name, domainPending)
			_, our := recordOf(ours.ProjectID, acme, name)
			_, their := recordOf(theirs.ProjectID, beta, name)
			b.records.publish(name, our, their)
			check := func(row identity.Domain) func() error {
				return func() error {
					_, err := b.CheckDomain(ctx, row.ID)
					return err
				}
			}
			errs := domainsAtOnce(check(ours), check(theirs))
			lost := theirs
			if errs[0] != nil {
				lost, errs[0], errs[1] = ours, errs[1], errs[0]
			}
			require.NoError(t, errs[0], "one of the two has it")
			var refused *identity.Refusal
			require.ErrorAs(t, errs[1], &refused, "and the other is told that it has not")
			assert.Contains(t, []connect.Code{connect.CodeAborted, connect.CodeAlreadyExists}, refused.Code)
			assert.Equal(t, lost, b.row(ctx, t, lost.ID))
			holder, err := b.d.Domains.Verified(ctx, name)
			require.NoError(t, err)
			require.NotNil(t, holder)
			assert.NotEqual(t, lost.ID, holder.ID)
		}
	})
}
