package tenant

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
)

// TestTheListSaysWhatChangedOfADomain goes through the life of a domain and reads what each line says was changed.
func TestTheListSaysWhatChangedOfADomain(t *testing.T) {
	t.Parallel()
	b, ctx := newDomainsBench(t)
	acme, beta := b.company(ctx, t, "Acme"), b.company(ctx, t, "Beta")
	main := b.has(ctx, t, acme, "acme.example", domainVerified)

	added, err := b.AddDomain(ctx, acme, "acme-old.example", "")
	require.NoError(t, err)
	assert.Equal(t, []string{
		"allow_join:  -> false", `domain:  -> "acme-old.example"`, "mailboxes_here:  -> false", `status:  -> "pending"`,
		`verification_method:  -> "dns_txt"`,
	}, b.events.changes())
	old := added.Domain

	b.publishes(old)
	old, err = b.CheckDomain(ctx, old.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{`status: "pending" -> "verified"`}, b.events.changes())

	_, err = b.SetJoin(ctx, old.ID, true)
	require.NoError(t, err)
	assert.Equal(t, []string{"allow_join: false -> true"}, b.events.changes())

	_, err = b.SetAlias(ctx, old.ID, main.ID, false)
	require.NoError(t, err)
	assert.Equal(t, []string{`alias_of_domain_id:  -> "` + main.ID + `"`}, b.events.changes())
	_, err = b.SetAlias(ctx, old.ID, main.ID, true)
	require.NoError(t, err)
	assert.Equal(t, []string{`alias_of_domain_id: "` + main.ID + `" -> `}, b.events.changes())
	_, err = b.SetAlias(ctx, main.ID, "", false)
	require.NoError(t, err)
	assert.Equal(t, []string{`alias_of_domain_id: "` + old.ID + `" -> `}, b.events.changes())

	_, err = b.SetAlias(ctx, main.ID, old.ID, false)
	require.NoError(t, err)
	b.events.changes()
	_, err = b.RemoveDomain(ctx, acme, main.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{
		`alias_of_domain_id: "` + old.ID + `" -> `, // Its line as an alias.
		"allow_join: false -> ", `domain: "acme.example" -> `, "mailboxes_here: false -> ", `status: "verified" -> `,
		`verification_method: "dns_txt" -> `,
	}, b.events.changes())

	// Another company proves the name, and this one proves it no more.
	theirs := b.has(ctx, t, beta, "gone.example", domainVerified, domainsMethod(byDNS), func(row *identity.Domain) {
		row.MailboxesHere, row.MailboxesSaidBy = true, identity.MailboxesByTenant
	})
	ours := b.has(ctx, t, acme, "gone.example", domainPending)
	_, err = b.verify(ctx, ours, byDNS, holding{&theirs, recordAbsent})
	require.NoError(t, err)
	assert.Equal(t, []string{
		"mailboxes_here: true -> false", `mailboxes_said_by: "tenant" -> `, `status: "verified" -> "failed"`,
		`status: "pending" -> "verified"`,
	}, b.events.changes())
	lost := b.row(ctx, t, theirs.ID)
	assert.False(t, lost.MailboxesHere, "as the line says")
	assert.Empty(t, lost.MailboxesSaidBy)
}
