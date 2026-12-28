package store_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// offerRow is an open invitation to a company for whoever reads an address, changed by change. It was made at 1000 and
// runs out at 9000. Its token's digest is its id.
func offerRow(ctx context.Context, tenantID, address string, change ...func(*identity.TenantInvitation)) identity.TenantInvitation {
	id := identity.NewID()
	row := identity.TenantInvitation{
		ID: id, ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, TokenHash: id, Email: address,
		InvitedBy: "admin", Role: identity.RoleMember, Status: identity.InvitationPending, ExpiresAtMs: 9000, CreatedAtMs: 1000,
	}
	for _, c := range change {
		c(&row)
	}
	return row
}

func offerIn(status string) func(*identity.TenantInvitation) {
	return func(row *identity.TenantInvitation) { row.Status = status }
}

func offerAt(ms int64) func(*identity.TenantInvitation) {
	return func(row *identity.TenantInvitation) { row.CreatedAtMs = ms }
}

func offerBy(userID string) func(*identity.TenantInvitation) {
	return func(row *identity.TenantInvitation) { row.InvitedBy = userID }
}

// offerSetup makes the row the link that sets up an account, which went to another mailbox.
func offerSetup(userID, delivery string) func(*identity.TenantInvitation) {
	return func(row *identity.TenantInvitation) {
		row.UserID, row.DeliveryEmail, row.SetupEpoch = userID, delivery, 1
	}
}

// offerCode makes the row the code that sets up an account and that was handed over.
func offerCode(userID string) func(*identity.TenantInvitation) {
	return func(row *identity.TenantInvitation) {
		row.UserID, row.HandedOver, row.SetupEpoch = userID, true, 1
	}
}

func offerPut(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.TenantInvitation) {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "tenant_invitations", rows...))
}

// offerRead returns an invitation that has to be there.
func offerRead(ctx context.Context, t *testing.T, db *store.DB, id string) identity.TenantInvitation {
	t.Helper()
	row, err := store.One[identity.TenantInvitation](ctx, db, `
		SELECT `+store.Columns[identity.TenantInvitation]()+` FROM tenant_invitations WHERE id = $1`, id)
	require.NoError(t, err)
	require.NotNil(t, row, "the invitation %s", id)
	return *row
}

// offerStates returns the status of each of rows as it is in the table now.
func offerStates(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.TenantInvitation) []string {
	t.Helper()
	states := make([]string, 0, len(rows))
	for _, row := range rows {
		states = append(states, offerRead(ctx, t, db, row.ID).Status)
	}
	return states
}

func TestTenantInvitationsHoldMailbox(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	invitations := store.NewTenantInvitations(db)
	projectID, elsewhere := identity.ProjectOf(ctx).ID, storetest.Project(t, db)

	require.ErrorIs(t, invitations.HoldMailbox(ctx, projectID, "alice@acme.example"), store.ErrNoTransaction)
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if err := invitations.HoldMailbox(inside, projectID, "alice@acme.example"); err != nil {
			return err
		}
		for _, tc := range []struct {
			name      string
			projectID string
			address   string
			want      bool
		}{
			{"the same address", projectID, "alice@acme.example", true},
			{"in capitals", projectID, "Alice@ACME.example", true},
			{"another address", projectID, "bob@acme.example", false},
			{"in another project", identity.ProjectOf(elsewhere).ID, "alice@acme.example", false},
		} {
			assert.Equal(t, tc.want, namesWaits(ctx, t, db, func(ctx context.Context) error {
				return invitations.HoldMailbox(ctx, tc.projectID, tc.address)
			}), tc.name)
		}
		return nil
	}))
	assert.False(t, namesWaits(ctx, t, db, func(ctx context.Context) error {
		return invitations.HoldMailbox(ctx, projectID, "alice@acme.example")
	}), "the first is over")
}

func TestTenantInvitationsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	invitations := store.NewTenantInvitations(db)
	const oneOpen, oneSetup = "tenant_invitations_one_open_address", "tenant_invitations_one_open_account"

	t.Run("every column is read back", func(t *testing.T) {
		t.Parallel()
		row := identity.TenantInvitation{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: domainTenant(ctx, t, db, "Acme"),
			TokenHash: identity.NewID(), Email: "alice@acme.example", InvitedBy: "admin", Role: identity.RoleGuest,
			Status: identity.InvitationAccepted, ExpiresAtMs: 2, AcceptedAtMs: 3, CreatedAtMs: 4, TokenOnlyInEmail: true,
			UserID: identity.NewID(), DeliveryEmail: "alice@home.example", SetupEpoch: 5, Note: "See you on Monday",
			EndsAtMs: 6, Language: "hi", HandedOver: true, WrongCodes: 7,
		}
		require.NoError(t, invitations.Insert(ctx, row))
		assert.Equal(t, row, offerRead(ctx, t, db, row.ID))
	})
	t.Run("a guest with an end and a language", func(t *testing.T) {
		t.Parallel()
		row := offerRow(ctx, domainTenant(ctx, t, db, "Acme"), "alice@acme.example", func(row *identity.TenantInvitation) {
			row.Role, row.EndsAtMs, row.Language = identity.RoleGuest, 20_000, "ar"
		})
		require.NoError(t, invitations.Insert(ctx, row))
		assert.Equal(t, row, offerRead(ctx, t, db, row.ID))
	})
	t.Run("a second open one for the address is refused", func(t *testing.T) {
		t.Parallel()
		acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
		require.NoError(t, invitations.Insert(ctx, offerRow(ctx, acme, "alice@acme.example")))
		domainRefused(t, invitations.Insert(ctx, offerRow(ctx, acme, "alice@acme.example")), oneOpen)
		domainRefused(t, invitations.Insert(ctx, offerRow(ctx, acme, "Alice@Acme.example")), oneOpen)
		require.NoError(t, invitations.Insert(ctx, offerRow(ctx, beta, "alice@acme.example")), "another company's")
		require.NoError(t, invitations.Insert(ctx, offerRow(ctx, acme, "alice@acme.example",
			offerSetup(identity.NewID(), "alice@home.example"))), "a link that sets up an account of that address")
	})
	t.Run("a second beside one that is over is not refused", func(t *testing.T) {
		t.Parallel()
		acme := domainTenant(ctx, t, db, "Acme")
		for _, status := range []string{identity.InvitationRevoked, identity.InvitationAccepted, "expired", identity.InvitationPending} {
			require.NoError(t, invitations.Insert(ctx, offerRow(ctx, acme, "alice@acme.example", offerIn(status))), status)
		}
	})
	t.Run("a second open set-up of one account is refused, a link or a code", func(t *testing.T) {
		t.Parallel()
		acme, alice := domainTenant(ctx, t, db, "Acme"), identity.NewID()
		require.NoError(t, invitations.Insert(ctx, offerRow(ctx, acme, "alice@acme.example", offerSetup(alice, "alice@home.example"))))
		domainRefused(t, invitations.Insert(ctx, offerRow(ctx, acme, "alice@acme.example", offerCode(alice))), oneSetup)
	})
	t.Run("the same token twice is refused", func(t *testing.T) {
		t.Parallel()
		acme := domainTenant(ctx, t, db, "Acme")
		first := offerRow(ctx, acme, "alice@acme.example")
		require.NoError(t, invitations.Insert(ctx, first))
		domainRefused(t, invitations.Insert(ctx, offerRow(ctx, acme, "bob@acme.example", func(row *identity.TenantInvitation) {
			row.TokenHash = first.TokenHash
		})), "tenant_invitations_project_token_uidx")
	})
}

func TestTenantInvitationsByToken(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere, acme := storetest.Project(t, db), domainTenant(ctx, t, db, "Acme")
	open := offerRow(ctx, acme, "alice@acme.example")
	revoked := offerRow(ctx, acme, "alice@acme.example", offerIn(identity.InvitationRevoked))
	accepted := offerRow(ctx, acme, "bob@acme.example", offerIn(identity.InvitationAccepted))
	setup := offerRow(ctx, acme, "carol@acme.example", offerSetup(identity.NewID(), "carol@home.example"))
	code := offerRow(ctx, acme, "dave@acme.example", offerCode(identity.NewID()))
	theirs := offerRow(elsewhere, domainTenant(elsewhere, t, db, "Acme"), "alice@acme.example")
	offerPut(ctx, t, db, open, revoked, accepted, setup, code)
	offerPut(elsewhere, t, db, theirs)

	for name, tc := range map[string]struct {
		tokenHash string
		want      *identity.TenantInvitation
	}{
		"pending":                     {open.TokenHash, &open},
		"revoked":                     {revoked.TokenHash, &revoked},
		"accepted":                    {accepted.TokenHash, &accepted},
		"a set-up link":               {setup.TokenHash, &setup},
		"none":                        {"nobody's", nil},
		"no digest":                   {"", nil},
		"another project's":           {theirs.TokenHash, nil},
		"a code that was handed over": {code.TokenHash, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := store.NewTenantInvitations(db).ByToken(ctx, identity.ProjectOf(ctx).ID, tc.tokenHash)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestTenantInvitationsGet(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	elsewhere, invitations := storetest.Project(t, db), store.NewTenantInvitations(db)
	mine := offerRow(ctx, domainTenant(ctx, t, db, "Acme"), "alice@acme.example")
	theirs := offerRow(elsewhere, domainTenant(elsewhere, t, db, "Acme"), "alice@acme.example")
	offerPut(ctx, t, db, mine)
	offerPut(elsewhere, t, db, theirs)

	got, err := invitations.Get(ctx, mine.ProjectID, mine.ID)
	require.NoError(t, err)
	assert.Equal(t, &mine, got)
	for name, id := range map[string]string{"none": "nobody's", "another project's": theirs.ID} {
		got, err := invitations.Get(ctx, mine.ProjectID, id)
		require.NoError(t, err, name)
		assert.Nil(t, got, name)
	}
}

func TestTenantInvitationsLock(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	elsewhere, acme, invitations := storetest.Project(t, db), domainTenant(ctx, t, db, "Acme"), store.NewTenantInvitations(db)
	projectID := identity.ProjectOf(ctx).ID
	theirs := offerRow(elsewhere, domainTenant(elsewhere, t, db, "Acme"), "alice@acme.example")
	offerPut(elsewhere, t, db, theirs)

	t.Run("there, and held until the end", func(t *testing.T) {
		row := offerRow(ctx, acme, "alice@acme.example")
		offerPut(ctx, t, db, row)
		require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
			got, err := invitations.Lock(inside, projectID, row.ID)
			require.NoError(t, err)
			assert.Equal(t, &row, got)
			assert.True(t, namesWaits(ctx, t, db, func(ctx context.Context) error {
				_, err := invitations.Lock(ctx, projectID, row.ID)
				return err
			}))
			return nil
		}))
	})
	t.Run("none, and another project's", func(t *testing.T) {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			for _, id := range []string{"nobody's", theirs.ID} {
				got, err := invitations.Lock(ctx, projectID, id)
				require.NoError(t, err)
				assert.Nil(t, got)
			}
			return nil
		}))
	})
	t.Run("outside a transaction", func(t *testing.T) {
		_, err := invitations.Lock(ctx, projectID, "any")
		require.ErrorIs(t, err, store.ErrNoTransaction)
	})
	for _, tc := range []struct{ first, second string }{
		{identity.InvitationAccepted, identity.InvitationRevoked},
		{identity.InvitationRevoked, identity.InvitationAccepted},
	} {
		t.Run(tc.first+" and "+tc.second+" at the same moment", func(t *testing.T) {
			row := offerRow(ctx, domainTenant(ctx, t, db, "Beta"), "alice@acme.example")
			offerPut(ctx, t, db, row)
			finish := func(to, found string) func(ctx context.Context) error {
				return func(ctx context.Context) error {
					got, err := invitations.Lock(ctx, projectID, row.ID)
					if err != nil {
						return err
					}
					assert.Equal(t, found, got.Status)
					_, err = invitations.Finish(ctx, projectID, row.ID, to, 2000)
					return err
				}
			}
			sessionTurns(ctx, t, db, finish(tc.first, identity.InvitationPending), finish(tc.second, tc.first))
			assert.Equal(t, tc.first, offerRead(ctx, t, db, row.ID).Status)
		})
	}
}

func TestTenantInvitationsList(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
	named := func(id string) func(*identity.TenantInvitation) {
		return func(row *identity.TenantInvitation) { row.ID = acme + "/" + id }
	}
	pending := offerRow(ctx, acme, "alice@acme.example", named("a"), offerAt(3000))
	accepted := offerRow(ctx, acme, "bob@acme.example", named("b"), offerAt(2000), offerIn(identity.InvitationAccepted))
	revoked := offerRow(ctx, acme, "carol@acme.example", named("c"), offerAt(2000), offerIn(identity.InvitationRevoked))
	expired := offerRow(ctx, acme, "dave@acme.example", named("d"), offerAt(1000), offerIn("expired"))
	setup := offerRow(ctx, acme, "erin@acme.example", named("e"), offerAt(4000), offerSetup(identity.NewID(), "erin@home.example"))
	offerPut(ctx, t, db, pending, accepted, revoked, expired, setup, offerRow(ctx, beta, "alice@acme.example"))

	for name, tc := range map[string]struct {
		projectID, tenantID string
		want                []identity.TenantInvitation
	}{
		"the newest first, two of one millisecond by their ids": {
			identity.ProjectOf(ctx).ID, acme, []identity.TenantInvitation{setup, pending, revoked, accepted, expired},
		},
		"none":                     {identity.ProjectOf(ctx).ID, domainTenant(ctx, t, db, "Empty"), []identity.TenantInvitation{}},
		"asked in another project": {identity.ProjectOf(storetest.Project(t, db)).ID, acme, []identity.TenantInvitation{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := store.NewTenantInvitations(db).List(ctx, tc.projectID, tc.tenantID)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestTenantInvitationsCounts(t *testing.T) {
	t.Parallel()
	const since, inside = int64(5000), int64(5001)
	const mailbox = "alice@acme.example"

	for name, tc := range map[string]struct {
		// rows gets the company that asks and another.
		rows func(ctx context.Context, acme, beta string) []identity.TenantInvitation
		want store.InvitationCounts
	}{
		"none": {func(context.Context, string, string) []identity.TenantInvitation { return nil }, store.InvitationCounts{}},
		"of the company alone": {func(ctx context.Context, acme, _ string) []identity.TenantInvitation {
			return []identity.TenantInvitation{
				offerRow(ctx, acme, "bob@acme.example", offerAt(inside), offerBy("somebody")),
				offerRow(ctx, acme, "carol@acme.example", offerAt(inside), offerBy("somebody")),
			}
		}, store.InvitationCounts{OfTenant: 2}},
		"of the inviter alone, over all companies": {func(ctx context.Context, _, beta string) []identity.TenantInvitation {
			return []identity.TenantInvitation{offerRow(ctx, beta, "bob@acme.example", offerAt(inside))}
		}, store.InvitationCounts{OfInviter: 1}},
		"to the mailbox alone, from all companies": {func(ctx context.Context, _, beta string) []identity.TenantInvitation {
			return []identity.TenantInvitation{offerRow(ctx, beta, "Alice@acme.example", offerAt(inside), offerBy("somebody"))}
		}, store.InvitationCounts{ToMailbox: 1}},
		"all four, by one": {func(ctx context.Context, acme, _ string) []identity.TenantInvitation {
			return []identity.TenantInvitation{offerRow(ctx, acme, mailbox, offerAt(inside))}
		}, store.InvitationCounts{OfTenant: 1, OfInviter: 1, ToMailbox: 1, LastToSame: inside}},
		"revoked and accepted ones count": {func(ctx context.Context, acme, _ string) []identity.TenantInvitation {
			return []identity.TenantInvitation{
				offerRow(ctx, acme, mailbox, offerAt(inside), offerIn(identity.InvitationRevoked)),
				offerRow(ctx, acme, mailbox, offerAt(inside+1), offerIn(identity.InvitationAccepted)),
			}
		}, store.InvitationCounts{OfTenant: 2, OfInviter: 2, ToMailbox: 2, LastToSame: inside + 1}},
		"one just outside the time is only the last to the same address": {func(ctx context.Context, acme, _ string) []identity.TenantInvitation {
			return []identity.TenantInvitation{offerRow(ctx, acme, mailbox, offerAt(since))}
		}, store.InvitationCounts{LastToSame: since}},
		"a set-up link counts for the mailbox it went to": {func(ctx context.Context, acme, _ string) []identity.TenantInvitation {
			return []identity.TenantInvitation{
				offerRow(ctx, acme, "sam@acme.example", offerAt(inside), offerBy("somebody"), offerSetup("sam", mailbox)),
			}
		}, store.InvitationCounts{OfTenant: 1, ToMailbox: 1, LastToSame: inside}},
		"and not for the account's own address": {func(ctx context.Context, acme, _ string) []identity.TenantInvitation {
			return []identity.TenantInvitation{
				offerRow(ctx, acme, mailbox, offerAt(inside), offerBy("somebody"), offerSetup("alice", "alice@home.example")),
			}
		}, store.InvitationCounts{OfTenant: 1}},
		"a code that was handed over went to no mailbox": {func(ctx context.Context, acme, _ string) []identity.TenantInvitation {
			return []identity.TenantInvitation{offerRow(ctx, acme, mailbox, offerAt(inside), offerBy("somebody"), offerCode("alice"))}
		}, store.InvitationCounts{OfTenant: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
			offerPut(ctx, t, db, tc.rows(ctx, acme, beta)...)
			elsewhere := storetest.Project(t, db)
			offerPut(elsewhere, t, db, offerRow(elsewhere, domainTenant(elsewhere, t, db, "Acme"), mailbox, offerAt(inside)))

			got, err := store.NewTenantInvitations(db).Counts(ctx, identity.ProjectOf(ctx).ID, acme, "admin", mailbox, since)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("nobody and no mailbox count for nothing", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		acme := domainTenant(ctx, t, db, "Acme")
		offerPut(ctx, t, db, offerRow(ctx, acme, "", offerAt(inside), offerBy(""), offerIn(identity.InvitationAccepted)))
		got, err := store.NewTenantInvitations(db).Counts(ctx, identity.ProjectOf(ctx).ID, acme, "", "", since)
		require.NoError(t, err)
		assert.Equal(t, store.InvitationCounts{OfTenant: 1}, got)
	})
}

func TestTenantInvitationsWaits(t *testing.T) {
	t.Parallel()
	const now = int64(5000)
	place := func(change func(*identity.TenantMembership)) func(*offerWaiting) {
		return func(w *offerWaiting) { change(&w.place) }
	}
	offer := func(change func(*identity.TenantInvitation)) func(*offerWaiting) {
		return func(w *offerWaiting) { change(&w.offer) }
	}
	company := func(change func(*identity.Tenant)) func(*offerWaiting) {
		return func(w *offerWaiting) { change(&w.company) }
	}

	for name, tc := range map[string]struct {
		change func(*offerWaiting)
		want   bool
	}{
		"open, from an owner":              {place(func(p *identity.TenantMembership) { p.Role = identity.RoleOwner }), true},
		"open, from an admin":              {func(*offerWaiting) {}, true},
		"in its last millisecond":          {offer(func(o *identity.TenantInvitation) { o.ExpiresAtMs = now + 1 }), true},
		"expired exactly now":              {offer(func(o *identity.TenantInvitation) { o.ExpiresAtMs = now }), false},
		"revoked":                          {offer(offerIn(identity.InvitationRevoked)), false},
		"accepted":                         {offer(offerIn(identity.InvitationAccepted)), false},
		"a set-up link":                    {offer(offerSetup("sam", "sam@home.example")), false},
		"in a company nobody claimed yet":  {company(companyIn("latent")), true},
		"in a company that is suspended":   {company(companyIn("suspended")), false},
		"in a company somebody made":       {company(companyMadeBy("bob")), false},
		"the inviter was removed":          {func(w *offerWaiting) { w.noPlace = true }, false},
		"the inviter was made a member":    {place(func(p *identity.TenantMembership) { p.Role = identity.RoleMember }), false},
		"the inviter was suspended":        {place(func(p *identity.TenantMembership) { p.Status = identity.PlaceSuspended }), false},
		"the inviter's place is paused":    {place(func(p *identity.TenantMembership) { p.Status = identity.PlacePaused }), false},
		"the inviter's place ends now":     {place(func(p *identity.TenantMembership) { p.EndsAtMs = now }), false},
		"the inviter's place ends later":   {place(func(p *identity.TenantMembership) { p.EndsAtMs = now + 1 }), true},
		"the inviter was deactivated":      {func(w *offerWaiting) { w.account = "deactivated" }, false},
		"the inviter is about to leave":    {func(w *offerWaiting) { w.account = identity.StatusPendingDeletion }, true},
		"from the company's directory":     {offer(offerBy("directory")), true},
		"a directory's that was suspended": {func(w *offerWaiting) { w.offer.InvitedBy, w.company.Status = "directory", "suspended" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			storetest.Accounts(ctx, t, db, 1)
			w := offerWaiting{company: companyRow(ctx, "acme", 1), account: identity.StatusActive}
			inviter := storetest.AccountID(ctx, 1)
			w.offer = offerRow(ctx, w.company.ID, "alice@acme.example", offerBy(inviter))
			w.place = placesRow(ctx, w.company.ID, inviter, func(p *identity.TenantMembership) { p.Role = identity.RoleAdmin })
			tc.change(&w)
			w.put(ctx, t, db, inviter)

			for _, address := range []string{"alice@acme.example", "Alice@ACME.example"} {
				got, err := store.NewTenantInvitations(db).Waits(ctx, identity.ProjectOf(ctx).ID, address, now)
				require.NoError(t, err)
				assert.Equal(t, tc.want, got, address)
			}
			for other, ask := range map[string]struct{ projectID, address string }{
				"another address": {identity.ProjectOf(ctx).ID, "bob@acme.example"},
				"another project": {identity.ProjectOf(storetest.Project(t, db)).ID, "alice@acme.example"},
			} {
				got, err := store.NewTenantInvitations(db).Waits(ctx, ask.projectID, ask.address, now)
				require.NoError(t, err)
				assert.False(t, got, other)
			}
		})
	}
}

// offerWaiting is an invitation with everything that decides whether it can be used.
type offerWaiting struct {
	company identity.Tenant
	offer   identity.TenantInvitation
	place   identity.TenantMembership
	noPlace bool
	// account is the status of the inviter's account.
	account string
}

func (w offerWaiting) put(ctx context.Context, t *testing.T, db *store.DB, inviter string) {
	t.Helper()
	companyAdd(ctx, t, db, w.company)
	offerPut(ctx, t, db, w.offer)
	if !w.noPlace {
		placesAdd(ctx, t, db, w.place)
	}
	_, err := db.Exec(ctx, `UPDATE users SET status = $3 WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, inviter, w.account)
	require.NoError(t, err)
}

func TestTenantInvitationsOpen(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	invitations := store.NewTenantInvitations(db)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
	projectID, elsewhere := identity.ProjectOf(ctx).ID, storetest.Project(t, db)
	open := offerRow(ctx, acme, "alice@acme.example")
	offerPut(
		ctx, t, db, open,
		offerRow(ctx, acme, "alice@acme.example", offerIn(identity.InvitationRevoked)),
		offerRow(ctx, acme, "alice@acme.example", offerSetup(identity.NewID(), "alice@home.example")),
		offerRow(ctx, acme, "carol@acme.example", offerIn(identity.InvitationAccepted)),
		offerRow(ctx, acme, "dave@acme.example", offerSetup(identity.NewID(), "dave@home.example")),
		offerRow(ctx, beta, "bob@acme.example"),
	)

	for _, tc := range []struct {
		name      string
		projectID string
		tenantID  string
		address   string
		nowMs     int64
		want      *identity.TenantInvitation
	}{
		{"open", projectID, acme, "alice@acme.example", 8999, &open},
		{"in capitals", projectID, acme, "Alice@ACME.example", 8999, &open},
		{"at the moment it runs out", projectID, acme, "alice@acme.example", 9000, nil},
		{"accepted before", projectID, acme, "carol@acme.example", 8999, nil},
		{"a link that sets up an account", projectID, acme, "dave@acme.example", 8999, nil},
		{"open in another company", projectID, acme, "bob@acme.example", 8999, nil},
		{"asked by another company", projectID, beta, "alice@acme.example", 8999, nil},
		{"asked in another project", identity.ProjectOf(elsewhere).ID, acme, "alice@acme.example", 8999, nil},
		{"no address", projectID, acme, "", 8999, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := invitations.Open(ctx, tc.projectID, tc.tenantID, tc.address, tc.nowMs)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestTenantInvitationsFinish(t *testing.T) {
	t.Parallel()

	for to, acceptedAtMs := range map[string]int64{
		identity.InvitationAccepted: 2000, identity.InvitationRevoked: 0, "expired": 0,
	} {
		t.Run("to "+to+", once", func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			invitations := store.NewTenantInvitations(db)
			row := offerRow(ctx, domainTenant(ctx, t, db, "Acme"), "alice@acme.example")
			offerPut(ctx, t, db, row)
			finished, err := invitations.Finish(ctx, row.ProjectID, row.ID, to, 2000)
			require.NoError(t, err)
			assert.True(t, finished)

			want := row
			want.Status, want.AcceptedAtMs = to, acceptedAtMs
			assert.Equal(t, want, offerRead(ctx, t, db, row.ID))
			for _, again := range []string{to, identity.InvitationRevoked, identity.InvitationAccepted} {
				finished, err = invitations.Finish(ctx, row.ProjectID, row.ID, again, 3000)
				require.NoError(t, err)
				assert.False(t, finished, "%s after %s", again, to)
			}
			assert.Equal(t, want, offerRead(ctx, t, db, row.ID))
		})
	}
	t.Run("two at once finish it once", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, sessionConns)
		row := offerRow(ctx, domainTenant(ctx, t, db, "Acme"), "alice@acme.example")
		offerPut(ctx, t, db, row)
		states := [2]string{identity.InvitationAccepted, identity.InvitationRevoked}
		var finished [2]bool
		finish := func(i int) func(ctx context.Context) error {
			return func(ctx context.Context) (err error) {
				finished[i], err = store.NewTenantInvitations(db).Finish(ctx, row.ProjectID, row.ID, states[i], 2000)
				return err
			}
		}
		sessionAtOnce(ctx, t, db, finish(0), finish(1))
		require.NotEqual(t, finished[0], finished[1])
		won := states[0]
		if finished[1] {
			won = states[1]
		}
		assert.Equal(t, won, offerRead(ctx, t, db, row.ID).Status)
	})
	t.Run("another project's stays", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		row := offerRow(ctx, domainTenant(ctx, t, db, "Acme"), "alice@acme.example")
		offerPut(ctx, t, db, row)
		finished, err := store.NewTenantInvitations(db).Finish(ctx, identity.ProjectOf(storetest.Project(t, db)).ID, row.ID, identity.InvitationRevoked, 2000)
		require.NoError(t, err)
		assert.False(t, finished)
		assert.Equal(t, row, offerRead(ctx, t, db, row.ID))
	})
}

func TestTenantInvitationsRevokeOpen(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	invitations := store.NewTenantInvitations(db)
	acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
	open := offerRow(ctx, acme, "alice@acme.example")
	accepted := offerRow(ctx, acme, "alice@acme.example", offerIn(identity.InvitationAccepted))
	setup := offerRow(ctx, acme, "alice@acme.example", offerSetup(identity.NewID(), "alice@home.example"))
	another := offerRow(ctx, acme, "bob@acme.example")
	theirs := offerRow(ctx, beta, "alice@acme.example")
	offerPut(ctx, t, db, open, accepted, setup, another, theirs)

	revoked, err := invitations.RevokeOpen(ctx, identity.ProjectOf(ctx).ID, acme, "Alice@acme.example")
	require.NoError(t, err)
	assert.True(t, revoked)
	assert.Equal(t, []string{"revoked", "accepted", "pending", "pending", "pending"},
		offerStates(ctx, t, db, open, accepted, setup, another, theirs))

	revoked, err = invitations.RevokeOpen(ctx, identity.ProjectOf(ctx).ID, acme, "alice@acme.example")
	require.NoError(t, err)
	assert.False(t, revoked, "none is open")
	revoked, err = invitations.RevokeOpen(ctx, identity.ProjectOf(storetest.Project(t, db)).ID, beta, "alice@acme.example")
	require.NoError(t, err)
	assert.False(t, revoked, "asked in another project")
}

func TestTenantInvitationsRevokeTo(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		addresses []string
		revoked   int
		// ended are those of rows that are open no more.
		ended []string
	}{
		"of two companies":                      {[]string{"alice@acme.example"}, 2, []string{"alice in acme", "alice in beta"}},
		"two addresses":                         {[]string{"alice@acme.example", "bob@acme.example"}, 3, []string{"alice in acme", "alice in beta", "bob"}},
		"in capitals":                           {[]string{"BOB@acme.example"}, 1, []string{"bob"}},
		"as the person wrote it, with a tag":    {[]string{"bob+work@acme.example"}, 1, []string{"bob"}},
		"a set-up link that went there":         {[]string{"sam@home.example"}, 1, []string{"sam's set-up"}},
		"a set-up link of that account":         {[]string{"sam@acme.example"}, 1, []string{"sam's set-up"}},
		"an accepted one stays":                 {[]string{"carol@acme.example"}, 0, nil},
		"one nobody was invited at":             {[]string{"dave@acme.example"}, 0, nil},
		"no address revokes none":               {nil, 0, nil},
		"an address that is empty revokes none": {[]string{"", " "}, 0, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			elsewhere := storetest.Project(t, db)
			acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
			rows := map[string]identity.TenantInvitation{
				"alice in acme": offerRow(ctx, acme, "alice@acme.example"),
				"alice in beta": offerRow(ctx, beta, "alice@acme.example"),
				"bob":           offerRow(ctx, acme, "bob@acme.example"),
				"carol":         offerRow(ctx, acme, "carol@acme.example", offerIn(identity.InvitationAccepted)),
				"sam's set-up":  offerRow(ctx, acme, "sam@acme.example", offerSetup("sam", "sam@home.example")),
				"a code":        offerRow(ctx, acme, "erin@acme.example", offerCode("erin")),
			}
			theirs := offerRow(elsewhere, domainTenant(elsewhere, t, db, "Acme"), "alice@acme.example")
			for _, row := range rows {
				offerPut(ctx, t, db, row)
			}
			offerPut(elsewhere, t, db, theirs)

			revoked, err := store.NewTenantInvitations(db).RevokeTo(ctx, identity.ProjectOf(ctx).ID, tc.addresses)
			require.NoError(t, err)
			assert.Equal(t, tc.revoked, revoked)
			var ended []string
			for name, row := range rows {
				if offerRead(ctx, t, db, row.ID).Status != row.Status {
					ended = append(ended, name)
				}
			}
			assert.ElementsMatch(t, tc.ended, ended)
			assert.Equal(t, theirs, offerRead(ctx, t, db, theirs.ID), "another project's stays")
		})
	}
}

func TestTenantInvitationsRevokeOwnTo(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		addresses []string
		// ended are those of rows that are open no more.
		ended []string
	}{
		"one address":                           {[]string{"alice@acme.example"}, []string{"alice"}},
		"two addresses":                         {[]string{"alice@acme.example", "bob@acme.example"}, []string{"alice", "bob"}},
		"in capitals and with a tag":            {[]string{"BOB+work@acme.example"}, []string{"bob"}},
		"a set-up link that went there":         {[]string{"sam@home.example"}, []string{"sam's set-up"}},
		"an accepted one stays":                 {[]string{"carol@acme.example"}, nil},
		"one that only another company invited": {[]string{"dave@acme.example"}, nil},
		"no address revokes none":               {nil, nil},
		"an address that is empty revokes none": {[]string{"", " "}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			elsewhere := storetest.Project(t, db)
			acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
			rows := map[string]identity.TenantInvitation{
				"alice":        offerRow(ctx, acme, "alice@acme.example"),
				"bob":          offerRow(ctx, acme, "bob@acme.example"),
				"carol":        offerRow(ctx, acme, "carol@acme.example", offerIn(identity.InvitationAccepted)),
				"sam's set-up": offerRow(ctx, acme, "sam@acme.example", offerSetup("sam", "sam@home.example")),
				"a code":       offerRow(ctx, acme, "erin@acme.example", offerCode("erin")),
				"beta's alice": offerRow(ctx, beta, "alice@acme.example"),
				"beta's dave":  offerRow(ctx, beta, "dave@acme.example"),
			}
			theirs := offerRow(elsewhere, domainTenant(elsewhere, t, db, "Acme"), "alice@acme.example")
			for _, row := range rows {
				offerPut(ctx, t, db, row)
			}
			offerPut(elsewhere, t, db, theirs)

			n, err := store.NewTenantInvitations(db).RevokeOwnTo(ctx, identity.ProjectOf(ctx).ID, acme, tc.addresses)

			require.NoError(t, err)
			assert.Equal(t, len(tc.ended), n)
			var ended []string
			for name, row := range rows {
				if offerRead(ctx, t, db, row.ID).Status != row.Status {
					ended = append(ended, name)
				}
			}
			assert.ElementsMatch(t, tc.ended, ended)
			assert.Equal(t, theirs, offerRead(ctx, t, db, theirs.ID), "another project's stays")
		})
	}
}

func TestTenantInvitationsRevokeOn(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		domain string
		// ended are those of rows that are open no more.
		ended []string
	}{
		"every open one of the company":             {"acme.example", []string{"alice", "bob", "sam's set-up", "a code"}},
		"in capitals and with a dot at its end":     {"ACME.example.", []string{"alice", "bob", "sam's set-up", "a code"}},
		"a set-up link that went there":             {"home.example", []string{"sam's set-up"}},
		"a domain below it is another":              {"sales.acme.example", []string{"dave"}},
		"a domain that only ends the same":          {"me.example", nil},
		"one nobody was invited at":                 {"other.example", nil},
		"no domain revokes none, whatever is there": {"", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			elsewhere := storetest.Project(t, db)
			acme, beta := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta")
			rows := map[string]identity.TenantInvitation{
				"alice":        offerRow(ctx, acme, "alice@acme.example"),
				"bob":          offerRow(ctx, acme, "bob@acme.example"),
				"carol":        offerRow(ctx, acme, "carol@acme.example", offerIn(identity.InvitationAccepted)),
				"dave":         offerRow(ctx, acme, "dave@sales.acme.example"),
				"sam's set-up": offerRow(ctx, acme, "sam@acme.example", offerSetup("sam", "sam@home.example")),
				"a code":       offerRow(ctx, acme, "erin@acme.example", offerCode("erin")),
				"beta's alice": offerRow(ctx, beta, "alice@acme.example"),
			}
			theirs := offerRow(elsewhere, domainTenant(elsewhere, t, db, "Acme"), "alice@acme.example")
			for _, row := range rows {
				offerPut(ctx, t, db, row)
			}
			offerPut(elsewhere, t, db, theirs)

			n, err := store.NewTenantInvitations(db).RevokeOn(ctx, identity.ProjectOf(ctx).ID, acme, tc.domain)

			require.NoError(t, err)
			assert.Equal(t, len(tc.ended), n)
			var ended []string
			for name, row := range rows {
				if offerRead(ctx, t, db, row.ID).Status != row.Status {
					ended = append(ended, name)
				}
			}
			assert.ElementsMatch(t, tc.ended, ended)
			assert.Equal(t, theirs, offerRead(ctx, t, db, theirs.ID), "another project's stays")
		})
	}
}

func TestTenantInvitationsRevokeSetups(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	invitations, projectID := store.NewTenantInvitations(db), identity.ProjectOf(ctx).ID
	acme, alice, bob, carol := domainTenant(ctx, t, db, "Acme"), identity.NewID(), identity.NewID(), identity.NewID()
	link := offerRow(ctx, acme, "alice@acme.example", offerSetup(alice, "alice@home.example"))
	before := offerRow(ctx, acme, "alice@acme.example", offerSetup(alice, "alice@home.example"), offerIn(identity.InvitationAccepted))
	ordinary := offerRow(ctx, acme, "alice@acme.example")
	code := offerRow(ctx, acme, "bob@acme.example", offerCode(bob))
	offerPut(ctx, t, db, link, before, ordinary, code)

	for _, tc := range []struct {
		name, projectID, userID string
		revoked                 int
		states                  []string
	}{
		{"in another project", identity.ProjectOf(storetest.Project(t, db)).ID, alice, 0, []string{"pending", "accepted", "pending", "pending"}},
		{"none", projectID, carol, 0, []string{"pending", "accepted", "pending", "pending"}},
		{"a link, and an ordinary one to the address stays", projectID, alice, 1, []string{"revoked", "accepted", "pending", "pending"}},
		{"a code", projectID, bob, 1, []string{"revoked", "accepted", "pending", "revoked"}},
		{"again", projectID, alice, 0, []string{"revoked", "accepted", "pending", "revoked"}},
	} {
		revoked, err := invitations.RevokeSetups(ctx, tc.projectID, tc.userID)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.revoked, revoked, tc.name)
		assert.Equal(t, tc.states, offerStates(ctx, t, db, link, before, ordinary, code), tc.name)
	}
	_, err := invitations.RevokeSetups(ctx, projectID, "")
	require.Error(t, err, "no account is named")
	assert.Equal(t, "pending", offerRead(ctx, t, db, ordinary.ID).Status)
}

func TestTenantInvitationsAcceptSetup(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	const now = int64(5000)
	invitations, projectID := store.NewTenantInvitations(db), identity.ProjectOf(ctx).ID
	acme := domainTenant(ctx, t, db, "Acme")
	until := func(ms int64) func(*identity.TenantInvitation) {
		return func(row *identity.TenantInvitation) { row.ExpiresAtMs = ms }
	}
	alice, bob, carol, dave := identity.NewID(), identity.NewID(), identity.NewID(), identity.NewID()
	link := offerRow(ctx, acme, "alice@acme.example", offerSetup(alice, "alice@home.example"), until(now+1))
	revoked := offerRow(ctx, acme, "alice@acme.example", offerSetup(alice, "alice@home.example"), offerIn(identity.InvitationRevoked))
	ordinary := offerRow(ctx, acme, "alice@acme.example")
	code := offerRow(ctx, acme, "bob@acme.example", offerCode(bob), until(now+1))
	over := offerRow(ctx, acme, "carol@acme.example", offerSetup(carol, "carol@home.example"), until(now))
	offerPut(ctx, t, db, link, revoked, ordinary, code, over)

	for _, tc := range []struct {
		name, projectID, userID, accepted string
		states                            []string
	}{
		{"in another project", identity.ProjectOf(storetest.Project(t, db)).ID, alice, "", []string{"pending", "revoked", "pending", "pending", "pending"}},
		{"none", projectID, dave, "", []string{"pending", "revoked", "pending", "pending", "pending"}},
		{"one that ran out just now", projectID, carol, "", []string{"pending", "revoked", "pending", "pending", "pending"}},
		{"a link, and no other of theirs", projectID, alice, link.ID, []string{"accepted", "revoked", "pending", "pending", "pending"}},
		{"again", projectID, alice, "", []string{"accepted", "revoked", "pending", "pending", "pending"}},
		{"a code", projectID, bob, code.ID, []string{"accepted", "revoked", "pending", "accepted", "pending"}},
	} {
		accepted, err := invitations.AcceptSetup(ctx, tc.projectID, tc.userID, now)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.accepted, accepted, tc.name)
		assert.Equal(t, tc.states, offerStates(ctx, t, db, link, revoked, ordinary, code, over), tc.name)
	}
	assert.Equal(t, now, offerRead(ctx, t, db, link.ID).AcceptedAtMs)
	_, err := invitations.AcceptSetup(ctx, projectID, "", now)
	require.Error(t, err, "no account is named")
	assert.Equal(t, "pending", offerRead(ctx, t, db, ordinary.ID).Status)
}

func TestTenantInvitationsOpenCode(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	const now = int64(5000)
	invitations, projectID := store.NewTenantInvitations(db), identity.ProjectOf(ctx).ID
	acme := domainTenant(ctx, t, db, "Acme")
	until := func(ms int64) func(*identity.TenantInvitation) {
		return func(row *identity.TenantInvitation) { row.ExpiresAtMs = ms }
	}
	alice, bob, carol, dave := identity.NewID(), identity.NewID(), identity.NewID(), identity.NewID()
	open := offerRow(ctx, acme, "alice@acme.example", offerCode(alice), until(now+1))
	offerPut(ctx, t, db,
		open,
		offerRow(ctx, acme, "alice@acme.example", offerCode(alice), offerIn(identity.InvitationRevoked)),
		offerRow(ctx, acme, "bob@acme.example", offerCode(bob), until(now)),
		offerRow(ctx, acme, "carol@acme.example", offerCode(carol), offerIn(identity.InvitationRevoked)),
		offerRow(ctx, acme, "dave@acme.example", offerSetup(dave, "dave@home.example")),
		offerRow(ctx, acme, "erin@acme.example"),
	)

	for _, tc := range []struct {
		name, projectID, userID string
		want                    *identity.TenantInvitation
	}{
		{"open", projectID, alice, &open},
		{"expired exactly now", projectID, bob, nil},
		{"revoked", projectID, carol, nil},
		{"only a link is open", projectID, dave, nil},
		{"nobody is named", projectID, "", nil},
		{"in another project", identity.ProjectOf(storetest.Project(t, db)).ID, alice, nil},
	} {
		require.NoError(t, db.InTx(ctx, func(ctx context.Context) error {
			got, err := invitations.OpenCode(ctx, tc.projectID, tc.userID, now)
			assert.Equal(t, tc.want, got, tc.name)
			return err
		}))
	}
	_, err := invitations.OpenCode(ctx, projectID, alice, now)
	require.ErrorIs(t, err, store.ErrNoTransaction)

	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		if _, err := invitations.OpenCode(inside, projectID, alice, now); err != nil {
			return err
		}
		assert.True(t, namesWaits(ctx, t, db, func(ctx context.Context) error {
			_, err := invitations.OpenCode(ctx, projectID, alice, now)
			return err
		}), "a second transaction waits")
		return nil
	}))
}

func TestTenantInvitationsWrongCode(t *testing.T) {
	t.Parallel()
	const limit = 5

	t.Run("the first four leave it, and the fifth ends it", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		invitations := store.NewTenantInvitations(db)
		row := offerRow(ctx, domainTenant(ctx, t, db, "Acme"), "alice@acme.example", offerCode(identity.NewID()))
		offerPut(ctx, t, db, row)
		for wrong := 1; wrong <= limit; wrong++ {
			stands, err := invitations.WrongCode(ctx, row.ProjectID, row.ID, limit)
			require.NoError(t, err)
			assert.Equal(t, wrong < limit, stands, strconv.Itoa(wrong))
			assert.Equal(t, wrong, offerRead(ctx, t, db, row.ID).WrongCodes)
		}
		assert.Equal(t, identity.InvitationRevoked, offerRead(ctx, t, db, row.ID).Status)

		stands, err := invitations.WrongCode(ctx, row.ProjectID, row.ID, limit)
		require.NoError(t, err)
		assert.False(t, stands, "it is revoked already")
		assert.Equal(t, limit, offerRead(ctx, t, db, row.ID).WrongCodes)
	})
	t.Run("ten at once are all counted", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t, sessionConns)
		row := offerRow(ctx, domainTenant(ctx, t, db, "Acme"), "alice@acme.example", offerCode(identity.NewID()))
		offerPut(ctx, t, db, row)
		stood := make([]bool, 10)
		guesses := make([]func(ctx context.Context) error, len(stood))
		for i := range guesses {
			guesses[i] = func(ctx context.Context) (err error) {
				stood[i], err = store.NewTenantInvitations(db).WrongCode(ctx, row.ProjectID, row.ID, len(stood))
				return err
			}
		}
		sessionAtOnce(ctx, t, db, guesses...)
		left := 0
		for _, stands := range stood {
			if stands {
				left++
			}
		}
		assert.Equal(t, len(stood)-1, left, "only the last of them ended it")
		got := offerRead(ctx, t, db, row.ID)
		assert.Equal(t, len(stood), got.WrongCodes)
		assert.Equal(t, identity.InvitationRevoked, got.Status)
	})
	t.Run("one that is not there, and another project's", func(t *testing.T) {
		t.Parallel()
		db, ctx := storetest.New(t)
		row := offerRow(ctx, domainTenant(ctx, t, db, "Acme"), "alice@acme.example", offerCode(identity.NewID()))
		offerPut(ctx, t, db, row)
		for _, which := range [][2]string{{row.ProjectID, "nobody's"}, {identity.ProjectOf(storetest.Project(t, db)).ID, row.ID}} {
			stands, err := store.NewTenantInvitations(db).WrongCode(ctx, which[0], which[1], limit)
			require.NoError(t, err)
			assert.False(t, stands)
		}
		assert.Equal(t, row, offerRead(ctx, t, db, row.ID))
	})
}
