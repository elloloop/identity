package store_test

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// mergesAt is when the merges of the tests are made.
const mergesAt = int64(77)

// mergesPair adds the account that goes and the one that stays to the project of ctx.
func mergesPair(ctx context.Context, t *testing.T, db *store.DB) (from, to string) {
	t.Helper()
	return usersAdd(ctx, t, db, "from"), usersAdd(ctx, t, db, "to")
}

// mergesRows returns what a statement finds in the project of ctx, which is $1, in the order of the text. An account and
// a company are in it by the name the test gave them.
func mergesRows(ctx context.Context, t *testing.T, db *store.DB, sql string) []string {
	t.Helper()
	project := identity.ProjectOf(ctx).ID
	rows, err := store.All[string](ctx, db, sql, project)
	require.NoError(t, err)
	names := strings.NewReplacer(project+"/", "", "-"+project, "")
	for i := range rows {
		rows[i] = names.Replace(rows[i])
	}
	slices.Sort(rows)
	return rows
}

// mergesBy hangs a place on a name, as every person's place does.
func mergesBy(row *identity.TenantMembership) { row.IdentifierID = "mail" }

// mergesAsk is one guardian of a child asking somebody to look after it too, who said yes where acceptedBy names them.
func mergesAsk(ctx context.Context, t *testing.T, db *store.DB, name, childID, guardianID, acceptedBy string) {
	t.Helper()
	adminExec(ctx, t, db, `
		INSERT INTO guardian_invitations (id, project_id, child_user_id, email, invited_by_user_id, token_sha256, status, accepted_by_user_id,
			created_at_ms, expires_at_ms, ended_at_ms)
		VALUES ($2, $1, $3, $2 || '@example.com', $4, sha256(convert_to($2, 'UTF8')), CASE WHEN $5 = '' THEN 'open' ELSE 'accepted' END, $5,
			1, 9000, CASE WHEN $5 = '' THEN 0 ELSE 2 END)`, usersID(ctx, name), childID, guardianID, acceptedBy)
}

// mergesTie makes one account the guardian of another.
func mergesTie(ctx context.Context, t *testing.T, db *store.DB, guardianID, childID string, atMs int64) {
	t.Helper()
	adminExec(ctx, t, db, `INSERT INTO guardian_edges (project_id, guardian_user_id, child_user_id, created_at_ms) VALUES ($1, $2, $3, $4)`,
		guardianID, childID, atMs)
}

// mergesApproval is what a person let a non-human identity do, at revision 1. One that was revoked has the time.
func mergesApproval(ctx context.Context, t *testing.T, db *store.DB, id, ownerID string, revokedAtMs int64) {
	t.Helper()
	// The move shut the older table of clients against older servers, so the door is held open for the row.
	_, err := db.Exec(ctx, `ALTER TABLE oauth_clients DISABLE TRIGGER older_clients`)
	require.NoError(t, err)
	adminExec(ctx, t, db, `
		INSERT INTO oauth_clients (project_id, id, kind, registration_json, revision, created_at_ms, updated_at_ms, consent_revision)
		VALUES ($1, 'robots', 'native_public', '{}', 1, 1, 1, 1) ON CONFLICT DO NOTHING`)
	adminExec(ctx, t, db, `
		INSERT INTO non_human_identity_authorizations (project_id, id, client_id, owner_id, data_json, revision, revoked_at_ms, expires_at_ms)
		VALUES ($1, $2, 'robots', $3, '{}', 1, $4, 1000)`, id, ownerID, revokedAtMs)
}

func TestMergesGuarded(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	merges, other := store.NewMerges(db), storetest.Project(t, db)
	alice, bob, carol, dave := usersAdd(ctx, t, db, "alice"), usersAdd(ctx, t, db, "bob"), usersAdd(ctx, t, db, "carol"), usersAdd(ctx, t, db, "dave")
	mergesTie(ctx, t, db, alice, bob, 1)
	mergesTie(ctx, t, db, alice, carol, 1)
	mergesTie(ctx, t, db, dave, carol, 1)
	mergesTie(other, t, db, bob, dave, 1)

	for name, tc := range map[string]struct {
		ctx      context.Context
		from, to string
		want     bool
	}{
		"the one that goes is the guardian":  {ctx, alice, bob, true},
		"the one that stays is the guardian": {ctx, bob, alice, true},
		"two guardians of one child":         {ctx, alice, dave, false},
		"two children of one guardian":       {ctx, bob, carol, false},
		"neither":                            {ctx, bob, dave, false},
		"neither in another project":         {other, alice, bob, false},
	} {
		guarded, err := merges.Guarded(tc.ctx, identity.ProjectOf(tc.ctx).ID, tc.from, tc.to)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, guarded, name)
	}
}

func TestMergesMoveMarks(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		move func(m *store.Merges, ctx context.Context, projectID, from, to string) error
		// goes are the marks of the account that goes which move, and stays those that do not.
		goes, stays []string
		// had is a mark of the account that stays that what moves takes the place of.
		had string
	}{
		"names": {
			move: (*store.Merges).MoveMarks, goes: []string{"identifier"},
			stays: []string{"authenticator", "passkey", "password", "recovery_codes"},
		},
		"an authenticator": {
			move: (*store.Merges).MoveStepMarks, goes: []string{"authenticator", "recovery_codes"},
			stays: []string{"identifier", "passkey", "password"}, had: "recovery_codes",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db, ctx := storetest.New(t)
			merges, other := store.NewMerges(db), storetest.Project(t, db)
			from, to := mergesPair(ctx, t, db)
			marked := func(ctx context.Context, userID, kind, tenantID string, askedAtMs int64) {
				require.NoError(t, store.Insert(ctx, db, "credentials_under_tenant", identity.CredentialUnderTenant{
					ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: kind, CredentialID: "it", TenantID: tenantID,
					AddedAtMs: 5, ReleaseAskedAtMs: askedAtMs,
				}))
			}
			mark := func(ctx context.Context, userID, kind string, askedAtMs int64) {
				marked(ctx, userID, kind, "acme", askedAtMs)
			}
			carol, elsewhere := usersAdd(ctx, t, db, "carol"), usersAdd(other, t, db, "from")
			var want, others []string
			for _, kind := range slices.Concat(tc.goes, tc.stays) {
				mark(ctx, from, kind, 7)
				mark(ctx, carol, kind, 0)
				mark(other, elsewhere, kind, 0)
				holder := "from"
				if slices.Contains(tc.goes, kind) {
					holder = "to"
				}
				want = append(want, holder+" "+kind+" it acme 5 7", "carol "+kind+" it acme 5 0")
				others = append(others, "from "+kind+" it acme 5 0")
			}
			mark(ctx, to, tc.stays[0], 0)
			want = append(want, "to "+tc.stays[0]+" it acme 5 0")
			if tc.had != "" {
				marked(ctx, to, tc.had, "beta", 0)
			}
			marks := func(ctx context.Context) []string {
				return mergesRows(ctx, t, db, `
					SELECT concat_ws(' ', user_id, kind, credential_id, tenant_id, added_at_ms, release_asked_at_ms)
					FROM credentials_under_tenant WHERE project_id = $1`)
			}

			before := marks(ctx)
			require.NoError(t, tc.move(merges, other, identity.ProjectOf(other).ID, from, to))
			assert.Equal(t, before, marks(ctx), "another project")
			require.NoError(t, tc.move(merges, ctx, identity.ProjectOf(ctx).ID, from, to))
			assert.ElementsMatch(t, want, marks(ctx))
			assert.ElementsMatch(t, others, marks(other))
		})
	}
}

func TestMergesEndOpen(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	merges, other := store.NewMerges(db), storetest.Project(t, db)
	project := identity.ProjectOf(ctx).ID
	from, to := mergesPair(ctx, t, db)
	client, acme := requestApp(ctx, t, db), placesCompany(ctx, t, db, "acme")

	proof := func(name, userID string, change ...func(*identity.ProofAttempt)) {
		begunAdd(ctx, t, db, append(change, func(a *identity.ProofAttempt) { a.ID, a.UserID = usersID(ctx, name), userID })...)
	}
	proof("open", from)
	proof("answered", from, func(a *identity.ProofAttempt) { a.ProvedAtMs = 1200 })
	proof("used", from, begunUsed)
	proof("of the other", to)
	proof("held", from)

	for name, userID := range map[string]string{"open": from, "of the other": to, "of nobody yet": ""} {
		challengeAdded(ctx, t, db, func(c *store.PasskeyChallenge) { c.ID, c.UserID = usersID(ctx, name), userID })
	}

	scan := func(name, userID, status string) {
		qrAdd(ctx, t, db, name, func(row *store.QRLoginRow) { row.UserID, row.Status, row.UpdatedAtMs = userID, status, 5 })
	}
	scan("shown", from, "pending")
	scan("approved", from, "approved")
	scan("refused", from, "rejected")
	scan("done", from, "consumed")
	scan("of the other", to, "approved")
	scan("of nobody yet", "", "pending")

	request := func(name, userID string, change ...func(*store.OIDCRequest)) {
		all := append([]func(*store.OIDCRequest){requestApproved("code of " + name)}, change...)
		requestAdd(ctx, t, db, client, append(all, func(row *store.OIDCRequest) { row.ID, row.UserID = usersID(ctx, name), userID })...)
	}
	request("not redeemed", from)
	request("redeemed", from, func(row *store.OIDCRequest) { row.CodeUsedAtMs, row.AccessTokenHash = 6, "token" })
	request("revoked", from, func(row *store.OIDCRequest) { row.RevokedAtMs = 6 })
	request("of the other", to)

	require.NoError(t, store.Insert(ctx, db, "managed_help_notices",
		helpNotice(ctx, acme, from, "theirs", 1), helpNotice(ctx, acme, to, "of the other", 1)))

	open := func() []string {
		return mergesRows(ctx, t, db, `
			SELECT 'proof ' || id FROM proof_attempts WHERE project_id = $1
			UNION ALL SELECT 'challenge ' || id FROM passkey_challenges WHERE project_id = $1
			UNION ALL SELECT concat_ws(' ', 'scan', session_id, status, updated_at_ms) FROM qr_login_sessions WHERE project_id = $1
			UNION ALL SELECT concat_ws(' ', 'request', id, revoked_at_ms, revision) FROM oidc_authorizations WHERE project_id = $1
			UNION ALL SELECT 'notice ' || source_key FROM managed_help_notices WHERE project_id = $1`)
	}
	before := open()
	require.NoError(t, merges.EndOpen(other, identity.ProjectOf(other).ID, from, mergesAt))
	assert.Equal(t, before, open(), "another project")

	want := []string{
		"challenge of nobody yet", "challenge of the other",
		"notice of the other",
		"proof held", "proof of the other", "proof used",
		"request not redeemed 77 3", "request of the other 0 2", "request redeemed 77 3", "request revoked 6 2",
		"scan approved expired 77", "scan done consumed 5", "scan of nobody yet pending 5", "scan of the other approved 5",
		"scan refused rejected 5", "scan shown expired 77",
	}
	require.NoError(t, db.InTx(ctx, func(inside context.Context) error {
		adminExec(inside, t, db, `SELECT 1 FROM proof_attempts WHERE project_id = $1 AND id = $2 FOR UPDATE`, usersID(ctx, "held"))
		assert.False(t, usersWaits(ctx, t, db, func(ctx context.Context) error {
			return merges.EndOpen(ctx, project, from, mergesAt)
		}), "it waits for whoever finishes a proof")
		return nil
	}))
	assert.Equal(t, want, open())

	require.NoError(t, merges.EndOpen(ctx, project, from, mergesAt+1))
	assert.Equal(t, slices.DeleteFunc(want, func(row string) bool { return row == "proof held" }), open(),
		"what ended keeps its time, and what nobody holds any more ends")
}

func TestMergesMovePlaces(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	merges, other := store.NewMerges(db), storetest.Project(t, db)
	project := identity.ProjectOf(ctx).ID
	from, to := mergesPair(ctx, t, db)
	var (
		named  []string
		places []identity.TenantMembership
	)
	for _, status := range []string{
		identity.PlaceActive, identity.PlacePending, identity.PlaceInactive, identity.PlaceSuspended, identity.PlacePaused,
	} {
		place := placesWhole(ctx, placesCompany(ctx, t, db, status), from)
		place.Status = status
		named, places = append(named, place.TenantID), append(places, place)
	}
	acme := placesCompany(ctx, t, db, "acme")
	notNamed, theirs := placesRow(ctx, acme, from, mergesBy), placesRow(ctx, acme, to, mergesBy)
	carols := placesRow(ctx, named[0], usersAdd(ctx, t, db, "carol"), mergesBy)
	placesAdd(ctx, t, db, append(slices.Clone(places), notNamed, carols)...)

	require.NoError(t, merges.MovePlaces(t.Context(), project, from, to, nil, mergesAt),
		"with no company there is no statement, which would need a project")
	require.NoError(t, merges.MovePlaces(other, identity.ProjectOf(other).ID, from, to, named, mergesAt))
	assert.Equal(t, places[0], placesRead(ctx, t, db, places[0].ID), "another project")

	require.NoError(t, merges.MovePlaces(ctx, project, from, to, named, mergesAt))
	for _, want := range places {
		want.UserID, want.UpdatedAtMs = to, mergesAt
		assert.Equal(t, want, placesRead(ctx, t, db, want.ID), want.Status)
	}
	assert.Equal(t, notNamed, placesRead(ctx, t, db, notNamed.ID), "a company that is not named")
	assert.Equal(t, carols, placesRead(ctx, t, db, carols.ID), "somebody else's place in a company that is named")

	placesAdd(ctx, t, db, theirs)
	usersRefused(t, merges.MovePlaces(ctx, project, from, to, []string{acme}, mergesAt), "tenant_memberships_project_tenant_user_uidx")
	assert.Equal(t, notNamed, placesRead(ctx, t, db, notNamed.ID), "a company both are in")
	assert.Equal(t, theirs, placesRead(ctx, t, db, theirs.ID))
}

func TestMergesMoveCompanyRecords(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	merges, other := store.NewMerges(db), storetest.Project(t, db)
	from, to := mergesPair(ctx, t, db)
	acme, beta, gamma := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta"), placesCompany(ctx, t, db, "gamma")

	const admin, anybody = true, false
	removed := func(tenantID, userID string, atMs int64, needsAdmin bool) {
		mergesRemoved(ctx, t, db, tenantID, userID, atMs, needsAdmin)
	}
	delta := placesCompany(ctx, t, db, "delta")
	removed(acme, from, 5, admin)
	removed(beta, from, 9, anybody)
	removed(beta, to, 7, admin)
	removed(gamma, from, 3, admin)
	removed(gamma, to, 8, anybody)
	removed(delta, from, 4, anybody)
	carol := usersAdd(ctx, t, db, "carol")
	removed(acme, carol, 6, anybody)
	removals := func() []string {
		return mergesRows(ctx, t, db, `
			SELECT concat_ws(' ', tenant_id, user_id, removed_at_ms, CASE WHEN needs_admin THEN 'admin' END)
			FROM tenant_member_removals WHERE project_id = $1`)
	}

	rules := map[string][]string{acme: {from, "carol"}, beta: {from, "carol", to}, gamma: {"carol"}}
	listed := map[string][]string{acme: {"carol", to}, beta: {"carol", to}, gamma: {"carol"}}
	for tenantID, people := range rules {
		ruleSave(ctx, t, db, ruleRow(ctx, tenantID, func(r *identity.TenantRule) { r.BreakGlassUserIDs = people }), 0)
	}
	saved := map[string]identity.TenantRule{acme: ruleRead(ctx, t, db, acme), beta: ruleRead(ctx, t, db, beta), gamma: ruleRead(ctx, t, db, gamma)}
	rulesAre := func(want map[string][]string, why string) {
		t.Helper()
		for tenantID, people := range want {
			rule := saved[tenantID]
			rule.BreakGlassUserIDs = people
			assert.Equal(t, rule, ruleRead(ctx, t, db, tenantID), why)
		}
	}

	tried, untried, carols := connectionWhole(ctx, acme), connectionRow(ctx, beta), connectionRow(ctx, gamma)
	tried.TriedBy, tried.TrierUserID = from, from
	carols.TriedBy, carols.TrierUserID = carol, carol
	connectionAdd(ctx, t, db, tried, untried, carols)

	before := removals()
	require.NoError(t, merges.MoveCompanyRecords(other, identity.ProjectOf(other).ID, from, to))
	assert.Equal(t, before, removals(), "another project")
	rulesAre(rules, "another project")
	connectionEqual(t, tried, connectionRead(ctx, t, db, tried.ID))

	tried.TrierUserID = to
	for _, call := range []string{"first", "none left"} {
		require.NoError(t, merges.MoveCompanyRecords(ctx, identity.ProjectOf(ctx).ID, from, to), call)
		assert.Equal(t, []string{
			"acme carol 6", "acme to 5 admin", "beta to 9 admin", "delta to 4", "gamma to 8 admin",
		}, removals(), call)
		rulesAre(listed, call)
		connectionEqual(t, tried, connectionRead(ctx, t, db, tried.ID))
		connectionEqual(t, untried, connectionRead(ctx, t, db, untried.ID))
		connectionEqual(t, carols, connectionRead(ctx, t, db, carols.ID))
	}
}

// mergesRemoved writes that a company removed somebody, and whether only an admin lets them in again.
func mergesRemoved(ctx context.Context, t *testing.T, db *store.DB, tenantID, userID string, atMs int64, needsAdmin bool) {
	t.Helper()
	adminExec(ctx, t, db, `
		INSERT INTO tenant_member_removals (project_id, tenant_id, user_id, removed_at_ms, needs_admin)
		VALUES ($1, $2, $3, $4, $5)`, tenantID, userID, atMs, needsAdmin)
}

func TestMergesNeedingAdmin(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	merges, project := store.NewMerges(db), identity.ProjectOf(ctx).ID
	from, to := mergesPair(ctx, t, db)
	carol := usersAdd(ctx, t, db, "carol")
	acme, beta, gamma := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta"), placesCompany(ctx, t, db, "gamma")
	mergesRemoved(ctx, t, db, beta, from, 1, true)
	mergesRemoved(ctx, t, db, beta, to, 2, true)
	mergesRemoved(ctx, t, db, acme, to, 3, true)
	mergesRemoved(ctx, t, db, gamma, from, 4, false)
	mergesRemoved(ctx, t, db, gamma, carol, 5, true)

	for name, c := range map[string]struct {
		of   []string
		want []string
	}{
		"one":                            {[]string{from}, []string{beta}},
		"two, one of them in both":       {[]string{from, to}, []string{acme, beta}},
		"somebody else":                  {[]string{carol}, []string{gamma}},
		"somebody who was never removed": {[]string{"nobody"}, []string{}},
		"nobody":                         {nil, []string{}},
	} {
		got, err := merges.NeedingAdmin(ctx, project, c.of...)
		require.NoError(t, err, name)
		assert.Equal(t, c.want, got, name)
	}
	other := storetest.Project(t, db)
	got, err := merges.NeedingAdmin(other, identity.ProjectOf(other).ID, from, to)
	require.NoError(t, err)
	assert.Empty(t, got, "another project")
}

func TestMergesMoveInvitations(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	merges := store.NewMerges(db)
	type invitation struct{ by, account, status string }
	const (
		open     = identity.InvitationPending
		accepted = identity.InvitationAccepted
		revoked  = identity.InvitationRevoked
	)
	for name, tc := range map[string]struct {
		given, want []invitation
		// companies says that only an invitation to a company can be so.
		companies bool
	}{
		"none":                        {[]invitation{{"admin", "carol", open}}, []invitation{{"admin", "carol", open}}, false},
		"one they sent":               {[]invitation{{"from", "carol", open}}, []invitation{{"to", "carol", open}}, false},
		"one for them":                {[]invitation{{"admin", "from", open}}, []invitation{{"admin", "to", open}}, false},
		"one that names them twice":   {[]invitation{{"from", "from", open}}, []invitation{{"to", "to", open}}, false},
		"one that was accepted":       {[]invitation{{"from", "from", accepted}}, []invitation{{"from", "from", accepted}}, false},
		"one they sent to an address": {[]invitation{{"from", "", open}}, []invitation{{"to", "", open}}, true},
		"one that was taken back":     {[]invitation{{"from", "", revoked}}, []invitation{{"from", "", revoked}}, true},
		"one open for each": {
			[]invitation{{"admin", "from", open}, {"admin", "to", open}}, []invitation{{"admin", "to", revoked}, {"admin", "to", open}}, true,
		},
		"one they sent to somebody and one for the other": {
			[]invitation{{"from", "carol", open}, {"admin", "to", open}}, []invitation{{"to", "carol", open}, {"admin", "to", open}}, true,
		},
		"one for each and the other's ended": {
			[]invitation{{"admin", "from", open}, {"admin", "to", revoked}}, []invitation{{"admin", "to", open}, {"admin", "to", revoked}}, true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, other := storetest.Project(t, db), storetest.Project(t, db)
			for _, ctx := range []context.Context{ctx, other} {
				acme := placesCompany(ctx, t, db, "acme")
				for i, given := range tc.given {
					address := strconv.Itoa(i) + "@acme.example"
					offerPut(ctx, t, db, offerRow(ctx, acme, address, offerBy(given.by), offerIn(given.status), func(row *identity.TenantInvitation) {
						row.UserID = given.account
					}))
					if tc.companies {
						continue
					}
					welcome := welcomeTo(ctx, address, address)
					welcome.InvitedBy, welcome.UserID = given.by, given.account
					if given.status == accepted {
						welcome = welcomeAccepted(welcome)
					}
					welcomePut(ctx, t, db, welcome)
				}
			}
			is := func(ctx context.Context, want []invitation, why string) {
				t.Helper()
				offers, err := store.All[identity.TenantInvitation](ctx, db, `
					SELECT `+store.Columns[identity.TenantInvitation]()+` FROM tenant_invitations WHERE project_id = $1 ORDER BY email`,
					identity.ProjectOf(ctx).ID)
				require.NoError(t, err)
				require.Len(t, offers, len(want))
				for i, offer := range offers {
					assert.Equal(t, want[i], invitation{offer.InvitedBy, offer.UserID, offer.Status}, why)
				}
				for i, welcome := range welcomeRows(ctx, t, db) {
					assert.Equal(t, want[i], invitation{welcome.InvitedBy, welcome.UserID, want[i].status}, why)
				}
			}

			for _, call := range []string{"first", "again"} {
				require.NoError(t, merges.MoveInvitations(ctx, identity.ProjectOf(ctx).ID, "from", "to"), call)
				is(ctx, tc.want, call)
			}
			is(other, tc.given, "another project")
		})
	}
}

func TestMergesMoveConsents(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	merges, other := store.NewMerges(db), storetest.Project(t, db)
	registrationClients(ctx, t, db, "both", "newer", "older", "one", "theirs")
	registrationClients(other, t, db, "one")

	consentPut(ctx, t, db, "from", "one", 1, "openid", "email")
	consentPut(ctx, t, db, "from", "both", 2, "openid", "email")
	consentPut(ctx, t, db, "to", "both", 2, "profile", "openid")
	consentPut(ctx, t, db, "from", "older", 1, "openid")
	consentPut(ctx, t, db, "to", "older", 3, "openid")
	consentPut(ctx, t, db, "from", "newer", 3, "email")
	consentPut(ctx, t, db, "to", "newer", 1, "openid")
	consentPut(ctx, t, db, "to", "theirs", 1, "openid")
	carols := consentPut(ctx, t, db, "carol", "one", 1, "profile")
	elsewhere := consentPut(other, t, db, "from", "one", 1, "openid")
	consents := func(ctx context.Context) []store.OIDCConsent {
		rows, err := store.All[store.OIDCConsent](ctx, db, `
			SELECT `+store.Columns[store.OIDCConsent]()+` FROM oidc_consents WHERE project_id = $1 ORDER BY client_id, user_id`,
			identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		return rows
	}
	consent := func(clientID string, revision, grantedAt int64, scopes ...string) store.OIDCConsent {
		return store.OIDCConsent{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: "to", ClientID: clientID, ClientRevision: revision, Scopes: scopes,
			GrantedAtMs: sessionNow + grantedAt,
		}
	}

	for _, call := range []string{"first", "none left"} {
		require.NoError(t, merges.MoveConsents(ctx, identity.ProjectOf(ctx).ID, "from", "to"), call)
		assert.Equal(t, []store.OIDCConsent{
			consent("both", 2, 2, "profile", "openid", "email"),
			consent("newer", 1, 3, "openid", "email"),
			consent("older", 1, 3, "openid"),
			carols,
			consent("one", 1, 1, "openid", "email"),
			consent("theirs", 1, 1, "openid"),
		}, consents(ctx), call)
	}
	assert.Equal(t, []store.OIDCConsent{elsewhere}, consents(other), "another project")
}

func TestMergesMoveNonHumanRecords(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	merges, receipts, other := store.NewMerges(db), store.NewNonHumanReceipts(db), storetest.Project(t, db)
	fill := func(ctx context.Context) {
		madeFor := receiptOf(ctx, "carol", "for them")
		madeFor.OwnerID = "from"
		receiptKept(ctx, t, receipts, receiptOf(ctx, "from", "asked"), madeFor, receiptOf(ctx, "to", "of the other"),
			receiptOf(ctx, "carol", "own"))
	}
	fill(ctx)
	fill(other)
	records := func(ctx context.Context) []string {
		return mergesRows(ctx, t, db, `
			SELECT concat_ws(' ', 'receipt', caller_id, request_id, owner_id, invalidated::text)
			FROM non_human_identity_creation_receipts WHERE project_id = $1`)
	}
	before := records(other)

	for _, call := range []string{"first", "none left"} {
		require.NoError(t, merges.MoveNonHumanRecords(ctx, identity.ProjectOf(ctx).ID, "from"), call)
		assert.Equal(t, []string{
			"receipt carol for them from true", "receipt carol own carol false", "receipt from asked from true", "receipt to of the other to false",
		}, records(ctx), call)
	}
	assert.Equal(t, before, records(other), "another project")
}

func TestMergesMoveFamily(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	merges, other := store.NewMerges(db), storetest.Project(t, db)
	from, to := mergesPair(ctx, t, db)
	person := func(name string) string { return usersAdd(ctx, t, db, name) }

	first, second, theirs := person("first"), person("second"), person("theirs")
	mergesTie(ctx, t, db, from, first, 1)
	mergesTie(ctx, t, db, from, second, 2)
	mergesTie(ctx, t, db, to, theirs, 3)
	shared, sharedLater := person("shared"), person("shared later")
	mergesTie(ctx, t, db, from, shared, 4)
	mergesTie(ctx, t, db, to, shared, 6)
	mergesTie(ctx, t, db, from, sharedLater, 6)
	mergesTie(ctx, t, db, to, sharedLater, 5)
	carol := person("carol")
	mergesTie(ctx, t, db, carol, shared, 9)
	parent, parentOfBoth := person("parent"), person("parent of both")
	mergesTie(ctx, t, db, parent, from, 7)
	mergesTie(ctx, t, db, parentOfBoth, from, 8)
	mergesTie(ctx, t, db, parentOfBoth, to, 9)
	for name, child := range map[string]string{"moved": first, "doubled": shared} {
		mergesApproval(ctx, t, db, name, child, 0)
	}

	deleted := func(guardianID, childID string, atMs int64) {
		adminExec(ctx, t, db, `
			INSERT INTO guardian_deletion_receipts (project_id, guardian_user_id, child_user_id, completed_at_ms) VALUES ($1, $2, $3, $4)`,
			guardianID, childID, atMs)
	}
	deleted(from, "gone", 1)
	deleted(from, "gone twice", 3)
	deleted(to, "gone twice", 2)
	deleted(parent, from, 4)
	deleted(carol, "gone", 6)

	consent := func(id, childID, guardianID, revokedBy string) {
		adminExec(ctx, t, db, `
			INSERT INTO parental_consents (id, project_id, child_user_id, consenting_user_id, granted_at_ms, revoked_by_user_id)
			VALUES ($2, $1, $3, $4, 1, $5)`, usersID(ctx, id), childID, guardianID, revokedBy)
	}
	consent("given", first, from, from)
	consent("got", from, parent, "")
	consent("of the other", theirs, to, "")
	consent("carol's", shared, carol, "")
	consent("carol's before", shared, carol, from)
	mergesAsk(ctx, t, db, "sent", first, from, "")
	mergesAsk(ctx, t, db, "accepted", shared, carol, from)
	mergesAsk(ctx, t, db, "sent by the other", theirs, to, carol)
	mergesAsk(ctx, t, db, "sent by carol", shared, carol, "")
	mergesAsk(ctx, t, db, "about the one that goes", from, parent, "")
	mergesAsk(ctx, t, db, "about the one that stays", to, parentOfBoth, "")
	for name, userID := range map[string]string{"theirs": from, "of the other": to, "carol's": carol} {
		adminExec(ctx, t, db, `
			INSERT INTO identity_verifications (id, project_id, verification_id, user_id, provider, status, created_at_ms, updated_at_ms)
			VALUES ($2, $1, $2, $3, 'papers', 'approved', 1, 1)`, usersID(ctx, name), userID)
	}

	family := func() []string {
		return mergesRows(ctx, t, db, `
			SELECT concat_ws(' > ', 'tie', guardian_user_id, child_user_id, created_at_ms) FROM guardian_edges WHERE project_id = $1
			UNION ALL
			SELECT concat_ws(' > ', 'deletion', guardian_user_id, child_user_id, completed_at_ms)
			FROM guardian_deletion_receipts WHERE project_id = $1
			UNION ALL
			SELECT concat_ws(' > ', 'consent', id, consenting_user_id, child_user_id, revoked_by_user_id)
			FROM parental_consents WHERE project_id = $1
			UNION ALL
			SELECT concat_ws(' > ', 'asked', id, invited_by_user_id, child_user_id, accepted_by_user_id)
			FROM guardian_invitations WHERE project_id = $1
			UNION ALL
			SELECT concat_ws(' > ', 'check', id, user_id) FROM identity_verifications WHERE project_id = $1
			UNION ALL
			SELECT concat_ws(' > ', 'approval', id, revoked_at_ms > 0) FROM non_human_identity_authorizations WHERE project_id = $1`)
	}
	before := family()
	require.NoError(t, merges.MoveFamily(other, identity.ProjectOf(other).ID, from, to))
	assert.Equal(t, before, family(), "another project")

	for _, call := range []string{"first", "none left"} {
		require.NoError(t, merges.MoveFamily(ctx, identity.ProjectOf(ctx).ID, from, to), call)
		assert.ElementsMatch(t, []string{
			"tie > to > first > 1", "tie > to > second > 2", "tie > to > theirs > 3",
			"tie > to > shared > 4", "tie > to > shared later > 5",
			"tie > parent > to > 7", "tie > parent of both > to > 8", "tie > carol > shared > 9",
			"deletion > carol > gone > 6", "deletion > to > gone > 1", "deletion > to > gone twice > 3", "deletion > parent > to > 4",
			"consent > given > to > first > to", "consent > got > parent > to > ", "consent > of the other > to > theirs > ",
			"consent > carol's > carol > shared > ", "consent > carol's before > carol > shared > to",
			"asked > sent > to > first > ", "asked > accepted > carol > shared > to",
			"asked > sent by the other > to > theirs > carol", "asked > sent by carol > carol > shared > ",
			"asked > about the one that stays > parent of both > to > ",
			"check > theirs > to", "check > of the other > to", "check > carol's > carol",
			// Whoever loses a guardian loses what they let non-human identities do, and a child whose tie moved lost none.
			"approval > moved > f", "approval > doubled > t",
		}, family(), call)
	}
}

func TestMergesMoveProjectRoles(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	merges := store.NewMerges(db)
	member := func(ctx context.Context, userID, role string, atMs int64) {
		if role != "" {
			adminExec(ctx, t, db, `INSERT INTO project_members (project_id, user_id, role, created_at_ms) VALUES ($1, $2, $3, $4)`,
				userID, role, atMs)
		}
	}
	const memberRows = `SELECT concat_ws(' ', user_id, role, created_at_ms) FROM project_members WHERE project_id = $1`
	for name, tc := range map[string]struct {
		from, to string
		want     []string
	}{
		"an owner goes, an admin stays": {"owner", "admin", []string{"to owner 1"}},
		"an admin goes, an owner stays": {"admin", "owner", []string{"to owner 1"}},
		"two admins":                    {"admin", "admin", []string{"to admin 1"}},
		"only the one that goes":        {"admin", "", []string{"to admin 1"}},
		"only the one that stays":       {"", "admin", []string{"to admin 2"}},
		"none":                          {"", "", []string{}},
	} {
		ctx := storetest.Project(t, db)
		from, to := mergesPair(ctx, t, db)
		member(ctx, from, tc.from, 1)
		member(ctx, to, tc.to, 2)
		require.NoError(t, merges.MoveProjectRoles(ctx, identity.ProjectOf(ctx).ID, from, to), name)
		assert.Equal(t, tc.want, mergesRows(ctx, t, db, memberRows), name)
	}

	from, to := mergesPair(ctx, t, db)
	carol := usersAdd(ctx, t, db, "carol")
	grant := func(ctx context.Context, userID, by string, atMs int64) {
		adminExec(ctx, t, db, `INSERT INTO platform_admin_grants (project_id, user_id, granted_by, created_at_ms) VALUES ($1, $2, $3, $4)`,
			userID, by, atMs)
	}
	admission := func(ctx context.Context, userID string) {
		adminExec(ctx, t, db, `
			INSERT INTO project_owner_admissions (id, project_id, method, email, user_id, invitation_id, expires_at_ms, created_at_ms)
			VALUES ($2, $1, 'invitation', $3 || '@acme.example', $3, 'invitation', 9000, 1)`, usersID(ctx, "admission of "+userID), userID)
	}
	roles := func(ctx context.Context) []string {
		return append(mergesRows(ctx, t, db, memberRows), mergesRows(ctx, t, db, `
			SELECT concat_ws(' ', 'grant', user_id, granted_by, created_at_ms) FROM platform_admin_grants WHERE project_id = $1
			UNION ALL
			SELECT concat_ws(' ', 'admission', user_id) FROM project_owner_admissions WHERE project_id = $1
			UNION ALL
			SELECT concat_ws(' ', 'in', g.name, nullif(g.tenant_id, ''), m.user_id, m.created_at_ms)
			FROM group_memberships AS m JOIN groups AS g ON g.id = m.group_id WHERE m.project_id = $1`)...)
	}

	grant(ctx, from, "carol", 1)
	grant(ctx, to, "dave", 2)
	admission(ctx, from)
	member(ctx, carol, "admin", 3)
	grant(ctx, carol, "dave", 3)
	admission(ctx, carol)
	groupsAdd(ctx, t, db, []string{"one"}, from, carol)
	groupsAdd(ctx, t, db, []string{"both"}, from, to)
	adminExec(ctx, t, db, `
		INSERT INTO groups (id, project_id, tenant_id, name, created_at_ms, updated_at_ms)
		VALUES ($2, $1, $4, 'one', 1, 1), ($3, $1, $4, 'of acme', 1, 1)`,
		usersID(ctx, "theirs"), usersID(ctx, "of both"), placesCompany(ctx, t, db, "acme"))
	adminExec(ctx, t, db, `
		INSERT INTO group_memberships (project_id, group_id, user_id, created_at_ms) VALUES ($1, $2, $4, 5), ($1, $3, $4, 6), ($1, $3, $5, 7)`,
		usersID(ctx, "theirs"), usersID(ctx, "of both"), from, to)
	other := storetest.Project(t, db)
	member(other, from, "owner", 1)
	member(other, to, "admin", 2)
	grant(other, from, "carol", 1)
	admission(other, from)
	groupsAdd(other, t, db, []string{"one"}, from)
	elsewhere := roles(other)

	for _, call := range []string{"first", "none left"} {
		require.NoError(t, merges.MoveProjectRoles(ctx, identity.ProjectOf(ctx).ID, from, to), call)
		assert.Equal(t, []string{
			"carol admin 3", "admission carol", "admission to", "grant carol dave 3", "grant to dave 2",
			"in both to 1", "in of acme acme to 7", "in one acme to 5", "in one carol 1", "in one to 1",
		}, roles(ctx), call)
	}
	assert.Equal(t, elsewhere, roles(other), "another project")

	alone := storetest.Project(t, db)
	grant(alone, from, "carol", 1)
	require.NoError(t, merges.MoveProjectRoles(alone, identity.ProjectOf(alone).ID, from, to))
	assert.Equal(t, []string{to}, adminIDs(alone, t, store.NewPlatformAdmins(db)), "a grant that only the one that goes has")
}
