package store_test

import (
	"context"
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// mailHuman is an account with the mail addresses given, and returns its id and those of the addresses.
func mailHuman(ctx context.Context, t *testing.T, db *store.DB, name string, addresses ...string) (userID string, mails []string) {
	t.Helper()
	userID = usersAdd(ctx, t, db, name)
	for _, address := range addresses {
		mails = append(mails, namesAdd(ctx, t, db, usersNamed(ctx, userID, identity.KindEmail, address))...)
	}
	return userID, mails
}

// mailIssued gives a new account an address of the project's own.
func mailIssued(address string) func(*identity.User) {
	return func(u *identity.User) { u.AccountAddress = address }
}

// mailAdd keeps app passwords, and returns them by their ids.
func mailAdd(ctx context.Context, t *testing.T, db *store.DB, rows ...identity.AppPassword) map[string]identity.AppPassword {
	t.Helper()
	require.NoError(t, store.Insert(ctx, db, "app_passwords", rows...))
	byID := make(map[string]identity.AppPassword, len(rows))
	for _, row := range rows {
		byID[row.ID] = row
	}
	return byID
}

// mailEnded returns rows with those named ended at atMs.
func mailEnded(rows map[string]identity.AppPassword, atMs int64, ended ...identity.AppPassword) map[string]identity.AppPassword {
	rows = maps.Clone(rows)
	for _, row := range ended {
		row.EndedAtMs = atMs
		rows[row.ID] = row
	}
	return rows
}

func TestAppPasswordsInsert(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	passwords := store.NewAppPasswords(db)
	alice, mails := mailHuman(ctx, t, db, "alice", "alice@acme.example")
	whole, issued := movedPassword(ctx, alice, mails[0], "Phone", 3000), movedPassword(ctx, alice, "", "Laptop", 0)
	require.NoError(t, passwords.Insert(ctx, whole))
	require.NoError(t, passwords.Insert(ctx, issued))
	want := map[string]identity.AppPassword{whole.ID: whole, issued.ID: issued}
	assert.Equal(t, want, movedPasswords(ctx, t, db))

	again := movedPassword(ctx, alice, mails[0], "Tablet", 0)
	again.ID = whole.ID
	usersRefused(t, passwords.Insert(ctx, again), "app_passwords_pkey")
	assert.Equal(t, want, movedPasswords(ctx, t, db), "an id that is taken")
}

func TestAppPasswordsCountLive(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	alice, mails := mailHuman(ctx, t, db, "alice", "alice@acme.example")
	bob, _ := mailHuman(ctx, t, db, "bob")
	carol, _ := mailHuman(ctx, t, db, "carol")
	mailAdd(ctx, t, db,
		movedPassword(ctx, alice, mails[0], "Phone", 0), movedPassword(ctx, alice, "", "Laptop", 0),
		movedPassword(ctx, alice, mails[0], "Old laptop", 3000), movedPassword(ctx, bob, "", "Bob's phone", 0))

	for name, tc := range map[string]struct {
		ctx    context.Context
		userID string
		want   int
	}{
		"two and one that ended": {ctx, alice, 2},
		"another account's":      {ctx, bob, 1},
		"none":                   {ctx, carol, 0},
		"another project's":      {other, alice, 0},
	} {
		live, err := store.NewAppPasswords(db).CountLive(tc.ctx, tc.userID)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, live, name)
	}
}

func TestAppPasswordsLive(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	alice := usersAdd(ctx, t, db, "alice", mailIssued("alice@mail.example"))
	bob, bobs := mailHuman(ctx, t, db, "bob", "bob@example.com")
	mails := namesAdd(ctx, t, db,
		usersNamed(ctx, alice, identity.KindEmail, "alice@acme.example"),
		usersNamed(ctx, alice, identity.KindEmail, "alice@example.com", usersDigest))
	made := func(row identity.AppPassword, atMs int64) identity.AppPassword {
		row.CreatedAtMs = atMs
		return row
	}
	var (
		named  = made(movedPassword(ctx, alice, mails[0], "Phone", 0), 1300)
		digest = made(movedPassword(ctx, alice, mails[1], "Tablet", 0), 1100)
		gone   = made(movedPassword(ctx, alice, "gone", "Watch", 0), 1000)
		issued = made(movedPassword(ctx, alice, "", "Laptop", 0), 1200)
		ended  = made(movedPassword(ctx, alice, mails[0], "Old laptop", 3000), 1400)
		theirs = movedPassword(ctx, bob, bobs[0], "Bob's phone", 0)
	)
	mailAdd(ctx, t, db, digest, ended, gone, issued, named, theirs)
	listed := func(row identity.AppPassword, address string) store.AppPasswordFor {
		row.SecretSHA256 = nil
		return store.AppPasswordFor{AppPassword: row, Address: address}
	}

	for name, tc := range map[string]struct {
		ctx    context.Context
		userID string
		want   []store.AppPasswordFor
	}{
		"the newest first, with the address each goes with": {ctx, alice, []store.AppPasswordFor{
			listed(named, "alice@acme.example"), listed(issued, "alice@mail.example"), listed(digest, ""), listed(gone, ""),
		}},
		"another account's": {ctx, bob, []store.AppPasswordFor{listed(theirs, "bob@example.com")}},
		"none":              {ctx, usersID(ctx, "carol"), []store.AppPasswordFor{}},
		"another project's": {other, alice, []store.AppPasswordFor{}},
	} {
		live, err := store.NewAppPasswords(db).Live(tc.ctx, tc.userID)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, live, name)
	}
}

func TestAppPasswordsRevoke(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t, sessionConns)
	passwords, other := store.NewAppPasswords(db), storetest.Project(t, db)
	alice, mails := mailHuman(ctx, t, db, "alice", "alice@acme.example")
	bob, _ := mailHuman(ctx, t, db, "bob")
	phone, laptop := movedPassword(ctx, alice, mails[0], "Phone", 0), movedPassword(ctx, alice, "", "Laptop", 0)
	rows := mailAdd(ctx, t, db, phone, laptop)

	for name, tc := range map[string]struct {
		ctx        context.Context
		userID, id string
	}{
		"another account's": {ctx, bob, phone.ID},
		"unknown":           {ctx, alice, "unknown"},
		"another project's": {other, alice, phone.ID},
	} {
		row, err := passwords.Revoke(tc.ctx, tc.userID, tc.id, 9000)
		require.NoError(t, err, name)
		assert.Nil(t, row, name)
		assert.Equal(t, rows, movedPasswords(ctx, t, db), name)
	}

	rows = mailEnded(rows, 9000, phone)
	for _, atMs := range []int64{9000, 9500} {
		row, err := passwords.Revoke(ctx, alice, phone.ID, atMs)
		require.NoError(t, err)
		require.NotNil(t, row)
		assert.Equal(t, rows[phone.ID], *row, "it keeps when it ended first")
	}
	assert.Equal(t, rows, movedPasswords(ctx, t, db))

	var ended [2]int64
	revoke := func(n int) func(context.Context) error {
		return func(ctx context.Context) error {
			row, err := passwords.Revoke(ctx, alice, laptop.ID, int64(9000+n))
			if row != nil {
				ended[n] = row.EndedAtMs
			}
			return err
		}
	}
	sessionAtOnce(ctx, t, db, revoke(0), revoke(1))
	assert.Contains(t, []int64{9000, 9001}, ended[0], "two at once")
	assert.Equal(t, ended[0], ended[1], "both are told when it ended")
	assert.Equal(t, mailEnded(rows, ended[0], laptop), movedPasswords(ctx, t, db))
}

func TestAppPasswordsEndOf(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	passwords, other := store.NewAppPasswords(db), storetest.Project(t, db)
	alice, mails := mailHuman(ctx, t, db, "alice", "alice@acme.example", "alice@example.com")
	bob, bobs := mailHuman(ctx, t, db, "bob", "bob@acme.example")
	phone, laptop := movedPassword(ctx, alice, mails[0], "Phone", 0), movedPassword(ctx, alice, mails[0], "Laptop", 0)
	rows := mailAdd(ctx, t, db, phone, laptop,
		movedPassword(ctx, alice, mails[0], "Old laptop", 3000), movedPassword(ctx, alice, mails[1], "Tablet", 0),
		movedPassword(ctx, alice, "", "Of the issued address", 0), movedPassword(ctx, bob, bobs[0], "Bob's phone", 0))

	for _, tc := range []struct {
		name         string
		ctx          context.Context
		identifierID string
		ended        int
		want         map[string]identity.AppPassword
	}{
		{"another project's", other, mails[0], 0, rows},
		{"no identifier", ctx, "", 0, rows},
		{"two that work and one that ended", ctx, mails[0], 2, mailEnded(rows, 9000, phone, laptop)},
		{"none left", ctx, mails[0], 0, mailEnded(rows, 9000, phone, laptop)},
	} {
		ended, err := passwords.EndOf(tc.ctx, tc.identifierID, 9000)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.ended, ended, tc.name)
		assert.Equal(t, tc.want, movedPasswords(ctx, t, db), tc.name)
	}
}

func TestAppPasswordsEndOn(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	passwords, other := store.NewAppPasswords(db), storetest.Project(t, db)
	acme, beta, gamma := domainTenant(ctx, t, db, "Acme"), domainTenant(ctx, t, db, "Beta"), domainTenant(ctx, t, db, "Gamma")
	// A company that typed its domain with a capital has the same addresses.
	main := domainRow(ctx, acme, "Acme.example", domainProvedAt(9000))
	domainAdd(ctx, t, db, main,
		domainRow(ctx, acme, "alias.example", domainProvedAt(9000), domainFor(main)), domainRow(ctx, acme, "pending.example"),
		domainRow(ctx, beta, "beta.example", domainProvedAt(9000)), domainRow(ctx, gamma, "gamma.example"))

	alice, mails := mailHuman(ctx, t, db, "alice",
		"alice@acme.example", "alice@alias.example", "alice@example.com", "alice@pending.example", "alice@beta.example")
	bob := usersAdd(ctx, t, db, "bob")
	bobs := namesAdd(ctx, t, db, usersNamed(ctx, bob, identity.KindEmail, "bob@acme.example", usersDigest))
	carol := usersAdd(ctx, t, db, "carol", mailIssued("carol@acme.example"))
	carols := namesAdd(ctx, t, db, usersNamed(ctx, carol, identity.KindEmail, "carol@example.com"))
	dave := usersAdd(ctx, t, db, "dave", mailIssued("dave@example.com"))
	due := []identity.AppPassword{
		movedPassword(ctx, alice, mails[0], "Phone", 0),
		movedPassword(ctx, alice, mails[1], "Of the alias", 0),
		movedPassword(ctx, bob, bobs[0], "Of an address kept as a digest", 0),
		movedPassword(ctx, carol, "", "Of an issued address", 0),
	}
	ofBeta := movedPassword(ctx, alice, mails[4], "Of another company's", 0)
	rows := mailAdd(ctx, t, db, append([]identity.AppPassword{
		ofBeta,
		movedPassword(ctx, alice, mails[0], "Old laptop", 3000),
		movedPassword(ctx, alice, mails[2], "Of a public address", 0),
		movedPassword(ctx, alice, mails[3], "Of a domain that is not verified", 0),
		movedPassword(ctx, dave, "", "Of an address issued elsewhere", 0),
		movedPassword(ctx, carol, carols[0], "Of a public address beside the issued one", 0),
	}, due...)...)
	elsewhere, theirs := mailHuman(other, t, db, "alice", "alice@acme.example")
	mailAdd(other, t, db, movedPassword(other, elsewhere, theirs[0], "Phone", 0))

	afterAcme := mailEnded(rows, 9000, due...)
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		tenantID string
		ended    int
		want     map[string]identity.AppPassword
	}{
		{"another project's", other, acme, 0, rows},
		{"a company that verified no domain", ctx, gamma, 0, rows},
		{"a company with an alias", ctx, acme, len(due), afterAcme},
		{"none left", ctx, acme, 0, afterAcme},
		{"another company", ctx, beta, 1, mailEnded(afterAcme, 9000, ofBeta)},
	} {
		ended, err := passwords.EndOn(tc.ctx, tc.tenantID, 9000)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.ended, ended, tc.name)
		assert.Equal(t, tc.want, movedPasswords(ctx, t, db), tc.name)
	}
}

func TestAppPasswordsEndIssued(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	passwords, other := store.NewAppPasswords(db), storetest.Project(t, db)
	alice, mails := mailHuman(ctx, t, db, "alice", "alice@acme.example")
	bob, _ := mailHuman(ctx, t, db, "bob")
	phone, laptop := movedPassword(ctx, alice, "", "Phone", 0), movedPassword(ctx, alice, "", "Laptop", 0)
	rows := mailAdd(ctx, t, db, phone, laptop,
		movedPassword(ctx, alice, "", "Old laptop", 3000), movedPassword(ctx, alice, mails[0], "Of an address", 0),
		movedPassword(ctx, bob, "", "Bob's phone", 0))

	for _, tc := range []struct {
		name  string
		ctx   context.Context
		ended int
		want  map[string]identity.AppPassword
	}{
		{"another project's", other, 0, rows},
		{"two that work and one that ended", ctx, 2, mailEnded(rows, 9000, phone, laptop)},
		{"none left", ctx, 0, mailEnded(rows, 9000, phone, laptop)},
	} {
		ended, err := passwords.EndIssued(tc.ctx, alice, 9000)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.ended, ended, tc.name)
		assert.Equal(t, tc.want, movedPasswords(ctx, t, db), tc.name)
	}
}

func TestAppPasswordsMove(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	passwords, other := store.NewAppPasswords(db), storetest.Project(t, db)
	alice, mails := mailHuman(ctx, t, db, "alice", "alice@acme.example")
	bob, bobs := mailHuman(ctx, t, db, "bob", "bob@acme.example")
	rows := mailAdd(ctx, t, db,
		movedPassword(ctx, alice, mails[0], "Phone", 0), movedPassword(ctx, alice, mails[0], "Old laptop", 3000),
		movedPassword(ctx, alice, "", "Of the issued address", 3000), movedPassword(ctx, bob, bobs[0], "Bob's phone", 0),
		movedPassword(ctx, usersAdd(ctx, t, db, "carol"), "", "Carol's phone", 0))

	require.NoError(t, passwords.Move(other, alice, bob))
	assert.Equal(t, rows, movedPasswords(ctx, t, db), "another project's")

	for id, row := range rows {
		if row.UserID == alice {
			row.UserID = bob
			rows[id] = row
		}
	}
	for _, call := range []string{"live and ended", "none left"} {
		require.NoError(t, passwords.Move(ctx, alice, bob), call)
		assert.Equal(t, rows, movedPasswords(ctx, t, db), call)
	}
}

func TestAppPasswordsByDigest(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	other := storetest.Project(t, db)
	alice, mails := mailHuman(ctx, t, db, "alice", "alice@acme.example")
	bob, _ := mailHuman(ctx, t, db, "bob")
	phone, old := movedPassword(ctx, alice, mails[0], "Phone", 0), movedPassword(ctx, alice, mails[0], "Old laptop", 3000)
	twice, twiceEnded := movedPassword(ctx, alice, "", "Tablet", 0), movedPassword(ctx, alice, "", "Tablet", 3000)
	mailAdd(ctx, t, db, phone, old, twiceEnded, twice)

	for name, tc := range map[string]struct {
		ctx    context.Context
		userID string
		digest []byte
		want   *identity.AppPassword
	}{
		"one that works":            {ctx, alice, phone.SecretSHA256, &phone},
		"one that ended":            {ctx, alice, old.SecretSHA256, &old},
		"one that ended and lives":  {ctx, alice, twice.SecretSHA256, &twice},
		"a digest that nobody has":  {ctx, alice, []byte("digest"), nil},
		"another account's":         {ctx, bob, phone.SecretSHA256, nil},
		"an address that is nobody": {ctx, "", phone.SecretSHA256, nil},
		"another project's":         {other, alice, phone.SecretSHA256, nil},
	} {
		row, err := store.NewAppPasswords(db).ByDigest(tc.ctx, tc.userID, tc.digest)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, row, name)
	}
}

func TestAppPasswordsHolder(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	acme, beta, other := placesCompany(ctx, t, db, "acme"), placesCompany(ctx, t, db, "beta"), storetest.Project(t, db)

	// person is somebody with one address, and says what a mail service is told about them.
	person := func(name, kind, value string, change ...func(*identity.Identifier)) store.MailHolder {
		userID := usersAdd(ctx, t, db, name)
		ids := namesAdd(ctx, t, db, usersNamed(ctx, userID, kind, value, change...))
		return store.MailHolder{UserID: userID, IdentifierID: ids[0], Kind: identity.UserKindHuman, Status: identity.StatusActive}
	}
	in := func(state string) func(*identity.Identifier) {
		return func(row *identity.Identifier) { row.State = state }
	}
	kept := func(value string) func(*identity.Identifier) {
		return func(row *identity.Identifier) {
			usersDigest(row)
			row.Value = value
		}
	}
	place := func(holder store.MailHolder, status string, endsAtMs int64) store.MailHolder {
		placesAdd(ctx, t, db, placesRow(ctx, acme, holder.UserID, func(row *identity.TenantMembership) {
			row.IdentifierID, row.Status, row.EndsAtMs = holder.IdentifierID, status, endsAtMs
		}))
		holder.Place = status
		return holder
	}

	person("claimed", identity.KindEmail, "claimed@example.com", usersUnproved)
	person("never proved", identity.KindEmail, "never@example.com", func(row *identity.Identifier) { row.ProvedAtMs = 0 })
	person("offered", identity.KindEmail, "offered@example.com", in(identity.IdentifierOffered))
	person("suspended", identity.KindEmail, "suspended@example.com", in(identity.IdentifierSuspended))
	person("taken back", identity.KindEmail, "taken@example.com", usersTakenBack)
	person("recovers", identity.KindEmail, "recovers@example.com", usersRecovers)
	person("username", identity.KindUsername, "jo")

	proved := person("proved", identity.KindEmail, "proved@example.com")
	given := person("given", identity.KindEmail, "given@acme.example", func(row *identity.Identifier) {
		row.ProvedAtMs, row.OfferedByTenantID = 0, acme
	})
	digest := person("digest", identity.KindEmail, "digest@example.com", kept("digest from before"))
	newer := person("newer", identity.KindEmail, "newer@example.com", kept("digest of now"))
	active := place(person("active", identity.KindEmail, "active@acme.example"), identity.PlaceActive, 0)
	ending := place(person("ending", identity.KindEmail, "ending@acme.example"), identity.PlaceActive, usersNow+1)
	over := place(person("over", identity.KindEmail, "over@acme.example"), identity.PlaceActive, usersNow)
	over.Place = ""
	away := place(person("away", identity.KindEmail, "away@acme.example"), identity.PlaceSuspended, 0)
	notAsked := active
	notAsked.Place = ""
	stopped := companyRow(ctx, "stopped", 1, func(row *identity.Tenant) { row.Status = "suspended" })
	companyAdd(ctx, t, db, stopped)
	inStopped := person("in stopped", identity.KindEmail, "person@stopped.example")
	placesAdd(ctx, t, db, placesRow(ctx, stopped.ID, inStopped.UserID, func(row *identity.TenantMembership) {
		row.IdentifierID = inStopped.IdentifierID
	}))

	companys := person("companys", identity.KindEmail, "companys@acme.example")
	require.NoError(t, store.Insert(ctx, db, "credentials_under_tenant",
		identity.CredentialUnderTenant{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: companys.UserID, Kind: "password", TenantID: acme, AddedAtMs: 1,
		},
		identity.CredentialUnderTenant{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: proved.UserID, Kind: "passkey", CredentialID: "key", TenantID: acme, AddedAtMs: 1,
		},
		identity.CredentialUnderTenant{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: proved.UserID, Kind: "authenticator", TenantID: acme, AddedAtMs: 1,
		}))
	// A place that another project has written for this account and this company is none here.
	placesAdd(other, t, db, placesRow(other, acme, proved.UserID))
	companys.PasswordOf = acme

	issued := store.MailHolder{
		UserID: usersAdd(ctx, t, db, "issued", mailIssued("issued@mail.example"), func(u *identity.User) {
			u.PasswordHash, u.LockedUntil, u.PasswordChangeRequired = "hash", usersNow+1, true
		}),
		Kind: identity.UserKindHuman, Status: identity.StatusActive, LockedUntilMs: usersNow + 1, PasswordHash: "hash", ChangeFirst: true,
	}
	closed := store.MailHolder{
		UserID: usersAdd(ctx, t, db, "closed", mailIssued("closed@mail.example"), func(u *identity.User) {
			u.Status = identity.StatusDeactivated
		}),
		Kind: identity.UserKindHuman, Status: identity.StatusDeactivated,
	}
	both := person("both", identity.KindEmail, "both@mail.example")
	usersAdd(ctx, t, db, "both as issued", mailIssued("both@mail.example"))

	for name, tc := range map[string]struct {
		ctx              context.Context
		values           []string
		issued, tenantID string
		want             *store.MailHolder
	}{
		"proved":                   {ctx, []string{"proved@example.com"}, "", "", &proved},
		"no place in this project": {ctx, []string{"proved@example.com"}, "", acme, &proved},
		"active and never proved":  {ctx, []string{"never@example.com"}, "", "", nil},
		"claimed and not proved":   {ctx, []string{"claimed@example.com"}, "", "", nil},
		"offered":                  {ctx, []string{"offered@example.com"}, "", "", nil},
		"given by the company whose domain it is on": {ctx, []string{"given@acme.example"}, "", acme, &given},
		"given by one that has the domain no more":   {ctx, []string{"given@acme.example"}, "", beta, nil},
		"given, and nobody has the domain":           {ctx, []string{"given@acme.example"}, "", "", nil},
		"suspended":                                  {ctx, []string{"suspended@example.com"}, "", "", nil},
		"taken back":                                 {ctx, []string{"taken@example.com"}, "", "", nil},
		"for getting back in only":                   {ctx, []string{"recovers@example.com"}, "", "", nil},
		"a username":                                 {ctx, []string{"jo"}, "", "", nil},
		"kept under the key from before":             {ctx, []string{"digest that nobody has", "digest from before"}, "", "", &digest},
		"kept under the key of now, which is first":  {ctx, []string{"digest of now", "digest from before"}, "", "", &newer},
		"issued":                                 {ctx, []string{"issued@mail.example"}, "issued@mail.example", "", &issued},
		"issued to an account that is closed":    {ctx, nil, "closed@mail.example", "", &closed},
		"issued to one and proved by another":    {ctx, []string{"both@mail.example"}, "both@mail.example", "", &both},
		"a place that is active":                 {ctx, []string{"active@acme.example"}, "", acme, &active},
		"a place that ends later":                {ctx, []string{"ending@acme.example"}, "", acme, &ending},
		"a place that is over at this moment":    {ctx, []string{"over@acme.example"}, "", acme, &over},
		"a place that is suspended":              {ctx, []string{"away@acme.example"}, "", acme, &away},
		"a place in a suspended company":         {ctx, []string{"person@stopped.example"}, "", stopped.ID, &inStopped},
		"a place in another company":             {ctx, []string{"active@acme.example"}, "", beta, &notAsked},
		"a place when no company is asked about": {ctx, []string{"active@acme.example"}, "", "", &notAsked},
		"a password that is the company's":       {ctx, []string{"companys@acme.example"}, "", "", &companys},
		"nobody":                                 {ctx, []string{"nobody@example.com"}, "nobody@example.com", acme, nil},
		"nothing asked for":                      {ctx, nil, "", "", nil},
		"another project's address":              {other, []string{"proved@example.com"}, "", "", nil},
		"another project's issued address":       {other, nil, "issued@mail.example", "", nil},
	} {
		holder, err := store.NewAppPasswords(db).Holder(tc.ctx, tc.values, tc.issued, tc.tenantID, usersNow)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, holder, name)
	}
}

func TestAppPasswordsUsed(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	passwords, other := store.NewAppPasswords(db), storetest.Project(t, db)
	alice := usersAdd(ctx, t, db, "alice")

	// Each is used at 9000, and nothing is written of one whose last use was after 8000.
	for name, tc := range map[string]struct {
		ctx               context.Context
		last, ended, want int64
	}{
		"the first time":         {ctx, 0, 0, 9000},
		"within the time":        {ctx, 8001, 0, 8001},
		"at the end of the time": {ctx, 8000, 0, 9000},
		"after the time":         {ctx, 7000, 0, 9000},
		"ended meanwhile":        {ctx, 7000, 8500, 7000},
		"another project's":      {other, 7000, 0, 7000},
	} {
		row := movedPassword(ctx, alice, "", name, tc.ended)
		row.LastUsedAtMs = tc.last
		mailAdd(ctx, t, db, row)
		require.NoError(t, passwords.Used(tc.ctx, row.ID, 9000, 8000), name)
		row.LastUsedAtMs = tc.want
		assert.Equal(t, row, movedPasswords(ctx, t, db)[row.ID], name)
	}
}
