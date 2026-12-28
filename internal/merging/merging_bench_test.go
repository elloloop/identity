package merging

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	mergeHour = int64(time.Hour / time.Millisecond)
	mergeDay  = 24 * mergeHour
	// mergeOpen is what why says of a session that goes on.
	mergeOpen = "open"
	// mergeStopped is what why says of a session whose key enters nothing for now.
	mergeStopped = "key_stopped"
	// mergeBand is the age band of everybody who is shown.
	mergeBand = "ADULT"
)

// errMergeBroken is what a call to another part fails with where a test has it fail.
var errMergeBroken = errors.New("this part does not answer")

// mergeBench is the service on the real tables, with the real writer of events, in a project of its own that lets
// people merge accounts. The other parts stand beside it on the same tables, each no bigger than what these tests need
// of it.
//
// Its clock stands still until a test moves it. It begins at the real time, as the database dates some things itself.
type mergeBench struct {
	*Service
	db     *store.DB
	events *mergeEvents
	teller *mergeTeller
	log    *observer.ObservedLogs
	clock  atomic.Int64
	// managed are the accounts that a guardian manages.
	managed map[string]bool

	mu sync.Mutex
	// called are the calls to other parts, in order, and breaks is the one that fails.
	called []string
	breaks string
	// proved is what each proof proved.
	proved map[string]identity.Proven
	// rechecked are the accounts whose app sessions were checked again.
	rechecked []string
}

func newMergeBench(t *testing.T, change ...func(*pgxpool.Config)) (*mergeBench, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, change...)
	return newMergeBenchOn(ctx, t, db)
}

// newMergeBenchOn is newMergeBench on a database that is there already, for the project of ctx.
func newMergeBenchOn(ctx context.Context, t *testing.T, db *store.DB) (*mergeBench, context.Context) {
	t.Helper()
	meters, err := event.NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	core, log := observer.New(zapcore.InfoLevel)
	b := &mergeBench{
		db: db, teller: &mergeTeller{}, log: log, managed: map[string]bool{}, proved: map[string]identity.Proven{},
	}
	b.clock.Store(time.Now().UnixMilli())
	b.events = &mergeEvents{b: b, Events: event.New(event.Deps{
		DB: db, Deliveries: store.NewEventDeliveries(db), Listeners: store.NewWebhookSubscriptions(db),
		Audits: store.NewAuditEvents(db), Requests: store.NewClientRequests(db), Teller: b.teller, Meters: meters,
		Sending: event.Sending{On: true}, Log: zap.NewNop(),
	})}
	b.Service = New(Deps{
		DB: db, Merges: store.NewMerges(db), Users: store.NewUsers(db), Identifiers: store.NewIdentifiers(db),
		Marks: store.NewCredentialsUnderTenant(db), Passkeys: store.NewPasskeys(db), Totp: store.NewTotpSecrets(db),
		RecoveryCodes: store.NewRecoveryCodes(db), ResetTokens: store.NewPasswordResetTokens(db),
		Attached: store.NewAttachedLogins(db), AppPasswords: store.NewAppPasswords(db), Tenants: store.NewTenants(db),
		Memberships: store.NewMemberships(db), MemberRemovals: store.NewMemberRemovals(db), Groups: store.NewGroups(db),
		NonHumans: store.NewNonHumanAccounts(db), NonHumanKeys: store.NewNonHumanKeys(db),
		Directory: store.NewDirectoryPeople(db), AppLines: store.NewAppLines(db), Languages: store.NewAccountLanguages(db),

		Accounts: mergeAccounts{b: b}, Sessions: mergeSessions{b: b}, Ending: mergeEnding{b: b}, Apps: mergeApps{b: b},
		Rules: mergeRules{b: b}, Events: b.events,
		Proofs: mergeProofs{b: b}, Reach: mergeReach{b: b}, Places: mergePlaces{b: b}, Visits: mergeVisits{b: b},
		Children: mergeChildren{b: b},
		Now:      b.clock.Load, Log: zap.New(core),
	})
	return b, mergeWays(ctx, func(w *identity.ProjectWays) {
		*w = identity.ProjectWays{
			Allowed: []string{
				identity.WayEmailCode, identity.WayPhoneCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider,
				identity.WayAuthenticator, identity.WayRecoveryCode,
			},
			MaxEmails: 5, MaxPhones: 3, MaxProviders: 5, MergeAccounts: true,
			Times: identity.Times{RecentSeconds: 900, ProofKeptSeconds: 86400, PhoneQuietDays: 90, RecoveryHoldDays: 7},
		}
	})
}

// mergeWays is ctx with other settings of the project.
func mergeWays(ctx context.Context, change func(*identity.ProjectWays)) context.Context {
	project := identity.ProjectOf(ctx)
	change(&project.Ways)
	return identity.WithProject(ctx, project)
}

// mergePool gives a test enough connections of its own for calls that wait for each other.
func mergePool(c *pgxpool.Config) { c.MaxConns = 8 }

// calls notes a call to another part, and returns the error it fails with where a test asked for that.
func (b *mergeBench) calls(what string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.called = append(b.called, what)
	if what == b.breaks {
		return errMergeBroken
	}
	return nil
}

// fails has every call to one part fail from now on. With "" none does.
func (b *mergeBench) fails(what string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.breaks, b.called = what, nil
}

// parts are the calls made to other parts since fails, each once.
func (b *mergeBench) parts() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Compact(slices.Sorted(slices.Values(b.called)))
}

func (b *mergeBench) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	tag, err := b.db.Exec(ctx, sql, args...)
	require.NoError(t, err)
	require.EqualValues(t, 1, tag.RowsAffected(), "a test changes one row at a time")
}

// olderClients holds the door of the older table of clients open. The move shut it against older servers, and rows that
// are still moved with an account are written into it here.
func (b *mergeBench) olderClients(ctx context.Context, t *testing.T) {
	t.Helper()
	_, err := b.db.Exec(ctx, `ALTER TABLE oauth_clients DISABLE TRIGGER older_clients`)
	require.NoError(t, err)
}

// count is how many rows of the project a table has where something holds. The project is $1 there.
func (b *mergeBench) count(ctx context.Context, t *testing.T, table, where string, args ...any) (n int) {
	t.Helper()
	require.NoError(t, b.db.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE project_id = $1 AND `+where,
		append([]any{identity.ProjectOf(ctx).ID}, args...)...).Scan(&n))
	return n
}

// person adds an active member of the project, changed by change, and returns the id.
func (b *mergeBench) person(ctx context.Context, t *testing.T, name string, change ...func(*identity.User)) string {
	t.Helper()
	at := time.UnixMilli(b.clock.Load() - mergeDay).UTC()
	who := identity.User{
		ID: identity.ProjectOf(ctx).ID + "-" + name, Name: name, Role: identity.RoleMember, Status: identity.StatusActive,
		Kind: identity.UserKindHuman, CreatedAt: at, UpdatedAt: at,
	}
	for _, by := range change {
		by(&who)
	}
	require.NoError(t, b.d.Users.Insert(ctx, who))
	return who.ID
}

// becomes changes the row of an account, such as "status = 'suspended'". Its values begin at $3.
func (b *mergeBench) becomes(ctx context.Context, t *testing.T, id, what string, args ...any) {
	t.Helper()
	b.exec(ctx, t, `UPDATE users SET `+what+` WHERE project_id = $1 AND id = $2`,
		append([]any{identity.ProjectOf(ctx).ID, id}, args...)...)
}

// account is an account as the tables have it. It has to be there.
func (b *mergeBench) account(ctx context.Context, t *testing.T, id string) identity.User {
	t.Helper()
	found, err := b.d.Users.Get(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, found)
	return *found
}

func mergeEmail(address string) identity.Name {
	_, domain, _ := strings.Cut(address, "@")
	return identity.Name{Kind: identity.KindEmail, Value: address, Address: address, Domain: domain}
}

func mergePhone(number string) identity.Name {
	return identity.Name{Kind: identity.KindPhone, Value: number}
}

func mergeUsername(name string) identity.Name {
	return identity.Name{Kind: identity.KindUsername, Value: name}
}

func mergeGoogle(subject, address string) identity.Name {
	n := mergeEmail(address)
	return identity.Name{Kind: identity.KindProvider, Value: subject, Source: "google", Address: n.Address, Domain: n.Domain}
}

// The changes of a name the tests make.
func mergeMain(i *identity.Identifier)      { i.IsMain = true }
func mergeSuspended(i *identity.Identifier) { i.State = identity.IdentifierSuspended }
func mergeOffered(i *identity.Identifier)   { i.State = identity.IdentifierOffered }

func mergeUnproved(i *identity.Identifier) {
	i.State, i.ProvedAtMs = identity.IdentifierUnproved, 0
}

func mergeRecovery(i *identity.Identifier) { i.Use = identity.ForRecovery }

// knows gives an account a name it proved an hour ago, changed by change.
func (b *mergeBench) knows(ctx context.Context, t *testing.T, userID string, n identity.Name, change ...func(*identity.Identifier)) identity.Identifier {
	t.Helper()
	at := b.clock.Load() - mergeHour
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: n.Kind, Value: n.Value, Source: n.Source,
		Address: n.Address, Domain: n.Domain, Use: identity.ForSignIn, State: identity.IdentifierActive, AddedAtMs: at, ProvedAtMs: at,
	}
	for _, by := range change {
		by(&row)
	}
	added, err := b.d.Identifiers.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row
}

// names are the live names of an account, by their value, in order.
func (b *mergeBench) names(ctx context.Context, t *testing.T, userID string) []string {
	t.Helper()
	rows, err := b.d.Identifiers.Of(ctx, userID)
	require.NoError(t, err)
	values := []string{}
	for _, row := range rows {
		values = append(values, row.Value)
	}
	slices.Sort(values)
	return values
}

// name is a live name of an account. It has to be there.
func (b *mergeBench) name(ctx context.Context, t *testing.T, userID, id string) identity.Identifier {
	t.Helper()
	found, err := b.d.Identifiers.ByID(ctx, userID, id)
	require.NoError(t, err)
	require.NotNil(t, found)
	return *found
}

// passwordIs gives an account a password.
func (b *mergeBench) passwordIs(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	require.NoError(t, b.d.Users.SetPassword(ctx, userID, "a digest", false, b.clock.Load()-mergeHour))
}

// passkey gives an account a passkey, and returns the id its device knows it by.
func (b *mergeBench) passkey(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	row := store.Passkey{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, CredentialID: identity.NewID(), UserID: userID,
		PublicKey: "a public key", CreatedAtMs: b.clock.Load() - mergeHour,
	}
	added, err := b.d.Passkeys.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row.CredentialID
}

// authenticator gives an account an authenticator, and as many recovery codes.
func (b *mergeBench) authenticator(ctx context.Context, t *testing.T, userID string, codes ...string) {
	t.Helper()
	at := b.clock.Load() - mergeHour
	row := store.TotpSecret{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, SecretEncrypted: "sealed", CreatedAtMs: at,
	}
	require.NoError(t, b.d.Totp.Begin(ctx, row))
	done, err := b.d.Totp.Finish(ctx, userID, row.ID, at)
	require.NoError(t, err)
	require.True(t, done)
	require.NoError(t, b.d.RecoveryCodes.Replace(ctx, userID, codes, at))
}

// mergeSteps is what an account answers a second step with, and whether it is asked for one.
type mergeSteps struct {
	// works and begun are ids of authenticators.
	works, begun string
	// codes are the digests of the recovery codes that are left, in order.
	codes []string
	// marks are the kinds of the marks on the account, in order.
	marks []string
	asked bool
}

// steps reads the second step of an account.
func (b *mergeBench) steps(ctx context.Context, t *testing.T, userID string) mergeSteps {
	t.Helper()
	has := mergeSteps{asked: b.account(ctx, t, userID).TotpRequired}
	for verified, id := range map[bool]*string{true: &has.works, false: &has.begun} {
		row, err := b.d.Totp.Of(ctx, userID, verified)
		require.NoError(t, err)
		if row != nil {
			*id = row.ID
		}
	}
	rows, err := b.db.Query(ctx,
		`SELECT code_hash FROM recovery_codes WHERE project_id = $1 AND user_id = $2 AND NOT used ORDER BY code_hash`,
		identity.ProjectOf(ctx).ID, userID)
	require.NoError(t, err)
	codes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	has.codes = append(has.codes, codes...)
	marks, err := b.d.Marks.Of(ctx, userID)
	require.NoError(t, err)
	for _, mark := range marks {
		has.marks = append(has.marks, mark.Kind)
	}
	slices.Sort(has.marks)
	return has
}

// begins has somebody begin an authenticator and not finish it.
func (b *mergeBench) begins(ctx context.Context, t *testing.T, userID string) {
	t.Helper()
	require.NoError(t, b.d.Totp.Begin(ctx, store.TotpSecret{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, SecretEncrypted: "sealed", CreatedAtMs: b.clock.Load(),
	}))
}

// counts makes things of an account count as a company's way.
func (b *mergeBench) counts(ctx context.Context, t *testing.T, userID, tenantID string, kinds ...string) {
	t.Helper()
	for _, kind := range kinds {
		require.NoError(t, b.d.Marks.Set(ctx, identity.CredentialUnderTenant{
			ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, Kind: kind, TenantID: tenantID, AddedAtMs: b.clock.Load(),
		}))
	}
}

// appPassword gives an account an app password for one of its names, or for its issued address where there is none.
func (b *mergeBench) appPassword(ctx context.Context, t *testing.T, userID, identifierID, secret string) identity.AppPassword {
	t.Helper()
	digest := sha256.Sum256([]byte(secret))
	row := identity.AppPassword{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: userID, IdentifierID: identifierID, Name: secret,
		Resource: "mail", SecretSHA256: digest[:], CreatedAtMs: b.clock.Load() - mergeHour,
	}
	require.NoError(t, b.d.AppPasswords.Insert(ctx, row))
	return row
}

// opensMail returns the live app password an account has with this secret, or nil.
func (b *mergeBench) opensMail(ctx context.Context, t *testing.T, userID, secret string) *identity.AppPassword {
	t.Helper()
	digest := sha256.Sum256([]byte(secret))
	found, err := b.d.AppPasswords.ByDigest(ctx, userID, digest[:])
	require.NoError(t, err)
	if found == nil || found.EndedAtMs > 0 {
		return nil
	}
	return found
}

// company adds a company with these domains, all verified, and returns its id.
func (b *mergeBench) company(ctx context.Context, t *testing.T, name string, domains ...string) string {
	t.Helper()
	projectID, at := identity.ProjectOf(ctx).ID, b.clock.Load()-mergeDay
	id := projectID + "-" + name
	b.exec(ctx, t, `INSERT INTO tenants (id, project_id, name, primary_domain, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, $3, '', 'claimed', $4, $4)`, id, projectID, name, at)
	for _, domain := range domains {
		b.exec(ctx, t, `INSERT INTO domains (id, project_id, tenant_id, domain, verification_method, status, verified_at_ms, created_at_ms, updated_at_ms)
			VALUES ($1, $2, $3, $4, 'dns_txt', 'verified', $5, $5, $5)`, identity.NewID(), projectID, id, domain, at)
	}
	return id
}

// place gives an account an active place in a company, changed by change. A person's place hangs on a name of theirs, and
// the database takes none that does not. Unless change says which, it is one they no longer have.
func (b *mergeBench) place(ctx context.Context, t *testing.T, tenantID, userID, role string, change ...func(*identity.TenantMembership)) identity.TenantMembership {
	t.Helper()
	at := b.clock.Load() - mergeDay
	row := identity.TenantMembership{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, UserID: userID, Source: identity.ByAdding,
		IdentifierID: identity.NewID(), Role: role, Status: identity.PlaceActive, Duties: []string{}, CreatedAtMs: at, UpdatedAtMs: at,
	}
	for _, by := range change {
		by(&row)
	}
	added, err := b.d.Memberships.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row
}

// mergeIs gives a place another state.
func mergeIs(status string) func(*identity.TenantMembership) {
	return func(p *identity.TenantMembership) { p.Status = status }
}

// mergeBy has a place hang on one of the person's names.
func mergeBy(identifierID string) func(*identity.TenantMembership) {
	return func(p *identity.TenantMembership) { p.IdentifierID = identifierID }
}

// mergeDuties keeps an admin to some duties.
func mergeDuties(duties ...string) func(*identity.TenantMembership) {
	return func(p *identity.TenantMembership) { p.Duties = duties }
}

// placeIn is the place of an account in a company, or nil.
func (b *mergeBench) placeIn(ctx context.Context, t *testing.T, tenantID, userID string) *identity.TenantMembership {
	t.Helper()
	place, err := b.d.Memberships.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	require.NoError(t, err)
	return place
}

// past has a company name who may come in past its rule.
func (b *mergeBench) past(ctx context.Context, t *testing.T, tenantID string, userIDs ...string) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO tenant_rules (project_id, tenant_id, members, guests, break_glass_user_ids, version, updated_by, updated_at_ms)
		VALUES ($1, $2, '{}', '{}', $3, 1, 'a test', $4)`, identity.ProjectOf(ctx).ID, tenantID, userIDs, b.clock.Load()-mergeHour)
}

// group makes a group of a company with somebody in it, and returns its id.
func (b *mergeBench) group(ctx context.Context, t *testing.T, tenantID, name, userID string) string {
	t.Helper()
	project, id := identity.ProjectOf(ctx).ID, identity.NewID()
	b.exec(ctx, t, `INSERT INTO groups (id, project_id, tenant_id, name, created_at_ms, updated_at_ms) VALUES ($2, $1, $3, $4, 1, 1)`,
		project, id, tenantID, name)
	b.exec(ctx, t, `INSERT INTO group_memberships (project_id, group_id, user_id, created_at_ms) VALUES ($1, $2, $3, 1)`,
		project, id, userID)
	return id
}

// rulesGroup has a company save a rule with one of its own for a group.
func (b *mergeBench) rulesGroup(ctx context.Context, t *testing.T, tenantID, groupID string) {
	t.Helper()
	b.exec(ctx, t, `INSERT INTO tenant_rules (project_id, tenant_id, members, guests, groups, version, updated_by, updated_at_ms)
		VALUES ($1, $2, '{}', '{}', jsonb_build_array(jsonb_build_object('group_id', $3::text, 'rule', '{}'::jsonb)), 1, 'a test', $4)`,
		identity.ProjectOf(ctx).ID, tenantID, groupID, b.clock.Load()-mergeHour)
}

// mayPass are the accounts that may come in past the rule of a company.
func (b *mergeBench) mayPass(ctx context.Context, t *testing.T, tenantID string) []string {
	t.Helper()
	rule, err := store.NewTenantRules(b.db).Of(ctx, tenantID)
	require.NoError(t, err)
	require.NotNil(t, rule)
	return rule.BreakGlassUserIDs
}

// robot adds a non-human identity of a person's, or of a company's, and returns its id.
func (b *mergeBench) robot(ctx context.Context, t *testing.T, name, ownerID, tenantID string) string {
	t.Helper()
	at := b.clock.Load() - mergeDay
	who := store.NonHumanAccount{
		ID: identity.ProjectOf(ctx).ID + "-" + name, Kind: identity.UserKindNonHuman, Name: name, Role: identity.RoleMember,
		Status: identity.StatusActive, OwnerUserID: ownerID, OwnerTenantID: tenantID, CreatedAtMs: at, UpdatedAtMs: at,
	}
	require.NoError(t, b.d.NonHumans.Insert(ctx, identity.ProjectOf(ctx).ID, who))
	return who.ID
}

// robotIs is a non-human identity as the tables have it. It has to be there.
func (b *mergeBench) robotIs(ctx context.Context, t *testing.T, id string) store.NonHumanAccount {
	t.Helper()
	found, err := b.d.NonHumans.Get(ctx, identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	require.NotNil(t, found)
	return *found
}

// key gives an identity a key that adderID added an hour ago, and returns its id.
func (b *mergeBench) key(ctx context.Context, t *testing.T, identityID, adderID string) string {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	written, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	now := b.clock.Load()
	row := identity.NonHumanKey{
		ProjectID: identity.ProjectOf(ctx).ID, ID: identity.NewID(), IdentityID: identityID, Name: "runtime", Algorithm: "eddsa",
		PublicKey: written, CreatedBy: adderID, FirstAddedBy: adderID, FirstAddedAtMs: now - mergeHour, CreatedAtMs: now - mergeHour,
		ExpiresAtMs: now + 30*mergeDay,
	}
	added, err := b.d.NonHumanKeys.Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row.ID
}

// keyIs is a key as its table has it. It has to be there.
func (b *mergeBench) keyIs(ctx context.Context, t *testing.T, id string) identity.NonHumanKey {
	t.Helper()
	found, err := b.d.NonHumanKeys.Get(ctx, identity.ProjectOf(ctx).ID, id)
	require.NoError(t, err)
	require.NotNil(t, found)
	return *found
}

// session opens a session of an account, and returns its sid.
func (b *mergeBench) session(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	row := store.SessionRow{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, SID: identity.NewID(), UserID: userID,
		CreatedAtMs: b.clock.Load() - mergeHour,
	}
	require.NoError(t, store.NewSessions(b.db).Insert(ctx, row))
	return row.SID
}

// works opens a session of a non-human identity in a company with one of its keys, and returns its sid. The identity
// needs an active place there.
func (b *mergeBench) works(ctx context.Context, t *testing.T, identityID, keyID, tenantID string) string {
	t.Helper()
	sid, at := b.session(ctx, t, identityID), b.clock.Load()-mergeHour
	require.NoError(t, store.NewNonHumanSessions(b.db).Insert(ctx, store.NonHumanSession{
		ProjectID: identity.ProjectOf(ctx).ID, SID: sid, IdentityID: identityID, KeyID: keyID, TenantID: tenantID,
		CreatedAtMs: at, RenewedAtMs: at,
	}))
	return sid
}

// why says of each of these sessions why it ended, or mergeOpen.
func (b *mergeBench) why(ctx context.Context, t *testing.T, sids ...string) []string {
	t.Helper()
	reasons := make([]string, 0, len(sids))
	for _, sid := range sids {
		row, err := store.NewSessions(b.db).Get(ctx, sid)
		require.NoError(t, err)
		require.NotNil(t, row)
		if row.RevokedAtMs == 0 {
			reasons = append(reasons, mergeOpen)
			continue
		}
		reasons = append(reasons, row.EndedWhy)
	}
	return reasons
}

// visits puts a session inside a company, by a place there.
func (b *mergeBench) visits(ctx context.Context, t *testing.T, sid string, place identity.TenantMembership) {
	t.Helper()
	at := b.clock.Load() - 1000
	b.exec(ctx, t, `INSERT INTO tenant_visits (project_id, sid, tenant_id, membership_id, entered_at_ms, last_used_at_ms)
		VALUES ($1, $2, $3, $4, $5, $5)`, identity.ProjectOf(ctx).ID, sid, place.TenantID, place.ID, at)
}

// isIn says whether a session is inside a company.
func (b *mergeBench) isIn(ctx context.Context, t *testing.T, sid, tenantID string) bool {
	t.Helper()
	return b.count(ctx, t, "tenant_visits", "sid = $2 AND tenant_id = $3 AND ended_at_ms = 0", sid, tenantID) == 1
}

// signedIn is ctx for a call of an account, from a new session of theirs.
func (b *mergeBench) signedIn(ctx context.Context, t *testing.T, userID string) context.Context {
	t.Helper()
	return identity.WithCaller(ctx, identity.Caller{
		UserID: userID, SID: b.session(ctx, t, userID), ProjectID: identity.ProjectOf(ctx).ID, Network: "192.0.2.1",
		Claims: identity.Claims{Role: identity.RoleMember, Kind: identity.ClaimPerson},
	})
}

// mergeByCode is a step that proved an address or a number with a code.
func mergeByCode(n identity.Name) identity.Proven {
	way := identity.WayEmailCode
	if n.Kind == identity.KindPhone {
		way = identity.WayPhoneCode
	}
	return identity.Proven{Way: way, Names: []identity.Name{n}}
}

// mergeByPassword is a step that proved the password of an account.
func mergeByPassword(userID string) identity.Proven {
	return identity.Proven{Way: identity.WayPassword, UserID: userID}
}

// mergeByGoogle is a step that proved an account at a provider, with the addresses the provider answers for.
func mergeByGoogle(names ...identity.Name) identity.Proven {
	return identity.Proven{Way: identity.WayProvider, Source: "google", Names: names}
}

// proof is a finished proof of the caller's session, made of these steps, and returns the id of the last.
func (b *mergeBench) proof(ctx context.Context, t *testing.T, steps ...identity.Proven) string {
	t.Helper()
	now, id := b.clock.Load(), ""
	for _, step := range steps {
		row := identity.ProofAttempt{
			ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, Use: identity.ProofOneCall, Way: step.Way, UserID: step.UserID,
			SID: identity.CallerOf(ctx).SID, Source: step.Source, AfterAttemptID: id, TwoSteps: step.TwoSteps,
			Challenge: json.RawMessage(`{}`), CreatedAtMs: now - 60_000, ExpiresAtMs: now + 600_000, ProvedAtMs: now,
		}
		if len(step.Names) > 0 {
			row.Kind, row.Value = step.Names[0].Kind, step.Names[0].Value
		}
		require.NoError(t, store.NewProofAttempts(b.db).Insert(ctx, row))
		b.mu.Lock()
		b.proved[row.ID] = step
		b.mu.Unlock()
		id = row.ID
	}
	return id
}

// usable says whether a proof may still be used.
func (b *mergeBench) usable(ctx context.Context, t *testing.T, proofID string) bool {
	t.Helper()
	found, err := store.NewProofAttempts(b.db).Get(ctx, identity.ProjectOf(ctx).ID, proofID)
	require.NoError(t, err)
	require.NotNil(t, found)
	return found.UsedAtMs == 0
}

// tables is every row of the project as text, by the name of its table.
func (b *mergeBench) tables(ctx context.Context, t *testing.T) map[string][]string {
	t.Helper()
	rows, err := b.db.Query(ctx, `
		SELECT c.table_name::text FROM information_schema.columns AS c
		JOIN information_schema.tables AS t USING (table_schema, table_name)
		WHERE c.table_schema = current_schema() AND c.column_name = 'project_id' AND t.table_type = 'BASE TABLE'`)
	require.NoError(t, err)
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.NotEmpty(t, names)
	found := make(map[string][]string, len(names))
	for _, name := range names {
		rows, err := b.db.Query(ctx, `SELECT to_jsonb(r)::text FROM `+pgx.Identifier{name}.Sanitize()+` AS r WHERE project_id = $1 ORDER BY 1`,
			identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		if len(lines) > 0 {
			found[name] = lines
		}
	}
	return found
}

// mergeNaming are the rows of some tables that name something, such as an account.
func mergeNaming(tables map[string][]string, what string) map[string][]string {
	found := map[string][]string{}
	for name, lines := range tables {
		for _, line := range lines {
			if strings.Contains(line, `"`+what) {
				found[name] = append(found[name], line)
			}
		}
	}
	return found
}

// lines are the audit lines of one kind, by the company they are for.
func (b *mergeBench) lines(ctx context.Context, t *testing.T, kind string) map[string]identity.AuditEvent {
	t.Helper()
	found, err := store.NewAuditEvents(b.db).Page(ctx, store.ProjectAuditFilter{Type: kind, Limit: 100})
	require.NoError(t, err)
	by := make(map[string]identity.AuditEvent, len(found))
	for _, line := range found {
		assert.NotContains(t, by, line.TenantID, "there is one line for each")
		by[line.TenantID] = line
	}
	return by
}

// meanwhile makes a change in a transaction, and a call while that is open. The transaction is committed once the call
// waits for it. It returns what the call answered. The bench needs mergePool.
func (b *mergeBench) meanwhile(ctx context.Context, t *testing.T, change, call func(ctx context.Context) error) error {
	t.Helper()
	answered := make(chan error, 1)
	require.NoError(t, b.db.InTx(ctx, func(inside context.Context) error {
		if err := change(inside); err != nil {
			return err
		}
		var pid int32
		if err := b.db.QueryRow(inside, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			return err
		}
		go func() { answered <- call(ctx) }()
		for len(answered) == 0 {
			var waits bool
			err := b.db.QueryRow(ctx,
				`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waits)
			if err != nil || waits {
				return err
			}
		}
		assert.Fail(t, "the call did not wait for the change")
		return nil
	}))
	return <-answered
}

// mergeAtOnce runs these at the same moment, and returns the error of each.
func mergeAtOnce(do ...func() error) []error {
	errs := make([]error, len(do))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range do {
		wg.Go(func() {
			<-start
			errs[i] = do[i]()
		})
	}
	close(start)
	wg.Wait()
	return errs
}

// mergeRefused checks that a call was refused, with this code and for this reason.
func mergeRefused(t *testing.T, err error, code connect.Code, reason refusal.Reason) {
	t.Helper()
	assert.NotEmpty(t, mergeRefusal(t, err, code, reason).Say)
}

// mergeRefusal checks the same, and returns the refusal.
func mergeRefusal(t *testing.T, err error, code connect.Code, reason refusal.Reason) *identity.Refusal {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, code, refused.Code)
	assert.Equal(t, reason, refused.Reason)
	assert.NotEmpty(t, refused.Say)
	return refused
}

// mergeReason is the reason a call was refused for, "" where it was not refused, and the words of any other error.
func mergeReason(err error) string {
	var refused *identity.Refusal
	switch {
	case err == nil:
		return ""
	case errors.As(err, &refused):
		return string(refused.Reason)
	default:
		return "an error: " + err.Error()
	}
}

// mergeDetails are the details of an audit line.
func mergeDetails(t *testing.T, line identity.AuditEvent) map[string]any {
	t.Helper()
	details := map[string]any{}
	require.NoError(t, json.Unmarshal(line.Details, &details))
	return details
}

// mergeSorted is a sorted copy of some texts.
func mergeSorted(texts ...string) []string { return slices.Sorted(slices.Values(texts)) }

// mergeEvents writes with the real writer, and remembers the events whose transaction was committed.
type mergeEvents struct {
	identity.Events
	b       *mergeBench
	mu      sync.Mutex
	written []identity.Event
}

func (e *mergeEvents) Write(ctx context.Context, events ...identity.Event) error {
	if err := e.b.calls("Events.Write"); err != nil {
		return err
	}
	kept := slices.Clone(events) // As they were given: the writer fills in more.
	if err := e.Events.Write(ctx, events...); err != nil {
		return err
	}
	store.After(ctx, func(context.Context) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.written = append(e.written, kept...)
	})
	return nil
}

func (e *mergeEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if err := e.b.calls("Events.Audit"); err != nil {
		return err
	}
	return e.Events.Audit(ctx, lines...)
}

// of are the events of one type, in the order they were written.
func (e *mergeEvents) of(kind string) []identity.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	var found []identity.Event
	for _, one := range e.written {
		if one.Type == kind {
			found = append(found, one)
		}
	}
	return found
}

// mergeTeller tells nobody anything, and remembers what it was to tell, and whom: "<kind> <userID>".
type mergeTeller struct {
	identity.Teller
	mu   sync.Mutex
	said []string
}

func (o *mergeTeller) Tell(ctx context.Context, kind string, told identity.Told) error {
	store.After(ctx, func(context.Context) {
		o.mu.Lock()
		defer o.mu.Unlock()
		o.said = append(o.said, kind+" "+told.UserID)
	})
	return nil
}

type mergeAccounts struct {
	identity.Accounts
	b *mergeBench
}

func (a mergeAccounts) Holder(ctx context.Context, n identity.Name) (*identity.Identifier, error) {
	if err := a.b.calls("Accounts.Holder"); err != nil {
		return nil, err
	}
	found, err := a.b.d.Identifiers.Holders(ctx, []identity.Name{n}, false)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], nil
}

// mergeSessions adds proofs to a session as the part that keeps sessions does, and signs nothing.
type mergeSessions struct {
	identity.Sessions
	b *mergeBench
}

func (s mergeSessions) Add(ctx context.Context, sid string, proved []identity.SessionProof, _ string) (identity.Token, error) {
	if err := s.b.calls("Sessions.Add"); err != nil {
		return identity.Token{}, err
	}
	held, err := store.NewSessions(s.b.db).Hold(ctx, sid)
	if err != nil {
		return identity.Token{}, err
	}
	if held == nil || held.RevokedAtMs > 0 {
		return identity.Token{}, errors.New("the session of the caller is over")
	}
	rows := slices.Clone(proved)
	for i := range rows {
		rows[i].ProjectID, rows[i].SID = identity.ProjectOf(ctx).ID, sid
	}
	return identity.Token{}, store.NewSessionProofs(s.b.db).Insert(ctx, rows)
}

type mergeEnding struct {
	identity.Ending
	b *mergeBench
}

func (e mergeEnding) Sessions(ctx context.Context, _, userID string, end identity.End) (int, error) {
	if err := e.b.calls("Ending.Sessions"); err != nil {
		return 0, err
	}
	ended, err := store.NewSessions(e.b.db).EndOf(ctx, userID, end.Why, e.b.clock.Load())
	return len(ended), err
}

// mergeApps ends app sessions and what programs may do for an account, as one call does it for every area.
type mergeApps struct {
	identity.Apps
	b *mergeBench
}

func (a mergeApps) End(ctx context.Context, which identity.Which, why string) (int, error) {
	if err := a.b.calls("Apps.End"); err != nil {
		return 0, err
	}
	ended, err := store.NewAppSessions(a.b.db).End(ctx, store.AppSessionsOf{
		TenantID: which.TenantID, UserID: which.UserID, SID: which.SID,
	}, why, a.b.clock.Load())
	if err != nil {
		return 0, err
	}
	programs, err := a.b.db.Exec(ctx, `
		UPDATE program_grants SET ended_at_ms = $3, ended_why = $4 WHERE project_id = $1 AND user_id = $2 AND ended_at_ms = 0`,
		which.ProjectID, which.UserID, a.b.clock.Load(), why)
	return len(ended) + int(programs.RowsAffected()), err
}

func (a mergeApps) Recheck(ctx context.Context, _, userID, why string) (int, error) {
	if err := a.b.calls("Apps.Recheck"); err != nil {
		return 0, err
	}
	store.After(ctx, func(context.Context) {
		a.b.mu.Lock()
		defer a.b.mu.Unlock()
		a.b.rechecked = append(a.b.rechecked, userID+" "+why)
	})
	return 0, nil
}

// leaves keeps that somebody's place in a company ended, and whether only an admin lets them in again.
func (b *mergeBench) leaves(ctx context.Context, t *testing.T, tenantID, userID string, needsAdmin bool) {
	t.Helper()
	keep := b.d.MemberRemovals.Record
	if needsAdmin {
		keep = b.d.MemberRemovals.RecordNeedsAdmin
	}
	require.NoError(t, keep(ctx, identity.ProjectOf(ctx).ID, tenantID, userID, b.clock.Load()))
}

// mergeRules takes somebody off the list of a company as the part that keeps rules does: only active owners stay on it,
// and where none is left all of them are.
type mergeRules struct {
	identity.Rules
	b *mergeBench
}

func (r mergeRules) Of(ctx context.Context, tenantID string) (identity.TenantRule, error) {
	if err := r.b.calls("Rules.Of"); err != nil {
		return identity.TenantRule{}, err
	}
	rule, err := store.NewTenantRules(r.b.db).Of(ctx, tenantID)
	if err != nil || rule == nil {
		return identity.TenantRule{TenantID: tenantID}, err
	}
	return *rule, nil
}

func (r mergeRules) Leaves(ctx context.Context, tenantID, _ string) error {
	if err := r.b.calls("Rules.Leaves"); err != nil {
		return err
	}
	rules := store.NewTenantRules(r.b.db)
	rule, err := rules.Of(ctx, tenantID)
	if err != nil || rule == nil {
		return err
	}
	owners, err := r.b.d.Memberships.Owners(ctx, identity.ProjectOf(ctx).ID, tenantID, r.b.clock.Load())
	if err != nil {
		return err
	}
	stay := slices.DeleteFunc(slices.Clone(rule.BreakGlassUserIDs), func(id string) bool { return !slices.Contains(owners, id) })
	if len(stay) == 0 {
		stay = owners
	}
	_, err = rules.SetBreakGlass(ctx, tenantID, stay)
	return err
}

// mergePlaces suspends a place as the part that keeps them does, and ends what goes on there with the keys its holder
// first added to the company's own identities.
type mergePlaces struct{ b *mergeBench }

func (p mergePlaces) Stop(ctx context.Context, tenantID, userID string) error {
	if err := p.b.calls("Places.Stop"); err != nil {
		return err
	}
	place, err := p.b.d.Memberships.Get(ctx, identity.ProjectOf(ctx).ID, tenantID, userID)
	if err != nil {
		return err
	}
	if place == nil {
		return errors.New("nobody has the place that is to stop")
	}
	was := place.Status
	place.Status, place.SuspendedBy = identity.PlaceSuspended, identity.SuspendedByPerson
	if _, err := p.b.d.Memberships.Update(ctx, *place, was); err != nil {
		return err
	}
	if _, err := store.NewTenantVisits(p.b.db).EndPlace(ctx, place.ID, p.b.clock.Load()); err != nil {
		return err
	}
	live, err := store.NewNonHumanSessions(p.b.db).Live(ctx, identity.ProjectOf(ctx).ID,
		store.NonHumanSessionsOf{AdderID: userID, TenantID: tenantID}, p.b.clock.Load())
	if err != nil {
		return err
	}
	for _, one := range live {
		if _, err := store.NewSessions(p.b.db).End(ctx, []string{one.SID}, mergeStopped, p.b.clock.Load()); err != nil {
			return err
		}
	}
	if place.Role == identity.RoleOwner {
		if err := (mergeRules{b: p.b}).Leaves(ctx, tenantID, userID); err != nil {
			return err
		}
	}
	return p.b.events.Write(ctx, identity.Event{Type: "member.suspended", TenantID: tenantID, UserID: userID})
}

type mergeVisits struct{ b *mergeBench }

func (v mergeVisits) EndPlace(ctx context.Context, membershipID string) (int, error) {
	if err := v.b.calls("Visits.EndPlace"); err != nil {
		return 0, err
	}
	ended, err := store.NewTenantVisits(v.b.db).EndPlace(ctx, membershipID, v.b.clock.Load())
	return len(ended), err
}

// mergeReach asks the real door about the real tables.
type mergeReach struct{ b *mergeBench }

func (r mergeReach) Would(ctx context.Context, userID string, proved []identity.SessionProof, tenantID string) (own, company identity.Missing, heldBy string, err error) {
	if err := r.b.calls("Reach.Would"); err != nil {
		return nil, nil, "", err
	}
	v, err := store.NewVisitors(r.b.db).Of(ctx, userID, tenantID)
	if err != nil {
		return nil, nil, "", err
	}
	if v == nil {
		return nil, nil, "", errors.New("nobody has this account")
	}
	v.Proofs = proved
	if err := r.b.stands(ctx, v); err != nil {
		return nil, nil, "", err
	}
	if tenantID != "" {
		company = door.New().Company(v.Visitor)
	}
	return door.New().OwnSpace(v.Visitor), company, door.HeldBy(v.Visitor), nil
}

// stands completes somebody at a door with what is not in the tables.
func (b *mergeBench) stands(ctx context.Context, v *store.Visiting) (err error) {
	v.Project, v.NowMs, v.PublicMail = identity.ProjectOf(ctx).Ways, b.clock.Load(), map[string]bool{}
	v.Kind = identity.ClaimPerson
	switch {
	case v.Account.IsAnonymous:
		v.Kind = identity.ClaimAnonymous
	case v.Account.Kind == identity.UserKindNonHuman:
		v.Kind = identity.ClaimNonHuman
	}
	if v.Tenant.ID != "" && v.Rule.Version == 0 {
		v.Rule, err = door.Default(v.Project, v.Tenant.ID)
	}
	return err
}

// at says what a session still has to prove to enter a company.
func (b *mergeBench) at(ctx context.Context, t *testing.T, sid, tenantID string) identity.Missing {
	t.Helper()
	v, err := store.NewVisitors(b.db).At(ctx, sid, tenantID)
	require.NoError(t, err)
	require.NotNil(t, v)
	require.NoError(t, b.stands(ctx, v))
	return door.New().Company(v.Visitor)
}

// mergeChildren knows the accounts a test says a guardian manages, and puts one band on everybody who is shown.
type mergeChildren struct{ b *mergeBench }

func (c mergeChildren) Managed(_ context.Context, userID string) (bool, error) {
	return c.b.managed[userID], c.b.calls("Children.Managed")
}

func (c mergeChildren) Fill(_ context.Context, users ...*identity.User) error {
	for _, u := range users {
		u.AgeBand = mergeBand
	}
	return c.b.calls("Children.Fill")
}

// mergeProofs uses up proofs as the part that makes them does. What a proof proved, beside its row, is what the test
// that made it says.
type mergeProofs struct {
	identity.Proofs
	b *mergeBench
}

func (p mergeProofs) Take(ctx context.Context, proofID string) (identity.Proven, error) {
	if err := p.b.calls("Proofs.Take"); err != nil {
		return identity.Proven{}, err
	}
	if !store.Inside(ctx) {
		return identity.Proven{}, errors.New("a proof is taken in the transaction of its call")
	}
	attempts, project, now := store.NewProofAttempts(p.b.db), identity.ProjectOf(ctx).ID, p.b.clock.Load()
	chain, err := attempts.Chain(ctx, project, proofID)
	if err != nil {
		return identity.Proven{}, err
	}
	caller := identity.CallerOf(ctx)
	if !mergeMayTake(chain, caller, now) {
		return identity.Proven{}, identity.Refuse(connect.CodeNotFound, refusal.ProofNotFound, "There is no such proof.")
	}
	ids := make([]string, 0, len(chain))
	for _, step := range chain {
		ids = append(ids, step.ID)
	}
	used, err := attempts.Use(ctx, project, ids, caller.UserID, caller.SID, now)
	if err != nil {
		return identity.Proven{}, err
	}
	if used != len(chain) {
		return identity.Proven{}, errors.New("a proof was used though it is locked")
	}
	return p.b.whole(chain), nil
}

func (p mergeProofs) Taken(ctx context.Context, proofID string) (*identity.Proven, error) {
	if err := p.b.calls("Proofs.Taken"); err != nil {
		return nil, err
	}
	chain, err := p.b.chain(ctx, proofID)
	if err != nil || !p.took(ctx, chain) {
		return nil, err
	}
	whole := p.b.whole(chain)
	return &whole, nil
}

func (p mergeProofs) Rows(ctx context.Context, proofID, userID string) ([]identity.SessionProof, error) {
	if err := p.b.calls("Proofs.Rows"); err != nil {
		return nil, err
	}
	chain, err := p.b.chain(ctx, proofID)
	if err != nil {
		return nil, err
	}
	if !mergeMayTake(chain, identity.CallerOf(ctx), p.b.clock.Load()) && !p.took(ctx, chain) {
		return nil, nil
	}
	held, err := p.b.d.Identifiers.Of(ctx, userID)
	if err != nil {
		return nil, err
	}
	var rows []identity.SessionProof
	for _, step := range chain {
		rows = append(rows, mergeSessionRows(step, p.b.whole([]identity.ProofAttempt{step}), held)...)
	}
	return rows, nil
}

func (p mergeProofs) took(ctx context.Context, chain []identity.ProofAttempt) bool {
	if len(chain) == 0 {
		return false
	}
	last, kept := chain[len(chain)-1], identity.ProjectOf(ctx).Ways.Times.ProofKeptSeconds*1000
	return last.UsedAtMs > 0 && last.SID == identity.CallerOf(ctx).SID && p.b.clock.Load()-last.UsedAtMs <= kept
}

func mergeMayTake(chain []identity.ProofAttempt, caller identity.Caller, nowMs int64) bool {
	if len(chain) == 0 {
		return false
	}
	for _, step := range chain {
		if step.ProvedAtMs == 0 || step.UsedAtMs > 0 {
			return false
		}
	}
	last := chain[len(chain)-1]
	return last.Use == identity.ProofOneCall && last.SID == caller.SID && last.ExpiresAtMs > nowMs
}

// mergeSessionRows is one step as a session keeps it: a row for each name it proved that the account has, or one for
// the account itself.
func mergeSessionRows(step identity.ProofAttempt, proven identity.Proven, held []identity.Identifier) []identity.SessionProof {
	row := identity.SessionProof{
		AttemptID: step.ID, Way: step.Way, Source: proven.Source, TwoSteps: proven.TwoSteps, CredentialID: proven.CredentialID,
		ProvedAtMs: step.ProvedAtMs,
	}
	if len(proven.Names) == 0 {
		return []identity.SessionProof{row}
	}
	var rows []identity.SessionProof
	for _, n := range proven.Names {
		at := slices.IndexFunc(held, func(i identity.Identifier) bool {
			return i.Kind == n.Kind && i.Source == n.Source && i.Value == n.Value
		})
		if at >= 0 {
			row.IdentifierID = held[at].ID
			rows = append(rows, row)
		}
	}
	return rows
}

// chain reads a proof with every one before it, the first step first, and none where it is unknown.
func (b *mergeBench) chain(ctx context.Context, proofID string) ([]identity.ProofAttempt, error) {
	var rows []identity.ProofAttempt
	for proofID != "" {
		row, err := store.NewProofAttempts(b.db).Get(ctx, identity.ProjectOf(ctx).ID, proofID)
		if err != nil || row == nil {
			return nil, err
		}
		rows = append(rows, *row)
		proofID = row.AfterAttemptID
	}
	slices.Reverse(rows)
	return rows, nil
}

// whole sums up the steps of a proof as one: every name in the order they were proved, and the account any step named.
func (b *mergeBench) whole(chain []identity.ProofAttempt) identity.Proven {
	b.mu.Lock()
	defer b.mu.Unlock()
	proven := b.proved[chain[len(chain)-1].ID]
	proven.Names = nil
	for _, step := range chain {
		one := b.proved[step.ID]
		proven.Names = append(proven.Names, one.Names...)
		if proven.UserID == "" {
			proven.UserID = one.UserID
		}
	}
	return proven
}

func TestMergeNaming(t *testing.T) {
	t.Parallel()
	tables := map[string][]string{"a": {`{"id": "x-1"}`, `{"id": "y"}`}, "b": {`{"id": "y"}`}}
	assert.Equal(t, []string{"a"}, slices.Collect(maps.Keys(mergeNaming(tables, "x"))))
	assert.Equal(t, []string{`{"id": "x-1"}`}, mergeNaming(tables, "x")["a"])
}
