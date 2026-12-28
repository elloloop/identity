package account

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// namesWorld is the test world of accounts, with what names need more of: digest keys that come and go, a project that
// keeps people out, invitations and joiners that wait, and places in companies that are paused and moved.
type namesWorld struct {
	*profileWorld
	keys    *namesKeys
	gate    *namesGate
	places  *namesPlaces
	invited *namesInvited
	joining *namesJoining
}

// newNamesWorld makes the service in a project of its own that keeps every address.
func newNamesWorld(t *testing.T) (*namesWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t)
	return namesWorldOn(db), identity.WithProject(ctx, profileProject(ctx))
}

func namesWorldOn(db *store.DB) *namesWorld {
	w := &namesWorld{
		keys: &namesKeys{newest: 1, oldest: 1}, gate: &namesGate{}, places: &namesPlaces{},
		invited: &namesInvited{}, joining: &namesJoining{},
	}
	w.profileWorld = profileWorldOn(db, func(d *Deps) {
		w.places.Members = d.Members
		d.Digests, d.Access, d.Members, d.PublicMail = w.keys, w.gate, w.places, namesPublicMail{}
		d.Invitations, d.Waiting = w.invited, w.joining
	})
	w.s.d.Languages = namesLanguages{profileLanguages: w.languages}
	return w
}

// namesWays returns a context whose project says something else about ways in.
func namesWays(ctx context.Context, change func(*identity.ProjectWays)) context.Context {
	project := identity.ProjectOf(ctx)
	change(&project.Ways)
	return identity.WithProject(ctx, project)
}

// namesDigested returns a context whose project keeps only a digest of a work address.
func namesDigested(ctx context.Context) context.Context {
	return namesWays(ctx, func(ways *identity.ProjectWays) { ways.AddressesKept = keptDigestOfWork })
}

// within runs do in a transaction, which has to end well.
func (w *namesWorld) within(ctx context.Context, t *testing.T, do func(ctx context.Context) error) {
	t.Helper()
	require.NoError(t, w.db.InTx(ctx, do))
}

// typed reads what somebody typed.
func (w *namesWorld) typed(ctx context.Context, t *testing.T, kind, typed string) identity.Name {
	t.Helper()
	n, err := w.s.Typed(ctx, kind, typed)
	require.NoError(t, err)
	return n
}

func (w *namesWorld) email(ctx context.Context, t *testing.T, address string) identity.Name {
	t.Helper()
	return w.typed(ctx, t, identity.KindEmail, address)
}

// namesKeptAs is an address of an account of which only a digest under one key is kept.
func namesKeptAs(version int32, address string, change ...func(*identity.Identifier)) identity.Identifier {
	_, domain, _ := strings.Cut(address, "@")
	return profileName(identity.Identifier{
		Kind: identity.KindEmail, Value: namesDigest(version, address), Domain: domain, ValueKeyVersion: version,
	}, change...)
}

// namesAtGoogle is the name of an account at Google that names an address, or none where it is empty.
func namesAtGoogle(subject, address string) identity.Name {
	_, domain, _ := strings.Cut(address, "@")
	return identity.Name{Kind: identity.KindProvider, Source: "google", Value: subject, Address: address, Domain: domain}
}

// stateOf reads the state of an identifier, live or not.
func (w *namesWorld) stateOf(ctx context.Context, t *testing.T, identifierID string) string {
	t.Helper()
	return profileRead[string](ctx, t, w.db, `SELECT state FROM identifiers WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, identifierID)
}

// live reads one live identifier of an account.
func (w *namesWorld) live(ctx context.Context, t *testing.T, userID, identifierID string) identity.Identifier {
	t.Helper()
	rows, err := w.s.d.Identifiers.Of(ctx, userID)
	require.NoError(t, err)
	row := among(rows, identifierID)
	require.NotNil(t, row, "the account does not have it any more")
	return *row
}

// mainOf returns the value of the main identifier of an account, or nothing.
func (w *namesWorld) mainOf(ctx context.Context, t *testing.T, userID string) string {
	t.Helper()
	rows, err := w.s.d.Identifiers.Of(ctx, userID)
	require.NoError(t, err)
	var mains []string
	for _, row := range rows {
		if row.IsMain {
			mains = append(mains, row.Value)
		}
	}
	assert.LessOrEqual(t, len(mains), 1, "an account has one main identifier")
	return strings.Join(mains, " ")
}

// markOf returns the company one identifier counts as, or nothing.
func (w *namesWorld) markOf(ctx context.Context, t *testing.T, userID, identifierID string) string {
	t.Helper()
	marks, err := w.s.d.Marks.Of(ctx, userID)
	require.NoError(t, err)
	for _, mark := range marks {
		if mark.CredentialID == identifierID {
			return mark.TenantID
		}
	}
	return ""
}

// accounts counts the accounts of the project.
func (w *namesWorld) accounts(ctx context.Context, t *testing.T) int {
	t.Helper()
	return profileRead[int](ctx, t, w.db, `SELECT count(*) FROM users WHERE project_id = $1`, identity.ProjectOf(ctx).ID)
}

// waits says whether do would have to wait for a transaction that is open now. It gives up after a moment.
func (w *namesWorld) waits(ctx context.Context, t *testing.T, do func(ctx context.Context) error) bool {
	t.Helper()
	err := w.db.InTx(ctx, func(ctx context.Context) error {
		if _, err := w.db.Exec(ctx, `SET LOCAL lock_timeout = '100ms'`); err != nil {
			return err
		}
		return do(ctx)
	})
	const lockNotAvailable = "55P03"
	var refused *pgconn.PgError
	if errors.As(err, &refused) && refused.Code == lockNotAvailable {
		return true
	}
	require.NoError(t, err)
	return false
}

// namesDigest is what namesKeys keeps in place of an address under one key.
func namesDigest(version int32, value string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%d:%s", version, value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// namesKeys makes digests under the keys from oldest to newest. ending is the newest one once the time of the one from
// before is over, or 0.
type namesKeys struct {
	mu             sync.Mutex
	oldest, newest int32
	ending         int32
	fails          error
	onHold         func()                                    // Runs once, just before the settings are held.
	holds          int                                       // How often the settings were held.
	settled        func(ctx context.Context) context.Context // The settings that are read once they are held.
}

// add makes one more key, and leaves the one before it.
func (k *namesKeys) add() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.newest++
	k.oldest = k.newest - 1
}

func (k *namesKeys) Digests(_ context.Context, value string) (forms []string, newest int32, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fails != nil {
		return nil, 0, k.fails
	}
	for version := k.newest; version >= k.oldest; version-- {
		forms = append(forms, namesDigest(version, value))
	}
	return forms, k.newest, nil
}

func (k *namesKeys) EndingKey(context.Context) (int32, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.ending, k.fails
}

func (k *namesKeys) Hold(ctx context.Context) (context.Context, error) {
	k.mu.Lock()
	onHold, settled := k.onHold, k.settled
	k.onHold = nil
	k.holds++
	k.mu.Unlock()
	if onHold != nil {
		onHold()
	}
	if settled != nil {
		return settled(ctx), nil
	}
	return ctx, nil
}

// held says how often the settings were held since it was asked last.
func (k *namesKeys) held() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	times := k.holds
	k.holds = 0
	return times
}

// namesGate is the project's word on whom it lets in: everybody, but for what a test says.
type namesGate struct {
	profileAccess
	signIn func(n identity.Name) error
	signUp func(n identity.Name, invited bool) error
}

func (g *namesGate) SignIn(_ context.Context, n identity.Name) error {
	if g.signIn == nil {
		return nil
	}
	return g.signIn(n)
}

func (g *namesGate) SignUp(_ context.Context, n identity.Name, invited bool) error {
	if g.signUp == nil {
		return nil
	}
	return g.signUp(n, invited)
}

// namesPlaces keeps which places were paused, and to which identifier one was moved. fails says for which it cannot.
type namesPlaces struct {
	identity.Members

	fails  func(which identity.Places) error
	mu     sync.Mutex
	paused []identity.Places
	moved  []identity.Places
}

func (p *namesPlaces) Pause(ctx context.Context, which identity.Places, reason string) (int, error) {
	if reason != pausedTakenBack {
		return 0, fmt.Errorf("paused for %q", reason)
	}
	if p.fails != nil {
		if err := p.fails(which); err != nil {
			return 0, err
		}
	}
	store.After(ctx, func(context.Context) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.paused = append(p.paused, which)
	})
	return 1, nil
}

func (p *namesPlaces) Move(ctx context.Context, tenantID, userID, identifierID string) error {
	store.After(ctx, func(context.Context) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.moved = append(p.moved, identity.Places{TenantID: tenantID, UserID: userID, IdentifierID: identifierID})
	})
	return nil
}

// namesLanguages keeps the language an account was heard in as if it had been chosen.
type namesLanguages struct{ *profileLanguages }

func (l namesLanguages) Heard(ctx context.Context, userID, language string) error {
	l.keep(ctx, userID, language)
	return nil
}

// namesPublicMail knows two public mail providers.
type namesPublicMail struct{}

func (namesPublicMail) IsPublicEmailDomain(emailOrDomain string) bool {
	domain := emailOrDomain[strings.LastIndex(emailOrDomain, "@")+1:]
	return domain == "example.com" || domain == "gmail.com"
}

// namesAwaited are the addresses somebody waits for.
type namesAwaited struct {
	values []string
	fails  error
}

func (a namesAwaited) waits(n identity.Name) (bool, error) {
	return slices.Contains(a.values, n.Value), a.fails
}

// namesInvited are the addresses whose holders a company brings.
type namesInvited struct {
	identity.Invitations
	namesAwaited
}

func (i *namesInvited) Brings(_ context.Context, address identity.Name) (bool, error) {
	return i.waits(address)
}

// namesJoining are the joiners of companies' directories that wait.
type namesJoining struct {
	identity.Waiting
	namesAwaited
}

func (j *namesJoining) Waits(_ context.Context, address identity.Name) (bool, error) {
	return j.waits(address)
}
