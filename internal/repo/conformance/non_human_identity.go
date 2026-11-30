package conformance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elloloop/identity/internal/service"
)

// clockSlackMs is how far apart two readings of a store's clock may be where
// a test compares a stored time with one it read from Driver.Now a moment
// before. A database's clock keeps running between the two; memory's does
// not.
const clockSlackMs = 10_000

// RunNonHumanIdentityConformance pins service.NonHumanIdentityRepository,
// the same for every driver. It needs the Driver's Now and Elapse hooks,
// because the store judges by its own clock and a test cannot set a
// database's: it lets time pass by Elapse and compares what the store
// reports, never a time read before an Elapse with one read after.
//
// It covers every method of the interface, the store contract's readings
// (R1 to R14) and, for every method that takes an identity id, an id of an
// account of another project. The two that return ids or sids return them
// ascending, which the cases check on rows inserted out of order.
//
// The rule that a tenant's sessions end with an identity's membership of it,
// or with the tenant, is Postgres-only, because only Postgres has tenants;
// it is tested in the postgres package. Here a session's tenant is just an
// attribute.
func RunNonHumanIdentityConformance(t *testing.T, driver Driver) {
	t.Helper()
	if driver.Now == nil || driver.Elapse == nil || driver.BindProject == nil {
		t.Fatalf("driver %q: RunNonHumanIdentityConformance needs Now, Elapse and BindProject", driver.Name)
	}
	t.Run(driver.Name+"/NonHumanIdentity", func(t *testing.T) {
		t.Run("Keys", func(t *testing.T) { runNonHumanKeys(t, driver) })
		t.Run("Assertions", func(t *testing.T) { runNonHumanAssertions(t, driver) })
		t.Run("Rotation", func(t *testing.T) { runNonHumanRotation(t, driver) })
		t.Run("Sessions", func(t *testing.T) { runNonHumanSessions(t, driver) })
		t.Run("State", func(t *testing.T) { runNonHumanState(t, driver) })
		t.Run("Orphans", func(t *testing.T) { runNonHumanOrphans(t, driver) })
		t.Run("Reactivation", func(t *testing.T) { runNonHumanReactivation(t, driver) })
		t.Run("Suspension", func(t *testing.T) { runNonHumanSuspension(t, driver) })
		t.Run("SuspensionAuthority", func(t *testing.T) { runNonHumanSuspensionAuthority(t, driver) })
		t.Run("Sweep", func(t *testing.T) { runNonHumanSweep(t, driver) })
		t.Run("ProjectIsolation", func(t *testing.T) { runNonHumanProjectIsolation(t, driver) })
		t.Run("Concurrency", func(t *testing.T) { runNonHumanConcurrency(t, driver) })
		runNonHumanIdentitySecurityConformance(t, driver)
		runNonHumanIdentityOwnerChangeConformance(t, driver)
		runNonHumanIdentityRetiredKeysConformance(t, driver)
	})
}

// nonHumanEnv is one fresh store and the helpers a case builds its state with.
type nonHumanEnv struct {
	t      *testing.T
	driver Driver
	ctx    context.Context
	repo   service.Repository
	store  service.NonHumanIdentityRepository
	n      int
}

func newNonHumanEnv(t *testing.T, driver Driver) *nonHumanEnv {
	t.Helper()
	repo := driver.NewRepo(t)
	return &nonHumanEnv{t: t, driver: driver, ctx: context.Background(), repo: repo, store: nonHumanStore(t, repo)}
}

func nonHumanStore(t *testing.T, repo service.Repository) service.NonHumanIdentityRepository {
	t.Helper()
	store, ok := repo.(service.NonHumanIdentityRepository)
	if !ok {
		t.Fatalf("%T does not implement service.NonHumanIdentityRepository", repo)
	}
	return store
}

// otherProjectSeq makes each second project's id unique: a store whose
// projects outlive one case (Postgres keeps them in one table) refuses a
// project id it already holds.
var otherProjectSeq atomic.Int64

// other binds a second project, named after label, on the same backing
// store and returns an environment for it. Its clock is the store's, as the
// first's is.
func (e *nonHumanEnv) other(label string) *nonHumanEnv {
	e.t.Helper()
	repo := e.driver.BindProject(e.t, e.repo, fmt.Sprintf("%s-%d-%d", label, time.Now().UnixNano(), otherProjectSeq.Add(1)))
	return &nonHumanEnv{t: e.t, driver: e.driver, ctx: e.ctx, repo: repo, store: nonHumanStore(e.t, repo), n: e.n + 1000}
}

func (e *nonHumanEnv) now() int64 { return e.driver.Now(e.t, e.repo) }

func (e *nonHumanEnv) elapse(d time.Duration) {
	e.t.Helper()
	e.driver.Elapse(e.t, e.repo, d)
}

// near fails the case unless got is within the clock slack of want.
func (e *nonHumanEnv) near(what string, got, want int64) {
	e.t.Helper()
	if got < want-clockSlackMs || got > want+clockSlackMs {
		e.t.Fatalf("%s = %d, want within %dms of %d", what, got, clockSlackMs, want)
	}
}

func (e *nonHumanEnv) human() string {
	e.t.Helper()
	e.n++
	id, err := e.repo.CreateUser(e.ctx, &service.User{Status: service.StatusActive, Role: "member", Email: fmt.Sprintf("owner-%d@example.com", e.n)})
	if err != nil {
		e.t.Fatalf("CreateUser(human): %v", err)
	}
	return id
}

func (e *nonHumanEnv) nonHumanIdentity(ownerID string) string {
	e.t.Helper()
	e.n++
	id, err := e.repo.CreateUser(e.ctx, &service.User{
		Status: service.StatusActive, Role: "member", Name: fmt.Sprintf("identity-%d", e.n),
		Kind: service.UserKindNonHuman, OwnerUserID: ownerID,
	})
	if err != nil {
		e.t.Fatalf("CreateUser(non-human identity): %v", err)
	}
	return id
}

// identity is a new non-human identity with a new owner.
func (e *nonHumanEnv) identity() string { return e.nonHumanIdentity(e.human()) }

// isAccount reports whether id is an account of e's project.
func (e *nonHumanEnv) isAccount(id string) bool {
	e.t.Helper()
	u, err := e.repo.GetUser(e.ctx, id)
	if err != nil && !errors.Is(err, service.ErrNotFound) {
		e.t.Fatalf("GetUser(%q): %v", id, err)
	}
	return u != nil
}

// foreignTo returns an id that create makes an account of e's project and
// that is no account of home's. A driver may number accounts per project (the
// memory one does), so the first id created here can be one home holds; those
// are deleted again and another tried, so that a case which asks home about
// the id asks about an account of another project and nothing else.
func (e *nonHumanEnv) foreignTo(home *nonHumanEnv, create func() string) string {
	e.t.Helper()
	const attempts = 64
	for range attempts {
		id := create()
		if !home.isAccount(id) {
			return id
		}
		if err := e.repo.DeleteUser(e.ctx, id); err != nil {
			e.t.Fatalf("DeleteUser(%q): %v", id, err)
		}
	}
	e.t.Fatalf("no account id of this project is free of the other's after %d attempts", attempts)
	return ""
}

// foreignIdentity is a non-human identity of e's project that is no account
// of home's.
func (e *nonHumanEnv) foreignIdentity(home *nonHumanEnv) string {
	e.t.Helper()
	owner := e.human()
	return e.foreignTo(home, func() string { return e.nonHumanIdentity(owner) })
}

// foreignHuman is a human of e's project that is no account of home's.
func (e *nonHumanEnv) foreignHuman(home *nonHumanEnv) string {
	e.t.Helper()
	return e.foreignTo(home, e.human)
}

// mustNotHold fails the case unless id is no account of e's project.
func (e *nonHumanEnv) mustNotHold(id string) {
	e.t.Helper()
	if e.isAccount(id) {
		e.t.Fatalf("setup: %q is an account of both projects", id)
	}
}

func (e *nonHumanEnv) newKey(identityID string) *service.NonHumanIdentityKey {
	e.n++
	return &service.NonHumanIdentityKey{
		ID: fmt.Sprintf("key-%04d", e.n), IdentityID: identityID, Name: "deploy",
		Algorithm: service.NonHumanIdentityKeyES256, PublicKey: []byte(fmt.Sprintf("public-key-%04d", e.n)),
		CreatedBy: service.NonHumanIdentityKeyCreatedByOperator,
	}
}

// ownerOf is the owner the store holds for id, or "" for a human and for an id
// that is no account of e's project.
func (e *nonHumanEnv) ownerOf(id string) string {
	e.t.Helper()
	u, err := e.repo.GetUser(e.ctx, id)
	if err != nil && !errors.Is(err, service.ErrNotFound) {
		e.t.Fatalf("GetUser(%q): %v", id, err)
	}
	if u == nil {
		return ""
	}
	return u.OwnerUserID
}

// put enrolls key the way a caller who has just read the identity does: under
// the owner it holds now.
func (e *nonHumanEnv) put(key *service.NonHumanIdentityKey, lifetime time.Duration) (*service.NonHumanIdentityKey, error) {
	e.t.Helper()
	return e.store.AddNonHumanIdentityKey(e.ctx, key, e.ownerOf(key.IdentityID), lifetime)
}

func (e *nonHumanEnv) addKey(identityID string, lifetime time.Duration) *service.NonHumanIdentityKey {
	e.t.Helper()
	key, err := e.put(e.newKey(identityID), lifetime)
	if err != nil {
		e.t.Fatalf("AddNonHumanIdentityKey: %v", err)
	}
	return key
}

// assertion is a use of an assertion that is good now for a minute.
func (e *nonHumanEnv) assertion(identityID, keyID, jti string) service.NonHumanIdentityAssertionUse {
	now := e.now()
	return service.NonHumanIdentityAssertionUse{IdentityID: identityID, KeyID: keyID, JWTID: jti, NotBeforeMs: now - 1_000, ExpiresAtMs: now + 60_000}
}

func (e *nonHumanEnv) use(use service.NonHumanIdentityAssertionUse) service.NonHumanIdentityRefusal {
	e.t.Helper()
	refusal, err := e.store.UseNonHumanIdentityAssertion(e.ctx, use)
	if err != nil {
		e.t.Fatalf("UseNonHumanIdentityAssertion(%+v): %v", use, err)
	}
	return refusal
}

func (e *nonHumanEnv) mustUse(identityID, keyID, jti string) {
	e.t.Helper()
	if refusal := e.use(e.assertion(identityID, keyID, jti)); refusal != service.NonHumanIdentityAccepted {
		e.t.Fatalf("use of %q refused: %q", jti, refusal)
	}
}

func (e *nonHumanEnv) wantRefusal(want service.NonHumanIdentityRefusal, use service.NonHumanIdentityAssertionUse) {
	e.t.Helper()
	if got := e.use(use); got != want {
		e.t.Fatalf("use of %q = %q, want %q", use.JWTID, got, want)
	}
}

// tenant is the id of the tenant name stands for, identityID an active
// member of it where the store keeps memberships (Driver.AdmitToTenant).
func (e *nonHumanEnv) tenant(name, identityID string) string {
	e.t.Helper()
	if e.driver.AdmitToTenant == nil {
		return name
	}
	return e.driver.AdmitToTenant(e.t, e.repo, name, identityID)
}

func (e *nonHumanEnv) createSession(identityID, keyID, sid string, limits service.NonHumanIdentitySessionLimits) *service.NonHumanIdentitySession {
	e.t.Helper()
	session, err := e.store.CreateNonHumanIdentitySession(e.ctx, &service.NonHumanIdentitySession{
		SID: sid, IdentityID: identityID, KeyID: keyID, TenantID: e.tenant("tenant-1", identityID), IPAddress: "192.0.2.7", UserAgent: "non-human-identity/1",
	}, limits)
	if err != nil {
		e.t.Fatalf("CreateNonHumanIdentitySession(%q): %v", sid, err)
	}
	return session
}

func (e *nonHumanEnv) state(identityID string) *service.NonHumanIdentityState {
	e.t.Helper()
	states, err := e.store.GetNonHumanIdentityStates(e.ctx, []string{identityID})
	if err != nil {
		e.t.Fatalf("GetNonHumanIdentityStates: %v", err)
	}
	state := states[identityID]
	if state == nil || state.IdentityID != identityID {
		e.t.Fatalf("GetNonHumanIdentityStates(%q) = %+v, want an entry carrying the id", identityID, states)
	}
	return state
}

func (e *nonHumanEnv) user(id string) *service.User {
	e.t.Helper()
	u, err := e.repo.GetUser(e.ctx, id)
	if err != nil || u == nil {
		e.t.Fatalf("GetUser(%q) = (%v, %v)", id, u, err)
	}
	return u
}

func (e *nonHumanEnv) sessionRecord(sid string) *service.SessionRecord {
	e.t.Helper()
	record, err := e.repo.GetSessionBySid(e.ctx, sid)
	if err != nil {
		e.t.Fatalf("GetSessionBySid(%q): %v", sid, err)
	}
	return record
}

func (e *nonHumanEnv) wantSessionRevoked(sid string, revoked bool) {
	e.t.Helper()
	record := e.sessionRecord(sid)
	if record == nil || (record.RevokedAtMs != 0) != revoked {
		e.t.Fatalf("session record %q = %+v, want revoked=%v", sid, record, revoked)
	}
}

func (e *nonHumanEnv) sweep(policy service.NonHumanIdentitySweepPolicy, limit int) service.NonHumanIdentitySweep {
	e.t.Helper()
	out, err := e.store.SweepNonHumanIdentities(e.ctx, policy, limit)
	if err != nil {
		e.t.Fatalf("SweepNonHumanIdentities: %v", err)
	}
	return out
}

func (e *nonHumanEnv) wantStatus(id, want string) {
	e.t.Helper()
	if got := e.user(id).Status; got != want {
		e.t.Fatalf("account %q status = %q, want %q", id, got, want)
	}
}

func (e *nonHumanEnv) deactivate(id string) {
	e.t.Helper()
	if err := e.repo.UpdateUser(e.ctx, id, map[string]any{"status": service.StatusDeactivated, "updated_at": e.now()}); err != nil {
		e.t.Fatalf("UpdateUser(deactivate): %v", err)
	}
}

// reactivate writes what AdminService.ReactivateUser writes: status active
// and a new updated_at.
func (e *nonHumanEnv) reactivate(id string) {
	e.t.Helper()
	if err := e.repo.UpdateUser(e.ctx, id, map[string]any{"status": service.StatusActive, "updated_at": e.now()}); err != nil {
		e.t.Fatalf("UpdateUser(reactivate): %v", err)
	}
}

func wantErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: err = %v, want %v", what, err, want)
	}
}

func wantIDs(t *testing.T, what string, got, want []string) {
	t.Helper()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%s = %v, want %v", what, got, want)
	}
}

func ascending(ids ...string) []string {
	out := slices.Clone(ids)
	slices.Sort(out)
	return out
}

func sameKey(t *testing.T, what string, got, want *service.NonHumanIdentityKey) {
	t.Helper()
	if got == nil || want == nil {
		t.Fatalf("%s: got %+v, want %+v", what, got, want)
	}
	if got.ID != want.ID || got.IdentityID != want.IdentityID || got.Name != want.Name || got.Algorithm != want.Algorithm ||
		!bytes.Equal(got.PublicKey, want.PublicKey) || got.CreatedBy != want.CreatedBy || got.CreatedAtMs != want.CreatedAtMs ||
		got.ExpiresAtMs != want.ExpiresAtMs || got.LastUsedAtMs != want.LastUsedAtMs || got.RevokedAtMs != want.RevokedAtMs ||
		got.RevocationReason != want.RevocationReason {
		t.Fatalf("%s: got %+v, want %+v", what, got, want)
	}
}

func (e *nonHumanEnv) key(keyID string) *service.NonHumanIdentityKey {
	e.t.Helper()
	key, err := e.store.GetNonHumanIdentityKey(e.ctx, keyID)
	if err != nil {
		e.t.Fatalf("GetNonHumanIdentityKey(%q): %v", keyID, err)
	}
	return key
}

// ── Keys ──────────────────────────────────────────────────────────

func runNonHumanKeys(t *testing.T, driver Driver) {
	t.Helper()
	t.Run("AddAndRead", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		now := e.now()
		want := e.newKey(id)
		want.Name, want.Algorithm = "deploy bot", service.NonHumanIdentityKeyEdDSA
		got, err := e.put(want, time.Hour)
		if err != nil {
			t.Fatalf("AddNonHumanIdentityKey: %v", err)
		}
		if got.ID != want.ID || got.IdentityID != id || got.Name != "deploy bot" || got.Algorithm != service.NonHumanIdentityKeyEdDSA ||
			!bytes.Equal(got.PublicKey, want.PublicKey) || got.CreatedBy != want.CreatedBy {
			t.Fatalf("stored key = %+v, want the key given", got)
		}
		e.near("CreatedAtMs", got.CreatedAtMs, now)
		if got.ExpiresAtMs-got.CreatedAtMs != time.Hour.Milliseconds() {
			t.Fatalf("lifetime = %dms, want one hour", got.ExpiresAtMs-got.CreatedAtMs)
		}
		if got.LastUsedAtMs != 0 || got.RevokedAtMs != 0 || got.RevocationReason != "" {
			t.Fatalf("a new key = %+v, want it unused and unrevoked", got)
		}
		sameKey(t, "GetNonHumanIdentityKey", e.key(got.ID), got)
		list, err := e.store.ListNonHumanIdentityKeys(e.ctx, id)
		if err != nil || len(list) != 1 {
			t.Fatalf("ListNonHumanIdentityKeys = (%v, %v), want the one key", list, err)
		}
		sameKey(t, "ListNonHumanIdentityKeys", list[0], got)
		if missing := e.key("no-such-key"); missing != nil {
			t.Fatalf("GetNonHumanIdentityKey(unknown) = %+v, want nil", missing)
		}
		if none, err := e.store.ListNonHumanIdentityKeys(e.ctx, e.identity()); err != nil || len(none) != 0 {
			t.Fatalf("ListNonHumanIdentityKeys(no keys) = (%v, %v), want none", none, err)
		}
	})

	t.Run("AddRefusesWhatIsNotAKeyOfAnAccount", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		b := e.other("project-b")
		foreign := b.foreignIdentity(e)
		for _, c := range []struct {
			name     string
			mutate   func(k *service.NonHumanIdentityKey)
			lifetime time.Duration
			want     error
		}{
			{"empty key id", func(k *service.NonHumanIdentityKey) { k.ID = "" }, time.Hour, service.ErrInvalidArgument},
			{"empty identity id", func(k *service.NonHumanIdentityKey) { k.IdentityID = "" }, time.Hour, service.ErrInvalidArgument},
			{"empty public key", func(k *service.NonHumanIdentityKey) { k.PublicKey = nil }, time.Hour, service.ErrInvalidArgument},
			{"unknown algorithm", func(k *service.NonHumanIdentityKey) { k.Algorithm = "rsa" }, time.Hour, service.ErrInvalidArgument},
			{"zero lifetime", func(*service.NonHumanIdentityKey) {}, 0, service.ErrInvalidArgument},
			{"negative lifetime", func(*service.NonHumanIdentityKey) {}, -time.Hour, service.ErrInvalidArgument},
			{"no such account", func(k *service.NonHumanIdentityKey) { k.IdentityID = "no-such-account" }, time.Hour, service.ErrNotFound},
			{"an account of another project", func(k *service.NonHumanIdentityKey) { k.IdentityID = foreign }, time.Hour, service.ErrNotFound},
			{"invalid before not found", func(k *service.NonHumanIdentityKey) { k.ID, k.IdentityID = "", "no-such-account" }, time.Hour, service.ErrInvalidArgument},
		} {
			key := e.newKey(id)
			c.mutate(key)
			_, err := e.put(key, c.lifetime)
			wantErr(t, c.name, err, c.want)
		}
		if list, err := e.store.ListNonHumanIdentityKeys(e.ctx, id); err != nil || len(list) != 0 {
			t.Fatalf("a refused add stored a key: (%v, %v)", list, err)
		}
		if list, err := b.store.ListNonHumanIdentityKeys(b.ctx, foreign); err != nil || len(list) != 0 {
			t.Fatalf("a refused add stored a key for another project's account: (%v, %v)", list, err)
		}
	})

	t.Run("LimitAndUniqueness", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id, otherID := e.identity(), e.identity()
		first := e.addKey(id, time.Hour)
		e.addKey(id, time.Hour)
		_, err := e.put(e.newKey(id), time.Hour)
		wantErr(t, "a third working key", err, service.ErrNonHumanIdentityKeyLimit)

		// The limit is reported when it and a held public key both apply.
		dup := e.newKey(id)
		dup.PublicKey = first.PublicKey
		_, err = e.put(dup, time.Hour)
		wantErr(t, "limit and duplicate public key", err, service.ErrNonHumanIdentityKeyLimit)

		// The limit is the identity's own.
		held := e.addKey(otherID, time.Hour)
		// A public key the project holds is taken whatever identity holds it.
		dup = e.newKey(otherID)
		dup.PublicKey = first.PublicKey
		_, err = e.put(dup, time.Hour)
		wantErr(t, "a public key another identity holds", err, service.ErrAlreadyExists)
		dup = e.newKey(otherID)
		dup.ID = held.ID
		_, err = e.put(dup, time.Hour)
		wantErr(t, "a key id that is taken", err, service.ErrAlreadyExists)

		// A key that stopped no longer counts, and its public key stays held.
		if _, err = e.store.RevokeNonHumanIdentityKey(e.ctx, id, first.ID, service.NonHumanIdentityKeyRevoked); err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		dup = e.newKey(id)
		dup.PublicKey = first.PublicKey
		_, err = e.put(dup, time.Hour)
		wantErr(t, "the public key of a revoked key", err, service.ErrAlreadyExists)
		e.addKey(id, time.Hour)

		// An expired key stops counting too.
		e.elapse(2 * time.Hour)
		e.addKey(id, time.Hour)
		e.addKey(id, time.Hour)
		if list, err := e.store.ListNonHumanIdentityKeys(e.ctx, id); err != nil || len(list) != 5 {
			t.Fatalf("ListNonHumanIdentityKeys = (%d keys, %v), want all 5 the identity ever had", len(list), err)
		}
	})

	t.Run("ListNewestFirst", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		// Ids that are not in creation order, so an order by id alone fails.
		for _, keyID := range []string{"key-c", "key-a", "key-d", "key-b"} {
			key := e.newKey(id)
			key.ID = keyID
			if _, err := e.put(key, time.Hour); err != nil {
				t.Fatalf("AddNonHumanIdentityKey(%s): %v", keyID, err)
			}
			if _, err := e.store.RevokeNonHumanIdentityKey(e.ctx, id, keyID, service.NonHumanIdentityKeyRevoked); err != nil {
				t.Fatalf("RevokeNonHumanIdentityKey(%s): %v", keyID, err)
			}
			e.elapse(time.Minute)
		}
		list, err := e.store.ListNonHumanIdentityKeys(e.ctx, id)
		if err != nil {
			t.Fatalf("ListNonHumanIdentityKeys: %v", err)
		}
		got := make([]string, len(list))
		for i, key := range list {
			got[i] = key.ID
		}
		wantIDs(t, "keys, newest first", got, []string{"key-b", "key-d", "key-a", "key-c"})
	})

	t.Run("ExpiredKeyReadsRevoked", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, time.Hour)
		e.elapse(2 * time.Hour)
		for name, got := range map[string]*service.NonHumanIdentityKey{"Get": e.key(key.ID)} {
			if got.RevokedAtMs != got.ExpiresAtMs || got.RevocationReason != service.NonHumanIdentityKeyExpired {
				t.Fatalf("%s: an expired key = %+v, want it revoked at its expiry for %q", name, got, service.NonHumanIdentityKeyExpired)
			}
		}
		list, err := e.store.ListNonHumanIdentityKeys(e.ctx, id)
		if err != nil || len(list) != 1 || list[0].RevokedAtMs != list[0].ExpiresAtMs || list[0].RevocationReason != service.NonHumanIdentityKeyExpired {
			t.Fatalf("ListNonHumanIdentityKeys = (%+v, %v), want the key read as expired", list, err)
		}
		revocation, err := e.store.RevokeNonHumanIdentityKey(e.ctx, id, key.ID, service.NonHumanIdentityKeyCompromised)
		if err != nil || revocation.Changed {
			t.Fatalf("revoking an expired key = (%+v, %v), want Changed false", revocation, err)
		}
		if revocation.Key.RevocationReason != service.NonHumanIdentityKeyExpired || revocation.Key.RevokedAtMs != revocation.Key.ExpiresAtMs {
			t.Fatalf("revoking an expired key changed it: %+v", revocation.Key)
		}
		e.wantRefusal(service.NonHumanIdentityRefusedKeyStopped, e.assertion(id, key.ID, "late"))
	})

	t.Run("Revoke", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		keyA, keyB := e.addKey(id, time.Hour), e.addKey(id, time.Hour)
		// Sids that are not in creation or id order of the keys they belong to.
		for _, s := range []struct{ sid, key string }{{"sid-b", keyA.ID}, {"sid-a", keyA.ID}, {"sid-c", keyB.ID}} {
			e.createSession(id, s.key, s.sid, service.NonHumanIdentitySessionLimits{})
		}
		e.elapse(time.Minute)
		now := e.now()
		revocation, err := e.store.RevokeNonHumanIdentityKey(e.ctx, id, keyA.ID, service.NonHumanIdentityKeyCompromised)
		if err != nil || !revocation.Changed {
			t.Fatalf("RevokeNonHumanIdentityKey = (%+v, %v), want Changed", revocation, err)
		}
		e.near("RevokedAtMs", revocation.Key.RevokedAtMs, now)
		if revocation.Key.RevocationReason != service.NonHumanIdentityKeyCompromised || revocation.Key.ID != keyA.ID {
			t.Fatalf("revoked key = %+v", revocation.Key)
		}
		wantIDs(t, "EndedSessions", revocation.EndedSessions, []string{"sid-a", "sid-b"})
		e.wantSessionRevoked("sid-a", true)
		e.wantSessionRevoked("sid-b", true)
		e.wantSessionRevoked("sid-c", false)
		sameKey(t, "Get after revoke", e.key(keyA.ID), revocation.Key)
		e.wantRefusal(service.NonHumanIdentityRefusedKeyStopped, e.assertion(id, keyA.ID, "after"))

		// A second revocation keeps the first's time and reason.
		again, err := e.store.RevokeNonHumanIdentityKey(e.ctx, id, keyA.ID, service.NonHumanIdentityKeyRevoked)
		if err != nil || again.Changed {
			t.Fatalf("second RevokeNonHumanIdentityKey = (%+v, %v), want Changed false", again, err)
		}
		sameKey(t, "second revocation", again.Key, revocation.Key)
		if len(again.EndedSessions) != 0 {
			t.Fatalf("second revocation ended %v, want none", again.EndedSessions)
		}
	})

	t.Run("RevokeEndsTheSessionsOfAKeyThatStoppedOnItsOwn", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, time.Hour)
		e.createSession(id, key.ID, "sid-live", service.NonHumanIdentitySessionLimits{})
		e.elapse(2 * time.Hour)
		revocation, err := e.store.RevokeNonHumanIdentityKey(e.ctx, id, key.ID, service.NonHumanIdentityKeyRevoked)
		if err != nil || revocation.Changed {
			t.Fatalf("RevokeNonHumanIdentityKey(expired) = (%+v, %v), want Changed false", revocation, err)
		}
		wantIDs(t, "EndedSessions", revocation.EndedSessions, []string{"sid-live"})
		e.wantSessionRevoked("sid-live", true)
	})

	t.Run("RevokeRefusesKeysThatAreNotTheIdentitys", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id, otherID := e.identity(), e.identity()
		key := e.addKey(id, time.Hour)
		b := e.other("project-b")
		foreign := b.foreignIdentity(e)
		for _, c := range []struct{ name, identity, key string }{
			{"another identity's key", otherID, key.ID},
			{"an unknown key", id, "no-such-key"},
			{"an unknown identity", "no-such-identity", key.ID},
			{"an account of another project", foreign, key.ID},
		} {
			_, err := e.store.RevokeNonHumanIdentityKey(e.ctx, c.identity, c.key, service.NonHumanIdentityKeyRevoked)
			wantErr(t, c.name, err, service.ErrNotFound)
		}
		_, err := b.store.RevokeNonHumanIdentityKey(b.ctx, foreign, key.ID, service.NonHumanIdentityKeyRevoked)
		wantErr(t, "another project's key", err, service.ErrNotFound)
		if got := e.key(key.ID); got.RevokedAtMs != 0 {
			t.Fatalf("a refused revocation changed the key: %+v", got)
		}
	})

	t.Run("OneAddAtATimeUnderTheLimit", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		const adds = 8
		keys := make([]*service.NonHumanIdentityKey, adds)
		for i := range keys {
			keys[i] = e.newKey(id)
		}
		errs := make([]error, adds)
		var wg sync.WaitGroup
		for i := range keys {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = e.put(keys[i], time.Hour)
			}()
		}
		wg.Wait()
		added := 0
		for _, err := range errs {
			switch {
			case err == nil:
				added++
			case !errors.Is(err, service.ErrNonHumanIdentityKeyLimit):
				t.Fatalf("a concurrent add: %v, want success or the key limit", err)
			}
		}
		if added != service.MaxActiveNonHumanIdentityKeys {
			t.Fatalf("%d concurrent adds passed, want exactly %d", added, service.MaxActiveNonHumanIdentityKeys)
		}
	})
}

// ── Assertions ────────────────────────────────────────────────────

func runNonHumanAssertions(t *testing.T, driver Driver) {
	t.Helper()
	t.Run("AcceptOnceAndRecord", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id, otherID := e.identity(), e.identity()
		key, otherKey := e.addKey(id, time.Hour), e.addKey(otherID, time.Hour)
		now := e.now()
		e.mustUse(id, key.ID, "jti-1")
		e.near("key LastUsedAtMs", e.key(key.ID).LastUsedAtMs, now)
		e.near("LastActiveAtMs", e.state(id).LastActiveAtMs, now)
		if used := e.key(otherKey.ID).LastUsedAtMs; used != 0 {
			t.Fatalf("another identity's key LastUsedAtMs = %d, want 0", used)
		}
		e.wantRefusal(service.NonHumanIdentityRefusedReplayed, e.assertion(id, key.ID, "jti-1"))
		// One-time ids are the identity's own.
		e.mustUse(otherID, otherKey.ID, "jti-1")
		e.mustUse(id, key.ID, "jti-2")
	})

	t.Run("WindowIsFromTheLeadUntilExpiryExclusive", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, time.Hour)
		now := e.now()
		lead := service.NonHumanIdentityAssertionLead.Milliseconds()
		for _, c := range []struct {
			name      string
			notBefore int64
			expires   int64
			want      service.NonHumanIdentityRefusal
		}{
			{"not before inside the lead", now + lead/2, now + 60_000, service.NonHumanIdentityAccepted},
			{"not before beyond the lead", now + 2*lead, now + 60_000, service.NonHumanIdentityRefusedOutsideWindow},
			{"already expired", now - 60_000, now - 1_000, service.NonHumanIdentityRefusedOutsideWindow},
			{"expires in a second", now - 60_000, now + 1_000, service.NonHumanIdentityAccepted},
		} {
			e.wantRefusal(c.want, service.NonHumanIdentityAssertionUse{IdentityID: id, KeyID: key.ID, JWTID: "w-" + c.name, NotBeforeMs: c.notBefore, ExpiresAtMs: c.expires})
		}
		// A refused use records nothing: the same id is good once it is in its window.
		e.mustUse(id, key.ID, "w-already expired")
		e.mustUse(id, key.ID, "w-not before beyond the lead")
	})

	t.Run("RefusalsInOrder", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id, otherID := e.identity(), e.identity()
		key, otherKey := e.addKey(id, time.Hour), e.addKey(otherID, time.Hour)
		expired := func(use service.NonHumanIdentityAssertionUse) service.NonHumanIdentityAssertionUse {
			use.NotBeforeMs, use.ExpiresAtMs = use.NotBeforeMs-120_000, use.ExpiresAtMs-120_000
			return use
		}

		e.wantRefusal(service.NonHumanIdentityRefusedKeyUnknown, e.assertion(id, "no-such-key", "j"))
		e.wantRefusal(service.NonHumanIdentityRefusedKeyUnknown, e.assertion(id, otherKey.ID, "j"))
		e.wantRefusal(service.NonHumanIdentityRefusedKeyUnknown, e.assertion("no-such-identity", key.ID, "j"))

		// Inactive, outside the window and replayed all at once: the first cause wins.
		e.mustUse(id, key.ID, "seen")
		e.deactivate(id)
		e.wantRefusal(service.NonHumanIdentityRefusedIdentityInactive, expired(e.assertion(id, key.ID, "seen")))
		e.reactivate(id)
		e.wantRefusal(service.NonHumanIdentityRefusedOutsideWindow, expired(e.assertion(id, key.ID, "seen")))
		e.wantRefusal(service.NonHumanIdentityRefusedReplayed, e.assertion(id, key.ID, "seen"))

		// A stopped key beats an inactive account.
		e.deactivate(id)
		if _, err := e.store.RevokeNonHumanIdentityKey(e.ctx, id, key.ID, service.NonHumanIdentityKeyRevoked); err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		e.wantRefusal(service.NonHumanIdentityRefusedKeyStopped, e.assertion(id, key.ID, "j"))
	})

	t.Run("OnlyAnActiveNonHumanIdentitySignsIn", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, time.Hour)
		e.deactivate(id)
		e.wantRefusal(service.NonHumanIdentityRefusedIdentityInactive, e.assertion(id, key.ID, "j-1"))
		e.reactivate(id)
		e.mustUse(id, key.ID, "j-1")

		// A human can hold a key, as any account can, and still never signs in
		// by it.
		human := e.human()
		humanKey := e.addKey(human, time.Hour)
		e.wantRefusal(service.NonHumanIdentityRefusedIdentityInactive, e.assertion(human, humanKey.ID, "j-2"))
	})

	t.Run("OneOfConcurrentUsesOfOneIdIsAccepted", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, time.Hour)
		use := e.assertion(id, key.ID, "contended")
		const uses = 12
		refusals := make([]service.NonHumanIdentityRefusal, uses)
		var wg sync.WaitGroup
		for i := range refusals {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var err error
				if refusals[i], err = e.store.UseNonHumanIdentityAssertion(e.ctx, use); err != nil {
					t.Errorf("UseNonHumanIdentityAssertion: %v", err)
				}
			}()
		}
		wg.Wait()
		accepted := 0
		for _, refusal := range refusals {
			if refusal == service.NonHumanIdentityAccepted {
				accepted++
			}
		}
		if accepted != 1 {
			t.Fatalf("%d of %d concurrent uses of one id were accepted, want exactly 1 (%v)", accepted, uses, refusals)
		}
	})
}

// ── Rotation ──────────────────────────────────────────────────────

func (e *nonHumanEnv) rotation(identityID, signingKeyID, jti string) service.NonHumanIdentityKeyRotation {
	next := e.newKey(identityID)
	next.CreatedBy = identityID
	return service.NonHumanIdentityKeyRotation{
		Use: e.assertion(identityID, signingKeyID, jti), Next: next, Lifetime: 30 * 24 * time.Hour, Overlap: time.Hour,
	}
}

func (e *nonHumanEnv) rotate(rotation service.NonHumanIdentityKeyRotation) (*service.NonHumanIdentityKeyRotated, service.NonHumanIdentityRefusal) {
	e.t.Helper()
	rotated, refusal, err := e.store.RotateNonHumanIdentityKey(e.ctx, rotation)
	if err != nil {
		e.t.Fatalf("RotateNonHumanIdentityKey: %v", err)
	}
	if (rotated == nil) != (refusal != service.NonHumanIdentityAccepted) {
		e.t.Fatalf("RotateNonHumanIdentityKey = (%+v, %q): a rotation is returned exactly when it is accepted", rotated, refusal)
	}
	return rotated, refusal
}

func runNonHumanRotation(t *testing.T, driver Driver) {
	t.Helper()
	t.Run("Accepted", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		signing := e.addKey(id, 90*24*time.Hour)
		rotation := e.rotation(id, signing.ID, "rot-1")
		now := e.now()
		rotated, refusal := e.rotate(rotation)
		if refusal != service.NonHumanIdentityAccepted {
			t.Fatalf("rotation refused: %q", refusal)
		}
		next := rotated.Next
		if next.ID != rotation.Next.ID || next.IdentityID != id || next.CreatedBy != id || !bytes.Equal(next.PublicKey, rotation.Next.PublicKey) {
			t.Fatalf("next key = %+v, want the key given", next)
		}
		e.near("next CreatedAtMs", next.CreatedAtMs, now)
		if next.ExpiresAtMs-next.CreatedAtMs != rotation.Lifetime.Milliseconds() {
			t.Fatalf("next key lifetime = %dms, want %dms", next.ExpiresAtMs-next.CreatedAtMs, rotation.Lifetime.Milliseconds())
		}
		sameKey(t, "stored next key", e.key(next.ID), next)
		prev := rotated.Previous
		if prev.ID != signing.ID {
			t.Fatalf("previous key = %+v, want the signing key", prev)
		}
		e.near("previous ExpiresAtMs", prev.ExpiresAtMs, now+rotation.Overlap.Milliseconds())
		sameKey(t, "stored previous key", e.key(signing.ID), prev)
		e.near("previous LastUsedAtMs", prev.LastUsedAtMs, now)
		state := e.state(id)
		e.near("LastRotatedAtMs", state.LastRotatedAtMs, now)
		e.near("LastActiveAtMs", state.LastActiveAtMs, now)

		// The rotation used its assertion.
		e.wantRefusal(service.NonHumanIdentityRefusedReplayed, e.assertion(id, signing.ID, "rot-1"))
	})

	// Admit is the attempt limit: it is asked once, only of a rotation that
	// every other check accepted, and its refusal writes nothing, so the
	// assertion's one-time id stays unspent. A refused rotation never asks.
	t.Run("AdmitIsAskedOnlyOfARotationThatWouldBeAccepted", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		signing := e.addKey(id, 90*24*time.Hour)
		asked := 0
		rotation := e.rotation(id, signing.ID, "rot-admit")
		rotation.Admit = func() bool { asked++; return false }
		if _, refusal := e.rotate(rotation); refusal != service.NonHumanIdentityRefusedRateLimited {
			t.Fatalf("rotation Admit refused = %q, want %q", refusal, service.NonHumanIdentityRefusedRateLimited)
		}
		if asked != 1 {
			t.Fatalf("Admit asked %d times, want once", asked)
		}
		if got := e.key(rotation.Next.ID); got != nil {
			t.Fatalf("a rotation Admit refused stored its key %+v", got)
		}
		if got := e.key(signing.ID); got.ExpiresAtMs != signing.ExpiresAtMs {
			t.Fatalf("a rotation Admit refused moved the signing key's expiry to %d", got.ExpiresAtMs)
		}
		if state := e.state(id); state.LastRotatedAtMs != 0 {
			t.Fatalf("a rotation Admit refused set LastRotatedAtMs %d", state.LastRotatedAtMs)
		}
		// The same assertion, admitted this time, is accepted: the refusal
		// spent nothing.
		asked = 0
		rotation.Admit = func() bool { asked++; return true }
		if _, refusal := e.rotate(rotation); refusal != service.NonHumanIdentityAccepted {
			t.Fatalf("the assertion Admit refused, admitted = %q, want accepted", refusal)
		}
		if asked != 1 {
			t.Fatalf("Admit asked %d times, want once", asked)
		}

		asked = 0
		replayed := e.rotation(id, signing.ID, "rot-admit")
		replayed.Admit = func() bool { asked++; return true }
		if _, refusal := e.rotate(replayed); refusal != service.NonHumanIdentityRefusedReplayed {
			t.Fatalf("replayed rotation = %q, want %q", refusal, service.NonHumanIdentityRefusedReplayed)
		}
		recent := e.rotation(id, signing.ID, "rot-recent")
		recent.Admit = func() bool { asked++; return true }
		if _, refusal := e.rotate(recent); refusal != service.NonHumanIdentityRefusedRotatedRecently {
			t.Fatalf("second rotation = %q, want %q", refusal, service.NonHumanIdentityRefusedRotatedRecently)
		}
		if asked != 0 {
			t.Fatalf("Admit asked %d times by refused rotations, want none", asked)
		}
	})

	t.Run("OverlapNeverLengthensTheSigningKey", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		signing := e.addKey(id, 30*time.Minute)
		rotation := e.rotation(id, signing.ID, "rot-1")
		rotation.Overlap = 6 * time.Hour
		rotated, refusal := e.rotate(rotation)
		if refusal != service.NonHumanIdentityAccepted {
			t.Fatalf("rotation refused: %q", refusal)
		}
		if rotated.Previous.ExpiresAtMs != signing.ExpiresAtMs {
			t.Fatalf("previous ExpiresAtMs = %d, want it unchanged at %d", rotated.Previous.ExpiresAtMs, signing.ExpiresAtMs)
		}
	})

	t.Run("RefusesWhatTheUseRefuses", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id, otherID := e.identity(), e.identity()
		key, otherKey := e.addKey(id, time.Hour), e.addKey(otherID, time.Hour)
		for _, c := range []struct {
			name string
			use  service.NonHumanIdentityAssertionUse
			want service.NonHumanIdentityRefusal
		}{
			{"unknown key", e.assertion(id, "no-such-key", "r-1"), service.NonHumanIdentityRefusedKeyUnknown},
			{"another identity's key", e.assertion(id, otherKey.ID, "r-2"), service.NonHumanIdentityRefusedKeyUnknown},
			{"outside the window", func() service.NonHumanIdentityAssertionUse {
				use := e.assertion(id, key.ID, "r-3")
				use.ExpiresAtMs = use.NotBeforeMs - 1
				return use
			}(), service.NonHumanIdentityRefusedOutsideWindow},
		} {
			rotation := e.rotation(id, key.ID, "unused")
			rotation.Use = c.use
			if _, refusal := e.rotate(rotation); refusal != c.want {
				t.Fatalf("%s: refusal = %q, want %q", c.name, refusal, c.want)
			}
		}
		e.mustUse(id, key.ID, "r-3")
		if list, _ := e.store.ListNonHumanIdentityKeys(e.ctx, id); len(list) != 1 {
			t.Fatalf("a refused rotation added a key: %d keys", len(list))
		}
	})

	t.Run("OncePerIntervalAndUnderTheKeyLimit", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		signing := e.addKey(id, 90*24*time.Hour)
		rotated, refusal := e.rotate(e.rotation(id, signing.ID, "rot-1"))
		if refusal != service.NonHumanIdentityAccepted {
			t.Fatalf("first rotation refused: %q", refusal)
		}
		// Rotated less than the interval ago: refused, and nothing changes.
		before := e.state(id)
		again := e.rotation(id, rotated.Next.ID, "rot-2")
		if _, refusal = e.rotate(again); refusal != service.NonHumanIdentityRefusedRotatedRecently {
			t.Fatalf("second rotation = %q, want %q", refusal, service.NonHumanIdentityRefusedRotatedRecently)
		}
		if after := e.state(id); after.LastRotatedAtMs != before.LastRotatedAtMs || after.LastActiveAtMs != before.LastActiveAtMs {
			t.Fatalf("a refused rotation changed the state: %+v then %+v", before, after)
		}
		if got := e.key(again.Next.ID); got != nil {
			t.Fatalf("a refused rotation stored its key: %+v", got)
		}
		e.mustUse(id, rotated.Next.ID, "rot-2") // its assertion was not used up

		// Past the interval the signing key's overlap has ended too, so it rotates.
		e.elapse(service.NonHumanIdentityRotationInterval + time.Hour)
		if _, refusal = e.rotate(e.rotation(id, rotated.Next.ID, "rot-3")); refusal != service.NonHumanIdentityAccepted {
			t.Fatalf("rotation after the interval = %q, want accepted", refusal)
		}
	})

	t.Run("KeyLimitBeforeKeyExists", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id, otherID := e.identity(), e.identity()
		first, second := e.addKey(id, time.Hour), e.addKey(id, time.Hour)
		foreign := e.addKey(otherID, time.Hour)

		rotation := e.rotation(id, first.ID, "rot-1")
		if _, refusal := e.rotate(rotation); refusal != service.NonHumanIdentityRefusedKeyLimit {
			t.Fatalf("rotation with two working keys = %q, want %q", refusal, service.NonHumanIdentityRefusedKeyLimit)
		}
		rotation = e.rotation(id, first.ID, "rot-2")
		rotation.Next.PublicKey = foreign.PublicKey
		if _, refusal := e.rotate(rotation); refusal != service.NonHumanIdentityRefusedKeyLimit {
			t.Fatalf("limit and held public key = %q, want %q", refusal, service.NonHumanIdentityRefusedKeyLimit)
		}
		if state := e.state(id); state.LastRotatedAtMs != 0 || state.LastActiveAtMs != 0 {
			t.Fatalf("refused rotations changed the state: %+v", state)
		}

		if _, err := e.store.RevokeNonHumanIdentityKey(e.ctx, id, second.ID, service.NonHumanIdentityKeyRevoked); err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		rotation = e.rotation(id, first.ID, "rot-3")
		rotation.Next.PublicKey = foreign.PublicKey
		if _, refusal := e.rotate(rotation); refusal != service.NonHumanIdentityRefusedKeyExists {
			t.Fatalf("a held public key = %q, want %q", refusal, service.NonHumanIdentityRefusedKeyExists)
		}
		rotation = e.rotation(id, first.ID, "rot-4")
		rotation.Next.PublicKey = second.PublicKey // revoked, still held
		if _, refusal := e.rotate(rotation); refusal != service.NonHumanIdentityRefusedKeyExists {
			t.Fatalf("a revoked key's public key = %q, want %q", refusal, service.NonHumanIdentityRefusedKeyExists)
		}
		e.mustUse(id, first.ID, "rot-3") // the refusals used nothing up
	})

	t.Run("ArgumentsAreValidated", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id, victim := e.identity(), e.identity()
		signing := e.addKey(id, time.Hour)
		for _, c := range []struct {
			name   string
			mutate func(r *service.NonHumanIdentityKeyRotation)
		}{
			{"no next key", func(r *service.NonHumanIdentityKeyRotation) { r.Next = nil }},
			{"empty next key id", func(r *service.NonHumanIdentityKeyRotation) { r.Next.ID = "" }},
			{"a key for another identity", func(r *service.NonHumanIdentityKeyRotation) { r.Next.IdentityID, r.Next.CreatedBy = victim, victim }},
			{"a key created by another identity", func(r *service.NonHumanIdentityKeyRotation) { r.Next.CreatedBy = victim }},
			{"a key created by the operator", func(r *service.NonHumanIdentityKeyRotation) {
				r.Next.CreatedBy = service.NonHumanIdentityKeyCreatedByOperator
			}},
			{"zero lifetime", func(r *service.NonHumanIdentityKeyRotation) { r.Lifetime = 0 }},
			{"negative lifetime", func(r *service.NonHumanIdentityKeyRotation) { r.Lifetime = -time.Hour }},
		} {
			rotation := e.rotation(id, signing.ID, "arg-"+c.name)
			c.mutate(&rotation)
			_, _, err := e.store.RotateNonHumanIdentityKey(e.ctx, rotation)
			wantErr(t, c.name, err, service.ErrInvalidArgument)
		}
		// An identity's key never adds a key to another identity.
		if list, err := e.store.ListNonHumanIdentityKeys(e.ctx, victim); err != nil || len(list) != 0 {
			t.Fatalf("the other identity has keys %v (%v), want none", list, err)
		}
		if list, _ := e.store.ListNonHumanIdentityKeys(e.ctx, id); len(list) != 1 {
			t.Fatalf("a refused rotation added a key: %d keys", len(list))
		}
		e.mustUse(id, signing.ID, "arg-a key for another identity") // and used nothing up
	})

	t.Run("OneOfConcurrentRotationsIsAccepted", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		signing := e.addKey(id, 90*24*time.Hour)
		const rotations = 6
		results := make([]service.NonHumanIdentityRefusal, rotations)
		var wg sync.WaitGroup
		for i := range results {
			rotation := e.rotation(id, signing.ID, fmt.Sprintf("rot-%d", i))
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, refusal, err := e.store.RotateNonHumanIdentityKey(e.ctx, rotation)
				if err != nil {
					t.Errorf("RotateNonHumanIdentityKey: %v", err)
				}
				results[i] = refusal
			}()
		}
		wg.Wait()
		accepted := 0
		for _, refusal := range results {
			if refusal == service.NonHumanIdentityAccepted {
				accepted++
			}
		}
		if accepted != 1 {
			t.Fatalf("%d concurrent rotations were accepted, want exactly 1 (%v)", accepted, results)
		}
		if list, _ := e.store.ListNonHumanIdentityKeys(e.ctx, id); len(list) != 2 {
			t.Fatalf("%d keys after concurrent rotations, want 2", len(list))
		}
	})
}

// ── Sessions ──────────────────────────────────────────────────────

func runNonHumanSessions(t *testing.T, driver Driver) {
	t.Helper()
	limits := service.NonHumanIdentitySessionLimits{Idle: 20 * time.Minute, Absolute: 30 * time.Minute}

	// A session opens only for an active non-human identity, judged in the
	// same step as the insert: a deactivated one is refused, with nothing
	// stored, and the same identity reactivated opens one again.
	t.Run("CreateRefusesAnIdentityThatIsNotActive", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, time.Hour)
		e.deactivate(id)
		_, err := e.store.CreateNonHumanIdentitySession(e.ctx, &service.NonHumanIdentitySession{SID: "sid-held", IdentityID: id, KeyID: key.ID}, limits)
		wantErr(t, "a session for a deactivated identity", err, service.ErrNonHumanIdentityNotActive)
		if e.sessionRecord("sid-held") != nil {
			t.Fatal("a refused session left its session record")
		}
		if listed, err := e.store.ListNonHumanIdentitySessions(e.ctx, id); err != nil || len(listed) != 0 {
			t.Fatalf("ListNonHumanIdentitySessions = (%v, %v), want none", listed, err)
		}

		human := e.human()
		_, err = e.store.CreateNonHumanIdentitySession(e.ctx, &service.NonHumanIdentitySession{SID: "sid-human", IdentityID: human, KeyID: key.ID}, limits)
		wantErr(t, "a session for a human", err, service.ErrNonHumanIdentityNotActive)

		e.reactivate(id)
		if session := e.createSession(id, key.ID, "sid-again", limits); session.SID != "sid-again" {
			t.Fatalf("session after reactivation = %+v", session)
		}
	})

	// A session opens only on a key that works, judged in the same step as
	// the insert: a key revoked or expired after the assertion's use (which
	// checked it) and before the session is stored opens nothing, so no
	// session outlives the revocation that should have ended it.
	t.Run("CreateRefusesAKeyThatDoesNotWork", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		revoked := e.addKey(id, time.Hour)
		expiring := e.addKey(id, time.Minute)
		if _, err := e.store.RevokeNonHumanIdentityKey(e.ctx, id, revoked.ID, service.NonHumanIdentityKeyCompromised); err != nil {
			t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
		}
		_, err := e.store.CreateNonHumanIdentitySession(e.ctx, &service.NonHumanIdentitySession{SID: "sid-revoked", IdentityID: id, KeyID: revoked.ID}, limits)
		wantErr(t, "a session on a revoked key", err, service.ErrNonHumanIdentityKeyNotLive)
		e.elapse(2 * time.Minute)
		_, err = e.store.CreateNonHumanIdentitySession(e.ctx, &service.NonHumanIdentitySession{SID: "sid-expired", IdentityID: id, KeyID: expiring.ID}, limits)
		wantErr(t, "a session on an expired key", err, service.ErrNonHumanIdentityKeyNotLive)
		for _, sid := range []string{"sid-revoked", "sid-expired"} {
			if e.sessionRecord(sid) != nil {
				t.Fatalf("a refused session left its session record %s", sid)
			}
		}
		if listed, err := e.store.ListNonHumanIdentitySessions(e.ctx, id); err != nil || len(listed) != 0 {
			t.Fatalf("ListNonHumanIdentitySessions = (%v, %v), want none", listed, err)
		}
	})

	t.Run("CreateStoresLimitsAndTheSessionRecord", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, time.Hour)
		now := e.now()
		session := e.createSession(id, key.ID, "sid-1", limits)
		if session.SID != "sid-1" || session.IdentityID != id || session.KeyID != key.ID || session.TenantID != e.tenant("tenant-1", id) ||
			session.IPAddress != "192.0.2.7" || session.UserAgent != "non-human-identity/1" {
			t.Fatalf("session = %+v, want what was given", session)
		}
		e.near("CreatedAtMs", session.CreatedAtMs, now)
		if session.RenewedAtMs != session.CreatedAtMs {
			t.Fatalf("RenewedAtMs = %d, want CreatedAtMs %d", session.RenewedAtMs, session.CreatedAtMs)
		}
		if session.ExpiresAtMs != session.CreatedAtMs+limits.Absolute.Milliseconds() || session.IdleTimeoutMs != limits.Idle.Milliseconds() {
			t.Fatalf("limits stored as ExpiresAtMs %d, IdleTimeoutMs %d", session.ExpiresAtMs, session.IdleTimeoutMs)
		}
		if session.IdleExpiresAtMs != session.RenewedAtMs+limits.Idle.Milliseconds() {
			t.Fatalf("IdleExpiresAtMs = %d, want renewal plus the idle timeout", session.IdleExpiresAtMs)
		}
		record := e.sessionRecord("sid-1")
		if record == nil || record.UserID != id || record.RevokedAtMs != 0 || record.SecondFactor {
			t.Fatalf("session record = %+v, want an unrevoked one for the identity without a second factor", record)
		}
		e.near("record CreatedAtMs", record.CreatedAtMs, now)

		listed, err := e.store.ListNonHumanIdentitySessions(e.ctx, id)
		if err != nil || len(listed) != 1 || *listed[0] != *session {
			t.Fatalf("ListNonHumanIdentitySessions = (%+v, %v), want the session as created", listed, err)
		}

		// The absolute deadline caps the idle one; no limits is no deadline.
		capped := e.createSession(id, key.ID, "sid-capped", service.NonHumanIdentitySessionLimits{Idle: time.Hour, Absolute: 10 * time.Minute})
		if capped.IdleExpiresAtMs != capped.ExpiresAtMs || capped.ExpiresAtMs == 0 {
			t.Fatalf("session = %+v, want IdleExpiresAtMs capped at ExpiresAtMs", capped)
		}
		free := e.createSession(id, key.ID, "sid-free", service.NonHumanIdentitySessionLimits{})
		if free.ExpiresAtMs != 0 || free.IdleTimeoutMs != 0 || free.IdleExpiresAtMs != 0 {
			t.Fatalf("session without limits = %+v, want no deadlines", free)
		}
	})

	t.Run("CreateRefuses", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, time.Hour)
		b := e.other("project-b")
		// R2 ends a key's sessions by key id, so a session may only name a key
		// of its own identity: another identity's key (even of the same
		// project) is no argument it can take, and a key this project does not
		// hold, one of another project's included, is not found. The sibling is
		// made before the foreign identity, which must be no account of e's
		// project once e has made all of its own.
		siblingKey := e.addKey(e.identity(), time.Hour)
		foreign := b.foreignIdentity(e)
		foreignKey := b.addKey(foreign, time.Hour)
		e.createSession(id, key.ID, "sid-1", limits)
		if _, err := e.repo.CreateSession(e.ctx, &service.SessionRecord{SID: "sid-plain", UserID: id}); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		for _, c := range []struct {
			name    string
			session service.NonHumanIdentitySession
			limits  service.NonHumanIdentitySessionLimits
			want    error
		}{
			{"a sid the identity's sessions hold", service.NonHumanIdentitySession{SID: "sid-1", IdentityID: id, KeyID: key.ID}, limits, service.ErrAlreadyExists},
			{"a sid a session record holds", service.NonHumanIdentitySession{SID: "sid-plain", IdentityID: id, KeyID: key.ID}, limits, service.ErrAlreadyExists},
			{"no such account", service.NonHumanIdentitySession{SID: "sid-2", IdentityID: "no-such-account", KeyID: key.ID}, limits, service.ErrNotFound},
			{"an account of another project", service.NonHumanIdentitySession{SID: "sid-3", IdentityID: foreign, KeyID: key.ID}, limits, service.ErrNotFound},
			{"empty sid", service.NonHumanIdentitySession{IdentityID: id, KeyID: key.ID}, limits, service.ErrInvalidArgument},
			{"empty identity", service.NonHumanIdentitySession{SID: "sid-4", KeyID: key.ID}, limits, service.ErrInvalidArgument},
			{"empty key", service.NonHumanIdentitySession{SID: "sid-5", IdentityID: id}, limits, service.ErrInvalidArgument},
			{"negative limit", service.NonHumanIdentitySession{SID: "sid-6", IdentityID: id, KeyID: key.ID}, service.NonHumanIdentitySessionLimits{Idle: -time.Minute}, service.ErrInvalidArgument},
			{"a key of another identity", service.NonHumanIdentitySession{SID: "sid-7", IdentityID: id, KeyID: siblingKey.ID}, limits, service.ErrInvalidArgument},
			{"a key no identity holds", service.NonHumanIdentitySession{SID: "sid-8", IdentityID: id, KeyID: "no-such-key"}, limits, service.ErrNotFound},
			{"a key of another project", service.NonHumanIdentitySession{SID: "sid-9", IdentityID: id, KeyID: foreignKey.ID}, limits, service.ErrNotFound},
		} {
			_, err := e.store.CreateNonHumanIdentitySession(e.ctx, &c.session, c.limits)
			wantErr(t, c.name, err, c.want)
		}
		for _, sid := range []string{"sid-2", "sid-3", "sid-4", "sid-5", "sid-6", "sid-7", "sid-8", "sid-9"} {
			if record := e.sessionRecord(sid); record != nil {
				t.Fatalf("a refused session left the record %+v", record)
			}
		}
	})

	t.Run("RenewKeepsTheDeadlinesItWasCreatedWith", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, 24*time.Hour)
		created := e.createSession(id, key.ID, "sid-1", limits)
		const idleOnly = "sid-idle"
		e.createSession(id, key.ID, idleOnly, service.NonHumanIdentitySessionLimits{Idle: 10 * time.Minute})
		unlimited := e.createSession(id, key.ID, "sid-free", service.NonHumanIdentitySessionLimits{})
		_ = unlimited

		renew := func(sid string) *service.NonHumanIdentitySession {
			t.Helper()
			session, err := e.store.RenewNonHumanIdentitySession(e.ctx, id, sid)
			if err != nil {
				t.Fatalf("RenewNonHumanIdentitySession(%s): %v", sid, err)
			}
			return session
		}

		e.elapse(14 * time.Minute)
		first := renew("sid-1")
		if first == nil {
			t.Fatal("renewal within both deadlines refused")
		}
		if got, want := first.RenewedAtMs-first.CreatedAtMs, (14 * time.Minute).Milliseconds(); got < want || got > want+clockSlackMs {
			t.Fatalf("renewed %dms after creation, want %dms", got, want)
		}
		if first.ExpiresAtMs-first.CreatedAtMs != limits.Absolute.Milliseconds() || first.ExpiresAtMs != created.ExpiresAtMs+(first.CreatedAtMs-created.CreatedAtMs) {
			t.Fatalf("renewal moved the absolute deadline: %+v from %+v", first, created)
		}
		// 14 minutes in, the idle period (20) runs past the absolute deadline (30): it is capped.
		if want := min(first.RenewedAtMs+limits.Idle.Milliseconds(), first.ExpiresAtMs); first.IdleExpiresAtMs != want {
			t.Fatalf("IdleExpiresAtMs = %d, want %d: renewal plus the idle timeout, capped at the absolute deadline", first.IdleExpiresAtMs, want)
		}

		// Each renewal starts the idle period again; the absolute deadline never moves.
		e.elapse(14 * time.Minute)
		second := renew("sid-1")
		if second == nil {
			t.Fatal("second renewal refused")
		}
		if second.IdleExpiresAtMs != second.ExpiresAtMs {
			t.Fatalf("IdleExpiresAtMs = %d, want it capped at ExpiresAtMs %d", second.IdleExpiresAtMs, second.ExpiresAtMs)
		}
		// 32 minutes in: within the idle period, past the absolute deadline.
		e.elapse(4 * time.Minute)
		if got := renew("sid-1"); got != nil {
			t.Fatalf("renewal past the absolute deadline = %+v, want nil", got)
		}
		// 10 minutes idle: the session with only an idle limit is over, the other has no limit.
		if got := renew(idleOnly); got != nil {
			t.Fatalf("renewal past the idle deadline = %+v, want nil", got)
		}
		if got := renew("sid-free"); got == nil || got.ExpiresAtMs != 0 || got.IdleExpiresAtMs != 0 {
			t.Fatalf("renewal of a session without limits = %+v, want a session without deadlines", got)
		}
		listed, err := e.store.ListNonHumanIdentitySessions(e.ctx, id)
		if err != nil || len(listed) != 1 || listed[0].SID != "sid-free" {
			t.Fatalf("ListNonHumanIdentitySessions = (%+v, %v), want only the session without limits", listed, err)
		}
	})

	t.Run("RenewRefuses", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id, otherID := e.identity(), e.identity()
		key := e.addKey(id, time.Hour)
		b := e.other("project-b")
		foreign := b.foreignIdentity(e)
		e.createSession(id, key.ID, "sid-1", limits)
		e.createSession(id, key.ID, "sid-revoked", limits)
		if _, err := e.store.RevokeNonHumanIdentitySessions(e.ctx, id, "sid-revoked"); err != nil {
			t.Fatalf("RevokeNonHumanIdentitySessions: %v", err)
		}
		for _, c := range []struct{ name, identity, sid string }{
			{"another identity's session", otherID, "sid-1"},
			{"an unknown sid", id, "no-such-sid"},
			{"a revoked session", id, "sid-revoked"},
			{"an account of another project", foreign, "sid-1"},
		} {
			got, err := e.store.RenewNonHumanIdentitySession(e.ctx, c.identity, c.sid)
			if err != nil || got != nil {
				t.Fatalf("renewing %s = (%+v, %v), want (nil, nil)", c.name, got, err)
			}
		}
	})

	t.Run("ListNewestFirstWithoutTheRevokedAndTheExpired", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id, otherID := e.identity(), e.identity()
		key := e.addKey(id, time.Hour)
		otherKey := e.addKey(otherID, time.Hour)
		short := service.NonHumanIdentitySessionLimits{Absolute: 5 * time.Minute}
		e.createSession(id, key.ID, "sid-short", short)
		e.elapse(time.Minute)
		// Sids that are not in creation order.
		for _, sid := range []string{"sid-c", "sid-a", "sid-b", "sid-gone"} {
			e.createSession(id, key.ID, sid, service.NonHumanIdentitySessionLimits{})
			e.elapse(time.Minute)
		}
		e.createSession(otherID, otherKey.ID, "sid-other", service.NonHumanIdentitySessionLimits{})
		if _, err := e.store.RevokeNonHumanIdentitySessions(e.ctx, id, "sid-gone"); err != nil {
			t.Fatalf("RevokeNonHumanIdentitySessions: %v", err)
		}
		listed, err := e.store.ListNonHumanIdentitySessions(e.ctx, id)
		if err != nil {
			t.Fatalf("ListNonHumanIdentitySessions: %v", err)
		}
		got := make([]string, len(listed))
		for i, s := range listed {
			got[i] = s.SID
		}
		// sid-short ended after five minutes of the four elapsed since... it is five old by now.
		wantIDs(t, "sessions, newest first", got, []string{"sid-b", "sid-a", "sid-c"})
		e.elapse(time.Hour)
		if listed, err = e.store.ListNonHumanIdentitySessions(e.ctx, id); err != nil || len(listed) != 3 {
			t.Fatalf("sessions without limits after an hour = (%d, %v), want 3", len(listed), err)
		}
		if none, err := e.store.ListNonHumanIdentitySessions(e.ctx, "no-such-identity"); err != nil || len(none) != 0 {
			t.Fatalf("sessions of an unknown identity = (%v, %v), want none", none, err)
		}
	})

	t.Run("RevokeReturnsAscendingSidsAndEndsTheRecords", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id, otherID := e.identity(), e.identity()
		key, otherKey := e.addKey(id, time.Hour), e.addKey(otherID, time.Hour)
		b := e.other("project-b")
		foreign := b.foreignIdentity(e)
		for _, sid := range []string{"sid-c", "sid-a", "sid-b"} {
			e.createSession(id, key.ID, sid, service.NonHumanIdentitySessionLimits{})
		}
		e.createSession(id, key.ID, "sid-old", service.NonHumanIdentitySessionLimits{Absolute: 10 * time.Minute})
		e.createSession(otherID, otherKey.ID, "sid-other", service.NonHumanIdentitySessionLimits{})
		e.elapse(11 * time.Minute) // sid-old is past its deadline, and is revoked all the same

		revoke := func(identityID, sid string) []string {
			t.Helper()
			sids, err := e.store.RevokeNonHumanIdentitySessions(e.ctx, identityID, sid)
			if err != nil {
				t.Fatalf("RevokeNonHumanIdentitySessions(%q, %q): %v", identityID, sid, err)
			}
			return sids
		}
		wantIDs(t, "another identity's sid", revoke(id, "sid-other"), nil)
		wantIDs(t, "an unknown sid", revoke(id, "no-such-sid"), nil)
		wantIDs(t, "an account of another project", revoke(foreign, ""), nil)
		e.wantSessionRevoked("sid-other", false)
		wantIDs(t, "one session", revoke(id, "sid-b"), []string{"sid-b"})
		wantIDs(t, "revoking it again", revoke(id, "sid-b"), nil)
		wantIDs(t, "all the others", revoke(id, ""), []string{"sid-a", "sid-c", "sid-old"})
		wantIDs(t, "all again", revoke(id, ""), nil)
		for _, sid := range []string{"sid-a", "sid-b", "sid-c", "sid-old"} {
			e.wantSessionRevoked(sid, true)
		}
		e.wantSessionRevoked("sid-other", false)
	})

	// Each session keeps the tenant it opened in, and a session of a tenant,
	// of another tenant and of none are listed, renewed and revoked alike.
	// (Refusing a session in a tenant the identity is not an active member
	// of, and ending a tenant's sessions with its membership or with the
	// tenant, are Postgres's own, in its triggers, and are tested there: only
	// Postgres keeps memberships.)
	t.Run("ASessionKeepsItsTenant", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, time.Hour)
		idle := service.NonHumanIdentitySessionLimits{Idle: 10 * time.Minute}
		tenants := map[string]string{"sid-a": e.tenant("tenant-a", id), "sid-b": e.tenant("tenant-b", id), "sid-none": ""}
		for _, sid := range []string{"sid-a", "sid-b", "sid-none"} { // listed newest first, so in the reverse order
			tenant := tenants[sid]
			if _, err := e.store.CreateNonHumanIdentitySession(e.ctx, &service.NonHumanIdentitySession{SID: sid, IdentityID: id, KeyID: key.ID, TenantID: tenant}, idle); err != nil {
				t.Fatalf("CreateNonHumanIdentitySession(%q): %v", sid, err)
			}
		}
		wantTenants := func(when string, sids ...string) {
			t.Helper()
			listed, err := e.store.ListNonHumanIdentitySessions(e.ctx, id)
			if err != nil || len(listed) != len(sids) {
				t.Fatalf("%s: listing = (%v, %v), want %v", when, listed, err, sids)
			}
			for i, session := range listed {
				if session.SID != sids[i] || session.TenantID != tenants[session.SID] {
					t.Fatalf("%s: listed %+v, want %s of its tenant %q", when, session, sids[i], tenants[sids[i]])
				}
			}
		}
		wantTenants("listing", "sid-none", "sid-b", "sid-a")
		for sid := range tenants {
			renewed, err := e.store.RenewNonHumanIdentitySession(e.ctx, id, sid)
			if err != nil || renewed == nil || renewed.TenantID != tenants[sid] {
				t.Fatalf("RenewNonHumanIdentitySession(%q) = (%+v, %v), want the session of its tenant", sid, renewed, err)
			}
		}

		sids, err := e.store.RevokeNonHumanIdentitySessions(e.ctx, id, "sid-a")
		if err != nil {
			t.Fatalf("RevokeNonHumanIdentitySessions: %v", err)
		}
		wantIDs(t, "revoking one tenant's session", sids, []string{"sid-a"})
		e.wantSessionRevoked("sid-a", true)
		e.wantSessionRevoked("sid-b", false)
		e.wantSessionRevoked("sid-none", false)
		wantTenants("after the revocation", "sid-none", "sid-b")

		e.elapse(6 * time.Minute)
		if renewed, err := e.store.RenewNonHumanIdentitySession(e.ctx, id, "sid-b"); err != nil || renewed == nil {
			t.Fatalf("RenewNonHumanIdentitySession = (%v, %v)", renewed, err)
		}
		e.elapse(6 * time.Minute) // sid-none is past its idle deadline, sid-b is 6 minutes into its renewed one
		e.sweep(service.NonHumanIdentitySweepPolicy{}, 100)
		for _, sid := range []string{"sid-a", "sid-none"} {
			if e.sessionRecord(sid) != nil {
				t.Fatalf("the record of %q survived the sweep", sid)
			}
		}
		e.wantSessionRevoked("sid-b", false)
		wantTenants("after the sweep", "sid-b")
	})

	t.Run("ARevokedSessionRecordRevokesTheSession", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, time.Hour)
		e.createSession(id, key.ID, "sid-1", limits)
		if err := e.repo.RevokeSession(e.ctx, "sid-1", e.now()); err != nil {
			t.Fatalf("RevokeSession: %v", err)
		}
		if got, err := e.store.RenewNonHumanIdentitySession(e.ctx, id, "sid-1"); err != nil || got != nil {
			t.Fatalf("renewing a session whose record is revoked = (%+v, %v), want nil", got, err)
		}
		if listed, err := e.store.ListNonHumanIdentitySessions(e.ctx, id); err != nil || len(listed) != 0 {
			t.Fatalf("listing = (%v, %v), want none", listed, err)
		}
		if sids, err := e.store.RevokeNonHumanIdentitySessions(e.ctx, id, ""); err != nil || len(sids) != 0 {
			t.Fatalf("RevokeNonHumanIdentitySessions = (%v, %v), want none: it was revoked already", sids, err)
		}
	})
}

// ── State ─────────────────────────────────────────────────────────

func runNonHumanState(t *testing.T, driver Driver) {
	t.Helper()
	t.Run("ZeroStateForEveryIdAskedFor", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		b := e.other("project-b")
		foreign := b.foreignIdentity(e)
		states, err := e.store.GetNonHumanIdentityStates(e.ctx, []string{id, "no-such-identity", foreign})
		if err != nil {
			t.Fatalf("GetNonHumanIdentityStates: %v", err)
		}
		if len(states) != 3 {
			t.Fatalf("states = %+v, want one for each of the 3 ids", states)
		}
		for _, asked := range []string{id, "no-such-identity", foreign} {
			state := states[asked]
			if state == nil || state.IdentityID != asked || state.UnownedSinceMs != 0 || state.LastActiveAtMs != 0 || state.LastRotatedAtMs != 0 || len(state.AllowedNetworks) != 0 {
				t.Fatalf("state of %q = %+v, want the zero state carrying its id", asked, state)
			}
		}
		if none, err := e.store.GetNonHumanIdentityStates(e.ctx, nil); err != nil || len(none) != 0 {
			t.Fatalf("GetNonHumanIdentityStates(nil) = (%v, %v), want none", none, err)
		}
	})

	t.Run("AllowedNetworks", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id, otherID := e.identity(), e.identity()
		key := e.addKey(id, time.Hour)
		b := e.other("project-b")
		foreign := b.foreignIdentity(e)
		set := func(identityID string, networks []string) {
			t.Helper()
			if err := e.store.SetNonHumanIdentityAllowedNetworks(e.ctx, identityID, networks); err != nil {
				t.Fatalf("SetNonHumanIdentityAllowedNetworks: %v", err)
			}
		}
		set(id, []string{"198.51.100.0/24", "2001:db8::/32"})
		wantIDs(t, "AllowedNetworks", e.state(id).AllowedNetworks, []string{"198.51.100.0/24", "2001:db8::/32"})
		set(id, []string{"203.0.113.0/24"})
		wantIDs(t, "replaced AllowedNetworks", e.state(id).AllowedNetworks, []string{"203.0.113.0/24"})
		wantIDs(t, "another identity's AllowedNetworks", e.state(otherID).AllowedNetworks, nil)

		// Setting them leaves the rest of the state alone, and the rest leaves them.
		e.mustUse(id, key.ID, "j-1")
		set(id, []string{"192.0.2.0/24"})
		if state := e.state(id); state.LastActiveAtMs == 0 {
			t.Fatalf("setting the networks cleared LastActiveAtMs: %+v", state)
		}
		e.mustUse(id, key.ID, "j-2")
		wantIDs(t, "AllowedNetworks after a use", e.state(id).AllowedNetworks, []string{"192.0.2.0/24"})
		set(id, nil)
		wantIDs(t, "cleared AllowedNetworks", e.state(id).AllowedNetworks, nil)

		wantErr(t, "an unknown identity", e.store.SetNonHumanIdentityAllowedNetworks(e.ctx, "no-such-identity", []string{"192.0.2.0/24"}), service.ErrNotFound)
		wantErr(t, "an account of another project", e.store.SetNonHumanIdentityAllowedNetworks(e.ctx, foreign, []string{"192.0.2.0/24"}), service.ErrNotFound)
		if got := b.state(foreign); len(got.AllowedNetworks) != 0 {
			t.Fatalf("a refused set reached the other project: %+v", got)
		}
	})
}

// ── Orphans ───────────────────────────────────────────────────────

func runNonHumanOrphans(t *testing.T, driver Driver) {
	t.Helper()
	t.Run("DeletingTheOwnerStampsTheIdentitiesAndLeavesThem", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner, bystander := e.human(), e.human()
		first, second := e.nonHumanIdentity(owner), e.nonHumanIdentity(owner)
		kept := e.nonHumanIdentity(bystander)
		now := e.now()
		if err := e.repo.DeleteUser(e.ctx, owner); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		for _, id := range []string{first, second} {
			if u := e.user(id); u.OwnerUserID != owner || u.Status != service.StatusActive {
				t.Fatalf("an orphan = %+v, want it left as it was, still naming %q", u, owner)
			}
			e.near("UnownedSinceMs", e.state(id).UnownedSinceMs, now)
		}
		if got := e.state(kept).UnownedSinceMs; got != 0 {
			t.Fatalf("another owner's identity UnownedSinceMs = %d, want 0", got)
		}
		// Deleting a human who owns nothing, or an identity, stamps nobody.
		if err := e.repo.DeleteUser(e.ctx, e.human()); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		if err := e.repo.DeleteUser(e.ctx, kept); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		if got := e.state(first).UnownedSinceMs; got == 0 {
			t.Fatalf("UnownedSinceMs cleared by an unrelated deletion")
		}
	})

	t.Run("AnOwnerChangeClearsTheStamp", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner, successor := e.human(), e.human()
		reassigned, offered, declined := e.nonHumanIdentity(owner), e.nonHumanIdentity(owner), e.nonHumanIdentity(owner)
		if err := e.repo.DeleteUser(e.ctx, owner); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		for _, id := range []string{reassigned, offered, declined} {
			if e.state(id).UnownedSinceMs == 0 {
				t.Fatalf("%q was not stamped", id)
			}
		}
		now := e.now()
		if ok, _, err := e.repo.SetNonHumanIdentityOwnership(e.ctx, reassigned, owner, successor, "", now); err != nil || !ok {
			t.Fatalf("SetNonHumanIdentityOwnership = (%v, %v)", ok, err)
		}
		if got := e.state(reassigned).UnownedSinceMs; got != 0 {
			t.Fatalf("after SetNonHumanIdentityOwnership UnownedSinceMs = %d, want 0", got)
		}

		for _, id := range []string{offered, declined} {
			if ok, _, err := e.repo.SetNonHumanIdentityOwnership(e.ctx, id, owner, owner, successor, now); err != nil || !ok {
				t.Fatalf("SetNonHumanIdentityOwnership(offer) = (%v, %v)", ok, err)
			}
		}
		if ok, _, err := e.repo.SettleNonHumanIdentityTransfer(e.ctx, declined, successor, false, now); err != nil || !ok {
			t.Fatalf("SettleNonHumanIdentityTransfer(decline) = (%v, %v)", ok, err)
		}
		if e.state(declined).UnownedSinceMs == 0 {
			t.Fatal("declining a transfer cleared the stamp: the owner did not change")
		}
		if e.state(offered).UnownedSinceMs == 0 {
			t.Fatal("an offer cleared the stamp: the owner did not change")
		}
		if ok, _, err := e.repo.SettleNonHumanIdentityTransfer(e.ctx, offered, successor, true, now); err != nil || !ok {
			t.Fatalf("SettleNonHumanIdentityTransfer(accept) = (%v, %v)", ok, err)
		}
		if got := e.state(offered).UnownedSinceMs; got != 0 {
			t.Fatalf("after an accepted transfer UnownedSinceMs = %d, want 0", got)
		}
	})

	t.Run("AMergeMovesAnIdentityWithoutStampingIt", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		survivor := e.human()
		retired, err := e.repo.CreateUser(e.ctx, &service.User{Status: service.StatusActive, Role: "member", Username: "retired-owner"})
		if err != nil {
			t.Fatalf("CreateUser: %v", err)
		}
		id := e.nonHumanIdentity(retired)
		key := e.addKey(id, time.Hour)
		if err := e.repo.ApplyAccountMerge(e.ctx, service.AccountMerge{SurvivorID: survivor, OtherID: retired, NonHumanIdentitiesMax: mergeNonHumanIdentityCap, AtMs: e.now()}); err != nil {
			t.Fatalf("ApplyAccountMerge: %v", err)
		}
		if u := e.user(id); u.OwnerUserID != survivor {
			t.Fatalf("OwnerUserID = %q, want the survivor", u.OwnerUserID)
		}
		if got := e.state(id).UnownedSinceMs; got != 0 {
			t.Fatalf("UnownedSinceMs = %d, want 0", got)
		}
		if u := e.user(id); u.Status != service.StatusActive {
			t.Fatalf("Status = %q, want the identity left active", u.Status)
		}
		if got := e.key(key.ID); got == nil || got.RevocationReason != service.NonHumanIdentityKeyOwnerChanged {
			t.Fatalf("the identity's key = %+v, want it kept as a record, revoked by the owner change", got)
		}
	})

	t.Run("DeletingAnIdentityDeletesWhatIsKeptAboutIt", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id, otherID := e.identity(), e.identity()
		key, otherKey := e.addKey(id, time.Hour), e.addKey(otherID, time.Hour)
		e.mustUse(id, key.ID, "j-1")
		e.createSession(id, key.ID, "sid-1", service.NonHumanIdentitySessionLimits{})
		e.createSession(otherID, otherKey.ID, "sid-2", service.NonHumanIdentitySessionLimits{})
		if err := e.store.SetNonHumanIdentityAllowedNetworks(e.ctx, id, []string{"192.0.2.0/24"}); err != nil {
			t.Fatalf("SetNonHumanIdentityAllowedNetworks: %v", err)
		}
		if err := e.repo.DeleteUser(e.ctx, id); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		if got := e.key(key.ID); got != nil {
			t.Fatalf("the key survived its identity: %+v", got)
		}
		if list, err := e.store.ListNonHumanIdentityKeys(e.ctx, id); err != nil || len(list) != 0 {
			t.Fatalf("keys = (%v, %v), want none", list, err)
		}
		if listed, err := e.store.ListNonHumanIdentitySessions(e.ctx, id); err != nil || len(listed) != 0 {
			t.Fatalf("sessions = (%v, %v), want none", listed, err)
		}
		if state := e.state(id); state.LastActiveAtMs != 0 || len(state.AllowedNetworks) != 0 {
			t.Fatalf("state = %+v, want the zero state", state)
		}
		e.wantRefusal(service.NonHumanIdentityRefusedKeyUnknown, e.assertion(id, key.ID, "j-1"))
		if e.key(otherKey.ID) == nil {
			t.Fatal("another identity's key was deleted")
		}
		e.wantSessionRevoked("sid-2", false)
	})
}

// ── Reactivation and dormancy ─────────────────────────────────────

func runNonHumanReactivation(t *testing.T, driver Driver) {
	t.Helper()
	dormant := service.NonHumanIdentitySweepPolicy{Dormant: 30 * 24 * time.Hour}
	const day = 24 * time.Hour

	t.Run("AdminReactivationStartsTheDormancyClockAgain", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		reactivated, untouched := e.identity(), e.identity()
		e.elapse(25 * day)
		e.deactivate(reactivated)
		e.reactivate(reactivated)
		e.near("LastActiveAtMs", e.state(reactivated).LastActiveAtMs, e.now())
		if got := e.state(untouched).LastActiveAtMs; got != 0 {
			t.Fatalf("another identity's LastActiveAtMs = %d, want 0", got)
		}
		e.elapse(10 * day) // 35 days since creation, 10 since reactivation
		out := e.sweep(dormant, 100)
		wantIDs(t, "Dormant", out.Dormant, []string{untouched})
		wantIDs(t, "Orphaned", out.Orphaned, nil)
		e.wantStatus(reactivated, service.StatusActive)
		e.wantStatus(untouched, service.StatusDeactivated)
	})

	t.Run("AProfileUpdateDoesNotResetDormancy", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		e.elapse(25 * day)
		if err := e.repo.UpdateUser(e.ctx, id, map[string]any{"name": "renamed", "updated_at": e.now()}); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		// Setting the status it already has is no reactivation either.
		if err := e.repo.UpdateUser(e.ctx, id, map[string]any{"status": service.StatusActive, "updated_at": e.now()}); err != nil {
			t.Fatalf("UpdateUser: %v", err)
		}
		if got := e.state(id).LastActiveAtMs; got != 0 {
			t.Fatalf("LastActiveAtMs = %d after writes that did not reactivate, want 0", got)
		}
		e.elapse(10 * day)
		wantIDs(t, "Dormant", e.sweep(dormant, 100).Dormant, []string{id})
	})

	t.Run("DormancyCountsFromTheLastUseOrElseTheCreation", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		used, never := e.identity(), e.identity()
		key := e.addKey(used, 365*day)
		e.elapse(20 * day)
		e.mustUse(used, key.ID, "j-1")
		e.elapse(15 * day) // 35 days since creation, 15 since the use
		out := e.sweep(dormant, 100)
		wantIDs(t, "Dormant", out.Dormant, []string{never})
		e.wantStatus(used, service.StatusActive)
		// No Dormant in the policy suspends none for it, however long it has been.
		e.elapse(1000 * day)
		if out = e.sweep(service.NonHumanIdentitySweepPolicy{}, 100); len(out.Dormant)+len(out.Orphaned) != 0 {
			t.Fatalf("a policy without Dormant suspended %+v", out)
		}
	})

	t.Run("AnOrphanReactivatedWithoutATransferIsSuspendedAgain", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner := e.human()
		id := e.nonHumanIdentity(owner)
		if err := e.repo.DeleteUser(e.ctx, owner); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		policy := service.NonHumanIdentitySweepPolicy{OrphanGrace: time.Hour, Dormant: 30 * day}
		wantIDs(t, "before the grace", e.sweep(policy, 100).Orphaned, nil)
		e.elapse(2 * time.Hour)
		wantIDs(t, "after the grace", e.sweep(policy, 100).Orphaned, []string{id})
		e.wantStatus(id, service.StatusDeactivated)
		e.reactivate(id)
		e.wantStatus(id, service.StatusActive)
		wantIDs(t, "reactivated", e.sweep(policy, 100).Orphaned, []string{id})
		e.wantStatus(id, service.StatusDeactivated)
	})
}

// ── Suspension ────────────────────────────────────────────────────

func runNonHumanSuspension(t *testing.T, driver Driver) {
	t.Helper()
	t.Run("SuspendsTheActiveIdentitiesAndRevokesTheirSessions", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		ownerA, ownerB := e.human(), e.human()
		a1, a2, a3 := e.nonHumanIdentity(ownerA), e.nonHumanIdentity(ownerA), e.nonHumanIdentity(ownerA)
		b1 := e.nonHumanIdentity(ownerB)
		gone := e.nonHumanIdentity(ownerB)
		e.deactivate(gone)
		human := e.human()
		key := e.addKey(a1, time.Hour)
		e.createSession(a1, key.ID, "sid-nhi", service.NonHumanIdentitySessionLimits{})
		for sid, user := range map[string]string{"sid-a2": a2, "sid-b1": b1, "sid-human": human, "sid-gone": gone} {
			if _, err := e.repo.CreateSession(e.ctx, &service.SessionRecord{SID: sid, UserID: user}); err != nil {
				t.Fatalf("CreateSession: %v", err)
			}
		}
		e.elapse(time.Minute)

		// One owner's identities only.
		now := e.now()
		got, err := e.store.SuspendNonHumanIdentities(e.ctx, ownerA, service.NonHumanIdentityAuthorityProjectAdmin)
		if err != nil {
			t.Fatalf("SuspendNonHumanIdentities(owner): %v", err)
		}
		wantIDs(t, "suspended for one owner", got, ascending(a1, a2, a3))
		for _, id := range got {
			u := e.user(id)
			if u.Status != service.StatusDeactivated {
				t.Fatalf("account %q status = %q, want deactivated", id, u.Status)
			}
			e.near("UpdatedAt", u.UpdatedAt.UnixMilli(), now)
		}
		e.wantStatus(b1, service.StatusActive)
		e.wantSessionRevoked("sid-nhi", true)
		e.wantSessionRevoked("sid-a2", true)
		e.wantSessionRevoked("sid-b1", false)
		e.wantRefusal(service.NonHumanIdentityRefusedIdentityInactive, e.assertion(a1, key.ID, "j"))

		// Then every identity.
		if got, err = e.store.SuspendNonHumanIdentities(e.ctx, "", service.NonHumanIdentityAuthorityProjectAdmin); err != nil {
			t.Fatalf("SuspendNonHumanIdentities: %v", err)
		}
		wantIDs(t, "suspended for the project", got, ascending(b1, gone))
		e.wantStatus(human, service.StatusActive)
		e.wantSessionRevoked("sid-human", false)
		e.wantSessionRevoked("sid-b1", true)
		e.wantStatus(gone, service.StatusDeactivated)
		if by := e.state(gone).SuspendedBy; by != service.NonHumanIdentityAuthorityProjectAdmin {
			t.Fatalf("an identity deactivated with no authority was raised to %v, want %v", by, service.NonHumanIdentityAuthorityProjectAdmin)
		}
		if got, err = e.store.SuspendNonHumanIdentities(e.ctx, "", service.NonHumanIdentityAuthorityProjectAdmin); err != nil || len(got) != 0 {
			t.Fatalf("a second SuspendNonHumanIdentities = (%v, %v), want none", got, err)
		}
	})

	t.Run("IdsAreAscending", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner := e.human()
		var created []string
		for range 6 {
			created = append(created, e.nonHumanIdentity(owner))
		}
		got, err := e.store.SuspendNonHumanIdentities(e.ctx, "", service.NonHumanIdentityAuthorityProjectAdmin)
		if err != nil {
			t.Fatalf("SuspendNonHumanIdentities: %v", err)
		}
		wantIDs(t, "suspended", got, ascending(created...))
	})

	t.Run("AnOwnerOfAnotherProjectSuspendsNobody", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		b := e.other("project-b")
		foreignOwner := b.foreignHuman(e)
		b.nonHumanIdentity(foreignOwner)
		got, err := e.store.SuspendNonHumanIdentities(e.ctx, foreignOwner, service.NonHumanIdentityAuthorityProjectAdmin)
		if err != nil || len(got) != 0 {
			t.Fatalf("SuspendNonHumanIdentities(another project's owner) = (%v, %v), want none", got, err)
		}
		got, err = b.store.SuspendNonHumanIdentities(b.ctx, "", service.NonHumanIdentityAuthorityProjectAdmin)
		if err != nil || len(got) != 1 {
			t.Fatalf("SuspendNonHumanIdentities in the other project = (%v, %v), want its own identity", got, err)
		}
		e.wantStatus(id, service.StatusActive)
	})
}

// ── Sweep ─────────────────────────────────────────────────────────

func runNonHumanSweep(t *testing.T, driver Driver) {
	t.Helper()
	const day = 24 * time.Hour

	t.Run("LimitIsValidated", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		for _, limit := range []int{0, -1, service.MaxNonHumanIdentitySweepLimit + 1} {
			_, err := e.store.SweepNonHumanIdentities(e.ctx, service.NonHumanIdentitySweepPolicy{}, limit)
			wantErr(t, fmt.Sprintf("limit %d", limit), err, service.ErrInvalidArgument)
		}
		for _, limit := range []int{1, service.MaxNonHumanIdentitySweepLimit} {
			if _, err := e.store.SweepNonHumanIdentities(e.ctx, service.NonHumanIdentitySweepPolicy{}, limit); err != nil {
				t.Fatalf("limit %d: %v", limit, err)
			}
		}
	})

	t.Run("ExpiredAssertionUses", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, 365*day)
		for _, jti := range []string{"j-1", "j-2", "j-3"} {
			e.mustUse(id, key.ID, jti)
		}
		e.sweep(service.NonHumanIdentitySweepPolicy{}, 100)
		for _, jti := range []string{"j-1", "j-2", "j-3"} {
			e.wantRefusal(service.NonHumanIdentityRefusedReplayed, e.assertion(id, key.ID, jti)) // not expired: kept
		}
		e.elapse(time.Hour) // each assertion's minute is long over
		out := e.sweep(service.NonHumanIdentitySweepPolicy{}, 2)
		if len(out.Dormant)+len(out.Orphaned) != 0 {
			t.Fatalf("sweep suspended %+v", out)
		}
		// Up to the limit: two of the three are gone, so their ids are accepted again.
		freed := 0
		for _, jti := range []string{"j-1", "j-2", "j-3"} {
			if e.use(e.assertion(id, key.ID, jti)) == service.NonHumanIdentityAccepted {
				freed++
			}
		}
		if freed != 2 {
			t.Fatalf("a sweep with limit 2 deleted %d uses, want 2", freed)
		}
	})

	t.Run("KeysThatStoppedBeyondTheRetention", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		var keys []string
		for range 3 {
			key := e.addKey(id, time.Hour)
			if _, err := e.store.RevokeNonHumanIdentityKey(e.ctx, id, key.ID, service.NonHumanIdentityKeyRevoked); err != nil {
				t.Fatalf("RevokeNonHumanIdentityKey: %v", err)
			}
			keys = append(keys, key.ID)
		}
		live := e.addKey(id, 800*day)
		e.elapse(service.NonHumanIdentityKeyRetention - 30*day)
		e.sweep(service.NonHumanIdentitySweepPolicy{}, 100)
		for _, keyID := range append(keys, live.ID) {
			if e.key(keyID) == nil {
				t.Fatalf("key %q deleted before its retention was over", keyID)
			}
		}
		e.elapse(60 * day)
		e.sweep(service.NonHumanIdentitySweepPolicy{}, 2)
		remaining := 0
		for _, keyID := range keys {
			if e.key(keyID) != nil {
				remaining++
			}
		}
		if remaining != 1 {
			t.Fatalf("%d stopped keys remain after a sweep with limit 2, want 1", remaining)
		}
		e.sweep(service.NonHumanIdentitySweepPolicy{}, 2)
		for _, keyID := range keys {
			if e.key(keyID) != nil {
				t.Fatalf("key %q survived two sweeps", keyID)
			}
		}
		if e.key(live.ID) == nil {
			t.Fatal("a key that still works was deleted")
		}
	})

	t.Run("SessionsRevokedAndPastEitherDeadline", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, 365*day)
		e.createSession(id, key.ID, "sid-live", service.NonHumanIdentitySessionLimits{})
		e.createSession(id, key.ID, "sid-absolute", service.NonHumanIdentitySessionLimits{Absolute: 10 * time.Minute})
		e.createSession(id, key.ID, "sid-idle", service.NonHumanIdentitySessionLimits{Idle: 10 * time.Minute})
		e.createSession(id, key.ID, "sid-renewed", service.NonHumanIdentitySessionLimits{Idle: 10 * time.Minute})
		e.createSession(id, key.ID, "sid-revoked", service.NonHumanIdentitySessionLimits{})
		if _, err := e.store.RevokeNonHumanIdentitySessions(e.ctx, id, "sid-revoked"); err != nil {
			t.Fatalf("RevokeNonHumanIdentitySessions: %v", err)
		}
		e.elapse(6 * time.Minute)
		if got, err := e.store.RenewNonHumanIdentitySession(e.ctx, id, "sid-renewed"); err != nil || got == nil {
			t.Fatalf("RenewNonHumanIdentitySession = (%v, %v)", got, err)
		}
		e.sweep(service.NonHumanIdentitySweepPolicy{}, 100)
		// Revoked ones go with their records, the others stay for now.
		if e.sessionRecord("sid-revoked") != nil {
			t.Fatal("a revoked session's record survived the sweep")
		}
		for _, sid := range []string{"sid-live", "sid-absolute", "sid-idle", "sid-renewed"} {
			e.wantSessionRevoked(sid, false)
		}
		e.elapse(6 * time.Minute) // 12 minutes: past the absolute and the idle deadline, 6 since the renewal
		e.sweep(service.NonHumanIdentitySweepPolicy{}, 100)
		for _, sid := range []string{"sid-absolute", "sid-idle"} {
			if e.sessionRecord(sid) != nil {
				t.Fatalf("the record of expired session %q survived the sweep", sid)
			}
		}
		for _, sid := range []string{"sid-live", "sid-renewed"} {
			e.wantSessionRevoked(sid, false)
		}
		listed, err := e.store.ListNonHumanIdentitySessions(e.ctx, id)
		if err != nil || len(listed) != 2 {
			t.Fatalf("sessions after the sweeps = (%v, %v), want the two that are within their deadlines", listed, err)
		}
	})

	t.Run("SessionSweepIsBoundedByTheLimit", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		id := e.identity()
		key := e.addKey(id, 365*day)
		for _, sid := range []string{"sid-c", "sid-a", "sid-b"} {
			e.createSession(id, key.ID, sid, service.NonHumanIdentitySessionLimits{Absolute: time.Minute})
		}
		e.elapse(time.Hour)
		e.sweep(service.NonHumanIdentitySweepPolicy{}, 2)
		left := 0
		for _, sid := range []string{"sid-a", "sid-b", "sid-c"} {
			if e.sessionRecord(sid) != nil {
				left++
			}
		}
		if left != 1 {
			t.Fatalf("%d expired sessions remain after a sweep with limit 2, want 1", left)
		}
	})

	t.Run("DormantOrphanedAndBoth", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner := e.human()
		dormantID, bothID, orphanID, freshID := e.nonHumanIdentity(owner), e.nonHumanIdentity(owner), e.nonHumanIdentity(owner), e.nonHumanIdentity(e.human())
		key := e.addKey(dormantID, 365*day)
		e.createSession(dormantID, key.ID, "sid-dormant", service.NonHumanIdentitySessionLimits{})
		if _, err := e.repo.CreateSession(e.ctx, &service.SessionRecord{SID: "sid-plain", UserID: dormantID}); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		human := e.human()
		e.elapse(40 * day)
		// Created 40 days ago: dormant after 30. The owner is deleted only now.
		if err := e.repo.DeleteUser(e.ctx, owner); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		e.elapse(2 * time.Hour)
		policy := service.NonHumanIdentitySweepPolicy{Dormant: 30 * day, OrphanGrace: time.Hour}
		// Reactivating gives one the whole dormancy period, leaving only the orphan rule.
		e.deactivate(orphanID)
		e.reactivate(orphanID)
		// The fresh one was created 40 days ago as well: keep it alive by a use.
		freshKey := e.addKey(freshID, 365*day)
		e.mustUse(freshID, freshKey.ID, "j-fresh")

		out := e.sweep(policy, 100)
		wantIDs(t, "Orphaned", out.Orphaned, ascending(bothID, orphanID, dormantID))
		wantIDs(t, "Dormant", out.Dormant, nil)
		for _, id := range []string{dormantID, bothID, orphanID} {
			e.wantStatus(id, service.StatusDeactivated)
		}
		e.wantStatus(freshID, service.StatusActive)
		e.wantStatus(human, service.StatusActive)
		e.wantSessionRevoked("sid-dormant", true)
		e.wantSessionRevoked("sid-plain", true)
		wantIDs(t, "a second sweep", append(e.sweep(policy, 100).Dormant, e.sweep(policy, 100).Orphaned...), nil)
	})

	t.Run("DormantAndOrphanedAreSeparateLists", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		stays := e.human()
		dormantA, dormantB := e.nonHumanIdentity(stays), e.nonHumanIdentity(stays)
		e.elapse(40 * day)
		owner := e.human()
		orphanA, orphanB := e.nonHumanIdentity(owner), e.nonHumanIdentity(owner)
		if err := e.repo.DeleteUser(e.ctx, owner); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		e.elapse(2 * time.Hour)
		out := e.sweep(service.NonHumanIdentitySweepPolicy{Dormant: 30 * day, OrphanGrace: time.Hour}, 100)
		wantIDs(t, "Dormant", out.Dormant, ascending(dormantA, dormantB))
		wantIDs(t, "Orphaned", out.Orphaned, ascending(orphanA, orphanB))
	})

	t.Run("ZeroGraceSuspendsAnOrphanAtOnce", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		owner := e.human()
		id := e.nonHumanIdentity(owner)
		kept := e.identity()
		if err := e.repo.DeleteUser(e.ctx, owner); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		out := e.sweep(service.NonHumanIdentitySweepPolicy{}, 100)
		wantIDs(t, "Orphaned", out.Orphaned, []string{id})
		e.wantStatus(kept, service.StatusActive)
	})

	t.Run("OneLimitCoversAllSuspensionsInIdOrder", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		stays := e.human()
		var ids []string
		for range 4 {
			ids = append(ids, e.nonHumanIdentity(stays))
		}
		owner := e.human()
		for range 2 {
			ids = append(ids, e.nonHumanIdentity(owner))
		}
		if err := e.repo.DeleteUser(e.ctx, owner); err != nil {
			t.Fatalf("DeleteUser: %v", err)
		}
		e.elapse(40 * day)
		policy := service.NonHumanIdentitySweepPolicy{Dormant: 30 * day}
		first := e.sweep(policy, 4)
		suspended := append(slices.Clone(first.Orphaned), first.Dormant...)
		slices.Sort(suspended)
		wantIDs(t, "the first four of the six, in id order", suspended, ascending(ids...)[:4])
		wantIDs(t, "Dormant ascending", first.Dormant, ascending(first.Dormant...))
		wantIDs(t, "Orphaned ascending", first.Orphaned, ascending(first.Orphaned...))
		second := e.sweep(policy, 4)
		rest := append(slices.Clone(second.Orphaned), second.Dormant...)
		slices.Sort(rest)
		wantIDs(t, "the other two", rest, ascending(ids...)[4:])
	})
}

// ── Project isolation (R14) ───────────────────────────────────────

func runNonHumanProjectIsolation(t *testing.T, driver Driver) {
	t.Helper()
	t.Run("NothingOfOneProjectReachesAnother", func(t *testing.T) {
		a := newNonHumanEnv(t, driver)
		b := a.other("project-b")
		idA := a.identity()
		idB := b.foreignIdentity(a)
		b.mustNotHold(idA)
		key := a.addKey(idA, time.Hour)
		a.mustUse(idA, key.ID, "j-1")
		a.createSession(idA, key.ID, "sid-a", service.NonHumanIdentitySessionLimits{})
		if err := a.store.SetNonHumanIdentityAllowedNetworks(a.ctx, idA, []string{"192.0.2.0/24"}); err != nil {
			t.Fatalf("SetNonHumanIdentityAllowedNetworks: %v", err)
		}

		// Every method that takes an identity or a key id, asked in B about A's.
		if got := b.key(key.ID); got != nil {
			t.Fatalf("GetNonHumanIdentityKey saw another project's key: %+v", got)
		}
		if list, err := b.store.ListNonHumanIdentityKeys(b.ctx, idA); err != nil || len(list) != 0 {
			t.Fatalf("ListNonHumanIdentityKeys(another project's identity) = (%v, %v)", list, err)
		}
		_, err := b.put(b.newKey(idA), time.Hour)
		wantErr(t, "AddNonHumanIdentityKey", err, service.ErrNotFound)
		_, err = b.store.RevokeNonHumanIdentityKey(b.ctx, idA, key.ID, service.NonHumanIdentityKeyRevoked)
		wantErr(t, "RevokeNonHumanIdentityKey", err, service.ErrNotFound)
		b.wantRefusal(service.NonHumanIdentityRefusedKeyUnknown, b.assertion(idA, key.ID, "j-2"))
		rotation := b.rotation(idA, key.ID, "j-3")
		if _, refusal := b.rotate(rotation); refusal != service.NonHumanIdentityRefusedKeyUnknown {
			t.Fatalf("RotateNonHumanIdentityKey with another project's key = %q, want %q", refusal, service.NonHumanIdentityRefusedKeyUnknown)
		}
		_, err = b.store.CreateNonHumanIdentitySession(b.ctx, &service.NonHumanIdentitySession{SID: "sid-b", IdentityID: idA, KeyID: key.ID}, service.NonHumanIdentitySessionLimits{})
		wantErr(t, "CreateNonHumanIdentitySession", err, service.ErrNotFound)
		if got, err := b.store.RenewNonHumanIdentitySession(b.ctx, idA, "sid-a"); err != nil || got != nil {
			t.Fatalf("RenewNonHumanIdentitySession(another project's session) = (%v, %v)", got, err)
		}
		if listed, err := b.store.ListNonHumanIdentitySessions(b.ctx, idA); err != nil || len(listed) != 0 {
			t.Fatalf("ListNonHumanIdentitySessions(another project's identity) = (%v, %v)", listed, err)
		}
		if sids, err := b.store.RevokeNonHumanIdentitySessions(b.ctx, idA, ""); err != nil || len(sids) != 0 {
			t.Fatalf("RevokeNonHumanIdentitySessions(another project's identity) = (%v, %v)", sids, err)
		}
		if state := b.state(idA); state.LastActiveAtMs != 0 || len(state.AllowedNetworks) != 0 {
			t.Fatalf("GetNonHumanIdentityStates saw another project's state: %+v", state)
		}
		wantErr(t, "SetNonHumanIdentityAllowedNetworks", b.store.SetNonHumanIdentityAllowedNetworks(b.ctx, idA, []string{"198.51.100.0/24"}), service.ErrNotFound)
		if got, err := b.store.SuspendNonHumanIdentities(b.ctx, "", service.NonHumanIdentityAuthorityProjectAdmin); err != nil || len(got) != 1 || got[0] != idB {
			t.Fatalf("SuspendNonHumanIdentities = (%v, %v), want only the project's own %q", got, err, idB)
		}

		// A's rows are as they were.
		a.wantStatus(idA, service.StatusActive)
		a.wantSessionRevoked("sid-a", false)
		wantIDs(t, "AllowedNetworks", a.state(idA).AllowedNetworks, []string{"192.0.2.0/24"})
		a.wantRefusal(service.NonHumanIdentityRefusedReplayed, a.assertion(idA, key.ID, "j-1"))
	})

	t.Run("KeyIdsPublicKeysAndAssertionIdsArePerProject", func(t *testing.T) {
		a := newNonHumanEnv(t, driver)
		b := a.other("project-b")
		idA := a.identity()
		idB := b.foreignIdentity(a)
		keyA := a.addKey(idA, time.Hour)
		same := b.newKey(idB)
		same.ID, same.PublicKey = keyA.ID, keyA.PublicKey
		keyB, err := b.put(same, time.Hour)
		if err != nil {
			t.Fatalf("the other project's key with the same id and public key: %v", err)
		}
		a.mustUse(idA, keyA.ID, "shared-jti")
		b.mustUse(idB, keyB.ID, "shared-jti")
		a.wantRefusal(service.NonHumanIdentityRefusedReplayed, a.assertion(idA, keyA.ID, "shared-jti"))
		b.wantRefusal(service.NonHumanIdentityRefusedReplayed, b.assertion(idB, keyB.ID, "shared-jti"))
	})

	t.Run("SweepsStayInTheirProject", func(t *testing.T) {
		a := newNonHumanEnv(t, driver)
		b := a.other("project-b")
		idA := a.identity()
		b.foreignIdentity(a)
		keyA := a.addKey(idA, 48*time.Hour)
		a.mustUse(idA, keyA.ID, "j-1")
		a.createSession(idA, keyA.ID, "sid-a", service.NonHumanIdentitySessionLimits{Absolute: time.Minute})
		a.elapse(2 * time.Hour)
		policy := service.NonHumanIdentitySweepPolicy{Dormant: time.Hour}
		out := b.sweep(policy, 100)
		if len(out.Dormant) != 1 {
			t.Fatalf("the other project's sweep suspended %+v, want its own identity only", out)
		}
		a.wantStatus(idA, service.StatusActive)
		a.wantRefusal(service.NonHumanIdentityRefusedReplayed, a.assertion(idA, keyA.ID, "j-1"))
		if a.sessionRecord("sid-a") == nil {
			t.Fatal("another project's sweep deleted a session")
		}
		if a.key(keyA.ID) == nil {
			t.Fatal("another project's sweep deleted a key")
		}
	})
}

// ── Concurrency ───────────────────────────────────────────────────

func runNonHumanConcurrency(t *testing.T, driver Driver) {
	t.Helper()
	t.Run("SweepsUsesRevocationsAndSuspensionsTogether", func(t *testing.T) {
		e := newNonHumanEnv(t, driver)
		const identities = 4
		type account struct{ id, key string }
		accounts := make([]account, identities)
		for i := range accounts {
			id := e.identity()
			accounts[i] = account{id: id, key: e.addKey(id, time.Hour).ID}
		}
		var wg sync.WaitGroup
		run := func(name string, f func(i int) error) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range 10 {
					if err := f(i); err != nil {
						t.Errorf("%s: %v", name, err)
						return
					}
				}
			}()
		}
		policy := service.NonHumanIdentitySweepPolicy{Dormant: 24 * time.Hour}
		run("sweep", func(int) error {
			_, err := e.store.SweepNonHumanIdentities(e.ctx, policy, 10)
			return err
		})
		run("sweep again", func(int) error {
			_, err := e.store.SweepNonHumanIdentities(e.ctx, policy, 10)
			return err
		})
		for _, a := range accounts[:2] {
			run("use", func(i int) error {
				_, err := e.store.UseNonHumanIdentityAssertion(e.ctx, e.assertion(a.id, a.key, fmt.Sprintf("j-%d", i)))
				return err
			})
			run("session", func(i int) error {
				sid := fmt.Sprintf("sid-%s-%d", a.id, i)
				_, err := e.store.CreateNonHumanIdentitySession(e.ctx, &service.NonHumanIdentitySession{SID: sid, IdentityID: a.id, KeyID: a.key}, service.NonHumanIdentitySessionLimits{Absolute: time.Hour})
				if errors.Is(err, service.ErrNonHumanIdentityNotActive) {
					// The kill switch ran first: refused, as it must be.
					return nil
				}
				if err != nil {
					return err
				}
				_, err = e.store.RevokeNonHumanIdentitySessions(e.ctx, a.id, sid)
				return err
			})
		}
		run("suspend", func(i int) error {
			if i != 9 {
				return nil
			}
			_, err := e.store.SuspendNonHumanIdentities(e.ctx, "", service.NonHumanIdentityAuthorityProjectAdmin)
			return err
		})
		wg.Wait()
	})
}
