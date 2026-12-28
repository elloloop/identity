package settings

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

const (
	keysDay   = int64(24 * 60 * 60 * 1000)
	keysStart = 1_000 * keysDay

	digestsKept = `{"ways":{"addresses_kept":"digest_of_work"}}`
)

// keysSeals stands for the server's key: what it seals opens for the same project and binding alone.
type keysSeals struct{ keyless bool }

func (k keysSeals) HasKey() bool { return !k.keyless }

func (keysSeals) SealRecordSecret(projectID, binding, value string, _ time.Time) (string, error) {
	return base64.StdEncoding.EncodeToString([]byte(projectID + "\n" + binding + "\n" + value)), nil
}

func (keysSeals) OpenRecordSecret(projectID, binding, ciphertext string) (string, error) {
	plain, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", errors.New("does not open")
	}
	value, ok := strings.CutPrefix(string(plain), projectID+"\n"+binding+"\n")
	if !ok {
		return "", errors.New("does not open")
	}
	return value, nil
}

// keysEvents keeps the audit lines that were written, each with the project whose list it is in.
type keysEvents struct {
	identity.Events
	mu    sync.Mutex
	lines []identity.AuditEvent
}

func (e *keysEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, line := range lines {
		line.ProjectID = identity.ProjectOf(ctx).ID
		e.lines = append(e.lines, line)
	}
	return nil
}

func (e *keysEvents) written() []identity.AuditEvent {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]identity.AuditEvent{}, e.lines...)
}

type keysScopes struct{}

func (keysScopes) Forget(string) {}

func (keysScopes) Into(ctx context.Context, _ string) (context.Context, error) { return ctx, nil }

// keysNames runs meanwhile once, between the look for addresses under an old key and what follows it.
type keysNames struct {
	Names
	meanwhile func()
}

func (n *keysNames) OnOldKey(ctx context.Context, version int32, afterID string, limit int) ([]identity.Identifier, error) {
	found, err := n.Names.OnOldKey(ctx, version, afterID, limit)
	if n.meanwhile != nil {
		n.meanwhile()
		n.meanwhile = nil
	}
	return found, err
}

type keysWorld struct {
	*Service
	db     *store.DB
	events *keysEvents
	names  *keysNames
	clock  *atomic.Int64
}

func newKeysWorld(db *store.DB) *keysWorld {
	w := &keysWorld{db: db, events: &keysEvents{}, names: &keysNames{Names: store.NewIdentifiers(db)}, clock: &atomic.Int64{}}
	w.clock.Store(keysStart)
	w.Service = New(Deps{
		DB: db, Projects: store.NewProjects(db), Names: w.names, Events: w.events, Seals: keysSeals{}, Scopes: keysScopes{},
		Host: Defaults(), KeepMs: 60_000,
	})
	w.now = w.clock.Load
	return w
}

// sealedKey returns a key of 32 equal bytes, encrypted for a project and a version.
func sealedKey(t *testing.T, projectID string, version int32, fill byte) string {
	t.Helper()
	text, err := keysSeals{}.SealRecordSecret(projectID, keyBinding(version), base64.RawURLEncoding.EncodeToString(plainKey(fill)), time.Time{})
	require.NoError(t, err)
	return text
}

func plainKey(fill byte) []byte {
	key := make([]byte, addressKeyBytes)
	for i := range key {
		key[i] = fill
	}
	return key
}

// put stores a configuration with address keys for the project of ctx.
func (w *keysWorld) put(ctx context.Context, t *testing.T, config string, keys AddressKeys) {
	t.Helper()
	config, err := writeKeys(config, keys)
	require.NoError(t, err)
	id := identity.ProjectOf(ctx).ID
	row, err := w.projects.ByID(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, row)
	saved, err := w.projects.Save(ctx, id, row.ConfigVersion, config, w.now())
	require.NoError(t, err)
	require.NotNil(t, saved)
	w.forget(id)
}

func (w *keysWorld) config(ctx context.Context, t *testing.T) string {
	t.Helper()
	row, err := w.projects.ByID(ctx, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	require.NotNil(t, row)
	return row.ConfigJSON
}

func (w *keysWorld) stored(ctx context.Context, t *testing.T) AddressKeys {
	t.Helper()
	keys, err := readKeys(w.config(ctx, t))
	require.NoError(t, err)
	return keys
}

// keepAddress writes an address of an account of its own under a version of the keys.
func (w *keysWorld) keepAddress(ctx context.Context, t *testing.T, value string, version int32) identity.Identifier {
	t.Helper()
	storetest.Accounts(ctx, t, w.db, 1)
	row := identity.Identifier{
		ID: identity.NewID(), ProjectID: identity.ProjectOf(ctx).ID, UserID: storetest.AccountID(ctx, 1),
		Kind: identity.KindEmail, Value: value, Domain: "acme.example", Use: identity.ForSignIn,
		State: identity.IdentifierActive, AddedAtMs: w.now(), ProvedAtMs: w.now(), ValueKeyVersion: version,
	}
	added, err := store.NewIdentifiers(w.db).Insert(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return row
}

func requireKeysRefusal(t *testing.T, err error, reason refusal.Reason) {
	t.Helper()
	var refused *identity.Refusal
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, reason, refused.Reason)
}

func TestDigests(t *testing.T) {
	t.Parallel()
	db, shared := storetest.New(t)
	w := newKeysWorld(db)
	const alice = "alice@acme.example"

	oneKey := func(ctx context.Context, t *testing.T) AddressKeys {
		t.Helper()
		return AddressKeys{Version: 1, KeyEnc: sealedKey(t, identity.ProjectOf(ctx).ID, 1, 1), MadeAtMs: keysStart}
	}

	t.Run("one key", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		w.put(ctx, t, digestsKept, oneKey(ctx, t))
		forms, newest, err := w.Digests(ctx, alice)
		require.NoError(t, err)
		assert.Equal(t, []string{digest(plainKey(1), alice)}, forms)
		assert.EqualValues(t, 1, newest)

		again, _, err := w.Digests(ctx, alice)
		require.NoError(t, err)
		assert.Equal(t, forms, again, "the same value has the same form")
	})
	t.Run("two keys, the newest first", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		id := identity.ProjectOf(ctx).ID
		w.put(ctx, t, digestsKept, AddressKeys{Version: 5, KeyEnc: sealedKey(t, id, 5, 5), MadeAtMs: keysStart, BeforeKeyEnc: sealedKey(t, id, 4, 4)})
		forms, newest, err := w.Digests(ctx, alice)
		require.NoError(t, err)
		assert.Equal(t, []string{digest(plainKey(5), alice), digest(plainKey(4), alice)}, forms)
		assert.EqualValues(t, 5, newest)
	})
	t.Run("two projects give two forms", func(t *testing.T) {
		var forms []string
		for range 2 {
			ctx := storetest.Project(t, db)
			first, err := w.firstKey(identity.ProjectOf(ctx).ID)
			require.NoError(t, err)
			w.put(ctx, t, digestsKept, first)
			form, _, err := w.Digests(ctx, alice)
			require.NoError(t, err)
			require.Len(t, form, 1)
			forms = append(forms, form[0])
		}
		assert.NotEqual(t, forms[0], forms[1])
	})
	t.Run("no key is an error without the value in it", func(t *testing.T) {
		forms, newest, err := w.Digests(shared, alice)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "alice")
		assert.Empty(t, forms)
		assert.Zero(t, newest)
	})
	t.Run("a key that does not open is an error without the value in it", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		w.put(ctx, t, digestsKept, AddressKeys{Version: 1, KeyEnc: sealedKey(t, "another", 1, 1), MadeAtMs: keysStart})
		forms, _, err := w.Digests(ctx, alice)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "alice")
		assert.Empty(t, forms)
	})
	t.Run("a key another server made a moment ago", func(t *testing.T) {
		ctx := storetest.Project(t, db)
		w.put(ctx, t, digestsKept, oneKey(ctx, t))
		// This server remembers the project's settings from before the new key.
		_, err := w.With(ctx, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		require.NoError(t, newKeysWorld(db).NewKey(ctx, identity.ProjectOf(ctx).ID))

		forms, newest, err := w.Digests(ctx, alice)
		require.NoError(t, err)
		assert.Len(t, forms, 2)
		assert.EqualValues(t, 2, newest)
	})
	t.Run("no such project", func(t *testing.T) {
		_, _, err := w.Digests(identity.WithProject(shared, identity.Project{ID: "nobody"}), alice)
		requireKeysRefusal(t, err, refusal.ProjectUnknown)
	})
	t.Run("no project", func(t *testing.T) {
		_, _, err := w.Digests(t.Context(), alice)
		require.Error(t, err)
	})
}

func TestDigest(t *testing.T) {
	t.Parallel()
	key := make([]byte, addressKeyBytes)
	for i := range key {
		key[i] = byte(i)
	}
	for _, tc := range []struct{ name, value, want string }{
		{"an address", "alice@acme.example", "ScD-83k9XwwJ4TZtnoIT0luAm23o852pGh7Qp7sBEM4"},
		{"another value", "bob@acme.example", "TqPvendVbyjh_VM2wn2Oh2Xm7edqbSF3EfApoyV9qJ4"},
		{"an empty value", "", "04tCCW2A9F-Ca0Sp1WB95ySWpBXT9KGoyI47udqNwcs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := digest(key, tc.value)
			assert.Equal(t, tc.want, got)
			assert.Len(t, got, 43)
			assert.NotContains(t, got, "@")
			assert.NotEqual(t, got, digest(plainKey(1), tc.value), "another key gives another form")
		})
	}
}

func TestOpenKeys(t *testing.T) {
	t.Parallel()
	s := &Service{seals: keysSeals{}}
	const project = "project-1"
	short, err := keysSeals{}.SealRecordSecret(project, keyBinding(2), base64.RawURLEncoding.EncodeToString([]byte("too short")), time.Time{})
	require.NoError(t, err)
	garbled, err := keysSeals{}.SealRecordSecret(project, keyBinding(2), "no base64!", time.Time{})
	require.NoError(t, err)
	newest, before := sealedKey(t, project, 2, 2), sealedKey(t, project, 1, 1)

	for _, tc := range []struct {
		name    string
		keys    AddressKeys
		want    [][]byte
		version string // the one an error names
	}{
		{name: "none"},
		{name: "one", keys: AddressKeys{Version: 2, KeyEnc: newest}, want: [][]byte{plainKey(2)}},
		{name: "two", keys: AddressKeys{Version: 2, KeyEnc: newest, BeforeKeyEnc: before}, want: [][]byte{plainKey(2), plainKey(1)}},
		{name: "the ciphertext of another project", keys: AddressKeys{Version: 2, KeyEnc: sealedKey(t, "project-2", 2, 2)}, version: "2"},
		{name: "the two swapped", keys: AddressKeys{Version: 2, KeyEnc: before, BeforeKeyEnc: newest}, version: "2"},
		{name: "the one from before is broken", keys: AddressKeys{Version: 2, KeyEnc: newest, BeforeKeyEnc: newest}, version: "1"},
		{name: "a key of the wrong length", keys: AddressKeys{Version: 2, KeyEnc: short}, version: "2"},
		{name: "a key that is no base64url", keys: AddressKeys{Version: 2, KeyEnc: garbled}, version: "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := s.open(project, tc.keys)
			if tc.version == "" {
				require.NoError(t, err)
				assert.Equal(t, tc.want, got)
				return
			}
			require.Error(t, err)
			assert.Nil(t, got)
			assert.Contains(t, err.Error(), "address key "+tc.version+" of project "+project)
			assert.NotContains(t, err.Error(), "too short")
			assert.NotContains(t, err.Error(), "no base64!")
		})
	}
}

func TestFirstKey(t *testing.T) {
	t.Parallel()
	s := &Service{seals: keysSeals{}, now: func() int64 { return keysStart }}

	first, err := s.firstKey("project-1")
	require.NoError(t, err)
	assert.EqualValues(t, 1, first.Version)
	assert.Equal(t, keysStart, first.MadeAtMs)
	assert.Empty(t, first.BeforeKeyEnc)
	opened, err := s.open("project-1", first)
	require.NoError(t, err)
	require.Len(t, opened, 1)
	assert.Len(t, opened[0], addressKeyBytes)

	other, err := s.firstKey("project-2")
	require.NoError(t, err)
	otherOpened, err := s.open("project-2", other)
	require.NoError(t, err)
	assert.NotEqual(t, opened, otherOpened)

	s.seals = keysSeals{keyless: true}
	none, err := s.firstKey("project-1")
	requireKeysRefusal(t, err, refusal.ServerKeyMissing)
	assert.Zero(t, none)
}

func TestSealed(t *testing.T) {
	t.Parallel()
	s := &Service{seals: keysSeals{}, now: func() int64 { return keysStart }}
	text, err := s.sealed("project-1", 3)
	require.NoError(t, err)

	_, err = s.openOne("project-1", 3, text)
	require.NoError(t, err)
	_, err = s.openOne("project-1", 4, text)
	require.Error(t, err, "it does not open for the next version")
	_, err = s.openOne("project-2", 3, text)
	require.Error(t, err, "it does not open for another project")

	s.seals = keysSeals{keyless: true}
	text, err = s.sealed("project-1", 3)
	requireKeysRefusal(t, err, refusal.ServerKeyMissing)
	assert.Empty(t, text)
}

func TestNewKey(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	const alice = "alice@acme.example"

	withKey := func(t *testing.T) (*keysWorld, context.Context, string) {
		t.Helper()
		w, ctx := newKeysWorld(db), storetest.Project(t, db)
		id := identity.ProjectOf(ctx).ID
		w.put(ctx, t, digestsKept, AddressKeys{Version: 1, KeyEnc: sealedKey(t, id, 1, 1), MadeAtMs: keysStart})
		return w, ctx, id
	}

	t.Run("the first after some time", func(t *testing.T) {
		t.Parallel()
		w, ctx, id := withKey(t)
		before, _, err := w.Digests(ctx, alice)
		require.NoError(t, err)
		w.clock.Add(30 * keysDay)
		// The caller is staff, whose own project is another one.
		require.NoError(t, w.NewKey(storetest.Project(t, db), id))

		keys := w.stored(ctx, t)
		assert.EqualValues(t, 2, keys.Version)
		assert.Equal(t, keysStart+30*keysDay, keys.MadeAtMs)
		madeAtMs, err := w.KeyMadeAtMs(storetest.Project(t, db), id)
		require.NoError(t, err)
		assert.Equal(t, keysStart+30*keysDay, madeAtMs)
		assert.Equal(t, sealedKey(t, id, 1, 1), keys.BeforeKeyEnc)

		forms, newest, err := w.Digests(ctx, alice)
		require.NoError(t, err)
		assert.EqualValues(t, 2, newest)
		require.Len(t, forms, 2)
		assert.Equal(t, before[0], forms[1], "what was written before is still found")
		assert.NotEqual(t, before[0], forms[0])

		lines := w.events.written()
		require.Len(t, lines, 1)
		assert.Equal(t, eventSaved, lines[0].EventType)
		assert.Equal(t, id, lines[0].ProjectID)
		assert.Equal(t, id, lines[0].Target)
		assert.True(t, lines[0].Success)
		assert.JSONEq(t, `{"settings":["address_keys"],"version":2}`, string(lines[0].Details), "and no key is in it")

		sections, err := Read(w.config(ctx, t))
		require.NoError(t, err)
		assert.Equal(t, keptDigestOfWork, sections.Ways.AddressesKept, "the rest stays as it was")
	})
	t.Run("too soon", func(t *testing.T) {
		t.Parallel()
		w, ctx, id := withKey(t)
		require.NoError(t, w.NewKey(ctx, id))
		keys := w.stored(ctx, t)
		w.clock.Add(1_000 * keysDay)
		requireKeysRefusal(t, w.NewKey(ctx, id), refusal.AddressKeyTooSoon)
		assert.Equal(t, keys, w.stored(ctx, t))
		assert.Len(t, w.events.written(), 1)
	})
	t.Run("a project that keeps every address", func(t *testing.T) {
		t.Parallel()
		w, ctx := newKeysWorld(db), storetest.Project(t, db)
		requireKeysRefusal(t, w.NewKey(ctx, identity.ProjectOf(ctx).ID), refusal.AddressKeyNone)
		assert.Zero(t, w.stored(ctx, t))
		madeAtMs, err := w.KeyMadeAtMs(ctx, identity.ProjectOf(ctx).ID)
		require.NoError(t, err)
		assert.Zero(t, madeAtMs)
		assert.Empty(t, w.events.written())
	})
	t.Run("asked twice at once makes one", func(t *testing.T) {
		t.Parallel()
		w, ctx, id := withKey(t)
		errs := make([]error, 2)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() {
				<-start
				errs[i] = w.NewKey(ctx, id)
			})
		}
		close(start)
		wg.Wait()
		refused := errs[0]
		if refused == nil {
			refused = errs[1]
		} else {
			require.NoError(t, errs[1])
		}
		requireKeysRefusal(t, refused, refusal.AddressKeyTooSoon)
		assert.EqualValues(t, 2, w.stored(ctx, t).Version)
		assert.Len(t, w.events.written(), 1)
	})
	t.Run("no server key", func(t *testing.T) {
		t.Parallel()
		w, ctx, id := withKey(t)
		w.seals = keysSeals{keyless: true}
		requireKeysRefusal(t, w.NewKey(ctx, id), refusal.ServerKeyMissing)
		assert.EqualValues(t, 1, w.stored(ctx, t).Version)
	})
	t.Run("no such project", func(t *testing.T) {
		t.Parallel()
		requireKeysRefusal(t, newKeysWorld(db).NewKey(t.Context(), "nobody"), refusal.ProjectUnknown)
	})
}

func TestEndingKey(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	for _, tc := range []struct {
		name  string
		ways  string
		keys  int32
		after int64
		want  int32
	}{
		{name: "no keys", ways: `{}`, after: 200 * keysDay},
		{name: "one key", ways: digestsKept, keys: 1, after: 200 * keysDay},
		{name: "a day before the end", ways: digestsKept, keys: 2, after: 89 * keysDay},
		{name: "a moment before the end", ways: digestsKept, keys: 2, after: 90*keysDay - 1},
		{name: "at the end", ways: digestsKept, keys: 2, after: 90 * keysDay, want: 2},
		{name: "long after", ways: digestsKept, keys: 2, after: 200 * keysDay, want: 2},
		{
			name: "the days made shorter meanwhile",
			ways: `{"ways":{"addresses_kept":"digest_of_work","times":{"digest_key_days":30}}}`,
			keys: 2, after: 31 * keysDay, want: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newKeysWorld(db), storetest.Project(t, db)
			id := identity.ProjectOf(ctx).ID
			var keys AddressKeys
			if tc.keys > 0 {
				keys = AddressKeys{Version: tc.keys, KeyEnc: sealedKey(t, id, tc.keys, 2), MadeAtMs: keysStart}
			}
			if tc.keys == 2 {
				keys.BeforeKeyEnc = sealedKey(t, id, 1, 1)
			}
			w.put(ctx, t, tc.ways, keys)
			w.clock.Add(tc.after)
			got, err := w.EndingKey(ctx)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("no such project", func(t *testing.T) {
		t.Parallel()
		_, err := newKeysWorld(db).EndingKey(identity.WithProject(t.Context(), identity.Project{ID: "nobody"}))
		requireKeysRefusal(t, err, refusal.ProjectUnknown)
	})
}

func TestSweepAddressKeys(t *testing.T) {
	t.Parallel()
	const alice = "alice@acme.example"
	// Each case has a database of its own: the sweep goes through every project there is.
	world := func(t *testing.T) *keysWorld {
		t.Helper()
		return newKeysWorld(KeysDatabase(t))
	}
	withTwo := func(t *testing.T, w *keysWorld, config string) context.Context {
		t.Helper()
		ctx := storetest.Project(t, w.db)
		id := identity.ProjectOf(ctx).ID
		w.put(ctx, t, config, AddressKeys{Version: 2, KeyEnc: sealedKey(t, id, 2, 2), MadeAtMs: keysStart, BeforeKeyEnc: sealedKey(t, id, 1, 1)})
		return ctx
	}
	sweep := func(t *testing.T, w *keysWorld) int {
		t.Helper()
		dropped, err := w.SweepAddressKeys(t.Context())
		require.NoError(t, err)
		return dropped
	}

	t.Run("dropped, and nothing is left for a second time", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		ctx := withTwo(t, w, digestsKept)
		id := identity.ProjectOf(ctx).ID
		w.keepAddress(ctx, t, digest(plainKey(2), alice), 2)
		w.clock.Add(90 * keysDay)
		assert.Equal(t, 1, sweep(t, w))
		assert.Equal(t, AddressKeys{Version: 2, KeyEnc: sealedKey(t, id, 2, 2), MadeAtMs: keysStart}, w.stored(ctx, t))
		lines := w.events.written()
		require.Len(t, lines, 1)
		assert.Equal(t, id, lines[0].ProjectID)
		assert.JSONEq(t, `{"settings":["address_keys"],"version":2}`, string(lines[0].Details))

		assert.Zero(t, sweep(t, w))
		assert.Len(t, w.events.written(), 1)
	})
	t.Run("somebody is still under it", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		ctx := withTwo(t, w, digestsKept)
		w.keepAddress(ctx, t, digest(plainKey(1), alice), 1)
		w.clock.Add(500 * keysDay)
		assert.Zero(t, sweep(t, w))
		assert.NotEmpty(t, w.stored(ctx, t).BeforeKeyEnc)
		assert.Empty(t, w.events.written())
	})
	t.Run("the days are not over", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		ctx := withTwo(t, w, digestsKept)
		w.clock.Add(90*keysDay - 1)
		assert.Zero(t, sweep(t, w))
		assert.NotEmpty(t, w.stored(ctx, t).BeforeKeyEnc)
	})
	t.Run("a new key made between the look and the lock stays with its before", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		ctx := withTwo(t, w, digestsKept)
		id := identity.ProjectOf(ctx).ID
		w.clock.Add(90 * keysDay)
		now := AddressKeys{Version: 3, KeyEnc: sealedKey(t, id, 3, 3), MadeAtMs: w.now(), BeforeKeyEnc: sealedKey(t, id, 2, 2)}
		w.names.meanwhile = func() { w.put(ctx, t, digestsKept, now) }
		assert.Zero(t, sweep(t, w))
		assert.Equal(t, now, w.stored(ctx, t))
	})
	t.Run("two servers at once drop it once", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		ctx := withTwo(t, w, digestsKept)
		w.clock.Add(90 * keysDay)
		start := make(chan struct{})
		dropped, errs := make([]int, 2), make([]error, 2)
		var wg sync.WaitGroup
		for i := range errs {
			other := newKeysWorld(w.db)
			other.clock.Store(w.now())
			wg.Go(func() {
				<-start
				dropped[i], errs[i] = other.SweepAddressKeys(ctx)
			})
		}
		close(start)
		wg.Wait()
		require.NoError(t, errors.Join(errs...))
		assert.Equal(t, 1, dropped[0]+dropped[1])
		assert.Empty(t, w.stored(ctx, t).BeforeKeyEnc)
	})
	t.Run("two projects, one of them still in use", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		first, second, third := withTwo(t, w, digestsKept), withTwo(t, w, digestsKept), withTwo(t, w, digestsKept)
		w.keepAddress(second, t, digest(plainKey(1), alice), 1)
		w.clock.Add(90 * keysDay)
		assert.Equal(t, 2, sweep(t, w))
		assert.Empty(t, w.stored(first, t).BeforeKeyEnc)
		assert.NotEmpty(t, w.stored(second, t).BeforeKeyEnc)
		assert.Empty(t, w.stored(third, t).BeforeKeyEnc)
	})
	t.Run("a project that keeps every address again needs none", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		ctx := storetest.Project(t, w.db)
		id := identity.ProjectOf(ctx).ID
		w.put(ctx, t, `{"ways":{"addresses_kept":"all"}}`, AddressKeys{Version: 1, KeyEnc: sealedKey(t, id, 1, 1), MadeAtMs: keysStart})
		assert.Equal(t, 1, sweep(t, w))
		assert.Zero(t, w.stored(ctx, t))
		assert.Zero(t, sweep(t, w))
	})
	t.Run("one that begins to keep digests again between the look and the lock keeps them", func(t *testing.T) {
		t.Parallel()
		w := world(t)
		ctx := storetest.Project(t, w.db)
		id := identity.ProjectOf(ctx).ID
		keys := AddressKeys{Version: 1, KeyEnc: sealedKey(t, id, 1, 1), MadeAtMs: keysStart}
		w.put(ctx, t, `{"ways":{"addresses_kept":"all"}}`, keys)
		w.names.meanwhile = func() { w.put(ctx, t, digestsKept, keys) }
		assert.Zero(t, sweep(t, w))
		assert.Equal(t, keys, w.stored(ctx, t))
	})
}

func TestKeysNeedAProject(t *testing.T) {
	t.Parallel()
	_, err := New(Deps{}).EndingKey(t.Context())
	require.Error(t, err)
	var refused *identity.Refusal
	assert.NotErrorAs(t, err, &refused, "a context with no project is a fault of ours, and no product that is gone")
}
