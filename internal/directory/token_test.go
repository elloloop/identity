package directory

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	// tokenNow is the time the tests of tokens begin at.
	tokenNow = int64(1_800_000_000_000)
	// tokenBeforeMs is how long their projects take the token before.
	tokenBeforeMs = int64(3_600_000)
	tokenOrigin   = "https://identity.example.com"
)

var errTokenTest = errors.New("the test said so")

// tokenProjects are the projects that are live. One that is suspended is not found either.
type tokenProjects struct {
	identity.Projects
	live map[string]identity.Project
}

func (p tokenProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	project, there := p.live[projectID]
	if !there {
		return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such product.")
	}
	return identity.WithProject(ctx, project), nil
}

type tokenOrigins struct {
	own bool
	err error
}

func (o *tokenOrigins) Origin(context.Context) (origin string, own bool, err error) {
	return tokenOrigin, o.own, o.err
}

// tokenOwners is whether the console lets the owners of projects change an integration, and which it was asked about.
type tokenOwners struct {
	mayNot bool
	asked  []string
}

func (o *tokenOwners) MayChange(_ context.Context, integration string) error {
	o.asked = append(o.asked, integration)
	if o.mayNot {
		return identity.Refuse(connect.CodeFailedPrecondition, refusal.DirectoryOwnersMayNot, "Owners may not change this.")
	}
	return nil
}

// tokenEvents writes audit lines to the real list, in the transaction of the change, with who did it as the real one
// says it. Each line is a millisecond after the one before it.
type tokenEvents struct {
	identity.Events
	audits *store.AuditEvents
	last   atomic.Int64
	err    error
}

func (e *tokenEvents) Audit(ctx context.Context, lines ...identity.AuditEvent) error {
	if e.err != nil {
		return e.err
	}
	whole := slices.Clone(lines)
	for i := range whole {
		whole[i].ID, whole[i].ProjectID, whole[i].OccurredAtMs = identity.NewID(), identity.ProjectOf(ctx).ID, e.last.Add(1)
		if whole[i].Actor == "" {
			whole[i].Actor = identity.CallerOf(ctx).By()
		}
	}
	return e.audits.Insert(ctx, whole)
}

// tokenSteps runs the steps of an upgrade once for each test, as the tests share one database and a step runs once in
// it.
type tokenSteps struct {
	steps *store.UpgradeSteps
	test  string
}

func (s tokenSteps) InParts(ctx context.Context, name string, do func(ctx context.Context, first bool, waited []string) ([]string, error)) (bool, error) {
	return s.steps.InParts(ctx, name+" of "+s.test, do)
}

func (s tokenSteps) Forget(ctx context.Context, name, part string) error {
	return s.steps.Forget(ctx, name+" of "+s.test, part)
}

// tokenWorld is the Service on the real tables, in a project of its own and at a time the test sets. What it asks of
// another area is played.
type tokenWorld struct {
	*Service
	project  string
	live     map[string]identity.Project
	clock    *atomic.Int64
	origin   *tokenOrigins
	console  *tokenOwners
	recorder *tokenEvents
	logs     *observer.ObservedLogs
}

// tokenConns gives a test a pool of its own with room for a few transactions at once.
func tokenConns(c *pgxpool.Config) { c.MaxConns = 6 }

// newTokens returns the world and the context of a call that alice makes, who is an admin.
func newTokens(t *testing.T, change ...func(*Deps)) (tokenWorld, context.Context) {
	t.Helper()
	db, ctx := storetest.New(t, tokenConns)
	return newTokensOn(ctx, t, db, change...)
}

func newTokensOn(ctx context.Context, t *testing.T, db *store.DB, change ...func(*Deps)) (tokenWorld, context.Context) {
	t.Helper()
	core, logs := observer.New(zap.DebugLevel)
	w := tokenWorld{
		project: identity.ProjectOf(ctx).ID, live: map[string]identity.Project{}, clock: &atomic.Int64{},
		origin: &tokenOrigins{own: true}, console: &tokenOwners{}, recorder: &tokenEvents{audits: store.NewAuditEvents(db)}, logs: logs,
	}
	deps := Deps{
		DB:            db,
		Tokens:        store.NewDirectoryTokens(db),
		People:        store.NewDirectoryPeople(db),
		ProjectTokens: store.NewProjectSCIMTokens(db),
		Users:         store.NewUsers(db),
		Places:        store.NewMemberships(db),
		Origins:       w.origin,
		Owners:        w.console,
		Steps:         tokenSteps{store.NewUpgradeSteps(db), w.project},
		Projects:      tokenProjects{live: w.live},
		Events:        w.recorder,
		Logger:        zap.New(core),
		Served:        true,
		MainProject:   w.project,
	}
	for _, c := range change {
		c(&deps)
	}
	w.Service = New(deps)
	w.now = w.clock.Load
	w.clock.Store(tokenNow)
	return w, tokenBy(w.goLive(ctx), identity.Caller{UserID: "alice", SID: "sid-of-alice"})
}

func tokenNotServed(d *Deps) { d.Served = false }

func tokenBy(ctx context.Context, caller identity.Caller) context.Context {
	return identity.WithCaller(ctx, caller)
}

// tokenByStaff is a call of somebody at the product, who is no member of the company.
func tokenByStaff(ctx context.Context) context.Context {
	return tokenBy(ctx, identity.Caller{UserID: "sam", Staff: true})
}

// goLive makes the project of ctx one that is found, and gives it settings.
func (w tokenWorld) goLive(ctx context.Context) context.Context {
	project := identity.ProjectOf(ctx)
	project.Ways.Times.DirectoryTokenBeforeSeconds = tokenBeforeMs / 1000
	w.live[project.ID] = project
	return identity.WithProject(ctx, project)
}

// company adds a company to the project of ctx and returns its id.
func (w tokenWorld) company(ctx context.Context, t *testing.T, name string) string {
	t.Helper()
	id := identity.NewID()
	_, err := w.db.Exec(ctx, `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms) VALUES ($1, $2, $3, 'claimed', 1, 1)`,
		id, identity.ProjectOf(ctx).ID, name)
	require.NoError(t, err)
	return id
}

// person adds somebody a company's directory sent, changed by change: the nth account of storetest.Accounts, with a
// place in that state, or with none where it is empty.
func (w tokenWorld) person(ctx context.Context, t *testing.T, tenantID string, n int, place string, change ...func(*identity.DirectoryHuman)) string {
	t.Helper()
	project, userID, id := identity.ProjectOf(ctx).ID, storetest.AccountID(ctx, n), tenantID+"-"+strconv.Itoa(n)
	if place != "" {
		added, err := store.NewMemberships(w.db).Insert(ctx, identity.TenantMembership{
			ID: id, ProjectID: project, TenantID: tenantID, UserID: userID, IdentifierID: "mail of " + userID,
			Source: identity.ByDirectory, Role: identity.RoleMember, Status: place, Duties: []string{}, CreatedAtMs: 1, UpdatedAtMs: 1,
		})
		require.NoError(t, err)
		require.True(t, added)
	}
	row := identity.DirectoryHuman{
		ID: id, ProjectID: project, TenantID: tenantID, ExternalID: "their-" + id, UserID: userID, Active: true, UpdatedAtMs: 1,
	}
	for _, c := range change {
		c(&row)
	}
	added, err := w.people.Add(ctx, row)
	require.NoError(t, err)
	require.True(t, added)
	return id
}

// tokenWaits makes a person one whose switching off waits for an admin.
func tokenWaits(row *identity.DirectoryHuman) {
	row.Active, row.Waiting, row.AskedAtMs = false, waitsForOff, tokenNow
}

// row returns what is kept of a company's token, or nil.
func (w tokenWorld) row(ctx context.Context, t *testing.T, tenantID string) *identity.DirectoryToken {
	t.Helper()
	row, err := w.tokens.ByTenant(ctx, tenantID)
	require.NoError(t, err)
	return row
}

// takes says whether a company's directory may speak with a token now.
func (w tokenWorld) takes(ctx context.Context, t *testing.T, tenantID, token string) bool {
	t.Helper()
	row := w.row(ctx, t, tenantID)
	require.NotNil(t, row)
	return matches(token, row.TokenSHA256, row.BeforeSHA256, row.BeforeUntilMs, w.now())
}

// tokenLine is what a line of the audit list says.
type tokenLine struct {
	Type, Actor, TenantID, Target string
	Details                       map[string]any
}

// tokenIsAnother is what a line shows of a token that changed: that it did, and nothing of either.
var tokenIsAnother = []any{map[string]any{"field": "token"}}

// holdBecame is what a line shows of a company's own number that changed.
func holdBecame(was, now float64) []any {
	return []any{map[string]any{"field": "hold_above", "was": was, "now": now}}
}

// list returns the audit list of the project of ctx, the newest first.
func (w tokenWorld) list(ctx context.Context, t *testing.T) []identity.AuditEvent {
	t.Helper()
	list, err := w.recorder.audits.Page(ctx, store.ProjectAuditFilter{Limit: 100})
	require.NoError(t, err)
	return list
}

// lines returns the lines of what changed, the oldest first: the audit list of the project of ctx without the calls
// that were refused.
func (w tokenWorld) lines(ctx context.Context, t *testing.T) []tokenLine {
	t.Helper()
	lines := []tokenLine{}
	for _, kept := range slices.Backward(w.list(ctx, t)) {
		if kept.EventType == string(audit.EventSCIMAuthFailed) {
			continue
		}
		assert.True(t, kept.Success)
		line := tokenLine{Type: kept.EventType, Actor: kept.Actor, TenantID: kept.TenantID, Target: kept.Target}
		require.NoError(t, json.Unmarshal(kept.Details, &line.Details))
		lines = append(lines, line)
	}
	return lines
}

// whats returns what the lines of a company's directory say changed, the oldest first.
func (w tokenWorld) whats(ctx context.Context, t *testing.T) []any {
	t.Helper()
	whats := []any{}
	for _, line := range w.lines(ctx, t) {
		whats = append(whats, line.Details["what"])
	}
	return whats
}

// silent checks that neither the audit list nor the log says anything a directory could be opened with.
func (w tokenWorld) silent(ctx context.Context, t *testing.T, tokens ...string) {
	t.Helper()
	var written strings.Builder
	for _, line := range w.list(ctx, t) {
		fmt.Fprintln(&written, line.EventType, line.Actor, line.ActorAddress, line.Target, string(line.Details))
	}
	for _, line := range w.logs.All() {
		fmt.Fprintln(&written, line.Message, line.ContextMap())
	}
	said := written.String()
	for _, token := range tokens {
		require.NotEmpty(t, token)
		digest := digestOf(token)
		for _, opens := range []string{token, hex.EncodeToString(digest), base64.StdEncoding.EncodeToString(digest)} {
			assert.NotContains(t, said, opens)
		}
	}
}

// calls sends a request with a token to a directory's address, which the project of ctx is reached at, and returns the
// status of the answer. It asks what the server can do, which reads nobody.
func (w tokenWorld) calls(ctx context.Context, t *testing.T, path, token string) int {
	t.Helper()
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, path+"/ServiceProviderConfig", http.NoBody)
	r.Header.Set("Authorization", "Bearer "+token)
	answer := httptest.NewRecorder()
	w.ServeHTTP(answer, r)
	return answer.Code
}

// tokenAtOnce makes n calls at the same moment, each of which has to do what it is for, and returns once all are over.
func tokenAtOnce(t *testing.T, n int, call func(i int) error) {
	t.Helper()
	errs, start := make([]error, n), make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			<-start
			errs[i] = call(i)
		})
	}
	close(start)
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
}

func TestNewToken(t *testing.T) {
	t.Parallel()
	for _, prefix := range []string{companyTokenPrefix, projectTokenPrefix} {
		token, digest := newToken(prefix)
		assert.Regexp(t, `^`+prefix+`[A-Za-z0-9]{52,}$`, token)
		assert.Equal(t, digestOf(token), digest)
		assert.NotEqual(t, digestOf(strings.TrimPrefix(token, prefix)), digest, "the digest is of the whole token")
		another, _ := newToken(prefix)
		assert.NotEqual(t, token, another)
	}
}

func TestMatches(t *testing.T) {
	t.Parallel()
	current, before := digestOf("the token"), digestOf("the one before")
	const until = int64(1000)
	for _, c := range []struct {
		name            string
		presented       string
		current, before []byte
		nowMs           int64
		want            bool
	}{
		{"the current one", "the token", current, before, 0, true},
		{"the current one, long after the one before ended", "the token", current, before, until * 2, true},
		{"the one before, within its time", "the one before", current, before, until - 1, true},
		{"the one before, at the moment it ends", "the one before", current, before, until, false},
		{"one before that", "an older one", current, before, 0, false},
		{"another company's", "the token of Beta", current, nil, 0, false},
		{"no token is kept", "the token", nil, nil, 0, false},
		{"none was sent and none is kept", "", nil, nil, 0, false},
		{"none was sent, and the digest of nothing is kept", "", digestOf(""), digestOf(""), 0, false},
		{"a digest that was cut short", "the token", current[:31], nil, 0, false},
		{"a digest before that was cut short", "the one before", current, before[:31], 0, false},
	} {
		assert.Equal(t, c.want, matches(c.presented, c.current, c.before, until, c.nowMs), c.name)
	}
}

func TestOnlyServed(t *testing.T) {
	t.Parallel()
	require.NoError(t, (&Service{served: true}).onlyServed())
	assert.Equal(t, "This server does not connect to directories.",
		saidRefused(t, (&Service{}).onlyServed(), connect.CodeFailedPrecondition, refusal.DirectoryNotServed))
}

func TestDirectory(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	storetest.Accounts(ctx, t, w.db, 5)
	acme, beta := w.company(ctx, t, "Acme"), w.company(ctx, t, "Beta")
	want := State{URL: tokenOrigin + "/scim/v2/tenants/" + acme}
	stands := func(when string) {
		t.Helper()
		got, err := w.Directory(ctx, acme)
		require.NoError(t, err, when)
		assert.Equal(t, want, got, when)
	}
	stands("never had a token")

	require.NoError(t, w.tokens.Rotate(ctx, acme, digestOf("of "+acme), "alice", tokenNow, 0))
	want.Token = &identity.DirectoryToken{
		ProjectID: w.project, TenantID: acme, TokenSHA256: digestOf("of " + acme), SetBy: "alice", SetAtMs: tokenNow,
	}
	stands("a token never heard from")

	require.NoError(t, w.tokens.Heard(ctx, acme, tokenNow+5, 1))
	want.Token.LastHeardAtMs = tokenNow + 5
	stands("heard from")

	w.person(ctx, t, acme, 1, identity.PlaceActive)
	w.person(ctx, t, acme, 2, identity.PlaceActive, tokenWaits)
	w.person(ctx, t, acme, 3, identity.PlaceSuspended, func(row *identity.DirectoryHuman) { row.Active = false })
	w.person(ctx, t, acme, 4, "", func(row *identity.DirectoryHuman) { row.UserID, row.Waiting = "", waitsForHolder })
	want.ActivePeople, want.Waiting = 2, 1
	stands("neither somebody switched off nor somebody with no account yet is active")

	require.NoError(t, w.tokens.SetHold(ctx, acme, 25, "alice", tokenNow))
	want.Token.HoldAbove, want.HoldAbove = 25, 25
	stands("a number of its own")

	require.NoError(t, w.tokens.Rotate(ctx, beta, digestOf("of "+beta), "bob", tokenNow, 0))
	require.NoError(t, w.tokens.SetHold(ctx, beta, 7, "bob", tokenNow))
	w.person(ctx, t, beta, 5, identity.PlaceActive, tokenWaits)
	stands("another company's directory changes nothing here")

	ended, err := w.tokens.End(ctx, acme)
	require.NoError(t, err)
	require.True(t, ended)
	want.Token.TokenSHA256 = nil
	stands("a revoked one keeps its people and its number")

	w.origin.own = false
	want.URL = tokenOrigin + "/scim/v2/projects/" + w.project + "/tenants/" + acme
	stands("at the server's own address, which serves every project")

	w.origin.err = errTokenTest
	got, err := w.Directory(ctx, acme)
	require.ErrorIs(t, err, errTokenTest)
	assert.Zero(t, got)

	closed, ctx := newTokens(t, tokenNotServed)
	got, err = closed.Directory(ctx, acme)
	saidRefused(t, err, connect.CodeFailedPrecondition, refusal.DirectoryNotServed)
	assert.Zero(t, got)
}

func TestRotate(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	acme := w.company(ctx, t, "Acme")
	rotate := func(ctx context.Context) string {
		t.Helper()
		token, state, err := w.Rotate(ctx, acme)
		require.NoError(t, err)
		assert.Regexp(t, `^dir_`, token)
		kept, err := w.Directory(ctx, acme)
		require.NoError(t, err)
		assert.Equal(t, kept, state, "it answers how the directory stands now")
		assert.Equal(t, digestOf(token), state.Token.TokenSHA256)
		return token
	}
	takes := func(token string) bool {
		t.Helper()
		return w.takes(ctx, t, acme, token)
	}

	first := rotate(ctx)
	assert.True(t, takes(first))
	row := w.row(ctx, t, acme)
	assert.Equal(t, "alice", row.SetBy)
	assert.Equal(t, tokenNow, row.SetAtMs)
	assert.Empty(t, row.BeforeSHA256)

	w.clock.Add(1000)
	second := rotate(tokenBy(ctx, identity.Caller{UserID: "bob"}))
	assert.True(t, takes(second))
	assert.True(t, takes(first), "a directory goes on with the one it has until somebody pasted the new one")
	row = w.row(ctx, t, acme)
	assert.Equal(t, "bob", row.SetBy)
	assert.Equal(t, tokenNow+1000, row.SetAtMs)
	w.clock.Add(tokenBeforeMs - 1)
	assert.True(t, takes(first))
	w.clock.Add(1)
	assert.False(t, takes(first), "its time is over")
	assert.True(t, takes(second))

	third, fourth := rotate(ctx), rotate(ctx)
	assert.False(t, takes(second), "the one before the one before ends at once")
	assert.True(t, takes(third))
	assert.True(t, takes(fourth))

	require.NoError(t, w.Revoke(ctx, acme))
	fifth := rotate(ctx)
	assert.True(t, takes(fifth))
	for _, revoked := range []string{first, second, third, fourth} {
		assert.False(t, takes(revoked), "one that was revoked is not brought back")
	}

	line := func(actor, what string) tokenLine {
		return tokenLine{
			Type: "directory_changed", Actor: actor, TenantID: acme, Target: acme,
			Details: map[string]any{"what": what, "changes": tokenIsAnother},
		}
	}
	assert.Equal(t, []tokenLine{
		line("alice", "token_rotated"), line("bob", "token_rotated"), line("alice", "token_rotated"), line("alice", "token_rotated"),
		line("alice", "token_revoked"), line("alice", "token_rotated"),
	}, w.lines(ctx, t))
	w.silent(ctx, t, first, second, third, fourth, fifth)
}

func TestRotateByStaff(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	acme := w.company(ctx, t, "Acme")
	token, _, err := w.Rotate(tokenByStaff(ctx), acme)
	require.NoError(t, err)
	line := tokenLine{
		Type: "directory_changed", Actor: "sam", TenantID: acme, Target: acme,
		Details: map[string]any{"what": "token_rotated", "changes": tokenIsAnother},
	}
	told := line
	told.Type = "staff_change"
	assert.Equal(t, []tokenLine{line, told}, w.lines(ctx, t), "the second has the owners and admins told")
	w.silent(ctx, t, token)
}

func TestRotateThatFails(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	acme := w.company(ctx, t, "Acme")
	first, _, err := w.Rotate(ctx, acme)
	require.NoError(t, err)
	row, lines := w.row(ctx, t, acme), w.lines(ctx, t)

	for name, fail := range map[string]struct{ origin, events error }{
		"how it stands cannot be read":     {origin: errTokenTest},
		"the audit line cannot be written": {events: errTokenTest},
	} {
		w.origin.err, w.recorder.err = fail.origin, fail.events
		token, state, err := w.Rotate(ctx, acme)
		require.ErrorIs(t, err, errTokenTest, name)
		assert.Empty(t, token, name)
		assert.Zero(t, state, name)
		assert.Equal(t, row, w.row(ctx, t, acme), "%s: a token nobody was shown is not kept", name)
		assert.Equal(t, lines, w.lines(ctx, t), name)
	}
	assert.True(t, w.takes(ctx, t, acme, first))

	closed, ctx := newTokens(t, tokenNotServed)
	acme = closed.company(ctx, t, "Acme")
	token, state, err := closed.Rotate(ctx, acme)
	saidRefused(t, err, connect.CodeFailedPrecondition, refusal.DirectoryNotServed)
	assert.Empty(t, token)
	assert.Zero(t, state)
	assert.Nil(t, closed.row(ctx, t, acme))
	assert.Empty(t, closed.lines(ctx, t))
}

func TestRevoke(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	storetest.Accounts(ctx, t, w.db, 2)
	acme, beta := w.company(ctx, t, "Acme"), w.company(ctx, t, "Beta")
	var tokens []string
	for _, tenantID := range []string{acme, acme, beta} {
		token, _, err := w.Rotate(ctx, tenantID)
		require.NoError(t, err)
		tokens = append(tokens, token)
	}
	require.NoError(t, w.tokens.SetHold(ctx, acme, 25, "alice", tokenNow))
	w.person(ctx, t, acme, 1, identity.PlaceActive)
	w.person(ctx, t, acme, 2, identity.PlaceActive, tokenWaits)
	before := len(w.lines(ctx, t))

	require.NoError(t, w.Revoke(tokenByStaff(ctx), acme))
	assert.False(t, w.takes(ctx, t, acme, tokens[0]))
	assert.False(t, w.takes(ctx, t, acme, tokens[1]))
	assert.True(t, w.takes(ctx, t, beta, tokens[2]), "another company's stays")
	state, err := w.Directory(ctx, acme)
	require.NoError(t, err)
	assert.Equal(t, 2, state.ActivePeople)
	assert.Equal(t, 1, state.Waiting)
	assert.Equal(t, int32(25), state.HoldAbove)

	line := tokenLine{
		Type: "directory_changed", Actor: "sam", TenantID: acme, Target: acme,
		Details: map[string]any{"what": "token_revoked", "changes": tokenIsAnother},
	}
	told := line
	told.Type = "staff_change"
	assert.Equal(t, []tokenLine{line, told}, w.lines(ctx, t)[before:])
	w.silent(ctx, t, tokens...)

	for name, tenantID := range map[string]string{"the second time": acme, "never had one": w.company(ctx, t, "Gamma")} {
		assert.Equal(t, "Your directory is not connected.",
			saidRefused(t, w.Revoke(ctx, tenantID), connect.CodeNotFound, refusal.DirectoryNoToken), name)
	}
	assert.Len(t, w.lines(ctx, t), before+2, "where nothing changed there is no line")

	closed, ctx := newTokens(t, tokenNotServed)
	saidRefused(t, closed.Revoke(ctx, acme), connect.CodeFailedPrecondition, refusal.DirectoryNotServed)
}

func TestSet(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	storetest.Accounts(ctx, t, w.db, 2)
	acme := w.company(ctx, t, "Acme")
	set := func(c Change) State {
		t.Helper()
		state, err := w.Set(ctx, acme, c)
		require.NoError(t, err)
		kept, err := w.Directory(ctx, acme)
		require.NoError(t, err)
		assert.Equal(t, kept, state, "it answers how the directory stands now")
		return state
	}
	person := func(id string) *identity.DirectoryHuman {
		t.Helper()
		row, err := w.people.ByID(ctx, acme, id)
		require.NoError(t, err)
		require.NotNil(t, row)
		return row
	}

	assert.Zero(t, set(Change{}).HoldAbove)
	assert.Empty(t, w.lines(ctx, t), "nothing was asked")

	assert.Equal(t, int32(25), set(Change{HoldAbove: new(int32(25))}).HoldAbove, "also before there is a token")
	assert.Equal(t, []tokenLine{{
		Type: "directory_changed", Actor: "alice", TenantID: acme, Target: acme,
		Details: map[string]any{"what": "hold_above", "from": float64(0), "to": float64(25), "changes": holdBecame(0, 25)},
	}}, w.lines(ctx, t))
	set(Change{HoldAbove: new(int32(25))})
	assert.Len(t, w.lines(ctx, t), 1, "the number it has already writes no line")

	assert.Equal(t, int32(30), set(Change{HoldAbove: new(int32(30)), LetGo: true}).HoldAbove)
	assert.Equal(t, []any{"hold_above", "hold_above"}, w.whats(ctx, t), "nobody waited")

	// Neither has a place any more, so what is left of what the directory asked is that they wait.
	goes, stays := w.person(ctx, t, acme, 1, "", tokenWaits), w.person(ctx, t, acme, 2, "", tokenWaits)
	assert.Equal(t, 2, set(Change{}).Waiting)
	for name, c := range map[string]Change{
		"below zero":            {HoldAbove: new(int32(-1)), LetGo: true},
		"to let go and to keep": {HoldAbove: new(int32(40)), LetGo: true, Drop: true},
	} {
		state, err := w.Set(ctx, acme, c)
		require.Error(t, err, name)
		assert.Zero(t, state, name)
		assert.Equal(t, 2, set(Change{}).Waiting, name)
		assert.Equal(t, int32(30), set(Change{}).HoldAbove, name)
	}
	assert.Len(t, w.lines(ctx, t), 2, "a refused change writes nothing")

	w.clock.Add(1)
	assert.Zero(t, set(Change{HoldAbove: new(int32(0)), Drop: true}).Waiting)
	assert.True(t, person(goes).Active, "the directory has to ask again")
	assert.True(t, person(stays).Active)
	assert.Equal(t, []any{"hold_above", "hold_above", "hold_above", "kept"}, w.whats(ctx, t))

	was := person(goes)
	waits := *was
	tokenWaits(&waits)
	changed, err := w.people.Change(ctx, *was, waits)
	require.NoError(t, err)
	require.True(t, changed)
	assert.Zero(t, set(Change{LetGo: true}).Waiting)
	assert.False(t, person(goes).Active)
	assert.True(t, person(stays).Active)
	assert.Equal(t, []any{"hold_above", "hold_above", "hold_above", "kept", "let_go"}, w.whats(ctx, t))

	closed, ctx := newTokens(t, tokenNotServed)
	state, err := closed.Set(ctx, acme, Change{HoldAbove: new(int32(1))})
	saidRefused(t, err, connect.CodeFailedPrecondition, refusal.DirectoryNotServed)
	assert.Zero(t, state)
}

func TestSetCutShort(t *testing.T) {
	t.Parallel()
	cut := &storetest.Cut{}
	db, ctx := storetest.New(t, cut.Into)
	w, ctx := newTokensOn(ctx, t, db)
	storetest.Accounts(ctx, t, db, 1)
	acme := w.company(ctx, t, "Acme")
	w.person(ctx, t, acme, 1, "", tokenWaits)
	change := Change{HoldAbove: new(int32(25)), LetGo: true}

	cut.When(func(sql string) storetest.Fate {
		if strings.Contains(sql, "FROM directory_people") {
			return storetest.Lost
		}
		return storetest.Answered
	})
	_, err := w.Set(ctx, acme, change)
	require.Error(t, err)
	cut.When(nil)
	state, err := w.Directory(ctx, acme)
	require.NoError(t, err)
	assert.Equal(t, int32(25), state.HoldAbove, "the number is kept when letting go fails")
	assert.Equal(t, 1, state.Waiting)

	state, err = w.Set(ctx, acme, change)
	require.NoError(t, err)
	assert.Zero(t, state.Waiting, "the same call does what was left to do")
	assert.Equal(t, []any{"hold_above", "let_go"}, w.whats(ctx, t))
}

func TestCheckChange(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]Change{
		"nothing": {}, "a number": {HoldAbove: new(int32(1))}, "zero, which is the project's number": {HoldAbove: new(int32(0))},
		"to let them go": {LetGo: true}, "to keep them": {Drop: true}, "a number and a decision": {HoldAbove: new(int32(5)), LetGo: true},
	} {
		require.NoError(t, checkChange(c), name)
	}
	assert.Equal(t, "The number of people must be zero or more.",
		saidRefused(t, checkChange(Change{HoldAbove: new(int32(-1))}), connect.CodeInvalidArgument, refusal.DirectoryHoldInvalid))
	assert.Equal(t, "Choose either to let them go or to keep them.",
		saidRefused(t, checkChange(Change{LetGo: true, Drop: true}), connect.CodeInvalidArgument, refusal.DirectoryLetGoAndDrop))
}

func TestAudited(t *testing.T) {
	t.Parallel()
	w, ctx := newTokens(t)
	acme := w.company(ctx, t, "Acme")
	details := map[string]any{"from": 1, "to": 2}
	whole := map[string]any{"what": "hold_above", "from": float64(1), "to": float64(2)}
	line := func(kind, actor string) tokenLine {
		return tokenLine{Type: kind, Actor: actor, TenantID: acme, Target: acme, Details: whole}
	}
	var want []tokenLine
	for _, c := range []struct {
		name  string
		ctx   context.Context
		lines []tokenLine
	}{
		{"an owner", ctx, []tokenLine{line("directory_changed", "alice")}},
		{"the product's staff", tokenByStaff(ctx), []tokenLine{line("directory_changed", "sam"), line("staff_change", "sam")}},
		{"the directory itself", tokenBy(ctx, identity.Caller{Credential: "directory"}), []tokenLine{line("directory_changed", "credential:directory")}},
	} {
		require.NoError(t, w.audited(c.ctx, acme, changedHold, details), c.name)
		want = append(want, c.lines...)
		assert.Equal(t, want, w.lines(ctx, t), c.name)
	}
	assert.Equal(t, map[string]any{"from": 1, "to": 2}, details, "what it was given stays as it was")

	require.NoError(t, w.audited(ctx, acme, changedTokenNew, nil))
	assert.Equal(t, map[string]any{"what": "token_rotated"}, w.lines(ctx, t)[len(want)].Details)

	w.recorder.err = errTokenTest
	require.ErrorIs(t, w.audited(ctx, acme, changedTokenNew, nil), errTokenTest)
}
