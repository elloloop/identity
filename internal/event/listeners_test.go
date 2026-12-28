package event

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/netguard"
)

const (
	// listenerStart is when the servers of these tests start.
	listenerStart = int64(1_800_000_000_000)
	// listenerPath is a path that nobody but the listener may read.
	listenerPath = "/hook/token-in-the-path"
)

// listenerServer is a server's events, everything it needs, and the servers of those who listen.
type listenerServer struct {
	*Service
	outside *listenerOutside
	logged  *observer.ObservedLogs
	nowMs   int64
}

// newListenerServer returns a server that sends, has a key, finds every host and lets owners add listeners.
func newListenerServer(db *store.DB, others ...context.Context) *listenerServer {
	core, logged := observer.New(zap.DebugLevel)
	l := &listenerServer{outside: &listenerOutside{calls: map[string][]listenerCall{}}, logged: logged, nowMs: listenerStart}
	l.Service = New(Deps{
		DB:         db,
		Deliveries: store.NewEventDeliveries(db),
		Listeners:  store.NewWebhookSubscriptions(db),
		Audits:     store.NewAuditEvents(db),
		Projects:   listenerProjects{of: others},
		Seals:      listenerSeals{key: true},
		Hosts:      listenerHosts(func(context.Context, string) error { return nil }),
		Owners:     listenerOwners{may: true},
		Sender:     events.NewHTTPSender(&http.Client{Transport: l.outside}),
		Sending:    Sending{On: true, FirstWaitMs: 1000, LongestWaitMs: 1000, EveryMs: 1000, AtOnce: 50},
		Log:        zap.New(core),
	})
	l.now = func() int64 { return l.nowMs }
	return l
}

// add adds a listener as the host's staff do.
func (l *listenerServer) add(ctx context.Context, t *testing.T, url string, types ...string) (Listener, string) {
	t.Helper()
	listener, secret, err := l.AddListener(ctx, url, types, false)
	require.NoError(t, err)
	return listener, secret
}

// happens writes events of these types, each in a transaction of its own, and returns their ids.
func (l *listenerServer) happens(ctx context.Context, t *testing.T, types ...string) []string {
	t.Helper()
	ids := make([]string, len(types))
	for i, eventType := range types {
		ids[i] = identity.NewID()
		require.NoError(t, l.db.InTx(ctx, func(ctx context.Context) error {
			return l.Write(ctx, identity.Event{ID: ids[i], Type: eventType, UserID: "alice", TenantID: "acme"})
		}))
	}
	return ids
}

// sends has the server send what is due, a second after whatever happened last, and says how many it tried.
func (l *listenerServer) sends(ctx context.Context, t *testing.T) int {
	t.Helper()
	l.nowMs += 1000
	n, err := l.Deliver(ctx)
	require.NoError(t, err)
	return n
}

// listenerOutside is the servers of those who listen. It has what each of them took.
type listenerOutside struct {
	mu    sync.Mutex
	down  bool
	calls map[string][]listenerCall
}

type listenerCall struct {
	eventID, signature string
	body               []byte
}

// RoundTrip answers a call that never leaves the test. Calls are kept by their whole URL.
func (o *listenerOutside) RoundTrip(r *http.Request) (*http.Response, error) {
	defer func() { _ = r.Body.Close() }()
	return &http.Response{StatusCode: o.answer(r.URL.String(), r), Body: http.NoBody, Request: r}, nil
}

// ServeHTTP answers a call that came over a connection. Calls are kept by their path.
func (o *listenerOutside) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(o.answer(r.URL.Path, r))
}

func (o *listenerOutside) answer(at string, r *http.Request) int {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return http.StatusBadRequest
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.down {
		return http.StatusServiceUnavailable
	}
	o.calls[at] = append(o.calls[at], listenerCall{
		eventID: r.Header.Get(events.EventIDHeader), signature: r.Header.Get(events.SignatureHeader), body: body,
	})
	return http.StatusOK
}

// goesDown has every listener refuse what it is sent, or take it again.
func (o *listenerOutside) goesDown(down bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.down = down
}

// forget drops what every listener took so far.
func (o *listenerOutside) forget() {
	o.mu.Lock()
	defer o.mu.Unlock()
	clear(o.calls)
}

func (o *listenerOutside) took(at string) []listenerCall {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.calls[at])
}

// signedWith checks that this listener took these events and no other, and all of them signed with secret.
func (o *listenerOutside) signedWith(t *testing.T, at, secret string, eventIDs ...string) {
	t.Helper()
	calls := o.took(at)
	took := make([]string, len(calls))
	for i, call := range calls {
		took[i] = call.eventID
		assert.True(t, events.VerifySignature(secret, call.body, call.signature), "event %d has another signature", i)
	}
	assert.ElementsMatch(t, eventIDs, took)
}

// listenerProjects are the projects of a server beside the one a call is for.
type listenerProjects struct {
	identity.Projects
	of []context.Context
}

var errListenerNoProject = errors.New("no such project")

func (p listenerProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	for _, one := range p.of {
		if project := identity.ProjectOf(one); project.ID == projectID {
			return identity.WithProject(ctx, project), nil
		}
	}
	return nil, errListenerNoProject
}

// listenerSeals seals a secret with nothing but its project and its binding, turned into a text that has it nowhere.
type listenerSeals struct{ key bool }

func (s listenerSeals) HasKey() bool { return s.key }

func (listenerSeals) SealRecordSecret(projectID, binding, value string, _ time.Time) (string, error) {
	return hex.EncodeToString([]byte(projectID + "|" + binding + "|" + value)), nil
}

func (listenerSeals) OpenRecordSecret(projectID, binding, ciphertext string) (string, error) {
	plain, err := hex.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}
	value, ok := strings.CutPrefix(string(plain), projectID+"|"+binding+"|")
	if !ok {
		return "", errors.New("it does not open")
	}
	return value, nil
}

type listenerHosts func(ctx context.Context, host string) error

func (h listenerHosts) CheckHost(ctx context.Context, host string) error { return h(ctx, host) }

// listenerOwners says what a project lets its owners do.
type listenerOwners struct {
	may bool
	err error
}

func (o listenerOwners) MayAddListeners(context.Context) (bool, error) { return o.may, o.err }

// listenerLine is a line of the audit list.
type listenerLine struct {
	EventType string `db:"event_type"`
	Actor     string `db:"actor"`
	Target    string `db:"target"`
	Success   bool   `db:"success"`
	Details   string `db:"details"`
}

// listenerLines are the lines of the project of ctx, in no order.
func listenerLines(ctx context.Context, t *testing.T, db *store.DB) []listenerLine {
	t.Helper()
	rows, err := db.Query(ctx, `
		SELECT event_type, actor, target, success, details::text AS details FROM audit_events WHERE project_id = $1`,
		identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	lines, err := pgx.CollectRows(rows, pgx.RowToStructByName[listenerLine])
	require.NoError(t, err)
	return lines
}

// listenerWaiting is how many deliveries the project of ctx still has to make.
func listenerWaiting(ctx context.Context, t *testing.T, db *store.DB) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRow(ctx, `SELECT count(*) FROM event_deliveries WHERE project_id = $1 AND delivered_at_ms = 0`,
		identity.ProjectOf(ctx).ID).Scan(&n))
	return n
}

// listenerIDs are the ids of the listeners of the project of ctx, the oldest first.
func listenerIDs(ctx context.Context, t *testing.T, s *Service) []string {
	t.Helper()
	list, err := s.Listeners(ctx)
	require.NoError(t, err)
	ids := make([]string, len(list))
	for i, listener := range list {
		ids[i] = listener.ID
	}
	return ids
}

func listenerURL(n int) string {
	return "https://" + strconv.Itoa(n) + ".example.com" + listenerPath
}

// listenerFill adds listeners until the project of ctx has n.
func listenerFill(ctx context.Context, t *testing.T, l *listenerServer, n int) {
	t.Helper()
	for i := len(listenerIDs(ctx, t, l.Service)); i < n; i++ {
		l.add(ctx, t, listenerURL(i))
	}
}

func TestServiceAddListener(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)

	t.Run("it gets the next event, signed with the secret given", func(t *testing.T) {
		t.Parallel()
		ctx := onceBy(storetest.Project(t, db), "alice", "AdminCreateWebhookSubscription")
		l := newListenerServer(db)
		url := listenerURL(1) + "?key=1"
		listener, secret := l.add(ctx, t, " "+url+"\n", "member.suspended", "member.joined")

		assert.Regexp(t, regexp.MustCompile(`^whs_[a-z2-7]{26}$`), listener.ID)
		assert.Regexp(t, regexp.MustCompile(`^whsec_[A-Z2-7]{52}$`), secret)
		assert.Equal(t, Listener{
			ID: listener.ID, URL: url, EventTypes: []string{"member.joined", "member.suspended"},
			CreatedAtMs: listenerStart, SecretSetAtMs: listenerStart,
		}, listener)
		list, err := l.Listeners(ctx)
		require.NoError(t, err)
		assert.Equal(t, []Listener{listener}, list, "what is kept is what was answered")

		ids := l.happens(ctx, t, "member.joined", "address.given")
		assert.Equal(t, 1, l.sends(ctx, t))
		l.outside.signedWith(t, url, secret, ids[0])

		lines := listenerLines(ctx, t, db)
		require.Len(t, lines, 1)
		assert.JSONEq(t, `{"event_types": ["member.joined", "member.suspended"]}`, lines[0].Details)
		lines[0].Details = ""
		assert.Equal(t, listenerLine{
			EventType: "webhook_subscription_created", Actor: "alice", Target: listener.ID, Success: true,
		}, lines[0])
	})

	t.Run("two have ids and secrets of their own", func(t *testing.T) {
		t.Parallel()
		ctx, l := storetest.Project(t, db), newListenerServer(db)
		one, oneSecret := l.add(ctx, t, listenerURL(1))
		two, twoSecret := l.add(ctx, t, listenerURL(1))
		assert.NotEqual(t, one.ID, two.ID, "the same URL may be there twice")
		assert.NotEqual(t, oneSecret, twoSecret)
	})

	t.Run("one that names no type gets every type", func(t *testing.T) {
		t.Parallel()
		ctx, l := storetest.Project(t, db), newListenerServer(db)
		listener, secret := l.add(ctx, t, listenerURL(1))
		assert.Empty(t, listener.EventTypes)
		ids := l.happens(ctx, t, "member.joined", "address.given", "domain.removed")
		l.sends(ctx, t)
		l.outside.signedWith(t, listenerURL(1), secret, ids...)
	})

	t.Run("the host is asked about outside a transaction, and not for long", func(t *testing.T) {
		t.Parallel()
		ctx, l := storetest.Project(t, db), newListenerServer(db)
		var asked []string
		l.hosts = listenerHosts(func(ctx context.Context, host string) error {
			asked = append(asked, host)
			assert.False(t, store.Inside(ctx))
			until, ends := ctx.Deadline()
			assert.True(t, ends)
			assert.LessOrEqual(t, time.Until(until), hostTimeoutSec*time.Second)
			return nil
		})
		l.add(ctx, t, "https://example.com:8443/hook")
		assert.Equal(t, []string{"example.com"}, asked)
	})

	for name, test := range map[string]struct {
		url     string
		types   []string
		byOwner bool
		change  func(l *listenerServer)
		code    connect.Code
		reason  refusal.Reason
	}{
		"a type that does not exist": {
			types: []string{"member.joined", "member.danced"}, code: connect.CodeInvalidArgument, reason: refusal.ListenerEventUnknown,
		},
		"a URL that is none": {
			url: "http://example.com" + listenerPath, code: connect.CodeInvalidArgument, reason: refusal.ListenerURLInvalid,
		},
		"a host with a private address": {
			url: "https://10.0.0.5" + listenerPath, code: connect.CodeInvalidArgument, reason: refusal.ListenerURLUnreachable,
			change: func(l *listenerServer) { l.hosts = netguard.NewPolicy(nil, nil).NewDialer(time.Second) },
		},
		"a host that nobody knows": {
			code: connect.CodeInvalidArgument, reason: refusal.ListenerURLUnreachable,
			change: func(l *listenerServer) {
				l.hosts = listenerHosts(func(context.Context, string) error { return errors.New("no such host") })
			},
		},
		"sending is off": {
			code: connect.CodeFailedPrecondition, reason: refusal.ListenersOff,
			change: func(l *listenerServer) { l.sending.On = false },
		},
		"an owner, whose project does not let them": {
			byOwner: true, code: connect.CodePermissionDenied, reason: refusal.ListenersOff,
			change: func(l *listenerServer) { l.owners = listenerOwners{} },
		},
		"the server has no key": {
			code: connect.CodeFailedPrecondition, reason: refusal.ListenerSecretKeyAbsent,
			change: func(l *listenerServer) { l.seals = listenerSeals{} },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, l := storetest.Project(t, db), newListenerServer(db)
			if test.change != nil {
				test.change(l)
			}
			if test.url == "" {
				test.url = listenerURL(1)
			}
			listener, secret, err := l.AddListener(ctx, test.url, test.types, test.byOwner)
			onceRefused(t, err, test.code, test.reason)
			assert.NotContains(t, err.Error(), listenerPath)
			assert.Zero(t, listener)
			assert.Empty(t, secret)
			l.sending.On = true
			assert.Empty(t, listenerIDs(ctx, t, l.Service))
			assert.Empty(t, listenerLines(ctx, t, db))
			for _, entry := range l.logged.All() {
				assert.NotContains(t, fmt.Sprint(entry.Message, entry.ContextMap()), listenerPath)
			}
		})
	}

	t.Run("the log says which hosts are inside the network, and the answer does not", func(t *testing.T) {
		t.Parallel()
		ctx, l := storetest.Project(t, db), newListenerServer(db)
		said := map[string]bool{}
		for _, check := range []error{netguard.ErrBlocked, errors.New("no such host")} {
			l.hosts = listenerHosts(func(context.Context, string) error { return check })
			_, _, err := l.AddListener(ctx, listenerURL(1), nil, false)
			require.Error(t, err)
			said[err.Error()] = true
		}
		assert.Len(t, said, 1)
		var blocked []any
		for _, entry := range l.logged.FilterMessage("webhook_endpoint_refused").All() {
			assert.Equal(t, identity.ProjectOf(ctx).ID, entry.ContextMap()["project_id"])
			blocked = append(blocked, entry.ContextMap()["blocked"])
		}
		assert.Equal(t, []any{true, false}, blocked)
	})

	t.Run("whoever called has left before the host answered", func(t *testing.T) {
		t.Parallel()
		project, l := storetest.Project(t, db), newListenerServer(db)
		ctx, leave := context.WithCancel(project)
		defer leave()
		l.hosts = listenerHosts(func(ctx context.Context, _ string) error {
			leave()
			return ctx.Err()
		})
		_, _, err := l.AddListener(ctx, listenerURL(1), nil, false)
		require.ErrorIs(t, err, context.Canceled)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused, "it says nothing of the host")
	})

	t.Run("the host's staff may where owners may not", func(t *testing.T) {
		t.Parallel()
		ctx, l := storetest.Project(t, db), newListenerServer(db)
		l.owners = listenerOwners{}
		listener, _ := l.add(ctx, t, listenerURL(1))
		assert.Equal(t, []string{listener.ID}, listenerIDs(ctx, t, l.Service))
	})

	t.Run("the 17th", func(t *testing.T) {
		t.Parallel()
		ctx, l := storetest.Project(t, db), newListenerServer(db)
		listenerFill(ctx, t, l, mostListeners)
		before := listenerIDs(ctx, t, l.Service)
		require.Len(t, before, 16)
		_, _, err := l.AddListener(ctx, listenerURL(17), nil, true)
		onceRefused(t, err, connect.CodeResourceExhausted, refusal.ListenersTooMany)
		assert.Equal(t, before, listenerIDs(ctx, t, l.Service))
		assert.Len(t, listenerLines(ctx, t, db), 16, "one that was refused has no line")
	})

	t.Run("two at once for the 16th place", func(t *testing.T) {
		t.Parallel()
		ctx, l := storetest.Project(t, db), newListenerServer(db)
		listenerFill(ctx, t, l, mostListeners-1)
		refused := listenerTwoAtOnce(ctx, t, l)
		onceRefused(t, refused, connect.CodeResourceExhausted, refusal.ListenersTooMany)
		assert.Len(t, listenerIDs(ctx, t, l.Service), mostListeners)
	})
}

// listenerTwoAtOnce adds two listeners at once, checks that one of them is added, and returns the error of the other.
// Both have passed every check that comes before the transaction when the first of them begins it.
func listenerTwoAtOnce(ctx context.Context, t *testing.T, l *listenerServer) error {
	t.Helper()
	var here sync.WaitGroup
	here.Add(2)
	hosts := l.hosts
	defer func() { l.hosts = hosts }()
	l.hosts = listenerHosts(func(context.Context, string) error {
		here.Done()
		here.Wait()
		return nil
	})
	var errs [2]error
	var both sync.WaitGroup
	for i := range errs {
		both.Go(func() { _, _, errs[i] = l.AddListener(ctx, listenerURL(100+i), nil, false) })
	}
	both.Wait()
	if errs[0] != nil {
		require.NoError(t, errs[1])
		return errs[0]
	}
	require.Error(t, errs[1], "both were added")
	return errs[1]
}

func TestServiceRemoveListener(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)

	t.Run("gone, and what waited for it is not sent", func(t *testing.T) {
		t.Parallel()
		ctx := onceBy(storetest.Project(t, db), "alice", "AdminDeleteWebhookSubscription")
		l := newListenerServer(db)
		gone, _ := l.add(ctx, t, listenerURL(1))
		stays, secret := l.add(ctx, t, listenerURL(2))
		ids := l.happens(ctx, t, "member.joined", "address.given")
		require.Equal(t, 4, listenerWaiting(ctx, t, db))

		require.NoError(t, l.RemoveListener(ctx, gone.ID))
		assert.Equal(t, []string{stays.ID}, listenerIDs(ctx, t, l.Service))
		assert.Equal(t, 2, listenerWaiting(ctx, t, db))
		assert.Equal(t, 2, l.sends(ctx, t))
		assert.Empty(t, l.outside.took(listenerURL(1)))
		l.outside.signedWith(t, listenerURL(2), secret, ids...)
		assert.Contains(t, listenerLines(ctx, t, db), listenerLine{
			EventType: "webhook_subscription_deleted", Actor: "alice", Target: gone.ID, Success: true, Details: "{}",
		})

		lines := len(listenerLines(ctx, t, db))
		onceRefused(t, l.RemoveListener(ctx, gone.ID), connect.CodeNotFound, refusal.ListenerUnknown)
		assert.Len(t, listenerLines(ctx, t, db), lines, "the second time nothing was deleted")
	})

	t.Run("another project's", func(t *testing.T) {
		t.Parallel()
		ctx, l := storetest.Project(t, db), newListenerServer(db)
		listener, _ := l.add(ctx, t, listenerURL(1))
		l.happens(ctx, t, "member.joined")
		elsewhere := storetest.Project(t, db)
		onceRefused(t, l.RemoveListener(elsewhere, listener.ID), connect.CodeNotFound, refusal.ListenerUnknown)
		assert.Equal(t, []string{listener.ID}, listenerIDs(ctx, t, l.Service))
		assert.Equal(t, 1, listenerWaiting(ctx, t, db))
	})

	t.Run("where no listener can be added any more", func(t *testing.T) {
		t.Parallel()
		ctx, l := storetest.Project(t, db), newListenerServer(db)
		listener, _ := l.add(ctx, t, listenerURL(1))
		l.happens(ctx, t, "member.joined")
		l.sending.On, l.owners, l.seals = false, listenerOwners{}, listenerSeals{}
		require.NoError(t, l.RemoveListener(ctx, listener.ID))
		assert.Empty(t, listenerIDs(ctx, t, l.Service))
		assert.Zero(t, listenerWaiting(ctx, t, db))
	})
}

func TestServiceListeners(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	l := newListenerServer(db)

	none, err := l.Listeners(ctx)
	require.NoError(t, err)
	assert.Empty(t, none)

	first, secret := l.add(ctx, t, listenerURL(1), "member.joined")
	l.nowMs++
	second, _ := l.add(ctx, t, listenerURL(2))
	l.add(storetest.Project(t, db), t, listenerURL(3))

	list, err := l.Listeners(ctx)
	require.NoError(t, err)
	assert.Equal(t, []Listener{first, second}, list, "the oldest first, and none of another project")

	sealed, err := l.seals.SealRecordSecret(identity.ProjectOf(ctx).ID, bindingOf(first.ID), secret, time.Time{})
	require.NoError(t, err)
	seen, err := json.Marshal(list)
	require.NoError(t, err)
	assert.NotContains(t, string(seen), secret)
	assert.NotContains(t, string(seen), sealed)
}

func TestServiceRotateListenerSecret(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)

	t.Run("the next event has the new signature, and one that waited has it too", func(t *testing.T) {
		t.Parallel()
		ctx := onceBy(storetest.Project(t, db), "alice", "AdminRotateWebhookSubscriptionSecret")
		l := newListenerServer(db)
		listener, first := l.add(ctx, t, listenerURL(1))
		beside, untouched := l.add(ctx, t, listenerURL(2))
		waited := l.happens(ctx, t, "member.joined")
		l.outside.goesDown(true)
		require.Equal(t, 2, l.sends(ctx, t))
		l.outside.goesDown(false)

		rotated, second, err := l.RotateListenerSecret(ctx, listener.ID, true)
		require.NoError(t, err)
		assert.NotEqual(t, first, second)
		assert.Regexp(t, regexp.MustCompile(`^whsec_[A-Z2-7]{52}$`), second)
		want := listener
		want.SecretSetAtMs = l.nowMs
		assert.Equal(t, want, rotated)
		assert.ElementsMatch(t, []string{listener.ID, beside.ID}, listenerIDs(ctx, t, l.Service), "it is the listener it was")

		next := l.happens(ctx, t, "address.given")
		require.Equal(t, 4, l.sends(ctx, t))
		l.outside.signedWith(t, listenerURL(1), second, waited[0], next[0])
		l.outside.signedWith(t, listenerURL(2), untouched, waited[0], next[0])
		assert.Contains(t, listenerLines(ctx, t, db), listenerLine{
			EventType: "webhook_subscription_secret_rotated", Actor: "alice", Target: listener.ID, Success: true, Details: "{}",
		})
	})

	for name, test := range map[string]struct {
		elsewhere, byOwner bool
		change             func(l *listenerServer)
		code               connect.Code
		reason             refusal.Reason
	}{
		"another project's": {elsewhere: true, code: connect.CodeNotFound, reason: refusal.ListenerUnknown},
		"the server has no key": {
			code: connect.CodeFailedPrecondition, reason: refusal.ListenerSecretKeyAbsent,
			change: func(l *listenerServer) { l.seals = listenerSeals{} },
		},
		"an owner, whose project does not let them": {
			byOwner: true, code: connect.CodePermissionDenied, reason: refusal.ListenersOff,
			change: func(l *listenerServer) { l.owners = listenerOwners{} },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, l := storetest.Project(t, db), newListenerServer(db)
			listener, secret := l.add(ctx, t, listenerURL(1))
			by := ctx
			if test.elsewhere {
				by = storetest.Project(t, db)
			}
			if test.change != nil {
				test.change(l)
			}
			got, rotated, err := l.RotateListenerSecret(by, listener.ID, test.byOwner)
			onceRefused(t, err, test.code, test.reason)
			assert.Zero(t, got)
			assert.Empty(t, rotated)

			l.seals = listenerSeals{key: true}
			ids := l.happens(ctx, t, "member.joined")
			l.sends(ctx, t)
			l.outside.signedWith(t, listenerURL(1), secret, ids...)
			assert.Len(t, listenerLines(ctx, t, db), 1, "the line of adding it, and none of a new secret")
		})
	}
}

func TestServiceImportListeners(t *testing.T) {
	t.Parallel()
	db, _ := storetest.New(t)
	// listed is a listener as the server's settings have it.
	listed := func(n int, types ...events.EventType) events.Subscription {
		return events.Subscription{URL: listenerURL(n), Secret: "secret of " + strconv.Itoa(n), EventTypes: types}
	}

	t.Run("two, which keep their secrets", func(t *testing.T) {
		t.Parallel()
		ctx, l := storetest.Project(t, db), newListenerServer(db)
		n, err := l.ImportListeners(ctx, []events.Subscription{listed(1), listed(2, events.EventUserCreated)})
		require.NoError(t, err)
		assert.Equal(t, 2, n)

		idOf := func(url string) string {
			digest := sha256.Sum256([]byte(identity.ProjectOf(ctx).ID + "\n" + url))
			return "whsub_" + hex.EncodeToString(digest[:])[:16]
		}
		list, err := l.Listeners(ctx)
		require.NoError(t, err)
		assert.ElementsMatch(t, []Listener{
			{
				ID: idOf(listenerURL(1)), URL: listenerURL(1), EventTypes: []string{},
				CreatedAtMs: listenerStart, SecretSetAtMs: listenerStart,
			},
			{
				ID: idOf(listenerURL(2)), URL: listenerURL(2), EventTypes: []string{"user.created"},
				CreatedAtMs: listenerStart, SecretSetAtMs: listenerStart,
			},
		}, list)
		assert.ElementsMatch(t, []listenerLine{
			{
				EventType: "webhook_subscriptions_imported", Actor: "system", Target: idOf(listenerURL(1)), Success: true,
				Details: `{"event_types": []}`,
			},
			{
				EventType: "webhook_subscriptions_imported", Actor: "system", Target: idOf(listenerURL(2)), Success: true,
				Details: `{"event_types": ["user.created"]}`,
			},
		}, listenerLines(ctx, t, db))

		ids := l.happens(ctx, t, "member.joined")
		require.Equal(t, 1, l.sends(ctx, t))
		l.outside.signedWith(t, listenerURL(1), "secret of 1", ids...)
	})

	t.Run("again, it adds none and changes none", func(t *testing.T) {
		t.Parallel()
		ctx, l := storetest.Project(t, db), newListenerServer(db)
		_, err := l.ImportListeners(ctx, []events.Subscription{listed(1)})
		require.NoError(t, err)
		before, err := l.Listeners(ctx)
		require.NoError(t, err)

		l.nowMs++
		other := listed(1, events.EventUserDeleted)
		other.Secret = "another"
		n, err := l.ImportListeners(ctx, []events.Subscription{other, other})
		require.NoError(t, err)
		assert.Zero(t, n)
		after, err := l.Listeners(ctx)
		require.NoError(t, err)
		assert.Equal(t, before, after)
		assert.Len(t, listenerLines(ctx, t, db), 1)
		ids := l.happens(ctx, t, "member.joined")
		l.sends(ctx, t)
		l.outside.signedWith(t, listenerURL(1), "secret of 1", ids...)
	})

	t.Run("one is there already, and the project is full", func(t *testing.T) {
		t.Parallel()
		ctx, l := storetest.Project(t, db), newListenerServer(db)
		_, err := l.ImportListeners(ctx, []events.Subscription{listed(1)})
		require.NoError(t, err)
		listenerFill(ctx, t, l, mostListeners)
		n, err := l.ImportListeners(ctx, []events.Subscription{listed(1)})
		require.NoError(t, err)
		assert.Zero(t, n)
	})

	t.Run("one that names its project goes there", func(t *testing.T) {
		t.Parallel()
		ctx, elsewhere := storetest.Project(t, db), storetest.Project(t, db)
		l := newListenerServer(db, elsewhere)
		here, there := listed(1), listed(1)
		here.ProjectID, there.ProjectID = identity.ProjectOf(ctx).ID, identity.ProjectOf(elsewhere).ID
		there.Secret = "the other project's"
		n, err := l.ImportListeners(ctx, []events.Subscription{here, there})
		require.NoError(t, err)
		assert.Equal(t, 2, n)
		one, two := listenerIDs(ctx, t, l.Service), listenerIDs(elsewhere, t, l.Service)
		assert.Len(t, one, 1)
		assert.Len(t, two, 1)
		assert.NotEqual(t, one, two)
		ids := l.happens(elsewhere, t, "member.joined")
		l.sends(elsewhere, t)
		l.outside.signedWith(t, listenerURL(1), "the other project's", ids...)
	})

	t.Run("none, on a server without a key", func(t *testing.T) {
		t.Parallel()
		l := newListenerServer(db)
		l.seals = listenerSeals{}
		n, err := l.ImportListeners(storetest.Project(t, db), nil)
		require.NoError(t, err)
		assert.Zero(t, n)
	})

	most := make([]events.Subscription, mostListeners+1)
	for i := range most {
		most[i] = listed(i)
	}
	unknown, plain := listed(2), listed(2)
	unknown.ProjectID = "nobody"
	plain.URL = "http://example.com" + listenerPath
	for name, test := range map[string]struct {
		list  []events.Subscription
		noKey bool
		says  []string
	}{
		"no key": {
			list: []events.Subscription{listed(1)}, noKey: true,
			says: []string{"GATEWAY_WEBHOOK_SUBSCRIPTIONS", "GATEWAY_PROJECT_SECRETS_KEY"},
		},
		"a URL that is none": {
			list: []events.Subscription{listed(1), plain}, says: []string{"GATEWAY_WEBHOOK_SUBSCRIPTIONS[1]", "https://"},
		},
		"a type that does not exist": {
			list: []events.Subscription{listed(1), listed(2, "member.danced")},
			says: []string{"GATEWAY_WEBHOOK_SUBSCRIPTIONS[1]", "member.danced"},
		},
		"a project that does not exist": {
			list: []events.Subscription{listed(1), unknown}, says: []string{"GATEWAY_WEBHOOK_SUBSCRIPTIONS[1]", "nobody"},
		},
		"more than a project may have": {
			list: most, says: []string{"GATEWAY_WEBHOOK_SUBSCRIPTIONS[16]", "16 listeners"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, l := storetest.Project(t, db), newListenerServer(db)
			l.seals = listenerSeals{key: !test.noKey}
			var n int
			err := db.InTx(ctx, func(ctx context.Context) error {
				var err error
				n, err = l.ImportListeners(ctx, test.list)
				return err
			})
			require.Error(t, err)
			assert.Zero(t, n)
			for _, word := range test.says {
				assert.ErrorContains(t, err, word)
			}
			assert.NotContains(t, err.Error(), listenerPath)
			assert.NotContains(t, err.Error(), "secret of")
			assert.Empty(t, listenerIDs(ctx, t, l.Service), "the transaction it was called in keeps none of them")
			assert.Empty(t, listenerLines(ctx, t, db))
		})
	}
}

func TestServiceMayAdd(t *testing.T) {
	t.Parallel()
	errOwners := errors.New("the project cannot be read")
	for name, test := range map[string]struct {
		off, noKey, byOwner bool
		owners              listenerOwners
		code                connect.Code
		reason              refusal.Reason
		err                 error
	}{
		"an owner may":     {byOwner: true, owners: listenerOwners{may: true}},
		"the host's staff": {owners: listenerOwners{err: errOwners}},
		"sending is off":   {off: true, noKey: true, byOwner: true, code: connect.CodeFailedPrecondition, reason: refusal.ListenersOff},
		"owners may not":   {noKey: true, byOwner: true, code: connect.CodePermissionDenied, reason: refusal.ListenersOff},
		"owners are asked": {noKey: true, byOwner: true, owners: listenerOwners{err: errOwners}, err: errOwners},
		"an owner, no key": {
			noKey: true, byOwner: true, owners: listenerOwners{may: true},
			code: connect.CodeFailedPrecondition, reason: refusal.ListenerSecretKeyAbsent,
		},
		"the staff, no key": {
			noKey: true, owners: listenerOwners{err: errOwners},
			code: connect.CodeFailedPrecondition, reason: refusal.ListenerSecretKeyAbsent,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := New(Deps{Seals: listenerSeals{key: !test.noKey}, Owners: test.owners, Sending: Sending{On: !test.off}, Log: zap.NewNop()})
			err := s.mayAdd(t.Context(), test.byOwner)
			switch {
			case test.err != nil:
				require.ErrorIs(t, err, test.err)
			case test.reason != "":
				onceRefused(t, err, test.code, test.reason)
			default:
				require.NoError(t, err)
			}
		})
	}
}

func TestURLOf(t *testing.T) {
	t.Parallel()
	const start = "https://example.com/"
	longest := start + strings.Repeat("a", longestURL-len(start))

	for name, test := range map[string]struct{ url, kept, host string }{
		"right":                      {start + "hook?key=1", start + "hook?key=1", "example.com"},
		"with room around it":        {"\t" + start + "hook \n", start + "hook", "example.com"},
		"a port":                     {"https://example.com:8443/hook", "https://example.com:8443/hook", "example.com"},
		"the longest":                {longest, longest, "example.com"},
		"inside the network":         {"https://10.0.0.5/hook", "https://10.0.0.5/hook", "10.0.0.5"},
		"inside the network, by six": {"https://[::1]:8443/hook", "https://[::1]:8443/hook", "::1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			kept, host, err := urlOf(test.url)
			require.NoError(t, err)
			assert.Equal(t, test.kept, kept)
			assert.Equal(t, test.host, host)
		})
	}

	for name, url := range map[string]string{
		"none":                "",
		"only room":           " \n",
		"plain":               "http://example.com" + listenerPath,
		"no scheme":           "example.com" + listenerPath,
		"no host":             "https://" + listenerPath,
		"a user in it":        "https://alice:battery@example.com" + listenerPath,
		"a fragment":          start + "hook#battery",
		"an empty fragment":   start + "hook#",
		"a port that is none": "https://example.com:99999" + listenerPath,
		"no URL":              "https://example.com/%zz" + listenerPath,
		"2049 bytes":          longest + "a",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			kept, host, err := urlOf(url)
			onceRefused(t, err, connect.CodeInvalidArgument, refusal.ListenerURLInvalid)
			assert.NotContains(t, err.Error(), listenerPath)
			assert.NotContains(t, err.Error(), "battery")
			assert.Empty(t, kept)
			assert.Empty(t, host)
		})
	}
}

func TestTypesOf(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ asked, kept []string }{
		"none is all, and no null in the table": {nil, []string{}},
		"in order":                              {[]string{"member.removed", "address.given"}, []string{"address.given", "member.removed"}},
		"one of before":                         {[]string{"user.created"}, []string{"user.created"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			asked := slices.Clone(test.asked)
			kept, err := typesOf(test.asked)
			require.NoError(t, err)
			assert.Equal(t, test.kept, kept)
			assert.Equal(t, asked, test.asked, "the caller's list stays as it was")
		})
	}
	for name, asked := range map[string][]string{
		"one twice":               {"member.joined", "address.given", "member.joined"},
		"one that does not exist": {"member.joined", "member.danced"},
		"an empty one":            {""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			kept, err := typesOf(asked)
			onceRefused(t, err, connect.CodeInvalidArgument, refusal.ListenerEventUnknown)
			assert.Nil(t, kept)
		})
	}
}
