package event

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/events"
	"github.com/elloloop/identity/pkg/netguard"
)

// A listener gets what it was added for, signed with the secret its project was shown last, until it is deleted. The
// secrets are sealed with the server's own vault here, and the events come over a real connection.
func TestAListenerFromItsFirstDayToItsLast(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	vault := service.NewProjectSecretVault([]byte(strings.Repeat("k", 32)))
	l := newListenerServer(db)
	outside := httptest.NewTLSServer(l.outside)
	t.Cleanup(outside.Close)
	l.seals, l.sender = vault, events.NewHTTPSender(outside.Client())

	// A listener that is there from before this code, as its row was written then.
	const before, secretBefore = "whsub_00112233aabbccdd", "the secret of before"
	project := identity.ProjectOf(ctx).ID
	sealedBefore, err := vault.SealRecordSecret(project, "webhook_subscription:"+before, secretBefore, time.UnixMilli(listenerStart-1))
	require.NoError(t, err)
	_, err = db.Exec(ctx, `
		INSERT INTO project_webhook_subscriptions
			(project_id, id, url, event_types, secret_enc, created_at_ms, secret_set_at_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $6)`,
		project, before, outside.URL+"/before", []string{"domain.removed"}, sealedBefore, listenerStart-1)
	require.NoError(t, err)

	// One is added for two types. It gets those and no other, and the one from before gets its own.
	listener, first := l.add(ctx, t, outside.URL+"/new", "member.joined", "address.given")
	assert.Equal(t, []string{before, listener.ID}, listenerIDs(ctx, t, l.Service))
	ids := l.happens(ctx, t, "member.joined", "domain.removed", "address.given")
	require.Equal(t, 3, l.sends(ctx, t))
	l.outside.signedWith(t, "/new", first, ids[0], ids[2])
	l.outside.signedWith(t, "/before", secretBefore, ids[1])

	// It gets a new secret while an event waits for it. That one and the next are signed with the new secret.
	l.outside.goesDown(true)
	waited := l.happens(ctx, t, "member.joined")
	require.Equal(t, 1, l.sends(ctx, t))
	l.outside.goesDown(false)
	l.outside.forget()
	_, second, err := l.RotateListenerSecret(ctx, listener.ID, false)
	require.NoError(t, err)
	next := l.happens(ctx, t, "address.given")
	require.Equal(t, 2, l.sends(ctx, t))
	l.outside.signedWith(t, "/new", second, waited[0], next[0])

	// It is deleted while an event waits for it, and that one goes with it.
	l.outside.forget()
	l.happens(ctx, t, "member.joined")
	require.Equal(t, 1, listenerWaiting(ctx, t, db))
	require.NoError(t, l.RemoveListener(ctx, listener.ID))
	assert.Zero(t, listenerWaiting(ctx, t, db))
	assert.Zero(t, l.sends(ctx, t))
	assert.Empty(t, l.outside.took("/new"))
	assert.Equal(t, []string{before}, listenerIDs(ctx, t, l.Service))

	// There is one place left, and two ask for it at once.
	listenerFill(ctx, t, l, mostListeners-1)
	onceRefused(t, listenerTwoAtOnce(ctx, t, l), connect.CodeResourceExhausted, refusal.ListenersTooMany)
	_, _, err = l.AddListener(ctx, listenerURL(17), nil, false)
	onceRefused(t, err, connect.CodeResourceExhausted, refusal.ListenersTooMany)
	assert.Len(t, listenerIDs(ctx, t, l.Service), 16)
}

// listenerNames says where hosts lead.
type listenerNames struct {
	mu sync.Mutex
	of map[string][]netip.Addr
}

func (n *listenerNames) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	to, there := n.of[host]
	if !there {
		return nil, errors.New("no such host")
	}
	return to, nil
}

// leads has a host lead to these addresses from now on.
func (n *listenerNames) leads(host string, to ...string) {
	addresses := make([]netip.Addr, len(to))
	for i, address := range to {
		addresses[i] = netip.MustParseAddr(address)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.of[host] = addresses
}

// Nobody gets the server to call its own network by adding a listener there, or learns by trying what is on it. A
// server that would take any such call is running on this machine.
func TestNoListenerInsideTheNetwork(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	l := newListenerServer(db)
	inside := httptest.NewTLSServer(l.outside)
	t.Cleanup(inside.Close)
	_, port, err := net.SplitHostPort(inside.Listener.Addr().String())
	require.NoError(t, err)
	urlAt := func(host string) string { return "https://" + net.JoinHostPort(host, port) + listenerPath }
	names := &listenerNames{of: map[string][]netip.Addr{}}

	// through returns how a server with this policy calls out.
	through := func(policy *netguard.Policy) (*netguard.Dialer, events.Sender) {
		dialer := policy.NewDialer(5 * time.Second).WithResolver(names)
		client := dialer.HTTPClient(10 * time.Second)
		theirs, ok := inside.Client().Transport.(*http.Transport)
		require.True(t, ok)
		ours, ok := client.Transport.(*http.Transport)
		require.True(t, ok)
		ours.TLSClientConfig = theirs.TLSClientConfig.Clone()
		ours.TLSClientConfig.ServerName = "example.com" // The name its certificate is for, whatever host is called.
		t.Cleanup(client.CloseIdleConnections)
		return dialer, events.NewHTTPSender(client)
	}
	l.hosts, l.sender = through(netguard.NewPolicy(nil, nil))

	said := map[string]bool{}
	refused := func(host string) {
		_, _, err := l.AddListener(ctx, urlAt(host), nil, false)
		onceRefused(t, err, connect.CodeInvalidArgument, refusal.ListenerURLUnreachable)
		said[err.Error()] = true
	}
	for i, address := range []string{
		"127.0.0.1", "::1", // loopback
		"10.0.0.5", "172.16.0.5", "192.168.0.5", "fd00::5", "::ffff:10.0.0.5", // private
		"169.254.169.254", "fe80::1", // link-local
		"100.64.0.5", // shared
	} {
		host := "inside-" + strconv.Itoa(i) + ".example.com"
		names.leads(host, address)
		refused(host)
		refused(address)
	}
	names.leads("both.example.com", "93.184.215.14", "10.0.0.5")
	refused("both.example.com")
	refused("nobody.example.com")
	assert.Len(t, said, 1, "one sentence, whatever is there")
	assert.Empty(t, listenerIDs(ctx, t, l.Service))
	assert.Len(t, l.logged.FilterMessage("webhook_endpoint_refused").All(), 22, "a line for each")

	// This one is outside when it is added, and inside when the first event is sent to it.
	names.leads("moves.example.com", "93.184.215.14")
	_, secret := l.add(ctx, t, urlAt("moves.example.com"))
	names.leads("moves.example.com", "127.0.0.1")
	ids := l.happens(ctx, t, "member.joined")
	require.Equal(t, 1, l.sends(ctx, t))
	assert.Empty(t, l.outside.took(listenerPath))
	assert.Equal(t, 1, listenerWaiting(ctx, t, db))
	assert.Len(t, l.logged.FilterMessage("events_delivery_failed").All(), 1)
	for _, entry := range l.logged.All() {
		assert.NotContains(t, fmt.Sprint(entry.Message, entry.ContextMap()), listenerPath)
	}

	// Nothing but the policy kept it from being called: with one that allows this machine, it is.
	_, l.sender = through(netguard.NewPolicy([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, nil))
	require.Equal(t, 1, l.sends(ctx, t))
	l.outside.signedWith(t, listenerPath, secret, ids...)
}
