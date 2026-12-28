package connect

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	identityconnect "github.com/elloloop/identity/gen/go/identity/v1/identityv1connect"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/nonhuman"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/pkg/jwt"
)

const (
	// nonHumanCallsMark is in every token and in every request id, which nobody may ever read anywhere.
	nonHumanCallsMark   = "in-secret-"
	nonHumanCallsMinute = int64(60 * 1000)
)

// nonHumanCallsWorld is a server with its gate in front of the calls about non-human identities, asked over HTTP and in
// JSON as an app asks it. Its product has alice, who is an admin of it, with the identity Reports, and bob, a member.
// Olivia owns the product in the console, and oscar is one of the server's operators. "nobody" has a token of bob's account
// that no session is behind, and may do nothing at all.
//
// Requests and answers are written with names for what is another in each world, such as <alice> and <reports>.
type nonHumanCallsWorld struct {
	*gateCallsWorld
	b    *nonHumanCallsBench
	url  string
	http *http.Client
	// key is the key of Reports, and next the public one it rotates to.
	key  nonHumanCallsKey
	next []byte
	// names has what stands behind each name, and callers the token of each caller.
	names   map[string]string
	callers map[string]string
}

func newNonHumanCallsWorld(t *testing.T, b *nonHumanCallsBench) *nonHumanCallsWorld {
	t.Helper()
	w := &nonHumanCallsWorld{gateCallsWorld: newGateCallsWorld(t, b.db), b: b, callers: map[string]string{}}
	w.product = nonHumanCallsServed(w.product)
	w.settles(t)
	w.starts(t)
	return w
}

// starts starts the server.
func (w *nonHumanCallsWorld) starts(t *testing.T) {
	t.Helper()
	projects := nonHumanCallsProjects{known: []string{
		identity.ProjectOf(w.product).ID, identity.ProjectOf(w.other).ID, w.host.ConsoleProjectID, w.host.StaffProjectID,
	}}
	meters, err := gate.NewMeters(metricnoop.Meter{})
	require.NoError(t, err)
	decides := gate.New(gate.Deps{
		DB: w.db, Reads: store.NewGateReads(w.db), PlatformAdmins: store.NewPlatformAdmins(w.db), Sessions: gateCallsSessions{},
		Passwords: gateCallsPasswords{w.db}, Accounts: gateCallsAccounts{db: w.db}, Projects: projects, Events: w.b.events,
		Asks: identity.Asks, Host: w.host, Meters: meters, Log: w.b.log,
	})
	names, err := gate.NewNames(identitypb.File_identity_v1_identity_proto.Services().ByName("IdentityService"), identity.Asks)
	require.NoError(t, err)
	edge := NewEdge(EdgeDeps{Gate: decides, Names: names, Projects: projects, Offers: gateCallsOffers{}, Log: w.b.log})
	_, handler := identityconnect.NewIdentityServiceHandler(areaCalls{nonHumanCalls: w.b.nonHumanCalls}, connect.WithInterceptors(edge))
	server := httptest.NewServer(middleware.ClientIPMiddleware(nil)(w.verified(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(rw, r.WithContext(nonHumanCallsServed(r.Context())))
	}))))
	t.Cleanup(server.Close)
	w.url, w.http = server.URL, server.Client()
}

// settles adds everybody, and what they have.
func (w *nonHumanCallsWorld) settles(t *testing.T) {
	t.Helper()
	ctx := w.product
	alice, reports := w.b.aHumans(ctx, t)
	bob, olivia := w.b.person(ctx, t, "bob"), storetest.AccountID(w.console, 1)
	_, err := w.db.Exec(ctx, `UPDATE users SET role = 'admin' WHERE project_id = $1 AND id = $2`, identity.ProjectOf(ctx).ID, alice)
	require.NoError(t, err)
	w.key = w.b.key(ctx, t, reports, alice)
	w.next, _ = nonHumanCallsPair(t)
	w.names = map[string]string{
		"<project>": identity.ProjectOf(ctx).ID, "<alice>": alice, "<bob>": bob, "<olivia>": olivia, "<oscar>": w.operator,
		"<reports>": reports, "<request>": "request-" + nonHumanCallsMark + identity.NewID(),
		"<session>":       w.b.session(ctx, t, w.key, "", 10*nonHumanCallsMinute),
		"<older session>": w.b.session(ctx, t, w.key, "", 20*nonHumanCallsMinute),
		"<key>":           w.key.id,
		"<public key>":    base64.StdEncoding.EncodeToString(w.key.public),
		"<key hex>":       hex.EncodeToString(w.key.public),
		"<fingerprint>":   nonhuman.Fingerprint(w.key.public),

		"<new key>":         base64.StdEncoding.EncodeToString(w.next),
		"<new key hex>":     hex.EncodeToString(w.next),
		"<new fingerprint>": nonhuman.Fingerprint(w.next),
	}

	admin := func(c *jwt.Claims) { c.Role = identity.RoleAdmin }
	oneStep := func(c *jwt.Claims) { c.AMR = []string{"pwd"} }
	w.enters(ctx, "alice", alice, admin)
	w.enters(ctx, "alice with one step", alice, admin, oneStep)
	w.enters(ctx, "bob", bob)
	w.enters(ctx, "nobody", bob, func(c *jwt.Claims) { c.SID = "" })
	w.enters(w.console, "olivia", olivia)
	w.enters(w.console, "olivia with one step", olivia, oneStep)
	w.enters(w.console, "olivia, idle", olivia, func(c *jwt.Claims) { c.SID = gateCallsIdle })
	w.enters(w.staff, "oscar", w.operator)
}

// enters gives an account of the project of ctx a token by which who calls. They signed in with two steps a moment ago,
// and are a member of that project, unless change says something else.
func (w *nonHumanCallsWorld) enters(ctx context.Context, who, userID string, change ...func(*jwt.Claims)) {
	token := nonHumanCallsMark + identity.NewID()
	w.brings(ctx, token, userID, identity.RoleMember)
	claims := w.tokens[token]
	claims.SID, claims.AMR = "the session of "+userID, []string{"pwd", "mfa"}
	for _, by := range change {
		by(&claims)
	}
	w.tokens[token], w.callers[who] = claims, token
}

// signs has Reports sign an assertion, which is <assertion> from now on.
func (w *nonHumanCallsWorld) signs(t *testing.T, change ...func(*jwt.NonHumanIdentityAssertion)) {
	t.Helper()
	w.names["<assertion>"] = w.key.signs(w.product, t, change...)
}

// offers has alice offer Reports to bob.
func (w *nonHumanCallsWorld) offers(t *testing.T) {
	t.Helper()
	w.b.offered(w.product, t, w.names["<reports>"], w.names["<bob>"])
}

// founds adds the company Acme, whose members may bring in their identities. Alice owns it, and "alice at acme" calls
// from there.
func (w *nonHumanCallsWorld) founds(t *testing.T) {
	t.Helper()
	acme, alice := w.b.company(w.product, t, "acme"), w.names["<alice>"]
	w.names["<acme>"] = acme
	w.b.place(w.product, t, acme, alice, identity.RoleOwner)
	w.b.companies.says(acme, nonHumanCallsAnyMember)
	w.b.exec(w.product, t, `
		INSERT INTO tenant_rules (project_id, tenant_id, members, guests, non_human, version, updated_by, updated_at_ms)
		VALUES ($1, $2, '{}', '{}', $3, 1, $4, 1)`, identity.ProjectOf(w.product).ID, acme, nonHumanCallsAnyMember, alice)
	w.enters(w.product, "alice at acme", alice, func(c *jwt.Claims) { c.Tenant, c.TenantRole = acme, identity.RoleOwner })
}

// nonHumanCallsAnswer is what a call answered: what it says as it was sent, or why it was refused.
type nonHumanCallsAnswer struct {
	said string
	// code and says are empty for a call that went well. says is what a person reads.
	code, says string
	// details are those of a refusal, read from what they are sent as.
	details string
}

// posts makes a call as an app makes it. Without who there is no token, as for a program that has only its assertion.
func (w *nonHumanCallsWorld) posts(t *testing.T, who, call, asks string) nonHumanCallsAnswer {
	t.Helper()
	url := w.url + "/" + identityconnect.IdentityServiceName + "/" + call
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(w.fill(asks)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", nonHumanCallsUserAgent)
	if who != "" {
		require.Contains(t, w.callers, who)
		req.Header.Set("Authorization", "Bearer "+w.callers[who])
	}
	res, err := w.http.Do(req)
	require.NoError(t, err)
	defer func() { assert.NoError(t, res.Body.Close()) }()
	body, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	answer := nonHumanCallsAnswer{said: string(body)}
	if res.StatusCode == http.StatusOK {
		return answer
	}

	var refused struct {
		Code, Message string
		Details       []struct{ Value string }
	}
	require.NoError(t, json.Unmarshal(body, &refused), "%s", body)
	require.NotEmpty(t, refused.Code, "%s", body)
	answer.code, answer.says = refused.Code, refused.Message
	for _, detail := range refused.Details {
		value, err := base64.RawStdEncoding.DecodeString(detail.Value)
		require.NoError(t, err)
		answer.details += string(value)
	}
	return answer
}

// refuses checks that a call was refused with a code, and with words that begin with says.
func (a nonHumanCallsAnswer) refuses(t *testing.T, code connect.Code, says string) {
	t.Helper()
	assert.Equal(t, code.String(), a.code, "it says %q", a.said)
	assert.True(t, strings.HasPrefix(a.says, says), "it says %q", a.says)
}

// fill puts into a request what stands behind its names.
func (w *nonHumanCallsWorld) fill(asks string) string {
	for name, value := range w.names {
		asks = strings.ReplaceAll(asks, name, value)
	}
	return asks
}

var (
	nonHumanCallsMadeID = regexp.MustCompile(`[0-9a-f]{32,}`)
	nonHumanCallsMoment = regexp.MustCompile(`"\d{4}-\d\d-\d\dT[0-9:.]+Z"`)
	nonHumanCallsMs     = regexp.MustCompile(`_ms": [1-9]\d*`)
)

// read puts the names back into what a call says or a row holds, so two worlds can be compared. The longest goes first,
// as the id of the project begins those of its people. An id that has no name was made since, and is <id>.
func (w *nonHumanCallsWorld) read(said string) string {
	names := slices.SortedFunc(maps.Keys(w.names), func(one, other string) int {
		return cmp.Compare(len(w.names[other]), len(w.names[one]))
	})
	for _, name := range names {
		said = strings.ReplaceAll(said, w.names[name], name)
	}
	said = nonHumanCallsMadeID.ReplaceAllString(said, "<id>")
	return nonHumanCallsMoment.ReplaceAllString(said, `"<time>"`)
}

// rows are the rows of the product that an action may change, without who did it. A time is there or not, and which it
// is does not count.
func (w *nonHumanCallsWorld) rows(t *testing.T) []string {
	t.Helper()
	whoDidIt := []string{"created_by", "first_added_by", "caller_id", "suspended_authority", "ended_why"}
	var rows []string
	require.NoError(t, w.db.QueryRow(w.product, `
		SELECT array_agg(had.a_row) FROM (
			SELECT 'users ' || (to_jsonb(r) - $2::text[])::text FROM users AS r WHERE r.project_id = $1
			UNION ALL SELECT 'states ' || (to_jsonb(r) - $2::text[])::text FROM non_human_identity_states AS r WHERE r.project_id = $1
			UNION ALL SELECT 'keys ' || (to_jsonb(r) - $2::text[])::text FROM non_human_identity_keys AS r WHERE r.project_id = $1
			UNION ALL SELECT 'retired keys ' || (to_jsonb(r) - $2::text[])::text FROM non_human_identity_retired_keys AS r WHERE r.project_id = $1
			UNION ALL SELECT 'their sessions ' || (to_jsonb(r) - $2::text[])::text FROM non_human_identity_sessions AS r WHERE r.project_id = $1
			UNION ALL SELECT 'sessions ' || (to_jsonb(r) - $2::text[])::text FROM sessions AS r WHERE r.project_id = $1
			UNION ALL SELECT 'receipts ' || (to_jsonb(r) - $2::text[])::text FROM non_human_identity_creation_receipts AS r WHERE r.project_id = $1
		) AS had (a_row)`, identity.ProjectOf(w.product).ID, whoDidIt).Scan(&rows))
	for i, row := range rows {
		rows[i] = nonHumanCallsMs.ReplaceAllString(w.read(row), `_ms": "<time>"`)
	}
	slices.Sort(rows)
	return rows
}

// nonHumanCallsProjects are the projects a call may name.
type nonHumanCallsProjects struct {
	identity.Projects
	known []string
}

func (p nonHumanCallsProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	if !slices.Contains(p.known, projectID) {
		return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "there is no such project")
	}
	return nonHumanCallsServed(identity.WithProject(ctx, identity.Project{ID: projectID})), nil
}
