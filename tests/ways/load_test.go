//go:build load

package ways

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/identityserver"
	"github.com/elloloop/identity/internal/config"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
)

const (
	// loadWorkers set people up at once, so that a large company is ready in minutes.
	loadWorkers = 16
	// loadConns is the most connections each server may open to the database.
	loadConns = 20
)

// loadRoom has the services work as at a host, and lifts what a host allows one network, person or company in a while, as
// a crowd here comes from few of them.
func loadRoom() Option {
	room := Host(func(c *identityserver.Config) {
		const plenty = 10_000_000
		for _, limit := range []*int{
			&c.RateLimitSignupPerIP, &c.RateLimitLoginPerIP, &c.RateLimitVerifyPerIP, &c.RateLimitPasswordlessPerIP,
			&c.RateLimitInvitationPerIP, &c.RateLimitDomainPerIP, &c.RateLimitDirectoryPerIP, &c.RateLimitSCIMPerIP,
		} {
			*limit = plenty
		}
		c.SelfServiceTenantsMaxPerUser = config.MaxSelfServiceTenantsMaxPerUser
		c.TenantInvitationMaxPerTenant = config.MaxTenantInvitationMaxPerTenant
		c.TenantInvitationMaxPerInviter = config.MaxTenantInvitationMaxPerInviter
		c.PostgresMaxConns = loadConns
	})
	return func(s *setup) {
		Working()(s)
		room(s)
	}
}

// loadWorld is a world with two servers and room for a crowd, whose database plans its reads by what its tables hold.
// A server of databases counts a table anew within a minute of a tenth of it having changed. The one the tests share holds
// too many of them to come to this one while a story runs, so its plans would stay those of empty tables.
func loadWorld(t *testing.T) *World {
	w := New(t, Servers(2), loadRoom())
	done := make(chan error, 1)
	go func() { done <- loadCounts(t.Context(), w.Database.DSN) }()
	t.Cleanup(func() { assert.NoError(t, <-done, "counting the tables anew") })
	return w
}

// loadCounts has a database count anew each minute the tables that its server would, until ctx ends.
func loadCounts(ctx context.Context, dsn string) error {
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		return err
	}
	delete(config.RuntimeParams, "role") // Only its owner may have a table counted.
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	every := time.NewTicker(time.Minute)
	defer every.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-every.C:
		}
		rows, err := conn.Query(ctx, `
			SELECT format('ANALYZE %s', s.relid::regclass)
			FROM pg_stat_user_tables AS s JOIN pg_class AS c ON c.oid = s.relid
			WHERE s.n_mod_since_analyze > current_setting('autovacuum_analyze_threshold')::float
				+ current_setting('autovacuum_analyze_scale_factor')::float * greatest(c.reltuples, 0)`)
		var counts []string
		if err == nil {
			counts, err = pgx.CollectRows(rows, pgx.RowTo[string])
		}
		for _, count := range counts {
			if err == nil {
				_, err = conn.Exec(ctx, count)
			}
		}
		if err != nil && ctx.Err() == nil {
			return err
		}
	}
}

// loadEach does do for each number below n, loadWorkers at a time, and stops the test where one failed.
func loadEach(t *testing.T, n int, do func(i int)) {
	t.Helper()
	places := make(chan struct{}, loadWorkers)
	var all sync.WaitGroup
	for i := range n {
		places <- struct{}{}
		all.Go(func() {
			defer func() { <-places }()
			do(i)
		})
	}
	all.Wait()
	if t.Failed() {
		t.FailNow()
	}
}

// loadTimed makes one call and counts how long it took by itself.
func loadTimed[Req, Res any](w *World, counted *tally, call Call[Req, Res], req *Req) (*Res, *Refusal) {
	began := time.Now()
	res, refused := Try(w, call, req)
	took := time.Since(began)
	counted.add(refused, took, took)
	return res, refused
}

// loadKey takes note of how long the answer to a proof took to get: the mail's way, or the provider's.
type loadKey struct {
	Key
	waited *time.Duration
}

func (k loadKey) Answer(w *World, asked *pb.StartProofResponse, r *pb.FinishProofRequest) {
	began := time.Now()
	k.Key.Answer(w, asked, r)
	*k.waited += time.Since(began)
}

// loadSignIn signs in with both calls, and returns the session and the time the two took without the answer's own way.
func loadSignIn(d *Device, key Key) (*pb.SignedIn, time.Duration, *Refusal) {
	var waited time.Duration
	waiting := loadKey{Key: key, waited: &waited}
	began := time.Now()
	asked, refused := Try(d.w, d.StartProof, d.beginning(waiting, pb.ProofUse_PROOF_USE_SIGN_IN))
	if refused != nil {
		return nil, time.Since(began), refused
	}
	proof := &Proof{d: d, key: waiting, Asked: asked}
	done, refused := Try(d.w, d.FinishProof, proof.answering(nil))
	took := time.Since(began) - waited
	if refused == nil && done.GetSignedIn() == nil {
		refused = &Refusal{Says: "not signed in"}
	}
	return done.GetSignedIn(), took, refused
}

// loadCompany is a company on its own domain with its founder, the n-th of a test.
func loadCompany(w *World, n int) *Company {
	domain := fmt.Sprintf("c%d.example", n)
	return w.Company(fmt.Sprintf("Company %d", n), w.Person("founder@"+domain), domain)
}

// loadPeople signs up n people, who join the companies in turn.
func loadPeople(t *testing.T, w *World, companies []*Company, n int) []*Device {
	t.Helper()
	devices := make([]*Device, n)
	loadEach(t, n, func(i int) {
		c := companies[i%len(companies)]
		devices[i] = w.Person(fmt.Sprintf("p%d@%s", i, c.Domains[0])).SignUp()
		devices[i].Join(c)
	})
	return devices
}

// loadOpenConns is how many connections the database has.
func loadOpenConns(w *World) int {
	open := 0
	w.Database.ask(func(ctx context.Context, conn *pgx.Conn) error {
		return conn.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()").Scan(&open)
	})
	return open
}

// TestManyPeopleSignInAtOnce is a Monday morning: many people sign in and enter their company within a minute.
func TestManyPeopleSignInAtOnce(t *testing.T) {
	const companies, each, rate, renewRate = 50, 400, 20, 60
	w := loadWorld(t)
	all := make([]*Company, companies)
	for i := range all {
		all[i] = loadCompany(w, i)
	}
	// A third sign in by each way, and each of them once, so no code is asked for twice.
	people := loadPeople(t, w, all, 3*each)
	keys := make([]Key, len(people))
	loadEach(t, each, func(i int) { keys[i] = people[i].MakePasskey("Laptop") })
	w.Pass(codeEvery)
	loadEach(t, each, func(i int) { keys[each+i] = people[each+i].SetPassword(fmt.Sprintf("Morning %d is here! %d", i, i*7)) })
	w.Pass(codeEvery)
	refresh := make(chan string, len(people))
	mails := make([]int, len(people))
	w.Settle()
	for i, d := range people {
		refresh <- d.Refresh
		mails[i] = len(w.Post.got(d.Person.Names[0]))
	}
	sessions, visits := w.Database.Kept("sessions", "true"), w.Database.Kept("tenant_visits", "true")

	var signIns, renewals, entries tally
	var renewing sync.WaitGroup
	var renewed Numbers
	renewing.Go(func() {
		renewed = Crowd{w: w, Rate: renewRate, For: time.Minute, AtMost: 600}.Do(func(context.Context, int) *Refusal {
			token := <-refresh
			got, refused := loadTimed(w, &renewals, people[0].RefreshToken, &pb.RefreshTokenRequest{RefreshToken: token})
			if refused == nil {
				token = got.GetRefreshToken()
			}
			refresh <- token
			return refused
		})
	})
	morning := Crowd{w: w, Rate: rate, For: time.Minute, AtMost: 200}.Do(func(_ context.Context, i int) *Refusal {
		n := i/3 + (i%3)*each // Passkey, password and mailed code in turn.
		d, key := people[n], keys[n]
		if key == nil {
			key = d.Person.Code(d.Person.Names[0])
		}
		session, took, refused := loadSignIn(d, key)
		signIns.add(refused, took, took)
		if refused != nil {
			return refused
		}
		_, refused = loadTimed(w, &entries, d.RefreshToken,
			&pb.RefreshTokenRequest{RefreshToken: session.GetRefreshToken(), TenantId: all[n%companies].ID})
		return refused
	})
	open := loadOpenConns(w)
	renewing.Wait()

	for _, numbers := range []Numbers{morning, renewed, signIns.numbers(), entries.numbers()} {
		t.Log(numbers.String())
	}
	// A person waits for a sign-in; an app renews behind their back, so it must be faster.
	signIns.numbers().Within(w, 900*time.Millisecond, 1500*time.Millisecond)
	renewals.numbers().Within(w, 500*time.Millisecond, time.Second)
	assert.Zero(t, morning.Failed+morning.Refused, "sign-ins or entries that did not go through")
	assert.Equal(t, sessions+len(people), w.Database.Kept("sessions", "true"), "a session for each sign-in")
	assert.Equal(t, visits+len(people), w.Database.Kept("tenant_visits", "true"), "a visit for each entry")
	w.Settle()
	for i, d := range people[2*each:] {
		assert.Len(t, w.Post.got(d.Person.Names[0]), mails[2*each+i]+1, "codes to one person")
	}
	assert.LessOrEqual(t, open, 2*loadConns+2, "connections open, the test's own among them")
}

// TestAWholeCompanySignsInByItsOwnSignIn sends five hundred people of one company through one provider in a minute.
func TestAWholeCompanySignsInByItsOwnSignIn(t *testing.T) {
	const members, fresh = 500, 50
	w := loadWorld(t)
	c := loadCompany(w, 0)
	// All but the newest have an account and a place already.
	loadPeople(t, w, []*Company{c}, members-fresh)
	admin := c.Admin()
	idp := admin.OwnSignIn(false)
	idp.MakesAccounts(admin)
	connection := idp.Connection
	saved := admin.rule()
	w.Pass(codeEvery)
	admin = c.Admin()
	keyReads := idp.Server.Times(keysPath)

	var signIns tally
	var saving sync.WaitGroup
	var saveTook time.Duration
	var saveRefused *Refusal
	saving.Go(func() {
		time.Sleep(30 * time.Second) // The middle of the minute.
		began := time.Now()
		_, saveRefused = Try(w, admin.SetTenantRule, admin.changing(saved, []Change{Members(TwoSteps)}))
		saveTook = time.Since(began)
	})
	numbers := Crowd{w: w, Rate: 9, For: time.Minute, AtMost: 200}.Do(func(_ context.Context, i int) *Refusal {
		if i >= members {
			return nil
		}
		person := w.Person(fmt.Sprintf("p%d@%s", i, c.Domains[0]))
		d := person.Device("Desk")
		d.Network = "203.0.113.9" // One office.
		_, took, refused := loadSignIn(d, idp.Account(person.Names[0]))
		signIns.add(refused, took, took)
		return refused
	})
	saving.Wait()

	t.Log(numbers.String())
	t.Log(signIns.numbers().String())
	t.Logf("the connection %s; saving the rule took %s", connection.GetId(), saveTook)
	// What the service adds to the provider's own time, for a person who waits.
	signIns.numbers().Within(w, 1500*time.Millisecond, 1500*time.Millisecond)
	// An admin's save waits for nobody's sign-in.
	assert.Nil(t, saveRefused)
	assert.LessOrEqual(t, saveTook, time.Second)
	assert.LessOrEqual(t, idp.Server.Times(keysPath)-keyReads, 2, "reads of the provider's keys, one a server")
}

// TestAGateAsksForManyPeople has a gate ask about two thousand open sessions, each once a minute.
func TestAGateAsksForManyPeople(t *testing.T) {
	const people, ended = 1000, 20
	w := loadWorld(t)
	c := loadCompany(w, 0)
	members := loadPeople(t, w, []*Company{c}, people)
	admin := c.Admin()
	apps := []*App{
		admin.AddApp("Plans", pb.AppKind_APP_KIND_OIDC, ToEveryone("Viewer")),
		admin.AddApp("Rota", pb.AppKind_APP_KIND_OIDC, ToEveryone("Viewer")),
	}
	open := make([]*Inside, people*len(apps))
	loadEach(t, len(open), func(i int) { open[i] = members[i%people].Open(apps[i/people]) })
	w.Pass(codeEvery)
	admin = c.Admin()

	var asks tally
	var besides sync.WaitGroup
	var signIns Numbers
	besides.Go(func() {
		signIns = Crowd{w: w, Rate: 10, For: time.Minute, AtMost: 100}.Do(func(_ context.Context, i int) *Refusal {
			d := members[i%people]
			_, _, refused := loadSignIn(d, d.Person.Code(d.Person.Names[0]))
			return refused
		})
	})
	// The last of the people lose their places half way through.
	besides.Go(func() {
		time.Sleep(30 * time.Second)
		for _, d := range members[people-ended:] {
			Do(w, admin.RemoveTenantMember, &pb.RemoveTenantMemberRequest{TenantId: c.ID, UserId: d.Person.ID})
			for n, app := range apps {
				answer, refused := app.asksAbout(open[n*people+indexOfDevice(members, d)].Session, d.Network)
				assert.Nil(t, refused)
				assert.False(t, answer.GetOpen(), "a place that ended is refused at the next ask")
			}
		}
	})
	asked := Crowd{w: w, Rate: len(open) / 60, For: time.Minute, AtMost: 200}.Do(func(_ context.Context, i int) *Refusal {
		in := open[i%len(open)]
		began := time.Now()
		_, refused := in.App.asksAbout(in.Session, in.Device.Network)
		asks.add(refused, time.Since(began), time.Since(began))
		return refused
	})
	besides.Wait()

	t.Log(asked.String())
	t.Log(signIns.String())
	// A gate asks before it serves a page, so the answer is a small part of the page's time.
	asks.numbers().Within(w, 50*time.Millisecond, 150*time.Millisecond)

	// One gate asks for everybody who comes to it, so nothing bounds how often it may.
	var oneGate tally
	for range 5000 {
		began := time.Now()
		_, refused := apps[0].asksAbout(open[0].Session, open[0].Device.Network)
		oneGate.add(refused, time.Since(began), time.Since(began))
	}
	oneGate.numbers().Within(w, 50*time.Millisecond, 150*time.Millisecond)
}

// indexOfDevice is where a device stands among the others.
func indexOfDevice(all []*Device, one *Device) int {
	for i, d := range all {
		if d == one {
			return i
		}
	}
	return -1
}

// loadSends calls the directory's address and times the call. A status other than want is a failure.
func loadSends(directory *Directory, counted *tally, method, path, body string, want int) Answered {
	began := time.Now()
	answered := directory.Calls(method, path, body)
	var refused *Refusal
	if answered.Status != want {
		refused = &Refusal{Says: fmt.Sprintf("%s was answered %s", method, answered.inShort())}
	}
	counted.add(refused, time.Since(began), time.Since(began))
	return answered
}

// loadListed is the n-th person of a company's directory.
func loadListed(c *Company, n int) Listed {
	return Listed{ExternalID: fmt.Sprint(n), Address: fmt.Sprintf("d%d@%s", n, c.Domains[0]), Name: "Sam Lee", Active: true}
}

// TestADirectorySendsAWholeCompany has a directory add five thousand people and read them back.
func TestADirectorySendsAWholeCompany(t *testing.T) {
	const listed, atOnce, page, groups = 5000, 10, 100, 100
	w := loadWorld(t)
	c, other := loadCompany(w, 0), loadCompany(w, 1)
	others := loadPeople(t, w, []*Company{other}, 200)
	directory := c.Admin().ConnectDirectory(Okta)
	w.Pass(codeEvery)

	var signIns Numbers
	var besides sync.WaitGroup
	besides.Go(func() {
		signIns = Crowd{w: w, Rate: 3, For: time.Minute, AtMost: 50}.Do(func(_ context.Context, i int) *Refusal {
			d := others[i%len(others)]
			_, _, refused := loadSignIn(d, d.Person.Code(d.Person.Names[0]))
			return refused
		})
	})
	ids := make([]string, listed)
	var first, last, pages, again tally
	places := make(chan struct{}, atOnce)
	var sending sync.WaitGroup
	for i := range listed {
		places <- struct{}{}
		sending.Go(func() {
			defer func() { <-places }()
			counted := &first
			if i >= listed/2 {
				counted = &last
			}
			answered := loadSends(directory, counted, http.MethodPost, scimUsers,
				w.asJSON(directory.whole(loadListed(c, i), "")), http.StatusCreated)
			var entry scimEntry
			if answered.Status == http.StatusCreated {
				directory.reads(scimUsers+"/"+answeredID(answered), &entry)
			}
			ids[i] = entry.ID
		})
	}
	sending.Wait()
	besides.Wait()
	for start := 1; start <= listed; start += page {
		loadSends(directory, &pages, http.MethodGet, fmt.Sprintf("%s?startIndex=%d&count=%d", scimUsers, start, page),
			"", http.StatusOK)
	}
	w.Settle()
	written, told := w.Database.Kept("audit_events", "true"), w.Database.Kept("event_deliveries", "true")
	for i, id := range ids {
		loadSends(directory, &again, http.MethodPut, scimUsers+"/"+id,
			w.asJSON(directory.whole(loadListed(c, i), id)), http.StatusOK)
	}
	assert.Equal(t, written, w.Database.Kept("audit_events", "true"), "lines written for nothing")
	assert.Equal(t, told, w.Database.Kept("event_deliveries", "true"), "events sent for nothing")

	var grouped tally
	for g := range groups {
		members := make([]inSCIM, 0, listed/groups)
		for _, id := range ids[g*listed/groups : (g+1)*listed/groups] {
			members = append(members, inSCIM{"value": id})
		}
		loadSends(directory, &grouped, http.MethodPost, "/Groups", w.asJSON(inSCIM{
			"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
			"displayName": fmt.Sprintf("Group %d", g), "members": members,
		}), http.StatusCreated)
	}

	for _, numbers := range []Numbers{signIns, first.numbers(), last.numbers(), pages.numbers(), again.numbers(), grouped.numbers()} {
		t.Log(numbers.String())
	}
	// A directory gives up on a slow service, and the last it sends counts as much as the first.
	first.numbers().Within(w, 500*time.Millisecond, time.Second)
	last.numbers().Within(w, 500*time.Millisecond, time.Second)
	// An admin reads the list page by page.
	pages.numbers().Within(w, 300*time.Millisecond, 300*time.Millisecond)
	// Other companies do not notice.
	signIns.Within(w, 900*time.Millisecond, 1500*time.Millisecond)
}

// answeredID is the id in the answer that made somebody.
func answeredID(a Answered) string {
	var made scimEntry
	if err := json.Unmarshal(a.Body, &made); err != nil {
		return ""
	}
	return made.ID
}

// TestABigAccountAndABigCompanyStayFast reads what is largest.
func TestABigAccountAndABigCompanyStayFast(t *testing.T) {
	const companies, members, sessions, times, page = 200, 20_000, 50, 40, 100
	w := loadWorld(t)
	founder := w.Person("founder@c0.example")
	big := w.Company("Company 0", founder, "c0.example")
	all := []*Company{big}
	for i := 1; i < companies; i++ {
		all = append(all, w.Company(fmt.Sprintf("Company %d", i), founder))
	}
	directory := big.Admin().ConnectDirectory(Okta)
	var added tally
	loadEach(t, members, func(i int) {
		loadSends(directory, &added, http.MethodPost, scimUsers,
			w.asJSON(directory.whole(loadListed(big, i), "")), http.StatusCreated)
	})
	// One account with many sessions, one of which is at every company the founder made.
	w.Pass(codeEvery)
	devices := make([]*Device, sessions)
	for i := range devices {
		devices[i] = founder.Device(fmt.Sprintf("Device %d", i))
		devices[i].SignIn(founder.signsInWith()...)
	}
	d := devices[0]
	admin := big.Admin()
	app := admin.AddApp("Plans", pb.AppKind_APP_KIND_OIDC, ToEveryone("Viewer"))
	require.NotNil(t, app)

	var lists, lastPages, one, many tally
	for range times {
		loadTimed(w, &lists, d.ListMyTenants, &pb.ListMyTenantsRequest{})
		loadTimed(w, &lists, admin.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: big.ID, Limit: page})
		loadTimed(w, &lists, admin.ListTenantAddresses, &pb.ListTenantAddressesRequest{TenantId: big.ID, Limit: page})
		loadTimed(w, &lists, admin.ListTenantAuditEvents,
			&pb.ListTenantAuditEventsRequest{TenantId: big.ID, UserId: randomHex(16), Limit: page})
		loadTimed(w, &lists, d.ListMyApps, &pb.ListMyAppsRequest{})
		loadTimed(w, &one, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh, TenantId: big.ID})
		d.Renew()
		loadTimed(w, &many, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh, TenantId: all[companies-1].ID})
		d.Renew()
	}
	seen := 0
	for cursor := ""; ; {
		got, refused := loadTimed(w, &lastPages, admin.ListTenantMembers,
			&pb.ListTenantMembersRequest{TenantId: big.ID, Cursor: cursor, Limit: page})
		require.Nil(t, refused)
		require.LessOrEqual(t, len(got.GetMembers()), page, "an answer without an end")
		seen += len(got.GetMembers())
		if cursor = got.GetNextCursor(); cursor == "" {
			break
		}
	}
	assert.Greater(t, seen, members)

	began := time.Now()
	admin.TryRule(Members(TwoSteps))
	tried := time.Since(began)
	var saved sync.WaitGroup
	var held tally
	saved.Go(func() { admin.SetRule(Members(From("198.0.0.0/8"))) })
	for range times {
		loadTimed(w, &held, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh, TenantId: big.ID})
		renewed, refused := loadTimed(w, &held, d.RefreshToken, &pb.RefreshTokenRequest{RefreshToken: d.Refresh})
		require.Nil(t, refused)
		d.holds(renewed.GetAccessToken(), renewed.GetRefreshToken())
	}
	saved.Wait()
	var removed tally
	loadTimed(w, &removed, admin.RemoveTenantMember,
		&pb.RemoveTenantMemberRequest{TenantId: big.ID, UserId: admin.Sees("d1@c0.example").GetUserId()})

	for _, numbers := range []Numbers{
		added.numbers(), lists.numbers(), lastPages.numbers(), one.numbers(), many.numbers(),
		held.numbers(), removed.numbers(),
	} {
		t.Log(numbers.String())
	}
	t.Logf("a try of a rule took %s", tried)
	// A page a person looks at, first or last.
	lists.numbers().Within(w, 400*time.Millisecond, 400*time.Millisecond)
	lastPages.numbers().Within(w, 400*time.Millisecond, 400*time.Millisecond)
	// An admin waits for a try, which looks at each of the 20,000 in turn. Nobody else waits for a save, not even whoever
	// uses an address of this company at 199 others.
	assert.LessOrEqual(t, tried, 5*time.Second)
	assert.LessOrEqual(t, held.numbers().Longest, 500*time.Millisecond)
	// Two hundred places cost an entry nothing: half as long again is noise.
	assert.LessOrEqual(t, many.numbers().P95, one.numbers().P95*3/2+20*time.Millisecond)
}

// loadRound is what ten minutes of the hour measured.
type loadRound struct {
	signIns, renewals, signUps, removals, apps tally
}

// loadHeld is how many megabytes the process holds once all that nobody needs is gone. What lies in a pool goes with the
// second collection.
func loadHeld() int {
	runtime.GC()
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return int(stats.HeapAlloc >> 20) //nolint:gosec // G115: megabytes fit
}

// loadOpen opens an app as somebody does who has been inside for a while: where the app says their proof is too old, they
// prove their passkey again. The time returned leaves that out. proving is held while the passkey signs, as its count may
// only go up.
func loadOpen(d *Device, a *App, key Key, proving *sync.Mutex) time.Duration {
	began := time.Now()
	q, err := d.asksFor(a, "/")
	if err != nil {
		d.w.T.Fatalf("opening %s: %v", a.name(), err)
	}
	var again time.Duration
	asked := time.Now()
	shown, refused := q.read()
	if tooOld(refused) {
		proving.Lock()
		d.Prove(key)
		proving.Unlock()
		again = time.Since(asked)
		shown, refused = q.read()
	}
	if refused != nil || !shown.GetMayOpen() {
		d.w.T.Fatalf("%s does not open: %s, refused: %v", a.name(), inWords(shown), refused)
	}
	to, refused := q.decides(shown.GetRevision(), true)
	if refused != nil {
		d.w.T.Fatalf("%s was not opened: %v, %s (%s)", a.name(), refused.Code, refused.Says, refused.Reason)
	}
	if _, err := q.lands(to); err != nil {
		d.w.T.Fatalf("coming back to %s: %v", a.name(), err)
	}
	return time.Since(began) - again
}

// TestAnHourAtFullPace is run by hand or at night: an hour at the pace of a very busy product.
func TestAnHourAtFullPace(t *testing.T) {
	const rounds, lasts, signInRate, removalRate = 6, 10 * time.Minute, 60, 1
	// Every removal of the hour is of another member.
	const leavers = rounds * removalRate * int(lasts/time.Second)
	w := loadWorld(t)
	c := loadCompany(w, 0)
	staying := loadPeople(t, w, []*Company{c}, 1500)
	admin := c.Admin()
	app := admin.AddApp("Plans", pb.AppKind_APP_KIND_OIDC, ToEveryone("Viewer"))
	// Who leaves needs an account and a place, and nothing else.
	leaving := make([]string, leavers)
	loadEach(t, leavers, func(i int) {
		d := w.Person(fmt.Sprintf("leaver%d@%s", i, c.Domains[0])).SignUp()
		Do(w, d.JoinTenantByDomain, &pb.JoinTenantByDomainRequest{TenantId: c.ID})
		leaving[i] = d.Person.ID
	})
	keys := make([]Key, len(staying))
	loadEach(t, len(staying), func(i int) { keys[i] = staying[i].MakePasskey("Laptop") })
	refresh := make(chan string, len(staying))
	for _, d := range staying {
		refresh <- d.Refresh
	}
	var memory, conns []int
	var measured [rounds]loadRound
	var removed, joined int
	var mu sync.Mutex
	proving := make([]sync.Mutex, len(staying))
	// told are the removals the product heard of. A listener keeps only the newest, so each round's are noted.
	told := map[string]bool{}
	note := func() {
		for _, e := range w.Events.Heard("member.removed") {
			told[e.ID] = true
		}
	}

	for r := range rounds {
		now := &measured[r]
		w.Pass(codeEvery)
		admin = c.Admin()
		var all sync.WaitGroup
		crowd := func(rate, atMost int, work func(i int) *Refusal) {
			all.Go(func() {
				numbers := Crowd{w: w, Rate: rate, For: lasts, AtMost: atMost}.Do(
					func(_ context.Context, i int) *Refusal { return work(i) })
				t.Log(numbers.String())
				assert.Zero(t, numbers.Failed+numbers.Refused, "calls that did not go through in round %d", r)
			})
		}
		crowd(signInRate, 600, func(i int) *Refusal {
			n := i % len(staying)
			proving[n].Lock()
			_, took, refused := loadSignIn(staying[n], keys[n])
			proving[n].Unlock()
			now.signIns.add(refused, took, took)
			return refused
		})
		crowd(3*signInRate, 1800, func(int) *Refusal {
			token := <-refresh
			got, refused := loadTimed(w, &now.renewals, staying[0].RefreshToken, &pb.RefreshTokenRequest{RefreshToken: token})
			if refused == nil {
				token = got.GetRefreshToken()
			}
			refresh <- token
			return refused
		})
		crowd(5, 100, func(i int) *Refusal {
			person := w.Person(fmt.Sprintf("new%d-%d@example.org", r, i))
			_, took, refused := loadSignIn(person.Device("Phone"), person.Code(person.Names[0]))
			now.signUps.add(refused, took, took)
			if refused == nil {
				mu.Lock()
				joined++
				mu.Unlock()
			}
			return refused
		})
		crowd(removalRate, 10, func(int) *Refusal {
			mu.Lock()
			n := removed
			removed++
			mu.Unlock()
			_, refused := loadTimed(w, &now.removals, admin.RemoveTenantMember,
				&pb.RemoveTenantMemberRequest{TenantId: c.ID, UserId: leaving[n]})
			return refused
		})
		crowd(10, 100, func(i int) *Refusal {
			n := i % len(staying)
			took := loadOpen(staying[n], app, keys[n], &proving[n])
			now.apps.add(nil, took, took)
			return nil
		})
		if r < rounds/2 {
			all.Go(func() {
				time.Sleep(lasts / 2)
				w.Restart()
			})
		}
		all.Wait()
		note()
		memory, conns = append(memory, loadHeld()), append(conns, loadOpenConns(w))
	}

	for r := range measured {
		now := &measured[r]
		for _, numbers := range []Numbers{
			now.signIns.numbers(), now.renewals.numbers(), now.signUps.numbers(),
			now.removals.numbers(), now.apps.numbers(),
		} {
			t.Log(numbers.String())
		}
		// What a busy product promises the person who waits, in each ten minutes.
		now.signIns.numbers().Within(w, 300*time.Millisecond, 450*time.Millisecond)
		now.renewals.numbers().Within(w, 250*time.Millisecond, 350*time.Millisecond)
		now.signUps.numbers().Within(w, 750*time.Millisecond, 750*time.Millisecond)
		now.removals.numbers().Within(w, time.Second, time.Second)
	}
	t.Logf("megabytes held %v, connections %v", memory, conns)
	// In the second half no service took another's place, and the World lets go of its own old records. So what grew
	// there is what a service keeps of its calls: for each of some 400,000 less than 170 bytes.
	assert.LessOrEqual(t, memory[rounds-1]-memory[rounds/2], 64)
	assert.LessOrEqual(t, conns[rounds-1], 2*loadConns+2)
	assert.LessOrEqual(t, measured[rounds-1].signIns.numbers().P95, measured[0].signIns.numbers().P95*3/2)
	require.Eventually(t, func() bool { return w.Database.Kept("event_deliveries", "delivered_at_ms = 0") == 0 },
		time.Minute, time.Second, "news that still waits")
	note()
	assert.Equal(t, removed, len(told), "removals told once each")
	assert.NotZero(t, joined)
	left := map[string]bool{}
	for cursor, more := "", true; more; more = cursor != "" {
		got := Do(w, admin.ListTenantMembers, &pb.ListTenantMembersRequest{TenantId: c.ID, Cursor: cursor, Limit: 500})
		for _, place := range got.GetMembers() {
			left[place.GetUserId()] = true
		}
		cursor = got.GetNextCursor()
	}
	for _, id := range leaving[:removed] {
		assert.NotContains(t, left, id, "somebody who was removed is still there")
	}
}
