package app

import (
	"context"
	"crypto/x509"
	"maps"
	"net"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/gate"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/member"
	"github.com/elloloop/identity/internal/proof"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/session"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/tenant"
	"github.com/elloloop/identity/pkg/email"
	"github.com/elloloop/identity/pkg/jwt"
	"github.com/elloloop/identity/pkg/jwt/jwttest"
)

// areasWorld is a server without a handler: its areas, over a database of its own. The test moves its clock, which
// begins at hostTime.
type areasWorld struct {
	*areas
	h     *host
	db    *store.DB
	clock *atomic.Int64
}

// areasStored is what a host brings that has a database of its own with these projects in it, changed by change. The
// default project is there too. Nobody outside answers, unless change puts somebody there who does.
func areasStored(t *testing.T, projects map[string]string, change ...func(*Deps)) (Deps, *store.DB, *atomic.Int64) {
	t.Helper()
	all := map[string]string{wiringDefaultProject: `{}`}
	maps.Copy(all, projects)
	deps, db := keptWorld(t, all)
	clock := &atomic.Int64{}
	clock.Store(hostTime.UnixMilli())
	deps.Clock = func() time.Time { return time.UnixMilli(clock.Load()) }
	deps.Signer = jwttest.NewSigner(t, "areas", jwttest.Options{Now: deps.Clock})
	deps.MeterProvider = metricnoop.NewMeterProvider()
	deps.DNSResolver = areasOutside{asked: &atomic.Int64{}}
	for _, c := range change {
		c(&deps)
	}
	return deps, db, clock
}

// newAreasWorld makes every area of such a server.
func newAreasWorld(t *testing.T, projects map[string]string, change ...func(*Deps)) *areasWorld {
	t.Helper()
	deps, db, clock := areasStored(t, projects, change...)
	h, err := hostOf(deps, db)
	require.NoError(t, err)
	a, err := makeAreas(t.Context(), deps, h)
	require.NoError(t, err)
	return &areasWorld{areas: a, h: h, db: db, clock: clock}
}

// in returns the context for work in one project, with its settings in it.
func (w *areasWorld) in(t *testing.T, projectID string) context.Context {
	t.Helper()
	ctx, err := w.settings.With(t.Context(), projectID)
	require.NoError(t, err)
	return ctx
}

// by returns the context of a call that comes with a token, as the edge makes it.
func (w *areasWorld) by(t *testing.T, projectID, procedure, token string) context.Context {
	t.Helper()
	claims, err := jwt.VerifyRequestToken(token, w.h.signer, "", false)
	require.NoError(t, err)
	return identity.WithCaller(w.in(t, projectID), identity.Caller{
		Procedure: procedure, UserID: claims.Sub, SID: claims.SID, ProjectID: claims.Project, Network: "192.0.2.1",
		Claims: session.ClaimsOf(claims),
	})
}

// company writes a company of a project that is there already.
func (w *areasWorld) company(t *testing.T, projectID, id string) {
	t.Helper()
	_, err := w.db.Exec(w.in(t, projectID), `
		INSERT INTO tenants (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'Acme', 'claimed', 1, 1)`, id, projectID)
	require.NoError(t, err)
}

// person writes an account with an address it proved, and returns the address's id.
func (w *areasWorld) person(t *testing.T, projectID, id, address string) string {
	t.Helper()
	ctx := w.in(t, projectID)
	_, err := w.db.Exec(ctx, `
		INSERT INTO users (id, project_id, name, status, created_at_ms, updated_at_ms)
		VALUES ($1, $2, 'Alice', 'active', 1, 1)`, id, projectID)
	require.NoError(t, err)
	return storetest.Address(ctx, t, w.db, id, address, 1)
}

// areasRecords is a name server that knows what was published there, and says of every other name that it is not.
type areasRecords struct {
	mu        sync.Mutex
	published map[string][]string
}

func (r *areasRecords) publish(name, value string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.published == nil {
		r.published = map[string][]string{}
	}
	r.published[name] = append(r.published[name], value)
}

func (r *areasRecords) LookupTXT(_ context.Context, name string) ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if texts, there := r.published[name]; there {
		return slices.Clone(texts), nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

// areasReaches lets a server call one on this machine by the name example.com, and trust it. At inside.example.com is an
// address that it may not call.
func areasReaches(server *httptest.Server) func(*Deps) {
	return func(deps *Deps) {
		roots := x509.NewCertPool()
		roots.AddCert(server.Certificate())
		deps.Outside = Outside{
			Networks: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
			Roots:    roots,
			Resolver: hostNames{"example.com": "127.0.0.1", "inside.example.com": "10.0.0.1"},
		}
	}
}

// areasAt is the address of a path on such a server.
func areasAt(t *testing.T, server *httptest.Server, path string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	return "https://example.com:" + port + path
}

// areasMails lists the mails of one kind that went to an address, the oldest first.
func areasMails(relays *peopleRelays, to, kind string) []email.Message {
	sent, _ := relays.seen()
	return slices.DeleteFunc(slices.Clone(sent), func(m email.Message) bool { return m.To != to || m.Kind != kind })
}

// areasRead returns what the one group of a pattern finds in the last of some mails.
func areasRead(t *testing.T, mails []email.Message, pattern string) string {
	t.Helper()
	require.NotEmpty(t, mails, "no such mail was sent")
	found := regexp.MustCompile(pattern).FindStringSubmatch(mails[len(mails)-1].Text)
	require.Len(t, found, 2, "the mail does not have it")
	return found[1]
}

// areasPools lists by its name each store that the areas of a server hold, with the pool it reads from. That is zero
// for one that does not say.
func areasPools(a *areas) map[string]uintptr {
	pools := map[string]uintptr{}
	for place, area := range areasStanding(a) {
		for name, field := range areasFields(area) {
			areasPool(pools, field, place+"."+name)
		}
	}
	return pools
}

func areasPool(pools map[string]uintptr, v reflect.Value, name string) {
	switch v.Kind() {
	case reflect.Interface:
		if !v.IsNil() {
			areasPool(pools, v.Elem(), name)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			areasPool(pools, v.Field(i), name+"."+v.Type().Field(i).Name)
		}
	case reflect.Pointer:
		held := v.Type().Elem()
		if v.IsNil() || held.PkgPath() != areasModule+"internal/store" {
			return
		}
		if held == reflect.TypeFor[store.DB]() {
			pools[name] = v.Pointer()
			return
		}
		pools[name] = 0
		if db := v.Elem().FieldByName("db"); db.IsValid() {
			pools[name] = db.Pointer()
		}
	default: // Nothing else is a store.
	}
}

func TestEveryAreaIsMade(t *testing.T) {
	t.Parallel()

	t.Run("whole, over one pool and on one clock", func(t *testing.T) {
		t.Parallel()
		w := newAreasWorld(t, nil, areasEverything)
		assert.Empty(t, w.missing())

		pools := areasPools(w.areas)
		require.Greater(t, len(pools), 50, "their stores were not found")
		for name, pool := range pools {
			assert.Equal(t, reflect.ValueOf(w.db).Pointer(), pool, "%s reads another database", name)
		}

		w.clock.Add(time.Hour.Milliseconds())
		for place, area := range areasStanding(w.areas) {
			now, is := peopleReadable(area.FieldByName("now")).Interface().(func() int64)
			require.True(t, is, place)
			assert.Equal(t, w.clock.Load(), now(), "%s reads another clock", place)
		}
	})

	t.Run("with a maker left out it stops", func(t *testing.T) {
		t.Parallel()
		deps, db, _ := areasStored(t, nil)
		// These are asked for while others are made, which stops sooner.
		sooner := map[string]string{
			"settings":   "making kept: the services that go on read a project's settings, which are not made yet",
			"kept":       "making words: nothing serves words: Settings",
			"ways":       "making proof: the ways to prove who one is are not made yet (ways)",
			"connection": "making proof: what proves a person by their company is not made yet (connection)",
			"proof":      "making older: older is made after proof",
		}
		makers := makersOf(t.Context(), deps)
		for at, left := range makers {
			t.Run(left.name, func(t *testing.T) {
				h, err := hostOf(deps, db)
				require.NoError(t, err)
				says, is := sooner[left.name]
				if !is {
					says = "nothing makes " + left.name
				}
				assert.EqualError(t, (&areas{}).fill(h, slices.Delete(slices.Clone(makers), at, at+1)), says)
			})
		}
	})

	t.Run("two made beside each other share nothing", func(t *testing.T) {
		t.Parallel()
		const servers = 2
		var (
			names  = [servers]string{"Acme", "Beta"}
			deps   [servers]Deps
			dbs    [servers]*store.DB
			made   [servers]*areas
			failed [servers]error
			called [servers]string
		)
		for i, name := range names {
			deps[i], dbs[i], _ = areasStored(t, map[string]string{"acme-project": `{"look":{"name":"` + name + `"}}`}, areasEverything)
		}
		ctx, begin := t.Context(), make(chan struct{})
		var all sync.WaitGroup
		for i := range servers {
			all.Go(func() {
				<-begin
				h, err := hostOf(deps[i], dbs[i])
				if err != nil {
					failed[i] = err
					return
				}
				if made[i], failed[i] = makeAreas(ctx, deps[i], h); failed[i] != nil {
					return
				}
				in, err := made[i].settings.With(ctx, "acme-project")
				if err != nil {
					failed[i] = err
					return
				}
				called[i] = identity.ProjectOf(in).Look.Name
			})
		}
		close(begin)
		all.Wait()

		for i := range servers {
			require.NoError(t, failed[i])
			assert.Equal(t, names[i], called[i], "it answers from the other one's settings")
		}
		one, other := areasHeld(made[0]), areasHeld(made[1])
		require.Greater(t, len(one), 100, "what they hold was not found")
		for at, name := range one {
			assert.NotContains(t, other, at, "both have the same %s, which the other one calls %s", name, other[at])
		}
	})
}

// One walk through a company's life. Each step needs what another area wrote in the one before, so a neighbour that is
// another than it should be stops it.
func TestTheAreasWorkTogether(t *testing.T) {
	t.Parallel()
	const (
		project = "acme-project"
		alices  = "alice@acme.example"
		bobs    = "bob@acme.example"
	)
	relays, records := &peopleRelays{}, &areasRecords{}
	w := newAreasWorld(t, map[string]string{project: `{
		"access": {"mode": "open"},
		"email_delivery": {"source": "host_default"},
		"ways": {"companies": "people"},
		"look": {"source": "host_default", "name": "Acme", "link_base": "https://acme.example"}
	}`}, relays.given, func(deps *Deps) {
		deps.Config.SMTPFrom = "relay@example.com"
		deps.DNSResolver = records
	})

	// Somebody who has no account proves an address with the code that is mailed to it, and gets one.
	comesIn := func(address string) *identity.SignedIn {
		ctx := identity.WithCaller(w.in(t, project), identity.Caller{Network: "192.0.2.1"})
		asked, err := w.proof.StartProof(ctx, identity.Start{
			Use: identity.ProofSignIn, Way: identity.WayEmailCode, Address: address,
		})
		require.NoError(t, err)
		code := areasRead(t, areasMails(relays, address, "sign_in_code"), `(?m)^(\d{6})$`)
		done, err := w.proof.FinishProof(ctx, proof.Finish{
			ProofID: asked.Attempt.ID, Answer: identity.Answer{Code: code}, MakeAccount: true,
		})
		require.NoError(t, err)
		require.NotNil(t, done.SignedIn)
		assert.True(t, done.SignedIn.NewAccount)
		return done.SignedIn
	}
	alice := comesIn(alices)

	made, err := w.tenant.Create(w.by(t, project, "CreateTenant", alice.AccessToken), tenant.Creating{Name: "Acme"})
	require.NoError(t, err)
	require.NotEmpty(t, made.Token.AccessToken)
	acme := made.Tenant.ID
	assert.Equal(t, alice.UserID, made.Membership.UserID)
	assert.Equal(t, identity.RoleOwner, made.Membership.Role)
	assert.Equal(t, alices, made.Membership.Through)
	asOwner := func(procedure string) context.Context { return w.by(t, project, procedure, made.Token.AccessToken) }

	// The rule is to ask for a second step, which Alice has to have taken herself.
	rule, err := w.tenant.Of(w.in(t, project), acme)
	require.NoError(t, err)
	doors, err := tenant.ReadDoors(rule)
	require.NoError(t, err)
	doors.Members.TwoSteps = true
	stricter, err := tenant.WithDoors(rule, doors)
	require.NoError(t, err)
	lacks := func() identity.Missing {
		ctx := asOwner("SetTenantRule")
		admitted, err := w.gate.Admit(ctx, gate.Call{
			Procedure: "SetTenantRule", Named: identity.Named{TenantID: acme}, Caller: identity.CallerOf(ctx),
		})
		require.NoError(t, err)
		return admitted.Missing
	}
	save := func() (tenant.Saved, error) {
		return w.tenant.SetRule(asOwner("SetTenantRule"), tenant.Saving{
			TenantID: acme, Rule: stricter, ExpectedVersion: rule.Version,
		})
	}
	assert.NotEmpty(t, lacks())
	_, err = save()
	shutOut := hostedRefused(t, err)
	assert.Equal(t, refusal.RuleCallerShutOut, shutOut.Reason)
	assert.NotEmpty(t, shutOut.Missing)

	own := w.by(t, project, "StartProof", alice.AccessToken)
	authenticator := peopleAuthenticator(own, t, w.areas, w.clock)
	w.clock.Add((30 * time.Second).Milliseconds()) // The code that set it up signs nobody in.
	asked, err := w.proof.StartProof(own, identity.Start{Use: identity.ProofSession, Way: identity.WayAuthenticator})
	require.NoError(t, err)
	second, err := w.proof.FinishProof(own, proof.Finish{
		ProofID: asked.Attempt.ID, Answer: identity.Answer{Code: peopleCode(t, authenticator.Secret, w.clock)},
	})
	require.NoError(t, err)
	require.NotNil(t, second.Proved)

	assert.Empty(t, lacks())
	saved, err := save()
	require.NoError(t, err)
	assert.True(t, saved.Saved)
	kept, err := w.tenant.Of(w.in(t, project), acme)
	require.NoError(t, err)
	doors, err = tenant.ReadDoors(kept)
	require.NoError(t, err)
	assert.True(t, doors.Members.TwoSteps)

	// Bob comes as a guest, whom the rule for members does not ask.
	invited, err := w.member.SendInvitation(asOwner("CreateTenantInvitation"), member.ToInvite{
		TenantID: acme, Email: bobs, Role: identity.RoleGuest,
	})
	require.NoError(t, err)
	assert.Equal(t, member.MailSent, invited.Mail)
	assert.Empty(t, invited.Token, "it is in the mail alone")
	link, err := url.QueryUnescape(areasRead(t, areasMails(relays, bobs, "invitation"),
		`(?m)^https://acme\.example/tenant-invitation\?token=(\S+)$`))
	require.NoError(t, err)
	bob := comesIn(bobs)
	accepted, err := w.member.AcceptByToken(w.by(t, project, "AcceptTenantInvitation", bob.AccessToken), link, "")
	require.NoError(t, err)
	assert.Equal(t, bob.UserID, accepted.Member.UserID)
	assert.Equal(t, identity.RoleGuest, accepted.Member.Role)
	assert.Equal(t, identity.PlaceActive, accepted.Member.Status)
	inside, err := jwt.VerifyRequestToken(accepted.Token.AccessToken, w.h.signer, "", false)
	require.NoError(t, err)
	assert.Equal(t, acme, inside.Tenant)

	// An address is the company's to take back once the domain is.
	takeBack := func(requestID string) (identity.Taken, error) {
		return w.member.TakeBackAddress(asOwner("TakeBackAddress"), acme, bobs, requestID,
			&identitypb.TakeBackAddressRequest{TenantId: acme, Address: bobs, ClientRequestId: requestID})
	}
	_, err = takeBack("too-early")
	peopleRefused(t, err, connect.CodeFailedPrecondition, refusal.TakeBackNotOurs)

	added, err := w.tenant.AddDomain(asOwner("CreateDomain"), acme, "acme.example", "dns_txt")
	require.NoError(t, err)
	_, err = w.tenant.CheckDomain(asOwner("VerifyDomain"), added.Domain.ID)
	peopleRefused(t, err, connect.CodePermissionDenied, refusal.DomainRecordNotPublished)
	records.publish(added.RecordName, added.RecordValue)
	verified, err := w.tenant.CheckDomain(asOwner("VerifyDomain"), added.Domain.ID)
	require.NoError(t, err)
	assert.Equal(t, "verified", verified.Status)

	want := identity.Taken{Addresses: 1, SessionsEnded: 1, PlacesPaused: 1, AccountsClosed: 1}
	taken, err := takeBack("take-bobs")
	require.NoError(t, err)
	assert.Equal(t, want, taken, "nothing else opened the account")
	taken, err = takeBack("take-bobs")
	require.NoError(t, err)
	assert.Equal(t, want, taken, "a call that is sent again is answered as the first")

	holds := func(address string) *identity.Identifier {
		held, err := w.account.Holder(w.in(t, project), identity.Name{Kind: identity.KindEmail, Value: address})
		require.NoError(t, err)
		return held
	}
	assert.Nil(t, holds(bobs))
	if stays := holds(alices); assert.NotNil(t, stays) {
		assert.Equal(t, alice.UserID, stays.UserID)
	}
	place, err := store.NewMemberships(w.db).Get(w.in(t, project), project, acme, bob.UserID)
	require.NoError(t, err)
	assert.Nil(t, place)

	// What each did is in the one list, whichever area wrote it.
	lines, err := store.NewAuditEvents(w.db).Page(w.in(t, project), store.ProjectAuditFilter{Limit: 100})
	require.NoError(t, err)
	var types []string
	for _, line := range lines {
		types = append(types, line.EventType)
	}
	for _, wrote := range []string{"sign_up", "tenant_created", "totp_enabled", "address_taken_back"} {
		assert.Contains(t, types, wrote)
	}

	// The mail that proves an address is asked of the area of older calls, which begins a proof like any other.
	w.clock.Add(time.Hour.Milliseconds())
	before := len(areasMails(relays, alices, "sign_in_code"))
	ctx := identity.WithCaller(w.in(t, project), identity.Caller{Network: "192.0.2.1"})
	require.NoError(t, w.proof.Verify(ctx, alice.UserID, "", ""))
	assert.Len(t, areasMails(relays, alices, "sign_in_code"), before+1)
}
