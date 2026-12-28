package connect

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/config"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/repo"
	pgrepo "github.com/elloloop/identity/internal/repo/postgres"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/ways"
	"github.com/elloloop/identity/internal/words"
	"github.com/elloloop/identity/pkg/oauth"
)

// asksWorld is a server's own database, with the code that reads the sections of its projects from there.
type asksWorld struct {
	projectSettings
	projects *pgrepo.ProjectStore
	db       *store.DB
}

func newAsksWorld(t *testing.T, cfg *config.Config) *asksWorld {
	t.Helper()
	dsn := storetest.DSN(t)
	built, err := repo.Build(t.Context(), repo.Config{
		PostgresDSN: dsn, PostgresMaxConns: 4, ProjectID: cfg.DefaultProjectID,
		RequireVerifiedAuthDomain: true,
	}, zap.NewNop())
	require.NoError(t, err)
	t.Cleanup(built.Close)
	_, err = built.ProjectStore.EnsureDefaultProject(t.Context(), cfg.DefaultProjectID, cfg.DefaultProjectID, "Main")
	require.NoError(t, err)

	pooled, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	pooled.PrepareConn = store.PrepareConn
	pool, err := pgxpool.NewWithConfig(t.Context(), pooled)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	hosts := oauth.NewRegistry()
	hosts.Register("google", asksClient{})
	hosts.Register("microsoft", asksClient{})
	auth := asksAuth(t, built.Repository, cfg, hosts).WithActiveProjects(built.ProjectStore)
	return &asksWorld{
		projectSettings: projectSettings{cfg: cfg, auth: auth},
		projects:        built.ProjectStore, db: store.New(pool),
	}
}

// keep stores a project with these settings. host is its verified address, and empty for one that has none.
func (w *asksWorld) keep(t *testing.T, id, host, settings string) {
	t.Helper()
	_, err := w.projects.CreateProject(t.Context(), &service.AdminProject{ID: id, StorageScopeID: id, Name: id})
	require.NoError(t, err)
	_, _, err = w.projects.UpdateProjectConfig(t.Context(), id, 0, settings)
	require.NoError(t, err)
	if host != "" {
		require.NoError(t, w.projects.EnsureAuthDomain(t.Context(), id, host, true, time.Now().UnixMilli()))
	}
}

// in returns ctx for a project that is stored, which lets people in by a password and by a provider.
func (w *asksWorld) in(ctx context.Context, t *testing.T, id string) context.Context {
	t.Helper()
	ctx, err := projectScopes{w.cfg, w.projects}.Into(ctx, id)
	require.NoError(t, err)
	return identity.WithProject(ctx, identity.Project{ID: id, Ways: identity.ProjectWays{
		Allowed: []string{identity.WayPassword, identity.WayProvider}, Times: identity.Times{ProofSeconds: 600},
	}})
}

// asksNoPasskeys is the part that keeps passkeys, where nobody has one yet.
type asksNoPasskeys struct{ ways.Credentials }

func (asksNoPasskeys) PasskeysOf(context.Context, string) ([]identity.PasskeyCredRecord, error) {
	return nil, nil
}

// prompt is the relying party a new passkey is made for on the page at host.
func (w *asksWorld) prompt(ctx context.Context, host string) (id, name string, err error) {
	ceremonies := ways.New(ways.Deps{
		DB: w.db, Challenges: store.NewPasskeyChallenges(w.db), Credentials: asksNoPasskeys{}, Parties: w.projectSettings, Log: zap.NewNop(),
	}).Ceremonies()
	options, err := ceremonies.BeginNew(service.WithRequestHost(ctx, host), identity.NewID(), identity.NewID(), asksEmail("alice@acme.example", "acme.example"))
	if err != nil {
		return "", "", err
	}
	var asked struct {
		PublicKey struct {
			RP struct{ ID, Name string } `json:"rp"`
		} `json:"publicKey"`
	}
	err = json.Unmarshal([]byte(options), &asked)
	return asked.PublicKey.RP.ID, asked.PublicKey.RP.Name, err
}

func TestTheAnswersAreWhatTheOldCodeDoes(t *testing.T) {
	t.Parallel()
	w := newAsksWorld(t, asksConfig())

	t.Run("whom a project lets in", func(t *testing.T) {
		names := map[string]identity.Name{
			"alice":           asksEmail("alice@acme.example.com", "acme.example.com"),
			"carol":           asksEmail("carol@staff.example.com", "staff.example.com"),
			"bob":             asksEmail("bob@beta.example.com", "beta.example.com"),
			"dan":             asksEmail("dan@rival.example.com", "rival.example.com"),
			"erin":            asksEmail("erin@rival.example.com", "rival.example.com"),
			"frank":           asksEmail("frank@gmail.com", "gmail.com"),
			"username":        {Kind: identity.KindUsername, Value: "alice"},
			"number":          {Kind: identity.KindPhone, Value: "+15550100"},
			"provider, alice": {Kind: identity.KindProvider, Source: "google", Value: "1001", Address: "alice@acme.example.com"},
			"provider, dan":   {Kind: identity.KindProvider, Source: "google", Value: "1002", Address: "dan@rival.example.com"},
		}
		all := []string{"alice", "carol", "bob", "dan", "erin", "frank", "username", "number", "provider, alice", "provider, dan"}
		notBlocked := []string{"alice", "carol", "bob", "erin", "username", "number", "provider, alice"}
		listed := []string{"alice", "carol", "provider, alice"}
		const blocks = `"blocked_domains":["rival.example.com"],"block_public_email_domains":true,"exempt_emails":["erin@rival.example.com"]`
		// signsIn and signsUp are what accessPermits of internal/service says of each name, written down from there. One
		// who was invited gets an account exactly where they could sign in. Nobody signs themselves up with a username
		// where domains are blocked, as a username says nothing about the domain somebody is at.
		for id, tc := range map[string]struct {
			access  string
			signsIn []string
			signsUp []string
		}{
			"open":           {`{"mode":"open"}`, all, all},
			"open-blocks":    {`{"mode":"open",` + blocks + `}`, notBlocked, []string{"alice", "carol", "bob", "erin", "number", "provider, alice"}},
			"listed":         {`{"mode":"allowlist","allowed_emails":["alice@acme.example.com"],"allowed_domains":["staff.example.com"]}`, listed, listed},
			"listed-domains": {`{"mode":"allowlist","allowed_domains":["rival.example.com"]}`, []string{"dan", "erin", "provider, dan"}, []string{"dan", "erin", "provider, dan"}},
			"listed-blocks":  {`{"mode":"allowlist","allowed_domains":["rival.example.com","gmail.com","staff.example.com"],` + blocks + `}`, []string{"carol", "erin"}, []string{"carol", "erin"}},
			"invite":         {`{"mode":"invite"}`, all, nil},
			"invite-blocks":  {`{"mode":"invite",` + blocks + `}`, notBlocked, nil},
			"closed":         {`{"mode":"closed"}`, nil, nil},
			"unset":          {`{}`, nil, nil},
		} {
			w.keep(t, id, "", `{"accounts":{"username_signup":"self"},"access":`+tc.access+`}`)
			ctx := w.in(t.Context(), t, id)
			for who, name := range names {
				in, up, invited := w.SignIn(ctx, name), w.SignUp(ctx, name, false), w.SignUp(ctx, name, true)
				assert.Equal(t, slices.Contains(tc.signsIn, who), in == nil, "%s: SignIn of %s: %v", id, who, in)
				assert.Equal(t, slices.Contains(tc.signsUp, who), up == nil, "%s: SignUp of %s: %v", id, who, up)
				assert.Equal(t, slices.Contains(tc.signsIn, who), invited == nil, "%s: SignUp of %s, who was invited: %v", id, who, invited)
			}
		}
	})

	t.Run("where people sign in and come back to", func(t *testing.T) {
		github, err := json.Marshal(asksGitHub(t))
		require.NoError(t, err)
		// Which of the server's own clients a project that says nothing uses is the server's setting.
		starts := map[string][]string{
			"own-client": {"github"}, "hosts-client": {"google"}, "both-clients": {"github", "google"},
			w.cfg.DefaultProjectID: {"google", "microsoft"},
		}
		for id, settings := range map[string]string{
			"own-client":           `{"oauth":{"github":` + string(github) + `},"return_urls":{"source":"project","allowed":["https://app.acme.example/back"]}}`,
			"hosts-client":         `{"oauth":{"google":{"source":"host_default"},"apple":{"source":"host_default"}},"return_urls":{"source":"host_default"}}`,
			"both-clients":         `{"oauth":{"github":` + string(github) + `,"google":{"source":"host_default"},"microsoft":{"source":"none"}},"return_urls":{"source":"none"}}`,
			"nobodys":              `{}`,
			w.cfg.DefaultProjectID: "",
		} {
			if settings != "" {
				w.keep(t, id, "", settings)
			}
			ctx := w.in(t.Context(), t, id)
			clients, err := w.Clients(ctx)
			require.NoError(t, err, id)
			for _, provider := range []string{"apple", "github", "google", "microsoft", "oidc"} {
				_, listed := clients[provider]
				assert.Equal(t, slices.Contains(starts[id], provider), listed, "%s: Clients, and %s", id, provider)
			}
			list, err := w.auth.ReturnAllowlist(ctx)
			require.NoError(t, err, id)
			for _, address := range []string{
				"https://app.acme.example/back", "https://app.acme.example/back/again", "https://app.acme.example/", "https://app.test/",
				"https://app.beta.example/back", "com.example.acme:/back", "/back", "",
			} {
				got, err := w.Allows(ctx, address)
				require.NoError(t, err, id)
				assert.Equal(t, list.Allows(address), got, "%s: Allows, and %q", id, address)
			}
		}
	})

	t.Run("the name a passkey's prompt shows", func(t *testing.T) {
		for id, settings := range map[string]string{
			"party-own":     `{"passkey":{"rp_id":"party-own.example","rp_name":"Acme","origin":"https://login.party-own.example"}}`,
			"party-unnamed": `{"passkey":{"source":"project","rp_id":"login.party-unnamed.example","origin":"https://login.party-unnamed.example"}}`,
			"party-hosts":   `{"passkey":{"source":"host_default"}}`,
			"party-named":   `{"passkey":{"source":"host_default","rp_name":"Beta"}}`,
			"party-entry":   `{"passkey":{"source":"host_default","rp_name":"Beta"}}`,
			"party-none":    `{"passkey":{"source":"none"}}`,
			"party-nothing": `{}`,
		} {
			w.keep(t, id, "login."+id+".example", settings)
		}
		const table = `[
			{"host":"login.party-named.example","rp_id":"party-named.example","origins":["https://login.party-named.example"]},
			{"host":"login.party-entry.example","rp_id":"party-entry.example","rp_name":"Beta sign-in","origins":["https://login.party-entry.example"]}]`
		for server, tc := range map[string]struct {
			cfg   *config.Config
			names map[string]string
		}{
			"one party": {w.cfg, map[string]string{
				"party-own": "Acme", "party-unnamed": "login.party-unnamed.example", "party-hosts": "Example", "party-named": "Beta", "party-entry": "Beta",
				"party-none": "", "party-nothing": "",
			}},
			"a table": {asksTable(t, table), map[string]string{
				"party-own": "Acme", "party-unnamed": "login.party-unnamed.example", "party-hosts": "", "party-named": "Beta", "party-entry": "Beta sign-in",
				"party-none": "", "party-nothing": "",
			}},
		} {
			on := *w
			on.cfg = tc.cfg
			for id, want := range tc.names {
				ctx := on.in(t.Context(), t, id)
				name, whose, err := on.RelyingParty(ctx)
				require.NoError(t, err)
				assert.Equal(t, want, name, "%s, %s: RelyingParty", server, id)
				_, shown, err := on.prompt(ctx, "login."+id+".example")
				if want == "" {
					assert.Equal(t, words.FromNone, whose, "%s, %s: RelyingParty", server, id)
					requireAsksRefusal(t, err, connect.CodeUnavailable, refusal.PasskeysUnavailable)
					continue
				}
				require.NoError(t, err, "%s, %s: a passkey", server, id)
				assert.Equal(t, shown, name, "%s, %s: RelyingParty and the prompt", server, id)
			}
		}
	})
}

func TestAnsweredForTheProjectOfTheContext(t *testing.T) {
	t.Parallel()
	const acmeHost, betaHost = "login.acme.example", "login.beta.example"
	cfg := asksTable(t, `[{"host":"`+acmeHost+`","rp_id":"acme.example","rp_name":"Acme sign-in","origins":["https://`+acmeHost+`"]}]`)
	cfg.ManagedAccountsEnabled = true
	w := newAsksWorld(t, cfg)
	github, err := json.Marshal(asksGitHub(t))
	require.NoError(t, err)
	settings := func(access, accounts, login, clients, party, returns string) string {
		return fmt.Sprintf(`{"access":%s,"accounts":%s,"login":%s,"oauth":%s,"passkey":%s,"return_urls":{"source":"project","allowed":[%q]}}`,
			access, accounts, login, clients, party, returns)
	}
	w.keep(t, "acme", acmeHost, settings(
		`{"mode":"invite","admit_tenant_invitations":true,"admit_managed_accounts":true}`, `{"email_signup":"self","username_signup":"self"}`,
		`{"password_signup":"on","require_verified_email":"off","password_min_length":20}`, `{"google":{"source":"host_default"}}`,
		`{"rp_id":"acme.example","rp_name":"Acme","origin":"https://`+acmeHost+`"}`, "https://app.acme.example/back",
	))
	w.keep(t, "beta", betaHost, settings(
		`{"mode":"allowlist","allowed_domains":["beta.example"]}`, `{"email_signup":"off","username_signup":"off"}`,
		`{"password_signup":"off","require_verified_email":"on","password_min_length":12}`, `{"github":`+string(github)+`}`,
		`{"rp_id":"beta.example","rp_name":"Beta","origin":"https://`+betaHost+`"}`, "https://app.beta.example/back",
	))
	w.keep(t, "gamma", "", `{"passkey":{"source":"host_default"}}`)

	// The request came to the first one's host, and has its sections, when the second is put there.
	atAcme := service.WithRequestHost(w.in(t.Context(), t, "acme"), acmeHost)
	alice, bob := asksEmail("alice@acme.example", "acme.example"), asksEmail("bob@beta.example", "beta.example")
	type answers struct {
		SignIn, SignUp, Invited     []bool
		InvitedSignUp, MadeAccounts bool
		ProvedFirst, EmailAccounts  bool
		MinLength                   int32
		Clients                     map[string]string
		Returns                     []bool
		Origin, Of, Party, Whose    string
		Own                         bool
		PartyID, PartyFault         string
	}
	ask := func(ctx context.Context) (a answers) {
		for _, n := range []identity.Name{alice, bob} {
			a.SignIn = append(a.SignIn, w.SignIn(ctx, n) == nil)
			a.SignUp = append(a.SignUp, w.SignUp(ctx, n, false) == nil)
			a.Invited = append(a.Invited, w.SignUp(ctx, n, true) == nil)
		}
		for _, address := range []string{"https://app.acme.example/back", "https://app.beta.example/back"} {
			allowed, err := w.Allows(ctx, address)
			require.NoError(t, err)
			a.Returns = append(a.Returns, allowed)
		}
		var err error
		a.InvitedSignUp, err = w.InvitedSignUp(ctx)
		require.NoError(t, err)
		a.MadeAccounts, err = w.MadeAccounts(ctx, identity.Tenant{ID: "tenant-acme"})
		require.NoError(t, err)
		a.ProvedFirst, err = w.ProvedFirst(ctx)
		require.NoError(t, err)
		a.EmailAccounts, err = w.EmailAccounts(ctx)
		require.NoError(t, err)
		a.MinLength, err = w.MinLength(ctx)
		require.NoError(t, err)
		a.Clients, err = w.Clients(ctx)
		require.NoError(t, err)
		a.Origin, a.Own, err = w.Origin(ctx)
		require.NoError(t, err)
		a.Of, err = w.Of(ctx)
		require.NoError(t, err)
		a.Party, a.Whose, err = w.RelyingParty(ctx)
		require.NoError(t, err)
		set, _, err := w.Party(ctx)
		require.NoError(t, err)
		a.PartyID, a.PartyFault = set.Own.ID, set.OwnFault
		return a
	}
	assert.Equal(t, answers{
		SignIn: []bool{true, true}, SignUp: []bool{false, false}, Invited: []bool{true, true},
		InvitedSignUp: true, MadeAccounts: true, ProvedFirst: false, EmailAccounts: true, MinLength: 20,
		Clients: map[string]string{"google": words.FromHost}, Returns: []bool{true, false},
		Origin: "https://" + acmeHost, Own: true, Of: "https://" + acmeHost, Party: "Acme", Whose: words.FromProject, PartyID: "acme.example",
		PartyFault: `passkey.rp_id "acme.example": passkey.rp_id must not be, or be a parent of, the host's relying party`,
	}, ask(atAcme))
	inBeta := w.in(atAcme, t, "beta")
	assert.Equal(t, answers{
		SignIn: []bool{false, true}, SignUp: []bool{false, false}, Invited: []bool{false, false},
		InvitedSignUp: false, MadeAccounts: false, ProvedFirst: true, EmailAccounts: false, MinLength: 12,
		Clients: map[string]string{"github": words.FromProject}, Returns: []bool{false, true},
		Origin: "https://" + betaHost, Own: true, Of: "https://" + betaHost, Party: "Beta", Whose: words.FromProject, PartyID: "beta.example",
	}, ask(inBeta))
	id, name, err := w.prompt(inBeta, acmeHost)
	require.NoError(t, err)
	assert.Equal(t, "beta.example", id, "the passkey is for the project's own party")
	assert.Equal(t, "Beta", name)

	// One without an address of its own gets the server's, and not that of the host the request came to.
	inGamma := w.in(atAcme, t, "gamma")
	at, own, err := w.Origin(inGamma)
	require.NoError(t, err)
	assert.Equal(t, asksIssuer, at)
	assert.False(t, own)
	_, err = w.Of(inGamma)
	requireAsksRefusal(t, err, connect.CodeFailedPrecondition, refusal.SettingInvalid)
	name, whose, err := w.RelyingParty(inGamma)
	require.NoError(t, err)
	assert.Empty(t, name, "the server's entry is for the first one's host")
	assert.Equal(t, words.FromNone, whose)
}
