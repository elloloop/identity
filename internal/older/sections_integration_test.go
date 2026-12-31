package older

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/door"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/settings"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
	"github.com/elloloop/identity/internal/words"
)

// moveDone is the version whose new tables are filled.
const moveDone = 100

// carrySeals is a server without a key: every project here keeps its addresses whole.
type carrySeals struct{ settings.Seals }

func (carrySeals) HasKey() bool { return false }

// carryScopes puts nothing into the context, as nothing here reads the other sections of a project from it.
type carryScopes struct{}

func (carryScopes) Forget(string) {}

func (carryScopes) Into(ctx context.Context, _ string) (context.Context, error) { return ctx, nil }

// carryReal is one server's service with the settings as they are when it runs, and its settings. The server sends to
// phones, and has a look and an address of its own.
func carryReal(db *store.DB, said *tellSaid) (*Service, *settings.Service) {
	host := settings.Defaults()
	host.Look.Name, host.Look.LinkBase = "Example", "https://app.example.com"
	projects := settings.New(settings.Deps{
		DB: db, Projects: store.NewProjects(db), Names: store.NewIdentifiers(db), Events: said, Seals: carrySeals{}, Scopes: carryScopes{},
		Host: host, KeepMs: 60_000,
		LookFits: words.CheckLook,
		Record:   func(string, string) string { return "" },
	})
	return New(Deps{
		DB: db, Steps: store.NewUpgradeSteps(db), Move: store.NewOlderMove(db), Events: said, Teller: said,
		Projects: projects, Kept: projects.Carrier(), SharedIssuer: lookShared,
		Host: Host{OwnProjects: []string{"own"}, Phones: true, LockoutSeconds: 900},
	}), projects
}

// carryJSON is a value as JSON, for comparing what holds JSON the database wrote with its own spaces.
func carryJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	require.NoError(t, err)
	return string(raw)
}

// carryKeys is every section of a configuration as it is written.
func carryKeys(t *testing.T, config string) map[string]string {
	t.Helper()
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(config), &raw))
	keys := map[string]string{}
	for key, value := range raw {
		keys[key] = string(value)
	}
	return keys
}

// carryAtDoor is what somebody with an address and a password has still to prove, after one proof, at a company that
// has no rule of its own.
func carryAtDoor(ways identity.ProjectWays, proof identity.SessionProof) identity.Missing {
	proof.SID, proof.ProvedAtMs = "session", 1_000
	return door.New().Company(identity.Visitor{
		UserID: "alice", Kind: identity.ClaimPerson, Project: ways, NowMs: 2_000,
		Membership: identity.TenantMembership{
			ID: "place", TenantID: "acme", UserID: "alice", IdentifierID: "home", Role: identity.RoleMember, Status: identity.PlaceActive,
		},
		Rule: identity.TenantRule{
			TenantID: "acme", Members: json.RawMessage(`{}`), Guests: json.RawMessage(`{}`), GuestsElsewhere: identity.GuestsElsewhereAnywhere,
		},
		Identifiers: []identity.Identifier{{
			ID: "home", UserID: "alice", Kind: identity.KindEmail, Value: "alice@example.com", Address: "alice@example.com", Domain: "example.com",
			Use: identity.ForSignIn, State: identity.IdentifierActive, ProvedAtMs: 1,
		}},
		Credentials: []identity.Credential{{Kind: door.HeldPassword}},
		Proofs:      []identity.SessionProof{proof},
	})
}

// carryChosen are the settings of a project that chose most of what there was to choose.
const carryChosen = `{
	"cors": {"allowed_origins": ["https://app.beta.example"]},
	"rate_limits": {"login_per_minute": 7, "factor": 1.50, "note": "Größe"},
	"login": {"allowed_methods": "email_otp, Passkey", "require_2fa": true, "password_min_length": 12},
	"recovery_emails": {"enabled": true, "max": 3, "hold_seconds": 129600},
	"phone": {"enabled": false},
	"branding": {
		"product_name": "Beta", "logo_url": "https://static.beta.example/logo.png", "primary_color": "#0044ff",
		"support_email": "help@beta.example", "terms_url": "https://beta.example/terms", "privacy_url": "https://beta.example/privacy",
		"email_from": "hello@beta.example", "email_from_name": "Beta Team", "totp_issuer": "Beta app",
		"email_link_base_url": "https://app.beta.example"
	},
	"products": {"desk": {"audience": "desk", "branding": {"product_name": "Beta"}}}
}`

// carryFour adds four projects as they were before the move: one that set nothing, one that chose, the server's own
// and a suspended one.
func carryFour(t *testing.T, db *store.DB) {
	t.Helper()
	carryProject(t, db, "plain", "active", `{}`)
	carryProject(t, db, "chosen", "active", carryChosen)
	lookAdd(t, db, "chosen", "project_auth_domains", lookRow{"hostname": "beta.example"})
	carryProject(t, db, "own", "active", `{"retention": {"audit_days": 30}}`)
	carryProject(t, db, "shut", "suspended", `{"tenants": {"self_service": true}, "cors": {"allowed_origins": []}}`)
}

func TestAProjectKeepsWhatItHadSet(t *testing.T) {
	t.Parallel()

	t.Run("four projects, once", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, storetest.Newest(t))
		carryFour(t, db)
		before := carryRows(t, db)
		s, projects := carryReal(db, &tellSaid{lines: store.NewAuditEvents(db)})

		changed, err := s.CarrySettings(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 4, changed)
		after := carryRows(t, db)

		ways := func(change func(*identity.ProjectWays)) identity.ProjectWays {
			w := settings.DefaultWays()
			w.MaxEmails = 2
			w.Allowed = []string{
				identity.WayEmailCode, identity.WayPassword, identity.WayPasskey, identity.WayProvider, identity.WayCompany,
				identity.WayPhoneCode, identity.WayAuthenticator, identity.WayRecoveryCode,
			}
			change(&w)
			return w
		}
		look := func(change func(*identity.ProjectLook)) identity.ProjectLook {
			l := settings.DefaultLook()
			change(&l)
			return l
		}
		for id, want := range map[string]struct {
			ways identity.ProjectWays
			look identity.ProjectLook
			// left is what is left of the sections that lost a part, and every other one there was is in same.
			left map[string]string
			same []string
		}{
			"plain": {ways: ways(func(*identity.ProjectWays) {}), look: look(func(*identity.ProjectLook) {})},
			"chosen": {
				ways: ways(func(w *identity.ProjectWays) {
					w.Allowed = []string{identity.WayEmailCode, identity.WayPasskey, identity.WayAuthenticator, identity.WayRecoveryCode}
					w.CompanySignIn = false
					w.TwoSteps = true
					w.MaxEmails = 4
					w.Times.RecoveryHoldDays = 2
				}),
				look: look(func(l *identity.ProjectLook) {
					l.Name = "Beta"
					l.LogoURL, l.LogoHosts = "https://static.beta.example/logo.png", []string{"static.beta.example"}
					l.Color, l.Support = "#0044ff", "help@beta.example"
					l.TermsURL, l.PrivacyURL = "https://beta.example/terms", "https://beta.example/privacy"
					l.SenderAddress, l.SenderName = "hello@beta.example", "Beta Team"
					l.LinkBase, l.AuthenticatorName = "https://app.beta.example", "Beta app"
				}),
				left: map[string]string{
					"login": `{"password_min_length": 12}`, "products": `{"desk":{"audience":"desk"}}`,
				},
				same: []string{"cors", "rate_limits"},
			},
			"own": {
				ways: ways(func(*identity.ProjectWays) {}),
				look: look(func(l *identity.ProjectLook) {
					l.Source, l.LinkBase = settings.SourceHost, "https://app.example.com"
				}),
				same: []string{"retention"},
			},
			"shut": {
				ways: ways(func(w *identity.ProjectWays) { w.Companies = companiesPeople }), look: look(func(*identity.ProjectLook) {}),
				same: []string{"cors"},
			},
		} {
			sections, err := settings.Read(after[id].ConfigJSON)
			require.NoError(t, err, id)
			assert.JSONEq(t, carryJSON(t, want.ways), carryJSON(t, sections.Ways), id)
			assert.Equal(t, want.look, sections.Look, id)

			was, is := carryKeys(t, before[id].ConfigJSON), carryKeys(t, after[id].ConfigJSON)
			assert.ElementsMatch(t, slices.Concat(want.same, slices.Collect(maps.Keys(want.left)), []string{"ways", "look"}),
				slices.Collect(maps.Keys(is)), id)
			for _, key := range want.same {
				assert.Equal(t, was[key], is[key], "%s %s", id, key)
			}
			for key, left := range want.left {
				assert.JSONEq(t, left, is[key], "%s %s", id, key)
			}
			assert.Equal(t, before[id].Status, after[id].Status, id)
			assert.Len(t, tellLines(t, db, id), 1, id)
		}

		password := identity.SessionProof{Way: identity.WayPassword}
		code := identity.SessionProof{Way: identity.WayEmailCode, IdentifierID: "home"}
		ctx, err := projects.With(t.Context(), "chosen")
		require.NoError(t, err)
		chosen := identity.ProjectOf(ctx).Ways
		missing := carryAtDoor(chosen, password)
		require.Len(t, missing, 1, "a password opens nothing, as before")
		assert.Equal(t, identity.Need{Way: identity.WayEmailCode, IdentifierID: "home"}, missing[0][0], "what somebody has goes before what they may add")
		assert.Empty(t, carryAtDoor(chosen, code))
		ctx, err = projects.With(t.Context(), "plain")
		require.NoError(t, err)
		assert.Empty(t, carryAtDoor(identity.ProjectOf(ctx).Ways, password), "where nobody turned it off it does")

		again, _ := carryReal(db, &tellSaid{lines: store.NewAuditEvents(db)})
		changed, err = again.CarrySettings(t.Context())
		require.NoError(t, err)
		assert.Zero(t, changed)
		assert.Equal(t, after, carryRows(t, db))
		for id := range after {
			assert.Len(t, tellLines(t, db, id), 1, id)
		}
	})
	t.Run("what one project set stops none of them", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, storetest.Newest(t))
		carryFour(t, db)
		for id, config := range map[string]string{
			"too-long":  `{"non_human_identities": {"key_max_lifetime_days": 400}}`,
			"worded":    `{"login": {"lockout_seconds": "alice@acme.example"}}`,
			"unknown":   `{"login": {"allowed_methods": "fax"}}`,
			"long-name": `{"branding": {"product_name": "` + strings.Repeat("A", 81) + `"}}`,
			"mark":      `{"branding": {"product_name": "Acme", "logo_url": "http://acme.example/mark.png"}}`,
			"listed":    `[]`,
		} {
			carryProject(t, db, id, "active", config)
		}
		s, projects := carryReal(db, &tellSaid{lines: store.NewAuditEvents(db)})
		core, lines := observer.New(zap.InfoLevel)
		s.Log = zap.New(core)

		changed, err := s.CarrySettings(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 9, changed)
		var said []string
		for _, line := range lines.FilterMessage("project_setting_set_aside").All() {
			said = append(said, fmt.Sprint(line.ContextMap()["project_id"], " ", line.ContextMap()["setting"]))
		}
		assert.Subset(t, said, []string{
			"too-long ways.non_human_key_max_age_seconds", "worded login.lockout_seconds", "unknown ways.allowed",
			"long-name look.name", "mark look.logo_url",
		})
		for _, id := range []string{"too-long", "worded", "unknown", "long-name", "mark"} {
			_, err := projects.With(t.Context(), id)
			assert.NoError(t, err, id)
		}
	})
	t.Run("a sender on a domain nobody showed is carried as it is", func(t *testing.T) {
		t.Parallel()
		db, _ := storetest.At(t, storetest.Newest(t))
		carryProject(t, db, "one", "active", `{"branding": {"product_name": "Acme", "email_from": "hello@beta.example"}}`)
		s, projects := carryReal(db, &tellSaid{lines: store.NewAuditEvents(db)})

		changed, err := s.CarrySettings(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 1, changed)
		ctx, err := projects.With(t.Context(), "one")
		require.NoError(t, err)
		assert.Equal(t, "hello@beta.example", identity.ProjectOf(ctx).Look.SenderAddress)
	})
	t.Run("a delegated grant goes on", func(t *testing.T) {
		t.Parallel()
		db, to := storetest.At(t, moveEmpty) // No client is registered once the programs are there.
		ctx := lookCtx(t.Context(), "one")
		carryProject(t, db, "one", "active", `{
			"login": {"allowed_methods": "email_otp", "require_2fa": true}, "recovery_emails": {"enabled": true},
			"branding": {"product_name": "Acme"}, "products": {"desk": {"branding": {"product_name": "Acme Desk"}}}
		}`)
		lookAdd(t, db, "one", "users", lookRow{"id": "owner"})
		lookAdd(t, db, "one", "oauth_clients", lookRow{"id": "helper"})
		lookAdd(t, db, "one", "non_human_identity_authorizations", lookRow{
			"id": "grant", "client_id": "helper", "owner_id": "owner", "non_human_identity_id": "robot", "human_sid": "session",
			"expires_at_ms": identity.NowMs() + 60*60*1000,
		})
		require.NoError(t, to(storetest.Newest(t)))
		revokedAt := func() int64 {
			rows, err := db.Query(ctx, `SELECT revoked_at_ms FROM non_human_identity_authorizations WHERE project_id = $1 AND id = 'grant'`, "one")
			require.NoError(t, err)
			at, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[int64])
			require.NoError(t, err)
			return at
		}

		s, _ := carryReal(db, &tellSaid{lines: store.NewAuditEvents(db)})
		changed, err := s.CarrySettings(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 1, changed)
		assert.Zero(t, revokedAt())

		_, err = db.Exec(ctx, `UPDATE projects SET config_json = config_json || '{"login": {"lockout_seconds": 5}}' WHERE id = $1`, "one")
		require.NoError(t, err)
		assert.Positive(t, revokedAt(), "a change it does hang on ends it")
	})
}
