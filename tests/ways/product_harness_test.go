//go:build e2e || load

package ways

import (
	"encoding/json"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/jwt"
)

// productFails runs do on a World that has a test of its own meanwhile, and returns that test, which do may have ended.
func productFails(t *testing.T, w *World, do func()) *worldT {
	t.Helper()
	theirs := w.T
	defer func() { w.T = theirs }()
	return failing(t, func(own *worldT) {
		w.T = own
		do()
	})
}

func TestAProductStartsReadyToUse(t *testing.T) {
	t.Parallel()
	const terms = "https://www.harbour.example/terms"
	w := New(t, Set("look.terms_url", terms))
	harbour := w.Product
	assert.Empty(t, w.Post.To(""), "mail came before the journey began")
	assert.Zero(t, w.Post.Tries())
	assert.JSONEq(t, `"`+terms+`"`, string(harbour.Setting("look.terms_url")))
	assert.JSONEq(t, `"people"`, string(harbour.Setting("ways.companies")))

	now := Do(w, harbour.Owner.GetProjectSettings, &pb.GetProjectSettingsRequest{ProjectId: harbour.ID})
	changed := Do(w, harbour.Owner.UpdateProjectSettings, &pb.UpdateProjectSettingsRequest{
		ProjectId: harbour.ID, ExpectedVersion: now.GetVersion(),
		SettingsJson: `{"ways": {"companies": "staff"}}`,
	})
	assert.Greater(t, changed.GetVersion(), now.GetVersion())

	alice := w.Person(postReader)
	alice.SignUp()
	letters := w.Post.To(postReader)
	require.Len(t, letters, 1)
	assert.Contains(t, letters[0].From, "login@auth.harbour.example")
	assert.Same(t, harbour, w.productOf(letters[0]))

	beta := w.Another("Beta")
	assert.Len(t, w.Post.To(""), 1, "making a product took a letter away, or left one of its own")
	assert.NotEqual(t, harbour.ID, beta.ID)
	assert.NotEqual(t, harbour.Host, beta.Host)
	assert.JSONEq(t, `"people"`, string(beta.Setting("ways.companies")))
	assert.JSONEq(t, `""`, string(beta.Setting("look.terms_url")))
	Refused(w, harbour.Owner.GetProjectSettings, &pb.GetProjectSettingsRequest{ProjectId: beta.ID},
		connect.CodePermissionDenied, refusal.CallerNotOfProject)

	there := beta.Person(postReader)
	there.SignUp() // It would open the account of the first product, if the two shared any.
	assert.NotEqual(t, alice.ID, there.ID)
	letters = w.Post.To(postReader)
	require.Len(t, letters, 2)
	assert.Contains(t, letters[1].From, "login@auth.beta.example")
	assert.Same(t, beta, w.productOf(letters[1]))

	own := productFails(t, w, func() { w.Another("Gamma", Setting{"look.no_such_setting", true}) })
	assert.Contains(t, own.told(), "setting look.no_such_setting of Gamma was refused")
}

func TestStaffedCallsByName(t *testing.T) {
	t.Parallel()
	w := New(t)
	h := w.Product.host
	first := h.admin
	require.NotNil(t, first)
	create := func(name string) *pb.AdminCreateProjectRequest {
		return &pb.AdminCreateProjectRequest{Name: name, StorageScopeId: name}
	}

	t.Run("made once", func(t *testing.T) {
		Do(w, w.Staffed().AdminCreateProject, create("beta"))
		assert.Same(t, first, h.admin)
	})
	t.Run("a call after an hour", func(t *testing.T) {
		w.Pass(time.Hour)
		Do(w, w.Staffed().AdminCreateProject, create("gamma"))
		assert.Same(t, first, h.admin)
		w.Product.Owner.Renew()
	})
	t.Run("the server's secret alone", func(t *testing.T) {
		script := w.client("identity.example", oneHeader(middleware.AdminAPISecretHeader, adminSecret))
		Refused(w, script.CreateFirstPlatformAdmin, &pb.CreateFirstPlatformAdminRequest{Email: "eve@staff.example"},
			connect.CodeFailedPrecondition, refusal.FirstAdminExists)
		Refused(w, script.AdminCreateProject, create("delta"), connect.CodeUnauthenticated, refusal.MissingBearer)
	})
	t.Run("nobody else calls as the staff", func(t *testing.T) {
		Refused(w, w.Product.Owner.AdminCreateProject, create("delta"), connect.CodePermissionDenied, refusal.CallerNotOperator)
	})
}

func TestSetSettingChangesOneValue(t *testing.T) {
	t.Parallel()
	w := New(t)
	for name, c := range map[string]struct {
		path  string
		value any
		want  string
	}{
		"a value":                     {"look.color", "#1a73e8", `"#1a73e8"`},
		"a list":                      {"look.logo_hosts", []string{"images.harbour.example"}, `["images.harbour.example"]`},
		"in a section that was not":   {"ways.times.recent_seconds", 600, `600`},
		"one the host's staff change": {"passkey.rp_name", "Harbour sign-in", `"Harbour sign-in"`},
	} {
		t.Run(name, func(t *testing.T) {
			w.Product.SetSetting(c.path, c.value)
			assert.JSONEq(t, c.want, string(w.Product.Setting(c.path)))
			assert.JSONEq(t, `"Harbour"`, string(w.Product.Setting("look.name")))
			assert.JSONEq(t, `"people"`, string(w.Product.Setting("ways.companies")))
			assert.JSONEq(t, `"harbour.example"`, string(w.Product.Setting("passkey.rp_id")))
		})
	}
	t.Run("what the product shows is known at once", func(t *testing.T) {
		w.Product.SetSetting("look.text_domain", "app.harbour.example")
		assert.Equal(t, looks{
			name: "Harbour", sender: "login@auth.harbour.example", linkHost: "app.harbour.example", textDomain: "app.harbour.example",
		}, w.Product.shows())
	})
	t.Run("a refused one fails the test", func(t *testing.T) {
		own := productFails(t, w, func() { w.Product.SetSetting("ways.companies", "nobody") })
		assert.Contains(t, own.told(), "setting ways.companies of Harbour was refused")
	})
	t.Run("one below a value fails the test", func(t *testing.T) {
		own := productFails(t, w, func() { w.Product.SetSetting("look.name.first", "Harbour") })
		assert.Contains(t, own.told(), "name is one value")
	})
}

func TestARefusedSettingChangesNothing(t *testing.T) {
	t.Parallel()
	w := New(t)
	t.Run("a value that is not allowed", func(t *testing.T) {
		refused := w.Product.RefusedSetting("ways.companies", "nobody")
		require.NotNil(t, refused)
		assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
		assert.NotEmpty(t, refused.Says)
		assert.JSONEq(t, `"people"`, string(w.Product.Setting("ways.companies")))
	})
	t.Run("one the host's staff change", func(t *testing.T) {
		refused := w.Product.RefusedSetting("passkey.rp_id", "beta.example")
		require.NotNil(t, refused)
		assert.JSONEq(t, `"harbour.example"`, string(w.Product.Setting("passkey.rp_id")))
	})
	t.Run("one that is accepted fails the test", func(t *testing.T) {
		own := productFails(t, w, func() { w.Product.RefusedSetting("ways.companies", "staff") })
		assert.Contains(t, own.told(), "setting ways.companies of Harbour must be refused, and was accepted")
	})
}

func TestSettingReadsOneValue(t *testing.T) {
	t.Parallel()
	w := New(t)
	assert.Equal(t, `"Harbour"`, string(w.Product.Setting("look.name")))
	assert.Equal(t, `""`, string(w.Product.Setting("look.color")))
	assert.Equal(t, `600`, string(w.Product.Setting("ways.times.proof_seconds")))
	assert.Equal(t, `null`, string(w.Product.Setting("look.no_such_setting")))

	var ways map[string]any
	require.NoError(t, json.Unmarshal(w.Product.Setting("ways"), &ways))
	assert.Equal(t, "people", ways["companies"])

	own := productFails(t, w, func() { w.Product.Setting("look.name.first") })
	assert.Contains(t, own.told(), "reading look.name.first of Harbour: nothing is above first")
}

func TestPutAndReadAValue(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		settings, path string
		value          any
		want           string
		wrong          string
	}{
		"over a value":         {`{"a": {"b": 1, "c": 2}}`, "a.b", 3, `{"a":{"b":3,"c":2}}`, ""},
		"beside others":        {`{"a": {"b": 1}}`, "a.c", "x", `{"a":{"b":1,"c":"x"}}`, ""},
		"in new sections":      {`{}`, "a.b.c", []int{1}, `{"a":{"b":{"c":[1]}}}`, ""},
		"in a section of null": {`{"a": null}`, "a.b", 1, `{"a":{"b":1}}`, ""},
		"a whole section":      {`{"a": {"b": 1}}`, "a", map[string]int{"c": 2}, `{"a":{"c":2}}`, ""},
		"beside a long number": {`{"a": 9007199254740993}`, "b", 1, `{"a":9007199254740993,"b":1}`, ""},
		"below a value":        {`{"a": 1}`, "a.b", 1, "", "a is one value, and nothing can be under it"},
		"in no object":         {`[]`, "a", 1, "", "the settings are no JSON object"},
		"in null":              {`null`, "a", 1, "", "the settings are null"},
		"in no JSON":           {`{`, "a", 1, "", "the settings are no JSON object"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tree, err := withValues(c.settings, Setting{c.path, c.value})
			if c.wrong != "" {
				require.ErrorContains(t, err, c.wrong)
				return
			}
			require.NoError(t, err)
			written, err := json.Marshal(tree)
			require.NoError(t, err)
			assert.Equal(t, c.want, string(written))

			read, err := valueAt(string(written), c.path)
			require.NoError(t, err)
			want, err := json.Marshal(c.value)
			require.NoError(t, err)
			assert.Equal(t, string(want), string(read))
		})
	}
	t.Run("a value that is no JSON fails the test", func(t *testing.T) {
		t.Parallel()
		own := failing(t, func(own *worldT) { (&World{T: own}).asJSON(func() {}) })
		assert.Contains(t, own.told(), "as JSON")
	})
}

func TestStaffHaveARoleInTheProduct(t *testing.T) {
	t.Parallel()
	w := New(t)
	settings := &pb.GetProjectSettingsRequest{ProjectId: w.Product.ID}
	t.Run("an admin", func(t *testing.T) {
		admin := w.Product.Staff("admin")
		assert.Equal(t, "admin", w.Product.Reads(admin.Access).Role)
		assert.NotEmpty(t, Do(w, admin.ListAuditEvents, &pb.ListAuditEventsRequest{}).GetEvents())
		assert.NotEqual(t, admin.Person.ID, w.Product.Staff("admin").Person.ID)
	})
	t.Run("another owner", func(t *testing.T) {
		owner := w.Product.Staff("owner")
		assert.NotEqual(t, w.Product.Owner.Person.ID, owner.Person.ID)
		now := Do(w, owner.GetProjectSettings, settings)
		Do(w, owner.UpdateProjectSettings, &pb.UpdateProjectSettingsRequest{
			ProjectId: w.Product.ID, ExpectedVersion: now.GetVersion(), SettingsJson: `{"ways": {"companies": "staff"}}`,
		})
	})
	t.Run("somebody without a role", func(t *testing.T) {
		bob := w.Person("bob@acme.example").SignUp()
		Refused(w, bob.GetProjectSettings, settings, connect.CodePermissionDenied, refusal.CallerProjectRole)
	})
	t.Run("a role there is not fails the test", func(t *testing.T) {
		own := productFails(t, w, func() { w.Product.Staff("captain") })
		assert.Contains(t, own.told(), "SetProjectUserRole")
	})
}

// productCalls are, for each kind of credential, a call that takes no other.
func productCalls(w *World, person, tenantID string) map[string]func(Client) *Refusal {
	project := w.Product.ID
	return map[string]func(Client) *Refusal{
		"directory_reader": func(c Client) *Refusal {
			_, refused := Try(w, c.LookupUsers, &pb.LookupUsersRequest{Emails: []string{postReader}, TenantId: tenantID})
			return refused
		},
		"project_directory_reader": func(c Client) *Refusal {
			_, refused := Try(w, c.LookupUsers, &pb.LookupUsersRequest{Emails: []string{postReader}})
			return refused
		},
		"tenant_operator": func(c Client) *Refusal {
			_, refused := Try(w, c.AdminListTenants, &pb.AdminListTenantsRequest{ProjectId: project})
			return refused
		},
		"account_classifier": func(c Client) *Refusal {
			_, refused := Try(w, c.ClassifyAccounts, &pb.ClassifyAccountsRequest{UserIds: []string{person}})
			return refused
		},
		"managed_child_reader": func(c Client) *Refusal {
			_, refused := Try(w, c.GetManagedChildAuthorization, &pb.GetManagedChildAuthorizationRequest{
				ChildUserId: person, GuardianUserId: w.Product.Owner.Person.ID,
			})
			return refused
		},
		"delivery_reporter": func(c Client) *Refusal {
			_, refused := Try(w, c.ReportDelivery, &pb.ReportDeliveryRequest{
				ProjectId: project, MessageId: "nobody-sent-this", Outcome: pb.DeliveryOutcome_DELIVERY_OUTCOME_BOUNCED,
			})
			return refused
		},
		resourceServer: func(c Client) *Refusal {
			_, refused := Try(w, c.CheckAppPassword, &pb.CheckAppPasswordRequest{Address: postReader, Password: "none of theirs"})
			return refused
		},
	}
}

// productPasses says whether a credential was taken. What the call says to a service that may ask is its own matter.
func productPasses(refused *Refusal) bool {
	return refused == nil || refused.Code != connect.CodeUnauthenticated
}

func TestAServiceCallsWithItsCredential(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person(postReader)
	alice.SignUp()
	acme := Do(w, w.Product.Service("tenant_operator").AdminCreateTenant, &pb.AdminCreateTenantRequest{
		ProjectId: w.Product.ID, Name: "Acme",
	})
	calls := productCalls(w, alice.ID, acme.GetTenantId())
	nobody := w.client(w.Product.Host, nil)

	for kind := range calls {
		t.Run(kind, func(t *testing.T) {
			service := w.Product.Service(kind)
			for of, call := range calls {
				refused := call(service)
				assert.Equal(t, of == kind, productPasses(refused), "a call of the kind %s ended with %+v", of, refused)
			}
			assert.False(t, productPasses(calls[kind](nobody)), "the call passed without a credential")
		})
		if kind == resourceServer {
			continue // It has no credential to revoke.
		}
		t.Run(kind+" that was revoked", func(t *testing.T) {
			made := w.Product.credential(kind)
			service := w.Product.serves(kind, made.GetRawKey())
			assert.True(t, productPasses(calls[kind](service)))
			Do(w, w.Staffed().AdminRevokeProjectCredential, &pb.AdminRevokeProjectCredentialRequest{
				ProjectId: w.Product.ID, CredentialId: made.GetCredentialId(),
			})
			assert.False(t, productPasses(calls[kind](service)))
		})
	}

	// The key of an app says which product a call is for. Anybody may begin to sign in, and only at a product.
	for _, kind := range []string{"publishable", "secret"} {
		t.Run(kind, func(t *testing.T) {
			w.Pass(codeEvery)
			begin := &pb.StartProofRequest{
				Use: pb.ProofUse_PROOF_USE_SIGN_IN, Way: pb.Way_WAY_EMAIL_CODE, Address: postReader, Product: w.Product.ID,
			}
			_, refused := Try(w, w.Product.Service(kind).StartProof, begin)
			assert.Nil(t, refused)
			_, refused = Try(w, w.Product.serves(kind, "nobodys-key").StartProof, begin)
			assert.False(t, productPasses(refused))
		})
	}
	t.Run("a kind there is not fails the test", func(t *testing.T) {
		own := productFails(t, w, func() { w.Product.serves("captain", "a.b") })
		assert.Contains(t, own.told(), `no service calls with a credential of the kind "captain"`)
	})
}

// productToken is a token this signer signed for a product, but for one change.
func productToken(t *testing.T, w *World, signer jwt.Signer, change func(*jwt.Claims)) string {
	t.Helper()
	claims := jwt.Claims{
		Sub: "u-1", Role: "member", Project: w.Product.ID, Kind: "human", Opens: jwt.OpensAccount,
		Issuer: issuerURL, Audience: []string{audience},
	}
	if change != nil {
		change(&claims)
	}
	token, err := signer.SignAccessToken(t.Context(), claims, time.Minute)
	require.NoError(t, err)
	return token
}

func TestReadsChecksATokenAsAServiceDoes(t *testing.T) {
	t.Parallel()
	w := New(t)
	alice := w.Person(postReader).SignUp()
	claims := w.Product.Reads(alice.Access)
	assert.Equal(t, postReader, claims.Email)
	assert.Equal(t, jwt.OpensAccount, claims.Opens)
	assert.Equal(t, w.Clock.Now().Unix(), claims.AuthTime)

	waiting := productToken(t, w, w.signer, func(c *jwt.Claims) { c.Purpose = jwt.PurposePickTenant })
	assert.Equal(t, jwt.PurposePickTenant, w.Product.Reads(waiting).Purpose)

	beta := w.Another("Beta")
	theirs := beta.Person(postReader).SignUp()
	for name, token := range map[string]string{
		"of another product":             theirs.Access,
		"signed with a key nobody has":   productToken(t, w, newSigner(t, w.Clock), nil),
		"from another issuer":            productToken(t, w, w.signer, func(c *jwt.Claims) { c.Issuer = "https://other.example" }),
		"for another audience":           productToken(t, w, w.signer, func(c *jwt.Claims) { c.Audience = []string{"other"} }),
		"for one step of something else": productToken(t, w, w.signer, func(c *jwt.Claims) { c.Purpose = "dob_completion" }),
		"that was changed after signing": alice.Access[:len(alice.Access)-6] + "AAAAAA",
		"that is none":                   "alice",
		"that is nothing":                "",
		"that only renews a session":     alice.Refresh,
	} {
		t.Run("a token "+name, func(t *testing.T) {
			own := productFails(t, w, func() { w.Product.Reads(token) })
			assert.Contains(t, own.told(), "a service of Harbour cannot take the token")
			assert.False(t, w.Product.WouldServe(token, ""))
		})
	}
	t.Run("a token that is over", func(t *testing.T) {
		w.Clock.Pass(Day)
		own := productFails(t, w, func() { w.Product.Reads(alice.Access) })
		assert.Contains(t, own.told(), "a service of Harbour cannot take the token")
		assert.False(t, w.Product.WouldServe(alice.Access, ""))
	})
}

func TestWouldServeReadsWhatATokenOpens(t *testing.T) {
	t.Parallel()
	w := New(t)
	inAcme := func(c *jwt.Claims) { c.Tenant, c.TenantRole = "acme", "member" }
	for name, c := range map[string]struct {
		change      func(*jwt.Claims)
		acme, their bool
	}{
		"of no company":          {nil, false, true},
		"of a company":           {inAcme, true, true},
		"of another company":     {func(c *jwt.Claims) { c.Tenant, c.TenantRole = "beta", "member" }, false, true},
		"that opens companies":   {func(c *jwt.Claims) { inAcme(c); c.Opens = jwt.OpensTenants }, true, false},
		"with the default place": {func(c *jwt.Claims) { c.Tenant = "acme" }, false, true},
		"past the rule":          {func(c *jwt.Claims) { inAcme(c); c.BreakGlass = true }, false, false},
		"that opens nothing yet": {func(c *jwt.Claims) { c.Purpose = jwt.PurposePickTenant }, false, false},
	} {
		t.Run("a token "+name, func(t *testing.T) {
			token := productToken(t, w, w.signer, c.change)
			assert.Equal(t, c.acme, w.Product.WouldServe(token, "acme"), "in the company")
			assert.Equal(t, c.their, w.Product.WouldServe(token, ""), "for what is the person's own")
		})
	}
}

func TestKeysOfReadsPublishedKeys(t *testing.T) {
	t.Parallel()
	signer := newSigner(t, newClock())
	set := jwk.NewSet()
	for _, one := range signer.Keys() {
		key, err := jwk.FromRaw(one.Key)
		require.NoError(t, err)
		require.NoError(t, key.Set(jwk.KeyIDKey, one.KID))
		require.NoError(t, set.AddKey(key))
	}
	written, err := json.Marshal(set)
	require.NoError(t, err)

	keys, err := keysOf(written)
	require.NoError(t, err)
	read := publishedKeys{clock: newClock(), keys: keys}
	require.Len(t, read.Keys(), len(signer.Keys()))
	key, found := read.Get(signer.ActiveKID())
	require.True(t, found)
	want, found := signer.Get(signer.ActiveKID())
	require.True(t, found)
	assert.True(t, want.Equal(key))
	_, found = read.Get("another")
	assert.False(t, found)

	_, err = keysOf([]byte("no set"))
	require.Error(t, err)
	_, err = keysOf([]byte(`{"keys": [{"kty": "oct", "kid": "k-1", "k": "c2VjcmV0"}]}`))
	require.ErrorContains(t, err, "k-1")
}

func TestALetterTellsItsProduct(t *testing.T) {
	t.Parallel()
	w := postWorld(t)
	h := w.Product.host
	beta := &Product{w: w, host: h, ID: "p-2", Name: "Beta"}
	beta.sees(`{"look": {"name": "Beta", "sender_address": "login@auth.beta.example", "link_base": "https://app.beta.example/in"}}`)
	h.takes(beta)
	assert.Equal(t, looks{name: "Beta", sender: "login@auth.beta.example", linkHost: "app.beta.example"}, beta.shows())

	beta.sees(`{"ways": {}}`)
	assert.Equal(t, "Beta", beta.shows().name, "whoever read other sections made the product forget how it looks")

	for name, c := range map[string]struct {
		letter Letter
		want   *Product
	}{
		"a mail from the first":       {Letter{From: `"Harbour" <Login@auth.harbour.example>`, HTML: "<p>Beta</p>"}, w.Product},
		"a mail from the second":      {Letter{From: "login@auth.beta.example", HTML: "<p>Harbour</p>", Text: "Harbour"}, beta},
		"a text with the name of one": {Letter{Text: "Beta code: 418302"}, beta},
		"a text that names none":      {Letter{Text: "418302"}, w.Product},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Same(t, c.want, w.productOf(c.letter))
		})
	}
	t.Run("a World without a product", func(t *testing.T) {
		t.Parallel()
		bare := &World{T: t}
		assert.Nil(t, bare.productOf(Letter{Text: "Beta"}))
		assert.Equal(t, looks{}, bare.Product.shows())
	})
}
