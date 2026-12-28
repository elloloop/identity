package gate

import (
	"cmp"
	"errors"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

func TestCredentialsAsked(t *testing.T) {
	t.Parallel()
	inAcme := identity.Named{TenantID: rulesAcme}
	for name, c := range map[string]struct {
		rule  identity.Rule
		named identity.Named
		want  []string
	}{
		"an operator's":                      {identity.Rule{Credential: tenantOperator}, identity.Named{}, []string{tenantOperator}},
		"an app's":                           {identity.Rule{Credential: appClient}, identity.Named{}, []string{appClient}},
		"a resource server's":                {identity.Rule{Credential: resourceServer}, inAcme, []string{resourceServer}},
		"another of the project's":           {identity.Rule{Credential: "delivery_reporter"}, inAcme, []string{"delivery_reporter"}},
		"the directory of one tenant":        {identity.Rule{Credential: directoryReader}, inAcme, []string{directoryReader}},
		"the directory of the project":       {identity.Rule{Credential: directoryReader}, identity.Named{}, []string{projectDirectoryReader}},
		"a row the product's staff may call": {identity.Rule{Ask: identity.AskTenant, Staff: true}, inAcme, []string{tenantOperator}},
		"a row of its own kind, for staff":   {identity.Rule{Staff: true, Credential: "mail_host"}, inAcme, []string{"mail_host", tenantOperator}},
		"a row of the staff's kind, for them": {
			identity.Rule{Staff: true, Credential: tenantOperator}, inAcme, []string{tenantOperator},
		},
		"a row that takes none": {identity.Rule{Ask: identity.AskTenant}, inAcme, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, credentialsAsked(c.rule, c.named))
		})
	}

	// Every kind the table names is one the gate can check: a client's own, or a key of the project's.
	kinds := map[string]bool{}
	for _, rule := range identity.Asks {
		for _, kind := range slices.Concat(credentialsAsked(rule, identity.Named{}), credentialsAsked(rule, inAcme)) {
			kinds[kind] = true
		}
	}
	assert.Equal(t, map[string]bool{
		appClient: true, resourceServer: true, tenantOperator: true, directoryReader: true, projectDirectoryReader: true,
		"account_classifier": true, "managed_child_reader": true, "delivery_reporter": true, "mail_host": true,
	}, kinds)
}

// checkCredential is what a wrong credential is answered, whatever is wrong with it.
func checkCredential(t *testing.T, err error) {
	t.Helper()
	staffRefused(t, err, connect.CodeUnauthenticated, refusal.CredentialRefused)
	assert.EqualError(t, err, "the credential is not valid for this call")
}

func TestServiceCredential(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	shop := identity.ProjectOf(w.shop).ID
	ctx := identity.WithCaller(w.shop, checkFrom())
	operator, reader, app := checkAsks["ServeTenant"], checkAsks["ReadDirectory"], checkAsks["AskForApp"]
	operatorID, operatorKey := w.addKey(w.shop, t, tenantOperator, "active")
	revokedID, revokedKey := w.addKey(w.shop, t, tenantOperator, "revoked")
	readerID, readerKey := w.addKey(w.shop, t, directoryReader, "active")
	wholeID, wholeKey := w.addKey(w.shop, t, projectDirectoryReader, "active")
	mailID, mailKey := w.addKey(w.shop, t, "mail_host", "active")
	otherID, otherKey := w.addKey(w.console, t, tenantOperator, "active")
	acme := identity.Named{TenantID: checkID(w.shop, "acme")}
	keys := func(kind, key string) Presented { return Presented{Keys: map[string]string{kind: key}} }
	both := func(mail, operator string) Presented {
		return Presented{Keys: map[string]string{"mail_host": mail, tenantOperator: operator}}
	}
	mail := checkAsks["HostMail"]

	for name, c := range map[string]struct {
		rule  identity.Rule
		named identity.Named
		sent  Presented
		want  *machine
	}{
		"none sent":                  {rule: operator},
		"a header that is empty":     {rule: operator, sent: keys(tenantOperator, "")},
		"a row that takes none":      {rule: checkAsks["ChangeProject"], sent: keys(tenantOperator, operatorKey)},
		"one of another header's":    {rule: operator, sent: keys(directoryReader, readerKey)},
		"an app that sent neither":   {rule: app, sent: keys(tenantOperator, operatorKey)},
		"right":                      {rule: operator, sent: keys(tenantOperator, operatorKey), want: &machine{tenantOperator, operatorID, shop}},
		"right, with its project":    {rule: operator, named: identity.Named{ProjectID: shop}, sent: keys(tenantOperator, operatorKey), want: &machine{tenantOperator, operatorID, shop}},
		"another project's, unnamed": {rule: operator, sent: keys(tenantOperator, otherKey), want: &machine{tenantOperator, otherID, identity.ProjectOf(w.console).ID}},
		"a reader of one tenant":     {rule: reader, named: acme, sent: keys(directoryReader, readerKey), want: &machine{directoryReader, readerID, shop}},
		"a reader of the whole directory": {
			rule: reader, sent: keys(directoryReader, wholeKey), want: &machine{projectDirectoryReader, wholeID, shop},
		},
		"the row's own kind, on one for staff": {rule: mail, named: acme, sent: keys("mail_host", mailKey), want: &machine{"mail_host", mailID, shop}},
		"the staff's, on the same":             {rule: mail, named: acme, sent: keys(tenantOperator, operatorKey), want: &machine{tenantOperator, operatorID, shop}},
		"one of two headers is empty":          {rule: mail, named: acme, sent: both("", operatorKey), want: &machine{tenantOperator, operatorID, shop}},
		"one the row does not take, beside it": {rule: operator, sent: both(mailKey, operatorKey), want: &machine{tenantOperator, operatorID, shop}},
		"an app's own":                         {rule: app, sent: Presented{ClientID: "app-one", ClientSecret: checkSecret}, want: &machine{appClient, "app-one", shop}},
		"an app's own, for its project": {
			rule: app, named: identity.Named{ProjectID: shop}, sent: Presented{ClientID: "app-one", ClientSecret: checkSecret}, want: &machine{appClient, "app-one", shop},
		},
		"a resource server's own": {
			rule: checkAsks["AskForResource"], sent: Presented{ClientID: "resource-one", ClientSecret: checkSecret}, want: &machine{resourceServer, "resource-one", shop},
		},
	} {
		got, err := w.credential(ctx, c.rule, c.named, c.sent)
		require.NoError(t, err, name)
		assert.Equal(t, c.want, got, name)
	}
	assert.Empty(t, w.lines("machine_credential_refused"))

	for name, c := range map[string]struct {
		rule  identity.Rule
		named identity.Named
		sent  Presented
		why   refusal.Reason
		// known is the id in the line, which is there only for a credential that is. kinds is what the line says was sent,
		// where the row takes more than one.
		known, kinds string
	}{
		"a wrong secret": {rule: operator, sent: keys(tenantOperator, operatorID+".something-else"), why: refusal.CredentialSecret, known: operatorID},
		"an id nobody has": {
			rule: operator, sent: keys(tenantOperator, "nobody."+checkSecret), why: refusal.CredentialUnknown,
		},
		"a revoked one": {rule: operator, sent: keys(tenantOperator, revokedKey), why: refusal.CredentialRevoked, known: revokedID},
		"a revoked one, with a wrong secret": {
			rule: operator, sent: keys(tenantOperator, revokedID+".something-else"), why: refusal.CredentialSecret, known: revokedID,
		},
		"another kind": {rule: operator, sent: keys(tenantOperator, readerKey), why: refusal.CredentialUnknown, known: readerID},
		"another project's, with this one named": {
			rule: operator, named: identity.Named{ProjectID: shop}, sent: keys(tenantOperator, otherKey), why: refusal.CredentialOtherProject, known: otherID,
		},
		"another project's, with this one's key": {
			rule: operator, sent: Presented{Keys: map[string]string{tenantOperator: otherKey}, ProjectKey: true},
			why: refusal.CredentialOtherProject, known: otherID,
		},
		"no dot": {rule: operator, sent: keys(tenantOperator, "nothing-of-the-kind"), why: refusal.CredentialUnknown},
		"a tenant's reader, with no tenant named": {
			rule: reader, sent: keys(directoryReader, readerKey), why: refusal.CredentialUnknown, known: readerID,
		},
		"two that the row takes each by itself": {
			rule: mail, named: acme, sent: both(mailKey, operatorKey), why: refusal.CredentialTwo, kinds: "mail_host and tenant_operator",
		},
		"a right one beside a wrong one": {
			rule: mail, named: acme, sent: both(mailKey, "nobody."+checkSecret), why: refusal.CredentialTwo, kinds: "mail_host and tenant_operator",
		},
		"the staff's, in the header of the row's own": {
			rule: mail, named: acme, sent: keys("mail_host", operatorKey), why: refusal.CredentialUnknown, known: operatorID, kinds: "mail_host",
		},
		"the row's own, in the header of the staff's": {
			rule: mail, named: acme, sent: keys(tenantOperator, mailKey), why: refusal.CredentialUnknown, known: mailID, kinds: tenantOperator,
		},
		"an app that is off, or no app": {rule: app, sent: Presented{ClientID: "app-two", ClientSecret: checkSecret}, why: refusal.CredentialRefused},
		"an app without its secret":     {rule: app, sent: Presented{ClientID: "app-one"}, why: refusal.CredentialRefused},
		"a secret without its app":      {rule: app, sent: Presented{ClientSecret: checkSecret}, why: refusal.CredentialRefused},
		"an app of another project than the one named": {
			rule: app, named: identity.Named{ProjectID: rulesOther}, sent: Presented{ClientID: "app-one", ClientSecret: checkSecret},
			why: refusal.CredentialOtherProject, known: "app-one",
		},
	} {
		w.logs.TakeAll()
		got, err := w.credential(ctx, c.rule, c.named, c.sent)
		checkCredential(t, err)
		assert.Nil(t, got, name)
		want := map[string]any{"reason": string(c.why), "kind": cmp.Or(c.kinds, credentialsAsked(c.rule, c.named)[0])}
		if c.known != "" {
			want["credential"] = c.known
		}
		assert.Equal(t, []map[string]any{want}, w.lines("machine_credential_refused"), name)
	}
}

func TestServiceCredentialFault(t *testing.T) {
	t.Parallel()
	w := newCheckWorld(t)
	ctx := identity.WithCaller(w.shop, checkFrom())
	_, key := w.addKey(w.shop, t, tenantOperator, "active")
	client := Presented{ClientID: "app-one", ClientSecret: checkSecret}
	failed := errors.New("the tries of a network cannot be counted")
	w.secrets.err = failed
	var no *identity.Refusal

	w.away(func() {
		got, err := w.credential(ctx, checkAsks["ServeTenant"], identity.Named{}, Presented{Keys: map[string]string{tenantOperator: key}})
		require.Error(t, err)
		assert.NotErrorAs(t, err, &no, "it is a fault, and says nothing of the credential")
		assert.Nil(t, got)
	})
	for _, call := range []string{"AskForApp", "AskForResource"} {
		got, err := w.credential(ctx, checkAsks[call], identity.Named{}, client)
		require.ErrorIs(t, err, failed, call)
		assert.NotErrorAs(t, err, &no, call)
		assert.Nil(t, got, call)
	}
	assert.Zero(t, w.logs.Len())
}

func TestSplitKey(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]struct {
		publicID, secret string
		ok               bool
	}{
		"credential-one.secret":  {"credential-one", "secret", true},
		"credential-one.sec.ret": {"credential-one", "sec.ret", true},
		"credential-one":         {},
		"credential-one.":        {},
		".secret":                {},
		".":                      {},
		"":                       {},
		"credential-one.secret.": {"credential-one", "secret.", true},
		//nolint:gocritic // mapKey: a secret is what stands there, spaces and all.
		"credential one. a secret ": {"credential one", " a secret ", true},
	} {
		publicID, secret, ok := splitKey(key)
		assert.Equal(t, want.ok, ok, "%q", key)
		assert.Equal(t, want.publicID, publicID, "%q", key)
		assert.Equal(t, want.secret, secret, "%q", key)
	}
}

func TestJudgeCredential(t *testing.T) {
	t.Parallel()
	row := func(kind, status string) *store.ProjectCredential {
		return &store.ProjectCredential{Kind: kind, Status: status, ProjectID: rulesShop, SecretHash: hashOf(checkSecret)}
	}
	for name, c := range map[string]struct {
		row     *store.ProjectCredential
		secret  string
		project string
		want    refusal.Reason
	}{
		"right":                               {row(tenantOperator, "active"), checkSecret, "", ""},
		"right, in its project":               {row(tenantOperator, "active"), checkSecret, rulesShop, ""},
		"none":                                {nil, checkSecret, "", refusal.CredentialUnknown},
		"another kind":                        {row(directoryReader, "active"), checkSecret, "", refusal.CredentialUnknown},
		"a wrong secret":                      {row(tenantOperator, "active"), "another", "", refusal.CredentialSecret},
		"no secret":                           {row(tenantOperator, "active"), "", "", refusal.CredentialSecret},
		"revoked":                             {row(tenantOperator, "revoked"), checkSecret, "", refusal.CredentialRevoked},
		"revoked, with a wrong secret":        {row(tenantOperator, "revoked"), "another", "", refusal.CredentialSecret},
		"in a state nobody knows":             {row(tenantOperator, "paused"), checkSecret, "", refusal.CredentialRevoked},
		"another project's":                   {row(tenantOperator, "active"), checkSecret, rulesOther, refusal.CredentialOtherProject},
		"another project's, with a wrong one": {row(tenantOperator, "active"), "another", rulesOther, refusal.CredentialSecret},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.want, judgeCredential(c.row, tenantOperator, hashOf(c.secret), c.project))
		})
	}
	// What is kept says nothing of the secret, and is what the other writers of the table keep: SHA-256 in hexadecimal.
	assert.Equal(t, "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b", hashOf("secret"))
}

func TestServiceServerSecret(t *testing.T) {
	t.Parallel()
	w := checkApart(t)
	host := w.host
	ctx := identity.WithCaller(w.shop, checkFrom())
	const served, not = "identity_operator_secret_total procedure=CreateFirstPlatformAdmin served=true",
		"identity_operator_secret_total procedure=CreateFirstPlatformAdmin served=false"

	for name, c := range map[string]struct {
		change func(h *Host)
		secret string
		code   connect.Code
		reason refusal.Reason
	}{
		"no secret of the server's": {func(h *Host) { h.AdminSecret = "" }, "", connect.CodeUnimplemented, refusal.OperatorNotSetUp},
		"no staff project":          {func(h *Host) { h.StaffProjectID = "" }, checkServerSecret, connect.CodeUnimplemented, refusal.OperatorNotSetUp},
		"turned off":                {func(h *Host) { h.FirstAdminOff = true }, checkServerSecret, connect.CodeFailedPrecondition, refusal.FirstAdminOff},
		"a wrong secret":            {func(*Host) {}, "something-else", connect.CodePermissionDenied, refusal.OperatorSecretWrong},
		"no secret sent":            {func(*Host) {}, "", connect.CodePermissionDenied, refusal.OperatorSecretWrong},
	} {
		w.host = host
		c.change(&w.host)
		before := w.counted()[not]
		ok, err := w.serverSecret(ctx, firstPlatformAdmin, Presented{AdminSecret: c.secret})
		staffRefused(t, err, c.code, c.reason)
		assert.False(t, ok, name)
		counts := int64(0)
		if c.secret != "" {
			counts = 1
		}
		assert.Equal(t, before+counts, w.counted()[not], name)
	}
	w.host = host
	assert.Empty(t, w.events.taken(), "whoever has not the secret writes nothing")

	ok, err := w.serverSecret(ctx, firstPlatformAdmin, Presented{AdminSecret: checkServerSecret})
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, int64(1), w.counted()[served])

	assert.Empty(t, w.events.taken())
	assert.Zero(t, w.logs.Len())

	// Any other call goes on without it, and says that somebody has it.
	ok, err = w.serverSecret(ctx, "ChangeHost", Presented{AdminSecret: checkServerSecret})
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Equal(t, int64(1), w.counted()["identity_operator_secret_total procedure=ChangeHost served=false"])
	assert.Equal(t, []map[string]any{{"call": "ChangeHost"}}, w.lines("operator_secret_opens_nothing"))
	w.logs.TakeAll()
	ok, err = w.serverSecret(ctx, "ChangeHost", Presented{})
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Zero(t, w.logs.Len())
	assert.Equal(t, int64(1), w.counted()["identity_operator_secret_total procedure=ChangeHost served=false"])
}

func TestSentClient(t *testing.T) {
	t.Parallel()
	assert.False(t, Presented{Keys: map[string]string{appClient: "one"}, AdminSecret: "one"}.sentClient())
	assert.True(t, Presented{ClientID: "one"}.sentClient())
	assert.True(t, Presented{ClientSecret: "one"}.sentClient())
}
