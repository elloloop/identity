package service

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/pkg/email"
)

// ownServerConfig is a project config with its own SMTP server at host, a
// login, and no password yet: the password is entered after the server it is
// for.
func ownServerConfig(host string) string {
	return smtpConfigJSON(host, 587, "starttls", "mailer", IntegrationSourceProject)
}

func smtpConfigJSON(host string, port int, tlsMode, username, source string) string {
	smtp := map[string]any{"host": host, "port": port, "username": username, "from": "no-reply@example.com"}
	if tlsMode != "" {
		smtp["tls_mode"] = tlsMode
	}
	encoded, err := json.Marshal(map[string]any{"email_delivery": map[string]any{"source": source, "smtp": smtp}})
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

// A secret is entered for the destination it is sent to. It opens only while
// every setting it is bound to is as it was, however the config came to differ.
func TestProjectSecretBinding_OpensOnlyForTheDestinationItWasEnteredFor(t *testing.T) {
	f := newSecretsFixture(t)
	f.projects.configs[f.projectID] = ownServerConfig("smtp.example.com")
	require.NoError(t, f.set(ProjectSecretSMTPPassword, testSMTPPassword))

	open := func() (string, error) {
		// Read as the store holds it, without the validation a write goes through.
		var stored ProjectConfig
		require.NoError(t, json.Unmarshal([]byte(f.storedConfig()), &stored))
		return testSecretVault().Open(f.projectID, ProjectSecretSMTPPassword, stored.EmailDelivery.SMTP.PasswordEnc, stored.EmailDelivery)
	}
	got, err := open()
	require.NoError(t, err)
	assert.Equal(t, testSMTPPassword, got)

	for name, mutate := range map[string]func(smtp map[string]any){
		"another host":     func(smtp map[string]any) { smtp["host"] = "smtp.attacker.example.net" },
		"another port":     func(smtp map[string]any) { smtp["port"] = float64(2525) },
		"another security": func(smtp map[string]any) { smtp["tls_mode"] = "implicit"; smtp["port"] = float64(465) },
		"another login":    func(smtp map[string]any) { smtp["username"] = "someone-else" },
		"no login":         func(smtp map[string]any) { delete(smtp, "username") },
	} {
		t.Run(name, func(t *testing.T) {
			before := f.storedConfig()
			t.Cleanup(func() { f.projects.configs[f.projectID] = before })
			// An edit that skips every write check: the stored config itself.
			f.writeConfig(t, func(c map[string]any) {
				mutate(c["email_delivery"].(map[string]any)["smtp"].(map[string]any))
			})
			_, err := open()
			require.ErrorIs(t, err, ErrProjectSecretUnavailable)
			assert.NotContains(t, err.Error(), testSMTPPassword)
		})
	}

	t.Run("writing a default out is no change", func(t *testing.T) {
		f.writeConfig(t, func(c map[string]any) {
			c["email_delivery"].(map[string]any)["smtp"].(map[string]any)["tls_mode"] = "starttls"
		})
		_, err := open()
		require.NoError(t, err)
	})
}

// A secret is entered after its destination, so it is never sealed for a
// destination that is not there yet: whoever filled it in next would receive it.
func TestProjectSecretBinding_ASecretNeedsItsDestinationFirst(t *testing.T) {
	f := newSecretsFixture(t)
	for name, config := range map[string]string{
		"nothing set": `{}`,
		"no host":     smtpConfigJSON("", 587, "", "mailer", IntegrationSourceNone),
		"no login":    smtpConfigJSON("smtp.example.com", 587, "", "", IntegrationSourceNone),
		"no port":     smtpConfigJSON("smtp.example.com", 0, "", "mailer", IntegrationSourceNone),
	} {
		f.projects.configs[f.projectID] = config
		err := f.set(ProjectSecretSMTPPassword, testSMTPPassword)
		require.ErrorIs(t, err, ErrInvalidArgument, name)
		assert.NotContains(t, f.storedConfig(), "password_enc", name)
	}
	f.projects.configs[f.projectID] = ownServerConfig("smtp.example.com")
	require.NoError(t, f.set(ProjectSecretSMTPPassword, testSMTPPassword))
	require.NoError(t, f.set(ProjectSecretSMTPPassword, ""), "clearing needs no destination")
}

// The operator's whole-config write cannot repoint a destination while the
// secret that was entered for it is stored and in use.
func TestProjectSecretBinding_TheOperatorsWriteCannotRepointAStoredSecret(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	f.projects.configs[f.projectID] = ownServerConfig("smtp.example.com")
	require.NoError(t, f.set(ProjectSecretSMTPPassword, testSMTPPassword))
	stored := f.storedConfig()
	events := len(f.audit.events)
	upsert := func(config string) error {
		_, _, err := f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, config, nil)
		return err
	}

	for name, config := range map[string]string{
		"another host":                           smtpConfigJSON("smtp.attacker.example.net", 587, "starttls", "mailer", IntegrationSourceProject),
		"another port":                           smtpConfigJSON("smtp.example.com", 2525, "starttls", "mailer", IntegrationSourceProject),
		"another security":                       smtpConfigJSON("smtp.example.com", 465, "implicit", "mailer", IntegrationSourceProject),
		"another login":                          smtpConfigJSON("smtp.example.com", 587, "starttls", "someone-else", IntegrationSourceProject),
		"no host named, the default source kept": `{"email_delivery":{"source":"project","smtp":{"port":587,"username":"mailer","from":"no-reply@example.com"}}}`,
	} {
		err := upsert(config)
		require.Error(t, err, name)
		assert.NotContains(t, err.Error(), testSMTPPassword, name)
		assert.Equal(t, stored, f.storedConfig(), "%s: nothing was written and the password is kept", name)
	}
	require.ErrorIs(t, upsert(smtpConfigJSON("smtp.attacker.example.net", 587, "starttls", "mailer", IntegrationSourceProject)), ErrInvalidArgument)
	assert.Len(t, f.audit.events, events, "a refused write is not audited as a change")

	// What is not the destination moves freely, and so does a write that
	// leaves the destination as it is, a default written out included.
	require.NoError(t, upsert(smtpConfigJSON("smtp.example.com", 587, "", "mailer", IntegrationSourceProject)))
	require.NoError(t, upsert(smtpConfigJSON("smtp.example.com", 587, "starttls", "mailer", IntegrationSourceProject)))
	root, err := decodeJSONObject(f.storedConfig())
	require.NoError(t, err)
	kept, err := configSecretCiphertext(root, projectSecretDefs[1])
	require.NoError(t, err)
	assert.NotEmpty(t, kept, "the password survives writes that leave the server alone")

	// While nothing sends the secret there the destination may move, but the
	// secret was entered for the old one and does not follow it.
	require.NoError(t, upsert(smtpConfigJSON("smtp.new.example.com", 587, "starttls", "mailer", IntegrationSourceNone)))
	cfg, err := ParseProjectConfig(f.storedConfig())
	require.NoError(t, err)
	_, err = testSecretVault().Open(f.projectID, ProjectSecretSMTPPassword, cfg.EmailDelivery.SMTP.PasswordEnc, cfg.EmailDelivery)
	require.ErrorIs(t, err, ErrProjectSecretUnavailable, "switching the integration back on does not send the old password to the new server")

	// Entered again for the new server, it opens there.
	require.NoError(t, f.set(ProjectSecretSMTPPassword, testSMTPPassword))
	require.NoError(t, upsert(smtpConfigJSON("smtp.new.example.com", 587, "starttls", "mailer", IntegrationSourceProject)))
	cfg, err = ParseProjectConfig(f.storedConfig())
	require.NoError(t, err)
	got, err := testSecretVault().Open(f.projectID, ProjectSecretSMTPPassword, cfg.EmailDelivery.SMTP.PasswordEnc, cfg.EmailDelivery)
	require.NoError(t, err)
	assert.Equal(t, testSMTPPassword, got)
}

// Clearing the secret frees the destination: the owner then declares the new
// one and enters the password for it.
func TestProjectSecretBinding_ClearingTheSecretLetsTheDestinationMove(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	f.projects.configs[f.projectID] = ownServerConfig("smtp.example.com")
	require.NoError(t, f.set(ProjectSecretSMTPPassword, testSMTPPassword))
	moved := smtpConfigJSON("smtp.new.example.com", 587, "starttls", "mailer", IntegrationSourceProject)
	_, _, err := f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, moved, nil)
	require.ErrorIs(t, err, ErrInvalidArgument)

	require.NoError(t, f.set(ProjectSecretSMTPPassword, ""))
	_, _, err = f.svc.UpsertProjectConfig(ctx, f.creds, f.projectID, moved, nil)
	require.NoError(t, err, "declared and moved together with the secret cleared")
	require.NoError(t, f.set(ProjectSecretSMTPPassword, testSMTPPassword))
	assert.Contains(t, f.storedConfig(), "smtp.new.example.com")
	assert.Contains(t, f.storedConfig(), "password_enc")
}

// The same on a project owner's path, whose writes need no second factor.
func TestProjectSecretBinding_AnOwnersWriteCannotRepointAStoredSecret(t *testing.T) {
	f, call := newSecretsConsole(t)
	f.settings.config[testConsoleProject] = `{"access": {"mode": "invite"}, "console": {"owner_editable_settings": ["phone", "email_delivery"]}}`
	f.settings.config[testUsersProject] = ownServerConfig("smtp.example.com")
	_, err := f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretSMTPPassword, testSMTPPassword)
	require.NoError(t, err)
	stored := f.settings.config[testUsersProject]
	events := len(f.audit.events)
	update := func(settings string) error {
		_, version, _ := f.settings.GetProjectConfig(context.Background(), testUsersProject)
		_, _, err := f.svc.UpdateProjectSettings(consoleCtx(), call.CallerID, call.SignIn, testUsersProject, settings, version, "", "")
		return err
	}

	for name, settings := range map[string]string{
		"another host":     smtpConfigJSON("smtp.attacker.example.net", 587, "starttls", "mailer", IntegrationSourceProject),
		"another port":     smtpConfigJSON("smtp.example.com", 2525, "starttls", "mailer", IntegrationSourceProject),
		"another security": smtpConfigJSON("smtp.example.com", 465, "implicit", "mailer", IntegrationSourceProject),
		"another login":    smtpConfigJSON("smtp.example.com", 587, "starttls", "someone-else", IntegrationSourceProject),
	} {
		err := update(settings)
		require.ErrorIs(t, err, ErrInvalidArgument, name)
		assert.Equal(t, stored, f.settings.config[testUsersProject], "%s: nothing was written and the password is kept", name)
	}
	assert.Len(t, f.audit.events, events)

	require.NoError(t, update(smtpConfigJSON("smtp.example.com", 587, "", "mailer", IntegrationSourceProject)), "the same server, written differently")

	// The way through: clear the password, move the server, enter it again,
	// which needs the second factor.
	_, err = f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretSMTPPassword, "")
	require.NoError(t, err)
	require.NoError(t, update(smtpConfigJSON("smtp.new.example.com", 587, "starttls", "mailer", IntegrationSourceProject)))
	_, err = f.svc.SetProjectSecret(consoleCtx(), call, ProjectSecretSMTPPassword, testSMTPPassword)
	require.NoError(t, err)
}

// A send never opens the password for a server it was not entered for, so a
// config that reached storage by any other route sends nothing to it.
func TestEmailSource_APasswordEnteredForAnotherServerIsNeverSent(t *testing.T) {
	f := newEmailFixture(t, true)
	cfg := f.ownSMTP(t, "acme", "smtp.example.com")
	cfg.SMTP.Host = "smtp.attacker.example.net"
	f.project("acme", cfg)

	require.Error(t, f.send("acme"))
	assert.Empty(t, f.factory.built, "no transport, so nothing is dialed")
	require.Len(t, f.refusals(), 1)
	assert.Contains(t, f.refusals()[0], emailRefusedProjectSecret)
}

// stallingDialer holds every connection attempt until its context ends.
type stallingDialer struct {
	mu      sync.Mutex
	dialed  int
	started chan struct{}
}

func (d *stallingDialer) DialSMTP(ctx context.Context, _ string, _ int, _ *tls.Config) (net.Conn, error) {
	d.mu.Lock()
	d.dialed++
	d.mu.Unlock()
	d.started <- struct{}{}
	<-ctx.Done()
	return nil, ctx.Err()
}

// One project's server that stalls holds only its own few slots, for a short
// while: a send past its share is refused at once without a connection, the
// stalled ones end at the project server deadline, and another project's
// server is untouched.
func TestEmailSource_AStallingServerCannotDrainTheSharedPool(t *testing.T) {
	f := newEmailFixture(t, true)
	stall := &stallingDialer{started: make(chan struct{}, 64)}
	transport := f.transport.(*projectMailTransport)
	transport.deps.Dialer = stall
	transport.newSMTP = email.NewSMTP
	transport.sendTimeout = 150 * time.Millisecond
	f.project("acme", f.ownSMTP(t, "acme", "smtp.stalled.example.com"))
	f.project("globex", f.ownSMTP(t, "globex", "smtp.fine.example.com"))

	var wg sync.WaitGroup
	results := make(chan error, projectSMTPSendSlots)
	started := time.Now()
	for range projectSMTPSendSlots {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- f.send("acme")
		}()
	}
	for range projectSMTPSendSlots {
		<-stall.started // every slot of the stalled server is held
	}

	// Past its share, the stalled server's next send is refused at once.
	before := time.Now()
	err := f.send("acme")
	require.ErrorIs(t, err, ErrUnavailable)
	assert.Less(t, time.Since(before), 100*time.Millisecond, "refused without waiting for a slot")
	stall.mu.Lock()
	assert.Equal(t, projectSMTPSendSlots, stall.dialed, "the refused send never dialed")
	stall.mu.Unlock()
	require.Contains(t, f.refusals()[len(f.refusals())-1], emailRefusedBusy)

	// Another project's server has its own share.
	go func() { _ = f.send("globex") }()
	select {
	case <-stall.started:
	case <-time.After(time.Second):
		t.Fatal("another project's server was held up by the stalled one")
	}

	wg.Wait()
	close(results)
	for err := range results {
		require.ErrorIs(t, err, context.DeadlineExceeded, "each stalled send ends at the project server deadline")
	}
	assert.Less(t, time.Since(started), 2*time.Second)

	// The slots are back once the sends end.
	go func() { _ = f.send("acme") }()
	select {
	case <-stall.started:
	case <-time.After(time.Second):
		t.Fatal("the stalled server's slots were not given back")
	}
}

func TestKeyedSlots(t *testing.T) {
	t.Parallel()
	slots := newKeyedSlots(2)
	a1, ok := slots.acquire("a")
	require.True(t, ok)
	_, ok = slots.acquire("a")
	require.True(t, ok)
	_, ok = slots.acquire("a")
	assert.False(t, ok, "a key holds at most its share")
	_, ok = slots.acquire("b")
	assert.True(t, ok, "another key has its own")

	a1()
	a1() // releasing twice gives back one slot
	_, ok = slots.acquire("a")
	assert.True(t, ok)
	_, ok = slots.acquire("a")
	assert.False(t, ok)

	slots.mu.Lock()
	defer slots.mu.Unlock()
	assert.Len(t, slots.held, 2, "only the keys in flight are remembered")
}
