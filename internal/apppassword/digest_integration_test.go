package apppassword

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/elloloop/identity/internal/event"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/merging"
	"github.com/elloloop/identity/internal/message"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/words"
)

// mailMerging is the service that merges accounts, on the tables of the world, with the real parts that write events,
// audit lines and messages. From then on the world's own events and messages are written by them too, and everything all
// of them log is in logs, down to the smallest line.
func (w *mailWorld) mailMerging(ctx context.Context, t *testing.T) (*merging.Service, context.Context) {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	log := zap.New(core)
	w.logs, w.d.Log = logs, log

	sent, err := message.NewMeters(metricnoop.NewMeterProvider())
	require.NoError(t, err)
	waits, err := event.NewMeters(metricnoop.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	messages := message.New(message.Deps{
		DB: w.db, Outgoing: store.NewOutgoingMessages(w.db), Recipients: store.NewRecipients(w.db),
		Undeliverable: store.NewUndeliverableAddresses(w.db), Senders: store.NewSenderDomains(w.db),
		Mail: mailRelay{}, Words: mailWords{}, Digests: w.names, PublicMail: mailRelay{},
		Key: []byte("the server's secret"), Meters: sent, Now: w.clock.Load, Log: log,
	})
	events := event.New(event.Deps{
		DB: w.db, Deliveries: store.NewEventDeliveries(w.db), Listeners: store.NewWebhookSubscriptions(w.db),
		Audits: store.NewAuditEvents(w.db), Requests: store.NewClientRequests(w.db), Teller: messages, Domains: messages,
		Sending: event.Sending{On: true}, Meters: waits, Now: w.clock.Load, Log: log,
	})
	w.d.Events, w.d.Teller = events, messages
	added, err := store.NewWebhookSubscriptions(w.db).Insert(ctx, store.WebhookSubscription{
		ID: identity.NewID(), URL: "https://listener.example", SecretEnc: "sealed", CreatedAtMs: 1, SecretSetAtMs: 1,
	}, 1)
	require.NoError(t, err)
	require.True(t, added)

	project := identity.ProjectOf(ctx)
	project.Ways.MaxEmails = 5
	project.Look = identity.ProjectLook{Name: "Product", LinkBase: "https://product.example"}
	return merging.New(merging.Deps{
		DB: w.db, Merges: store.NewMerges(w.db), Users: w.d.Users, Identifiers: w.d.Identifiers,
		Marks: store.NewCredentialsUnderTenant(w.db), Passkeys: store.NewPasskeys(w.db), Totp: store.NewTotpSecrets(w.db),
		RecoveryCodes: store.NewRecoveryCodes(w.db), ResetTokens: store.NewPasswordResetTokens(w.db),
		Attached: store.NewAttachedLogins(w.db), AppPasswords: w.d.Passwords, Tenants: w.d.Tenants,
		Memberships: w.d.Memberships, MemberRemovals: store.NewMemberRemovals(w.db), Groups: store.NewGroups(w.db), NonHumans: store.NewNonHumanAccounts(w.db),
		NonHumanKeys: store.NewNonHumanKeys(w.db),
		Directory:    store.NewDirectoryPeople(w.db), AppLines: store.NewAppLines(w.db), Languages: store.NewAccountLanguages(w.db),
		Ending: mailNoSessions{}, Apps: mailNoApps{}, Events: events, Reach: w.reach, Visits: mailNoVisits{}, Children: mailNoChildren{},
		Now: w.clock.Load, Log: log,
	}), identity.WithProject(ctx, project)
}

// mailRelay is the project's own relay, which this test never has send anything, and knows no domain of public mail.
type mailRelay struct{ message.Mail }

func (mailRelay) Route(context.Context) (string, error) { return message.FromProject, nil }

func (mailRelay) IsPublicEmailDomain(string) bool { return false }

// mailWords checks the values of a message as the real one does, and draws none.
type mailWords struct{ message.Words }

func (mailWords) CheckFields(kind string, fields, secret map[string]string) error {
	return words.CheckFields(kind, fields, secret)
}

// Digests makes mailNames what the messages ask for the digests of an address.
func (n *mailNames) Digests(_ context.Context, address string) ([][]byte, error) {
	if !n.digests {
		return nil, nil
	}
	return [][]byte{digestOf("2" + address), digestOf("1" + address)}, nil
}

// The accounts of this test are signed in nowhere and are nobody's children.
type (
	mailNoSessions struct{ identity.Ending }
	mailNoApps     struct{ identity.Apps }
	mailNoVisits   struct{}
	mailNoChildren struct{ merging.Children }
)

func (mailNoSessions) Sessions(context.Context, string, string, identity.End) (int, error) {
	return 0, nil
}

func (mailNoApps) End(context.Context, identity.Which, string) (int, error) { return 0, nil }

func (mailNoApps) Recheck(context.Context, string, string, string) (int, error) { return 0, nil }

func (mailNoVisits) EndPlace(context.Context, string) (int, error) { return 0, nil }

func (mailNoChildren) Managed(context.Context, string) (bool, error) { return false, nil }

// mailWaiting returns every message of the project that waits, as "kind to=address account=address".
func (w *mailWorld) mailWaiting(ctx context.Context, t *testing.T) []string {
	t.Helper()
	found, err := w.db.Query(ctx, `
		SELECT kind || ' to=' || to_address || ' account=' || COALESCE(fields->>'account', '')
		FROM outgoing_messages WHERE project_id = $1 ORDER BY 1`, identity.ProjectOf(ctx).ID)
	require.NoError(t, err)
	waiting, err := pgx.CollectRows(found, pgx.RowTo[string])
	require.NoError(t, err)
	return waiting
}

// A project that keeps only a digest of work addresses has them nowhere: not after an app password was made for one,
// used and ended, and not after its account was merged into another.
func TestMergingAndMailKeepNoWorkAddress(t *testing.T) {
	t.Parallel()
	const (
		home    = "ada@example.com"
		mailbox = "a.lovelace"
		work    = mailbox + "@acme.example"
		older   = mailbox + "@beta.example"
	)
	for key, version := range map[string]int32{"2": 2, "1": 1} {
		t.Run("kept under key "+key, func(t *testing.T) {
			t.Parallel()
			w, ctx := newMailWorld(t)
			w.names.digests = true
			accounts, ctx := w.mailMerging(ctx, t)
			digested := func(i *identity.Identifier) {
				i.Value, i.Address, i.ValueKeyVersion = mailDigest(i.Value, key), "", version
			}
			acme, beta := w.company(ctx, t, "acme", "acme.example", true), w.company(ctx, t, "beta", "beta.example", true)
			ada, other := w.person(ctx, t, "ada"), w.person(ctx, t, "other")
			w.address(ctx, t, ada, home, func(i *identity.Identifier) { i.IsMain = true })
			w.place(ctx, t, beta, ada, w.address(ctx, t, ada, older, digested), identity.PlaceActive)
			address := w.address(ctx, t, other, work, digested, func(i *identity.Identifier) { i.IsMain = true })
			w.place(ctx, t, acme, other, address, identity.PlaceActive)

			made, secret := w.makes(ctx, t, other, address)
			ended, endedSecret := w.makes(ctx, t, other, address)
			require.NoError(t, w.Revoke(mailBy(ctx, other), ended.ID))
			assert.Equal(t, Found{UserID: other, AppPasswordID: made.ID, TenantID: acme}, w.signsIn(ctx, t, work, secret))
			assert.Empty(t, w.signsIn(ctx, t, work, endedSecret))
			assert.Empty(t, w.signsIn(ctx, t, work, "another password"))

			require.NoError(t, accounts.Merge(mailBy(ctx, ada), ada, other, false))
			assert.Equal(t, Found{UserID: ada, AppPasswordID: made.ID, TenantID: acme}, w.signsIn(ctx, t, work, secret))
			assert.Empty(t, w.signsIn(ctx, t, work, "another password"))

			// The person is told where they can be written to, and no address a company controls is named to them.
			assert.Equal(t, []string{"accounts_merged to=" + home + " account=" + home}, w.mailWaiting(ctx, t))
			assert.Equal(t, 1, mailAsks[int](ctx, t, w,
				`SELECT count(*) FROM event_deliveries WHERE project_id = $1 AND payload->>'type' = 'user.merged'`))
			require.Contains(t, w.tablesWith(ctx, t, home), "outgoing_messages", "what is looked for would be found")
			assert.Empty(t, w.tablesWith(ctx, t, mailbox))

			listed, err := w.List(mailBy(ctx, ada))
			require.NoError(t, err)
			require.Len(t, listed, 1)
			answers, err := json.Marshal([]any{made, ended, listed})
			require.NoError(t, err)
			assert.NotContains(t, string(answers), mailbox)

			lines := w.logs.TakeAll()
			require.NotEmpty(t, lines)
			for _, line := range lines {
				said := strings.ToLower(line.Message + fmt.Sprint(line.ContextMap()))
				for _, kept := range []string{mailbox, home, strings.ToLower(secret), strings.ToLower(endedSecret)} {
					assert.NotContains(t, said, kept)
				}
			}
		})
	}
}
