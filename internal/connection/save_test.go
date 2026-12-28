package connection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	identitypb "github.com/elloloop/identity/gen/go/identity/v1"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/netguard"
	"github.com/elloloop/identity/pkg/oauth"
	"github.com/elloloop/identity/pkg/secretcrypto"
)

// savingSecretOf returns the secret a row keeps, decrypted.
func savingSecretOf(t *testing.T, row identity.SignInConnection) string {
	t.Helper()
	secret, err := secretcrypto.Decrypt(string(row.SecretEncrypted), savingKey)
	require.NoError(t, err)
	return secret
}

// savingAgain is a call with a request id, about a connection with a name.
func savingAgain(id, name string) func(*Saving) {
	return func(in *Saving) {
		in.Name, in.RequestID = name, id
		in.Request = &identitypb.SetSignInConnectionRequest{
			TenantId: in.TenantID, ClientRequestId: id, Connection: &identitypb.SignInConnection{Name: name},
		}
	}
}

func TestSaveMakesADraft(t *testing.T) {
	t.Parallel()

	t.Run("a first one", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		b.places["bob"] = identity.TenantMembership{TenantID: b.acme, UserID: "bob", Status: identity.PlaceActive}
		shown, err := b.Save(ctx, b.ask(func(in *Saving) { in.MakesAccounts, in.TrierUserID = true, "bob" }))
		require.NoError(t, err)

		rows := b.rows(ctx, t)
		require.Len(t, rows, 1)
		row := rows[0]
		assert.Equal(t, Shown{
			ID: row.ID, TenantID: b.acme, Name: "Acme sign-in", Protocol: ProtocolOIDC, Settings: savingOIDC(),
			RedirectURI: savingOrigin + "/company/" + b.acme + "/return", EntityID: savingOrigin + "/company/" + b.acme,
			State: StateDraft, MakesAccounts: true, Version: 1, TrierUserID: "bob",
		}, shown)
		assert.Equal(t, identity.SignInConnection{
			ID: row.ID, ProjectID: identity.ProjectOf(ctx).ID, TenantID: b.acme, Name: "Acme sign-in", Protocol: ProtocolOIDC,
			Settings: row.Settings, SecretEncrypted: row.SecretEncrypted, State: StateDraft, MakesAccounts: true, TrierUserID: "bob",
			Version: 1, CreatedBy: "alice", CreatedAtMs: savingNow,
		}, row)

		assert.Equal(t, savingSecret, savingSecretOf(t, row))
		answer, err := json.Marshal(shown)
		require.NoError(t, err)
		for _, text := range []string{string(row.SecretEncrypted), string(row.Settings), string(answer)} {
			assert.NotContains(t, text, savingSecret)
		}
		assert.NotContains(t, string(answer), string(row.SecretEncrypted))

		assert.Len(t, b.events.of(b.acme), 1)
		assert.Equal(t, []string{"draft_made"}, b.whats(ctx, t, "connection_changed"))
		logged := b.logs.FilterMessage("connection_saved").All()
		require.Len(t, logged, 1)
		assert.Equal(t, "draft_made", logged[0].ContextMap()["what"])
		assert.Equal(t, row.ID, logged[0].ContextMap()["connection_id"])
	})

	t.Run("beside the one that is on, which stays as it was", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		on := b.put(ctx, t, StateOn)
		shown, err := b.Save(ctx, savingBack(t, on, savingNamed("Another name")))
		require.NoError(t, err)
		assert.NotEqual(t, on.ID, shown.ID)
		assert.Equal(t, on.ID, shown.ReplacesID)
		assert.Equal(t, on, b.row(ctx, t, on.ID))
		assert.Equal(t, on.SecretEncrypted, b.row(ctx, t, shown.ID).SecretEncrypted, "the secret stays with the same client")
	})

	t.Run("for one domain and for all others", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		for _, domainID := range []string{savingDomain, ""} {
			shown, err := b.Save(ctx, b.ask(func(in *Saving) { in.DomainID = domainID }))
			require.NoError(t, err)
			assert.Equal(t, domainID, shown.DomainID)
		}
		assert.Len(t, b.rows(ctx, t), 2)
	})

	refusals := []struct {
		name   string
		in     func(*Saving)
		change func(b *savingBench)
		code   connect.Code
		reason refusal.Reason
	}{
		{
			"a project that stops taking company sign-ins at that moment", nil,
			func(b *savingBench) {
				b.projects.meanwhile = func(ways *identity.ProjectWays) { ways.CompanySignIn = false }
			},
			connect.CodeFailedPrecondition, refusal.ConnectionNotAllowed,
		},
		{
			"a setting that is wrong", savingFrom("http://signin.acme.example"), nil,
			connect.CodeInvalidArgument, refusal.ConnectionInvalid,
		},
		{
			"a domain that is not verified", nil, func(b *savingBench) { b.domains.list = nil },
			connect.CodeFailedPrecondition, refusal.ConnectionDomainInvalid,
		},
		{
			"named to be tried by a stranger", func(in *Saving) { in.TrierUserID = "carol" }, nil,
			connect.CodeFailedPrecondition, refusal.ConnectionTrierInvalid,
		},
	}
	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newSavingBench(t)
			in := b.ask()
			if tc.in != nil {
				tc.in(&in)
			}
			if tc.change != nil {
				tc.change(b)
			}
			shown, err := b.Save(ctx, in)
			savingRefused(t, err, tc.code, tc.reason)
			assert.Zero(t, shown)
			assert.Empty(t, b.rows(ctx, t))
			assert.Empty(t, b.events.of(b.acme))
		})
	}

	for name, ways := range map[string]identity.ProjectWays{
		"a project that takes no company sign-in":   {Allowed: []string{identity.WayCompany}},
		"a project whose list has no company in it": {CompanySignIn: true, Allowed: []string{identity.WayEmailCode}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newSavingBench(t)
			_, err := b.Save(identity.WithProject(ctx, identity.Project{ID: identity.ProjectOf(ctx).ID, Ways: ways}), b.ask())
			savingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionNotAllowed)
			assert.Empty(t, b.provider.asked)
			assert.Empty(t, b.rows(ctx, t))
		})
	}

	t.Run("one that came in between", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		b.domains.meanwhile = func(ctx context.Context) { b.put(ctx, t, StateDraft) }
		_, err := b.Save(ctx, b.ask())
		savingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionDraftWaits)
		assert.Empty(t, b.events.of(b.acme))
	})

	t.Run("a fault leaves nothing", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		b.events.failsAt = "connection_changed"
		_, err := b.Save(ctx, b.ask())
		require.ErrorIs(t, err, errSavingFault)
		assert.Empty(t, b.rows(ctx, t))
		assert.Empty(t, b.events.of(b.acme))
		assert.Zero(t, b.logs.FilterMessage("connection_saved").Len())
	})
}

func TestSaveTwiceIsOnce(t *testing.T) {
	t.Parallel()

	t.Run("the same request id", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		in := b.ask(savingAgain("one", "Acme sign-in"))
		first, err := b.Save(ctx, in)
		require.NoError(t, err)
		// What somebody changed since does not matter: the answer is the first one.
		_, err = b.Save(ctx, savingBack(t, b.row(ctx, t, first.ID), savingNamed("Another name")))
		require.NoError(t, err)
		b.provider.fault = oauth.ErrUnreachable
		second, err := b.Save(ctx, in)
		require.NoError(t, err, "the provider is down by now")
		assert.Equal(t, first, second)
		assert.Len(t, b.rows(ctx, t), 1)
		assert.Len(t, b.events.of(b.acme), 2)
	})

	t.Run("no request id and the same contents", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		first, err := b.Save(ctx, b.ask())
		require.NoError(t, err)
		b.provider.fault = oauth.ErrUnreachable
		for _, secret := range []string{savingSecret, ""} {
			second, err := b.Save(ctx, b.ask(func(in *Saving) { in.Secret = secret }))
			require.NoError(t, err)
			assert.Equal(t, first, second)
		}
		assert.Len(t, b.rows(ctx, t), 1)
		assert.Len(t, b.events.of(b.acme), 1)
		assert.Len(t, b.lines(ctx, t, "connection_changed"), 1)
		assert.Len(t, b.provider.asked, 1)
	})

	t.Run("the same id with other contents", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		_, err := b.Save(ctx, b.ask(savingAgain("one", "Acme sign-in")))
		require.NoError(t, err)
		_, err = b.Save(ctx, b.ask(savingAgain("one", "Another name")))
		savingRefused(t, err, connect.CodeAlreadyExists, refusal.RequestIDReused)
		assert.Len(t, b.rows(ctx, t), 1)
	})

	t.Run("one that was refused may be sent again", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		in := b.ask(savingAgain("one", "Acme sign-in"))
		b.provider.fault = oauth.ErrUnreachable
		_, err := b.Save(ctx, in)
		savingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionUnreachable)
		b.provider.fault = nil
		shown, err := b.Save(ctx, in)
		require.NoError(t, err)
		assert.NotEmpty(t, shown.ID)
	})
}

func TestSaveChangesADraft(t *testing.T) {
	t.Parallel()
	tried := func(row *identity.SignInConnection) { row.TriedAtMs, row.TriedBy = savingNow-1, "bob" }

	t.Run("a new name", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		draft := b.put(ctx, t, StateDraft, tried)
		shown, err := b.Save(ctx, savingBack(t, draft, savingNamed("Another name")))
		require.NoError(t, err)
		assert.Equal(t, draft.ID, shown.ID)
		assert.Equal(t, draft.Version+1, shown.Version)
		want := draft
		want.Name, want.Version, want.TriedAtMs, want.TriedBy = "Another name", draft.Version+1, 0, ""
		assert.Equal(t, want, b.row(ctx, t, draft.ID))
		assert.Equal(t, []string{"draft_changed"}, b.whats(ctx, t, "connection_changed"))
		assert.Len(t, b.events.of(b.acme), 1)
	})

	t.Run("since when it has its provider stays, whatever is sent", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		had := Provider{ID: "https://signin.acme.example acme", SinceMs: 5}
		draft := b.put(ctx, t, StateDraft, func(row *identity.SignInConnection) {
			set, err := readSettings(*row)
			require.NoError(t, err)
			set.Provider = had
			row.Settings, err = set.row()
			require.NoError(t, err)
		})
		_, err := b.Save(ctx, savingBack(t, draft, savingNamed("Another name"), func(in *Saving) {
			in.Settings.Provider = Provider{ID: "https://signin.acme.example acme", SinceMs: 9}
		}))
		require.NoError(t, err)
		set, err := readSettings(b.row(ctx, t, draft.ID))
		require.NoError(t, err)
		assert.Equal(t, had, set.Provider)
	})

	t.Run("a stale version", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		draft := b.put(ctx, t, StateDraft)
		_, err := b.Save(ctx, savingBack(t, draft, savingNamed("Another name"), savingVersion(draft.Version-1)))
		savingRefused(t, err, connect.CodeAborted, refusal.ConnectionVersionStale)
		assert.Equal(t, draft, b.row(ctx, t, draft.ID))
		assert.Empty(t, b.provider.asked)
	})

	t.Run("a new secret", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		draft := b.put(ctx, t, StateDraft)
		_, err := b.Save(ctx, savingBack(t, draft, func(in *Saving) { in.Secret = "a-newer-secret" }))
		require.NoError(t, err)
		assert.Equal(t, "a-newer-secret", savingSecretOf(t, b.row(ctx, t, draft.ID)))
	})

	t.Run("another issuer without a secret", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		draft := b.put(ctx, t, StateDraft)
		_, err := b.Save(ctx, savingBack(t, draft, savingFrom("https://signin.beta.example")))
		savingRefused(t, err, connect.CodeInvalidArgument, refusal.ConnectionSecretNeeded)
		assert.Equal(t, draft, b.row(ctx, t, draft.ID))
	})

	t.Run("the draft was turned on meanwhile", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		draft := b.put(ctx, t, StateDraft)
		b.provider.meanwhile = func() {
			on := draft
			on.State = StateOn
			written, err := b.deps.Connections.Change(ctx, on, draft.Version)
			assert.NoError(t, err)
			assert.True(t, written)
		}
		_, err := b.Save(ctx, savingBack(t, draft, savingNamed("Another name")))
		savingRefused(t, err, connect.CodeAborted, refusal.ConnectionVersionStale)
		rows := b.rows(ctx, t)
		require.Len(t, rows, 1)
		assert.Equal(t, StateOn, rows[0].State)
		assert.Equal(t, draft.Name, rows[0].Name)
	})
}

func TestSaveTurnsOff(t *testing.T) {
	t.Parallel()

	t.Run("with other ways left", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		on := b.put(ctx, t, StateOn)
		other := b.put(ctx, t, StateOn, savingFor(savingDomain))
		draft := b.put(ctx, t, StateDraft, savingInPlaceOf(on))
		shown, err := b.Save(ctx, savingBack(t, on, savingState(StateOff)))
		require.NoError(t, err)
		assert.Equal(t, StateOff, shown.State)

		want := on
		want.State, want.Version = StateOff, on.Version+1
		assert.Equal(t, want, b.row(ctx, t, on.ID), "nothing else of it changed")
		want = draft
		want.ReplacesID, want.Version = "", draft.Version+1
		assert.Equal(t, want, b.row(ctx, t, draft.ID), "its draft no longer names it")
		assert.Equal(t, [][]identity.SignInConnection{{other}}, b.ways.asked)
		assert.Equal(t, []string{"turned_off"}, b.whats(ctx, t, "connection_changed"))
		assert.Len(t, b.events.of(b.acme), 1)

		again, err := b.Save(ctx, savingBack(t, on, savingState(StateOff)))
		require.NoError(t, err)
		assert.Equal(t, shown, again)
		assert.Len(t, b.events.of(b.acme), 1, "again is nothing")
	})

	t.Run("while somebody has no other way", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		on := b.put(ctx, t, StateOn)
		b.ways.count = savingShutOut(2)
		_, err := b.Save(ctx, savingBack(t, on, savingState(StateOff)))
		savingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionLastWayIn)
		assert.Equal(t, on, b.row(ctx, t, on.ID))
		assert.Empty(t, b.events.of(b.acme))
	})
}

func TestSaveAsksTheOutsideFirst(t *testing.T) {
	t.Parallel()

	t.Run("while no transaction is open", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		_, err := b.Save(ctx, b.ask(savingAgain("one", "Acme sign-in")))
		require.NoError(t, err)
		assert.Equal(t, []string{savingIssuer}, b.provider.asked)
		assert.False(t, b.provider.inside)
	})

	t.Run("a provider that cannot be read", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		b.provider.fault = oauth.ErrUnreachable
		draft := b.put(ctx, t, StateDraft, savingFor(savingDomain))
		for _, in := range []Saving{b.ask(), savingBack(t, draft, savingNamed("Another name"))} {
			_, err := b.Save(ctx, in)
			savingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionUnreachable)
		}
		assert.Equal(t, []identity.SignInConnection{draft}, b.rows(ctx, t))
		assert.Empty(t, b.events.of(b.acme))
	})

	t.Run("a caller who hung up", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		b.provider.fault = context.Canceled
		_, err := b.Save(ctx, b.ask())
		require.ErrorIs(t, err, context.Canceled)
		assert.Empty(t, b.rows(ctx, t))
	})

	t.Run("turning off asks nobody", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		_, err := b.Save(ctx, savingBack(t, b.put(ctx, t, StateOn), savingState(StateOff)))
		require.NoError(t, err)
		assert.Empty(t, b.provider.asked)
	})

	// The call changed nothing when it was looked at, so its provider was not asked, and by the time the rows are
	// held it would.
	t.Run("a draft that changed after nobody was asked", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		draft := b.put(ctx, t, StateDraft)
		b.rules.meanwhile = func(ctx context.Context) {
			other := draft
			other.Name = "Another name"
			written, err := b.deps.Connections.Change(ctx, other, draft.Version)
			assert.NoError(t, err)
			assert.True(t, written)
		}
		_, err := b.Save(ctx, savingBack(t, draft, savingVersion(draft.Version+1)))
		savingRefused(t, err, connect.CodeAborted, refusal.ConnectionVersionStale)
		assert.Empty(t, b.provider.asked)
	})
}

// savingPlanned is one save, and what is planned for it where a company has these connections.
type savingPlanned struct {
	name string
	rows []opened
	in   Saving

	do       string
	row      string // the id of the row it is about, and empty for a new one
	replaces string // whose place the draft takes

	code   connect.Code
	reason refusal.Reason // empty where it is not refused
}

// savingPlans runs planSave for each of them.
func savingPlans(t *testing.T, all []savingPlanned) {
	t.Helper()
	for _, tc := range all {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			before := slices.Clone(tc.rows)
			got, err := planSave(tc.rows, tc.in)
			assert.Equal(t, before, tc.rows, "a plan changes nothing")
			if tc.reason != "" {
				savingRefused(t, err, tc.code, tc.reason)
				assert.Zero(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.do, got.do)
			assert.Equal(t, tc.wants(t, got.row), got.row)
		})
	}
}

// wants returns the row a plan should hold. What is not decided by the plan is taken from the one it has: the id of
// a new row, and the secret, which TestPlanSaveSecret looks at.
func (p savingPlanned) wants(t *testing.T, got identity.SignInConnection) identity.SignInConnection {
	t.Helper()
	require.NotEmpty(t, got.ID)
	want := identity.SignInConnection{ID: got.ID, TenantID: p.in.TenantID, DomainID: p.in.DomainID, Version: 1}
	at := slices.IndexFunc(p.rows, func(row opened) bool { return row.ID == got.ID })
	if p.row == "" {
		require.Negative(t, at, "it is a new one")
	} else {
		require.Equal(t, p.row, got.ID)
		want = p.rows[at].SignInConnection
	}
	switch p.do {
	case saveNothing:
	case saveTurnedOff:
		want.State = StateOff
	default:
		settings, err := p.in.Settings.row()
		require.NoError(t, err)
		want.Name, want.Protocol, want.Settings, want.SecretEncrypted = p.in.Name, p.in.Protocol, settings, got.SecretEncrypted
		want.MakesAccounts, want.TrierUserID = p.in.MakesAccounts, p.in.TrierUserID
		want.State, want.ReplacesID, want.TriedAtMs, want.TriedBy = StateDraft, p.replaces, 0, ""
	}
	return want
}

func TestPlanSaveNew(t *testing.T) {
	t.Parallel()
	draft, on := savingOpened(t, StateDraft), savingOpened(t, StateOn)
	elsewhere := savingOpened(t, StateDraft, savingFor(savingDomain))
	savingPlans(t, []savingPlanned{
		{name: "no connection yet", in: savingNew(), do: saveNewDraft},
		{name: "one is on", rows: []opened{on}, in: savingNew(savingNamed("Another name")), do: saveNewDraft, replaces: on.ID},
		{
			name: "one is on for a domain, and this is for all others", rows: []opened{savingOpened(t, StateOn, savingFor(savingDomain))},
			in: savingNew(), do: saveNewDraft,
		},
		{name: "a draft waits with the same contents", rows: []opened{on, draft}, in: savingNew(), do: saveNothing, row: draft.ID},
		{
			name: "a draft waits with others", rows: []opened{draft}, in: savingNew(savingNamed("Another name")),
			code: connect.CodeFailedPrecondition, reason: refusal.ConnectionDraftWaits,
		},
		{name: "a draft of another domain", rows: []opened{elsewhere}, in: savingNew(), do: saveNewDraft},
		{name: "asked to be a draft", in: savingNew(savingState(StateDraft)), do: saveNewDraft},
		{
			name: "asked to be on at once", in: savingNew(savingState(StateOn)),
			code: connect.CodeInvalidArgument, reason: refusal.ConnectionNotTried,
		},
		{
			name: "asked to be off", in: savingNew(savingState(StateOff)),
			code: connect.CodeInvalidArgument, reason: refusal.ConnectionNotTried,
		},
	})
}

func TestPlanSaveOfADraft(t *testing.T) {
	t.Parallel()
	tried := func(row *identity.SignInConnection) { row.TriedAtMs, row.TriedBy = 5, "bob" }
	draft, on := savingOpened(t, StateDraft, tried), savingOpened(t, StateOn)
	alone, both := []opened{draft}, []opened{on, draft}
	back := func(with ...func(*Saving)) Saving { return savingBack(t, draft.SignInConnection, with...) }
	other, stale := savingNamed("Another name"), savingVersion(draft.Version-1)
	savingPlans(t, []savingPlanned{
		{name: "other contents", rows: alone, in: back(other), do: saveDraft, row: draft.ID},
		{name: "beside one that is on", rows: both, in: back(other), do: saveDraft, row: draft.ID, replaces: on.ID},
		{name: "the same", rows: alone, in: back(savingState(StateDraft)), do: saveNothing, row: draft.ID},
		{name: "a stale version with the same contents", rows: alone, in: back(stale), do: saveNothing, row: draft.ID},
		{
			name: "a stale version with others", rows: alone, in: back(stale, other),
			code: connect.CodeAborted, reason: refusal.ConnectionVersionStale,
		},
		{
			name: "another domain", rows: alone, in: back(func(in *Saving) { in.DomainID = savingDomain }),
			code: connect.CodeFailedPrecondition, reason: refusal.ConnectionDomainInvalid,
		},
		{
			name: "asked to be on", rows: alone, in: back(savingState(StateOn)),
			code: connect.CodeFailedPrecondition, reason: refusal.ConnectionNotTried,
		},
		{
			name: "asked to be off", rows: alone, in: back(savingState(StateOff)),
			code: connect.CodeInvalidArgument, reason: refusal.ConnectionInvalid,
		},
		{
			name: "one that is not there", rows: []opened{on}, in: back(other),
			code: connect.CodeNotFound, reason: refusal.ConnectionNotFound,
		},
	})
}

func TestPlanSaveOfOneThatIsOn(t *testing.T) {
	t.Parallel()
	on := savingOpened(t, StateOn)
	inItsPlace := savingInPlaceOf(on.SignInConnection)
	same, waits := savingOpened(t, StateDraft, inItsPlace, savingCalled("Another name")), savingOpened(t, StateDraft, inItsPlace, savingCalled("A third"))
	elsewhere := savingOpened(t, StateDraft, savingFor(savingDomain))
	back := func(with ...func(*Saving)) Saving { return savingBack(t, on.SignInConnection, with...) }
	other, stale := savingNamed("Another name"), savingVersion(on.Version-1)
	savingPlans(t, []savingPlanned{
		{name: "a draft beside it", rows: []opened{on}, in: back(other), do: saveNewDraft, replaces: on.ID},
		{name: "a draft beside it, sent as on", rows: []opened{on}, in: back(other, savingState(StateOn)), do: saveNewDraft, replaces: on.ID},
		{name: "a draft of another domain is no matter", rows: []opened{elsewhere, on}, in: back(other), do: saveNewDraft, replaces: on.ID},
		{name: "the same draft again", rows: []opened{on, same}, in: back(other), do: saveNothing, row: same.ID},
		{
			name: "another draft waits", rows: []opened{on, waits}, in: back(other),
			code: connect.CodeFailedPrecondition, reason: refusal.ConnectionDraftWaits,
		},
		{name: "only the state sent back as on", rows: []opened{on}, in: back(savingState(StateOn)), do: saveNothing, row: on.ID},
		{name: "turned off", rows: []opened{on, waits}, in: back(savingState(StateOff)), do: saveTurnedOff, row: on.ID},
		{
			name: "turned off with another name", rows: []opened{on}, in: back(savingState(StateOff), other),
			code: connect.CodeInvalidArgument, reason: refusal.ConnectionInvalid,
		},
		{
			name: "a stale version", rows: []opened{on}, in: back(stale, other),
			code: connect.CodeAborted, reason: refusal.ConnectionVersionStale,
		},
		{
			name: "turned off at a stale version", rows: []opened{on}, in: back(stale, savingState(StateOff)),
			code: connect.CodeAborted, reason: refusal.ConnectionVersionStale,
		},
	})
}

func TestPlanSaveOfOneThatIsOff(t *testing.T) {
	t.Parallel()
	off, on, draft := savingOpened(t, StateOff), savingOpened(t, StateOn), savingOpened(t, StateDraft)
	back := func(with ...func(*Saving)) Saving { return savingBack(t, off.SignInConnection, with...) }
	other, stale := savingNamed("Another name"), savingVersion(off.Version-1)
	savingPlans(t, []savingPlanned{
		{name: "a draft again", rows: []opened{off}, in: back(other), do: saveDraft, row: off.ID},
		{name: "a draft again with the same contents", rows: []opened{off}, in: back(savingState(StateDraft)), do: saveDraft, row: off.ID},
		{
			name: "a draft waits", rows: []opened{off, draft}, in: back(other),
			code: connect.CodeFailedPrecondition, reason: refusal.ConnectionDraftWaits,
		},
		{name: "another is on by now and is the one to replace", rows: []opened{off, on}, in: back(other), do: saveDraft, row: off.ID, replaces: on.ID},
		{name: "off again", rows: []opened{off}, in: back(savingState(StateOff), stale), do: saveNothing, row: off.ID},
		{
			name: "off again with another name", rows: []opened{off}, in: back(savingState(StateOff), other),
			code: connect.CodeInvalidArgument, reason: refusal.ConnectionInvalid,
		},
		{
			name: "asked to be on", rows: []opened{off}, in: back(savingState(StateOn)),
			code: connect.CodeFailedPrecondition, reason: refusal.ConnectionNotTried,
		},
		{
			name: "a stale version", rows: []opened{off}, in: back(stale),
			code: connect.CodeAborted, reason: refusal.ConnectionVersionStale,
		},
	})
}

func TestPlanSaveSecret(t *testing.T) {
	t.Parallel()
	const other = "https://signin.beta.example"
	draft, on := savingOpened(t, StateDraft), savingOpened(t, StateOn)
	public := savingOpened(t, StateDraft, savingSet(t, ProtocolOIDC, savingOIDC()))
	saml := savingOpened(t, StateDraft, savingSet(t, ProtocolSAML, savingSAML("<xml/>", "")))
	renamed, sent := savingNamed("Another name"), func(in *Saving) { in.Secret = "a-newer-secret" }
	client := func(in *Saving) { in.Settings = savingOIDC(func(o *OIDCSettings) { o.ClientID = "another-client" }) }
	toOIDC := func(in *Saving) { in.Protocol, in.Settings = ProtocolOIDC, savingOIDC() }
	for _, tc := range []struct {
		name   string
		have   *opened
		with   []func(*Saving)
		stays  bool
		fresh  bool
		refuse bool
	}{
		{name: "kept", have: &draft, with: []func(*Saving){renamed}, stays: true},
		{name: "kept in a draft beside the one that is on", have: &on, with: []func(*Saving){renamed}, stays: true},
		{name: "fresh", have: &draft, with: []func(*Saving){sent}, fresh: true},
		{name: "another issuer without one", have: &draft, with: []func(*Saving){savingFrom(other)}, refuse: true},
		{name: "another issuer with one", have: &draft, with: []func(*Saving){savingFrom(other), sent}, fresh: true},
		{name: "another client without one", have: &on, with: []func(*Saving){client}, refuse: true},
		{name: "from SAML", have: &saml, with: []func(*Saving){toOIDC, sent}, fresh: true},
		{name: "from SAML to a client that has none", have: &saml, with: []func(*Saving){toOIDC}},
		{name: "to SAML", have: &draft, with: []func(*Saving){savingWithSAML("<xml/>", "")}},
		{name: "a client that has none", have: &public, with: []func(*Saving){renamed}},
		{name: "a client that has none, at another issuer", have: &public, with: []func(*Saving){savingFrom(other)}},
		{name: "a new connection", with: []func(*Saving){sent}, fresh: true},
		{name: "a new one of a client that has none", with: []func(*Saving){func(in *Saving) { in.Secret = "" }}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in, rows := savingNew(tc.with...), []opened(nil)
			if tc.have != nil {
				in, rows = savingBack(t, tc.have.SignInConnection, tc.with...), []opened{*tc.have}
			}
			plan, err := planSave(rows, in)
			if tc.refuse {
				savingRefused(t, err, connect.CodeInvalidArgument, refusal.ConnectionSecretNeeded)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.fresh, plan.fresh)
			if tc.stays {
				assert.Equal(t, tc.have.SecretEncrypted, plan.row.SecretEncrypted)
			} else {
				assert.Nil(t, plan.row.SecretEncrypted)
			}
		})
	}
}

// savingReacher is a service that asks a site and nothing else, and what it logs.
func savingReacher(client *http.Client) (*Service, *observer.ObservedLogs) {
	core, logs := observer.New(zapcore.DebugLevel)
	s := New(Deps{Issuers: oauth.NewIssuers(oauth.IssuersConfig{HTTPClient: client}), HTTP: client, Log: zap.New(core)})
	s.now = func() int64 { return savingNow }
	return s, logs
}

// savingNowhere is a client for which no host exists.
func savingNowhere() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: address, IsNotFound: true}}
		},
	}}
}

// savingUnreached requires that a provider was not reached and that nobody is told where, and returns what is said.
func savingUnreached(t *testing.T, err error, logs *observer.ObservedLogs, why string, address string) string {
	t.Helper()
	savingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionUnreachable)
	logged := logs.FilterMessage("connection_unreachable").TakeAll()
	require.Len(t, logged, 1)
	assert.Equal(t, why, logged[0].ContextMap()["why"])
	assert.Equal(t, "acme", logged[0].ContextMap()["tenant_id"])
	for _, text := range []string{err.Error(), fmt.Sprint(logged[0].ContextMap())} {
		assert.NotContains(t, text, address)
	}
	return err.Error()
}

func TestReachOIDC(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const waits = 5 * time.Second
	hangs := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

	t.Run("a provider that answers", func(t *testing.T) {
		t.Parallel()
		site := newSavingSite(t)
		site.describes(t, site.URL)
		s, logs := savingReacher(site.client(waits))
		in := savingNew(savingFrom(site.URL))
		read, err := s.reach(ctx, in)
		require.NoError(t, err)
		assert.Equal(t, in.Settings, read)
		assert.Zero(t, logs.Len())
	})

	for _, tc := range []struct {
		name   string
		set    func(t *testing.T, site *savingSite)
		client func(site *savingSite) *http.Client
		why    string
	}{
		{
			name: "no answer in time", why: "no_answer",
			set: func(_ *testing.T, site *savingSite) {
				site.answer("/.well-known/openid-configuration", hangs)
			},
			client: func(site *savingSite) *http.Client { return site.client(50 * time.Millisecond) },
		},
		{
			name: "another issuer in the description", why: "not_as_typed",
			set: func(t *testing.T, site *savingSite) { t.Helper(); site.describes(t, savingIssuer) },
		},
		{
			name: "a slash at the end that was not typed", why: "not_as_typed",
			set: func(t *testing.T, site *savingSite) { t.Helper(); site.describes(t, site.URL+"/") },
		},
		{
			name: "a page that is no description", why: "not_as_typed",
			set: func(_ *testing.T, site *savingSite) {
				site.answer("/.well-known/openid-configuration", savingText("text/html", "<h1>Welcome</h1>"))
			},
		},
		{name: "nothing at this address", why: "not_as_typed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			site := newSavingSite(t)
			if tc.set != nil {
				tc.set(t, site)
			}
			client := site.client(waits)
			if tc.client != nil {
				client = tc.client(site)
			}
			s, logs := savingReacher(client)
			read, err := s.reach(ctx, savingNew(savingFrom(site.URL)))
			said := savingUnreached(t, err, logs, tc.why, site.URL)
			assert.NotContains(t, said, savingIssuer, "what came back is not repeated")
			assert.Zero(t, read)
		})
	}

	t.Run("an address inside the host's network is like one that does not exist", func(t *testing.T) {
		t.Parallel()
		site := newSavingSite(t)
		site.describes(t, site.URL)
		s, logs := savingReacher(netguard.NewPolicy(nil, nil).NewHTTPClient(waits))
		_, err := s.reach(ctx, savingNew(savingFrom(site.URL)))
		inside := savingUnreached(t, err, logs, "no_answer", site.URL)
		assert.Zero(t, site.asked.Load())

		s, logs = savingReacher(savingNowhere())
		_, err = s.reach(ctx, savingNew())
		assert.Equal(t, savingUnreached(t, err, logs, "no_answer", savingIssuer), inside)
	})

	t.Run("the caller hung up", func(t *testing.T) {
		t.Parallel()
		site := newSavingSite(t)
		s, logs := savingReacher(site.client(waits))
		gone, hangUp := context.WithCancel(ctx)
		hangUp()
		_, err := s.reach(gone, savingNew(savingFrom(site.URL)))
		require.ErrorIs(t, err, context.Canceled)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused)
		assert.NotContains(t, err.Error(), site.URL)
		assert.Zero(t, logs.Len())
	})
}

func TestIsNoAnswer(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"an address inside":   {fmt.Errorf("asking: %w", netguard.ErrBlocked), true},
		"a time that is over": {fmt.Errorf("asking: %w", os.ErrDeadlineExceeded), true},
		"a page that is none": {errSavingFault, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, isNoAnswer(tc.err))
		})
	}
}

func TestReachSAML(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const waits = 5 * time.Second
	good := savingMetadata(t, time.UnixMilli(savingNow).AddDate(1, 0, 0))

	t.Run("read from its address", func(t *testing.T) {
		t.Parallel()
		site := newSavingSite(t)
		site.answer("/metadata", savingText("application/samlmetadata+xml", good))
		s, _ := savingReacher(site.client(waits))
		read, err := s.reach(ctx, savingNew(savingWithSAML("", site.URL+"/metadata")))
		require.NoError(t, err)
		assert.Equal(t, Settings{SAML: &SAMLSettings{
			MetadataXML: good, MetadataURL: site.URL + "/metadata", ReadAtMs: savingNow,
		}}, read)
	})

	t.Run("pasted", func(t *testing.T) {
		t.Parallel()
		s, _ := savingReacher(savingNowhere())
		in := savingNew(savingWithSAML(good, ""))
		read, err := s.reach(ctx, in)
		require.NoError(t, err)
		assert.Equal(t, in.Settings, read)
	})

	t.Run("a certificate that has ended is for the try to find", func(t *testing.T) {
		t.Parallel()
		s, _ := savingReacher(savingNowhere())
		in := savingNew(savingWithSAML(savingMetadata(t, time.UnixMilli(savingNow).AddDate(-1, 0, 0)), ""))
		read, err := s.reach(ctx, in)
		require.NoError(t, err)
		assert.Equal(t, in.Settings, read)
	})

	t.Run("metadata that names no provider", func(t *testing.T) {
		t.Parallel()
		s, _ := savingReacher(savingNowhere())
		read, err := s.reach(ctx, savingNew(savingWithSAML("<html/>", "")))
		savingRefused(t, err, connect.CodeInvalidArgument, refusal.ConnectionMetadataInvalid)
		assert.Zero(t, read)
	})

	refused := map[string]string{} // What is said, by where it is asked.
	for name, set := range map[string]func(site *savingSite) *http.Client{
		"a redirect is not followed": func(site *savingSite) *http.Client {
			site.answer("/metadata", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/elsewhere", http.StatusFound)
			})
			site.answer("/elsewhere", savingText("application/samlmetadata+xml", good))
			return site.client(waits)
		},
		"more than the most bytes": func(site *savingSite) *http.Client {
			site.answer("/metadata", savingText("application/samlmetadata+xml", good+strings.Repeat(" ", maxMetadataBytes)))
			return site.client(waits)
		},
		"nobody at the address": func(*savingSite) *http.Client { return savingNowhere() },
		"an address inside the host's network": func(site *savingSite) *http.Client {
			site.answer("/metadata", savingText("application/samlmetadata+xml", good))
			return netguard.NewPolicy(nil, nil).NewHTTPClient(waits)
		},
	} {
		// They run one after the other, as what they say is compared.
		t.Run(name, func(t *testing.T) {
			site := newSavingSite(t)
			s, logs := savingReacher(set(site))
			read, err := s.reach(ctx, savingNew(savingWithSAML("", site.URL+"/metadata")))
			refused[name] = savingUnreached(t, err, logs, "no_metadata", site.URL)
			assert.Zero(t, read)
			assert.LessOrEqual(t, site.asked.Load(), int64(1))
		})
	}
	said := slices.Collect(maps.Values(refused))
	slices.Sort(said)
	assert.Len(t, slices.Compact(said), 1, "nobody learns what is there")
}

func TestCheckDomain(t *testing.T) {
	t.Parallel()
	verified := identity.Domain{ID: "verified", Status: "verified"}
	waiting := identity.Domain{ID: "waiting", Status: "pending"}
	alias := identity.Domain{ID: "alias", Status: "verified", AliasOfDomainID: "verified"}
	for _, tc := range []struct {
		name string
		list []identity.Domain
		of   string
		says string // of the refusal, and empty where the domain is taken
	}{
		{"verified", []identity.Domain{waiting, verified}, "verified", ""},
		{"still waiting", []identity.Domain{waiting, verified}, "waiting", "Verify this domain first."},
		{"an alias", []identity.Domain{verified, alias}, "alias", "stands for another"},
		{"not the company's", []identity.Domain{verified}, "another", "does not have this domain"},
		{"none named and one verified", []identity.Domain{waiting, verified}, "", ""},
		{"none named and none verified", []identity.Domain{waiting}, "", "Verify a domain first."},
		{"none named and only an alias verified", []identity.Domain{alias}, "", "Verify a domain first."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := New(Deps{Domains: &savingDomains{list: tc.list}})
			err := s.checkDomain(t.Context(), "acme", tc.of)
			if tc.says == "" {
				require.NoError(t, err)
				return
			}
			savingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionDomainInvalid)
			assert.ErrorContains(t, err, tc.says)
		})
	}

	t.Run("a fault", func(t *testing.T) {
		t.Parallel()
		s := New(Deps{Domains: &savingDomains{fault: errSavingFault}})
		require.ErrorIs(t, s.checkDomain(t.Context(), "acme", ""), errSavingFault)
	})
}

func TestCheckTrier(t *testing.T) {
	t.Parallel()
	s := New(Deps{Places: savingPlaces{
		"member":    {TenantID: "acme", Role: identity.RoleMember, Status: identity.PlaceActive},
		"guest":     {TenantID: "acme", Role: identity.RoleGuest, Status: identity.PlaceActive},
		"paused":    {TenantID: "acme", Role: identity.RoleMember, Status: identity.PlacePaused},
		"elsewhere": {TenantID: "beta", Role: identity.RoleOwner, Status: identity.PlaceActive},
	}})
	said := map[string]bool{}
	for who, taken := range map[string]bool{"member": true, "guest": true, "paused": false, "elsewhere": false, "nobody": false} {
		err := s.checkTrier(t.Context(), "acme", who)
		if taken {
			require.NoError(t, err, who)
			continue
		}
		savingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionTrierInvalid)
		said[err.Error()] = true
	}
	assert.Len(t, said, 1, "nobody learns which of them it was")
}

func TestRemove(t *testing.T) {
	t.Parallel()

	for _, state := range []string{StateDraft, StateOn, StateOff} {
		t.Run("one that is "+state, func(t *testing.T) {
			t.Parallel()
			b, ctx := newSavingBench(t)
			row, other := b.put(ctx, t, state), b.put(ctx, t, StateOn, savingFor(savingDomain))
			if state != StateOn {
				b.ways.count = savingShutOut(2) // It lets nobody in now, so nobody is counted.
			}
			require.NoError(t, b.Remove(ctx, b.acme, row.ID))
			assert.Equal(t, []identity.SignInConnection{other}, b.rows(ctx, t))
			assert.Equal(t, []string{identity.KindCompany + " " + row.ID}, b.subjects.ended)
			assert.Equal(t, []string{"removed"}, b.whats(ctx, t, "connection_changed"))
			assert.Len(t, b.events.of(b.acme), 1)
			assert.Equal(t, 1, b.logs.FilterMessage("connection_removed").Len())

			savingRefused(t, b.Remove(ctx, b.acme, row.ID), connect.CodeNotFound, refusal.ConnectionNotFound)
			assert.Len(t, b.events.of(b.acme), 1, "twice is told")
		})
	}

	t.Run("one that is on and somebody's only way", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		on := b.put(ctx, t, StateOn)
		b.ways.count = savingShutOut(1)
		savingRefused(t, b.Remove(ctx, b.acme, on.ID), connect.CodeFailedPrecondition, refusal.ConnectionLastWayIn)
		assert.Equal(t, []identity.SignInConnection{on}, b.rows(ctx, t))
		assert.Empty(t, b.subjects.ended)
		assert.Empty(t, b.events.of(b.acme))
	})

	t.Run("its draft stays and names nothing to replace", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		on := b.put(ctx, t, StateOn)
		draft := b.put(ctx, t, StateDraft, savingInPlaceOf(on))
		require.NoError(t, b.Remove(ctx, b.acme, on.ID))
		draft.ReplacesID, draft.Version = "", draft.Version+1
		assert.Equal(t, []identity.SignInConnection{draft}, b.rows(ctx, t))
	})

	t.Run("another company's", func(t *testing.T) {
		t.Parallel()
		b, ctx := newSavingBench(t)
		on := b.put(ctx, t, StateOn)
		savingRefused(t, b.Remove(ctx, savingCompany(ctx, t, b.db), on.ID), connect.CodeNotFound, refusal.ConnectionNotFound)
		assert.Equal(t, []identity.SignInConnection{on}, b.rows(ctx, t))
	})

	for name, breaks := range map[string]func(b *savingBench){
		"a fault while the rule is held":        func(b *savingBench) { b.rules.fault = errSavingFault },
		"a fault while people are counted":      func(b *savingBench) { b.ways.fault = errSavingFault },
		"a fault while the accounts there end":  func(b *savingBench) { b.subjects.fault = errSavingFault },
		"a fault while it is put into the list": func(b *savingBench) { b.events.failsAt = "connection_changed" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newSavingBench(t)
			on := b.put(ctx, t, StateOn)
			breaks(b)
			require.ErrorIs(t, b.Remove(ctx, b.acme, on.ID), errSavingFault)
			assert.Equal(t, []identity.SignInConnection{on}, b.rows(ctx, t))
			assert.Empty(t, b.events.of(b.acme))
		})
	}
}

func TestKeepsDoorsOpen(t *testing.T) {
	t.Parallel()
	going := savingRow(t, StateOn, savingFor(savingDomain))
	forOthers := savingRow(t, StateOn)
	idle := []identity.SignInConnection{savingRow(t, StateDraft, savingInPlaceOf(going)), savingRow(t, StateOff, savingFor(savingDomain))}
	withoutAny := func(n int) func(left []identity.SignInConnection) int {
		return func(left []identity.SignInConnection) int {
			if len(left) > 0 {
				return 0
			}
			return n
		}
	}
	for _, tc := range []struct {
		name  string
		rows  []identity.SignInConnection
		count func(left []identity.SignInConnection) int
		left  []identity.SignInConnection
		say   string
	}{
		{name: "everybody has a code too", rows: []identity.SignInConnection{going}, count: savingShutOut(0)},
		{
			name: "a rule that takes only the company's sign-in", rows: slices.Concat([]identity.SignInConnection{going}, idle),
			count: withoutAny(3), say: "3 people could enter no other way. Change the rule first.",
		},
		{
			name: "one person left", rows: []identity.SignInConnection{going}, count: withoutAny(1),
			say: "One person could enter no other way. Change the rule first.",
		},
		{
			name: "another covers the domain once this one is gone", rows: slices.Concat([]identity.SignInConnection{going, forOthers}, idle),
			count: withoutAny(3), left: []identity.SignInConnection{forOthers},
		},
		{name: "the last one of a company with no people", rows: []identity.SignInConnection{going}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ways := &savingWays{count: tc.count}
			err := New(Deps{WaysLeft: ways}).keepsDoorsOpen(t.Context(), "acme", tc.rows, going.ID)
			assert.Equal(t, [][]identity.SignInConnection{tc.left}, ways.asked)
			if tc.say == "" {
				require.NoError(t, err)
				return
			}
			savingRefused(t, err, connect.CodeFailedPrecondition, refusal.ConnectionLastWayIn)
			assert.EqualError(t, err, tc.say)
		})
	}
}

func TestLetGo(t *testing.T) {
	t.Parallel()
	b, ctx := newSavingBench(t)
	on := b.put(ctx, t, StateOn)
	mine := b.put(ctx, t, StateDraft, savingInPlaceOf(on))
	other := b.put(ctx, t, StateOn, savingFor(savingDomain))
	others := b.put(ctx, t, StateDraft, savingInPlaceOf(other))
	letGo := func(goneID string) {
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.letGo(ctx, b.rows(ctx, t), goneID) }))
	}

	letGo("another-one")
	assert.Equal(t, []string{mine.ReplacesID, others.ReplacesID}, []string{b.row(ctx, t, mine.ID).ReplacesID, b.row(ctx, t, others.ID).ReplacesID})

	letGo(on.ID)
	mine.ReplacesID, mine.Version = "", mine.Version+1
	assert.Equal(t, mine, b.row(ctx, t, mine.ID), "a try that is under way finds another version")
	assert.Equal(t, others, b.row(ctx, t, others.ID))
	assert.Equal(t, on, b.row(ctx, t, on.ID))

	t.Run("a draft that changed while it was held is a fault", func(t *testing.T) {
		stale := others
		stale.Version--
		err := b.letGo(ctx, []identity.SignInConnection{stale}, other.ID)
		require.ErrorContains(t, err, stale.ID)
		var refused *identity.Refusal
		assert.NotErrorAs(t, err, &refused)
	})
}

func TestRecord(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		caller identity.Caller
		what   string
		actor  string
		who    string // of the event
		staffs []string

		changes []identity.AuditChange
		listed  []any // Nothing in the line where nothing changed.
	}{
		{
			name: "an owner", caller: identity.Caller{UserID: "alice"}, what: "draft_made", actor: "alice", who: "alice",
			changes: []identity.AuditChange{{Field: "client_secret"}, {Field: "name", Now: json.RawMessage(`"Acme"`)}},
			listed:  []any{map[string]any{"field": "client_secret"}, map[string]any{"field": "name", "now": "Acme"}},
		},
		{
			name: "the product's staff", caller: identity.Caller{UserID: "erin", Staff: true, Reason: "asked by phone"},
			what: "turned_off", actor: "erin", who: "erin", staffs: []string{"turned_off"},
		},
		{name: "work nobody asked for", what: "domain_dropped", actor: "system"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newSavingBench(t)
			ctx = savingAs(ctx, tc.caller)
			row := b.put(ctx, t, StateOn, savingFor(savingDomain))
			require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.record(ctx, row, tc.what, tc.changes) }))

			events := b.events.of(b.acme)
			require.Len(t, events, 1)
			assert.Equal(t, identity.Event{Type: "sign_in.changed", TenantID: b.acme, UserID: tc.who}, events[0])

			lines := b.lines(ctx, t, "connection_changed")
			require.Len(t, lines, 1)
			assert.Equal(t, tc.actor, lines[0].Actor)
			assert.True(t, lines[0].Success)
			var details map[string]any
			require.NoError(t, json.Unmarshal(lines[0].Details, &details))
			delete(details, "reason") // The writer of the list puts it there.
			want := map[string]any{
				"what": tc.what, "protocol": ProtocolOIDC, "domain_id": savingDomain, "version": float64(row.Version),
			}
			if tc.listed != nil {
				want["changes"] = tc.listed
			}
			assert.Equal(t, want, details)

			assert.Equal(t, tc.staffs, b.whats(ctx, t, "staff_change"))
			for _, line := range slices.Concat(lines, b.lines(ctx, t, "staff_change")) {
				assert.Equal(t, b.acme, line.TenantID)
				assert.Equal(t, row.ID, line.Target)
				assert.NotContains(t, string(line.Details), savingSecret)
			}
		})
	}
}

func TestDropped(t *testing.T) {
	t.Parallel()
	b, ctx := newSavingBench(t)
	on := b.put(ctx, t, StateOn, savingFor(savingDomain))
	b.put(ctx, t, StateDraft, savingInPlaceOf(on))
	b.put(ctx, t, StateOff, savingFor(savingDomain))
	stay := []identity.SignInConnection{b.put(ctx, t, StateOn), b.put(ctx, t, StateOn, savingFor(savingOther))}
	b.ways.count = savingShutOut(2) // Nobody is asked who could still come in.
	all := b.rows(ctx, t)
	drop := func(then error) error {
		return b.db.InTx(ctx, func(ctx context.Context) error {
			return errors.Join(b.Dropped(ctx, b.acme, savingDomain), then)
		})
	}

	require.ErrorIs(t, drop(errSavingFault), errSavingFault)
	assert.Equal(t, all, b.rows(ctx, t), "they went with the domain or not at all")
	assert.Empty(t, b.events.of(b.acme))

	for range 2 { // Twice is once.
		require.NoError(t, drop(nil))
		assert.ElementsMatch(t, stay, b.rows(ctx, t))
		assert.Equal(t, []string{"domain_dropped", "domain_dropped", "domain_dropped"}, b.whats(ctx, t, "connection_changed"))
		assert.Len(t, b.events.of(b.acme), 3)
		assert.Len(t, b.subjects.ended, 3)
	}
	assert.Empty(t, b.ways.asked)

	assert.Error(t, b.Dropped(ctx, b.acme, savingOther), "it belongs into the transaction that gives the domain up")
}

func TestWhoTookADomainIsNotTold(t *testing.T) {
	t.Parallel()
	for name, caller := range map[string]identity.Caller{
		"another company's owner": {UserID: "bob", Network: "192.0.2.7", UserAgent: "a browser"},
		"the product's staff":     {UserID: "erin", Staff: true, Reason: "Beta proved it", Network: "192.0.2.7", UserAgent: "a browser"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, ctx := newSavingBench(t)
			b.put(ctx, t, StateOn, savingFor(savingDomain))
			ctx = savingAs(ctx, caller)
			require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.Dropped(ctx, b.acme, savingDomain) }))

			assert.Equal(t, []identity.Event{{Type: "sign_in.changed", TenantID: b.acme}}, b.events.of(b.acme))
			assert.Empty(t, b.lines(ctx, t, "staff_change"))
			lines := b.lines(ctx, t, "connection_changed")
			require.Len(t, lines, 1)
			assert.Equal(t, "system", lines[0].Actor)
			for _, told := range []string{lines[0].ActorAddress, lines[0].IPAddress, lines[0].UserAgent} {
				assert.Empty(t, told)
			}
			assert.NotContains(t, string(lines[0].Details), "Beta")
		})
	}
}
