package apps

import (
	"context"
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/internal/store/storetest"
)

// openingProjects knows the project "project-2" and no other, or fails with fault. It keeps what it was asked for.
type openingProjects struct {
	identity.Projects
	fault error
	asked []string
}

func (p *openingProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	p.asked = append(p.asked, projectID)
	if p.fault != nil {
		return nil, p.fault
	}
	if projectID != "project-2" {
		return nil, identity.Refuse(connect.CodeNotFound, refusal.AppUnknown, "no such project")
	}
	return identity.WithProject(ctx, identity.Project{ID: projectID}), nil
}

// openingID is a client id of the right shape, made of one letter.
func openingID(letter string) string { return clientPrefix + strings.Repeat(letter, 26) }

func TestInTheProjectNamed(t *testing.T) {
	t.Parallel()

	caller := identity.Caller{UserID: "alice", Procedure: "SetTenantApp"}
	ctx := identity.WithCaller(identity.WithProject(t.Context(), identity.Project{ID: "project-1"}), caller)

	for name, id := range map[string]string{"empty keeps the context": "", "the call's own id asks nobody": "project-1"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			projects := &openingProjects{}
			got, err := New(Deps{Projects: projects}).in(ctx, id)
			require.NoError(t, err)
			assert.Equal(t, ctx, got)
			assert.Empty(t, projects.asked)
		})
	}
	t.Run("another id", func(t *testing.T) {
		t.Parallel()
		projects := &openingProjects{}
		got, err := New(Deps{Projects: projects}).in(ctx, "project-2")
		require.NoError(t, err)
		assert.Equal(t, "project-2", identity.ProjectOf(got).ID)
		assert.Equal(t, caller, identity.CallerOf(got), "the caller stays who they are")
		assert.Equal(t, []string{"project-2"}, projects.asked)
	})
	t.Run("an unknown one is refused as Projects refuses it", func(t *testing.T) {
		t.Parallel()
		_, want := (&openingProjects{}).With(ctx, "project-3")
		_, err := New(Deps{Projects: &openingProjects{}}).in(ctx, "project-3")
		assert.Equal(t, want, err)
	})
	t.Run("a read that fails", func(t *testing.T) {
		t.Parallel()
		fault := errors.New("no answer")
		_, err := New(Deps{Projects: &openingProjects{fault: fault}}).in(ctx, "project-2")
		require.ErrorIs(t, err, fault)
		assert.ErrorContains(t, err, "reading the project named")
	})
}

func TestRegistered(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	s := registrationService(db)
	added := registrationAdd(ctx, t, s, "wiki", "acme", registrationGood(KindOIDC))
	alone := registrationRows(ctx, "alone", "", registrationGood(KindOIDC)).Client
	require.NoError(t, s.d.Clients.Insert(ctx, alone))

	t.Run("an app with its lines in order", func(t *testing.T) {
		got, err := s.registered(ctx, "wiki")
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, added.Client, got.Client)
		assert.Equal(t, "acme", got.App.TenantID)
		require.NotEmpty(t, added.Lines)
		assert.Equal(t, added.Lines, got.Lines)
	})
	t.Run("a client alone has no line and is the project's", func(t *testing.T) {
		got, err := s.registered(ctx, "alone")
		require.NoError(t, err)
		assert.Equal(t, &Registered{Client: alone, App: identity.App{
			ProjectID: identity.ProjectOf(ctx).ID, ClientID: "alone", Kind: KindOIDC, SessionSeconds: defaultSessionSeconds,
		}}, got)
	})
	t.Run("none", func(t *testing.T) {
		got, err := s.registered(ctx, "nobody")
		require.NoError(t, err)
		assert.Nil(t, got)
	})
	t.Run("a read that fails is not an app that is not there", func(t *testing.T) {
		gone, cancel := context.WithCancel(ctx)
		cancel()
		_, err := s.registered(gone, "nobody")
		assert.ErrorIs(t, err, context.Canceled)
	})
}

func TestOwned(t *testing.T) {
	t.Parallel()
	db, ctx := storetest.New(t)
	s := registrationService(db)
	ofAcme, own := openingID("a"), openingID("b")
	registrationAdd(ctx, t, s, ofAcme, "acme", registrationGood(KindOIDC))
	registrationAdd(ctx, t, s, own, "", registrationGood(KindOIDC))
	registrationAdd(ctx, t, s, "wiki", "acme", registrationGood(KindGate))

	t.Run("each owner's own", func(t *testing.T) {
		for tenantID, id := range map[string]string{"acme": ofAcme, "": own} {
			got, err := s.owned(ctx, tenantID, id)
			require.NoError(t, err)
			assert.Equal(t, id, got.Client.ID)
			assert.Equal(t, tenantID, got.App.TenantID)
		}
	})

	_, want := s.owned(ctx, "acme", openingID("c"))
	for _, c := range []struct{ name, tenantID, clientID string }{
		{"none", "acme", openingID("c")},
		{"a company's, by another one", "beta", ofAcme},
		{"a company's, by the project", "", ofAcme},
		{"the project's, by a company", "acme", own},
		{"an id that is malformed, whoever has it", "acme", "wiki"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := s.owned(ctx, c.tenantID, c.clientID)
			assert.Nil(t, got)
			ownersRefused(t, err, connect.CodeNotFound, refusal.AppUnknown)
			assert.Equal(t, want, err, "the same answer for all of them")
		})
	}

	gone, cancel := context.WithCancel(ctx)
	cancel()
	t.Run("a malformed id reads nothing", func(t *testing.T) {
		_, err := s.owned(gone, "acme", "wiki")
		assert.Equal(t, want, err)
	})
	t.Run("a read that fails is not an app that is not there", func(t *testing.T) {
		_, err := s.owned(gone, "acme", ofAcme)
		assert.ErrorIs(t, err, context.Canceled)
	})
}

func TestNew(t *testing.T) {
	t.Parallel()

	s := New(Deps{Limits: Limits{ProjectApps: 3, Requests: store.RequestLimits{PerClient: 1}}})
	assert.Equal(t, 3, s.d.Limits.ProjectApps)
	require.NotNil(t, s.now)
	select {
	case <-s.Due():
		t.Fatal("nobody was put out yet")
	default:
	}
	s.due <- struct{}{}
	assert.Len(t, s.Due(), 1)
}
