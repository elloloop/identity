package words

import (
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
)

// drawProjects knows some projects, and counts how often it is asked.
type drawProjects struct {
	identity.Projects
	known map[string]identity.Project
	fails error
	asked int
}

func (p *drawProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	p.asked++
	if p.fails != nil {
		return nil, p.fails
	}
	project, ok := p.known[projectID]
	if !ok {
		return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such project.")
	}
	return identity.WithProject(ctx, project), nil
}

func TestInTheProjectNamed(t *testing.T) {
	t.Parallel()
	home := identity.Project{ID: "home", Look: identity.ProjectLook{Name: "Acme"}}
	other := identity.Project{ID: "other", Look: identity.ProjectLook{Name: "Beta"}}
	alice := identity.Caller{UserID: "alice", ProjectID: "home"}
	ctx := identity.WithCaller(identity.WithProject(t.Context(), home), alice)

	for name, id := range map[string]string{"no id": "", "the call's own": "home"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			projects := &drawProjects{}
			got, err := New(Deps{Projects: projects}).in(ctx, id)
			require.NoError(t, err)
			assert.Equal(t, home, identity.ProjectOf(got))
			assert.Zero(t, projects.asked, "nobody is asked for a project that is known")
		})
	}

	t.Run("another", func(t *testing.T) {
		t.Parallel()
		s := New(Deps{Projects: &drawProjects{known: map[string]identity.Project{"other": other}}})
		got, err := s.in(ctx, "other")
		require.NoError(t, err)
		assert.Equal(t, other, identity.ProjectOf(got))
		assert.Equal(t, alice, identity.CallerOf(got), "the caller stays who they are")
	})

	t.Run("one that is not there", func(t *testing.T) {
		t.Parallel()
		got, err := New(Deps{Projects: &drawProjects{}}).in(ctx, "nowhere")
		drawRefused(t, err, connect.CodeNotFound, refusal.ProjectUnknown)
		assert.Equal(t, "There is no such project.", err.Error())
		assert.Nil(t, got)
	})

	t.Run("the projects cannot be read", func(t *testing.T) {
		t.Parallel()
		broken := errors.New("the connection is gone")
		_, err := New(Deps{Projects: &drawProjects{fails: broken}}).in(ctx, "other")
		require.ErrorIs(t, err, broken)
		assert.NotEqual(t, broken, err, "it says what could not be read")
	})
}
