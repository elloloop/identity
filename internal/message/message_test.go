package message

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

// tellingProjects are the live projects of a server. with runs first where a test sets it, and an error of it is the
// answer.
type tellingProjects struct {
	identity.Projects
	live []identity.Project
	with func(projectID string) error
}

func (p tellingProjects) Each(ctx context.Context, do func(ctx context.Context) error) error {
	failed := make([]error, 0, len(p.live))
	for _, project := range p.live {
		failed = append(failed, do(identity.WithProject(ctx, project)))
	}
	return errors.Join(failed...)
}

func (p tellingProjects) With(ctx context.Context, projectID string) (context.Context, error) {
	if p.with != nil {
		if err := p.with(projectID); err != nil {
			return nil, err
		}
	}
	for _, project := range p.live {
		if project.ID == projectID {
			return identity.WithProject(ctx, project), nil
		}
	}
	return nil, identity.Refuse(connect.CodeNotFound, refusal.ProjectUnknown, "There is no such project.")
}

func TestInTheNamedProject(t *testing.T) {
	t.Parallel()
	mine := identity.Project{ID: "one", Look: identity.ProjectLook{Name: "One"}}
	s := New(Deps{Projects: tellingProjects{live: []identity.Project{{ID: "two", Look: identity.ProjectLook{Name: "Two"}}}}})
	ctx := identity.WithProject(t.Context(), mine)

	for name, c := range map[string]struct{ named, want string }{
		"none named":       {named: "", want: "One"},
		"the caller's own": {named: "one", want: "One"},
		"another":          {named: "two", want: "Two"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := s.in(ctx, c.named)
			require.NoError(t, err)
			assert.Equal(t, c.want, identity.ProjectOf(got).Look.Name)
		})
	}
	t.Run("one that does not exist", func(t *testing.T) {
		t.Parallel()
		_, err := s.in(ctx, "three")
		var refused *identity.Refusal
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, connect.CodeNotFound, refused.Code)
	})
}
