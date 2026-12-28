package app

import (
	"context"

	"github.com/elloloop/identity/internal/service"
)

// fakeActiveProjects is a control-plane project-by-id lookup returning one
// answer for every id.
type fakeActiveProjects struct {
	proj *service.AdminProject
	err  error
}

func (f fakeActiveProjects) ActiveProjectByID(context.Context, string) (*service.AdminProject, error) {
	return f.proj, f.err
}
