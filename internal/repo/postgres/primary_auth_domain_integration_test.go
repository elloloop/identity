package postgres

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/service"
)

func TestSetPrimaryAuthDomain(t *testing.T) {
	ctx, f := assuranceRepos(t)
	projects := NewProjectStore(f.other, false, nil)
	const first, second = "auth.acme.example", "login.acme.example"
	for _, host := range []string{first, second} {
		require.NoError(t, projects.CreateAuthDomain(ctx, grantOtherProject, host, false))
	}
	primary := func(host string) bool {
		t.Helper()
		domain, err := projects.GetAuthDomain(ctx, grantOtherProject, host)
		require.NoError(t, err)
		require.NotNil(t, domain)
		return domain.IsPrimary
	}

	_, err := projects.SetPrimaryAuthDomain(ctx, grantOtherProject, first)
	require.ErrorIs(t, err, service.ErrAuthDomainNotVerified)
	assert.False(t, primary(first))

	for _, host := range []string{first, second} {
		require.NoError(t, projects.SetAuthDomainVerified(ctx, grantOtherProject, host, 100))
	}
	for name, ask := range map[string]struct {
		project, host string
		err           error
	}{
		"a host nobody added": {grantOtherProject, "other.acme.example", service.ErrNotFound},
		"another project's":   {grantStaffProject, first, service.ErrNotFound},
		"an unknown project":  {"nobody", first, service.ErrNotFound},
		"no project":          {"", first, service.ErrInvalidArgument},
		"no host":             {grantOtherProject, "", service.ErrInvalidArgument},
	} {
		_, err := projects.SetPrimaryAuthDomain(ctx, ask.project, ask.host)
		assert.ErrorIs(t, err, ask.err, name)
	}

	got, err := projects.SetPrimaryAuthDomain(ctx, grantOtherProject, first)
	require.NoError(t, err)
	assert.Equal(t, first, got.Hostname)
	assert.True(t, got.IsPrimary)

	_, err = projects.SetPrimaryAuthDomain(ctx, grantOtherProject, second)
	require.NoError(t, err)
	assert.True(t, primary(second))
	assert.False(t, primary(first), "a project has one primary")
}
