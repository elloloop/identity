package service

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAdminCreateProjectStarts(t *testing.T) {
	t.Parallel()

	t.Run("its id and its settings are stored together", func(t *testing.T) {
		t.Parallel()
		f := newAdminFixture()
		starts := &consoleStarts{config: `{"ways":{"max_emails":2}}`}

		id, err := f.svc.WithProjectStarts(starts).AdminCreateProject(asOperator(context.Background()), "Acme", "acme")

		require.NoError(t, err)
		assert.Equal(t, []string{id}, starts.asked, "the settings are made for the id the project gets")
		require.Contains(t, f.projects.projects, id)
		assert.JSONEq(t, starts.config, f.projects.projects[id].ConfigJSON)
	})

	t.Run("no settings, no project", func(t *testing.T) {
		t.Parallel()
		f := newAdminFixture()
		noKey := errors.New("no key to encrypt with")

		_, err := f.svc.WithProjectStarts(&consoleStarts{err: noKey}).AdminCreateProject(asOperator(context.Background()), "Acme", "acme")

		require.ErrorIs(t, err, noKey)
		assert.Empty(t, f.projects.projects)
	})

	t.Run("nothing is made for somebody who is refused", func(t *testing.T) {
		t.Parallel()
		f := newAdminFixture()
		starts := &consoleStarts{}

		_, err := f.svc.WithProjectStarts(starts).AdminCreateProject(context.Background(), "Acme", "acme")

		require.ErrorIs(t, err, ErrPermissionDenied)
		assert.Empty(t, starts.asked)
	})
}

// What an operator records is dated by the clock the service was given.
func TestAdminDatesByItsClock(t *testing.T) {
	t.Parallel()
	f := newAdminFixture()
	at := time.Date(2040, time.March, 4, 5, 6, 7, 0, time.UTC)

	err := f.svc.WithClock(func() time.Time { return at }).
		AdminAddProjectAuthDomain(asOperator(context.Background()), "proj-1", "auth.example.com", true)

	require.NoError(t, err)
	assert.Equal(t, at.UnixMilli(), f.projects.lastDomain.verifiedAtMs)
}

func TestNormalizeCredentialKind(t *testing.T) {
	t.Parallel()
	kinds := map[string]string{
		CredentialKindPublishable:            "pk_",
		CredentialKindSecret:                 "sk_",
		CredentialKindDirectoryReader:        "dk_",
		CredentialKindTenantOperator:         "ok_",
		CredentialKindManagedChildReader:     "ck_",
		CredentialKindAccountClassifier:      "ak_",
		CredentialKindProjectDirectoryReader: "pdk_",
		CredentialKindDeliveryReporter:       "rk_",
		CredentialKindMailHost:               "mk_",
	}
	for kind, prefix := range kinds {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			for _, written := range []string{kind, strings.ToUpper(kind), "  " + kind + "\t"} {
				got, gotPrefix, err := normalizeCredentialKind(written)
				require.NoError(t, err, written)
				assert.Equal(t, kind, got, written)
				assert.Equal(t, prefix, gotPrefix, written)
			}
		})
	}

	t.Run("none is publishable", func(t *testing.T) {
		t.Parallel()
		for _, written := range []string{"", "  "} {
			got, prefix, err := normalizeCredentialKind(written)
			require.NoError(t, err)
			assert.Equal(t, CredentialKindPublishable, got)
			assert.Equal(t, "pk_", prefix)
		}
	})

	t.Run("one there is not", func(t *testing.T) {
		t.Parallel()
		_, _, err := normalizeCredentialKind("root")
		require.ErrorIs(t, err, ErrInvalidArgument)
		for kind := range kinds {
			require.ErrorContains(t, err, strconv.Quote(kind), "it lists every kind there is")
		}
	})
}

func TestAuthDomainRecord(t *testing.T) {
	t.Parallel()
	const project, host = "proj-1", "auth.acme.example"
	record := AuthDomainRecord(project, host)
	name, value, ok := strings.Cut(record, " TXT ")
	require.True(t, ok, record)
	assert.Equal(t, host, name)
	value, err := strconv.Unquote(value)
	require.NoError(t, err, "the value is quoted, as a zone file has it")

	t.Run("it is what the check looks for", func(t *testing.T) {
		t.Parallel()
		f := newAdminFixture()
		f.dns.records[name] = []string{"v=spf1 -all", value}
		require.NoError(t, f.svc.checkAuthDomainTXT(context.Background(), project, host))
		require.ErrorIs(t, f.svc.checkAuthDomainTXT(context.Background(), "proj-2", host), ErrPermissionDenied, "another project's record proves nothing")
	})

	t.Run("each project and each name has its own", func(t *testing.T) {
		t.Parallel()
		assert.NotEqual(t, record, AuthDomainRecord("proj-2", host))
		_, other, _ := strings.Cut(AuthDomainRecord(project, "mail.acme.example"), " TXT ")
		assert.NotEqual(t, strconv.Quote(value), other)
	})
}
