package grant

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store/storetest"
)

// wordsScope is a scope with a label in the first language of the bench.
func wordsScope(name string) identity.ServiceScope {
	return identity.ServiceScope{Scope: name, Labels: map[string]string{"en": "Work with notes"}}
}

// wordsDigest is what is kept of the secret of a service.
func wordsDigest(ctx context.Context, t *testing.T, b *bench, id string) string {
	t.Helper()
	return b.text(ctx, t, `SELECT encode(secret_sha256, 'hex') FROM project_resource_servers WHERE project_id = $1 AND id = $2`,
		identity.ProjectOf(ctx).ID, id)
}

// wordsAsks asks as a service what a token is worth.
func wordsAsks(ctx context.Context, b *bench, serviceID, secret, token string) (Worth, error) {
	return b.Introspect(ctx, serviceID, secret, token, "")
}

func TestAddService(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	staff := wordsStaff(ctx)
	resource := "https://notes.example.com/api"
	settings := ServiceSettings{
		Name: "Notes", Scopes: []identity.ServiceScope{wordsScope("notes:read")}, Places: identity.PlacesTenants, NonHuman: true,
	}
	endingTaken(t, b)

	row, secret, err := b.AddService(staff, "", resource, &settings)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(row.ID, serviceIDPrefix), row.ID)
	assert.True(t, strings.HasPrefix(secret, serviceSecretPrefix))
	assert.Nil(t, row.SecretSHA256)
	assert.Equal(t, resource, row.Resource)
	assert.Equal(t, "Notes", row.Name)
	assert.Equal(t, identity.PlacesTenants, row.Places)
	assert.True(t, row.NonHuman)
	assert.Equal(t, int64(1), row.Revision)
	assert.Equal(t, "staff-1", row.UpdatedBy)
	assert.Equal(t, 1, wordsLines(endingTaken(t, b), auditService))
	kept := wordsDigest(ctx, t, b, row.ID)
	assert.Len(t, kept, 64)
	assert.NotContains(t, kept, secret)
	_, err = wordsAsks(ctx, b, row.ID, secret, "nothing")
	require.NoError(t, err, "the secret is the one it asks with")

	bare, _, err := b.AddService(staff, "", "urn:example:mail", nil)
	require.NoError(t, err)
	assert.Equal(t, identity.PlacesBoth, bare.Places)
	assert.JSONEq(t, `[]`, string(bare.Scopes))

	_, secret, err = b.AddService(staff, "", resource, nil)
	benchRefused(t, err, connect.CodeAlreadyExists, refusal.ServiceTaken)
	assert.Empty(t, secret)
	_, _, err = b.AddService(staff, "", "http://notes.example.com", nil)
	benchRefused(t, err, connect.CodeInvalidArgument, refusal.ServiceResourceInvalid)
	_, _, err = b.AddService(staff, "", "urn:example:other", &ServiceSettings{Name: "x"})
	benchRefused(t, err, connect.CodeInvalidArgument, refusal.ServiceInvalid)

	other := identity.ProjectOf(storetest.Project(t, b.db)).ID
	_, _, err = b.AddService(staff, other, resource, nil)
	require.NoError(t, err, "another project has its own services")

	b.d.Limits.Services = 4
	errs := together(t, 2, func(int) error {
		_, _, err := b.AddService(staff, "", "urn:example:twice", nil)
		return err
	})
	if errs[0] != nil {
		errs[0], errs[1] = errs[1], errs[0]
	}
	require.NoError(t, errs[0])
	benchRefused(t, errs[1], connect.CodeAlreadyExists, refusal.ServiceTaken)
	_, _, err = b.AddService(staff, "", "urn:example:last", nil)
	require.NoError(t, err)
	_, _, err = b.AddService(staff, "", "urn:example:one-more", nil)
	benchRefused(t, err, connect.CodeResourceExhausted, refusal.ServicesTooMany)
}

func TestScopesColumn(t *testing.T) {
	t.Parallel()
	none, err := scopesColumn(nil)
	require.NoError(t, err)
	assert.JSONEq(t, `[]`, string(none))
	scopes := []identity.ServiceScope{wordsScope("notes:read")}
	column, err := scopesColumn(scopes)
	require.NoError(t, err)
	var read []identity.ServiceScope
	require.NoError(t, json.Unmarshal(column, &read))
	assert.Equal(t, scopes, read)
}

func TestServicesOf(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	rows, err := b.ServicesOf(wordsStaff(ctx), "")
	require.NoError(t, err)
	assert.Empty(t, rows)

	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	mail, _ := b.serves(ctx, t, "mail", "mail:read")
	rows, err = b.ServicesOf(wordsStaff(ctx), "")
	require.NoError(t, err)
	require.Len(t, rows, 2)
	assert.ElementsMatch(t, []string{notes.Resource, mail.Resource}, []string{rows[0].Resource, rows[1].Resource})
	assert.Less(t, rows[0].ID, rows[1].ID)
	for _, row := range rows {
		assert.Nil(t, row.SecretSHA256)
	}

	rows, err = b.ServicesOf(wordsStaff(ctx), identity.ProjectOf(storetest.Project(t, b.db)).ID)
	require.NoError(t, err)
	assert.Empty(t, rows)
}

func TestUpdateService(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	staff := wordsStaff(ctx)
	service, secret := b.serves(ctx, t, "notes", "notes:read", "notes:write")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	alice := b.person(ctx, t, "alice")
	_, tokens := b.acts(b.signedIn(ctx, t, alice, ""), t, editor, service.Resource)
	before, err := wordsAsks(ctx, b, service.ID, secret, tokens.Access)
	require.NoError(t, err)
	require.Equal(t, "notes:read notes:write", before.Scope)
	row := b.service(ctx, t, service.Resource)

	settings := ServiceSettings{
		Name: "Shared notes", Places: identity.PlacesOwnSpace,
		Scopes: []identity.ServiceScope{wordsScope("notes:read"), wordsScope("notes:share")},
	}
	changed, err := b.UpdateService(staff, "", service.ID, settings, row.Revision)
	require.NoError(t, err)
	assert.Equal(t, "Shared notes", changed.Name)
	assert.Equal(t, identity.PlacesOwnSpace, changed.Places)
	assert.False(t, changed.NonHuman)
	assert.Equal(t, row.Revision+1, changed.Revision)
	assert.Equal(t, "staff-1", changed.UpdatedBy)
	assert.Equal(t, service.Resource, changed.Resource)
	assert.Nil(t, changed.SecretSHA256)

	b.clock.Add(toldMs + 1)
	after, err := wordsAsks(ctx, b, service.ID, secret, tokens.Access)
	require.NoError(t, err)
	assert.Equal(t, "notes:read", after.Scope, "one taken away is gone, and a new one is in no grant")

	_, err = b.UpdateService(staff, "", service.ID, settings, row.Revision)
	benchRefused(t, err, connect.CodeAborted, refusal.ServiceRevisionStale)
	_, err = b.UpdateService(staff, "", "rs_none", settings, 1)
	benchRefused(t, err, connect.CodeNotFound, refusal.ServiceUnknown)
	other := identity.ProjectOf(storetest.Project(t, b.db)).ID
	_, err = b.UpdateService(staff, other, service.ID, settings, changed.Revision)
	benchRefused(t, err, connect.CodeNotFound, refusal.ServiceUnknown)
	_, err = b.UpdateService(staff, "", service.ID, ServiceSettings{Places: identity.PlacesBoth}, changed.Revision)
	benchRefused(t, err, connect.CodeInvalidArgument, refusal.ServiceInvalid)
}

func TestServiceRow(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	row, err := b.serviceRow(ctx, service.ID)
	require.NoError(t, err)
	assert.Equal(t, service.Resource, row.Resource)
	for _, id := range []string{"", "rs_none", "a\x00b"} {
		_, err := b.serviceRow(ctx, id)
		benchRefused(t, err, connect.CodeNotFound, refusal.ServiceUnknown)
	}
}

func TestNoSuchService(t *testing.T) {
	t.Parallel()
	benchRefused(t, noSuchService(), connect.CodeNotFound, refusal.ServiceUnknown)
}

func TestRotateSecret(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	staff := wordsStaff(ctx)
	service, old := b.serves(ctx, t, "notes", "notes:read")
	endingTaken(t, b)

	row, secret, err := b.RotateSecret(staff, "", service.ID)
	require.NoError(t, err)
	assert.Equal(t, service.ID, row.ID)
	assert.Nil(t, row.SecretSHA256)
	assert.NotEqual(t, old, secret)
	assert.Equal(t, 1, wordsLines(endingTaken(t, b), auditService))
	_, err = wordsAsks(ctx, b, service.ID, secret, "nothing")
	require.NoError(t, err)
	_, err = wordsAsks(ctx, b, service.ID, old, "nothing")
	benchRefused(t, err, connect.CodeUnauthenticated, refusal.ServiceSecretWrong)

	other := identity.ProjectOf(storetest.Project(t, b.db)).ID
	for projectID, id := range map[string]string{"": "rs_none", other: service.ID} {
		_, none, err := b.RotateSecret(staff, projectID, id)
		benchRefused(t, err, connect.CodeNotFound, refusal.ServiceUnknown)
		assert.Empty(t, none)
	}
	_, err = wordsAsks(ctx, b, service.ID, secret, "nothing")
	require.NoError(t, err, "nothing of another project changes this one's")
}

func TestRemoveService(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	s := newEndingScene(ctx, t, b, 1)
	staff := wordsStaff(ctx)
	removed := b.service(ctx, t, s.notes)
	other, _ := b.serves(ctx, t, "mail", "mail:read")
	kept, _ := b.acts(b.signedIn(ctx, t, s.bob, ""), t, s.editor, other.Resource)
	_, secret, err := b.RotateSecret(staff, "", removed.ID)
	require.NoError(t, err)
	endingTaken(t, b)

	require.NoError(t, b.RemoveService(staff, "", removed.ID))
	assert.Empty(t, s.alive(ctx, t, b))
	assert.Contains(t, b.alive(ctx, t, s.bob), kept.ID, "what is of another service stays")
	ended := endingRead(ctx, t, b, s.grants["own"].ID)
	assert.Equal(t, endedServiceRemoved, ended.EndedWhy)
	assert.Equal(t, "staff-1", ended.EndedBy)
	told := endingTaken(t, b)
	assert.Equal(t, 1, wordsLines(told, auditService))
	mails := wordsMails(told, mailEnded)
	require.NotEmpty(t, mails)
	for _, mail := range mails {
		assert.Equal(t, removed.Name, mail.About.Fields["service"], "the mail names the service that is gone")
	}
	_, err = wordsAsks(ctx, b, removed.ID, secret, "nothing")
	benchRefused(t, err, connect.CodeUnauthenticated, refusal.ServiceSecretWrong)

	benchRefused(t, b.RemoveService(staff, "", removed.ID), connect.CodeNotFound, refusal.ServiceUnknown)
	elsewhere := identity.ProjectOf(storetest.Project(t, b.db)).ID
	benchRefused(t, b.RemoveService(staff, elsewhere, other.ID), connect.CodeNotFound, refusal.ServiceUnknown)

	again, _, err := b.AddService(staff, "", s.notes, nil)
	require.NoError(t, err)
	assert.NotEqual(t, removed.ID, again.ID)
	assert.Equal(t, 1, wordsLive(ctx, t, b), "nothing comes back")
}

func TestRemoveServiceWithManyGrants(t *testing.T) {
	t.Parallel()
	const crowd = 2*mostInALot + 1
	b, ctx := newBench(t)
	service, _ := b.serves(ctx, t, "notes", "notes:read")
	acme := b.company(ctx, t, "Acme", nil)
	wordsCrowd(ctx, t, b, acme, b.known(ctx, t, "editor", identity.ProgramByAddress), service.Resource, crowd)
	endingTaken(t, b)

	require.NoError(t, b.RemoveService(wordsStaff(ctx), "", service.ID))
	assert.Zero(t, wordsLive(ctx, t, b))
	told := endingTaken(t, b)
	assert.Equal(t, 1, wordsLines(told, auditService))
	assert.Len(t, wordsMails(told, mailEnded), crowd, "each is told once")
}

func TestRemoveServiceRaces(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice := b.person(ctx, t, "alice")
	in := b.signedIn(ctx, t, alice, "")
	answers := func(asked benchAsked, revision int64) error {
		_, err := b.Answer(in, Answer{
			RequestID: asked.RequestID, ExpectedRevision: revision, Yes: true, Scopes: []string{"notes:read"},
		})
		return err
	}
	begun := func(name string) (identity.ResourceServer, benchAsked, int64) {
		service, _ := b.serves(ctx, t, name, "notes:read")
		clientID := b.known(ctx, t, name+"-editor", identity.ProgramByAddress)
		asked := b.begins(ctx, t, clientID, service.Resource, "notes:read")
		shown, err := b.Look(in, asked.RequestID, "")
		require.NoError(t, err)
		return service, asked, shown.Revision
	}
	_, control, revision := begun("control")
	require.NoError(t, answers(control, revision), "with nothing removed, the yes of these races is taken")

	for i := range 8 {
		answered, open, revision := begun("answered" + strconv.Itoa(i))
		traded, _ := b.serves(ctx, t, "traded"+strconv.Itoa(i), "notes:read")
		editor := b.known(ctx, t, "trader"+strconv.Itoa(i), identity.ProgramByAddress)
		asked, code := endingAnswered(in, t, b, editor, traded.Resource)

		for _, race := range []struct {
			serviceID, clientID string
			yes                 func() error
		}{
			{answered.ID, open.ClientID, func() error { return answers(open, revision) }},
			{traded.ID, editor, func() error {
				_, err := endingTrades(ctx, b, asked, code)
				return err
			}},
		} {
			errs := together(t, 2, func(side int) error {
				if side == 0 {
					return race.yes()
				}
				return b.RemoveService(wordsStaff(ctx), "", race.serviceID)
			})
			require.NoError(t, errs[1])
			if errs[0] != nil {
				assert.NotContains(t, errs[0].Error(), "SQLSTATE", "the database gave up on one of the two")
			}
			wordsNothingLive(ctx, t, b, race.clientID)
		}
	}
}

func TestGoodResource(t *testing.T) {
	t.Parallel()
	for _, good := range []string{
		"https://notes.example.com", "https://notes.example.com:8443/api?v=1", "urn:example:notes",
	} {
		require.NoError(t, goodResource(good), good)
	}
	long := "https://notes.example.com/" + strings.Repeat("a", mostResource)
	for _, wrong := range []string{
		"", "notes", "http://notes.example.com", "https://", "https:///api", "urn:", "https://u@notes.example.com",
		"https://notes.example.com/#part", "https://notes.example.com/#", " https://notes.example.com",
		"https://notes.example.com/a b", "https://notes.example.com\n", "https://notes.example.com/\x00", long,
	} {
		err := goodResource(wrong)
		require.Error(t, err, "%q", wrong)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ServiceResourceInvalid)
	}
}

// A project that says no language reads English, so a service there says its scopes in English too.
func TestAddServiceWhereNoLanguageIsSet(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	silent := identity.ProjectOf(ctx)
	silent.Look.DefaultLanguage = ""
	row, _, err := b.AddService(wordsStaff(identity.WithProject(ctx, silent)), "", "https://notes.example.com/api",
		&ServiceSettings{Name: "Notes", Scopes: []identity.ServiceScope{wordsScope("notes:read")}, Places: identity.PlacesTenants})
	require.NoError(t, err)
	assert.Equal(t, "Notes", row.Name)
}

func TestGoodSettings(t *testing.T) {
	t.Parallel()
	good := ServiceSettings{Name: "Notes", Places: identity.PlacesBoth, Scopes: []identity.ServiceScope{wordsScope("notes:read")}}
	require.NoError(t, goodSettings(good, "en"))
	bare := good
	bare.Scopes = nil
	require.NoError(t, goodSettings(bare, "en"))
	for name, change := range map[string]func(s *ServiceSettings){
		"no name":                func(s *ServiceSettings) { s.Name = "" },
		"a name of two lines":    func(s *ServiceSettings) { s.Name = "a\nb" },
		"a name too long":        func(s *ServiceSettings) { s.Name = strings.Repeat("a", mostNameRunes+1) },
		"no places":              func(s *ServiceSettings) { s.Places = "" },
		"places there are not":   func(s *ServiceSettings) { s.Places = "everywhere" },
		"a scope with no labels": func(s *ServiceSettings) { s.Scopes = []identity.ServiceScope{{Scope: "notes:read"}} },
	} {
		wrong := good
		change(&wrong)
		err := goodSettings(wrong, "en")
		require.Error(t, err, name)
		benchRefused(t, err, connect.CodeInvalidArgument, refusal.ServiceInvalid)
	}
}
