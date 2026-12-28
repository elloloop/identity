package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/service"
	"github.com/elloloop/identity/internal/store"
)

// newConsoleWorld is a server with a console, whose mails the test reads.
func newConsoleWorld(t *testing.T) (*areasWorld, *peopleRelays, context.Context) {
	t.Helper()
	relays := &peopleRelays{}
	w := newAreasWorld(t, map[string]string{
		wiringDeveloperProject: `{
			"access": {"mode": "invite"},
			"email_delivery": {"source": "host_default"},
			"console": {"owner_admission": ["existing_account", "invitation", "verified_email"]},
			"look": {"source": "host_default", "name": "Console", "link_base": "https://console.example/console"}
		}`,
		"acme": `{}`, "beta": `{}`,
	}, relays.given, func(deps *Deps) {
		deps.Config.SMTPFrom = "relay@example.com"
		deps.Config.ConsoleEnabled = true
		deps.Config.DeveloperProjectID = wiringDeveloperProject
	})
	staff := identity.WithCaller(w.in(t, wiringDeveloperProject), identity.Caller{
		Procedure: "AdminAppointProjectOwner", Operator: true, UserID: "oscar",
	})
	return w, relays, staff
}

// consoleTokens are what the links in the mails open, the oldest first. Each link is followed: it opens the console.
func consoleTokens(t *testing.T, w *areasWorld, relays *peopleRelays) []string {
	t.Helper()
	console := http.NewServeMux()
	mountProjectConsole(console, w.h.cfg, w.h.kept.console, w.h.kept.auth)
	sent, _ := relays.seen()
	var tokens []string
	for _, m := range sent {
		link := regexp.MustCompile(`https://console\.example/\S+`).FindString(m.Text)
		at, err := url.Parse(link)
		require.NoError(t, err)
		token := at.Query().Get("token")
		require.NotEmpty(t, token, "%q brings no link", m.Subject)
		tokens = append(tokens, token)

		followed, opened := httptest.NewRequest(http.MethodGet, link, http.NoBody), httptest.NewRecorder()
		console.ServeHTTP(opened, followed.WithContext(service.WithProjectScope(t.Context(), &service.ProjectScope{ProjectID: wiringDeveloperProject})))
		require.Equal(t, http.StatusOK, opened.Code, "%q leads to %s, which the console does not have", m.Subject, at.Path)
		assert.Contains(t, opened.Body.String(), "'"+path.Base(at.Path)+"'", "the console's page knows what to do there")
	}
	return tokens
}

// state changes how the address of an account stands.
func (w *areasWorld) state(t *testing.T, projectID, identifierID, set string) {
	t.Helper()
	_, err := w.db.Exec(w.in(t, projectID), `UPDATE identifiers SET `+set+` WHERE project_id = $1 AND id = $2`, projectID, identifierID)
	require.NoError(t, err)
}

func TestConsolePeople(t *testing.T) {
	t.Parallel()
	w, _, _ := newConsoleWorld(t)
	people := consolePeople{w.areas}
	const dev = wiringDeveloperProject
	w.person(t, dev, "alice", "alice@acme.example")
	w.state(t, dev, w.person(t, dev, "bob", "bob@acme.example"), "proved_at_ms = 0, state = 'unproved'")
	w.state(t, dev, w.person(t, dev, "carol", "carol@acme.example"), "proved_at_ms = 0, offered_by_tenant_id = 'acme-gmbh'")
	w.state(t, dev, w.person(t, dev, "dave", "dave@acme.example"), "state = 'taken_back', is_main = false, taken_back_at_ms = 2")
	w.state(t, dev, w.person(t, dev, "erin", "erin@acme.example"), "use = 'recovery', is_main = false")
	w.state(t, dev, w.person(t, dev, "grace", "grace@acme.example"), "state = 'suspended'")
	w.person(t, "acme", "frank", "frank@acme.example")
	ctx := service.WithProjectScope(t.Context(), &service.ProjectScope{ProjectID: dev})

	for _, tc := range []struct {
		id, address, shown string
		verified, found    bool
	}{
		{"alice", "alice@acme.example", "alice@acme.example", true, true},
		{"alice", " Alice@ACME.example ", "alice@acme.example", true, true},
		{"bob", "bob@acme.example", "bob@acme.example", false, false},
		{"carol", "carol@acme.example", "carol@acme.example", false, false},
		{"dave", "dave@acme.example", "", false, false},
		{"erin", "erin@acme.example", "", false, false},
		{"grace", "grace@acme.example", "grace@acme.example", false, false},
	} {
		u, err := people.GetUserInProject(t.Context(), dev, tc.id)
		require.NoError(t, err)
		require.NotNil(t, u, tc.id)
		assert.Equal(t, tc.shown, u.Email, tc.id)
		assert.Equal(t, tc.verified, u.EmailVerified, tc.id)

		u, err = people.AccountByAddress(ctx, tc.address)
		require.NoError(t, err)
		if !tc.found {
			assert.Nil(t, u, tc.address)
			continue
		}
		require.NotNil(t, u, tc.address)
		assert.Equal(t, tc.id, u.ID)
	}

	for _, elsewhere := range []func() (*service.User, error){
		func() (*service.User, error) { return people.GetUserInProject(t.Context(), dev, "frank") },
		func() (*service.User, error) { return people.AccountByAddress(ctx, "frank@acme.example") },
		func() (*service.User, error) { return people.AccountByAddress(ctx, "nobody@acme.example") },
	} {
		u, err := elsewhere()
		require.NoError(t, err)
		assert.Nil(t, u)
	}
	_, err := people.AccountByAddress(t.Context(), "alice@acme.example")
	require.Error(t, err, "nobody said in which project")
	_, err = people.AccountByAddress(ctx, "no address")
	require.Error(t, err)
}

// An operator names the owners of two projects by the address of somebody who has no account, and of one who has.
func TestAnOwnerIsAppointedByAddress(t *testing.T) {
	t.Parallel()
	w, relays, staff := newConsoleWorld(t)
	appoint := func(projectID, method, address string) (*service.OwnerAppointmentResult, error) {
		return w.h.kept.admin.AdminAppointProjectOwner(staff, service.OwnerAppointment{
			ProjectID: projectID, Method: method, Email: address,
		})
	}
	const typed = "Alice+Owner@acme.example"

	first, err := appoint("acme", service.OwnerAdmissionInvitation, typed)
	require.NoError(t, err)
	require.True(t, first.EmailSent)
	again, err := appoint("acme", service.OwnerAdmissionInvitation, typed)
	require.NoError(t, err)
	assert.Equal(t, first.Pending.UserID, again.Pending.UserID, "the account that waits is the same")
	assert.NotEqual(t, first.Pending.InvitationID, again.Pending.InvitationID)

	links := consoleTokens(t, w, relays)
	require.Len(t, links, 2)
	sent, _ := relays.seen()
	assert.Equal(t, "alice+owner@acme.example", sent[1].To, "without its tag it may be another mailbox")
	assert.Contains(t, sent[1].Text, "You will own the project “Acme”.")
	_, err = w.member.AcceptInvitation(w.in(t, wiringDeveloperProject), links[0], "A long and lonely passw0rd!", "Alice")
	require.Error(t, err, "the second took the place of the first")
	in, err := w.member.AcceptInvitation(w.in(t, wiringDeveloperProject), links[1], "A long and lonely passw0rd!", "Alice")
	require.NoError(t, err)
	assert.Equal(t, again.Pending.UserID, in.User.ID)
	owners, waiting, err := w.h.kept.admin.AdminListProjectMembers(staff, "acme")
	require.NoError(t, err)
	assert.Empty(t, waiting)
	require.Len(t, owners, 1)
	assert.Equal(t, in.User.ID, owners[0].UserID)
	assert.Equal(t, "Alice", owners[0].Name)

	_, err = appoint("beta", service.OwnerAdmissionInvitation, typed)
	require.ErrorIs(t, err, service.ErrOwnerHasAccount)
	// The link of an invitation proves no address, and nobody owns a project by one that is not proved.
	_, err = appoint("beta", service.OwnerAdmissionExistingAccount, typed)
	require.ErrorIs(t, err, service.ErrNotFound)

	w.person(t, wiringDeveloperProject, "bob", "bob@acme.example")
	made, err := appoint("beta", service.OwnerAdmissionExistingAccount, "bob@acme.example")
	require.NoError(t, err)
	assert.Equal(t, "bob", made.Member.UserID)

	left, err := store.NewUsers(w.db).Get(w.in(t, wiringDeveloperProject), again.Pending.UserID)
	require.NoError(t, err)
	assert.Equal(t, identity.StatusActive, left.Status)
}
