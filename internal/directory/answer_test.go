package directory

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/scim"
)

// answerSent is the message by which a directory sends somebody whose user name is their address.
func answerSent(address string) string {
	return `{"schemas":["` + scim.SchemaUser + `"],"userName":"` + address + `","name":{"givenName":"Alice","familyName":"Adams"},` +
		`"emails":[{"value":"` + address + `","type":"work","primary":true}],"active":true}`
}

// answerNames are the user names of people, in their order.
func answerNames(people []scim.User) []string {
	names := make([]string, len(people))
	for i, u := range people {
		names[i] = u.UserName
	}
	return names
}

func TestResource(t *testing.T) {
	t.Parallel()
	placed := identity.DirectoryHuman{
		ID: "person-1", ProjectID: "p", TenantID: "acme-1", ExternalID: "0001", UserID: "account-1", IdentifierID: "identifier-1",
		UserName: "alice", GivenName: "Alice", FamilyName: "Adams", Address: "alice@acme.example", Domain: "acme.example",
		Active: true, AskedAtMs: 7, UpdatedAtMs: 1_700_000_000_000,
	}
	said := scim.User{
		ID: "person-1", ExternalID: "0001", UserName: "alice", Email: "alice@acme.example", GivenName: "Alice",
		FamilyName: "Adams", Active: true, UpdatedAt: time.UnixMilli(1_700_000_000_000),
	}
	for _, c := range []struct {
		name string
		row  func(*identity.DirectoryHuman)
		want func(*scim.User)
	}{
		{"a person with a place", func(*identity.DirectoryHuman) {}, func(*scim.User) {}},
		{
			"one who waits for a holder answers like any other",
			func(row *identity.DirectoryHuman) {
				row.UserID, row.IdentifierID, row.Waiting = "", "", waitsForHolder
			},
			func(*scim.User) {},
		},
		{
			"one switched off",
			func(row *identity.DirectoryHuman) { row.Active = false },
			func(u *scim.User) { u.Active = false },
		},
		{
			"one whose leaving waits is answered as off",
			func(row *identity.DirectoryHuman) { row.Waiting, row.Active = waitsForOff, false },
			func(u *scim.User) { u.Active = false },
		},
		{
			"one whose move waits shows the new address",
			func(row *identity.DirectoryHuman) {
				row.Waiting, row.AskedAddress, row.AskedDomain = waitsForAddress, "alice.adams@acme.example", "acme.example"
			},
			func(u *scim.User) { u.Email = "alice.adams@acme.example" },
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			row, want := placed, said
			c.row(&row)
			c.want(&want)
			got := resource(row, false)
			assert.Equal(t, want, got)
			whole := fmt.Sprintf("%+v", got)
			for _, hidden := range []string{"account-1", "identifier-1", "acme-1"} {
				assert.NotContains(t, whole, hidden)
			}
		})
	}
}

func TestResourceWithDigests(t *testing.T) {
	t.Parallel()
	row := identity.DirectoryHuman{
		ID: "person-1", UserID: "account-1", UserName: "digest-of-the-address", GivenName: "Alice", FamilyName: "Adams",
		Address: "digest-of-the-address", AskedAddress: "digest-of-the-next", Active: true,
	}
	for _, c := range []struct{ name, externalID, userName string }{
		{"with an external id", "0001", "0001"},
		{"without one", "", "person-1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			theirs := row
			theirs.ExternalID = c.externalID
			got := resource(theirs, true)
			assert.Equal(t, c.userName, got.UserName)
			assert.Equal(t, c.externalID, got.ExternalID)
			assert.Empty(t, got.Email)
			assert.Equal(t, "Alice", got.GivenName)
			assert.NotContains(t, fmt.Sprintf("%+v", got), "digest-of")
		})
	}
}

func TestOne(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	there := w.hires(ctx, t, w.acme, "alice@acme.example")
	betas := w.hires(ctx, t, w.beta, "bob@beta.example")
	projects := w.sends(ctx, t, "", "carol@home.example")
	removed := w.sends(ctx, t, w.acme, "dave@acme.example")
	taken, err := w.people.Remove(ctx, removed, leavingNow)
	require.NoError(t, err)
	require.True(t, taken)
	goes := w.hires(ctx, t, w.acme, "erin@acme.example", leavingWaits(waitsForDelete))
	off := w.hires(ctx, t, w.acme, "frank@acme.example", leavingWaits(waitsForOff))

	for _, c := range []struct{ name, tenantID, id, address string }{
		{"there", w.acme, there.ID, "alice@acme.example"},
		{"the project's own", "", projects.ID, "carol@home.example"},
		{"its switching off waits", w.acme, off.ID, "frank@acme.example"},
		{"none", w.acme, identity.NewID(), ""},
		{"another company's", w.acme, betas.ID, ""},
		{"the project's own directory's, asked by a company", w.acme, projects.ID, ""},
		{"a company's, asked by the project's own directory", "", there.ID, ""},
		{"the id of an account", w.acme, there.UserID, ""},
		{"removed", w.acme, removed.ID, ""},
		{"its delete waits", w.acme, goes.ID, ""},
	} {
		u, err := w.one(ctx, c.tenantID, c.id)
		if c.address == "" {
			says := saidRefused(t, err, connect.CodeNotFound, refusal.DirectoryHumanUnknown)
			assert.Equal(t, "There is nobody with that id.", says, c.name)
			assert.Empty(t, u, c.name)
			continue
		}
		require.NoError(t, err, c.name)
		assert.Equal(t, c.id, u.ID, c.name)
		assert.Equal(t, c.address, u.Email, c.name)
		assert.Equal(t, c.id != off.ID, u.Active, c.name)
	}
}

// An admin who suspends somebody by hand has the last word, and the directory hears it wherever it asks. Its own word
// is kept, and holds again once an admin lets them back in.
func TestWhomAHumanSuspended(t *testing.T) {
	t.Parallel()
	w, ctx := newLeaving(t)
	acme := companyOf(w, w.acme)
	alice, bob := w.hires(ctx, t, w.acme, "alice@acme.example"), w.hires(ctx, t, w.acme, "bob@acme.example")
	w.sends(ctx, t, w.acme, "carol@acme.example", func(row *identity.DirectoryHuman) { row.Waiting = waitsForHolder })
	w.seats(ctx, t, w.beta, identity.Identifier{
		ID: bob.IdentifierID, ProjectID: bob.ProjectID, UserID: bob.UserID,
	}, identity.RoleGuest)
	w.suspends(ctx, t, w.beta, bob.UserID)
	hears := func(who identity.DirectoryHuman) []bool {
		t.Helper()
		got, err := acme.GetUser(ctx, who.ID)
		require.NoError(t, err)
		people, _, err := acme.ListUsers(ctx, scim.ListFilter{StartIndex: 1, Count: 100})
		require.NoError(t, err)
		require.Len(t, people, 3)
		listed := people[slices.IndexFunc(people, func(u scim.User) bool { return u.ID == who.ID })]
		patched, err := acme.PatchUser(ctx, who.ID, scim.UserPatch{Active: new(true)})
		require.NoError(t, err)
		put, err := acme.ReplaceUser(ctx, who.ID, companyHuman(who.Address))
		require.NoError(t, err)
		return []bool{got.Active, listed.Active, patched.Active, put.Active}
	}

	w.suspends(ctx, t, w.acme, alice.UserID)
	assert.Equal(t, []bool{false, false, false, false}, hears(alice))
	assert.Equal(t, "member suspended", w.placeNow(ctx, t, w.acme, alice.UserID))
	assert.True(t, w.humanNow(ctx, t, alice.ID).Active)
	assert.Equal(t, []bool{true, true, true, true}, hears(bob), "what another company did with them is not told")

	w.restores(ctx, t, w.acme, alice.UserID)
	assert.Equal(t, []bool{true, true, true, true}, hears(alice))
}

func TestList(t *testing.T) {
	t.Parallel()
	everybody := scim.ListFilter{StartIndex: 1, Count: 100}
	by := func(f scim.ListFilter) scim.ListFilter {
		f.Filtered, f.StartIndex, f.Count = true, 1, 100
		return f
	}

	t.Run("page by page", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		var ids []string
		for i := range 5 {
			ids = append(ids, w.sends(ctx, t, w.acme, "person"+strconv.Itoa(i)+"@acme.example").ID)
		}
		w.sends(ctx, t, w.acme, "goes@acme.example", leavingWaits(waitsForDelete))
		w.sends(ctx, t, w.beta, "bob@beta.example")
		w.sends(ctx, t, "", "carol@home.example")
		slices.Sort(ids)

		var seen []string
		for _, page := range []struct{ start, people int }{{1, 2}, {3, 2}, {5, 1}, {7, 0}} {
			people, total, err := w.list(ctx, w.acme, scim.ListFilter{StartIndex: page.start, Count: 2})
			require.NoError(t, err)
			assert.Len(t, people, page.people)
			assert.Equal(t, 5, total, "the total does not depend on the page")
			for _, u := range people {
				seen = append(seen, u.ID)
			}
		}
		assert.Equal(t, ids, seen, "nobody twice, nobody missed, and nobody of another directory")

		people, total, err := w.list(ctx, w.acme, scim.ListFilter{StartIndex: 1})
		require.NoError(t, err)
		assert.Empty(t, people, "a count of 0 asks for the number alone")
		assert.Equal(t, 5, total)
	})

	t.Run("by what it looks for", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		main, err := w.domains.Control(ctx, "acme.example")
		require.NoError(t, err)
		require.NotNil(t, main)
		w.verifies(ctx, t, w.acme, "acme.test", main.ID)
		w.sends(ctx, t, w.acme, "alice@acme.example", leavingOutside("0001"))
		w.sends(ctx, t, w.acme, "bob@acme.example", leavingOutside("0002"), func(row *identity.DirectoryHuman) { row.UserName = "Staff-2" })
		w.sends(ctx, t, w.beta, "carol@beta.example", leavingOutside("0003"))
		w.sends(ctx, t, "", "dave@home.example", leavingOutside("0004"))

		for _, c := range []struct {
			name string
			f    scim.ListFilter
			want []string
		}{
			{"nothing in particular is everybody", everybody, []string{"Staff-2", "alice@acme.example"}},
			{"a user name", by(scim.ListFilter{UserName: "Staff-2"}), []string{"Staff-2"}},
			{"a user name in another case", by(scim.ListFilter{UserName: "sTAFF-2"}), []string{"Staff-2"}},
			{"an address as the user name", by(scim.ListFilter{UserName: "bob@acme.example"}), []string{"Staff-2"}},
			{"an address", by(scim.ListFilter{Email: "alice@acme.example"}), []string{"alice@acme.example"}},
			{"an address in another case", by(scim.ListFilter{Email: "Alice@ACME.example"}), []string{"alice@acme.example"}},
			{"an address under the domain's alias", by(scim.ListFilter{Email: "alice@acme.test"}), []string{"alice@acme.example"}},
			{"an external id", by(scim.ListFilter{ExternalID: "0002"}), []string{"Staff-2"}},
			{"a name that is no mailbox", by(scim.ListFilter{UserName: "a test of the connection"}), nil},
			{"an address that is none", by(scim.ListFilter{Email: "nobody"}), nil},
			{"a user name no row can hold", by(scim.ListFilter{UserName: "Staff\x00"}), nil},
			{"an external id no row can hold", by(scim.ListFilter{ExternalID: "\xff"}), nil},
			{"an address no row can hold", by(scim.ListFilter{Email: "bob\x00@acme.example"}), nil},
			{"an empty value", by(scim.ListFilter{}), nil},
			{"somebody of another company, by address", by(scim.ListFilter{Email: "carol@beta.example"}), nil},
			{"somebody of another company, by external id", by(scim.ListFilter{ExternalID: "0003"}), nil},
			{"somebody of the project's own directory", by(scim.ListFilter{UserName: "dave@home.example"}), nil},
		} {
			people, total, err := w.list(ctx, w.acme, c.f)
			require.NoError(t, err, c.name)
			assert.ElementsMatch(t, c.want, answerNames(people), c.name)
			assert.Equal(t, len(c.want), total, c.name)
		}
	})

	t.Run("where only digests are kept", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		ctx = w.digests(ctx, "key-1")
		row := w.sends(ctx, t, w.acme, "alice@acme.example")
		w.sends(ctx, t, w.acme, "bob@acme.example")
		for _, f := range []scim.ListFilter{{UserName: "alice@acme.example"}, {Email: "Alice@acme.example"}} {
			people, total, err := w.list(ctx, w.acme, by(f))
			require.NoError(t, err)
			require.Len(t, people, 1, "it is found by the address that was sent")
			assert.Equal(t, 1, total)
			assert.Equal(t, row.ID, people[0].ID)
			assert.Equal(t, row.ID, people[0].UserName)
			assert.Empty(t, people[0].Email)
		}
	})

	t.Run("a domain that cannot be read", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		over, cancel := context.WithCancel(ctx)
		cancel()
		_, _, err := w.list(over, w.acme, by(scim.ListFilter{Email: "alice@acme.example"}))
		require.ErrorIs(t, err, context.Canceled, "that nobody is found would be an answer, and this is none")
		_, _, err = w.list(over, w.acme, everybody)
		require.ErrorIs(t, err, context.Canceled)
	})
}

func TestUsable(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		word   string
		usable bool
	}{
		"nothing":                    {"", true},
		"letters from anywhere":      {"Zoë 山田", true},
		"as long as it may be":       {strings.Repeat("ë", mostWord), true},
		"one more":                   {strings.Repeat("e", mostWord+1), false},
		"what the database refuses":  {"alice\x00", false},
		"no letters at all":          {"alice\xff", false},
		"a line end":                 {"alice\nadams", false},
		"a line end of another kind": {"alice\u2028adams", false},
	} {
		for field, m := range map[string]said{"external id": {externalID: &c.word}, "user name": {userName: &c.word}} {
			err := m.usable()
			if c.usable {
				require.NoError(t, err, "%s, %s", field, name)
				continue
			}
			var refused *identity.Refusal
			require.ErrorAs(t, err, &refused, "%s, %s", field, name)
			assert.Equal(t, connect.CodeInvalidArgument, refused.Code)
			assert.Equal(t, refusal.DirectoryNameUnusable, refused.Reason)
		}
	}
	require.NoError(t, said{}.usable(), "what was not said is no word")
}

func TestAnswered(t *testing.T) {
	t.Parallel()

	t.Run("each refusal", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		for _, c := range []struct {
			code connect.Code
			want error
		}{
			{connect.CodeUnauthenticated, scim.ErrUnauthenticated},
			{connect.CodeNotFound, scim.ErrNotFound},
			{connect.CodeAlreadyExists, scim.ErrConflict},
			{connect.CodeInvalidArgument, scim.ErrInvalidValue},
			{connect.CodePermissionDenied, scim.ErrForbidden},
			{connect.CodeFailedPrecondition, scim.ErrForbidden},
			{connect.CodeAborted, scim.ErrChanged},
			{connect.CodeResourceExhausted, scim.ErrTooMany},
		} {
			refused := identity.Refuse(c.code, refusal.DirectoryHumanTwice, "What the admin reads.")
			for _, err := range []error{refused, fmt.Errorf("doing something for a joiner: %w", refused)} {
				got := w.answered(ctx, w.acme, err)
				require.ErrorIs(t, got, c.want)
				assert.True(t, strings.HasSuffix(got.Error(), ": What the admin reads."), got)
				assert.NotContains(t, got.Error(), "doing something")
			}
		}
		assert.Empty(t, w.logged("directory_message_failed"), "a refusal is no fault")
		lines := w.logged(refusal.MsgRPC)
		require.Len(t, lines, 16)
		assert.Equal(t, map[string]any{
			"reason": string(refusal.DirectoryHumanTwice), "project_id": identity.ProjectOf(ctx).ID, "tenant_id": w.acme,
		}, lines[0])
	})

	t.Run("nothing", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		require.NoError(t, w.answered(ctx, w.acme, nil))
		assert.Zero(t, w.logs.Len())
	})

	t.Run("a fault, and a refusal no directory is ever given", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		for i, fault := range []error{
			errLeavingFault,
			identity.Refuse(connect.CodeUnavailable, refusal.DirectoryHumanTwice, "Please try again."),
		} {
			outcome := &observability.RequestOutcome{}
			got := w.answered(observability.WithRequestOutcome(ctx, outcome), w.acme, fault)
			assert.Equal(t, fault, got)
			for _, said := range []error{
				scim.ErrNotFound, scim.ErrConflict, scim.ErrInvalidValue, scim.ErrForbidden, scim.ErrChanged, scim.ErrTooMany,
				scim.ErrUnauthenticated,
			} {
				require.NotErrorIs(t, got, said)
			}
			assert.Len(t, w.logged("directory_message_failed"), i+1)
			assert.True(t, outcome.Snapshot().FaultLogged)
		}
		assert.Empty(t, w.logged(refusal.MsgRPC))
	})

	t.Run("what the directory reads of them", func(t *testing.T) {
		t.Parallel()
		w, ctx := newLeaving(t)
		owner, _ := w.joins(ctx, t, w.acme, "olive@acme.example", identity.RoleOwner)
		w.sends(ctx, t, w.acme, "alice@acme.example")
		bob := w.sends(ctx, t, w.acme, "bob@acme.example")
		users := leavingAt(w.acme) + "/Users"
		token := w.secrets[w.acme]

		answer := w.asks(ctx, http.MethodDelete, users+"/"+owner.ID, token, "")
		assert.Equal(t, http.StatusForbidden, answer.Code)
		assert.Contains(t, serveFailure(t, answer).Detail, "A company keeps its last owner.")
		assert.Equal(t, "owner active", w.placeNow(ctx, t, w.acme, owner.UserID))

		answer = w.asks(ctx, http.MethodPut, users+"/"+bob.ID, token, answerSent("alice@acme.example"))
		assert.Equal(t, http.StatusConflict, answer.Code)
		assert.Equal(t, "a resource with this attribute already exists", serveFailure(t, answer).Detail)

		answer = w.asks(ctx, http.MethodPost, users, token, answerSent("alice"))
		assert.Equal(t, http.StatusBadRequest, answer.Code)
		assert.Contains(t, serveFailure(t, answer).Detail, "This is not an address.")

		w.inviter.err = identity.Refuse(connect.CodeResourceExhausted, refusal.InvitationTooMany, "Too many invitations are open.")
		answer = w.asks(ctx, http.MethodPost, users, token, answerSent("erin@elsewhere.example"))
		assert.Equal(t, http.StatusTooManyRequests, answer.Code)
		assert.NotEmpty(t, answer.Header().Get("Retry-After"))
		assert.Contains(t, serveFailure(t, answer).Detail, "Too many invitations are open.")
		assert.Empty(t, w.logged("directory_message_failed"), "none of these is a fault")

		w.members.err = errLeavingFault
		answer = w.asks(ctx, http.MethodPost, users, token, answerSent("frank@acme.example"))
		assert.Equal(t, http.StatusInternalServerError, answer.Code)
		assert.Equal(t, "internal error", serveFailure(t, answer).Detail)
		faults := w.logged("directory_message_failed")
		require.Len(t, faults, 1)
		assert.Contains(t, faults[0]["error"], errLeavingFault.Error())

		for _, line := range w.logs.All() {
			assert.NotContains(t, fmt.Sprint(line.Message, line.ContextMap()), "@", "no line of the log has an address in it")
		}
	})
}
