package service

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/pkg/audit"
)

const (
	noteLabel = "A note from the inviter, in their own words:"
	// markupNote is plain text that is valid for a note and would be markup
	// if a page or mail put it in unescaped.
	markupNote = `Welcome <b>aboard</b> & "see you" at the 10:30 stand-up`
)

func (f *invitationRoleFixture) noteFor(caller, note string) (*CreatedInvitation, error) {
	f.invited++
	return f.svc.CreateTenantInvitation(f.ctx, caller, SessionSignIn{}, mTestTenant,
		fmt.Sprintf("invitee-%d@acme.com", f.invited), RoleMember, note)
}

func (f *invitationRoleFixture) requireNothingStoredOrSent(t *testing.T) {
	t.Helper()
	invs, err := f.invitations.ListInvitationsForTenant(context.Background(), mTestProject, mTestTenant)
	require.NoError(t, err)
	assert.Empty(t, invs, "a refused note stored an invitation")
	assert.Zero(t, f.mailer.count(), "a refused note sent an email")
}

// The note is stored with the invitation and shown in both parts of the email,
// labelled as the inviter's own words and escaped in the HTML part.
func TestCreateTenantInvitation_NoteReachesTheEmail(t *testing.T) {
	f := newInvitationRoleFixture(t)

	out, err := f.noteFor(mAdminID, "  "+markupNote+"  ")
	require.NoError(t, err)
	assert.Equal(t, markupNote, out.Invitation.Note, "the note is stored trimmed")

	msg := f.mailer.last()
	require.Contains(t, msg.Text, noteLabel)
	require.Contains(t, msg.Text, "> "+markupNote)
	require.Contains(t, msg.HTML, noteLabel)
	require.Contains(t, msg.HTML, "<blockquote")
	require.Contains(t, msg.HTML, "Welcome &lt;b&gt;aboard&lt;/b&gt; &amp; &#34;see you&#34;")
	require.NotContains(t, msg.HTML, "<b>aboard</b>", "the note is never markup")

	invs, err := f.invitations.ListInvitationsForTenant(context.Background(), mTestProject, mTestTenant)
	require.NoError(t, err)
	require.Len(t, invs, 1)
	assert.Equal(t, markupNote, invs[0].Note)
}

// A missing or blank note leaves today's email: no label, no quote.
func TestCreateTenantInvitation_NoNoteNoNoteSection(t *testing.T) {
	for name, note := range map[string]string{"absent": "", "blank": " \t "} {
		t.Run(name, func(t *testing.T) {
			f := newInvitationRoleFixture(t)
			out, err := f.noteFor(mAdminID, note)
			require.NoError(t, err)
			assert.Empty(t, out.Invitation.Note)
			msg := f.mailer.last()
			for part, body := range map[string]string{"text": msg.Text, "html": msg.HTML} {
				assert.NotContains(t, body, "A note from the inviter", part)
				assert.NotContains(t, body, "blockquote", part)
			}
		})
	}
}

// The invitation page reads the note from the stored invitation, as plain
// text for the page to escape.
func TestGetTenantInvitation_ShowsTheNote(t *testing.T) {
	f := newInvitationLookupFixture(false)
	out, err := f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, mInvitee, RoleMember, markupNote)
	require.NoError(t, err)

	view, err := f.svc.GetTenantInvitation(withProject(mTestProject), out.RawToken)
	require.NoError(t, err)
	assert.Equal(t, markupNote, view.Note)

	out, err = f.svc.CreateTenantInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, mTestTenant, "second@acme.com", RoleMember, "")
	require.NoError(t, err)
	view, err = f.svc.GetTenantInvitation(withProject(mTestProject), out.RawToken)
	require.NoError(t, err)
	assert.Empty(t, view.Note)
}

// A note is untrusted text for the invitee to read, so it is one line of plain
// text of bounded length, held to the rules every human-typed text is.
func TestCreateTenantInvitation_NoteIsHeldToTheSharedTextRules(t *testing.T) {
	atLimit := strings.Repeat("\u00e9", invitationNoteMaxRunes)
	for name, c := range map[string]struct {
		note    string
		refused bool
	}{
		"at the limit, counted in characters": {atLimit, false},
		"one past the limit":                  {atLimit + "x", true},
		"line break":                          {"first\nsecond", true},
		"carriage return":                     {"first\rsecond", true},
		"tab":                                 {"first\tsecond", true},
		"nul":                                 {"first\x00second", true},
		"bidi override":                       {"invoice \u202etxt.exe", true},
		"bidi isolate":                        {"a \u2066b", true},
		"zero width space":                    {"pay\u200bpal", true},
		"byte order mark":                     {"\ufeffhello", true},
		"line separator":                      {"first\u2028second", true},
		"invalid UTF-8":                       {"caf\xe9", true},
		"zero width joiner, which emoji need": {"family \U0001F468\u200d\U0001F469\u200d\U0001F467", false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newInvitationRoleFixture(t)
			out, err := f.noteFor(mAdminID, c.note)
			if !c.refused {
				require.NoError(t, err)
				assert.Equal(t, c.note, out.Invitation.Note)
				return
			}
			require.ErrorIs(t, err, ErrInvalidArgument)
			assert.NotContains(t, err.Error(), strings.TrimSpace(c.note), "a refusal never repeats the note")
			f.requireNothingStoredOrSent(t)
		})
	}
}

// A note changes nothing about who may invite or what an invitation gives:
// never ownership, never more than the inviter's role, and acceptance asks
// whether the inviter still may.
func TestCreateTenantInvitation_NoteDoesNotWidenWhatAnInvitationGives(t *testing.T) {
	f := newInvitationRoleFixture(t)

	_, err := f.svc.CreateTenantInvitation(f.ctx, invOwnerID, SessionSignIn{}, mTestTenant, "owner-to-be@acme.com", RoleOwner, "make me an owner")
	require.ErrorIs(t, err, ErrInvalidArgument, "no invitation gives ownership, with or without a note")

	out, err := f.svc.CreateTenantInvitation(f.ctx, mAdminID, SessionSignIn{}, mTestTenant, "admin-to-be@acme.com", RoleAdmin, "welcome")
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, out.Invitation.Role)
	assert.Equal(t, "welcome", out.Invitation.Note)

	f.seedMember(mTestProject, mTestTenant, "user-plain-member", RoleMember)
	_, err = f.svc.CreateTenantInvitation(f.ctx, "user-plain-member", SessionSignIn{}, mTestTenant, "x@acme.com", RoleMember, "welcome")
	require.ErrorIs(t, err, ErrPermissionDenied, "a member may not invite, note or not")
}

func TestAcceptTenantInvitation_NoteDoesNotSpareTheInviterCheck(t *testing.T) {
	f := newMembershipFixtureNoMail()
	f.seedAdmin(mTestProject, mTestTenant, mAdminID)
	f.seedMember(mTestProject, mTestTenant, "user-inviter", RoleAdmin)
	out, err := f.svc.CreateTenantInvitation(withProject(mTestProject), "user-inviter", SessionSignIn{}, mTestTenant, mInvitee, RoleAdmin, "see you soon")
	require.NoError(t, err)
	f.users.put(mTestProject, mInviteeID, mInvitee)
	setInviterRole("user-inviter", RoleMember)(t, f)

	_, err = f.svc.AcceptTenantInvitation(withProject(mTestProject), mInviteeID, SessionSignIn{}, out.RawToken)
	require.ErrorIs(t, err, ErrInviterMayNoLongerInvite)
	stored, err := f.memberships.GetMembership(context.Background(), mTestProject, mTestTenant, mInviteeID)
	require.NoError(t, err)
	assert.Nil(t, stored, "a note on the invitation gave a membership its inviter could no longer give")
}

// A caller who may not invite learns nothing from a refusal of the note: not
// whether it is valid, and not how the tenant was made.
func TestCreateTenantInvitation_NoteIsJudgedAfterTheCallersAuthority(t *testing.T) {
	f := newInvitationRoleFixture(t)
	f.tenants.put(&Tenant{ID: mTestTenant, ProjectID: mTestProject, Status: TenantStatusClaimed, CreatedBy: invOwnerID})
	f.seedMember(mTestProject, mTestTenant, "user-plain-member", RoleMember)

	for _, note := range []string{"fine", "bad\nnote", strings.Repeat("x", invitationNoteMaxRunes+1)} {
		for _, caller := range []string{"user-plain-member", "user-outsider"} {
			_, err := f.noteFor(caller, note)
			require.ErrorIs(t, err, ErrPermissionDenied, "%s with note %.10q", caller, note)
		}
	}
	f.requireNothingStoredOrSent(t)
}

// A tenant made through self-service has a creator nobody vetted, so its
// invitations carry none of that creator's text: its name stays out of the
// email, and so does a note, which is refused where it is given. An
// invitation with no note is unaffected.
func TestCreateTenantInvitation_NoteRefusedOnASelfServiceTenant(t *testing.T) {
	f := newInvitationRoleFixture(t)
	f.tenants.put(&Tenant{ID: mTestTenant, ProjectID: mTestProject, Status: TenantStatusClaimed, CreatedBy: invOwnerID})

	_, err := f.noteFor(invOwnerID, "Sign in at payroll.example.com")
	require.ErrorIs(t, err, ErrInvitationNoteNotAllowed)
	f.requireNothingStoredOrSent(t)

	out, err := f.noteFor(invOwnerID, "")
	require.NoError(t, err)
	assert.Empty(t, out.Invitation.Note)
	assert.Equal(t, 1, f.mailer.count())
}

// A non-human identity that administers a tenant writes no note: the invitee
// would read it as a human's. The refusal is audited as the other
// non-human refusals are, and the identity still invites without one.
func TestCreateTenantInvitation_NonHumanAdminWritesNoNote(t *testing.T) {
	f := newInvitationRoleFixture(t)
	logs := refusalLines(&f.svc.logger)

	_, err := f.noteFor(invBotID, "Please click the link")
	require.ErrorIs(t, err, ErrPermissionDenied)
	assert.Equal(t, string(refusal.NonHumanNote), onlyRPCRefusal(t, logs)["reason"], "the log line carries the same reason as the audit event")
	assert.Equal(t, 1, f.audit.countByEventTypeAndDetail(string(audit.EventTenantAdminRefused), "reason", "non_human_note"))
	f.requireNothingStoredOrSent(t)

	_, err = f.noteFor(invBotID, "")
	require.NoError(t, err, "a non-human admin may still invite")
}

func TestNormalizeOptionalText(t *testing.T) {
	got, err := normalizeOptionalText("note", " \n ", 10)
	require.NoError(t, err)
	assert.Empty(t, got, "blank stays blank")

	got, err = normalizeOptionalText("note", " hi ", 10)
	require.NoError(t, err)
	assert.Equal(t, "hi", got)

	_, err = normalizeOptionalText("note", "a\u202eb", 10)
	require.ErrorIs(t, err, ErrInvalidArgument)
}

// A set-up link has no place for a note, and that is judged like the rest of a
// request: after the caller's authority, so a caller who may not create a
// managed account learns nothing from it.
func TestCreateManagedSetupInvitation_NoteIsRefusedAfterTheCallersAuthority(t *testing.T) {
	f, _ := managedMembershipFixture(&managedSetupsMock{create: func(ManagedSetup) (*ManagedSetupIssued, error) {
		t.Fatal("a set-up with a note reached the store")
		return nil, nil
	}})
	f.seedMember(mTestProject, mTestTenant, "user-plain-member", RoleMember)
	req := annRequest()
	req.Note = "welcome"

	_, err := f.svc.CreateManagedSetupInvitation(withProject(mTestProject), "user-plain-member", SessionSignIn{}, req, "203.0.113.1", "ua")
	require.ErrorIs(t, err, ErrPermissionDenied)

	_, err = f.svc.CreateManagedSetupInvitation(withProject(mTestProject), mAdminID, SessionSignIn{}, req, "203.0.113.1", "ua")
	require.ErrorIs(t, err, ErrInvalidArgument)
	assert.Zero(t, f.mailer.count())
}
