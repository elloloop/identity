package grant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/words"
)

// errEndingUndone is what a transaction of a test ends with that is to be undone.
var errEndingUndone = errors.New("this transaction is undone")

// endingTold is what was written down and told since a test last looked.
type endingTold struct {
	events []identity.Event
	lines  []identity.AuditEvent
	mails  []benchMail
}

// endingTaken returns what was written since the last call. Each mail must be one that the words of its kind take.
func endingTaken(t *testing.T, b *bench) endingTold {
	t.Helper()
	b.wrote.mu.Lock()
	defer b.wrote.mu.Unlock()
	told := endingTold{events: b.wrote.events, lines: b.wrote.lines, mails: b.wrote.mails}
	b.wrote.events, b.wrote.lines, b.wrote.mails = nil, nil, nil
	for _, mail := range told.mails {
		fields := maps.Clone(mail.About.Fields)
		if mail.About.TenantID != "" {
			fields["tenant"] = "Acme"
		}
		require.NoError(t, words.CheckFields(mail.Kind, fields, nil))
		for name, value := range mail.About.Fields {
			assert.NotEmpty(t, value, "%s of a mail of the kind %s", name, mail.Kind)
		}
	}
	return told
}

// endingDetails reads what a line of the audit list says beside its columns.
func endingDetails(t *testing.T, line identity.AuditEvent) map[string]string {
	t.Helper()
	said := map[string]string{}
	require.NoError(t, json.Unmarshal(line.Details, &said))
	return said
}

// endingLogged takes the lines of the log with this name, each as its fields.
func endingLogged(b *bench, name string) []map[string]any {
	var lines []map[string]any
	for _, line := range b.logs.TakeAll() {
		if line.Message == name {
			lines = append(lines, line.ContextMap())
		}
	}
	return lines
}

// endingGrant is a grant that stands in no table. What must not be told of it is easy to find: its network, its proofs
// and its request.
func endingGrant(userID, tenantID, clientID, resource string) identity.ProgramGrant {
	return identity.ProgramGrant{
		ID: identity.NewID(), UserID: userID, TenantID: tenantID, ClientID: clientID, Resource: resource,
		Scopes: []string{"notes:read"}, Proofs: json.RawMessage(`[{"way":"password"}]`), MadeAtMs: benchAt,
		MadeFrom: "198.51.100.99", ClientRequestID: "request-of-the-page",
	}
}

func TestNoteConnected(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	var numbers func() map[string]map[string]int64
	b.d.Meters, numbers = endingNumbers(t)

	const editorID, notesAt = "https://editor.example.com/program.json", "https://notes.example.com"
	alice, acme, builder := identity.NewID(), identity.NewID(), identity.NewID()
	ctx = identity.WithCaller(ctx, identity.Caller{UserID: alice, Network: benchNetwork})
	editor := ShownProgram{ClientID: editorID, Name: "Editor", KnownBy: identity.ProgramByAddress, Host: "editor.example.com"}
	notes := ShownService{Resource: notesAt, Name: "Notes"}

	inAcme := endingGrant(alice, acme, editorID, notesAt)
	inAcme.EndsAtMs = benchAt + dayMs
	asBuilder := endingGrant(alice, acme, "reg_1", notesAt)
	asBuilder.ActsAsUserID = builder
	byHand := endingGrant(alice, "", "", notesAt)
	byHand.Name, byHand.EndsAtMs = "Build machine", benchAt+byHandUsualMs

	for _, c := range []struct {
		name    string
		grant   identity.ProgramGrant
		program ShownProgram
		service ShownService
		as      *Actor

		line    string
		fields  map[string]string
		details map[string]string
		knownBy string
	}{
		{
			name: "in the own space", grant: endingGrant(alice, "", editorID, notesAt), program: editor, service: notes,
			line: auditConnected, knownBy: identity.ProgramByAddress,
			fields:  map[string]string{"program": "Editor", "host": "editor.example.com", "service": "Notes"},
			details: map[string]string{"client_id": editorID, "resource": notesAt},
		},
		{
			name: "in a company, until a day", grant: inAcme, program: editor, service: notes,
			line: auditConnected, knownBy: identity.ProgramByAddress,
			fields: map[string]string{
				"program": "Editor", "host": "editor.example.com", "service": "Notes",
				"until": strconv.FormatInt(benchAt+dayMs, 10),
			},
			details: map[string]string{"client_id": editorID, "resource": notesAt},
		},
		{
			name: "as an identity, by a program with no name, at a service with none", grant: asBuilder,
			program: ShownProgram{ClientID: "reg_1", KnownBy: identity.ProgramByRegistration},
			as:      &Actor{UserID: builder, Name: "Builder"},
			line:    auditConnected, knownBy: identity.ProgramByRegistration,
			fields:  map[string]string{"program": "reg_1", "service": notesAt, "as": "Builder"},
			details: map[string]string{"client_id": "reg_1", "resource": notesAt, "acts_as_user_id": builder},
		},
		{
			name: "made by hand", grant: byHand, program: ShownProgram{Name: "Build machine", KnownBy: byHuman}, service: notes,
			line: auditMade, knownBy: identity.ProgramByHand,
			fields: map[string]string{
				"program": "Build machine", "service": "Notes", "until": strconv.FormatInt(benchAt+byHandUsualMs, 10),
			},
			details: map[string]string{"resource": notesAt},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := numbers()["identity_program_grants_made_total"]["known_by="+c.knownBy]
			require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
				return b.noteConnected(ctx, c.grant, c.program, c.service, c.as)
			}))
			told := endingTaken(t, b)

			require.Len(t, told.events, 1)
			event := told.events[0]
			assert.Equal(t, identity.Event{
				ID: event.ID, ProjectID: identity.ProjectOf(ctx).ID, AtMs: benchAt, Type: eventConnected,
				TenantID: c.grant.TenantID, UserID: alice, ClientID: c.grant.ClientID, Resource: notesAt, GrantID: c.grant.ID,
			}, event)

			require.Len(t, told.lines, 1)
			line := told.lines[0]
			assert.Equal(t, c.line, line.EventType)
			assert.Equal(t, alice, line.Target)
			assert.Equal(t, alice, line.Actor)
			assert.Equal(t, c.grant.TenantID, line.TenantID)
			assert.True(t, line.Success)
			c.details["grant_id"] = c.grant.ID
			assert.Equal(t, c.details, endingDetails(t, line))

			require.Len(t, told.mails, 1)
			assert.Equal(t, benchMail{Kind: mailConnected, About: identity.Told{
				ProjectID: identity.ProjectOf(ctx).ID, EventID: event.ID, UserID: alice, TenantID: c.grant.TenantID, Fields: c.fields,
			}}, told.mails[0])

			logged := endingLogged(b, "program_connected")
			require.Len(t, logged, 1)
			assert.Equal(t, c.grant.ID, logged[0]["grant_id"])
			assert.Equal(t, before+1, numbers()["identity_program_grants_made_total"]["known_by="+c.knownBy])

			said, err := json.Marshal([]any{told.events, line.Details, told.mails, logged})
			require.NoError(t, err)
			for _, secret := range []string{c.grant.MadeFrom, c.grant.ClientRequestID, "password"} {
				assert.NotContains(t, string(said), secret)
			}
		})
	}

	t.Run("the line names whoever said yes, and nothing of the program that traded it", func(t *testing.T) {
		traded := identity.WithCaller(ctx, identity.Caller{Network: benchNetwork, UserAgent: "editor/1.0"})
		require.NoError(t, b.db.InTx(traded, func(ctx context.Context) error {
			return b.noteConnected(ctx, endingGrant(alice, "", editorID, notesAt), editor, notes, nil)
		}))
		told := endingTaken(t, b)
		require.Len(t, told.lines, 1)
		assert.Equal(t, alice, told.lines[0].Actor)
		assert.Empty(t, told.lines[0].IPAddress)
		assert.Empty(t, told.lines[0].UserAgent)
		assert.Len(t, endingLogged(b, "program_connected"), 1)
	})
	t.Run("a grant that is undone is told to nobody and not counted", func(t *testing.T) {
		before := numbers()
		require.ErrorIs(t, b.db.InTx(ctx, func(ctx context.Context) error {
			if err := b.noteConnected(ctx, endingGrant(alice, "", editorID, notesAt), editor, notes, nil); err != nil {
				return err
			}
			return errEndingUndone
		}), errEndingUndone)
		assert.Equal(t, endingTold{}, endingTaken(t, b))
		assert.Empty(t, endingLogged(b, "program_connected"))
		assert.Equal(t, before, numbers())
	})
	t.Run("what cannot be written fails whoever makes the grant", func(t *testing.T) {
		b.wrote.fault = errEndingUndone
		require.ErrorIs(t, b.db.InTx(ctx, func(ctx context.Context) error {
			return b.noteConnected(ctx, endingGrant(alice, "", editorID, notesAt), editor, notes, nil)
		}), errEndingUndone)
	})
}

func TestNoteEnded(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	var numbers func() map[string]map[string]int64
	b.d.Meters, numbers = endingNumbers(t)
	ended := func(why string) int64 { return numbers()["identity_program_grants_ended_total"]["reason="+why] }

	notes, _ := b.serves(ctx, t, "notes", "notes:read")
	mail, _ := b.serves(ctx, t, "mail", "mail:read")
	editor := b.known(ctx, t, "editor", identity.ProgramByAddress)
	alice, bob, acme, beta := identity.NewID(), identity.NewID(), identity.NewID(), identity.NewID()
	note := func(ctx context.Context, t *testing.T, grants []identity.ProgramGrant, end identity.End, reason string) endingTold {
		t.Helper()
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.noteEnded(ctx, grants, end, reason) }))
		return endingTaken(t, b)
	}

	for _, why := range slices.Concat(identity.EndReasons, identity.ProgramEndReasons) {
		t.Run(why, func(t *testing.T) {
			g, before := endingGrant(alice, acme, editor, notes.Resource), ended(why)
			told := note(ctx, t, []identity.ProgramGrant{g}, identity.End{Why: why, By: bob}, "")

			require.Len(t, told.events, 1)
			event := told.events[0]
			assert.Equal(t, identity.Event{
				ID: event.ID, ProjectID: identity.ProjectOf(ctx).ID, AtMs: benchAt, Type: eventEnded,
				TenantID: acme, UserID: alice, ClientID: editor, Resource: notes.Resource, GrantID: g.ID,
			}, event)
			require.Len(t, told.lines, 1)
			assert.Equal(t, auditEnded, told.lines[0].EventType)
			assert.Equal(t, alice, told.lines[0].Target)
			assert.Equal(t, bob, told.lines[0].Actor)
			assert.Equal(t, acme, told.lines[0].TenantID)
			assert.Equal(t, map[string]string{
				"grant_id": g.ID, "client_id": editor, "resource": notes.Resource, "why": why,
			}, endingDetails(t, told.lines[0]))
			assert.Equal(t, before+1, ended(why))
			logged := endingLogged(b, "program_ended")
			require.Len(t, logged, 1)
			assert.EqualValues(t, 1, logged[0]["count"])
			assert.Equal(t, why, logged[0]["why"])

			if !mailed(why) {
				assert.Empty(t, told.mails)
				return
			}
			require.Len(t, told.mails, 1)
			assert.Equal(t, benchMail{Kind: mailEnded, About: identity.Told{
				ProjectID: identity.ProjectOf(ctx).ID, EventID: event.ID, UserID: alice, TenantID: acme,
				Fields: map[string]string{"program": "editor", "host": "editor.example.com", "service": "notes", "why": why},
			}}, told.mails[0])
		})
	}

	t.Run("three hundred grants of as many people", func(t *testing.T) {
		grants := make([]identity.ProgramGrant, 0, 300)
		for range 300 {
			grants = append(grants, endingGrant(identity.NewID(), acme, editor, notes.Resource))
		}
		before := ended(endedProgramRefused)
		told := note(ctx, t, grants, identity.End{Why: endedProgramRefused, By: bob}, "")
		assert.Len(t, told.events, 300)
		assert.Len(t, told.lines, 300)
		assert.Len(t, told.mails, 300)
		assert.Equal(t, before+300, ended(endedProgramRefused))
		assert.Len(t, endingLogged(b, "program_ended"), 1, "one line says how many")
	})
	t.Run("two of one person and one program are one mail, which says what is the same of both", func(t *testing.T) {
		for _, c := range []struct {
			name     string
			second   identity.ProgramGrant
			tenantID string
			service  string
		}{
			{"in two companies", endingGrant(alice, beta, editor, notes.Resource), "", "notes"},
			{"at two services", endingGrant(alice, acme, editor, mail.Resource), acme, ""},
		} {
			first := endingGrant(alice, acme, editor, notes.Resource)
			told := note(ctx, t, []identity.ProgramGrant{first, c.second}, identity.End{Why: endedByProject}, "")
			assert.Len(t, told.events, 2, c.name)
			require.Len(t, told.mails, 1, c.name)
			assert.Equal(t, c.tenantID, told.mails[0].About.TenantID, c.name)
			assert.Equal(t, c.service, told.mails[0].About.Fields["service"], c.name)
		}
	})
	t.Run("two people have a mail each, and so has each token made by hand", func(t *testing.T) {
		one, two := endingGrant(alice, acme, "", notes.Resource), endingGrant(alice, acme, "", notes.Resource)
		one.Name, two.Name = "Build machine", "Old laptop"
		told := note(ctx, t, []identity.ProgramGrant{one, two, endingGrant(bob, acme, editor, notes.Resource)},
			identity.End{Why: endedByCompany, By: bob}, "")
		names := make([]string, 0, 3)
		for _, mail := range told.mails {
			names = append(names, mail.About.Fields["program"])
		}
		assert.ElementsMatch(t, []string{"Build machine", "Old laptop", "editor"}, names)
	})
	t.Run("a program and a service that are gone are named by what the grant says", func(t *testing.T) {
		g := endingGrant(alice, "", "https://gone.example.com/program.json", "https://gone.example.com")
		told := note(ctx, t, []identity.ProgramGrant{g}, identity.End{Why: endedShutOut}, "")
		require.Len(t, told.mails, 1)
		assert.Equal(t, map[string]string{"program": g.ClientID, "service": g.Resource, "why": endedShutOut}, told.mails[0].About.Fields)
	})
	t.Run("the reason of an admin is in the mail and in the list", func(t *testing.T) {
		told := note(ctx, t, []identity.ProgramGrant{endingGrant(alice, acme, editor, notes.Resource)},
			identity.End{Why: endedByCompany, By: bob}, "We use another one now.")
		require.Len(t, told.mails, 1)
		assert.Equal(t, "We use another one now.", told.mails[0].About.Fields["reason"])
		assert.Equal(t, "We use another one now.", endingDetails(t, told.lines[0])["reason"])
	})
	t.Run("the list of another company names nobody", func(t *testing.T) {
		caller := identity.Caller{UserID: bob, Network: benchNetwork, Claims: identity.Claims{Tenant: acme}}
		told := note(identity.WithCaller(ctx, caller), t, []identity.ProgramGrant{
			endingGrant(alice, acme, editor, notes.Resource), endingGrant(alice, beta, editor, notes.Resource),
		}, identity.End{Why: "way_taken_back", By: bob}, "")
		require.Len(t, told.lines, 2)
		assert.Equal(t, []string{acme, bob, benchNetwork}, []string{told.lines[0].TenantID, told.lines[0].Actor, told.lines[0].IPAddress})
		assert.Equal(t, []string{beta, identity.Caller{}.By(), ""},
			[]string{told.lines[1].TenantID, told.lines[1].Actor, told.lines[1].IPAddress})
	})
	t.Run("what is undone is told to nobody", func(t *testing.T) {
		before := numbers()
		b.logs.TakeAll() // The ones above left theirs.
		require.ErrorIs(t, b.db.InTx(ctx, func(ctx context.Context) error {
			grants := []identity.ProgramGrant{endingGrant(alice, acme, editor, notes.Resource)}
			if err := b.noteEnded(ctx, grants, identity.End{Why: endedByCompany, By: bob}, ""); err != nil {
				return err
			}
			return errEndingUndone
		}), errEndingUndone)
		assert.Equal(t, endingTold{}, endingTaken(t, b))
		assert.Empty(t, endingLogged(b, "program_ended"))
		assert.Equal(t, before, numbers())
	})
	t.Run("none that ended is nothing to tell", func(t *testing.T) {
		assert.Equal(t, endingTold{}, note(ctx, t, nil, identity.End{Why: endedByCompany, By: bob}, "gone"))
		assert.Empty(t, endingLogged(b, "program_ended"))
	})
}

func TestFromElsewhere(t *testing.T) {
	t.Parallel()
	const alice, anna, acme, beta = "alice", "anna", "acme", "beta"
	admin := identity.Caller{UserID: anna, Claims: identity.Claims{Tenant: acme}}
	staff := identity.Caller{UserID: "support", Staff: true}
	for _, c := range []struct {
		name     string
		caller   identity.Caller
		tenantID string
		why      string
		is       bool
	}{
		{"an admin of the company itself", admin, acme, endedByCompany, false},
		{"an admin of another one", admin, beta, "way_taken_back", true},
		{"a grant in the person's own space", admin, "", "way_taken_back", false},
		{"the person", identity.Caller{UserID: alice}, beta, endedByHuman, false},
		{"the staff in place of a company's people", staff, beta, "access_changed", false},
		{"the operator", identity.Caller{UserID: "support", Operator: true}, beta, "account_suspended", false},
		{"the project by its console", identity.Caller{UserID: "support"}, beta, endedByProject, false},
		{"nobody", identity.Caller{}, beta, endedShutOut, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			g := identity.ProgramGrant{UserID: alice, TenantID: c.tenantID}
			assert.Equal(t, c.is, fromElsewhere(c.caller, g, c.why))
		})
	}
}

func TestMailed(t *testing.T) {
	t.Parallel()
	reasons := slices.Concat(identity.EndReasons, identity.ProgramEndReasons)
	for _, why := range reasons {
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			err := words.CheckFields(mailEnded, map[string]string{"program": "Editor", "why": why}, nil)
			assert.Equal(t, err == nil, mailed(why), "the words of the mail take the reasons that are mailed, and no other: %v", err)
		})
	}
	for _, why := range mailedWhys {
		assert.Contains(t, reasons, why)
	}
	assert.False(t, mailed(endedByHuman), "what somebody ended themselves they know")
	assert.False(t, mailed(""))
}

func TestNoteDecided(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	var numbers func() map[string]map[string]int64
	b.d.Meters, numbers = endingNumbers(t)
	alice, acme := identity.NewID(), identity.NewID()
	ctx = identity.WithCaller(ctx, identity.Caller{UserID: alice, Network: benchNetwork})

	for _, c := range []struct {
		name, answer, redirect string
	}{
		{"yes", identity.ProgramAnswerYes, benchHere},
		{"no", identity.ProgramAnswerNo, benchHere},
		{"no to a code that was typed", identity.ProgramAnswerNo, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := identity.ProgramRequest{
				ID: identity.NewID(), ClientID: "https://editor.example.com/program.json", Resource: "https://notes.example.com",
				UserID: alice, TenantID: acme, Answer: c.answer, RedirectURI: c.redirect,
				State: "what-the-program-sent", AskedFrom: "198.51.100.99", AnsweredFrom: "198.51.100.98",
			}
			before := numbers()["identity_program_answers_total"]["answer="+c.answer]
			require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.noteDecided(ctx, r) }))

			told := endingTaken(t, b)
			assert.Empty(t, told.events)
			assert.Empty(t, told.mails, "whoever answered knows it")
			if c.answer == identity.ProgramAnswerYes {
				assert.Empty(t, told.lines, "the list has a yes when it becomes a grant")
			} else {
				require.Len(t, told.lines, 1)
				assert.Equal(t, []string{auditRefused, alice, alice, acme}, []string{
					told.lines[0].EventType, told.lines[0].Actor, told.lines[0].Target, told.lines[0].TenantID,
				})
				assert.Equal(t, map[string]string{"request_id": r.ID, "client_id": r.ClientID, "resource": r.Resource},
					endingDetails(t, told.lines[0]))
			}
			assert.Equal(t, before+1, numbers()["identity_program_answers_total"]["answer="+c.answer])

			logged := endingLogged(b, "program_request_decided")
			require.Len(t, logged, 1)
			assert.Equal(t, r.ID, logged[0]["request_id"])
			assert.Equal(t, c.answer, logged[0]["answer"])
			for _, secret := range []string{r.State, r.AskedFrom, r.AnsweredFrom} {
				assert.NotContains(t, fmt.Sprint(logged[0]), secret)
			}
		})
	}
	t.Run("an answer that is undone is not counted", func(t *testing.T) {
		before := numbers()
		require.ErrorIs(t, b.db.InTx(ctx, func(ctx context.Context) error {
			if err := b.noteDecided(ctx, identity.ProgramRequest{UserID: alice, Answer: identity.ProgramAnswerNo}); err != nil {
				return err
			}
			return errEndingUndone
		}), errEndingUndone)
		assert.Equal(t, before, numbers())
		assert.Empty(t, endingLogged(b, "program_request_decided"))
	})
}

func TestNoteAsked(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice, bob, acme, beta := identity.NewID(), identity.NewID(), identity.NewID(), identity.NewID()
	editor := ShownProgram{
		ClientID: "https://editor.example.com/program.json", Name: "Editor", KnownBy: identity.ProgramByAddress, Host: "editor.example.com",
	}
	other := ShownProgram{ClientID: identity.NewID(), Name: "Planner", KnownBy: identity.ProgramByApp}
	const morning = benchAt - benchAt%dayMs + dayMs
	asks := func(p ShownProgram, tenantID, userID string, atMs int64, account string) {
		t.Helper()
		ask := identity.ProgramAsk{
			ProjectID: identity.ProjectOf(ctx).ID, TenantID: tenantID, ClientID: p.ClientID, UserID: userID,
			Note: "Please, go to example.net now", AskedAtMs: atMs,
		}
		require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.noteAsked(ctx, ask, p, account) }))
	}

	asks(editor, acme, alice, morning, "alice@acme.example")
	asks(editor, acme, bob, morning+1, "bob@acme.example")
	asks(other, acme, alice, morning+dayMs-1, "alice@acme.example")
	first := endingTaken(t, b)
	require.Len(t, first.events, 3, "the product hears of each")
	assert.Equal(t, identity.Event{
		ID: first.events[0].ID, ProjectID: identity.ProjectOf(ctx).ID, AtMs: benchAt, Type: eventAsked,
		TenantID: acme, UserID: alice, ClientID: editor.ClientID,
	}, first.events[0])
	assert.Empty(t, first.lines, "nothing was decided")
	require.Len(t, first.mails, 1, "one a day, whoever asks and for whatever program")
	assert.Equal(t, mailAsked, first.mails[0].Kind)
	assert.Equal(t, acme, first.mails[0].About.TenantID)
	assert.Equal(t, map[string]string{"program": "Editor", "host": "editor.example.com", "account": "alice@acme.example"},
		first.mails[0].About.Fields, "and not what they wrote")

	asks(other, acme, alice, morning+dayMs, "")
	asks(editor, beta, alice, morning, "alice@acme.example")
	then := endingTaken(t, b)
	require.Len(t, then.mails, 2, "the next day, and another company")
	assert.NotEqual(t, first.mails[0].About.EventID, then.mails[0].About.EventID)
	assert.NotEqual(t, first.mails[0].About.EventID, then.mails[1].About.EventID)
	assert.Equal(t, map[string]string{"program": "Planner"}, then.mails[0].About.Fields)
}

func TestNoteWord(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	alice, bob, anna, acme := identity.NewID(), identity.NewID(), identity.NewID(), identity.NewID()
	editor := ShownProgram{
		ClientID: "https://editor.example.com/program.json", Name: "Editor", KnownBy: identity.ProgramByAddress, Host: "editor.example.com",
	}
	asked := []identity.ProgramAsk{
		{TenantID: acme, ClientID: editor.ClientID, UserID: alice, Note: "I need it"},
		{TenantID: acme, ClientID: editor.ClientID, UserID: bob},
	}
	for _, c := range []struct {
		name     string
		tenantID string
		word     string
		was      string
		note     string
		details  map[string]string
		mails    int
	}{
		{
			"a company allows it", acme, identity.ProgramAllowed, "", "",
			map[string]string{"word": "allowed"},
			2,
		},
		{
			"a company refuses it, and says why", acme, identity.ProgramRefused, identity.ProgramAllowed, "We have a better one.",
			map[string]string{"word": "refused", "was": "allowed", "note": "We have a better one."},
			2,
		},
		{
			"a company takes its word back", acme, "", identity.ProgramRefused, "",
			map[string]string{"word": wordTakenBack, "was": "refused"},
			0,
		},
		{
			"the project vouches for it", "", identity.ProgramVouched, "", "",
			map[string]string{"word": "vouched"},
			0,
		},
		{
			"the project refuses it", "", identity.ProgramRefused, identity.ProgramVouched, "It leaks what it reads.",
			map[string]string{"word": "refused", "was": "vouched", "note": "It leaks what it reads."},
			2,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			word := identity.ProgramWord{TenantID: c.tenantID, ClientID: editor.ClientID, Word: c.word, Note: c.note, SetBy: anna}
			require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error {
				return b.noteWord(ctx, word, c.was, editor, asked)
			}))
			told := endingTaken(t, b)
			require.Len(t, told.events, 1)
			assert.Equal(t, identity.Event{
				ID: told.events[0].ID, ProjectID: identity.ProjectOf(ctx).ID, AtMs: benchAt, Type: eventDecided,
				TenantID: c.tenantID, ClientID: editor.ClientID,
			}, told.events[0])
			require.Len(t, told.lines, 1)
			assert.Equal(t, []string{auditDecided, anna, editor.ClientID, c.tenantID}, []string{
				told.lines[0].EventType, told.lines[0].Actor, told.lines[0].Target, told.lines[0].TenantID,
			})
			c.details["client_id"] = editor.ClientID
			assert.Equal(t, c.details, endingDetails(t, told.lines[0]))

			require.Len(t, told.mails, c.mails)
			for i, mail := range told.mails {
				fields := map[string]string{"program": "Editor", "host": "editor.example.com", "what": c.word}
				if c.note != "" {
					fields["reason"] = c.note
				}
				assert.Equal(t, benchMail{Kind: mailAnswered, About: identity.Told{
					ProjectID: identity.ProjectOf(ctx).ID, EventID: told.events[0].ID, UserID: asked[i].UserID, TenantID: acme, Fields: fields,
				}}, mail)
			}
		})
	}
}

func TestNoteService(t *testing.T) {
	t.Parallel()
	b, ctx := newBench(t)
	anna := identity.NewID()
	ctx = identity.WithCaller(ctx, identity.Caller{UserID: anna})
	service := func(scopes ...string) identity.ResourceServer {
		has := make([]identity.ServiceScope, 0, len(scopes))
		for _, scope := range scopes {
			has = append(has, identity.ServiceScope{Scope: scope, Labels: map[string]string{"en": "Label of " + scope}})
		}
		raw, err := json.Marshal(has)
		require.NoError(t, err)
		return identity.ResourceServer{
			ID: "rs_1", Resource: "https://notes.example.com", Scopes: raw, SecretSHA256: benchDigest("the secret"),
			Name: "Notes", Places: identity.PlacesTenants,
		}
	}
	type change struct{ Field, Was, Now string }
	type details struct {
		What     string   `json:"what"`
		Resource string   `json:"resource"`
		New      []string `json:"scopes_new"`
		Gone     []string `json:"scopes_gone"`
	}
	const at = "https://notes.example.com"
	opened := service("notes:read", "notes:share")
	opened.Name, opened.Places, opened.NonHuman = "Shared notes", identity.PlacesBoth, true
	for _, c := range []struct {
		what    string
		was, is identity.ResourceServer
		says    details
		changes []change
	}{
		{
			serviceRegistered,
			identity.ResourceServer{},
			service("notes:read"),
			details{What: serviceRegistered, Resource: at, New: []string{"notes:read"}},
			[]change{{"name", "", `"Notes"`}, {"non_human", "", "false"}, {"places", "", `"tenants"`}},
		},
		{
			serviceChanged, service("notes:read", "notes:write"), opened,
			details{What: serviceChanged, Resource: at, New: []string{"notes:share"}, Gone: []string{"notes:write"}},
			[]change{{"name", `"Notes"`, `"Shared notes"`}, {"non_human", "false", "true"}, {"places", `"tenants"`, `"both"`}},
		},
		{
			serviceNewSecret, service("notes:read"), service("notes:read"),
			details{What: serviceNewSecret, Resource: at},
			nil,
		},
		{
			serviceRemoved, service("notes:read"),
			identity.ResourceServer{},
			details{What: serviceRemoved, Resource: at, Gone: []string{"notes:read"}},
			[]change{{"name", `"Notes"`, ""}, {"non_human", "false", ""}, {"places", `"tenants"`, ""}},
		},
	} {
		t.Run(c.what, func(t *testing.T) {
			require.NoError(t, b.db.InTx(ctx, func(ctx context.Context) error { return b.noteService(ctx, c.what, c.was, c.is) }))
			told := endingTaken(t, b)
			assert.Empty(t, told.events)
			assert.Empty(t, told.mails)
			require.Len(t, told.lines, 1)
			assert.Equal(t, []string{auditService, anna, "rs_1", ""}, []string{
				told.lines[0].EventType, told.lines[0].Actor, told.lines[0].Target, told.lines[0].TenantID,
			})
			var says details
			require.NoError(t, json.Unmarshal(told.lines[0].Details, &says))
			assert.Equal(t, c.says, says)
			var changed struct {
				Changes []identity.AuditChange `json:"changes"`
			}
			require.NoError(t, json.Unmarshal(told.lines[0].Details, &changed))
			var changes []change
			for _, one := range changed.Changes {
				changes = append(changes, change{one.Field, string(one.Was), string(one.Now)})
			}
			assert.Equal(t, c.changes, changes)
			assert.NotContains(t, string(told.lines[0].Details), "secret_sha256")
		})
	}
	t.Run("scopes that nobody can read", func(t *testing.T) {
		broken := identity.ResourceServer{ID: "rs_1", Resource: at, Scopes: json.RawMessage(`{`)}
		require.Error(t, b.noteService(ctx, serviceChanged, broken, service("notes:read")))
		require.Error(t, b.noteService(ctx, serviceChanged, service("notes:read"), broken))
	})
}
