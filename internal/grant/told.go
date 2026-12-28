package grant

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/refusal"
	"github.com/elloloop/identity/internal/store"
)

// What this package tells people, the product and the audit list.
const (
	mailConnected = "program_connected"
	mailEnded     = "program_ended"
	mailAnswered  = "program_answered"
	mailAsked     = "program_asked"

	eventConnected = "program.connected"
	eventEnded     = "program.ended"
	eventAsked     = "program.asked"
	eventDecided   = "program.decided"

	auditConnected = "program_connected"
	auditEnded     = "program_ended"
	auditRefused   = "program_refused"
	auditDecided   = "program_decided"
	auditMade      = "program_token_made"
	auditReused    = "program_renewal_reused"
	auditService   = "program_service_changed"
)

// What noteService says was done to a service.
const (
	serviceRegistered = "registered"
	serviceChanged    = "changed"
	serviceNewSecret  = "secret_changed"
	serviceRemoved    = "removed"
)

// wordTakenBack stands in the audit list where a company or the project says nothing of a program any more.
const wordTakenBack = "taken_back"

// endedAtOnce is for how many grants the events and lines are written in one statement. A refusal may end thousands, and
// a statement takes only so many values.
const endedAtOnce = 100

// noteConnected writes down that a grant was made, in its transaction: the event, the line of the audit list, the mail
// to every address of the person, and once it is committed the line of the log and the number.
//
// A program trades somebody's yes in a call of its own, and the line names whoever said yes. Nothing of that call stands
// beside them.
func (s *Service) noteConnected(ctx context.Context, g identity.ProgramGrant, p ShownProgram, svc ShownService, as *Actor) error {
	event := eventOf(eventConnected, g)
	if err := s.d.Events.Write(ctx, event); err != nil {
		return fmt.Errorf("writing that a program was connected: %w", err)
	}
	kind, knownBy := auditConnected, p.KnownBy
	if g.ClientID == "" {
		kind, knownBy = auditMade, identity.ProgramByHand
	}
	line, err := lineOf(kind, g, nil)
	if err != nil {
		return err
	}
	by := ctx
	if identity.CallerOf(ctx).UserID != g.UserID {
		by = identity.WithCaller(ctx, identity.Caller{UserID: g.UserID})
	}
	if err := s.d.Events.Audit(by, line); err != nil {
		return fmt.Errorf("writing to the audit list that a program was connected: %w", err)
	}

	fields := programFields(p)
	fields["service"] = cmp.Or(svc.Name, g.Resource)
	if g.EndsAtMs != 0 {
		fields["until"] = strconv.FormatInt(g.EndsAtMs, 10)
	}
	if as != nil {
		fields["as"] = as.Name
	}
	if err := s.d.Teller.Tell(ctx, mailConnected, identity.Told{
		ProjectID: identity.ProjectOf(ctx).ID, EventID: event.ID, UserID: g.UserID, TenantID: g.TenantID, Fields: fields,
	}); err != nil {
		return fmt.Errorf("telling somebody that a program acts for them: %w", err)
	}

	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("program_connected",
			refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.TenantID(g.TenantID), refusal.UserID(g.UserID),
			zap.String("grant_id", g.ID), zap.String("client_id", g.ClientID), zap.String("resource", g.Resource))
		s.d.Meters.Made(ctx, knownBy)
	})
	return nil
}

// noteEnded writes down every grant that ended, in the transaction that ended it. The person is mailed only where
// somebody else or this service ended it: what they ended themselves they know, and what ran out had its end from the
// start.
func (s *Service) noteEnded(ctx context.Context, ended []identity.ProgramGrant, end identity.End, reason string) error {
	if len(ended) == 0 {
		return nil
	}
	events := make([]identity.Event, 0, len(ended))
	for _, g := range ended {
		events = append(events, eventOf(eventEnded, g))
	}
	for some := range slices.Chunk(events, endedAtOnce) {
		if err := s.d.Events.Write(ctx, some...); err != nil {
			return fmt.Errorf("writing that programs were ended: %w", err)
		}
	}
	for some := range slices.Chunk(ended, endedAtOnce) {
		if err := s.auditEnds(ctx, some, end, reason); err != nil {
			return err
		}
	}
	if mailed(end.Why) {
		if err := s.tellEnded(ctx, ended, events, end.Why, reason); err != nil {
			return err
		}
	}

	ids := make([]string, 0, len(ended))
	for _, g := range ended {
		ids = append(ids, g.ID)
	}
	store.After(ctx, func(ctx context.Context) {
		s.worth.forget(ids, s.now())
		observability.LoggerFor(ctx, s.d.Log).Info("program_ended",
			refusal.ProjectID(identity.ProjectOf(ctx).ID), zap.Int("count", len(ids)), zap.String("why", end.Why))
		s.d.Meters.Ended(ctx, end.Why, len(ids))
	})
	return nil
}

// auditEnds writes a line to the audit list for each grant that ended.
func (s *Service) auditEnds(ctx context.Context, ended []identity.ProgramGrant, end identity.End, reason string) error {
	more := map[string]string{"why": end.Why}
	if reason != "" {
		more["reason"] = reason
	}
	caller := identity.CallerOf(ctx)
	var named, unnamed []identity.AuditEvent
	for _, g := range ended {
		line, err := lineOf(auditEnded, g, more)
		if err != nil {
			return err
		}
		if fromElsewhere(caller, g, end.Why) {
			unnamed = append(unnamed, line)
			continue
		}
		line.Actor = end.By
		named = append(named, line)
	}
	if err := s.d.Events.Audit(ctx, named...); err != nil {
		return fmt.Errorf("writing to the audit list that programs were ended: %w", err)
	}
	if err := s.d.Events.Audit(identity.WithCaller(ctx, identity.Caller{}), unnamed...); err != nil {
		return fmt.Errorf("writing to the audit list of another company that programs were ended: %w", err)
	}
	return nil
}

// fromElsewhere says whether a company did not bring about itself that a grant in it ended, and neither did the person
// or the staff. A call at one company may take an address away that people use at another one. That one learns what
// became of the program, and not who called, from where or why.
func fromElsewhere(c identity.Caller, g identity.ProgramGrant, why string) bool {
	switch {
	case g.TenantID == "", g.TenantID == c.Claims.Tenant, why == endedByProject:
		return false
	case c.Staff, c.Operator, c.UserID == "", c.UserID == g.UserID:
		return false
	}
	return true
}

// tellEnded mails the people whose grants ended. Somebody who let one program act in several places gets one mail, with
// the company and the service in it only where they are the same for all. A token that was made by hand is a program of
// its own. events are those of the grants, in the same order.
func (s *Service) tellEnded(ctx context.Context, ended []identity.ProgramGrant, events []identity.Event, why, reason string) error {
	programs, err := s.programsOf(ctx, ended)
	if err != nil {
		return err
	}
	services, err := s.services(ctx)
	if err != nil {
		return err
	}
	names := make(map[string]string, len(services))
	for _, svc := range services {
		names[svc.Resource] = svc.Name
	}

	type one struct{ userID, clientID, byHand string }
	mails := map[one]*identity.Told{}
	var order []*identity.Told
	for i, g := range ended {
		of := one{userID: g.UserID, clientID: g.ClientID}
		p := programs[g.ClientID]
		if g.ClientID == "" {
			of.byHand, p = g.ID, ShownProgram{Name: g.Name, KnownBy: byHuman}
		}
		service := cmp.Or(names[g.Resource], g.Resource)
		mail, there := mails[of]
		if there {
			if mail.TenantID != g.TenantID {
				mail.TenantID = ""
			}
			if mail.Fields["service"] != service {
				delete(mail.Fields, "service")
			}
			continue
		}
		fields := programFields(p)
		fields["service"], fields["why"] = service, why
		if reason != "" {
			fields["reason"] = reason
		}
		mail = &identity.Told{
			ProjectID: identity.ProjectOf(ctx).ID, EventID: events[i].ID, UserID: g.UserID, TenantID: g.TenantID, Fields: fields,
		}
		mails[of], order = mail, append(order, mail)
	}
	for _, mail := range order {
		if err := s.d.Teller.Tell(ctx, mailEnded, *mail); err != nil {
			return fmt.Errorf("telling somebody that a program was ended: %w", err)
		}
	}
	return nil
}

// mailedWhys are the reasons of an end that its person is told by mail. The words of the mail know no other.
var mailedWhys = []string{
	endedByCompany, endedByProject, endedProgramRefused, endedShutOut, endedRenewalReused, endedCodeReused,
	endedServiceRemoved, endedAppRemoved,
}

// mailed says whether the person is told by mail that a grant ended for this reason.
func mailed(why string) bool { return slices.Contains(mailedWhys, why) }

// noteDecided writes down what a person said to a request, once it is committed. A no is in the audit list; a yes is
// there when it becomes a grant.
func (s *Service) noteDecided(ctx context.Context, r identity.ProgramRequest) error {
	if r.Answer == identity.ProgramAnswerNo {
		details, err := json.Marshal(map[string]string{"request_id": r.ID, "client_id": r.ClientID, "resource": r.Resource})
		if err != nil {
			return fmt.Errorf("writing the details of an audit line: %w", err)
		}
		if err := s.d.Events.Audit(ctx, identity.AuditEvent{
			EventType: auditRefused, TenantID: r.TenantID, Target: r.UserID, Success: true, Details: details,
		}); err != nil {
			return fmt.Errorf("writing to the audit list that somebody said no to a program: %w", err)
		}
	}
	store.After(ctx, func(ctx context.Context) {
		observability.LoggerFor(ctx, s.d.Log).Info("program_request_decided",
			refusal.ProjectID(identity.ProjectOf(ctx).ID), refusal.TenantID(r.TenantID), refusal.UserID(r.UserID),
			zap.String("request_id", r.ID), zap.String("client_id", r.ClientID), zap.String("resource", r.Resource),
			zap.String("answer", r.Answer))
		s.d.Meters.Decided(ctx, r.Answer)
	})
	return nil
}

// noteAsked tells a company that somebody asks for a program. Its admins get one mail a day at most, however many
// people ask for however many programs. account is the address by which the company knows who asks. What they wrote is
// not in the mail, as anybody may write anything.
func (s *Service) noteAsked(ctx context.Context, ask identity.ProgramAsk, p ShownProgram, account string) error {
	event := identity.Event{Type: eventAsked, TenantID: ask.TenantID, UserID: ask.UserID, ClientID: ask.ClientID}
	if err := s.d.Events.Write(ctx, event); err != nil {
		return fmt.Errorf("writing that somebody asks for a program: %w", err)
	}
	fields := programFields(p)
	if account != "" {
		fields["account"] = account
	}
	// A second mail about the same event is none, so the company and the day are the event here.
	day := time.UnixMilli(ask.AskedAtMs).UTC().Format(time.DateOnly)
	if err := s.d.Teller.Tell(ctx, mailAsked, identity.Told{
		ProjectID: identity.ProjectOf(ctx).ID, EventID: eventAsked + ":" + ask.TenantID + ":" + day,
		UserID: ask.UserID, TenantID: ask.TenantID, Fields: fields,
	}); err != nil {
		return fmt.Errorf("telling the admins of a company that somebody asks for a program: %w", err)
	}
	return nil
}

// noteWord writes down what a company or the project said of a program, and tells those who asked for it. A word that is
// taken back is no answer, so nobody is told of it. was is the word there was before.
func (s *Service) noteWord(ctx context.Context, word identity.ProgramWord, was string, p ShownProgram, asked []identity.ProgramAsk) error {
	event := identity.Event{ID: identity.NewID(), Type: eventDecided, TenantID: word.TenantID, ClientID: word.ClientID}
	if err := s.d.Events.Write(ctx, event); err != nil {
		return fmt.Errorf("writing what was said of a program: %w", err)
	}
	said := map[string]string{"client_id": word.ClientID, "word": cmp.Or(word.Word, wordTakenBack)}
	if was != "" {
		said["was"] = was
	}
	if word.Note != "" {
		said["note"] = word.Note
	}
	details, err := json.Marshal(said)
	if err != nil {
		return fmt.Errorf("writing the details of an audit line: %w", err)
	}
	if err := s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: auditDecided, TenantID: word.TenantID, Actor: word.SetBy, Target: word.ClientID, Success: true, Details: details,
	}); err != nil {
		return fmt.Errorf("writing to the audit list what was said of a program: %w", err)
	}
	if word.Word != identity.ProgramAllowed && word.Word != identity.ProgramRefused {
		return nil
	}
	for _, ask := range asked {
		fields := programFields(p)
		fields["what"] = word.Word
		if word.Note != "" {
			fields["reason"] = word.Note
		}
		if err := s.d.Teller.Tell(ctx, mailAnswered, identity.Told{
			ProjectID: identity.ProjectOf(ctx).ID, EventID: event.ID, UserID: ask.UserID, TenantID: ask.TenantID, Fields: fields,
		}); err != nil {
			return fmt.Errorf("telling somebody who asked for a program: %w", err)
		}
	}
	return nil
}

// noteService writes down that a service was registered, changed, given a new secret, or removed, and what of it is
// different now. was is empty for one that is new, and is for one that is gone.
func (s *Service) noteService(ctx context.Context, what string, was, is identity.ResourceServer) error {
	before, err := scopeNames(was)
	if err != nil {
		return err
	}
	after, err := scopeNames(is)
	if err != nil {
		return err
	}
	changes, err := identity.ChangesBetween(serviceSays(was), serviceSays(is))
	if err != nil {
		return err
	}
	details, err := json.Marshal(struct {
		What     string                 `json:"what"`
		Resource string                 `json:"resource"`
		New      []string               `json:"scopes_new,omitempty"`
		Gone     []string               `json:"scopes_gone,omitempty"`
		Changes  []identity.AuditChange `json:"changes,omitempty"`
	}{
		What: what, Resource: cmp.Or(is.Resource, was.Resource),
		New: without(after, before), Gone: without(before, after), Changes: changes,
	})
	if err != nil {
		return fmt.Errorf("writing the details of an audit line: %w", err)
	}
	if err := s.d.Events.Audit(ctx, identity.AuditEvent{
		EventType: auditService, Target: cmp.Or(is.ID, was.ID), Success: true, Details: details,
	}); err != nil {
		return fmt.Errorf("writing to the audit list that a service was changed: %w", err)
	}
	return nil
}

// serviceSays is what a service says of itself beside its scopes, named as in the contract, and nothing for one that is
// not there.
func serviceSays(row identity.ResourceServer) map[string]any {
	if row.ID == "" {
		return nil
	}
	return map[string]any{"name": row.Name, "places": row.Places, "non_human": row.NonHuman}
}

// eventOf is an event about a grant, with an id, as a mail names the event it tells of.
func eventOf(kind string, g identity.ProgramGrant) identity.Event {
	return identity.Event{
		ID: identity.NewID(), Type: kind, TenantID: g.TenantID, UserID: g.UserID,
		ClientID: g.ClientID, Resource: g.Resource, GrantID: g.ID,
	}
}

// lineOf is a line of the audit list about a grant: of the person it is of, and in the list of the company it acts in.
func lineOf(kind string, g identity.ProgramGrant, more map[string]string) (identity.AuditEvent, error) {
	said := map[string]string{"grant_id": g.ID, "resource": g.Resource}
	if g.ClientID != "" {
		said["client_id"] = g.ClientID
	}
	if g.ActsAsUserID != "" {
		said["acts_as_user_id"] = g.ActsAsUserID
	}
	maps.Copy(said, more)
	details, err := json.Marshal(said)
	if err != nil {
		return identity.AuditEvent{}, fmt.Errorf("writing the details of an audit line: %w", err)
	}
	return identity.AuditEvent{EventType: kind, TenantID: g.TenantID, Target: g.UserID, Success: true, Details: details}, nil
}

// programFields are the values of a mail that say which program it is about. Only an address proves a host, so a mail
// about any other names none and says so.
func programFields(p ShownProgram) map[string]string {
	fields := map[string]string{"program": cmp.Or(p.Name, p.ClientID)}
	if p.KnownBy == identity.ProgramByAddress && p.Host != "" {
		fields["host"] = p.Host
	}
	return fields
}

// scopeNames are the names of the scopes that a service has.
func scopeNames(row identity.ResourceServer) ([]string, error) {
	scopes, err := readScopes(row.Scopes)
	if err != nil {
		return nil, err
	}
	return scopesOf(service{Scopes: scopes}), nil
}

// without returns those of words that are not among others.
func without(words, others []string) []string {
	var left []string
	for _, word := range words {
		if !slices.Contains(others, word) {
			left = append(left, word)
		}
	}
	return left
}
