package message

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/pkg/email"
)

// How messages that wait are sent.
const (
	relayTakes     = time.Minute      // the most one message waits for the relay, less than leaseFor
	writesFor      = 5 * time.Second  // the most that is waited for what has begun when its caller is gone
	lookForWaiting = 10 * time.Second // how often each project is looked at, asked for or not
	projectsAtOnce = 8
)

// Send hands the project's waiting messages to its relay and says how many it took. It returns when nothing is due,
// or when the relay seems to be down; what is left waits for its next try. While the project has no address to send
// under nothing is claimed, so no try is used up while it changes its relay.
//
// A server that dies between the relay's yes and the row's own sends that message again after the lease, under the
// same id: news may come twice, and is never lost. An error is only what the database says. A relay's refusal is a
// count and a log line.
func (s *Service) Send(ctx context.Context) (sent int, err error) {
	address, _, err := s.InUse(ctx)
	if err != nil {
		return 0, err
	}
	if address == "" {
		return 0, nil
	}
	failed := 0 // in a row
	for ctx.Err() == nil {
		// Until the relay took one, it gets no more than the failures that say it is down.
		limit := givesUpAfter - failed
		if sent > 0 && failed == 0 {
			limit = atOnce
		}
		now := s.now()
		claimed, err := s.Outgoing.Claim(ctx, identity.ProjectOf(ctx).ID, now, now+leaseFor.Milliseconds(), limit)
		if err != nil {
			return sent, fmt.Errorf("claiming messages to send: %w", err)
		}
		results, err := s.sendAll(ctx, claimed)
		for _, r := range results {
			switch r {
			case taken:
				sent, failed = sent+1, 0
			case dropped:
				failed = 0
			case waits:
				failed++
			}
		}
		if err != nil || len(claimed) < limit || failed >= givesUpAfter {
			return sent, err
		}
	}
	return sent, nil
}

// What became of one message that was claimed.
type result int

const (
	taken   result = iota // the relay has it
	dropped               // it will not be sent
	waits                 // it is tried again later
)

// sendAll sends what was claimed, all of it at once, and returns what became of each in the order they were done.
// Where ctx ends meanwhile, what has begun has writesFor to be done.
func (s *Service) sendAll(ctx context.Context, claimed []identity.Outgoing) ([]result, error) {
	begun, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	defer context.AfterFunc(ctx, func() { time.AfterFunc(writesFor, stop) })()

	type done struct {
		result result
		err    error
	}
	all := make(chan done, len(claimed))
	for _, m := range claimed {
		go func() {
			r, err := s.sendSafely(begun, m)
			all <- done{r, err}
		}()
	}
	var (
		results []result
		failed  []error
	)
	for range claimed {
		d := <-all
		results = append(results, d.result)
		failed = append(failed, d.err)
	}
	return results, errors.Join(failed...)
}

// sendSafely is sendOne for a server that goes on when one message cannot be drawn or sent without a panic.
func (s *Service) sendSafely(ctx context.Context, m identity.Outgoing) (r result, err error) {
	defer func() {
		if p := recover(); p != nil {
			s.logOf(ctx, m).Error("message_send_panic", zap.String("panic", scrub(fmt.Sprint(p))), zap.ByteString("stack", debug.Stack()))
			r, err = waits, s.tryLater(ctx, m)
		}
	}()
	return s.sendOne(ctx, m)
}

// logOf names a message in a log line. It never says whose address it goes to.
func (s *Service) logOf(ctx context.Context, m identity.Outgoing) *zap.Logger {
	return observability.LoggerFor(ctx, s.Log).With(zap.String("project_id", m.ProjectID), zap.String("message_id", m.ID),
		zap.String("kind", m.Kind), zap.String("event_id", m.EventID), zap.Int32("try", m.Tries))
}

// sendOne draws one claimed message in its reader's language as it is now, and hands it to the relay.
func (s *Service) sendOne(ctx context.Context, m identity.Outgoing) (result, error) {
	log, project := s.logOf(ctx, m), identity.ProjectOf(ctx)
	address, whose, err := s.InUse(ctx)
	if err != nil {
		return waits, err
	}

	why, err := s.unwanted(ctx, project, m)
	if err != nil {
		return waits, err
	}
	if why != "" {
		log.Info("message_dropped", zap.String("why", why))
		return dropped, s.drop(ctx, project, m, whose)
	}
	if address == "" {
		log.Info("message_without_sender")
		return waits, s.tryLater(ctx, m)
	}

	// The sender is the one in use now, and not the one there was when the news was written.
	m.SentFrom = address
	d, err := s.Words.Draw(ctx, m, nil)
	if err == nil && d.From == "" {
		err = errors.New("it leaves under no address")
	}
	if err != nil {
		log.Error("message_not_drawn", zap.String("said", said(err, nil)))
		return waits, s.tryLater(ctx, m)
	}

	err = s.hand(under(ctx, whose), letter(m, d))
	switch {
	case err == nil:
		s.Meters.sent(ctx, project, m.Kind, whose)
		writing, done := toWrite(ctx)
		defer done()
		if err := s.Outgoing.Sent(writing, project.ID, m.ID, s.now(), d.From, d.Language); err != nil {
			return taken, fmt.Errorf("writing that a message went: %w", err)
		}
		return taken, nil
	case errors.Is(err, email.ErrNoMailbox):
		if err := s.dropNoMailbox(ctx, m, said(err, nil)); err != nil {
			return dropped, err
		}
		log.Info("message_dropped", zap.String("why", "no_mailbox"))
		s.Meters.dropped(ctx, project, m.Kind, whose)
		return dropped, nil
	case errors.Is(err, email.ErrInvalidMessage):
		// It would be refused each time.
		log.Error("message_invalid", zap.String("said", said(err, nil)))
		return dropped, s.drop(ctx, project, m, whose)
	default:
		log.Warn("message_refused_by_relay", zap.String("said", said(err, nil)))
		return waits, s.tryLater(ctx, m)
	}
}

// unwanted says why a message that waits is not to be sent any more, or empty where it is. When somebody signed in
// last is read only where they marked mail as unwanted, as it decides nothing else.
func (s *Service) unwanted(ctx context.Context, project identity.Project, m identity.Outgoing) (why string, err error) {
	kind, listed := identity.Kinds[m.Kind]
	if !listed {
		return "unlisted", nil
	}
	if stopped(m.Kind, kind, project.Look) {
		return "stopped", nil
	}
	_, bad, err := s.knownAgainst(ctx, m.ToAddress)
	if err != nil {
		return "", err
	}
	var lastSignIn int64
	if bad != nil && bad.Reason == Complained && m.UserID != "" {
		if lastSignIn, err = s.Recipients.LastSignIn(ctx, project.ID, m.UserID); err != nil {
			return "", fmt.Errorf("reading when somebody signed in last: %w", err)
		}
	}
	if ok, _ := goes(kind, bad, lastSignIn, s.now()); !ok {
		return bad.Reason, nil
	}
	return "", nil
}

// hand gives one message to the relay and waits for its answer.
func (s *Service) hand(ctx context.Context, m email.Message) error {
	ctx, cancel := context.WithTimeout(ctx, relayTakes)
	defer cancel()
	return s.Mail.Send(ctx, m)
}

// tryLater lets a message wait for its next try.
func (s *Service) tryLater(ctx context.Context, m identity.Outgoing) error {
	writing, done := toWrite(ctx)
	defer done()
	err := s.Outgoing.Later(writing, m.ProjectID, m.ID, s.now()+waitAfter(m.Tries).Milliseconds())
	if err != nil {
		return fmt.Errorf("writing when a message is tried again: %w", err)
	}
	return nil
}

// drop deletes a message that is not sent any more, and counts it.
func (s *Service) drop(ctx context.Context, project identity.Project, m identity.Outgoing, whose string) error {
	writing, done := toWrite(ctx)
	defer done()
	if err := s.Outgoing.Drop(writing, project.ID, m.ID); err != nil {
		return fmt.Errorf("deleting a message that is not sent: %w", err)
	}
	s.Meters.dropped(ctx, project, m.Kind, whose)
	return nil
}

// dropNoMailbox deletes a message to a mailbox that does not exist and keeps that it does not, both or neither.
func (s *Service) dropNoMailbox(ctx context.Context, m identity.Outgoing, words string) error {
	writing, done := toWrite(ctx)
	defer done()
	return s.DB.InTx(writing, func(ctx context.Context) error {
		if _, err := s.cannotReach(ctx, m, Bounced, words); err != nil {
			return err
		}
		if err := s.Outgoing.Drop(ctx, m.ProjectID, m.ID); err != nil {
			return fmt.Errorf("deleting a message that is not sent: %w", err)
		}
		return nil
	})
}

// letter puts what was drawn into the envelope the relay gets. The id goes with it, so that the relay names it when
// the mail comes back. No message of this service is one of a list, so it names no way to leave one.
func letter(m identity.Outgoing, d identity.Drawn) email.Message {
	return email.Message{
		ID: m.ID, Kind: m.Kind, Language: d.Language,
		To: m.ToAddress, From: d.From, ReplyTo: d.ReplyTo,
		Subject: d.Subject, Text: d.Text, HTML: d.HTML,
	}
}

// Run sends what waits until ctx ends: at once for a project where something was just written, and every few seconds
// for all of them, which finds what another server left behind and what waited for its next try. It returns when the
// last project it sends for is done.
//
// Any number of servers may run it, as the rows are shared out by the claim.
func (s *Service) Run(ctx context.Context) error {
	r := &rounds{service: s, room: make(chan struct{}, projectsAtOnce), under: map[string]bool{}}
	var asking sync.WaitGroup
	asking.Go(func() { r.asWritten(ctx) })
	asking.Go(func() { r.asTimePasses(ctx) })
	asking.Wait()
	r.running.Wait()
	return nil
}

// rounds are the projects one Run sends for. Each has a goroutine of its own while it does, and no project has two.
type rounds struct {
	service *Service
	room    chan struct{} // holds one for each project that is being sent for
	running sync.WaitGroup

	mu    sync.Mutex
	under map[string]bool // the projects that wait or are being sent for; true is one that was asked for again since
}

// asWritten sends for each project where something was just written.
func (r *rounds) asWritten(ctx context.Context) {
	for {
		select {
		case projectID := <-r.service.due:
			r.begin(ctx, projectID)
		case <-ctx.Done():
			return
		}
	}
}

// asTimePasses sends for every live project, now and then every lookForWaiting.
func (r *rounds) asTimePasses(ctx context.Context) {
	tick := time.NewTicker(lookForWaiting)
	defer tick.Stop()
	for {
		r.beginAll(ctx)
		select {
		case <-tick.C:
		case <-ctx.Done():
			return
		}
	}
}

func (r *rounds) beginAll(ctx context.Context) {
	log := observability.LoggerFor(ctx, r.service.Log)
	defer func() {
		if p := recover(); p != nil {
			log.Error("message_projects_panic", zap.String("panic", scrub(fmt.Sprint(p))), zap.ByteString("stack", debug.Stack()))
		}
	}()
	err := r.service.Projects.Each(ctx, func(project context.Context) error {
		r.begin(ctx, identity.ProjectOf(project).ID)
		return nil
	})
	if err != nil && !ended(ctx, err) {
		log.Error("message_projects_unread", zap.Error(err))
	}
}

// begin sends for a project in a goroutine of its own, once there is room for it. A project that is being sent for is
// sent for once more after that: what was just written there may have come after the last claim.
func (r *rounds) begin(ctx context.Context, projectID string) {
	if !r.enter(projectID) {
		return
	}
	select {
	case r.room <- struct{}{}:
	case <-ctx.Done():
		return
	}
	r.running.Go(func() {
		defer func() { <-r.room }()
		for {
			r.service.sendFor(ctx, projectID)
			if ctx.Err() != nil || !r.again(projectID) {
				return
			}
		}
	})
}

// enter says whether a project is to be sent for now, and otherwise notes that it was asked for again.
func (r *rounds) enter(projectID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, under := r.under[projectID]; under {
		r.under[projectID] = true
		return false
	}
	r.under[projectID] = false
	return true
}

// again says whether a project was asked for while it was being sent for. Where it was not it leaves, so that the next
// time it is asked for it is sent for.
func (r *rounds) again(projectID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.under[projectID] {
		delete(r.under, projectID)
		return false
	}
	r.under[projectID] = false
	return true
}

// sendFor sends what waits in one project and reports how long the oldest has waited. What goes wrong is a log line,
// as the project is looked at again soon.
func (s *Service) sendFor(ctx context.Context, projectID string) {
	log := observability.LoggerFor(ctx, s.Log).With(zap.String("project_id", projectID))
	defer func() {
		if p := recover(); p != nil {
			log.Error("messages_panic", zap.String("panic", scrub(fmt.Sprint(p))), zap.ByteString("stack", debug.Stack()))
		}
	}()
	if err := s.sendIn(ctx, projectID); err != nil && !ended(ctx, err) {
		log.Error("messages_not_sent", zap.Error(err))
	}
}

func (s *Service) sendIn(ctx context.Context, projectID string) error {
	ctx, err := s.Projects.With(ctx, projectID)
	if err != nil {
		return fmt.Errorf("reading the project of a message: %w", err)
	}
	if _, err := s.Send(ctx); err != nil {
		return err
	}
	oldest, err := s.Outgoing.OldestWaiting(ctx, projectID)
	if err != nil {
		return fmt.Errorf("reading how long messages have waited: %w", err)
	}
	s.Meters.waiting(ctx, projectID, oldest, time.UnixMilli(s.now()))
	return nil
}

// ended says whether an error is only that ctx has ended, which is how a server stops and no fault.
func ended(ctx context.Context, err error) bool {
	return ctx.Err() != nil && errors.Is(err, ctx.Err())
}

// wake asks Run to send for a project now. It never waits: with the queue full the next look at every project finds
// the rows.
func (s *Service) wake(projectID string) {
	select {
	case s.due <- projectID:
	default:
	}
}

// SweepOutgoing deletes messages that were sent 30 days ago, and those that no relay took in seven days. The second
// is somebody who was not told, so each is an error line. The number is both together.
func (s *Service) SweepOutgoing(ctx context.Context) (int, error) {
	project, now, swept := identity.ProjectOf(ctx), s.now(), 0
	for {
		n, err := s.Outgoing.DeleteSent(ctx, project.ID, now-keepSentFor.Milliseconds(), sweepAtOnce)
		if err != nil {
			return swept, fmt.Errorf("deleting messages that were sent long ago: %w", err)
		}
		swept += n
		if n < sweepAtOnce {
			break
		}
	}
	// Whose address they would have left under is read first: once they are deleted, nothing may stop the count.
	_, whose, err := s.InUse(ctx)
	if err != nil {
		return swept, err
	}
	lost, err := s.Outgoing.DeleteWaiting(ctx, project.ID, now-giveUpAfter.Milliseconds())
	if err != nil {
		return swept, fmt.Errorf("deleting messages that nobody took: %w", err)
	}
	for _, m := range lost {
		s.logOf(ctx, m).Error("message_not_told", zap.String("user_id", m.UserID), zap.String("tenant_id", m.TenantID))
		s.Meters.lost(ctx, project, m.Kind, whose)
	}
	return swept + len(lost), nil
}
