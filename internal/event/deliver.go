package event

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/events"
)

const (
	// leaseMs is how long a try has until another server may take the same delivery. It is longer than any call to a
	// listener may last.
	leaseMs = 60_000
	// longestWaitMs is the longest wait between two tries, whatever the settings say.
	longestWaitMs = int64(time.Hour / time.Millisecond)
	dayMs         = int64(24 * time.Hour / time.Millisecond)
	// sweepAtOnce is how many rows one statement of a sweep deletes, so none holds many rows for long.
	sweepAtOnce = 1000
)

// Run sends what waits until ctx ends. It is started once in each server.
//
// What this server wrote is sent at once. Every EveryMs all projects are looked at, which finds what another server
// left behind, what waited for its next try, and what found no room in wake. When ctx ends it finishes what it is
// sending, takes nothing new and returns. A server that sends nothing looks for nothing, and need not say how often.
func (s *Service) Run(ctx context.Context) {
	if !s.sending.On {
		<-ctx.Done()
		return
	}
	r := &rounds{s: s, of: map[string]*round{}}
	defer r.under.Wait()
	r.under.Go(func() { r.lookAtAll(ctx) })
	for {
		select {
		case <-ctx.Done():
			return
		case projectID := <-s.wake:
			r.lookAt(ctx, projectID)
		}
	}
}

// Drain sends until nothing is due, and says how many deliveries still wait: for a listener that refuses, or because
// ctx ended first. It does not wait for a later try. A program that has the service inside it calls it before it ends.
func (s *Service) Drain(ctx context.Context) (left int, err error) {
	var errs []error
	of := map[string]*answers{}
	for sent := 1; sent > 0; {
		sent = 0
		errs = append(errs, s.projects.Each(ctx, func(ctx context.Context) error {
			projectID := identity.ProjectOf(ctx).ID
			if of[projectID] == nil {
				of[projectID] = newAnswers()
			}
			n, err := s.deliver(ctx, of[projectID])
			sent += n
			return err
		}))
	}
	errs = append(errs, s.projects.Each(context.WithoutCancel(ctx), func(ctx context.Context) error {
		n, err := s.deliveries.Waiting(ctx)
		if err != nil {
			return fmt.Errorf("count the events that wait: %w", err)
		}
		left += n
		return nil
	}))
	return left, errors.Join(errs...)
}

// Deliver sends what is due in the project of the context, AtOnce at most, and says how many it took up. It returns
// once each was taken or has its next try set, also when ctx ends meanwhile.
func (s *Service) Deliver(ctx context.Context) (int, error) { return s.deliver(ctx, newAnswers()) }

func (s *Service) deliver(ctx context.Context, a *answers) (int, error) {
	due, err := s.claim(ctx)
	if err != nil || len(due) == 0 {
		return 0, err
	}
	return len(due), s.sendAll(context.WithoutCancel(ctx), due, a)
}

// claim takes what is due, so that no other server tries the same meanwhile. It takes no more than is sent at once:
// each is sent as soon as it is taken, and its try is over before its lease is.
func (s *Service) claim(ctx context.Context) ([]store.DueDelivery, error) {
	if !s.sending.On {
		return nil, nil
	}
	now := s.now()
	due, err := s.deliveries.Claim(ctx, now, now+leaseMs, s.sending.AtOnce)
	if err != nil {
		return nil, fmt.Errorf("take the events that are due: %w", err)
	}
	return due, nil
}

// sendAll sends deliveries that were claimed side by side, outside any transaction. It returns when all are over.
func (s *Service) sendAll(ctx context.Context, due []store.DueDelivery, a *answers) error {
	waiting := map[string][]store.DueDelivery{}
	for _, d := range due {
		waiting[d.SubscriptionID] = append(waiting[d.SubscriptionID], d)
	}
	ids := slices.Collect(maps.Keys(waiting))
	listeners, err := s.listeners.Some(ctx, ids)
	if err != nil {
		return fmt.Errorf("read the listeners of the events that are due: %w", err)
	}
	return sideBySide(ids, func(id string) error {
		to, there := listeners[id]
		if !there {
			return s.dropAll(ctx, id)
		}
		return s.sendTo(ctx, to, waiting[id], a)
	})
}

// dropAll deletes what waits for a listener that was deleted since.
func (s *Service) dropAll(ctx context.Context, id string) error {
	n, err := s.deliveries.Drop(ctx, id)
	if err != nil {
		return fmt.Errorf("drop the events of the deleted listener %s: %w", id, err)
	}
	observability.LoggerFor(ctx, s.log).Info("events_delivery_dropped",
		zap.String("project_id", identity.ProjectOf(ctx).ID), zap.String("subscription_id", id), zap.Int("deliveries", n))
	return nil
}

// sendTo sends one listener what is due for it. A listener that others would wait for is not called: all that is due
// for it is put off until it may be, so its events are not taken up in front of everybody else's again and again.
func (s *Service) sendTo(ctx context.Context, to store.WebhookSubscription, due []store.DueDelivery, a *answers) error {
	now := s.now()
	if untilMs, may := a.ask(to.ID, now, s.sending); !may {
		if err := s.deliveries.PutOff(ctx, to.ID, now, untilMs); err != nil {
			return fmt.Errorf("put off the events of the listener %s: %w", to.ID, err)
		}
		return sideBySide(due, func(d store.DueDelivery) error { return s.again(ctx, d, untilMs) })
	}
	var answered atomic.Bool
	err := sideBySide(due, func(d store.DueDelivery) error {
		failure := s.send(ctx, d, to)
		if !timedOut(failure) {
			answered.Store(true)
		}
		return s.mark(ctx, d, failure)
	})
	a.heard(to.ID, answered.Load(), s.now(), s.sending)
	return err
}

// mark keeps how a try ended: taken, or failed with what the next one waits for. It is never given up, as the listener
// is the project's to mend or to delete.
func (s *Service) mark(ctx context.Context, d store.DueDelivery, failure error) error {
	log := observability.LoggerFor(ctx, s.log).With(
		zap.String("project_id", identity.ProjectOf(ctx).ID),
		zap.String("event_id", d.EventID),
		zap.String("subscription_id", d.SubscriptionID),
		zap.Int32("tries", d.Tries),
	)
	if failure != nil {
		log.Warn("events_delivery_failed", zap.Error(failure))
		return s.again(ctx, d, s.now()+waitAfter(d.Tries, s.sending.FirstWaitMs, s.sending.LongestWaitMs))
	}
	if err := s.deliveries.Taken(ctx, d.EventID, d.SubscriptionID, s.now()); err != nil {
		return fmt.Errorf("mark event %s as taken by %s: %w", d.EventID, d.SubscriptionID, err)
	}
	if d.Tries > 1 {
		log.Info("events_delivery_taken")
	}
	return nil
}

func (s *Service) again(ctx context.Context, d store.DueDelivery, atMs int64) error {
	if err := s.deliveries.Again(ctx, d, atMs); err != nil {
		return fmt.Errorf("set the next try of event %s for %s: %w", d.EventID, d.SubscriptionID, err)
	}
	return nil
}

// send makes one try. The body is the payload exactly as the row has it, signed with the secret the listener has now.
// Any answer from 200 to 299 is taken.
func (s *Service) send(ctx context.Context, d store.DueDelivery, to store.WebhookSubscription) error {
	projectID := identity.ProjectOf(ctx).ID
	secret, err := s.seals.OpenRecordSecret(projectID, bindingOf(to.ID), to.SecretEnc)
	if err != nil {
		return fmt.Errorf("open the listener's signing secret: %w", err)
	}
	return s.sender.Deliver(ctx,
		&events.Delivery{EventID: d.EventID, ProjectID: projectID, SubscriptionID: to.ID, Payload: d.Payload},
		events.Subscription{ID: to.ID, ProjectID: projectID, URL: to.URL, Secret: secret})
}

// timedOut says whether a try ended because the listener did not answer in time.
func timedOut(failure error) bool {
	var timeout net.Error
	return errors.As(failure, &timeout) && timeout.Timeout()
}

// waitAfter is how long to wait after so many tries that failed: firstMs, and twice as long each time, up to longestMs
// and an hour at most.
func waitAfter(tries int32, firstMs, longestMs int64) int64 {
	longest := min(longestMs, longestWaitMs)
	wait := min(firstMs, longest)
	for ; tries > 1 && wait < longest; tries-- {
		wait = min(2*wait, longest)
	}
	return wait
}

// Waiting says since when the oldest event of the project of the context waits, 0 for none, and puts its age into the
// numbers.
func (s *Service) Waiting(ctx context.Context) (int64, error) {
	oldestMs, err := s.deliveries.Oldest(ctx)
	if err != nil {
		return 0, fmt.Errorf("read since when the oldest event waits: %w", err)
	}
	var age time.Duration
	if oldestMs > 0 {
		// The clock of the server that wrote it may be ahead of this one's.
		age = time.Duration(max(0, s.now()-oldestMs)) * time.Millisecond
	}
	s.meters.Oldest(ctx, identity.ProjectOf(ctx).ID, age.Seconds())
	return oldestMs, nil
}

// SweepEvents deletes what listeners took longer ago than the project keeps events. What still waits stays, however
// old it is.
func (s *Service) SweepEvents(ctx context.Context) (int, error) {
	before := s.now() - int64(identity.ProjectOf(ctx).Ways.Times.EventsKeptDays)*dayMs
	return sweep("taken events", func() (int, error) { return s.deliveries.DeleteTaken(ctx, before, sweepAtOnce) })
}

// SweepRequests deletes the answers of calls that may no longer be repeated.
func (s *Service) SweepRequests(ctx context.Context) (int, error) {
	before := s.now() - identity.ProjectOf(ctx).Ways.Times.RequestKeptSeconds*1000
	return sweep("old requests", func() (int, error) { return s.requests.DeleteBefore(ctx, before, sweepAtOnce) })
}

// SweepAudit deletes lines of the audit list older than the project keeps them. A project that keeps them 0 days keeps
// them for good.
func (s *Service) SweepAudit(ctx context.Context) (int, error) {
	days := identity.ProjectOf(ctx).Ways.Times.AuditKeptDays
	if days == 0 {
		return 0, nil
	}
	before := s.now() - int64(days)*dayMs
	return sweep("old audit events", func() (int, error) { return s.audits.DeleteBefore(ctx, before, sweepAtOnce) })
}

// sweep deletes lot after lot of what, each in a statement of its own, until one is not full. It says how many went.
func sweep(what string, lot func() (int, error)) (int, error) {
	for all := 0; ; {
		n, err := lot()
		all += n
		if err != nil {
			return all, fmt.Errorf("delete %s: %w", what, err)
		}
		if n < sweepAtOnce {
			return all, nil
		}
	}
}

// sideBySide calls do for each of list at once, and returns their errors joined when all are over.
func sideBySide[T any](list []T, do func(T) error) error {
	errs := make([]error, len(list))
	var under sync.WaitGroup
	for i, one := range list {
		under.Go(func() { errs[i] = do(one) })
	}
	under.Wait()
	return errors.Join(errs...)
}
