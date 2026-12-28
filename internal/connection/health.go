package connection

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
)

// Why a connection does not work.
const (
	whyCredentials = "credentials" // the provider turned this server's client id or secret down
	whyCertificate = "certificate" // the last certificate of a SAML provider has ended
	whyUnreachable = "unreachable" // the provider's description or keys cannot be read
	whyMetadata    = "metadata"    // what is at the metadata's address is no longer this provider's
)

// The waits of this file.
const (
	hourMs = 3_600_000
	dayMs  = 24 * hourMs
	// everyMinute is how often the last use of a connection is written at most.
	everyMinute = 60_000
	// unreachableForMs is how long a provider may be away before anybody is told: most come back by themselves.
	unreachableForMs = hourMs
	// tellAgainAfterMs is how long the same fault may last before it is told once more.
	tellAgainAfterMs = 7 * dayMs
	// lookFor is how long the look at one provider may take.
	lookFor = 10 * time.Second
	// looksAtOnce is how many providers are asked at the same time.
	looksAtOnce = 8
)

// certificateSteps are the days before a certificate's end at which a company is told, from the last to the first.
var certificateSteps = []int{1, 7, 30}

// judge decides what to remember about a connection after it was looked at, and whether to tell anybody. changed says
// whether that must be written, so that a fault that goes on costs no write for each sign-in it stops.
func judge(before Health, why string, nowMs int64) (after Health, tell, changed bool) {
	after = before
	if why == "" {
		after = Health{CertDays: before.CertDays}
		return after, false, after != before
	}
	if why != before.Why {
		after = Health{Why: why, SinceMs: nowMs, CertDays: before.CertDays}
	}
	if after.ToldAtMs == 0 {
		tell = why != whyUnreachable || nowMs-after.SinceMs >= unreachableForMs
	} else {
		tell = nowMs-after.ToldAtMs >= tellAgainAfterMs
	}
	if tell {
		after.ToldAtMs = nowMs
	}
	return after, tell, after != before
}

// certificateWarning says whether a company is to be told now that its provider's last certificate ends, and in how
// many days. told is the step it was told at last, and step the one to remember. A step of 0 forgets what was told: of
// a certificate that has a successor by now, or of one that has ended, which judge speaks of.
func certificateWarning(endsAtMs, nowMs int64, told int) (step, daysLeft int, warn bool) {
	if endsAtMs <= nowMs {
		return 0, 0, false
	}
	daysLeft = int((endsAtMs - nowMs + dayMs - 1) / dayMs)
	for _, step := range certificateSteps {
		if daysLeft <= step {
			return step, daysLeft, told == 0 || told > step
		}
	}
	return 0, daysLeft, false
}

// news is what is to be done after a connection was judged. EndsInDays is 0 where no end is to be told.
type news struct {
	Changed    bool
	Failing    bool
	EndsInDays int
}

// broke notes that a sign-in just failed because of the connection itself, and tells the company at once where that
// is certain. It never fails the sign-in further: what the person is told is the caller's. Whoever tries a draft sees
// for themselves that it does not work.
//
// unseen says that the fault is in what only a sign-in asks of a provider, such as the swap of a code.
func (s *Service) broke(ctx context.Context, conn identity.SignInConnection, why string, unseen bool) {
	if conn.State != StateOn {
		return
	}
	s.noteHealth(ctx, conn, func(set *Settings) (n news) {
		set.Health, n.Failing, n.Changed = judge(set.Health, why, s.now())
		if unseen && !set.Health.Unseen {
			set.Health.Unseen, n.Changed = true, true
		}
		return n
	})
}

// works forgets a fault, once somebody came in through the connection again. Nobody is told that it works: they see
// it. A sign-in through SAML asks nothing of the address its metadata is read from, so a fault of that stays until the
// next look.
func (s *Service) works(ctx context.Context, conn identity.SignInConnection) {
	if conn.State != StateOn {
		return
	}
	s.noteHealth(ctx, conn, func(set *Settings) (n news) {
		if set.SAML == nil || set.Health.Why == whyCertificate {
			set.Health, _, n.Changed = judge(set.Health, "", s.now())
		}
		return n
	})
}

// noteHealth is learnHealth for a sign-in, whose outcome a note that cannot be written does not change.
func (s *Service) noteHealth(ctx context.Context, conn identity.SignInConnection, judged func(*Settings) news) {
	set, err := readSettings(conn)
	if err == nil && judged(&set).Changed {
		err = s.learnHealth(ctx, conn, judged)
	}
	if err != nil {
		s.logOf(ctx, conn).Error("connection_not_noted", zap.Error(err))
	}
}

// learnHealth writes what this server found out about a connection, and tells the company where there is something to tell.
//
// judged runs on the settings that stand under the lock. Of two that found the same at once, the second sees what the
// first wrote, so a company is told once. A connection that was changed or turned off since it was looked at is left
// alone: what was found is not about what it is now.
func (s *Service) learnHealth(ctx context.Context, conn identity.SignInConnection, judged func(*Settings) news) error {
	return s.deps.DB.InTx(ctx, func(ctx context.Context) error {
		rows, err := s.deps.Connections.Lock(ctx, conn.TenantID)
		if err != nil {
			return fmt.Errorf("holding the connections of a company: %w", err)
		}
		now := connectionIn(rows, conn.ID)
		if now == nil || now.State != StateOn || now.Version != conn.Version {
			return nil
		}
		set, err := readSettings(*now)
		if err != nil {
			return err
		}
		before := set.Health
		found := judged(&set)
		if !found.Changed {
			return nil
		}
		row, err := set.row()
		if err != nil {
			return fmt.Errorf("writing the settings of connection %s: %w", now.ID, err)
		}
		// The row is locked at this version, so it is there.
		if _, err := s.deps.Connections.Keep(ctx, now.ID, now.Version, row); err != nil {
			return fmt.Errorf("keeping what was found of a connection: %w", err)
		}
		if before.Why != "" && set.Health.Why == "" {
			store.After(ctx, func(ctx context.Context) {
				s.logOf(ctx, *now).Info("connection_works_again", zap.String("why", before.Why), zap.Int64("since_ms", before.SinceMs))
			})
		}
		return s.tellLearned(ctx, *now, set.Health.Why, found)
	})
}

// tellLearned writes the events of what was found, in the caller's transaction.
func (s *Service) tellLearned(ctx context.Context, conn identity.SignInConnection, why string, found news) error {
	if found.Failing {
		if err := s.tellFailing(ctx, conn, why); err != nil {
			return err
		}
	}
	if found.EndsInDays == 0 {
		return nil
	}
	err := s.deps.Events.Write(ctx, identity.Event{Type: "sign_in.ending", TenantID: conn.TenantID, Count: found.EndsInDays})
	if err != nil {
		return fmt.Errorf("telling a company that its provider's certificate ends: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		s.logOf(ctx, conn).Info("connection_certificate_ends", zap.Int("days", found.EndsInDays))
	})
	return nil
}

// tellFailing writes that a company's sign-in does not work, which tells its owners and admins. They are told by mail,
// and not through the sign-in that is broken.
func (s *Service) tellFailing(ctx context.Context, conn identity.SignInConnection, why string) error {
	if err := s.deps.Events.Write(ctx, identity.Event{Type: "sign_in.failing", TenantID: conn.TenantID}); err != nil {
		return fmt.Errorf("telling a company that its sign-in does not work: %w", err)
	}
	store.After(ctx, func(ctx context.Context) {
		s.logOf(ctx, conn).Warn("connection_failing", zap.String("why", why))
	})
	return nil
}

// SweepConnections looks at every connection of the project that is on: whether its provider answers, whether its
// metadata changed, and when its certificate ends. Its answer is how many it found not working. It runs once an hour.
//
// One that fails does not stop the others, and is looked at again an hour later.
func (s *Service) SweepConnections(ctx context.Context) (int, error) {
	conns, err := s.deps.Connections.On(ctx)
	if err != nil {
		return 0, fmt.Errorf("reading the connections that are on: %w", err)
	}
	var (
		looks  sync.WaitGroup
		slots  = make(chan struct{}, looksAtOnce)
		broken = make([]bool, len(conns))
		errs   = make([]error, len(conns))
	)
	for i, conn := range conns {
		slots <- struct{}{}
		looks.Go(func() {
			defer func() { <-slots }()
			broken[i], errs[i] = s.lookAfter(ctx, conn)
		})
	}
	looks.Wait()

	count := 0
	for _, is := range broken {
		if is {
			count++
		}
	}
	return count, errors.Join(errs...)
}

// lookAfter looks at one connection, writes what is new, and says whether it does not work.
func (s *Service) lookAfter(ctx context.Context, conn identity.SignInConnection) (broken bool, err error) {
	set, err := readSettings(conn)
	if err != nil {
		return false, err
	}
	looking, done := context.WithTimeout(ctx, lookFor)
	defer done()
	found, err := s.look(looking, set)
	if err != nil {
		return false, fmt.Errorf("looking at connection %s: %w", conn.ID, err)
	}
	// Where this server is itself being stopped, a provider that did not answer in time is not away.
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("looking at connection %s: %w", conn.ID, err)
	}

	judged := func(set *Settings) news { return found.judged(set, s.now()) }
	if !judged(&set).Changed {
		return set.Health.Why != "", nil
	}
	return set.Health.Why != "", s.learnHealth(ctx, conn, judged)
}

// looked is what a look at a provider found. Read is the metadata that takes the place of what is in use, or nil.
// EndsAtMs is when the last certificate ends, and 0 for a provider that has none.
type looked struct {
	Why      string
	Read     *SAMLSettings
	EndsAtMs int64
}

// judged puts what was found into the settings of a connection and says what that calls for.
func (l looked) judged(set *Settings, nowMs int64) news {
	why := l.Why
	if why == "" && set.Health.Unseen {
		// Whether a provider swaps codes, and takes this server's credentials, cannot be asked without a person. Only
		// somebody who comes in shows it.
		why = set.Health.Why
	}
	var n news
	set.Health, n.Failing, n.Changed = judge(set.Health, why, nowMs)
	if l.Read != nil && l.Read.MetadataXML != set.SAML.MetadataXML {
		set.SAML, n.Changed = l.Read, true
	}
	step, daysLeft, warn := certificateWarning(l.EndsAtMs, nowMs, set.Health.CertDays)
	if step != set.Health.CertDays {
		set.Health.CertDays, n.Changed = step, true
	}
	if warn {
		n.EndsInDays = daysLeft
	}
	return n
}

// look asks a provider whether it is there, and reads SAML metadata again where the company gave its address. It
// writes nothing.
func (s *Service) look(ctx context.Context, set Settings) (looked, error) {
	var found looked
	if set.OIDC != nil {
		if s.deps.Issuers.Reach(ctx, issuerToRead(*set.OIDC)) != nil {
			found.Why = whyUnreachable
		}
		return found, nil
	}

	p, err := metadataInUse(*set.SAML)
	if err != nil {
		return looked{}, err
	}
	if set.SAML.MetadataURL != "" {
		found, p = s.readAgain(ctx, *set.SAML, p)
	}
	found.EndsAtMs = certificatesEndAtMs(p.Certificates)
	if len(goodCertificates(p.Certificates, s.now())) == 0 {
		// Nobody comes in any more, whatever else is wrong.
		found.Why = whyCertificate
	}
	return found, nil
}

// readAgain reads the metadata at the address a company gave, and returns the provider that counts from now on. New
// metadata may change the provider's certificates and its page. That of another provider is not taken: that is a change
// an owner makes and tries. Until there is some that can be used, what is in use stays.
func (s *Service) readAgain(ctx context.Context, set SAMLSettings, inUse samlProvider) (looked, samlProvider) {
	xml, err := s.fetchMetadata(ctx, set.MetadataURL)
	if err != nil {
		return looked{Why: whyUnreachable}, inUse
	}
	if xml == set.MetadataXML {
		return looked{}, inUse
	}
	p, err := readMetadata(xml)
	if err != nil || p.EntityID != inUse.EntityID || len(goodCertificates(p.Certificates, s.now())) == 0 {
		return looked{Why: whyMetadata}, inUse
	}
	set.MetadataXML, set.ReadAtMs = xml, s.now()
	return looked{Read: &set}, p
}
