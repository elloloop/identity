// Package event keeps what happened: the news a project's listeners are sent, the lines of the audit list, and the
// answers of calls that may be sent again.
//
// All three are written in the transaction of the change they are about, so none tells of a change that was undone and
// no change goes untold. News waits in the database until the listener took it, however long that is and whichever
// server sends it, so a listener may get one twice and never misses one. It is known by its id, and taking it twice
// does nothing.
package event

import (
	"context"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/events"
)

// Domains tells everybody whose address is on a domain, which is the one kind of news that goes to nobody's account.
type Domains interface {
	TellDomain(ctx context.Context, kind, domain string, about identity.Told) error
}

// Seals encrypts a listener's signing secret with the server's key. What is sealed for one project and one binding
// opens for no other.
type Seals interface {
	HasKey() bool
	SealRecordSecret(projectID, binding, value string, now time.Time) (string, error)
	OpenRecordSecret(projectID, binding, ciphertext string) (string, error)
}

// Hosts says whether a host has a public address the server may call.
type Hosts interface {
	CheckHost(ctx context.Context, host string) error
}

// Owners says whether the owners of the project in the context may add listeners of their own.
type Owners interface {
	MayAddListeners(ctx context.Context) (bool, error)
}

// Sending is how the server sends to listeners.
type Sending struct {
	// On says the server sends at all. While it is off no listener can be added, and nothing is kept for one.
	On bool
	// FirstWaitMs is the wait after a first try that failed. Each next one is twice as long, up to LongestWaitMs, which
	// is an hour at most.
	FirstWaitMs   int64
	LongestWaitMs int64
	// EveryMs is how often everything that waits is looked for. What this server wrote it sends at once.
	EveryMs int64
	// AtOnce is how many are sent side by side.
	AtOnce int
}

// Deps is what the Service works with.
type Deps struct {
	DB         *store.DB
	Deliveries *store.EventDeliveries
	Listeners  *store.WebhookSubscriptions
	Audits     *store.AuditEvents
	Requests   *store.ClientRequests

	Teller   identity.Teller
	Domains  Domains
	Projects identity.Projects
	Seals    Seals
	Hosts    Hosts
	Owners   Owners
	Sender   events.Sender
	Sending  Sending
	Meters   Meters
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
	Log *zap.Logger
}

// Service is the events of one server.
type Service struct {
	db         *store.DB
	deliveries *store.EventDeliveries
	listeners  *store.WebhookSubscriptions
	audits     *store.AuditEvents
	requests   *store.ClientRequests
	teller     identity.Teller
	domains    Domains
	projects   identity.Projects
	seals      Seals
	hosts      Hosts
	owners     Owners
	sender     events.Sender
	sending    Sending
	meters     Meters
	log        *zap.Logger
	now        func() int64
	// wake holds the projects this server wrote something for since it last sent. It is never waited on: a project that
	// does not fit is found by the next look at everything.
	wake chan string
}

var _ identity.Events = (*Service)(nil)

// New returns the events of a server.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{
		db: d.DB, deliveries: d.Deliveries, listeners: d.Listeners, audits: d.Audits, requests: d.Requests,
		teller: d.Teller, domains: d.Domains, projects: d.Projects, seals: d.Seals, hosts: d.Hosts, owners: d.Owners,
		sender: d.Sender, sending: d.Sending, meters: d.Meters, log: d.Log, now: now,
		wake: make(chan string, 256),
	}
}
