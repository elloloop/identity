// Package message decides who is told what, and sends it: news of a change, codes somebody waits for, invitations and
// texts. It knows which addresses mail does not reach, whether a project may send under its own address, which
// invitations nobody wanted, and who asked an admin for help.
//
// What a message says is drawn elsewhere (Words), and what carries it is behind Mail and Phones.
package message

import (
	"context"
	"time"

	"go.uber.org/zap"

	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/store"
	"github.com/elloloop/identity/pkg/email"
)

// Whose relay carries a project's mail, whose address it leaves under, and whose channels carry its texts.
const (
	FromProject = "project"
	FromHost    = "host"
	FromNone    = "none"
)

// What became of a message after the relay took it.
const (
	Bounced    = "bounced"
	Complained = "complained"
)

// The states of a project's own sender. None is a project that names no address of its own.
const (
	SenderReady    = "ready"
	SenderNotReady = "not_ready"
	SenderNone     = "none"
)

// The channels of a kind.
const (
	byMail = "mail"
	byText = "text"
)

// How long things last. The bounds of undeliverable_addresses are in its store, as one statement counts and sets them.
const (
	reachFor     = 20 * time.Second    // how long somebody who waits for a code waits for the relay
	leaseFor     = 2 * time.Minute     // how long a server has to hand over what it claimed
	firstWait    = time.Minute         // the first wait after a relay did not take a message
	longestWait  = time.Hour           // the longest
	giveUpAfter  = 7 * 24 * time.Hour  // news that no relay took by then is no news any more
	keepSentFor  = 30 * 24 * time.Hour // a bounce may name a message for that long
	unwantedFor  = 30 * 24 * time.Hour // how long a company cannot invite an address that reported it
	lookAgain    = time.Minute         // a sender is looked up at most that often when asked
	lookEach     = 24 * time.Hour      // and by itself that often
	atOnce       = 4                   // messages handed to one project's relay at the same time
	givesUpAfter = 3                   // failures in a row that say the relay is down
	pageOfPeople = 500                 // how many addresses on a domain are told in one statement
	sweepAtOnce  = 1000                // rows one statement of a sweep deletes
)

// Mail is the relay a project's mail goes through. Route says whose it is: FromProject, FromHost, or FromNone where
// mail is off. Send hands one message to it; the project is the context's.
type Mail interface {
	email.Transport
	Route(ctx context.Context) (string, error)
}

// Phones carries texts. Channels are the project's, in the order it wants them tried: "sms", "message". Text sends
// words, under the number of the account where from is empty, and App a code by a template that the message app approved.
// Whose says whose account pays.
type Phones interface {
	Channels(ctx context.Context) ([]string, error)
	Text(ctx context.Context, to, from, body string) error
	App(ctx context.Context, to, language, code string) error
	Whose(ctx context.Context) (string, error)
}

// Words draws a message, and says beforehand whether it can be drawn.
type Words interface {
	identity.Drawer
	CheckFields(kind string, fields, secret map[string]string) error
}

// Zone looks up the text records of a name. *net.Resolver serves it.
type Zone interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Domains says whether a domain is one the project showed to be its own, and which record shows it.
type Domains interface {
	Proves(ctx context.Context, domain string) (ok bool, record string, err error)
}

// Digests gives an address as a project that keeps only digests names it, under the key in use first and then under
// the one before.
type Digests interface {
	Digests(ctx context.Context, address string) ([][]byte, error)
}

// PublicMail knows the domains where anybody can open a mailbox.
type PublicMail interface {
	IsPublicEmailDomain(emailOrDomain string) bool
}

// Invitations finds an invitation by its token whatever became of it, and ends one that is open.
type Invitations interface {
	Named(ctx context.Context, token string) (*identity.TenantInvitation, error)
	Withdraw(ctx context.Context, invitationID, why string) error
}

// Relay is what the host's own relay signs with and sends under. A project's domain passes when it names these. Any of
// them is empty where the server's settings do not say it, and then no project's own address goes through that relay.
type Relay struct {
	From     string     // the host's own address, for a project that chose the host's look or whose own sender is not ready
	Delivers bool       // whether the host has a relay that hands mail over; one that only logs is none
	Include  string     // the name that SPF of a domain must include
	Keys     []RelayKey // the names DKIM of a domain must have
}

// RelayKey is one DKIM key of the relay: the name before the domain, and the relay's own name that holds the key.
type RelayKey struct {
	Name   string
	Target string
}

// HelpLimits are how many requests for help a day reach the admins of one company, and come from one network.
type HelpLimits struct {
	PerTenant int
	PerSource int
}

// Deps is what the service needs.
type Deps struct {
	DB            *store.DB
	Outgoing      *store.OutgoingMessages
	Recipients    *store.Recipients
	Undeliverable *store.UndeliverableAddresses
	Senders       *store.SenderDomains
	Reports       *store.InvitationReports
	Helps         *store.HelpRequests

	Events   identity.Events
	Rules    identity.Rules
	Accounts identity.Accounts
	Projects identity.Projects

	Mail        Mail
	Phones      Phones
	Words       Words
	Zone        Zone
	Domains     Domains
	Digests     Digests
	PublicMail  PublicMail
	Invitations Invitations

	Relay      Relay
	HelpLimits func(ctx context.Context) (HelpLimits, error)
	Key        []byte // the server's secret; what is digested here is digested under keys made from it
	Meters     *Meters
	// Now is the clock, in milliseconds; without one it is the server's own.
	Now func() int64
	Log *zap.Logger
}

// Service serves identity.Teller, and the calls about senders, reports and help.
type Service struct {
	Deps

	due   chan string  // projects with something to send
	asked chan helpAsk // requests for help that are still to be filed
	now   func() int64
}

var _ identity.Teller = (*Service)(nil)

// New returns the service. Nothing leaves until Run is called.
func New(d Deps) *Service {
	now := d.Now
	if now == nil {
		now = identity.NowMs
	}
	return &Service{Deps: d, due: make(chan string, 256), asked: make(chan helpAsk, helpWaiting), now: now}
}

// in returns the context of the project a call names. A caller may name another project than the one they are signed
// in to, and the gate has asked whether they may.
func (s *Service) in(ctx context.Context, projectID string) (context.Context, error) {
	if projectID == "" || projectID == identity.ProjectOf(ctx).ID {
		return ctx, nil
	}
	return s.Projects.With(ctx, projectID)
}
