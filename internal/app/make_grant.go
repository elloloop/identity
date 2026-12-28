package app

import (
	"context"
	"time"

	"github.com/elloloop/identity/internal/grant"
	"github.com/elloloop/identity/internal/grant/document"
	"github.com/elloloop/identity/internal/identity"
	"github.com/elloloop/identity/internal/middleware"
	"github.com/elloloop/identity/internal/observability"
	"github.com/elloloop/identity/internal/store"
)

// What no project sets about programs, as it protects the server.
const (
	// programsWaitingMost is how many requests from one network may wait for an answer at once, and networkAsksAMinute how
	// many requests, registrations and codes it may ask for, and how many codes it may type, in a minute. A whole office is
	// one network, and all its people may connect their programs on the same morning.
	programsWaitingMost = 300
	networkAsksAMinute  = 300
	// programsUnusedMost is how many programs a project keeps that registered themselves and never acted for anybody.
	programsUnusedMost = 1000
	// programAsksAMinute is how often one grant may be renewed, and one program may show a wrong credential, in a minute.
	programAsksAMinute = 60
	// programTriesAMinute is how many codes one account may type in a minute, right or wrong.
	programTriesAMinute = 5
)

// makeGrant makes the programs that act for people: what they ask, who said yes, and the services they act at.
func makeGrant(h *host, a *areas) error {
	meters, err := grant.NewMeters(observability.MeterFor(h.meters))
	if err != nil {
		return err
	}
	return put("grant", &a.grant.Service, grant.New, grant.Deps{
		DB:         h.db,
		Programs:   store.NewPrograms(h.db),
		Words:      store.NewProgramWords(h.db),
		Asks:       store.NewProgramAsks(h.db),
		Requests:   store.NewProgramRequests(h.db),
		Grants:     store.NewProgramGrants(h.db),
		Tokens:     store.NewProgramTokens(h.db),
		Assertions: store.NewProgramAssertions(h.db),
		Services:   store.NewResourceServers(h.db),
		Clients:    store.NewOIDCClients(h.db),
		Apps:       store.NewApps(h.db),

		Projects: &a.settings,
		Rules:    &a.tenant,
		Sessions: &a.session,
		Events:   &a.event,
		Teller:   &a.message,
		Looks:    &a.words,

		Visitors:      &a.session,
		People:        appPeople{a},
		NonHumans:     store.NewNonHumanAccounts(h.db),
		NonHumanDoors: store.NewNonHumanDoors(h.db),
		Groups:        store.NewGroups(h.db),
		Holds:         store.NewSessions(h.db),
		Places:        store.NewMemberships(h.db),
		AppLines:      &a.apps,
		Documents:     document.NewFetcher(h.client, clocked(h.now), meters.Document),
		Origins:       h.own,
		Signer:        h.signer,
		Network:       middleware.NewFixedWindowLimiter(time.Minute, networkAsksAMinute, 0),
		Asked:         middleware.NewFixedWindowLimiter(time.Minute, programAsksAMinute, 0),
		Typed:         middleware.NewFixedWindowLimiter(time.Minute, programTriesAMinute, 0),
		Meters:        meters,

		Limits: grant.Limits{Services: grant.ServicesMost, Waiting: programsWaitingMost, Unused: programsUnusedMost},
		Now:    h.now,
		Log:    h.log,
	})
}

// openings are what somebody opened with a session or a yes: the apps they are inside, and the programs that act for
// them. Every area ends both by one call, in its own transaction.
type openings struct {
	identity.Apps
	programs identity.Programs
}

// End ends the app sessions and the grants that a change takes away, and says how many both were.
func (o openings) End(ctx context.Context, which identity.Which, why string) (int, error) {
	inside, err := o.Apps.End(ctx, which, why)
	if err != nil {
		return 0, err
	}
	acting, err := o.programs.End(ctx, which, why)
	if err != nil {
		return 0, err
	}
	return inside + acting, nil
}

// Recheck asks again for everything of one person that hangs on a place, a role or a group.
func (o openings) Recheck(ctx context.Context, projectID, userID, why string) (int, error) {
	inside, err := o.Apps.Recheck(ctx, projectID, userID, why)
	if err != nil {
		return 0, err
	}
	acting, err := o.programs.Recheck(ctx, projectID, userID, why)
	if err != nil {
		return 0, err
	}
	return inside + acting, nil
}

// proofsGone is the one place where sessions end, with what programs keep of the same proofs.
type proofsGone struct {
	identity.Ending
	programs identity.Programs
}

// Unproved takes the proofs made with ways that are gone out of the sessions and out of the grants, and ends those of
// both that have none left. The number is that of the sessions, which whoever asks writes down.
func (p proofsGone) Unproved(ctx context.Context, projectID string, ids []string, end identity.End) (int, error) {
	ended, err := p.Ending.Unproved(ctx, projectID, ids, end)
	if err != nil {
		return 0, err
	}
	if _, err := p.programs.Unproved(ctx, projectID, ids, end); err != nil {
		return 0, err
	}
	return ended, nil
}

// Joined has what was proved with a name that joins another count as proved with the one that stays, in the sessions and
// in what programs keep.
func (p proofsGone) Joined(ctx context.Context, projectID, goesID, staysID string) error {
	if err := p.Ending.Joined(ctx, projectID, goesID, staysID); err != nil {
		return err
	}
	return p.programs.Joined(ctx, projectID, goesID, staysID)
}
