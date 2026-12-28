// Package app is made up, and nothing runs it. A test reads its source, and has to find who is handed a part of what
// ends everything.
package app

import (
	"context"

	"github.com/elloloop/identity/internal/grant/testdata/ends/groups"
	rooms "github.com/elloloop/identity/internal/grant/testdata/ends/places"
	"github.com/elloloop/identity/internal/identity"
)

type areas struct {
	apps    identity.Apps
	session identity.Ending
	grant   identity.Programs
}

type openings struct {
	identity.Apps
	programs identity.Programs
}

// Recheck is how the joined one asks both, so the parts that it calls are the right ones here.
func (o openings) Recheck(ctx context.Context, projectID, userID, why string) (int, error) {
	apps, err := o.Apps.Recheck(ctx, projectID, userID, why)
	if err != nil {
		return 0, err
	}
	programs, err := o.programs.Recheck(ctx, projectID, userID, why)
	return apps + programs, err
}

type proofsGone struct {
	identity.Ending
	programs identity.Programs
}

func (a *areas) opened() identity.Apps { return &openings{a.apps, a.grant} }

func (a *areas) bare() identity.Apps {
	return a.apps
}

func makeGroups(a *areas) *groups.Service {
	return groups.New(groups.Deps{Apps: a.opened(), Ending: proofsGone{a.session, a.grant}})
}

func makeGroupsAgain(a *areas) *groups.Service {
	return groups.New(groups.Deps{Name: "again", Apps: a.opened()})
}

func makePlaces(a *areas) *rooms.Service {
	return &rooms.Service{Deps: rooms.Deps{
		Apps:    a.bare(),
		Proving: a.session,
	}}
}

func makePlacesWithHalf(a *areas) *rooms.Service {
	return &rooms.Service{Deps: rooms.Deps{
		Apps:    openings{Apps: a.apps},
		Proving: (proofsGone{Ending: a.session, programs: a.grant}),
	}}
}
